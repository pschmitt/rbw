use crate::prelude::*;

use crate::cose::Content;
use aes::cipher::{
    BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _,
};
use hmac::{KeyInit as _, Mac as _};
use rand::Rng as _;
use rsa::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePublicKey as _,
};
use zeroize::Zeroize as _;

pub enum CipherString {
    Symmetric {
        // ty: 2 (AES_256_CBC_HMAC_SHA256)
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
        mac: Vec<u8>,
    },
    Asymmetric {
        // ty: 4 (RSA_2048_OAEP_SHA1)
        ciphertext: Vec<u8>,
    },
    Cose {
        // ty: 7 (COSE_Encrypt0)
        data: Vec<u8>,
    },
}

impl CipherString {
    pub fn new(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 {
            return Err(Error::InvalidCipherString {
                reason: "couldn't find type".to_string(),
            });
        }

        let ty = parts[0].as_bytes();
        if ty.len() != 1 {
            return Err(Error::UnimplementedCipherStringType {
                ty: parts[0].to_string(),
            });
        }

        let Some(ty) = ty[0].checked_sub(b'0') else {
            return Err(Error::UnimplementedCipherStringType {
                ty: parts[0].to_string(),
            });
        };
        let contents = parts[1];

        match ty {
            2 => {
                let parts: Vec<&str> = contents.split('|').collect();
                // The MAC is part of the type (CBC without one is type 0,
                // which rbw never supported), and every Bitwarden client
                // writes and demands it: without it a server could change a
                // value undetected, or use rbw as a padding oracle.
                if parts.len() != 3 {
                    return Err(Error::InvalidCipherString {
                        reason: format!(
                            "type 2 cipherstring with {} parts",
                            parts.len()
                        ),
                    });
                }

                let iv = crate::base64::decode(parts[0])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let ciphertext = crate::base64::decode(parts[1])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let mac = crate::base64::decode(parts[2])
                    .map_err(|source| Error::InvalidBase64 { source })?;

                Ok(Self::Symmetric {
                    iv,
                    ciphertext,
                    mac,
                })
            }
            4 | 6 => {
                // the only difference between 4 and 6 is the HMAC256
                // signature appended at the end
                // https://github.com/bitwarden/jslib/blob/785b681f61f81690de6df55159ab07ae710bcfad/src/enums/encryptionType.ts#L8
                // format is: <cipher_text_b64>|<hmac_sig>
                let contents = contents.split('|').next().unwrap();
                let ciphertext = crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?;
                Ok(Self::Asymmetric { ciphertext })
            }
            7 => Ok(Self::Cose {
                data: crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?,
            }),
            _ => {
                if ty < 6 {
                    Err(Error::TooOldCipherStringType { ty: ty.to_string() })
                } else {
                    Err(Error::UnimplementedCipherStringType {
                        ty: ty.to_string(),
                    })
                }
            }
        }
    }

    // Encrypts a field, or a key or other bytes that aren't text (see
    // `Content::guess`; `encrypt_content` is for when it's known).
    pub fn encrypt_symmetric(
        keys: &crate::locked::Keys,
        plaintext: &[u8],
    ) -> Result<Self> {
        Self::encrypt_content(keys, Content::guess(plaintext), plaintext)
    }

    // `content` only matters with the key of a V2 account.
    pub fn encrypt_content(
        keys: &crate::locked::Keys,
        content: Content,
        plaintext: &[u8],
    ) -> Result<Self> {
        if keys.is_v2() {
            return Ok(Self::Cose {
                data: crate::cose::encrypt0(keys, content, plaintext)?,
            });
        }
        let (enc_key, mac_key) = keys.cbc_hmac()?;
        let iv = random_iv();

        let cipher =
            cbc::Encryptor::<aes::Aes256>::new_from_slices(enc_key, &iv)
                .map_err(|source| Error::CreateBlockMode { source })?;
        let ciphertext =
            cipher.encrypt_padded_vec::<block_padding::Pkcs7>(plaintext);

        let mut digest = hmac::Hmac::<sha2::Sha256>::new_from_slice(mac_key)
            .map_err(|source| Error::CreateHmac { source })?;
        digest.update(&iv);
        digest.update(&ciphertext);
        let mac = digest.finalize().into_bytes().as_slice().to_vec();

        Ok(Self::Symmetric {
            iv,
            ciphertext,
            mac,
        })
    }

    // Encrypts another key: an item's, an attachment's, or the user key
    // with the master key.
    pub fn wrap_key(
        keys: &crate::locked::Keys,
        key: &crate::locked::Keys,
    ) -> Result<Self> {
        let encoded = key.as_bytes();
        if key.is_v2() {
            // COSE states what it is, so it isn't padded in there.
            let len = if keys.is_v2() {
                crate::cose::unpadded_len(encoded).ok_or(Error::InvalidKey)?
            } else {
                encoded.len()
            };
            Self::encrypt_content(keys, Content::CoseKey, &encoded[..len])
        } else {
            Self::encrypt_content(keys, Content::LegacyKey, encoded)
        }
    }

    // The reverse of `wrap_key`.
    pub fn unwrap_key(
        &self,
        keys: &crate::locked::Keys,
    ) -> Result<crate::locked::Keys> {
        if let Self::Cose { data } = self {
            let (content, mut plaintext) = crate::cose::decrypt0(keys, data)?;
            let mut key = crate::locked::Vec::new();
            if plaintext.len() < crate::locked::CAPACITY - 64 {
                key.extend(plaintext.iter().copied());
            }
            plaintext.zeroize();
            return match content {
                Content::LegacyKey => Ok(crate::locked::Keys::new(key)),
                Content::CoseKey => {
                    Ok(crate::locked::Keys::from_cose_key(key))
                }
                _ => Err(Error::InvalidKey),
            };
        }
        Ok(crate::locked::Keys::new(
            self.decrypt_locked_symmetric(keys)?,
        ))
    }

    pub fn decrypt_symmetric(
        &self,
        keys: &crate::locked::Keys,
        entry_key: Option<&crate::locked::Keys>,
    ) -> Result<Vec<u8>> {
        let keys = entry_key.unwrap_or(keys);
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => decrypt_common_symmetric(keys, iv, ciphertext, mac)?
                .decrypt_padded_vec::<block_padding::Pkcs7>(ciphertext)
                .map_err(|source| Error::Decrypt { source }),
            Self::Cose { data } => Ok(crate::cose::decrypt0(keys, data)?.1),
            Self::Asymmetric { .. } => Err(unexpected_asymmetric()),
        }
    }

    pub fn decrypt_locked_symmetric(
        &self,
        keys: &crate::locked::Keys,
    ) -> Result<crate::locked::Vec> {
        let mut res = crate::locked::Vec::new();
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                if ciphertext.len() > crate::locked::CAPACITY {
                    return Err(too_long());
                }
                res.extend(ciphertext.iter().copied());
                let cipher =
                    decrypt_common_symmetric(keys, iv, ciphertext, mac)?;
                let len = cipher
                    .decrypt_padded::<block_padding::Pkcs7>(res.data_mut())
                    .map_err(|source| Error::Decrypt { source })?
                    .len();
                res.truncate(len);
            }
            Self::Cose { data } => {
                let (_, mut plaintext) = crate::cose::decrypt0(keys, data)?;
                let fits = plaintext.len() <= crate::locked::CAPACITY;
                if fits {
                    res.extend(plaintext.iter().copied());
                }
                plaintext.zeroize();
                if !fits {
                    return Err(too_long());
                }
            }
            Self::Asymmetric { .. } => return Err(unexpected_asymmetric()),
        }
        Ok(res)
    }

    /// Decrypts with `from` and encrypts the plaintext again with `to`:
    /// moving an item's fields or wrapped keys to another owner's key
    /// (personal vault to organization), or to a new user key.
    pub fn reencrypt_symmetric(
        &self,
        from: &crate::locked::Keys,
        to: &crate::locked::Keys,
    ) -> Result<Self> {
        if let Self::Cose { data } = self {
            let (content, mut plaintext) = crate::cose::decrypt0(from, data)?;
            let res = if content == Content::CoseKey {
                self.unwrap_key(from)
                    .and_then(|key| Self::wrap_key(to, &key))
            } else {
                Self::encrypt_content(to, content, &plaintext)
            };
            plaintext.zeroize();
            return res;
        }
        // Notes can be longer than what fits into locked memory.
        let mut plaintext = self.decrypt_symmetric(from, None)?;
        let res = Self::encrypt_symmetric(to, &plaintext);
        plaintext.zeroize();
        res
    }

    pub fn decrypt_attachment_key(
        &self,
        keys: &crate::locked::Keys,
        entry_key: Option<&crate::locked::Keys>,
    ) -> Result<crate::locked::Keys> {
        self.unwrap_key(entry_key.unwrap_or(keys))
    }

    pub fn decrypt_locked_asymmetric(
        &self,
        private_key: &crate::locked::PrivateKey,
    ) -> Result<crate::locked::Vec> {
        if let Self::Asymmetric { ciphertext } = self {
            let privkey_data = private_key.private_key();
            let pkey = rsa::PrivateKey::from_pkcs8_der(privkey_data)
                .map_err(|source| Error::RsaPkcs8 { source })?;
            let mut bytes = pkey
                .decrypt(rsa::Oaep::<sha1::Sha1>::new(), ciphertext)
                .map_err(|source| Error::Rsa { source })?;

            // XXX it'd be great if the rsa crate would let us decrypt
            // into a preallocated buffer directly to avoid the
            // intermediate vec that needs to be manually zeroized, etc
            let mut res = crate::locked::Vec::new();
            res.extend(bytes.iter().copied());
            bytes.zeroize();

            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found a symmetric cipherstring, expecting asymmetric"
                        .to_string(),
            })
        }
    }

    // RSA-encrypts `plaintext` (a raw org key, when creating or confirming
    // into an organization -- see `rbw org create`/`rbw org confirm`) to
    // `public_key`. The only asymmetric encrypt rbw does; everything else
    // asymmetric is server-generated and only ever decrypted (see
    // `decrypt_locked_asymmetric`).
    pub fn encrypt_asymmetric(
        public_key: &rsa::PublicKey,
        plaintext: &[u8],
    ) -> Result<Self> {
        let mut rng = rand::rng();
        let ciphertext = public_key
            .encrypt(&mut rng, rsa::Oaep::<sha1::Sha1>::new(), plaintext)
            .map_err(|source| Error::Rsa { source })?;
        Ok(Self::Asymmetric { ciphertext })
    }
}

// Derives an account's RSA public key from its own (decrypted) private
// key -- needed to encrypt a freshly generated org key to yourself when
// creating an org (`rbw org create`), or to another member's public key
// (fetched from the server) when confirming them (`rbw org confirm`).
pub fn rsa_public_key_from_private(
    private_key: &crate::locked::PrivateKey,
) -> Result<rsa::PublicKey> {
    let privkey_data = private_key.private_key();
    let pkey = rsa::PrivateKey::from_pkcs8_der(privkey_data)
        .map_err(|source| Error::RsaPkcs8 { source })?;
    Ok(pkey.to_public_key())
}

/// The public key as DER, the form servers have it in.
pub fn rsa_public_key_der(
    private_key: &crate::locked::PrivateKey,
) -> Result<Vec<u8>> {
    Ok(rsa_public_key_from_private(private_key)?
        .to_public_key_der()
        .map_err(|source| Error::RsaSpki { source })?
        .into_vec())
}

// Parses another org member's RSA public key (fetched from the server as
// raw DER bytes, `GET /users/{id}/public-key`) so `rbw org confirm` can
// encrypt the org key to them.
pub fn rsa_public_key_from_der(der: &[u8]) -> Result<rsa::PublicKey> {
    rsa::PublicKey::from_public_key_der(der)
        .map_err(|source| Error::RsaSpki { source })
}

pub fn encrypt_file_data(
    data: &[u8],
    keys: &crate::locked::Keys,
) -> Result<Vec<u8>> {
    let (enc_key, mac_key) = keys.cbc_hmac()?;
    let iv = random_iv();
    let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(enc_key, &iv)
        .map_err(|source| Error::CreateBlockMode { source })?;
    let ciphertext = cipher.encrypt_padded_vec::<block_padding::Pkcs7>(data);
    let mut digest = hmac::Hmac::<sha2::Sha256>::new_from_slice(mac_key)
        .map_err(|source| Error::CreateHmac { source })?;
    digest.update(&iv);
    digest.update(&ciphertext);
    let mac = digest.finalize().into_bytes().as_slice().to_vec();
    // Format: [0x02][iv:16][mac:32][ciphertext:*]
    let mut result = Vec::with_capacity(1 + 16 + 32 + ciphertext.len());
    result.push(2u8);
    result.extend_from_slice(&iv);
    result.extend_from_slice(&mac);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

pub fn generate_attachment_keys() -> crate::locked::Keys {
    use rand::Rng as _;
    let mut key = crate::locked::Vec::new();
    key.extend(std::iter::repeat_n(0u8, 64));
    rand::rng().fill_bytes(key.data_mut());
    crate::locked::Keys::new(key)
}

pub fn decrypt_file_data(
    data: &[u8],
    keys: &crate::locked::Keys,
) -> Result<Vec<u8>> {
    if data.len() < 50 {
        return Err(Error::InvalidCipherString {
            reason: "encrypted attachment is too short".to_string(),
        });
    }

    match data[0] {
        2 => {
            let iv = &data[1..17];
            let mac = &data[17..49];
            let ciphertext = &data[49..];
            let cipher = decrypt_common_symmetric(keys, iv, ciphertext, mac)?;
            cipher
                .decrypt_padded_vec::<block_padding::Pkcs7>(ciphertext)
                .map_err(|source| Error::Decrypt { source })
        }
        0 => Err(Error::UnimplementedCipherStringType {
            ty: "0".to_string(),
        }),
        ty => {
            Err(Error::UnimplementedCipherStringType { ty: ty.to_string() })
        }
    }
}

fn unexpected_asymmetric() -> Error {
    Error::InvalidCipherString {
        reason: "found an asymmetric cipherstring, expecting symmetric"
            .to_string(),
    }
}

fn too_long() -> Error {
    Error::InvalidCipherString {
        reason: "value is too long".to_string(),
    }
}

fn decrypt_common_symmetric(
    keys: &crate::locked::Keys,
    iv: &[u8],
    ciphertext: &[u8],
    mac: &[u8],
) -> Result<cbc::Decryptor<aes::Aes256>> {
    let (enc_key, mac_key) = keys.cbc_hmac()?;
    let mut key = hmac::Hmac::<sha2::Sha256>::new_from_slice(mac_key)
        .map_err(|source| Error::CreateHmac { source })?;
    key.update(iv);
    key.update(ciphertext);
    if key.verify_slice(mac).is_err() {
        return Err(Error::InvalidMac);
    }

    cbc::Decryptor::<aes::Aes256>::new_from_slices(enc_key, iv)
        .map_err(|source| Error::CreateBlockMode { source })
}

impl std::fmt::Display for CipherString {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let iv = crate::base64::encode(iv);
                let ciphertext = crate::base64::encode(ciphertext);
                let mac = crate::base64::encode(mac);
                write!(f, "2.{iv}|{ciphertext}|{mac}")
            }
            Self::Asymmetric { ciphertext } => {
                let ciphertext = crate::base64::encode(ciphertext);
                write!(f, "4.{ciphertext}")
            }
            Self::Cose { data } => {
                write!(f, "7.{}", crate::base64::encode(data))
            }
        }
    }
}

fn random_iv() -> Vec<u8> {
    let mut iv = vec![0_u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut iv);
    iv
}

#[test]
fn test_reencrypt_symmetric() {
    let keys = |range: std::ops::Range<u8>| {
        let mut key = crate::locked::Vec::new();
        key.extend(range);
        crate::locked::Keys::new(key)
    };
    let (personal, org) = (keys(0..64), keys(64..128));
    // A wrapped 64-byte key (a whole number of blocks) and a short field.
    for plaintext in
        [(128_u8..192).collect::<Vec<_>>(), b"share-pass".to_vec()]
    {
        let encrypted =
            CipherString::encrypt_symmetric(&personal, &plaintext).unwrap();
        let moved = encrypted.reencrypt_symmetric(&personal, &org).unwrap();
        assert_eq!(moved.decrypt_symmetric(&org, None).unwrap(), plaintext);
        assert!(moved.decrypt_symmetric(&personal, None).is_err());
    }
}

#[test]
fn test_decrypt_file_data() {
    let mut key = crate::locked::Vec::new();
    key.extend(0_u8..64);
    let keys = crate::locked::Keys::new(key);
    let plaintext = b"attachment content";

    let encrypted =
        CipherString::encrypt_symmetric(&keys, plaintext).unwrap();
    let CipherString::Symmetric {
        iv,
        ciphertext,
        mac,
    } = encrypted
    else {
        panic!("expected symmetric cipherstring with mac");
    };

    let mut data = vec![2];
    data.extend(iv);
    data.extend(mac);
    data.extend(ciphertext);

    assert_eq!(decrypt_file_data(&data, &keys).unwrap(), plaintext);
}

#[test]
fn test_parse_malformed_type() {
    // type characters below b'0' used to underflow the `ty - b'0'`
    // subtraction and panic in debug builds
    for input in ["+.abc", "/.abc", " .abc", "a.abc", "9.abc"] {
        assert!(matches!(
            CipherString::new(input),
            Err(Error::UnimplementedCipherStringType { .. })
        ));
    }
}

#[test]
fn rsa_oaep_sha1_round_trip_for_organization_keys() {
    use rsa::pkcs8::EncodePrivateKey as _;

    let private = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let public = private.to_public_key();
    let der = private.to_pkcs8_der().unwrap();
    let pad = 16 - der.as_bytes().len() % 16;
    let mut locked = crate::locked::Vec::new();
    locked.extend(der.as_bytes().iter().copied());
    locked.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad));
    let key = crate::locked::PrivateKey::new(locked);
    let plaintext = b"organization key material";

    let encrypted =
        CipherString::encrypt_asymmetric(&public, plaintext).unwrap();
    let CipherString::Asymmetric { ciphertext } = &encrypted else {
        panic!("expected asymmetric cipherstring");
    };
    assert_eq!(
        private.oaep_decrypt::<sha1::Sha1>(ciphertext).unwrap(),
        plaintext
    );
    assert!(private.oaep_decrypt::<sha2::Sha256>(ciphertext).is_err());
    assert_eq!(
        encrypted.decrypt_locked_asymmetric(&key).unwrap().data(),
        plaintext
    );
}

#[test]
fn test_type_2_needs_a_mac() {
    let mut key = crate::locked::Vec::new();
    key.extend(0..64);
    let keys = crate::locked::Keys::new(key);
    let encrypted = CipherString::encrypt_symmetric(&keys, b"secret")
        .unwrap()
        .to_string();
    assert!(CipherString::new(&encrypted).is_ok());
    let (without_mac, _) = encrypted.rsplit_once('|').unwrap();
    assert!(matches!(
        CipherString::new(without_mac),
        Err(Error::InvalidCipherString { .. })
    ));
    // Nor an empty one.
    assert!(matches!(
        CipherString::new(&format!("{without_mac}|"))
            .unwrap()
            .decrypt_symmetric(&keys, None),
        Err(Error::InvalidMac)
    ));
}
