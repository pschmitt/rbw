// Account key rotation (`rbw security rotate-key`): re-encrypts everything
// in a personal vault that is encrypted directly with the user key, so the
// key can be replaced. Works on the raw `/sync` JSON rather than on rbw's
// own parsed entries, so fields rbw doesn't model survive untouched: every
// symmetric cipherstring under the old key is decrypted and re-encrypted
// under the new one, everything else is copied as is. Anything that can't
// be re-keyed this way is an error, raised before any request is sent.
//
// Replacing a V1 key with a V2 one (`rbw security upgrade-encryption`) works
// the same way, except that the account also gets a signing key and that its
// items become blobs (see `blob`).

use crate::prelude::*;

use zeroize::Zeroize as _;

pub struct RotatedVault {
    pub ciphers: Vec<serde_json::Value>,
    pub folders: Vec<serde_json::Value>,
    pub sends: Vec<serde_json::Value>,
    pub private_key: String,
    pub v2: Option<V2Keys>,
}

impl RotatedVault {
    pub fn account_data(&self) -> serde_json::Value {
        serde_json::json!({
            "ciphers": self.ciphers,
            "folders": self.folders,
            "sends": self.sends,
        })
    }
}

// What a V2 account has besides its key pair.
pub struct V2Keys {
    pub signed_public_key: String,
    pub signing_key: String,
    pub verifying_key: String,
    pub security_state: String,
    pub security_version: u32,
    pub old_key_id: String,
    pub new_key_id: String,
}

impl V2Keys {
    pub fn to_json(
        &self,
        private_key: &str,
        public_key: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": private_key,
                "publicKey": public_key,
                "signedPublicKey": self.signed_public_key,
            },
            "signatureKeyPair": {
                "signatureAlgorithm": "mldsa44",
                "wrappedSigningKey": self.signing_key,
                "verifyingKey": self.verifying_key,
            },
            "securityState": {
                "securityState": self.security_state,
                "securityVersion": self.security_version,
            },
        })
    }

    // Of an account that isn't a V2 one yet.
    fn generate(
        public_key: &[u8],
        old: &crate::locked::Keys,
        new: &crate::locked::Keys,
    ) -> Result<Self> {
        let key = crate::cose::SigningKey::generate();
        let version = crate::blob::SECURITY_VERSION;
        Ok(Self {
            signed_public_key: crate::base64::encode(
                key.sign_public_key(public_key)?,
            ),
            signing_key: wrap_signing_key(&key, new)?,
            verifying_key: crate::base64::encode(key.verifying_key_to_cose()),
            security_state: crate::base64::encode(
                key.sign_security_state(version)?,
            ),
            security_version: version,
            old_key_id: crate::cose::hex(&old.key_id()?),
            new_key_id: crate::cose::hex(&new.key_id()?),
        })
    }

    // The ones the account has, which stay the same: only the signing key is
    // encrypted with the user key.
    fn rotate(
        account_keys: &serde_json::Value,
        public_key: &[u8],
        old: &crate::locked::Keys,
        new: &crate::locked::Keys,
    ) -> Result<Self> {
        let string = |pair: &str, name: &str| {
            account_keys[pair][name]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| {
                    rotation_error(format!("account has no {name}"))
                })
        };
        let decode = |s: &str| {
            crate::base64::decode(s)
                .map_err(|source| Error::InvalidBase64 { source })
        };
        let mut signing_key = crate::cipherstring::CipherString::new(
            &string("signatureKeyPair", "wrappedSigningKey")?,
        )?
        .decrypt_symmetric(old, None)?;
        let key = crate::cose::SigningKey::from_cose(&signing_key);
        signing_key.zeroize();
        let key = key?;

        let signed_public_key =
            string("publicKeyEncryptionKeyPair", "signedPublicKey")?;
        if key.verify_public_key(&decode(&signed_public_key)?)? != public_key
        {
            return Err(rotation_error(
                "the account's public key isn't the one it signed",
            ));
        }
        let security_state = string("securityState", "securityState")?;
        Ok(Self {
            security_version: key
                .verify_security_state(&decode(&security_state)?)?,
            signed_public_key,
            signing_key: wrap_signing_key(&key, new)?,
            verifying_key: string("signatureKeyPair", "verifyingKey")?,
            security_state,
            old_key_id: crate::cose::hex(&old.key_id()?),
            new_key_id: crate::cose::hex(&new.key_id()?),
        })
    }
}

fn wrap_signing_key(
    key: &crate::cose::SigningKey,
    user_key: &crate::locked::Keys,
) -> Result<String> {
    let mut encoded = key.to_cose();
    let res = crate::cipherstring::CipherString::encrypt_content(
        user_key,
        crate::cose::Content::CoseKey,
        &encoded,
    );
    encoded.zeroize();
    Ok(res?.to_string())
}

fn rotation_error(reason: impl Into<String>) -> Error {
    Error::KeyRotation {
        reason: reason.into(),
    }
}

// Every value encrypted with the user key is re-encrypted with `new`.
// Personal ciphers that carry their own item key only get that key
// re-wrapped, since the rest of their data is encrypted with it. Org
// ciphers are left out: they're encrypted with the org key, which the
// account's (unchanged) RSA key pair protects.
pub fn rotate_vault(
    sync: &serde_json::Value,
    old: &crate::locked::Keys,
    new: &crate::locked::Keys,
) -> Result<RotatedVault> {
    let user_id = sync["profile"]["id"]
        .as_str()
        .ok_or_else(|| rotation_error("sync response has no profile id"))?;
    let private_key = sync["profile"]["privateKey"]
        .as_str()
        .ok_or_else(|| rotation_error("account has no private key"))?;

    let private_key_string =
        crate::cipherstring::CipherString::new(private_key)?;
    let v2 = if new.is_v2() {
        let private_key = crate::locked::PrivateKey::new(
            private_key_string.decrypt_locked_symmetric(old)?,
        );
        let public_key =
            crate::cipherstring::rsa_public_key_der(&private_key)?;
        Some(if old.is_v2() {
            V2Keys::rotate(
                &sync["profile"]["accountKeys"],
                &public_key,
                old,
                new,
            )?
        } else {
            V2Keys::generate(&public_key, old, new)?
        })
    } else {
        None
    };
    let seal = v2.as_ref().is_some_and(|v2| {
        v2.security_version >= crate::blob::SECURITY_VERSION
    });

    let mut ciphers = vec![];
    for cipher in array(sync, "ciphers")? {
        if !cipher["organizationId"].is_null() {
            continue;
        }
        ciphers.push(rotate_cipher(cipher, user_id, old, new, seal)?);
    }

    let mut folders = vec![];
    for folder in array(sync, "folders")? {
        folders.push(serde_json::json!({
            "id": folder["id"],
            "name": reencrypt_str(str_field(folder, "name")?, old, new)?,
        }));
    }

    let mut sends = vec![];
    for send in array(sync, "sends")? {
        // A send's contents are encrypted with a key derived from its own
        // key, which is the only part wrapped with the user key.
        let mut send = send.clone();
        send["key"] =
            reencrypt_str(str_field(&send, "key")?, old, new)?.into();
        sends.push(send);
    }

    Ok(RotatedVault {
        ciphers,
        folders,
        sends,
        private_key: if new.is_v2() && !old.is_v2() {
            let mut der = private_key_string.decrypt_symmetric(old, None)?;
            let res = crate::cipherstring::CipherString::encrypt_content(
                new,
                crate::cose::Content::PrivateKey,
                &der,
            );
            der.zeroize();
            res?.to_string()
        } else {
            reencrypt_str(private_key, old, new)?
        },
        v2,
    })
}

fn array<'a>(
    sync: &'a serde_json::Value,
    field: &str,
) -> Result<&'a Vec<serde_json::Value>> {
    match &sync[field] {
        serde_json::Value::Null => {
            static EMPTY: Vec<serde_json::Value> = vec![];
            Ok(&EMPTY)
        }
        serde_json::Value::Array(values) => Ok(values),
        _ => Err(rotation_error(format!(
            "sync response field {field} is not a list"
        ))),
    }
}

fn str_field<'a>(
    value: &'a serde_json::Value,
    field: &str,
) -> Result<&'a str> {
    value[field].as_str().ok_or_else(|| {
        rotation_error(format!(
            "{} {} has no {field}",
            value["object"].as_str().unwrap_or("item"),
            value["id"].as_str().unwrap_or("?"),
        ))
    })
}

fn rotate_cipher(
    cipher: &serde_json::Value,
    user_id: &str,
    old: &crate::locked::Keys,
    new: &crate::locked::Keys,
    seal: bool,
) -> Result<serde_json::Value> {
    let id = str_field(cipher, "id")?;
    let mut cipher = cipher.clone();
    let blob = cipher["data"].as_str().is_some_and(crate::blob::is_blob);
    if !blob {
        // A copy of the fields, from older servers.
        if let Some(cipher) = cipher.as_object_mut() {
            cipher.remove("data");
        }
    }

    let keyless_attachment = cipher["key"].is_null()
        && cipher["attachments"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|attachment| attachment["key"].is_null());
    if seal
        && !blob
        && !keyless_attachment
        && crate::blob::seal(&mut cipher, None, old, new)
            .map_err(|e| rotation_error(format!("item {id}: {e}")))?
    {
        // it has a key of its own now
    } else if let Some(key) = cipher["key"].as_str() {
        cipher["key"] = reencrypt_str(key, old, new)?.into();
    } else {
        for attachment in
            cipher["attachments"].as_array().into_iter().flatten()
        {
            // Without an attachment key the file itself is encrypted with
            // the user key and would have to be re-uploaded.
            if attachment["key"].as_str().is_none() {
                return Err(rotation_error(format!(
                    "attachment {} of item {id} has no key of its own; \
                     re-upload it before rotating",
                    attachment["id"].as_str().unwrap_or("?"),
                )));
            }
        }
        reencrypt_value(&mut cipher, old, new)
            .map_err(|e| rotation_error(format!("item {id}: {e}")))?;
    }

    let attachments: serde_json::Map<_, _> = cipher["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|attachment| {
            Some((
                attachment["id"].as_str()?.to_string(),
                serde_json::json!({
                    "fileName": attachment["fileName"],
                    "key": attachment["key"],
                }),
            ))
        })
        .collect();
    cipher["attachments2"] = attachments.into();
    cipher["encryptedFor"] = user_id.into();
    cipher["lastKnownRevisionDate"] = cipher["revisionDate"].clone();
    Ok(cipher)
}

// Re-encrypts every cipherstring anywhere inside `value`. Bitwarden's JSON
// has no plaintext values that look like `<digits>.<base64>|...`, so any
// string of that shape is treated as encrypted; one that isn't a type 2
// (AES-CBC + HMAC) cipherstring can't be re-encrypted and is an error
// rather than being silently left behind under the old key.
fn reencrypt_value(
    value: &mut serde_json::Value,
    old: &crate::locked::Keys,
    new: &crate::locked::Keys,
) -> Result<()> {
    match value {
        serde_json::Value::String(s) if looks_encrypted(s) => {
            *s = reencrypt_str(s, old, new)?;
        }
        serde_json::Value::Array(values) => {
            for value in values {
                reencrypt_value(value, old, new)?;
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values_mut() {
                reencrypt_value(value, old, new)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn looks_encrypted(s: &str) -> bool {
    s.split_once('.').is_some_and(|(ty, rest)| {
        !ty.is_empty()
            && ty.bytes().all(|b| b.is_ascii_digit())
            // Type 7 is a single base64 value; its COSE array of three
            // makes that start with "g", unlike any version number.
            && (rest.contains('|') || (ty == "7" && rest.starts_with('g')))
    })
}

pub fn reencrypt_str(
    s: &str,
    old: &crate::locked::Keys,
    new: &crate::locked::Keys,
) -> Result<String> {
    if !s.starts_with("2.") && !s.starts_with("7.") {
        return Err(rotation_error(format!(
            "unsupported cipherstring type {}",
            s.split('.').next().unwrap_or_default()
        )));
    }
    Ok(crate::cipherstring::CipherString::new(s)?
        .reencrypt_symmetric(old, new)?
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> crate::locked::Keys {
        crate::cipherstring::generate_attachment_keys()
    }

    fn enc(keys: &crate::locked::Keys, s: &str) -> String {
        crate::cipherstring::CipherString::encrypt_symmetric(
            keys,
            s.as_bytes(),
        )
        .unwrap()
        .to_string()
    }

    fn dec(keys: &crate::locked::Keys, s: &serde_json::Value) -> String {
        let bytes =
            crate::cipherstring::CipherString::new(s.as_str().unwrap())
                .unwrap()
                .decrypt_symmetric(keys, None)
                .unwrap();
        String::from_utf8(bytes).unwrap()
    }

    fn sync(
        old: &crate::locked::Keys,
        ciphers: &[serde_json::Value],
    ) -> serde_json::Value {
        serde_json::json!({
            "profile": {"id": "user-1", "privateKey": enc(old, "private")},
            "ciphers": ciphers,
            "folders": [{"id": "f1", "name": enc(old, "folder")}],
            "sends": [{"id": "s1", "key": enc(old, "sendkey"), "name": "2.x|y|z"}],
        })
    }

    #[test]
    fn rotates_everything_under_the_user_key() {
        let (old, new) = (keys(), keys());
        let item_key = keys();
        let sync = sync(
            &old,
            &[
                serde_json::json!({
                    "id": "c1",
                    "type": 1,
                    "organizationId": null,
                    "key": null,
                    "revisionDate": "2026-10-22T10:00:00.000000Z",
                    "name": enc(&old, "name"),
                    "login": {
                        "username": enc(&old, "user"),
                        "uris": [{"uri": enc(&old, "https://x"), "match": null}],
                        "fido2Credentials": [{"counter": enc(&old, "0"), "creationDate": "2026-01-01T00:00:00Z"}],
                    },
                    "attachments": [{"id": "a1", "fileName": enc(&old, "f.txt"), "key": enc(&old, "akey")}],
                }),
                serde_json::json!({
                    "id": "c2",
                    "organizationId": null,
                    "key": enc(&old, "itemkey"),
                    "name": enc(&item_key, "keyed"),
                }),
                serde_json::json!({"id": "c3", "organizationId": "o1", "name": "2.a|b|c"}),
            ],
        );

        let rotated = rotate_vault(&sync, &old, &new).unwrap();
        assert_eq!(rotated.ciphers.len(), 2);

        let c1 = &rotated.ciphers[0];
        assert_eq!(dec(&new, &c1["name"]), "name");
        assert_eq!(dec(&new, &c1["login"]["username"]), "user");
        assert_eq!(dec(&new, &c1["login"]["uris"][0]["uri"]), "https://x");
        assert_eq!(
            dec(&new, &c1["login"]["fido2Credentials"][0]["counter"]),
            "0"
        );
        assert_eq!(
            c1["login"]["fido2Credentials"][0]["creationDate"],
            "2026-01-01T00:00:00Z"
        );
        assert_eq!(dec(&new, &c1["attachments2"]["a1"]["key"]), "akey");
        assert_eq!(dec(&new, &c1["attachments2"]["a1"]["fileName"]), "f.txt");
        assert_eq!(c1["encryptedFor"], "user-1");
        assert_eq!(
            c1["lastKnownRevisionDate"],
            "2026-10-22T10:00:00.000000Z"
        );

        let c2 = &rotated.ciphers[1];
        assert_eq!(dec(&new, &c2["key"]), "itemkey");
        // Encrypted with the item key, so left alone.
        assert_eq!(c2["name"], sync["ciphers"][1]["name"]);

        assert_eq!(dec(&new, &rotated.folders[0]["name"]), "folder");
        assert_eq!(dec(&new, &rotated.sends[0]["key"]), "sendkey");
        assert_eq!(rotated.sends[0]["name"], "2.x|y|z");
        assert_eq!(
            dec(&new, &serde_json::Value::String(rotated.private_key)),
            "private"
        );
    }

    #[test]
    fn upgrades_to_v2_and_rotates_again() {
        use rsa::pkcs8::EncodePrivateKey as _;

        fn v2_dec(
            keys: &crate::locked::Keys,
            value: &serde_json::Value,
        ) -> crate::locked::Keys {
            crate::cipherstring::CipherString::new(value.as_str().unwrap())
                .unwrap()
                .unwrap_key(keys)
                .unwrap()
        }

        let old = keys();
        let private_key = rsa::PrivateKey::new(&mut rand::rng(), 2048)
            .unwrap()
            .to_pkcs8_der()
            .unwrap();
        let mut sync = sync(
            &old,
            &[serde_json::json!({
                "id": "c1", "type": 1, "organizationId": null, "key": null,
                "name": enc(&old, "name"),
                "login": {"username": enc(&old, "user")},
            })],
        );
        sync["profile"]["privateKey"] =
            crate::cipherstring::CipherString::encrypt_symmetric(
                &old,
                private_key.as_bytes(),
            )
            .unwrap()
            .to_string()
            .into();

        let mut user_key = old;
        for _ in 0..2 {
            let new = crate::locked::Keys::generate_v2();
            let rotated = rotate_vault(&sync, &user_key, &new).unwrap();
            let v2 = rotated.v2.as_ref().unwrap();
            assert_eq!(
                crate::actions::security_version(
                    &new,
                    &v2.signing_key,
                    &v2.security_state
                )
                .unwrap(),
                crate::blob::SECURITY_VERSION
            );

            let cipher = &rotated.ciphers[0];
            assert!(cipher["name"].is_null() && cipher["login"].is_null());
            let item = crate::blob::expand(
                cipher["data"].as_str().unwrap(),
                cipher["key"].as_str(),
                &new,
            )
            .unwrap();
            let item_key = v2_dec(&new, &cipher["key"]);
            assert_eq!(dec(&item_key, &item["name"]), "name");
            assert_eq!(dec(&item_key, &item["login"]["username"]), "user");
            assert_eq!(dec(&new, &rotated.folders[0]["name"]), "folder");
            assert_eq!(dec(&new, &rotated.sends[0]["key"]), "sendkey");

            let mut item = cipher.clone();
            item["id"] = "c1".into();
            item["organizationId"] = serde_json::Value::Null;
            sync = serde_json::json!({
                "profile": {
                    "id": "user-1",
                    "privateKey": rotated.private_key,
                    "accountKeys": {
                        "publicKeyEncryptionKeyPair": {
                            "wrappedPrivateKey": rotated.private_key,
                            "signedPublicKey": v2.signed_public_key,
                        },
                        "signatureKeyPair": {
                            "wrappedSigningKey": v2.signing_key,
                            "verifyingKey": v2.verifying_key,
                        },
                        "securityState": {
                            "securityState": v2.security_state,
                            "securityVersion": v2.security_version,
                        },
                    },
                },
                "ciphers": [item],
                "folders": rotated.folders,
                "sends": rotated.sends,
            });
            user_key = new;
        }
    }

    #[test]
    fn refuses_what_it_cannot_rotate() {
        let (old, new) = (keys(), keys());
        let keyless_attachment = serde_json::json!({
            "id": "c1", "organizationId": null, "key": null,
            "name": enc(&old, "n"),
            "attachments": [{"id": "a1", "fileName": enc(&old, "f"), "key": null}],
        });
        assert!(rotate_vault(&sync(&old, &[keyless_attachment]), &old, &new)
            .is_err());

        let legacy = serde_json::json!({
            "id": "c1", "organizationId": null, "key": null,
            "name": "0.aaaa|bbbb",
        });
        assert!(rotate_vault(&sync(&old, &[legacy]), &old, &new).is_err());

        // Encrypted with some other key: the MAC check fails.
        let foreign = serde_json::json!({
            "id": "c1", "organizationId": null, "key": null,
            "name": enc(&keys(), "n"),
        });
        assert!(rotate_vault(&sync(&old, &[foreign]), &old, &new).is_err());
    }
}
