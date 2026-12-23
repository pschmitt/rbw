// The COSE (RFC 9052) objects of Bitwarden's "V2" account encryption: type 7
// cipherstrings and the envelopes of whole items (see `blob`), both
// `COSE_Encrypt0`, and the signatures of an account's public key and security
// state, `COSE_Sign1`. Compatible with bitwarden/sdk-internal's
// `bitwarden-crypto`, where the private-use numbers below come from.

use crate::prelude::*;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use hmac::Mac as _;
use rand::Rng as _;
use serde_cbor::Value;
use zeroize::Zeroize as _;

pub const KEY_ID_LEN: usize = 16;
pub type KeyId = [u8; KEY_ID_LEN];

// Header labels
const HEADER_ALG: i128 = 1;
const HEADER_CONTENT_TYPE: i128 = 3;
const HEADER_KEY_ID: i128 = 4;
const HEADER_IV: i128 = 5;
const HEADER_SIGNING_NAMESPACE: i128 = -80000;
const HEADER_CONTENT_NAMESPACE: i128 = -80001;
const HEADER_OBJECT_NAMESPACE: i128 = -80002;

const OBJECT_DATA_ENVELOPE: i128 = 2;
const CONTENT_VAULT_ITEM: i128 = 1;

const ALG_ML_DSA_44: i128 = -48;
const KEY_TYPE_AKP: i128 = 7;

const AEAD_CBC_HMAC_DOMAIN: &[u8] =
    b"bitwarden.aes256-cbc-hmac-sha256-aead.v1";

const TEXT_PAD_BLOCK: usize = 32;
const BLOB_PAD_MIN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    // What user keys are nowadays (C2SP's XAES-256-GCM).
    XAes256Gcm,
    // User keys of the first V2 accounts.
    XChaCha20Poly1305,
    // One-off keys that encrypt a single item.
    Aes256Gcm,
    // The 64 byte keys of V1, used as an AEAD.
    CbcHmacAead,
}

impl Algorithm {
    pub fn from_id(id: i128) -> Option<Self> {
        Some(match id {
            3 => Self::Aes256Gcm,
            -70000 => Self::XChaCha20Poly1305,
            -70010 => Self::XAes256Gcm,
            -70011 => Self::CbcHmacAead,
            _ => return None,
        })
    }

    pub fn id(self) -> i128 {
        match self {
            Self::Aes256Gcm => 3,
            Self::XChaCha20Poly1305 => -70000,
            Self::XAes256Gcm => -70010,
            Self::CbcHmacAead => -70011,
        }
    }

    fn nonce_len(self) -> usize {
        match self {
            Self::XAes256Gcm | Self::XChaCha20Poly1305 => 24,
            Self::Aes256Gcm => 12,
            Self::CbcHmacAead => 16,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::CbcHmacAead => 64,
            _ => 32,
        }
    }
}

// What an encrypted value holds. It's part of the authenticated header, and
// the other clients refuse e.g. a key that is labelled as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Text,
    // A 64 byte V1 key
    LegacyKey,
    // Any other key, as a COSE_Key
    CoseKey,
    PrivateKey,
    PublicKey,
    Bytes,
    Cbor,
    // A whole item
    Item,
}

impl Content {
    // For values whose kind isn't known, i.e. that come out of a type 2
    // cipherstring. Random key bytes are practically never valid UTF-8.
    pub fn guess(plaintext: &[u8]) -> Self {
        if std::str::from_utf8(plaintext).is_ok() {
            Self::Text
        } else if plaintext.len() == 64 {
            Self::LegacyKey
        } else {
            Self::Bytes
        }
    }

    fn to_value(self) -> Value {
        match self {
            Self::Text => text("application/x.bitwarden.utf8-padded"),
            Self::LegacyKey => text("application/x.bitwarden.legacy-key"),
            Self::PublicKey => {
                text("application/x.bitwarden.spki-public-key")
            }
            Self::Item => text("application/x.bitwarden.cbor-padded"),
            // CoAP content formats
            Self::PrivateKey => Value::Integer(284),
            Self::CoseKey => Value::Integer(101),
            Self::Bytes => Value::Integer(42),
            Self::Cbor => Value::Integer(60),
        }
    }

    fn from_value(value: &Value) -> Option<Self> {
        [
            Self::Text,
            Self::LegacyKey,
            Self::CoseKey,
            Self::PrivateKey,
            Self::PublicKey,
            Self::Bytes,
            Self::Cbor,
            Self::Item,
        ]
        .into_iter()
        .find(|content| content.to_value() == *value)
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidCose {
        reason: reason.into(),
    }
}

fn encode(value: &Value) -> Vec<u8> {
    serde_cbor::to_vec(value).expect("CBOR values are always serializable")
}

fn decode(bytes: &[u8]) -> Result<Value> {
    serde_cbor::from_slice(bytes).map_err(|e| invalid(e.to_string()))
}

type Map = std::collections::BTreeMap<Value, Value>;

fn into_map(value: Value) -> Result<Map> {
    match value {
        Value::Map(map) => Ok(map),
        _ => Err(invalid("expected a map")),
    }
}

fn into_bytes(value: Option<Value>, what: &str) -> Result<Vec<u8>> {
    match value {
        Some(Value::Bytes(bytes)) => Ok(bytes),
        _ => Err(invalid(format!("no {what}"))),
    }
}

fn integer(map: &Map, label: i128) -> Option<i128> {
    match map.get(&Value::Integer(label)) {
        Some(Value::Integer(n)) => Some(*n),
        _ => None,
    }
}

// An encoded protected header, which may be empty instead of an empty map.
fn protected_header(bytes: &[u8]) -> Result<Map> {
    if bytes.is_empty() {
        return Ok(Map::new());
    }
    into_map(decode(bytes)?)
}

fn object_parts<const N: usize>(
    bytes: &[u8],
    what: &str,
) -> Result<[Value; N]> {
    let Value::Array(parts) = decode(bytes)? else {
        return Err(invalid(format!("not a {what}")));
    };
    parts
        .try_into()
        .map_err(|_| invalid(format!("not a {what}")))
}

// "last N bytes = N", with at least one byte of padding.
fn pad(data: &mut Vec<u8>, min_len: usize) {
    let padding = min_len.saturating_sub(data.len()).max(1);
    let byte = u8::try_from(padding).expect("padding is at most 255 bytes");
    data.resize(data.len() + padding, byte);
}

pub fn unpadded_len(data: &[u8]) -> Option<usize> {
    let padding = usize::from(*data.last()?);
    if padding == 0 || padding > data.len() {
        return None;
    }
    Some(data.len() - padding)
}

fn unpad(data: &mut Vec<u8>) -> Result<()> {
    let len = unpadded_len(data).ok_or(Error::Padding)?;
    data[len..].zeroize();
    data.truncate(len);
    Ok(())
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn aead_encrypt(
    alg: Algorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>> {
    let failed = || invalid("encryption failed");
    let payload = Payload { msg, aad };
    match alg {
        Algorithm::XAes256Gcm => {
            xaes_256_gcm::Xaes256Gcm::new_from_slice(key)
                .map_err(|_| failed())?
                .encrypt(nonce.try_into().map_err(|_| failed())?, payload)
                .map_err(|_| failed())
        }
        Algorithm::XChaCha20Poly1305 => {
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| failed())?
                .encrypt(nonce.try_into().map_err(|_| failed())?, payload)
                .map_err(|_| failed())
        }
        Algorithm::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(|_| failed())?
            .encrypt(nonce.try_into().map_err(|_| failed())?, payload)
            .map_err(|_| failed()),
        Algorithm::CbcHmacAead => {
            use aes::cipher::{BlockModeEncrypt as _, KeyIvInit as _};
            let (enc_key, mac_key) =
                key.split_at_checked(32).ok_or_else(failed)?;
            let mut res = cbc::Encryptor::<aes::Aes256>::new_from_slices(
                enc_key, nonce,
            )
            .map_err(|source| Error::CreateBlockMode { source })?
            .encrypt_padded_vec::<block_padding::Pkcs7>(msg);
            let mac = cbc_hmac_aead_mac(mac_key, nonce, aad, &res)?;
            res.extend(mac.finalize().into_bytes());
            Ok(res)
        }
    }
}

fn aead_decrypt(
    alg: Algorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>> {
    let failed = || Error::InvalidMac;
    if nonce.len() != alg.nonce_len() {
        return Err(invalid("wrong nonce length"));
    }
    let payload = Payload { msg, aad };
    match alg {
        Algorithm::XAes256Gcm => {
            xaes_256_gcm::Xaes256Gcm::new_from_slice(key)
                .map_err(|_| failed())?
                .decrypt(nonce.try_into().map_err(|_| failed())?, payload)
                .map_err(|_| failed())
        }
        Algorithm::XChaCha20Poly1305 => {
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| failed())?
                .decrypt(nonce.try_into().map_err(|_| failed())?, payload)
                .map_err(|_| failed())
        }
        Algorithm::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .map_err(|_| failed())?
            .decrypt(nonce.try_into().map_err(|_| failed())?, payload)
            .map_err(|_| failed()),
        Algorithm::CbcHmacAead => {
            use aes::cipher::{BlockModeDecrypt as _, KeyIvInit as _};
            let (enc_key, mac_key) =
                key.split_at_checked(32).ok_or_else(failed)?;
            let ciphertext_len =
                msg.len().checked_sub(32).ok_or_else(failed)?;
            let (ciphertext, mac) = msg.split_at(ciphertext_len);
            cbc_hmac_aead_mac(mac_key, nonce, aad, ciphertext)?
                .verify_slice(mac)
                .map_err(|_| failed())?;
            cbc::Decryptor::<aes::Aes256>::new_from_slices(enc_key, nonce)
                .map_err(|source| Error::CreateBlockMode { source })?
                .decrypt_padded_vec::<block_padding::Pkcs7>(ciphertext)
                .map_err(|source| Error::Decrypt { source })
        }
    }
}

fn cbc_hmac_aead_mac(
    mac_key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<hmac::Hmac<sha2::Sha256>> {
    let len = |data: &[u8]| {
        u64::try_from(data.len()).unwrap_or(u64::MAX).to_be_bytes()
    };
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(mac_key)
        .map_err(|source| Error::CreateHmac { source })?;
    mac.update(AEAD_CBC_HMAC_DOMAIN);
    mac.update(nonce);
    mac.update(&len(ciphertext));
    mac.update(ciphertext);
    mac.update(&len(aad));
    mac.update(aad);
    Ok(mac)
}

// The associated data of a COSE_Encrypt0 (RFC 9052, section 5.3).
fn encrypt0_aad(protected: &[u8]) -> Vec<u8> {
    encode(&Value::Array(vec![
        text("Encrypt0"),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
    ]))
}

pub fn encrypt0(
    keys: &crate::locked::Keys,
    content: Content,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let alg = keys.algorithm()?;
    let mut protected = Map::from([
        (Value::Integer(HEADER_ALG), Value::Integer(alg.id())),
        (Value::Integer(HEADER_CONTENT_TYPE), content.to_value()),
        (
            Value::Integer(HEADER_KEY_ID),
            Value::Bytes(keys.key_id()?.to_vec()),
        ),
    ]);
    if content == Content::Item {
        protected.insert(
            Value::Integer(HEADER_OBJECT_NAMESPACE),
            Value::Integer(OBJECT_DATA_ENVELOPE),
        );
        protected.insert(
            Value::Integer(HEADER_CONTENT_NAMESPACE),
            Value::Integer(CONTENT_VAULT_ITEM),
        );
    }
    let protected = encode(&Value::Map(protected));

    let mut plaintext = plaintext.to_vec();
    match content {
        Content::Text => {
            let len = TEXT_PAD_BLOCK * (1 + plaintext.len() / TEXT_PAD_BLOCK);
            pad(&mut plaintext, len);
        }
        Content::Item => pad(&mut plaintext, BLOB_PAD_MIN),
        _ => {}
    }

    let mut nonce = vec![0; alg.nonce_len()];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = aead_encrypt(
        alg,
        keys.key()?,
        &nonce,
        &encrypt0_aad(&protected),
        &plaintext,
    );
    plaintext.zeroize();

    Ok(encode(&Value::Array(vec![
        Value::Bytes(protected),
        Value::Map(Map::from([(
            Value::Integer(HEADER_IV),
            Value::Bytes(nonce),
        )])),
        Value::Bytes(ciphertext?),
    ])))
}

pub fn decrypt0(
    keys: &crate::locked::Keys,
    data: &[u8],
) -> Result<(Content, Vec<u8>)> {
    let [protected, unprotected, ciphertext] =
        object_parts(data, "COSE_Encrypt0")?;
    let protected = into_bytes(Some(protected), "protected header")?;
    let ciphertext = into_bytes(Some(ciphertext), "ciphertext")?;
    let header = protected_header(&protected)?;

    let alg = integer(&header, HEADER_ALG)
        .and_then(Algorithm::from_id)
        .ok_or_else(|| invalid("unsupported algorithm"))?;
    // Never let the message choose how a key is used.
    if alg != keys.algorithm()? {
        return Err(invalid("algorithm doesn't match the key"));
    }
    if header.get(&Value::Integer(HEADER_KEY_ID))
        != Some(&Value::Bytes(keys.key_id()?.to_vec()))
    {
        return Err(invalid("encrypted with another key"));
    }
    let content = header
        .get(&Value::Integer(HEADER_CONTENT_TYPE))
        .and_then(Content::from_value)
        .ok_or_else(|| invalid("unknown content type"))?;
    // Envelopes from before the namespaces existed don't have them.
    for (label, expected) in [
        (HEADER_OBJECT_NAMESPACE, OBJECT_DATA_ENVELOPE),
        (HEADER_CONTENT_NAMESPACE, CONTENT_VAULT_ITEM),
    ] {
        let value = header.get(&Value::Integer(label));
        if value.is_some_and(|value| {
            content != Content::Item || *value != Value::Integer(expected)
        }) {
            return Err(invalid("wrong namespace"));
        }
    }

    let nonce = into_bytes(
        into_map(unprotected)?.remove(&Value::Integer(HEADER_IV)),
        "nonce",
    )?;
    let mut plaintext = aead_decrypt(
        alg,
        keys.key()?,
        &nonce,
        &encrypt0_aad(&protected),
        &ciphertext,
    )?;
    if matches!(content, Content::Text | Content::Item) {
        unpad(&mut plaintext)?;
    }
    Ok((content, plaintext))
}

// The parts of an encoded symmetric COSE_Key, `key` as its position in the
// encoding: read by hand so that the key material is never copied out of the
// locked memory the encoding is in.
pub struct KeyParts {
    pub alg: Algorithm,
    pub id: KeyId,
    pub key: std::ops::Range<usize>,
}

pub fn parse_key(data: &[u8]) -> Option<KeyParts> {
    let mut reader = Reader { data, pos: 0 };
    let (major, entries) = reader.head()?;
    if major != 5 {
        return None;
    }
    let (mut kty, mut alg, mut id, mut key) = (None, None, None, None);
    for _ in 0..entries {
        match reader.int()? {
            1 => kty = Some(reader.int()?),
            2 => id = Some(data[reader.bytes()?].try_into().ok()?),
            3 => alg = Some(Algorithm::from_id(reader.int()?)?),
            -1 => key = Some(reader.bytes()?),
            _ => reader.skip(0)?,
        }
    }
    let (alg, key) = (alg?, key?);
    // 4: a symmetric key
    if kty != Some(4) || key.len() != alg.key_len() || reader.pos < data.len()
    {
        return None;
    }
    Some(KeyParts { alg, id: id?, key })
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, len: usize) -> Option<std::ops::Range<usize>> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let range = self.pos..end;
        self.pos = end;
        Some(range)
    }

    // An item's major type and argument; indefinite lengths aren't used.
    fn head(&mut self) -> Option<(u8, u64)> {
        let range = self.take(1)?;
        let byte = self.data[range.start];
        let (major, info) = (byte >> 5, byte & 0x1f);
        let len = match info {
            0..=23 => return Some((major, u64::from(info))),
            24..=27 => 1 << (info - 24),
            _ => return None,
        };
        let range = self.take(len)?;
        let arg = self.data[range]
            .iter()
            .fold(0, |arg, byte| arg << 8 | u64::from(*byte));
        Some((major, arg))
    }

    fn int(&mut self) -> Option<i128> {
        match self.head()? {
            (0, n) => Some(i128::from(n)),
            (1, n) => Some(-1 - i128::from(n)),
            _ => None,
        }
    }

    fn bytes(&mut self) -> Option<std::ops::Range<usize>> {
        match self.head()? {
            (2, len) => self.take(usize::try_from(len).ok()?),
            _ => None,
        }
    }

    fn skip(&mut self, depth: usize) -> Option<()> {
        if depth > 8 {
            return None;
        }
        match self.head()? {
            (0 | 1 | 7, _) => {}
            (2 | 3, len) => {
                self.take(usize::try_from(len).ok()?)?;
            }
            (4, len) => {
                for _ in 0..len {
                    self.skip(depth + 1)?;
                }
            }
            (5, len) => {
                for _ in 0..len {
                    self.skip(depth + 1)?;
                    self.skip(depth + 1)?;
                }
            }
            _ => return None,
        }
        Some(())
    }
}

// Encodes a symmetric key as a COSE_Key, padded like every key that isn't
// 64 bytes long is (`locked::Keys` strips it again): that's how it is told
// apart from a V1 key when a type 2 cipherstring wraps it.
pub fn encode_key(
    alg: Algorithm,
    id: &KeyId,
    key: &[u8],
    decrypt_only: bool,
) -> crate::locked::Vec {
    // Written by hand to keep the key out of unlocked memory.
    let mut res = crate::locked::Vec::new();
    res.extend([0xa5, 0x01, 0x04, 0x02, 0x50].into_iter());
    res.extend(id.iter().copied());
    res.extend(std::iter::once(0x03));
    res.extend(encode(&Value::Integer(alg.id())).into_iter());
    // key_ops: decrypt, encrypt, wrap and unwrap
    if decrypt_only {
        res.extend([0x04, 0x81, 0x04].into_iter());
    } else {
        res.extend([0x04, 0x84, 0x04, 0x03, 0x05, 0x06].into_iter());
    }
    // -1: the key, a byte string of one length byte
    res.extend([0x20, 0x58].into_iter());
    res.extend(std::iter::once(
        u8::try_from(key.len()).expect("keys are at most 64 bytes"),
    ));
    res.extend(key.iter().copied());
    pad_key(&mut res);
    res
}

pub fn pad_key(encoded: &mut crate::locked::Vec) {
    let padding = 65_usize.saturating_sub(encoded.data().len()).max(1);
    let byte = u8::try_from(padding).expect("padding is at most 65 bytes");
    encoded.extend(std::iter::repeat_n(byte, padding));
}

// A V1 key has no id of its own; it is derived from the key (RFC 9679).
pub fn legacy_key_id(key: &[u8]) -> KeyId {
    use sha2::Digest as _;
    let mut hash = sha2::Sha256::new();
    // {1: 4, -1: key}
    hash.update([0xa2, 0x01, 0x04, 0x20, 0x58]);
    hash.update([u8::try_from(key.len()).unwrap_or(u8::MAX)]);
    hash.update(key);
    let mut id = [0; KEY_ID_LEN];
    id.copy_from_slice(&hash.finalize()[..KEY_ID_LEN]);
    id
}

pub fn hex(id: &KeyId) -> String {
    use std::fmt::Write as _;
    id.iter().fold(String::new(), |mut res, byte| {
        let _ = write!(res, "{byte:02x}");
        res
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    PublicKey = 1,
    SecurityState = 2,
}

impl Namespace {
    fn id(self) -> i128 {
        match self {
            Self::PublicKey => 1,
            Self::SecurityState => 2,
        }
    }
}

// The associated data of a COSE_Sign1 (RFC 9052, section 4.4).
fn sign1_message(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    encode(&Value::Array(vec![
        text("Signature1"),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.to_vec()),
    ]))
}

// An account's signing key (ML-DSA-44), which vouches for its public key and
// its security state.
pub struct SigningKey {
    id: KeyId,
    seed: zeroize::Zeroizing<[u8; 32]>,
    key: Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>,
}

impl SigningKey {
    pub fn generate() -> Self {
        Self::new(random(), zeroize::Zeroizing::new(random()))
    }

    fn new(id: KeyId, seed: zeroize::Zeroizing<[u8; 32]>) -> Self {
        let mut expanded_from =
            zeroize::Zeroizing::new(ml_dsa::B32::default());
        expanded_from.copy_from_slice(seed.as_slice());
        let key =
            Box::new(ml_dsa::ExpandedSigningKey::from_seed(&expanded_from));
        Self { id, seed, key }
    }

    pub fn from_cose(encoded: &[u8]) -> Result<Self> {
        let mut map = into_map(decode(encoded)?)?;
        if integer(&map, 1) != Some(KEY_TYPE_AKP)
            || integer(&map, 3) != Some(ALG_ML_DSA_44)
        {
            return Err(invalid("unsupported signing key"));
        }
        let id = into_bytes(map.remove(&Value::Integer(2)), "key id")?
            .try_into()
            .map_err(|_| invalid("bad key id"))?;
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        let mut bytes =
            into_bytes(map.remove(&Value::Integer(-2)), "signing key")?;
        if bytes.len() != seed.len() {
            bytes.zeroize();
            return Err(invalid("bad signing key"));
        }
        seed.copy_from_slice(&bytes);
        bytes.zeroize();
        Ok(Self::new(id, seed))
    }

    fn key_map(&self, operation: i128) -> Map {
        Map::from([
            (Value::Integer(1), Value::Integer(KEY_TYPE_AKP)),
            (Value::Integer(2), Value::Bytes(self.id.to_vec())),
            (Value::Integer(3), Value::Integer(ALG_ML_DSA_44)),
            (
                Value::Integer(4),
                Value::Array(vec![Value::Integer(operation)]),
            ),
            (
                Value::Integer(-1),
                Value::Bytes(self.key.verifying_key().encode().to_vec()),
            ),
        ])
    }

    pub fn to_cose(&self) -> Vec<u8> {
        let mut map = self.key_map(1);
        map.insert(Value::Integer(-2), Value::Bytes(self.seed.to_vec()));
        encode(&Value::Map(map))
    }

    pub fn verifying_key_to_cose(&self) -> Vec<u8> {
        encode(&Value::Map(self.key_map(2)))
    }

    fn sign(&self, namespace: Namespace, payload: &Value) -> Result<Vec<u8>> {
        let protected = encode(&Value::Map(Map::from([
            (Value::Integer(HEADER_ALG), Value::Integer(ALG_ML_DSA_44)),
            (
                Value::Integer(HEADER_CONTENT_TYPE),
                Content::Cbor.to_value(),
            ),
            (
                Value::Integer(HEADER_KEY_ID),
                Value::Bytes(self.id.to_vec()),
            ),
            (
                Value::Integer(HEADER_SIGNING_NAMESPACE),
                Value::Integer(namespace.id()),
            ),
        ])));
        let payload = encode(payload);
        let signature = self
            .key
            .sign_randomized(
                &sign1_message(&protected, &payload),
                &[],
                &mut rand::rng(),
            )
            .map_err(|_| invalid("signing failed"))?
            .encode()
            .to_vec();
        Ok(encode(&Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(Map::new()),
            Value::Bytes(payload),
            Value::Bytes(signature),
        ])))
    }

    fn verify(&self, namespace: Namespace, data: &[u8]) -> Result<Map> {
        let [protected, _, payload, signature] =
            object_parts(data, "COSE_Sign1")?;
        let protected = into_bytes(Some(protected), "protected header")?;
        let payload = into_bytes(Some(payload), "payload")?;
        let signature = into_bytes(Some(signature), "signature")?;
        let header = protected_header(&protected)?;
        if integer(&header, HEADER_ALG) != Some(ALG_ML_DSA_44)
            || integer(&header, HEADER_SIGNING_NAMESPACE)
                != Some(namespace.id())
        {
            return Err(invalid("not the expected kind of signature"));
        }
        let signature = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(
            signature.as_slice(),
        )
        .map_err(|_| Error::InvalidMac)?;
        if !self.key.verifying_key().verify_with_context(
            &sign1_message(&protected, &payload),
            &[],
            &signature,
        ) {
            return Err(Error::InvalidMac);
        }
        into_map(decode(&payload)?)
    }

    // The account's RSA public key (DER), signed.
    pub fn sign_public_key(&self, der: &[u8]) -> Result<Vec<u8>> {
        self.sign(
            Namespace::PublicKey,
            &Value::Map(Map::from([
                // RSA-OAEP with SHA-1
                (text("algorithm"), Value::Integer(0)),
                // SubjectPublicKeyInfo
                (text("contentFormat"), Value::Integer(0)),
                (text("publicKey"), Value::Bytes(der.to_vec())),
            ])),
        )
    }

    pub fn sign_security_state(&self, version: u32) -> Result<Vec<u8>> {
        self.sign(
            Namespace::SecurityState,
            &Value::Map(Map::from([(
                text("version"),
                Value::Integer(version.into()),
            )])),
        )
    }

    // The version in a signed security state: the formats an account may
    // use, see `blob::SECURITY_VERSION`.
    pub fn verify_security_state(&self, signed: &[u8]) -> Result<u32> {
        match self
            .verify(Namespace::SecurityState, signed)?
            .get(&text("version"))
        {
            Some(Value::Integer(version)) => u32::try_from(*version)
                .map_err(|_| invalid("bad security version")),
            _ => Err(invalid("no security version")),
        }
    }

    pub fn verify_public_key(&self, signed: &[u8]) -> Result<Vec<u8>> {
        into_bytes(
            self.verify(Namespace::PublicKey, signed)?
                .remove(&text("publicKey")),
            "public key",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locked::Keys;

    #[test]
    fn encrypt0_round_trips_and_detects_changes() {
        let key = Keys::generate_v2();
        for (content, plaintext) in [
            (Content::Text, &b"secret"[..]),
            (Content::Text, &b""[..]),
            (Content::Bytes, &[0, 1, 2, 255][..]),
        ] {
            let data = encrypt0(&key, content, plaintext).unwrap();
            assert_eq!(
                decrypt0(&key, &data).unwrap(),
                (content, plaintext.to_vec())
            );
            // No bit of it may be changed.
            for i in 0..data.len() {
                let mut data = data.clone();
                data[i] ^= 1;
                assert!(decrypt0(&key, &data).is_err(), "byte {i}");
            }
            assert!(decrypt0(&Keys::generate_v2(), &data).is_err());
        }
    }

    #[test]
    fn text_length_is_hidden() {
        let key = Keys::generate_v2();
        let len =
            |text: &[u8]| encrypt0(&key, Content::Text, text).unwrap().len();
        assert_eq!(len(b"a"), len(b"a longer secret"));
    }

    #[test]
    fn signatures_only_verify_for_their_key_and_purpose() {
        let key = SigningKey::generate();
        let state = key.sign_security_state(2).unwrap();
        assert_eq!(key.verify_security_state(&state).unwrap(), 2);
        assert!(key.verify_public_key(&state).is_err());
        assert!(SigningKey::generate()
            .verify_security_state(&state)
            .is_err());

        let public_key = key.sign_public_key(b"der").unwrap();
        assert_eq!(key.verify_public_key(&public_key).unwrap(), b"der");
        assert!(key.verify_security_state(&public_key).is_err());

        let same = SigningKey::from_cose(&key.to_cose()).unwrap();
        assert_eq!(same.verify_security_state(&state).unwrap(), 2);
    }
}
