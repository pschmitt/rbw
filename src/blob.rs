// The items of V2 accounts: instead of encrypting each field on its own, the
// clients seal everything in an item into one encrypted blob, the item's
// `data`. The rest of rbw keeps working with individually encrypted fields:
// `expand` turns a blob into those (encrypted with the item's own key) when
// it is synced, `seal` turns them into a blob again when they are written.
// Both work on the JSON the server speaks. The format is bitwarden/
// sdk-internal's (`bitwarden-vault`, `cipher/blob`).

use crate::prelude::*;

use crate::cipherstring::CipherString;
use crate::cose::Content;
use crate::locked::Keys;
use serde_json::{json, Map, Value};
use zeroize::Zeroize as _;

// Items are blobs from this security version of an account on.
pub const SECURITY_VERSION: u32 = 2;

const FORMAT_VERSION: u64 = 1;
const CONTENT_VERSION: &str = "1";

// What the servers accept at most.
const MAX_LEN: usize = 500_000;

// Strings that are never encrypted.
const PLAIN: &[&str] =
    &["passwordRevisionDate", "creationDate", "lastUsedDate"];

const LOGIN: &[&str] = &[
    "username",
    "password",
    "passwordRevisionDate",
    "totp",
    "autofillOnPageLoad",
];
const FIDO2: &[&str] = &[
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "userHandle",
    "userName",
    "rpName",
    "userDisplayName",
    "creationDate",
];
const FIDO2_REQUIRED: &[&str] = &[
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "creationDate",
];

struct ItemType {
    number: u64,
    // Both the property of the item it's in and its tag in the blob
    name: &'static str,
    fields: &'static [&'static str],
}

const ITEM_TYPES: &[ItemType] = &[
    ItemType {
        number: 1,
        name: "login",
        fields: LOGIN,
    },
    ItemType {
        number: 2,
        name: "secureNote",
        fields: &[],
    },
    ItemType {
        number: 3,
        name: "card",
        fields: &[
            "cardholderName",
            "expMonth",
            "expYear",
            "code",
            "brand",
            "number",
        ],
    },
    ItemType {
        number: 4,
        name: "identity",
        fields: &[
            "title",
            "firstName",
            "middleName",
            "lastName",
            "address1",
            "address2",
            "address3",
            "city",
            "state",
            "postalCode",
            "country",
            "company",
            "email",
            "phone",
            "ssn",
            "username",
            "passportNumber",
            "licenseNumber",
        ],
    },
    ItemType {
        number: 5,
        name: "sshKey",
        fields: &["privateKey", "publicKey", "fingerprint"],
    },
    ItemType {
        number: 6,
        name: "bankAccount",
        fields: &[
            "bankName",
            "nameOnAccount",
            "accountType",
            "accountNumber",
            "routingNumber",
            "branchNumber",
            "pin",
            "swiftCode",
            "iban",
            "bankContactPhone",
        ],
    },
    ItemType {
        number: 7,
        name: "driversLicense",
        fields: &[
            "firstName",
            "middleName",
            "lastName",
            "dateOfBirth",
            "licenseNumber",
            "issuingCountry",
            "issuingState",
            "issueDate",
            "expirationDate",
            "issuingAuthority",
            "licenseClass",
        ],
    },
    ItemType {
        number: 8,
        name: "passport",
        fields: &[
            "surname",
            "givenName",
            "dateOfBirth",
            "sex",
            "birthPlace",
            "nationality",
            "issuingCountry",
            "passportNumber",
            "passportType",
            "nationalIdentificationNumber",
            "issuingAuthority",
            "issueDate",
            "expirationDate",
        ],
    },
];

#[derive(serde::Serialize, serde::Deserialize)]
struct Sealed {
    format_version: u64,
    wrapped_cek: String,
    envelope: String,
}

// The decrypted content of a blob, wiped when it's no longer needed.
struct Plain(Value);

impl Drop for Plain {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidItem {
        reason: reason.into(),
    }
}

pub fn is_blob(data: &str) -> bool {
    serde_json::from_str::<Value>(data)
        .is_ok_and(|data| data.get("format_version").is_some())
}

// The key an item's data is encrypted with: its own, or its owner's.
fn item_key(key: Option<&str>, owner: &Keys) -> Result<Keys> {
    key.map_or_else(
        || Ok(owner.clone()),
        |key| CipherString::new(key)?.unwrap_key(owner),
    )
}

fn open(data: &str, item_key: &Keys) -> Result<Plain> {
    let sealed: Sealed =
        serde_json::from_str(data).map_err(|e| invalid(e.to_string()))?;
    if sealed.format_version != FORMAT_VERSION {
        return Err(invalid(format!(
            "unknown format version {}",
            sealed.format_version
        )));
    }
    let cek = CipherString::new(&sealed.wrapped_cek)?.unwrap_key(item_key)?;
    let envelope = crate::base64::decode(&sealed.envelope)
        .map_err(|source| Error::InvalidBase64 { source })?;
    let (content, mut plaintext) = crate::cose::decrypt0(&cek, &envelope)?;
    let decoded = serde_cbor::from_slice::<Value>(&plaintext);
    plaintext.zeroize();
    if content != Content::Item {
        return Err(invalid("not an item"));
    }
    let mut decoded = Plain(decoded.map_err(|e| invalid(e.to_string()))?);
    if decoded.0["version"] != CONTENT_VERSION {
        return Err(invalid("unknown content version"));
    }
    Ok(Plain(decoded.0["content"].take()))
}

/// The fields a blob replaces, as they'd be in the item without it:
/// `name`, `notes`, `fields`, `passwordHistory` and the type's own object,
/// encrypted with the item's key, plus the `type` number.
pub fn expand(data: &str, key: Option<&str>, owner: &Keys) -> Result<Value> {
    let item_key = item_key(key, owner)?;
    let mut plain = open(data, &item_key)?;
    let content = &mut plain.0;

    let ty = ITEM_TYPES
        .iter()
        .find(|ty| content["typeData"]["type"] == ty.name)
        .ok_or_else(|| invalid("unknown item type"))?;
    let mut type_data = content["typeData"].take();
    if let Some(map) = type_data.as_object_mut() {
        map.remove("type");
        match ty.name {
            "sshKey" => {
                if let Some(fingerprint) = map.remove("fingerprint") {
                    map.insert("keyFingerprint".to_string(), fingerprint);
                }
            }
            "secureNote" => {
                let note_type =
                    map.remove("secureNoteType").unwrap_or_else(|| json!(0));
                map.insert("type".to_string(), note_type);
            }
            "login" => {
                for credential in map
                    .get_mut("fido2Credentials")
                    .and_then(Value::as_array_mut)
                    .into_iter()
                    .flatten()
                {
                    for field in ["counter", "discoverable"] {
                        let value = &mut credential[field];
                        if !value.is_null() {
                            *value = Value::String(value.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // A password in the history that is empty here is missing elsewhere.
    for entry in content["passwordHistory"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        if entry["password"] == "" {
            entry["password"] = Value::Null;
        }
    }

    let mut item = Plain(json!({
        "type": ty.number,
        "name": content["name"].take(),
        "notes": content["notes"].take(),
        "fields": content["fields"].take(),
        "passwordHistory": content["passwordHistory"].take(),
    }));
    item.0[ty.name] = type_data;
    encrypt_strings(&mut item.0, &item_key)?;
    Ok(item.0.take())
}

fn encrypt_strings(value: &mut Value, keys: &Keys) -> Result<()> {
    match value {
        Value::String(s) => {
            let encrypted = CipherString::encrypt_content(
                keys,
                Content::Text,
                s.as_bytes(),
            )?
            .to_string();
            s.zeroize();
            *s = encrypted;
        }
        Value::Array(values) => {
            for value in values {
                encrypt_strings(value, keys)?;
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                if !PLAIN.contains(&key.as_str()) {
                    encrypt_strings(value, keys)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// A property of what is sent to or comes from a server, which use
// different spellings.
fn property<'a>(value: &'a Value, name: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    let Some(map) = value.as_object() else {
        return &NULL;
    };
    let mut pascal = name.to_string();
    pascal[..1].make_ascii_uppercase();
    map.get(name)
        .or_else(|| map.get(&pascal))
        .or_else(|| (name == "ssn").then(|| map.get("SSN")).flatten())
        .unwrap_or(&NULL)
}

fn elements(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

// Decrypts one property. Anything but a string is copied as it is.
fn decrypt(value: &Value, name: &str, keys: &Keys) -> Result<Value> {
    let value = property(value, name);
    let Some(s) = value.as_str().filter(|_| !PLAIN.contains(&name)) else {
        return Ok(value.clone());
    };
    if s.is_empty() {
        return Ok(Value::Null);
    }
    String::from_utf8(CipherString::new(s)?.decrypt_symmetric(keys, None)?)
        .map(Value::String)
        .map_err(|_| invalid(format!("{name} isn't text")))
}

fn decrypt_all(
    value: &Value,
    names: &[&str],
    keys: &Keys,
) -> Result<Map<String, Value>> {
    names
        .iter()
        .map(|name| Ok(((*name).to_string(), decrypt(value, name, keys)?)))
        .collect()
}

fn is_date(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|date| crate::timefmt::parse_rfc3339(date).is_ok())
}

// What goes into the blob of an item whose fields are encrypted with `keys`.
// `None` if it can't be represented there; such an item keeps its fields.
fn content(
    item: &Value,
    ty: &ItemType,
    keys: &Keys,
) -> Result<Option<Plain>> {
    let data = property(item, ty.name);
    if data.is_null() {
        return Ok(None);
    }
    // Wrapped right away, for everything decrypted to be wiped on errors.
    let mut type_data = Plain(json!({ "type": ty.name }));
    for name in ty.fields {
        // The one property that is called differently
        let theirs = if *name == "fingerprint" {
            if property(data, "keyFingerprint").is_null() {
                "fingerprint"
            } else {
                "keyFingerprint"
            }
        } else {
            name
        };
        type_data.0[*name] = decrypt(data, theirs, keys)?;
        if ty.name == "sshKey" && type_data.0[*name].is_null() {
            return Ok(None);
        }
    }
    if ty.name == "secureNote" {
        type_data.0["secureNoteType"] = json!(0);
    }
    if ty.name == "login" {
        let revised = &mut type_data.0["passwordRevisionDate"];
        if !is_date(revised) {
            *revised = Value::Null;
        }
        // The checksums of the addresses protected them from being swapped,
        // which can't happen in a blob.
        type_data.0["uris"] = elements(property(data, "uris"))
            .map(|uri| {
                Ok(json!({
                    "uri": decrypt(uri, "uri", keys)?,
                    "match": property(uri, "match"),
                }))
            })
            .collect::<Result<_>>()?;
        let mut credentials = Plain(json!([]));
        for credential in elements(property(data, "fido2Credentials")) {
            let mut plain =
                Plain(decrypt_all(credential, FIDO2, keys)?.into());
            if FIDO2_REQUIRED.iter().any(|name| plain.0[*name].is_null())
                || !is_date(&plain.0["creationDate"])
            {
                return Ok(None);
            }
            plain.0["counter"] = decrypt(credential, "counter", keys)?
                .as_str()
                .and_then(|counter| counter.parse::<u64>().ok())
                .unwrap_or_default()
                .into();
            plain.0["discoverable"] =
                (decrypt(credential, "discoverable", keys)? == "true").into();
            if let Some(credentials) = credentials.0.as_array_mut() {
                credentials.push(plain.0.take());
            }
        }
        type_data.0["fido2Credentials"] = credentials.0.take();
    }

    let mut res = Plain(json!({ "fields": [], "passwordHistory": [] }));
    res.0["name"] = decrypt(item, "name", keys)?;
    if res.0["name"].is_null() {
        return Ok(None);
    }
    res.0["notes"] = decrypt(item, "notes", keys)?;
    res.0["typeData"] = type_data.0.take();
    for field in elements(property(item, "fields")) {
        let mut plain = decrypt_all(field, &["name", "value"], keys)?;
        plain.insert(
            "type".to_string(),
            property(field, "type").as_u64().unwrap_or_default().into(),
        );
        plain.insert(
            "linkedId".to_string(),
            property(field, "linkedId").clone(),
        );
        if let Some(fields) = res.0["fields"].as_array_mut() {
            fields.push(plain.into());
        }
    }
    for entry in elements(property(item, "passwordHistory")) {
        let mut plain =
            decrypt_all(entry, &["password", "lastUsedDate"], keys)?;
        if !is_date(&plain["lastUsedDate"]) {
            return Ok(None);
        }
        if plain["password"].is_null() {
            plain.insert("password".to_string(), json!(""));
        }
        if let Some(history) = res.0["passwordHistory"].as_array_mut() {
            history.push(plain.into());
        }
    }
    Ok(Some(res))
}

// Keeps what a blob has that rbw doesn't know (yet) through an edit.
fn carry_over(old: &mut Value, new: &mut Value) {
    fn missing(old: &mut Value, new: &mut Value) {
        let (Some(old), Some(new)) =
            (old.as_object_mut(), new.as_object_mut())
        else {
            return;
        };
        for (key, value) in old {
            if !new.contains_key(key) {
                new.insert(key.clone(), value.take());
            }
        }
    }
    if old["typeData"]["type"] == new["typeData"]["type"] {
        missing(&mut old["typeData"], &mut new["typeData"]);
    }
    missing(old, new);
}

fn seal_content(content: Plain, item_key: &Keys) -> Result<String> {
    let mut content = content;
    let mut key = crate::locked::Vec::new();
    key.extend(std::iter::repeat_n(0, 32));
    rand::Rng::fill_bytes(&mut rand::rng(), key.data_mut());
    let cek = Keys::new(crate::cose::encode_key(
        crate::cose::Algorithm::Aes256Gcm,
        &crate::cose::random(),
        key.data(),
        true,
    ));

    let content = Plain(json!({
        "version": CONTENT_VERSION,
        "content": content.0.take(),
    }));
    let mut encoded =
        serde_cbor::to_vec(&content.0).map_err(|e| invalid(e.to_string()))?;
    let envelope = crate::cose::encrypt0(&cek, Content::Item, &encoded);
    encoded.zeroize();
    serde_json::to_string(&Sealed {
        format_version: FORMAT_VERSION,
        wrapped_cek: CipherString::wrap_key(item_key, &cek)?.to_string(),
        envelope: crate::base64::encode(envelope?),
    })
    .map_err(|e| invalid(e.to_string()))
}

/// Replaces the fields of `item` with a blob.
///
/// An item without a key of its own gets one, which its attachments' names
/// and keys are then encrypted with, too. `old` is the item's current blob and `reads` the key of its
/// owner that `item` is encrypted with, `writes` the one to encrypt it with;
/// they only differ while that key is being replaced. Returns whether it was
/// possible; otherwise the item is unchanged.
pub fn seal(
    item: &mut Value,
    old: Option<&str>,
    reads: &Keys,
    writes: &Keys,
) -> Result<bool> {
    let number = property(item, "type").as_u64();
    let Some(ty) = ITEM_TYPES.iter().find(|ty| Some(ty.number) == number)
    else {
        return Ok(false);
    };
    let old_key = property(item, "key").as_str().map(str::to_string);
    let fields_key = item_key(old_key.as_deref(), reads)?;
    let item_key = if old_key.is_some() {
        fields_key.clone()
    } else {
        crate::cipherstring::generate_attachment_keys()
    };

    let Some(mut content) = content(item, ty, &fields_key)? else {
        return Ok(false);
    };
    if let Some(mut old) = old.and_then(|old| open(old, &fields_key).ok()) {
        carry_over(&mut old.0, &mut content.0);
    }
    let data = seal_content(content, &item_key)?;
    if data.len() > MAX_LEN {
        return Ok(false);
    }

    let mut attachments = property(item, "attachments").clone();
    if old_key.is_none() {
        for attachment in attachments.as_array_mut().into_iter().flatten() {
            for name in ["fileName", "key"] {
                if let Some(s) = attachment[name].as_str() {
                    attachment[name] = CipherString::new(s)?
                        .reencrypt_symmetric(&fields_key, &item_key)?
                        .to_string()
                        .into();
                }
            }
        }
    }

    let key = CipherString::wrap_key(writes, &item_key)?.to_string();
    if let Some(map) = item.as_object_mut() {
        map.remove("Key");
        for name in ["name", "notes", "fields", "passwordHistory"]
            .into_iter()
            .chain(ITEM_TYPES.iter().map(|ty| ty.name))
        {
            map.insert(name.to_string(), Value::Null);
        }
        if !attachments.is_null() {
            map.insert("attachments".to_string(), attachments);
        }
        map.insert("key".to_string(), key.into());
        map.insert("data".to_string(), data.into());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(keys: &Keys, s: &str) -> String {
        CipherString::encrypt_symmetric(keys, s.as_bytes())
            .unwrap()
            .to_string()
    }

    fn dec(keys: &Keys, s: &Value) -> String {
        String::from_utf8(
            CipherString::new(s.as_str().unwrap())
                .unwrap()
                .decrypt_symmetric(keys, None)
                .unwrap(),
        )
        .unwrap()
    }

    fn login(keys: &Keys) -> Value {
        json!({
            "type": 1,
            "name": enc(keys, "name"),
            "notes": null,
            "login": {
                "Username": enc(keys, "user"),
                "Password": enc(keys, "pass"),
                "Totp": null,
                "PasswordRevisionDate": "2026-12-01T00:00:00Z",
                "Uris": [{"Uri": enc(keys, "https://x"), "Match": 3}],
                "Fido2Credentials": [{
                    "CredentialId": enc(keys, "cred"),
                    "KeyType": enc(keys, "public-key"),
                    "KeyAlgorithm": enc(keys, "ECDSA"),
                    "KeyCurve": enc(keys, "P-256"),
                    "KeyValue": enc(keys, "value"),
                    "RpId": enc(keys, "x"),
                    "Counter": enc(keys, "7"),
                    "Discoverable": enc(keys, "true"),
                    "CreationDate": "2026-12-01T00:00:00Z",
                }],
            },
            "fields": [
                {"Type": 1, "Name": enc(keys, "f"), "Value": enc(keys, "v"), "LinkedId": null},
                {"Type": 3, "Name": enc(keys, "l"), "Value": null, "LinkedId": 100},
            ],
            "passwordHistory": [
                {"LastUsedDate": "2026-11-01T00:00:00Z", "Password": enc(keys, "old")},
                {"LastUsedDate": "2026-10-01T00:00:00Z", "Password": null},
            ],
        })
    }

    #[test]
    fn login_survives_a_round_trip() {
        let user = Keys::generate_v2();
        let mut item = login(&user);
        assert!(seal(&mut item, None, &user, &user).unwrap());
        assert!(item["name"].is_null());
        assert!(item["login"].is_null());
        let data = item["data"].as_str().unwrap();
        assert!(is_blob(data));

        let key = item["key"].as_str();
        let item_key = item_key(key, &user).unwrap();
        assert!(!item_key.is_v2());
        let opened = expand(data, key, &user).unwrap();
        assert_eq!(opened["type"], 1);
        assert_eq!(dec(&item_key, &opened["name"]), "name");
        assert!(opened["notes"].is_null());
        let login = &opened["login"];
        assert_eq!(dec(&item_key, &login["username"]), "user");
        assert_eq!(login["passwordRevisionDate"], "2026-12-01T00:00:00Z");
        assert_eq!(dec(&item_key, &login["uris"][0]["uri"]), "https://x");
        assert_eq!(login["uris"][0]["match"], 3);
        let passkey = &login["fido2Credentials"][0];
        assert_eq!(dec(&item_key, &passkey["counter"]), "7");
        assert_eq!(dec(&item_key, &passkey["discoverable"]), "true");
        assert_eq!(passkey["creationDate"], "2026-12-01T00:00:00Z");
        assert_eq!(opened["fields"][1]["linkedId"], 100);
        assert_eq!(opened["fields"][0]["type"], 1);
        let history = &opened["passwordHistory"];
        assert_eq!(dec(&item_key, &history[0]["password"]), "old");
        assert!(history[1]["password"].is_null());
    }

    #[test]
    fn unknown_content_survives_an_edit() {
        let user = Keys::generate_v2();
        let mut item = login(&user);
        seal(&mut item, None, &user, &user).unwrap();
        let key = item["key"].as_str().unwrap().to_string();
        let own_key = item_key(Some(&key), &user).unwrap();
        let mut plain =
            open(item["data"].as_str().unwrap(), &own_key).unwrap();
        plain.0["typeData"]["httpAuthenticationEnabled"] = true.into();
        plain.0["future"] = "x".into();
        let old = seal_content(plain, &own_key).unwrap();

        let mut edited = login(&own_key);
        edited["Key"] = key.into();
        edited["fields"] = json!([]);
        assert!(seal(&mut edited, Some(&old), &user, &user).unwrap());
        assert!(edited.get("Key").is_none());
        let plain = open(edited["data"].as_str().unwrap(), &own_key).unwrap();
        assert_eq!(plain.0["typeData"]["httpAuthenticationEnabled"], true);
        assert_eq!(plain.0["future"], "x");
        assert_eq!(plain.0["fields"], json!([]));
    }

    #[test]
    fn rekeys_attachments_of_items_without_a_key() {
        let (old, new) = (
            crate::cipherstring::generate_attachment_keys(),
            Keys::generate_v2(),
        );
        let attachment = crate::cipherstring::generate_attachment_keys();
        let mut item = login(&old);
        item["attachments"] = json!([{
            "id": "a",
            "fileName": enc(&old, "f.txt"),
            "key": CipherString::wrap_key(&old, &attachment).unwrap().to_string(),
        }]);
        assert!(seal(&mut item, None, &old, &new).unwrap());
        let own_key = item_key(item["key"].as_str(), &new).unwrap();
        let sealed = &item["attachments"][0];
        assert_eq!(dec(&own_key, &sealed["fileName"]), "f.txt");
        assert_eq!(
            CipherString::new(sealed["key"].as_str().unwrap())
                .unwrap()
                .unwrap_key(&own_key)
                .unwrap()
                .as_bytes(),
            attachment.as_bytes()
        );
    }

    #[test]
    fn leaves_items_alone_that_do_not_fit() {
        let user = Keys::generate_v2();
        let mut item = json!({
            "type": 5,
            "name": enc(&user, "key"),
            "sshKey": {"privateKey": enc(&user, "k"), "publicKey": null, "keyFingerprint": null},
        });
        let before = item.clone();
        assert!(!seal(&mut item, None, &user, &user).unwrap());
        assert_eq!(item, before);

        let mut unknown = json!({"type": 99, "name": enc(&user, "x")});
        assert!(!seal(&mut unknown, None, &user, &user).unwrap());
    }

    #[test]
    fn documents_have_the_fields_of_their_blobs() {
        for kind in crate::document::Kind::ALL {
            let blob = ITEM_TYPES
                .iter()
                .find(|ty| ty.number == u64::from(kind.number()))
                .unwrap();
            assert_eq!(blob.name, kind.wire());
            let mut blob = blob.fields.to_vec();
            let mut table: Vec<_> =
                kind.fields().iter().map(|field| field.wire).collect();
            blob.sort_unstable();
            table.sort_unstable();
            assert_eq!(blob, table);
        }
    }
}
