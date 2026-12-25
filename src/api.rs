// serde_repr generates some as conversions that we can't seem to silence from
// here, unfortunately
#![allow(clippy::as_conversions)]

use crate::prelude::*;

use rand::distr::SampleString as _;
use sha2::Digest as _;
use tokio::io::AsyncReadExt as _;

use crate::json::{
    DeserializeJsonWithPath as _, DeserializeJsonWithPathAsync as _,
};

mod types;
pub use types::{
    CipherRepromptType, KdfType, TwoFactorProviderType, UriMatchType,
};

#[derive(serde::Serialize, Debug)]
struct PreloginReq {
    email: String,
}

#[derive(serde::Deserialize, Debug)]
struct PreloginRes {
    #[serde(rename = "Kdf", alias = "kdf")]
    kdf: KdfType,
    #[serde(rename = "KdfIterations", alias = "kdfIterations")]
    kdf_iterations: u32,
    #[serde(rename = "KdfMemory", alias = "kdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism", alias = "kdfParallelism")]
    kdf_parallelism: Option<u32>,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenReq {
    grant_type: String,
    scope: String,
    client_id: String,
    #[serde(rename = "deviceType")]
    device_type: u32,
    #[serde(rename = "deviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    #[serde(rename = "devicePushToken")]
    device_push_token: String,
    #[serde(rename = "twoFactorToken")]
    two_factor_token: Option<String>,
    #[serde(rename = "twoFactorProvider")]
    two_factor_provider: Option<u32>,
    #[serde(flatten)]
    auth: ConnectTokenAuth,
}

#[derive(serde::Serialize, Debug)]
#[serde(untagged)]
enum ConnectTokenAuth {
    Password(ConnectTokenPassword),
    AuthCode(ConnectTokenAuthCode),
    ClientCredentials(ConnectTokenClientCredentials),
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenPassword {
    username: String,
    password: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenAuthCode {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenClientCredentials {
    username: String,
    client_secret: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectTokenRes {
    access_token: String,
    refresh_token: String,
    #[serde(rename = "Key", alias = "key", default)]
    key: Option<String>,
    #[serde(
        rename = "UserDecryptionOptions",
        alias = "userDecryptionOptions",
        default
    )]
    user_decryption_options: serde_json::Value,
}

impl ConnectTokenRes {
    fn protected_key(&mut self) -> Result<String> {
        if let Some(key) = self.key.take() {
            return Ok(key);
        }
        let options = &self.user_decryption_options;
        [
            ("MasterPasswordUnlock", "MasterKeyEncryptedUserKey"),
            ("masterPasswordUnlock", "masterKeyEncryptedUserKey"),
        ]
        .into_iter()
        .find_map(|(unlock, key)| options[unlock][key].as_str())
        .map(str::to_string)
        .ok_or_else(|| Error::MissingAccountKey {
            what: "user key".to_string(),
        })
    }
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorRes {
    error: String,
    error_description: Option<String>,
    #[serde(rename = "ErrorModel", alias = "errorModel")]
    error_model: Option<ConnectErrorResErrorModel>,
    #[serde(rename = "TwoFactorProviders", alias = "twoFactorProviders")]
    two_factor_providers: Option<Vec<TwoFactorProviderType>>,
    #[serde(rename = "TwoFactorProviders2", alias = "twoFactorProviders2")]
    two_factor_providers2:
        Option<std::collections::HashMap<String, serde_json::Value>>,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: Option<String>,
}

impl ConnectErrorRes {
    fn provider_types(&self) -> Option<Vec<TwoFactorProviderType>> {
        if let Some(providers) = &self.two_factor_providers {
            return Some(providers.clone());
        }
        let metadata = self.two_factor_providers2.as_ref()?;
        let mut providers: Vec<_> = metadata
            .keys()
            .filter_map(|provider| provider.parse().ok())
            .collect();
        providers.sort_by_key(|provider| *provider as u32);
        Some(providers)
    }
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorResErrorModel {
    #[serde(rename = "Message", alias = "message")]
    message: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectRefreshTokenReq {
    grant_type: String,
    client_id: String,
    refresh_token: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectRefreshTokenRes {
    access_token: String,
    // Bitwarden's own identity server returns long-lived refresh tokens and
    // does not rotate them, so this is absent there. A Vaultwarden backed by an
    // external identity provider relays a rotating token, and the previous one
    // is consumed by the exchange -- reusing it fails every subsequent refresh.
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(serde::Serialize, Debug)]
struct SendEmailLoginReq {
    email: String,
    #[serde(rename = "DeviceIdentifier", alias = "deviceIdentifier")]
    device_identifier: String,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: String,
}

#[derive(serde::Deserialize, Debug)]
struct SyncRes {
    #[serde(rename = "Ciphers", alias = "ciphers")]
    ciphers: Vec<SyncResCipher>,
    #[serde(rename = "Profile", alias = "profile")]
    profile: SyncResProfile,
    #[serde(rename = "Folders", alias = "folders")]
    folders: Vec<SyncResFolder>,
    #[serde(rename = "Collections", alias = "collections", default)]
    collections: Vec<SyncResCollection>,
    #[serde(rename = "UserDecryption", alias = "userDecryption", default)]
    user_decryption: serde_json::Value,
}

/// What a sync brings.
#[derive(Debug)]
pub struct Synced {
    pub protected_key: String,
    pub protected_private_key: String,
    pub protected_org_keys: std::collections::HashMap<String, String>,
    pub protected_signing_key: Option<String>,
    pub security_state: Option<String>,
    pub upgrade_token: Option<UpgradeToken>,
    pub entries: Vec<crate::db::Entry>,
    pub collections: Vec<crate::db::Collection>,
    pub organizations: Vec<crate::db::Organization>,
}

/// Left behind by an account's upgrade to V2 encryption: its old user key
/// encrypted with the new one, and the other way around, so that sessions
/// that only have the old one can go on.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeToken {
    pub wrapped_user_key1: String,
    pub wrapped_user_key2: String,
}

#[derive(serde::Deserialize, Debug, Clone)]
struct SyncResCollection {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "OrganizationId", alias = "organizationId")]
    organization_id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResCipher {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    // The cipher type number. Only read to recognise a type newer than
    // this rbw (the type-specific object says which one the others are).
    #[serde(rename = "Type", alias = "type", default)]
    ty: Option<u32>,
    #[serde(rename = "FolderId", alias = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "OrganizationId", alias = "organizationId")]
    organization_id: Option<String>,
    // Null in an item whose fields are all in `data` (see `crate::blob`).
    #[serde(rename = "Name", alias = "name", default)]
    name: Option<String>,
    #[serde(rename = "Data", alias = "data", default)]
    data: Option<serde_json::Value>,
    #[serde(rename = "Login", alias = "login")]
    login: Option<CipherLogin>,
    #[serde(rename = "Card", alias = "card")]
    card: Option<CipherCard>,
    #[serde(rename = "Identity", alias = "identity")]
    identity: Option<CipherIdentity>,
    #[serde(rename = "SecureNote", alias = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "SshKey", alias = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(flatten)]
    documents: CipherDocuments,
    #[serde(rename = "Notes", alias = "notes")]
    notes: Option<String>,
    #[serde(rename = "PasswordHistory", alias = "passwordHistory")]
    password_history: Option<Vec<SyncResPasswordHistory>>,
    #[serde(rename = "Fields", alias = "fields")]
    fields: Option<Vec<CipherField>>,
    #[serde(rename = "DeletedDate", alias = "deletedDate")]
    deleted_date: Option<String>,
    #[serde(rename = "ArchivedDate", alias = "archivedDate")]
    archived_date: Option<String>,
    #[serde(rename = "RevisionDate", alias = "revisionDate", default)]
    revision_date: Option<String>,
    #[serde(rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(rename = "Reprompt", alias = "reprompt")]
    reprompt: CipherRepromptType,
    #[serde(default, rename = "Favorite", alias = "favorite")]
    favorite: bool,
    #[serde(rename = "CollectionIds", alias = "collectionIds", default)]
    collection_ids: Vec<String>,
    #[serde(
        rename = "Attachments",
        alias = "attachments",
        default,
        deserialize_with = "deserialize_default_on_null"
    )]
    attachments: Vec<CipherAttachment>,
}

fn deserialize_default_on_null<'de, D, T>(
    deserializer: D,
) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer)
        .map(Option::unwrap_or_default)
}

impl SyncResCipher {
    fn to_entry(
        &self,
        folders: &[SyncResFolder],
    ) -> Option<crate::db::Entry> {
        let history =
            self.password_history
                .as_ref()
                .map_or_else(Vec::new, |history| {
                    history
                        .iter()
                        .map(|entry| crate::db::HistoryEntry {
                            last_used_date: entry.last_used_date.clone(),
                            // an entry with no password stays (as an empty
                            // one): dropping it here would delete it from the
                            // server with the next full replace
                            password: entry
                                .password
                                .clone()
                                .unwrap_or_default(),
                        })
                        .collect()
                });

        let (folder, folder_id) =
            self.folder_id.as_ref().map_or((None, None), |folder_id| {
                let mut folder_name = None;
                for folder in folders {
                    if &folder.id == folder_id {
                        folder_name = Some(folder.name.clone());
                    }
                }
                (folder_name, Some(folder_id))
            });
        // Older servers send an object with a copy of the fields.
        let blob = self
            .data
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .filter(|data| crate::blob::is_blob(data));
        let data = if blob.is_some() {
            // until `expand_blob`
            crate::db::EntryData::Unknown {
                cipher_type: self.ty.unwrap_or_default(),
            }
        } else if let Some(kind) =
            self.ty.and_then(crate::document::Kind::from_number)
        {
            // Without its data the item can't be shown or written back, but
            // it is still there: list it, and let a backup report it.
            self.documents.get(kind).map_or_else(
                || crate::db::EntryData::Unknown {
                    cipher_type: kind.number(),
                },
                |data| {
                    crate::db::EntryData::from_document(
                        kind,
                        crate::document::Values::from_wire(kind, data),
                    )
                },
            )
        } else if let Some(n) = self.ty.filter(|n| !(1..=5).contains(n)) {
            crate::db::EntryData::Unknown { cipher_type: n }
        } else if let Some(login) = &self.login {
            let mut uris = Vec::new();
            let mut empty_uris = Vec::new();
            for uri in login.uris.iter().flatten() {
                if let Some(s) = &uri.uri {
                    uris.push(crate::db::Uri {
                        uri: s.clone(),
                        match_type: uri.match_type,
                        checksum: uri.checksum.clone(),
                    });
                } else {
                    empty_uris.push(crate::db::EmptyUri {
                        match_type: uri.match_type,
                        checksum: uri.checksum.clone(),
                    });
                }
            }
            crate::db::EntryData::Login {
                username: login.username.clone(),
                password: login.password.clone(),
                totp: login.totp.clone(),
                uris,
                extras: crate::db::LoginExtras {
                    password_revision_date: login
                        .password_revision_date
                        .clone(),
                    autofill_on_page_load: login.autofill_on_page_load,
                    empty_uris,
                },
                fido2_credentials: login
                    .fido2_credentials
                    .as_ref()
                    .map_or_else(std::vec::Vec::new, |creds| {
                        creds
                            .iter()
                            .map(|c| crate::db::Fido2Credential {
                                credential_id: c.credential_id.clone(),
                                key_type: c.key_type.clone(),
                                key_algorithm: c.key_algorithm.clone(),
                                key_curve: c.key_curve.clone(),
                                key_value: c.key_value.clone(),
                                rp_id: c.rp_id.clone(),
                                user_handle: c.user_handle.clone(),
                                user_name: c.user_name.clone(),
                                counter: c.counter.clone(),
                                rp_name: c.rp_name.clone(),
                                user_display_name: c
                                    .user_display_name
                                    .clone(),
                                discoverable: c.discoverable.clone(),
                                creation_date: c.creation_date.clone(),
                            })
                            .collect()
                    }),
            }
        } else if let Some(card) = &self.card {
            crate::db::EntryData::Card {
                cardholder_name: card.cardholder_name.clone(),
                number: card.number.clone(),
                brand: card.brand.clone(),
                exp_month: card.exp_month.clone(),
                exp_year: card.exp_year.clone(),
                code: card.code.clone(),
            }
        } else if let Some(identity) = &self.identity {
            crate::db::EntryData::Identity {
                title: identity.title.clone(),
                first_name: identity.first_name.clone(),
                middle_name: identity.middle_name.clone(),
                last_name: identity.last_name.clone(),
                address1: identity.address1.clone(),
                address2: identity.address2.clone(),
                address3: identity.address3.clone(),
                city: identity.city.clone(),
                state: identity.state.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                phone: identity.phone.clone(),
                email: identity.email.clone(),
                ssn: identity.ssn.clone(),
                license_number: identity.license_number.clone(),
                passport_number: identity.passport_number.clone(),
                username: identity.username.clone(),
                company: identity.company.clone(),
            }
        } else if let Some(_secure_note) = &self.secure_note {
            crate::db::EntryData::SecureNote
        } else if let Some(ssh_key) = &self.ssh_key {
            crate::db::EntryData::SshKey {
                private_key: ssh_key.private_key.clone(),
                public_key: ssh_key.public_key.clone(),
                fingerprint: ssh_key.fingerprint.clone(),
            }
        } else {
            // e.g. an SshKey cipher whose type-specific data the server
            // stored as null; warn instead of hiding it entirely
            log::warn!(
                "ignoring cipher {} with no type-specific data",
                self.id
            );
            return None;
        };
        let fields = self.fields.as_ref().map_or_else(Vec::new, |fields| {
            fields
                .iter()
                .map(|field| crate::db::Field {
                    ty: field.ty,
                    name: field.name.clone(),
                    value: field.value.clone(),
                    linked_id: field.linked_id,
                })
                .collect()
        });
        Some(crate::db::Entry {
            id: self.id.clone(),
            org_id: self.organization_id.clone(),
            folder,
            folder_id: folder_id.map(std::string::ToString::to_string),
            name: self.name.clone().unwrap_or_default(),
            data,
            fields,
            notes: self.notes.clone(),
            history,
            key: self.key.clone(),
            master_password_reprompt: self.reprompt,
            archived: self.archived_date.is_some(),
            archived_date: self.archived_date.clone(),
            favorite: self.favorite,
            deleted: self.deleted_date.is_some(),
            collection_ids: self.collection_ids.clone(),
            attachments: self
                .attachments
                .iter()
                .map(|attachment| crate::db::Attachment {
                    id: attachment.id.clone(),
                    url: attachment.url.clone(),
                    file_name: attachment.file_name.clone(),
                    key: attachment.key.clone(),
                    size: attachment.size.clone(),
                    size_name: attachment.size_name.clone(),
                })
                .collect(),
            revision_date: self.revision_date.clone(),
            blob: blob.map(str::to_string),
        })
    }
}

/// Fills in the fields of an item that came as a blob (`entry.blob`), using
/// the key of its owner, the account or an organization.
pub fn expand_blob(
    entry: &mut crate::db::Entry,
    owner: &crate::locked::Keys,
) -> Result<()> {
    let Some(blob) = &entry.blob else {
        return Ok(());
    };
    let mut item = crate::blob::expand(blob, entry.key.as_deref(), owner)?;
    item["id"] = entry.id.clone().into();
    item["reprompt"] = 0.into();
    let expanded = serde_json::from_value::<SyncResCipher>(item)
        .ok()
        .and_then(|cipher| cipher.to_entry(&[]))
        .ok_or_else(|| Error::InvalidItem {
            reason: "unexpected content".to_string(),
        })?;
    entry.name = expanded.name;
    entry.data = expanded.data;
    entry.fields = expanded.fields;
    entry.notes = expanded.notes;
    entry.history = expanded.history;
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherAttachment {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Url", alias = "url")]
    url: Option<String>,
    #[serde(rename = "FileName", alias = "fileName")]
    file_name: Option<String>,
    #[serde(rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(
        rename = "Size",
        alias = "size",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    size: Option<String>,
    #[serde(rename = "SizeName", alias = "sizeName")]
    size_name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_put_preserves_metadata_and_classifies_revision_conflicts() {
        use std::io::{BufRead as _, Read as _, Write as _};
        for (status, response, conflict) in [
            ("200 OK", "{}", false),
            (
                "400 Bad Request",
                r#"{"message":"The client copy is out of date."}"#,
                true,
            ),
            ("409 Conflict", "{}", true),
        ] {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut reader = std::io::BufReader::new(&stream);
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                assert!(line.starts_with("PUT /ciphers/id "));
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line
                        .to_ascii_lowercase()
                        .strip_prefix("content-length:")
                    {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                drop(reader);
                write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                let body: serde_json::Value =
                    serde_json::from_slice(&body).unwrap();
                assert_eq!(body["reprompt"], 1);
                assert_eq!(body["favorite"], true);
                assert_eq!(body["archivedDate"], "archive-date");
                assert_eq!(body["lastKnownRevisionDate"], "revision");
                assert_eq!(body["key"], "item-key");
            });
            let client = Client::new(&url, &url, &url, None);
            let result = client.edit(
                "dummy",
                "id",
                None,
                Some("item-key"),
                "name",
                &crate::db::EntryData::SecureNote,
                &[],
                None,
                None,
                &[],
                &crate::db::CipherWriteMeta {
                    reprompt: CipherRepromptType::Password,
                    favorite: true,
                    archived_date: Some("archive-date"),
                    last_known_revision_date: Some("revision"),
                },
            );
            if conflict {
                assert!(matches!(result, Err(Error::CipherRevisionConflict)));
            } else {
                result.unwrap();
            }
            server.join().unwrap();
        }
    }
    #[test]
    fn sync_metadata_survives_cache_round_trip_and_old_caches_load() {
        let cipher: SyncResCipher = serde_json::from_value(serde_json::json!({
            "id":"id", "name":"ciphertext", "secureNote":{}, "reprompt":1,
            "favorite":true, "archivedDate":"2026-10-13T10:00:00Z", "revisionDate":"revision"
        })).unwrap();
        let entry = cipher.to_entry(&[]).unwrap();
        let mut cached = serde_json::to_value(&entry).unwrap();
        let restored: crate::db::Entry =
            serde_json::from_value(cached.clone()).unwrap();
        let meta = restored.cipher_write_meta();
        assert_eq!(meta.reprompt, CipherRepromptType::Password);
        assert!(meta.favorite);
        assert_eq!(meta.archived_date, Some("2026-10-13T10:00:00Z"));
        assert_eq!(meta.last_known_revision_date, Some("revision"));
        cached.as_object_mut().unwrap().remove("favorite");
        cached.as_object_mut().unwrap().remove("archived_date");
        let old: crate::db::Entry = serde_json::from_value(cached).unwrap();
        assert!(!old.favorite);
        assert!(old.archived_date.is_none());
    }

    fn put_req_json(entry: &crate::db::Entry) -> serde_json::Value {
        // through the on-disk cache, as every real edit is
        let entry: crate::db::Entry =
            serde_json::from_value(serde_json::to_value(entry).unwrap())
                .unwrap();
        serde_json::to_value(
            cipher_put_req(
                "",
                entry.org_id.as_deref(),
                entry.key.as_deref(),
                &entry.name,
                &entry.data,
                &entry.fields,
                entry.notes.as_deref(),
                entry.folder_id.as_deref(),
                &entry.history,
                &entry.cipher_write_meta(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn put_body_carries_the_requested_reprompt() {
        let sync = |reprompt: u16| -> crate::db::Entry {
            serde_json::from_value::<SyncResCipher>(serde_json::json!({
                "id": "id", "type": 2, "name": "2.name", "secureNote": {},
                "reprompt": reprompt,
            }))
            .unwrap()
            .to_entry(&[])
            .unwrap()
        };
        let put = |entry: &crate::db::Entry, wanted: bool| {
            serde_json::to_value(
                cipher_put_req(
                    "",
                    None,
                    None,
                    &entry.name,
                    &entry.data,
                    &entry.fields,
                    None,
                    None,
                    &entry.history,
                    &entry.cipher_write_meta_with_reprompt(wanted),
                )
                .unwrap(),
            )
            .unwrap()
        };
        // turning it on and off
        assert_eq!(put(&sync(0), true)["reprompt"], 1);
        assert_eq!(put(&sync(1), false)["reprompt"], 0);
        // an edit that leaves it alone keeps an unknown value as it was
        assert_eq!(put(&sync(7), true)["reprompt"], 7);
        assert_eq!(put(&sync(7), false)["reprompt"], 0);
        assert_eq!(put(&sync(0), false)["reprompt"], 0);
        assert_eq!(put(&sync(1), true)["reprompt"], 1);
    }

    #[test]
    fn post_body_sends_reprompt_only_when_asked() {
        let req = |reprompt: bool| CiphersPostReq {
            ty: 2,
            folder_id: None,
            organization_id: None,
            name: "n".to_string(),
            notes: None,
            login: None,
            card: None,
            identity: None,
            fields: Vec::new(),
            secure_note: None,
            ssh_key: None,
            documents: CipherDocuments::default(),
            reprompt: reprompt.then_some(CipherRepromptType::Password),
            encrypted_for: None,
        };
        let on = serde_json::to_value(req(true)).unwrap();
        assert_eq!(on["reprompt"], 1);
        let off = serde_json::to_value(req(false)).unwrap();
        assert!(off.get("reprompt").is_none());
    }

    #[test]
    fn create_body_puts_the_item_into_its_collections() {
        let req = CipherCreateReq {
            cipher: CiphersPostReq {
                ty: 2,
                folder_id: None,
                organization_id: Some("org".to_string()),
                name: "n".to_string(),
                notes: None,
                login: None,
                card: None,
                identity: None,
                fields: Vec::new(),
                secure_note: None,
                ssh_key: None,
                documents: CipherDocuments::default(),
                reprompt: None,
                encrypted_for: None,
            },
            collection_ids: vec!["col".to_string()],
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["cipher"]["organizationId"], "org");
        assert_eq!(json["collectionIds"], serde_json::json!(["col"]));
        // A personal item's body carries no organization at all.
        let personal = serde_json::to_value(CiphersPostReq {
            organization_id: None,
            ..req.cipher
        })
        .unwrap();
        assert!(personal.get("organizationId").is_none());
    }

    #[test]
    fn login_round_trips_everything_the_server_sent() {
        let cipher: SyncResCipher = serde_json::from_value(serde_json::json!({
            "id": "id", "type": 1, "name": "2.name", "reprompt": 7,
            "login": {
                "username": "2.user", "password": "2.pass", "totp": null,
                "passwordRevisionDate": "2026-01-02T03:04:05.000Z",
                "autofillOnPageLoad": true,
                "uris": [
                    {"uri": "2.uri", "match": 99, "uriChecksum": "2.sum"},
                    {"uri": null, "match": 1, "uriChecksum": "2.sum2"},
                    {"uri": "2.other", "match": null, "uriChecksum": null}
                ]
            },
            "fields": [
                {"name": "2.f", "value": null, "type": 3, "linkedId": 101},
                {"name": "2.g", "value": "2.v", "type": 42, "linkedId": 4242}
            ],
            "passwordHistory": [
                {"lastUsedDate": "2025-01-01T00:00:00Z", "password": null},
                {"lastUsedDate": "2025-02-01T00:00:00Z", "password": "2.old"}
            ]
        }))
        .unwrap();
        let entry = cipher.to_entry(&[]).unwrap();
        let put = put_req_json(&entry);

        assert_eq!(put["type"], 1);
        assert_eq!(put["reprompt"], 7);
        let login = &put["login"];
        assert_eq!(login["PasswordRevisionDate"], "2026-01-02T03:04:05.000Z");
        assert_eq!(login["AutofillOnPageLoad"], true);
        let uris = login["Uris"].as_array().unwrap();
        assert_eq!(uris.len(), 3);
        // unknown match type, checksum, an address-less uri: all there
        assert_eq!(uris[0]["Uri"], "2.uri");
        assert_eq!(uris[0]["Match"], 99);
        assert_eq!(uris[0]["UriChecksum"], "2.sum");
        assert!(uris.iter().any(|u| u["Uri"].is_null()
            && u["Match"] == 1
            && u["UriChecksum"] == "2.sum2"));
        assert!(uris.iter().any(|u| u["Uri"] == "2.other"));
        // a linked field keeps what it links to; an unknown one its numbers
        assert_eq!(put["fields"][0]["Type"], 3);
        assert_eq!(put["fields"][0]["LinkedId"], 101);
        assert_eq!(put["fields"][1]["Type"], 42);
        assert_eq!(put["fields"][1]["LinkedId"], 4242);
        // the history entry without a password isn't dropped
        let history = put["passwordHistory"].as_array().unwrap();
        assert_eq!(history.len(), 2);
        assert!(history[0]["Password"].is_null());
        assert_eq!(history[0]["LastUsedDate"], "2025-01-01T00:00:00Z");
        assert_eq!(history[1]["Password"], "2.old");
    }

    #[test]
    fn identity_company_round_trips_and_old_caches_load() {
        let cipher: SyncResCipher =
            serde_json::from_value(serde_json::json!({
                "id": "id", "type": 4, "name": "2.name", "reprompt": 0,
                "identity": {"firstName": "2.first", "company": "2.acme"}
            }))
            .unwrap();
        let entry = cipher.to_entry(&[]).unwrap();
        let put = put_req_json(&entry);
        assert_eq!(put["identity"]["Company"], "2.acme");
        assert_eq!(put["identity"]["FirstName"], "2.first");

        // a cache from before `company` existed
        let mut cached = serde_json::to_value(&entry).unwrap();
        let identity = &mut cached["data"]["Identity"];
        identity.as_object_mut().unwrap().remove("company");
        let old: crate::db::Entry = serde_json::from_value(cached).unwrap();
        assert!(matches!(
            old.data,
            crate::db::EntryData::Identity { company: None, .. }
        ));
    }

    #[test]
    fn old_login_caches_load() {
        let old: crate::db::Entry =
            serde_json::from_value(serde_json::json!({
                "id": "i", "org_id": null, "folder": null, "folder_id": null,
                "name": "n", "fields": [], "notes": null, "history": [],
                "key": null, "master_password_reprompt": 0,
                "data": {"Login": {
                    "username": null, "password": null, "totp": null,
                    "uris": ["plain", {"uri": "x", "match_type": 3}]
                }}
            }))
            .unwrap();
        let crate::db::EntryData::Login { uris, extras, .. } = old.data
        else {
            panic!("not a login");
        };
        assert_eq!(uris[0].checksum, None);
        assert_eq!(uris[1].match_type, Some(UriMatchType::Exact));
        assert_eq!(extras, crate::db::LoginExtras::default());
    }

    #[test]
    fn unknown_enum_values_survive() {
        for n in [0u16, 5, 6, 200, 65535] {
            let v = UriMatchType::from_number(n);
            assert_eq!(serde_json::to_value(v).unwrap(), n);
            assert_eq!(
                serde_json::from_value::<UriMatchType>(n.into()).unwrap(),
                v
            );
        }
        assert_eq!(UriMatchType::from_number(3), UriMatchType::Exact);
        assert_eq!(
            serde_json::from_str::<CipherRepromptType>("9").unwrap(),
            CipherRepromptType::Unknown(9)
        );
        assert_eq!(
            serde_json::from_str::<FieldType>("3").unwrap(),
            FieldType::Linked
        );
        assert_eq!(
            serde_json::from_str::<LinkedIdType>("999").unwrap(),
            LinkedIdType::Unknown(999)
        );
    }

    #[test]
    fn linked_names_round_trip() {
        for (number, name) in LINKED_ID_NAMES {
            let id = LinkedIdType::from_number(*number);
            assert_eq!(id.name(), *name);
            let identity = *number / 100 == 4;
            assert_eq!(LinkedIdType::from_name(name, identity), Some(id));
        }
        // a login's and an identity's username are told apart by the item
        assert_eq!(
            LinkedIdType::from_name("username", false),
            Some(LinkedIdType::LoginUsername)
        );
        assert_eq!(
            LinkedIdType::from_name("username", true),
            Some(LinkedIdType::IdentityUsername)
        );
        assert_eq!(
            LinkedIdType::from_name("company", true),
            Some(LinkedIdType::IdentityCompany)
        );
        assert_eq!(LinkedIdType::Unknown(777).name(), "777");
        assert_eq!(
            LinkedIdType::from_name("777", false),
            Some(LinkedIdType::Unknown(777))
        );
        assert_eq!(LinkedIdType::from_name("nope", false), None);
    }

    #[test]
    fn documents_are_written_back_as_the_server_sent_them() {
        for kind in crate::document::Kind::ALL {
            let data: serde_json::Value = kind
                .fields()
                .iter()
                .map(|f| (f.wire.to_string(), format!("2.{}", f.name).into()))
                .collect::<serde_json::Map<_, _>>()
                .into();
            let mut json = serde_json::json!({
                "id": "id", "type": kind.number(), "name": "2.name",
                "reprompt": 0, "login": null, "bankAccount": null,
                "driversLicense": null, "passport": null,
            });
            let sync = |json: &serde_json::Value| {
                serde_json::from_value::<SyncResCipher>(json.clone())
                    .unwrap()
                    .to_entry(&[])
                    .unwrap()
            };
            // The type without its data can't be shown, but is not dropped.
            assert_eq!(
                sync(&json).data,
                crate::db::EntryData::Unknown {
                    cipher_type: kind.number()
                }
            );
            json[kind.wire()] = data.clone();
            let entry = sync(&json);
            // It has to survive the local database, too.
            let entry: crate::db::Entry =
                serde_json::from_value(serde_json::to_value(&entry).unwrap())
                    .unwrap();
            let request = cipher_put_req(
                "",
                None,
                None,
                &entry.name,
                &entry.data,
                &[],
                None,
                None,
                &[],
                &entry.cipher_write_meta(),
            )
            .unwrap();
            let request = serde_json::to_value(request).unwrap();
            assert_eq!(request["type"], kind.number());
            assert_eq!(request[kind.wire()], data);
            let others = crate::document::Kind::ALL
                .into_iter()
                .filter(|other| *other != kind)
                .filter(|other| request.get(other.wire()).is_some());
            assert_eq!(others.count(), 0);
        }
    }

    #[test]
    fn unknown_cipher_types_are_listed_but_not_writable() {
        let cipher: SyncResCipher =
            serde_json::from_value(serde_json::json!({
                "id": "id", "type": 9, "name": "2.name", "reprompt": 0,
                "bankAccount": {"anything": "2.x"}
            }))
            .unwrap();
        let entry = cipher.to_entry(&[]).unwrap();
        assert_eq!(entry.name, "2.name");
        assert_eq!(
            entry.data,
            crate::db::EntryData::Unknown { cipher_type: 9 }
        );
        let err = cipher_put_req(
            "",
            None,
            None,
            &entry.name,
            &entry.data,
            &[],
            None,
            None,
            &[],
            &entry.cipher_write_meta(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::UnsupportedCipherType { ty: 9 }));
    }

    #[test]
    fn known_types_with_null_data_are_still_skipped() {
        let cipher: SyncResCipher =
            serde_json::from_value(serde_json::json!({
                "id": "id", "type": 5, "name": "2.name", "reprompt": 0,
                "sshKey": null
            }))
            .unwrap();
        assert!(cipher.to_entry(&[]).is_none());
    }

    #[test]
    fn sync_cipher_treats_null_attachments_as_empty() {
        let cipher: SyncResCipher =
            serde_json::from_value(serde_json::json!({
                "id": "cipher-id",
                "name": "example",
                "secureNote": {},
                "reprompt": 0,
                "attachments": null,
            }))
            .unwrap();

        assert!(cipher.attachments.is_empty());
    }

    #[test]
    fn user_id_from_access_token_reads_sub_claim() {
        let payload = crate::base64::encode_url_safe_no_pad(
            br#"{"sub":"0b2c4d6e-user-id","email":"e@example.com"}"#,
        );
        let token = format!("eyJhbGciOiJSUzI1NiJ9.{payload}.signature");
        assert_eq!(
            user_id_from_access_token(&token).as_deref(),
            Some("0b2c4d6e-user-id")
        );
        assert_eq!(user_id_from_access_token("not-a-jwt"), None);
        assert_eq!(user_id_from_access_token("a.!!!.c"), None);
    }

    #[test]
    fn sync_cipher_keeps_revision_date() {
        let cipher: SyncResCipher =
            serde_json::from_value(serde_json::json!({
                "id": "cipher-id",
                "name": "example",
                "secureNote": {},
                "reprompt": 0,
                "revisionDate": "2026-09-25T08:03:10.1234567Z",
            }))
            .unwrap();
        assert_eq!(
            cipher.revision_date.as_deref(),
            Some("2026-09-25T08:03:10.1234567Z")
        );

        let cipher: SyncResCipher =
            serde_json::from_value(serde_json::json!({
                "id": "cipher-id",
                "name": "example",
                "secureNote": {},
                "reprompt": 0,
            }))
            .unwrap();
        assert_eq!(cipher.revision_date, None);
    }

    fn test_ssh_key() -> CipherSshKey {
        CipherSshKey {
            private_key: Some("private".to_string()),
            public_key: Some("public".to_string()),
            fingerprint: Some("fingerprint".to_string()),
        }
    }

    #[test]
    fn ciphers_post_req_serializes_ssh_key() {
        let req = CiphersPostReq {
            ty: 5,
            folder_id: None,
            organization_id: None,
            name: "server key".to_string(),
            notes: None,
            login: None,
            card: None,
            identity: None,
            fields: Vec::new(),
            secure_note: None,
            ssh_key: Some(test_ssh_key()),
            documents: CipherDocuments::default(),
            reprompt: None,
            encrypted_for: None,
        };

        let json = serde_json::to_value(&req).unwrap();
        assert!(json.get("reprompt").is_none());
        assert_eq!(json["type"], 5);
        assert!(json["login"].is_null());
        assert!(json["card"].is_null());
        assert!(json["identity"].is_null());
        assert!(json["secureNote"].is_null());
        // must be camelCase (with fingerprint as keyFingerprint):
        // Vaultwarden silently stores `"sshKey": null` otherwise
        assert_eq!(json["sshKey"]["privateKey"], "private");
        assert_eq!(json["sshKey"]["publicKey"], "public");
        assert_eq!(json["sshKey"]["keyFingerprint"], "fingerprint");
    }

    #[test]
    fn cipher_share_req_serializes() {
        let data = crate::db::EntryData::SecureNote;
        let meta = crate::db::CipherWriteMeta {
            reprompt: CipherRepromptType::None,
            favorite: false,
            archived_date: None,
            last_known_revision_date: Some("2026-12-01T00:00:00Z"),
        };
        let mut cipher = cipher_put_req(
            "",
            Some("org"),
            Some("2.key"),
            "2.name",
            &data,
            &[],
            None,
            Some("folder"),
            &[],
            &meta,
        )
        .unwrap();
        cipher.attachments2 = Some(
            [(
                "att".to_string(),
                CipherAttachment2 {
                    file_name: "2.file".to_string(),
                    key: "2.attkey".to_string(),
                },
            )]
            .into(),
        );
        let json = serde_json::to_value(CipherShareReq {
            cipher,
            collection_ids: vec!["col".to_string()],
        })
        .unwrap();
        assert_eq!(json["collectionIds"], serde_json::json!(["col"]));
        assert_eq!(json["cipher"]["organizationId"], "org");
        assert_eq!(json["cipher"]["key"], "2.key");
        assert_eq!(json["cipher"]["folderId"], "folder");
        assert_eq!(
            json["cipher"]["lastKnownRevisionDate"],
            "2026-12-01T00:00:00Z"
        );
        assert_eq!(
            json["cipher"]["attachments2"]["att"],
            serde_json::json!({"fileName": "2.file", "key": "2.attkey"})
        );
        // A plain edit sends no attachments2.
        let cipher = cipher_put_req(
            "",
            None,
            None,
            "2.name",
            &data,
            &[],
            None,
            None,
            &[],
            &meta,
        )
        .unwrap();
        assert!(serde_json::to_value(cipher)
            .unwrap()
            .get("attachments2")
            .is_none());
    }

    #[test]
    fn ciphers_put_req_serializes_ssh_key() {
        let req = CiphersPutReq {
            ty: 5,
            folder_id: None,
            organization_id: None,
            name: "server key".to_string(),
            notes: None,
            login: None,
            card: None,
            identity: None,
            secure_note: None,
            ssh_key: Some(test_ssh_key()),
            documents: CipherDocuments::default(),
            fields: Vec::new(),
            password_history: Vec::new(),
            key: None,
            reprompt: CipherRepromptType::Password,
            favorite: true,
            archived_date: Some("2026-10-13T10:00:00Z".to_string()),
            last_known_revision_date: None,
            encrypted_for: None,
            attachments2: None,
        };

        let json = serde_json::to_value(&req).unwrap();
        assert!(json.get("lastKnownRevisionDate").is_none());
        assert_eq!(json["reprompt"], 1);
        assert_eq!(json["favorite"], true);
        assert_eq!(json["archivedDate"], "2026-10-13T10:00:00Z");
        assert_eq!(json["type"], 5);
        assert!(json["login"].is_null());
        assert!(json["card"].is_null());
        assert!(json["identity"].is_null());
        assert!(json["secureNote"].is_null());
        // must be camelCase (with fingerprint as keyFingerprint):
        // Vaultwarden silently stores `"sshKey": null` otherwise
        assert_eq!(json["sshKey"]["privateKey"], "private");
        assert_eq!(json["sshKey"]["publicKey"], "public");
        assert_eq!(json["sshKey"]["keyFingerprint"], "fingerprint");

        let req = CiphersPutReq {
            last_known_revision_date: Some(
                "2026-09-25T08:03:10.1234567Z".to_string(),
            ),
            ..req
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(
            json["lastKnownRevisionDate"],
            "2026-09-25T08:03:10.1234567Z"
        );
    }

    #[test]
    fn cipher_ssh_key_deserializes_all_fingerprint_spellings() {
        // camelCase `keyFingerprint` is what servers send today;
        // `Fingerprint` is what old rbw versions serialized; the
        // remaining spellings guard against first-char case
        // normalization of stored data.
        for json in [
            serde_json::json!({
                "privateKey": "private",
                "publicKey": "public",
                "keyFingerprint": "fingerprint",
            }),
            serde_json::json!({
                "PrivateKey": "private",
                "PublicKey": "public",
                "KeyFingerprint": "fingerprint",
            }),
            serde_json::json!({
                "PrivateKey": "private",
                "PublicKey": "public",
                "Fingerprint": "fingerprint",
            }),
            serde_json::json!({
                "privateKey": "private",
                "publicKey": "public",
                "fingerprint": "fingerprint",
            }),
        ] {
            let ssh_key: CipherSshKey = serde_json::from_value(json).unwrap();
            assert_eq!(ssh_key.private_key.as_deref(), Some("private"));
            assert_eq!(ssh_key.public_key.as_deref(), Some("public"));
            assert_eq!(ssh_key.fingerprint.as_deref(), Some("fingerprint"));
        }
    }
}

fn deserialize_optional_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value =
        <Option<serde_json::Value> as serde::Deserialize>::deserialize(
            deserializer,
        )?;
    Ok(value.and_then(|value| match value {
        serde_json::Value::String(value) => Some(value),
        serde_json::Value::Number(value) => Some(value.to_string()),
        _ => None,
    }))
}

#[derive(serde::Deserialize, Debug)]
struct AttachmentDataRes {
    #[serde(rename = "Url", alias = "url")]
    url: String,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfile {
    #[serde(rename = "Key", alias = "key", default)]
    key: Option<String>,
    #[serde(rename = "PrivateKey", alias = "privateKey", default)]
    private_key: Option<String>,
    #[serde(rename = "AccountKeys", alias = "accountKeys", default)]
    account_keys: serde_json::Value,
    #[serde(rename = "Organizations", alias = "organizations")]
    organizations: Vec<SyncResProfileOrganization>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfileOrganization {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
    // Null until the membership is confirmed
    #[serde(rename = "Key", alias = "key", default)]
    key: Option<String>,
}

#[derive(serde::Deserialize, Debug, Clone)]
struct SyncResFolder {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLogin {
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
    #[serde(rename = "Totp", alias = "totp")]
    totp: Option<String>,
    #[serde(rename = "Uris", alias = "uris")]
    uris: Option<Vec<CipherLoginUri>>,
    #[serde(rename = "Fido2Credentials", alias = "fido2Credentials")]
    fido2_credentials: Option<Vec<CipherFido2Credential>>,
    #[serde(
        rename = "PasswordRevisionDate",
        alias = "passwordRevisionDate",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    password_revision_date: Option<String>,
    #[serde(
        rename = "AutofillOnPageLoad",
        alias = "autofillOnPageLoad",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    autofill_on_page_load: Option<bool>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLoginUri {
    #[serde(rename = "Uri", alias = "uri")]
    uri: Option<String>,
    #[serde(rename = "Match", alias = "match")]
    match_type: Option<UriMatchType>,
    #[serde(
        rename = "UriChecksum",
        alias = "uriChecksum",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    checksum: Option<String>,
}

// A synced passkey. Every field except `creation_date` is an individually
// encrypted CipherString, exactly like `password`/`username` above --
// `creation_date` is the one plain (unencrypted) field Bitwarden stores on
// a fido2 credential.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherFido2Credential {
    #[serde(rename = "CredentialId", alias = "credentialId")]
    credential_id: Option<String>,
    #[serde(rename = "KeyType", alias = "keyType")]
    key_type: Option<String>,
    #[serde(rename = "KeyAlgorithm", alias = "keyAlgorithm")]
    key_algorithm: Option<String>,
    #[serde(rename = "KeyCurve", alias = "keyCurve")]
    key_curve: Option<String>,
    #[serde(rename = "KeyValue", alias = "keyValue")]
    key_value: Option<String>,
    #[serde(rename = "RpId", alias = "rpId")]
    rp_id: Option<String>,
    #[serde(rename = "UserHandle", alias = "userHandle")]
    user_handle: Option<String>,
    #[serde(rename = "UserName", alias = "userName")]
    user_name: Option<String>,
    #[serde(rename = "Counter", alias = "counter")]
    counter: Option<String>,
    #[serde(rename = "RpName", alias = "rpName")]
    rp_name: Option<String>,
    #[serde(rename = "UserDisplayName", alias = "userDisplayName")]
    user_display_name: Option<String>,
    #[serde(rename = "Discoverable", alias = "discoverable")]
    discoverable: Option<String>,
    #[serde(rename = "CreationDate", alias = "creationDate")]
    creation_date: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherCard {
    #[serde(rename = "CardholderName", alias = "cardholderName")]
    cardholder_name: Option<String>,
    #[serde(rename = "Number", alias = "number")]
    number: Option<String>,
    #[serde(rename = "Brand", alias = "brand")]
    brand: Option<String>,
    #[serde(rename = "ExpMonth", alias = "expMonth")]
    exp_month: Option<String>,
    #[serde(rename = "ExpYear", alias = "expYear")]
    exp_year: Option<String>,
    #[serde(rename = "Code", alias = "code")]
    code: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherIdentity {
    #[serde(rename = "Title", alias = "title")]
    title: Option<String>,
    #[serde(rename = "FirstName", alias = "firstName")]
    first_name: Option<String>,
    #[serde(rename = "MiddleName", alias = "middleName")]
    middle_name: Option<String>,
    #[serde(rename = "LastName", alias = "lastName")]
    last_name: Option<String>,
    #[serde(rename = "Address1", alias = "address1")]
    address1: Option<String>,
    #[serde(rename = "Address2", alias = "address2")]
    address2: Option<String>,
    #[serde(rename = "Address3", alias = "address3")]
    address3: Option<String>,
    #[serde(rename = "City", alias = "city")]
    city: Option<String>,
    #[serde(rename = "State", alias = "state")]
    state: Option<String>,
    #[serde(rename = "PostalCode", alias = "postalCode")]
    postal_code: Option<String>,
    #[serde(rename = "Country", alias = "country")]
    country: Option<String>,
    #[serde(rename = "Phone", alias = "phone")]
    phone: Option<String>,
    #[serde(rename = "Email", alias = "email")]
    email: Option<String>,
    #[serde(rename = "SSN", alias = "ssn")]
    ssn: Option<String>,
    #[serde(rename = "LicenseNumber", alias = "licenseNumber")]
    license_number: Option<String>,
    #[serde(rename = "PassportNumber", alias = "passportNumber")]
    passport_number: Option<String>,
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
    #[serde(
        rename = "Company",
        alias = "company",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    company: Option<String>,
}

// Unlike the other Cipher* structs, this one serializes to camelCase:
// SshKey ciphers postdate the era where the server sent PascalCase, and
// both Bitwarden and Vaultwarden require exactly `privateKey`/`publicKey`/
// `keyFingerprint` when storing. Vaultwarden in particular responds with
// HTTP 200 but silently stores `"sshKey": null` if any of those keys is
// missing, so sending PascalCase destroys the key material. The PascalCase
// (and old-rbw `Fingerprint`) spellings are kept as deserialization
// aliases for compatibility with data already in the wild.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSshKey {
    #[serde(rename = "privateKey", alias = "PrivateKey")]
    private_key: Option<String>,
    #[serde(rename = "publicKey", alias = "PublicKey")]
    public_key: Option<String>,
    #[serde(
        rename = "keyFingerprint",
        alias = "KeyFingerprint",
        alias = "Fingerprint",
        alias = "fingerprint"
    )]
    fingerprint: Option<String>,
}

// The types of `crate::document`; at most one is there. Their objects are
// built and read by its table of fields. In requests a type an item isn't of
// is left out, so that other items are sent as before.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
struct CipherDocuments {
    #[serde(
        rename = "bankAccount",
        alias = "BankAccount",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    bank_account: Option<serde_json::Value>,
    #[serde(
        rename = "driversLicense",
        alias = "DriversLicense",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    drivers_license: Option<serde_json::Value>,
    #[serde(
        rename = "passport",
        alias = "Passport",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    passport: Option<serde_json::Value>,
}

impl CipherDocuments {
    const fn get(
        &self,
        kind: crate::document::Kind,
    ) -> Option<&serde_json::Value> {
        match kind {
            crate::document::Kind::BankAccount => &self.bank_account,
            crate::document::Kind::DriversLicense => &self.drivers_license,
            crate::document::Kind::Passport => &self.passport,
        }
        .as_ref()
    }

    fn of(data: &crate::db::EntryData) -> Self {
        let mut documents = Self::default();
        if let Some((kind, values)) = data.document() {
            let slot = match kind {
                crate::document::Kind::BankAccount => {
                    &mut documents.bank_account
                }
                crate::document::Kind::DriversLicense => {
                    &mut documents.drivers_license
                }
                crate::document::Kind::Passport => &mut documents.passport,
            };
            *slot = Some(values.to_wire(kind));
        }
        documents
    }
}

types::lenient_repr_enum! {
    pub enum FieldType {
        Text = 0,
        Hidden = 1,
        Boolean = 2,
        Linked = 3,
    }
}

types::lenient_repr_enum! {
    pub enum LinkedIdType {
        LoginUsername = 100,
        LoginPassword = 101,
        CardCardholderName = 300,
        CardExpMonth = 301,
        CardExpYear = 302,
        CardCode = 303,
        CardBrand = 304,
        CardNumber = 305,
        IdentityTitle = 400,
        IdentityMiddleName = 401,
        IdentityAddress1 = 402,
        IdentityAddress2 = 403,
        IdentityAddress3 = 404,
        IdentityCity = 405,
        IdentityState = 406,
        IdentityPostalCode = 407,
        IdentityCountry = 408,
        IdentityCompany = 409,
        IdentityEmail = 410,
        IdentityPhone = 411,
        IdentitySsn = 412,
        IdentityUsername = 413,
        IdentityPassportNumber = 414,
        IdentityLicenseNumber = 415,
        IdentityFirstName = 416,
        IdentityLastName = 417,
        IdentityFullName = 418,
    }
}

// The names a linked custom field's target goes by outside the wire format
// (`rbw edit`, the browser extension): the item field it stands for. A login
// and an identity both have a "username", so telling those apart takes the
// item's type.
const LINKED_ID_NAMES: &[(u16, &str)] = &[
    (100, "username"),
    (101, "password"),
    (300, "cardholder_name"),
    (301, "exp_month"),
    (302, "exp_year"),
    (303, "code"),
    (304, "brand"),
    (305, "number"),
    (400, "title"),
    (401, "middle_name"),
    (402, "address1"),
    (403, "address2"),
    (404, "address3"),
    (405, "city"),
    (406, "state"),
    (407, "postal_code"),
    (408, "country"),
    (409, "company"),
    (410, "email"),
    (411, "phone"),
    (412, "ssn"),
    (413, "username"),
    (414, "passport_number"),
    (415, "license_number"),
    (416, "first_name"),
    (417, "last_name"),
    (418, "full_name"),
];

impl LinkedIdType {
    /// The `snake_case` name of the item field this links to (`username`,
    /// `cardholder_name`, `company`, ...), or the bare number for one this
    /// rbw doesn't know.
    #[must_use]
    pub fn name(self) -> String {
        let number = self.number();
        LINKED_ID_NAMES
            .iter()
            .find(|(n, _)| *n == number)
            .map_or_else(
                || number.to_string(),
                |(_, name)| (*name).to_string(),
            )
    }

    /// The inverse of [`LinkedIdType::name`]. `identity` says whether the
    /// item is an identity, for the names a login shares with it. A bare
    /// number is taken as the number the server uses.
    #[must_use]
    pub fn from_name(name: &str, identity: bool) -> Option<Self> {
        let name = name.trim();
        if let Ok(number) = name.parse::<u16>() {
            return Some(Self::from_number(number));
        }
        let mut candidates = LINKED_ID_NAMES
            .iter()
            .filter(|(_, candidate)| *candidate == name);
        let first = candidates.next()?;
        let pick = std::iter::once(first)
            .chain(candidates)
            .find(|(n, _)| (*n / 100 == 4) == identity)
            .unwrap_or(first);
        Some(Self::from_number(pick.0))
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherField {
    #[serde(rename = "Type", alias = "type")]
    ty: Option<FieldType>,
    #[serde(rename = "Name", alias = "name")]
    name: Option<String>,
    #[serde(rename = "Value", alias = "value")]
    value: Option<String>,
    #[serde(rename = "LinkedId", alias = "linkedId")]
    linked_id: Option<LinkedIdType>,
}

// this is just a name and some notes, both of which are already on the cipher
// object
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSecureNote {}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResPasswordHistory {
    #[serde(rename = "LastUsedDate", alias = "lastUsedDate")]
    last_used_date: String,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
}

// The cipher type code, and the type-specific sub-object, for the wire
// format every cipher-create/edit/import request shares -- factored out of
// `Client::add` (and reused by `Client::import_ciphers`/
// `import_organization_ciphers`) so the five-way match isn't duplicated.
#[allow(clippy::type_complexity)]
fn cipher_type_and_fields(
    data: &crate::db::EntryData,
) -> Result<(
    u32,
    Option<CipherLogin>,
    Option<CipherCard>,
    Option<CipherIdentity>,
    Option<CipherSecureNote>,
    Option<CipherSshKey>,
    CipherDocuments,
)> {
    let ty = match data {
        crate::db::EntryData::Login { .. } => 1,
        crate::db::EntryData::SecureNote => 2,
        crate::db::EntryData::Card { .. } => 3,
        crate::db::EntryData::Identity { .. } => 4,
        crate::db::EntryData::SshKey { .. } => 5,
        crate::db::EntryData::BankAccount(_)
        | crate::db::EntryData::DriversLicense(_)
        | crate::db::EntryData::Passport(_) => {
            // the numbers after the types above
            data.document().map_or(0, |(kind, _)| kind.number())
        }
        crate::db::EntryData::Unknown { cipher_type } => {
            return Err(Error::UnsupportedCipherType { ty: *cipher_type });
        }
    };
    let mut login = None;
    let mut card = None;
    let mut identity = None;
    let mut secure_note = None;
    let mut ssh_key = None;
    match data {
        crate::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
            fido2_credentials,
            extras,
        } => {
            let uris: Vec<_> = uris
                .iter()
                .map(|s| CipherLoginUri {
                    uri: Some(s.uri.clone()),
                    match_type: s.match_type,
                    checksum: s.checksum.clone(),
                })
                .chain(extras.empty_uris.iter().map(|s| CipherLoginUri {
                    uri: None,
                    match_type: s.match_type,
                    checksum: s.checksum.clone(),
                }))
                .collect();
            let uris = (!uris.is_empty()).then_some(uris);
            let fido2_credentials = if fido2_credentials.is_empty() {
                None
            } else {
                Some(
                    fido2_credentials
                        .iter()
                        .map(|c| CipherFido2Credential {
                            credential_id: c.credential_id.clone(),
                            key_type: c.key_type.clone(),
                            key_algorithm: c.key_algorithm.clone(),
                            key_curve: c.key_curve.clone(),
                            key_value: c.key_value.clone(),
                            rp_id: c.rp_id.clone(),
                            user_handle: c.user_handle.clone(),
                            user_name: c.user_name.clone(),
                            counter: c.counter.clone(),
                            rp_name: c.rp_name.clone(),
                            user_display_name: c.user_display_name.clone(),
                            discoverable: c.discoverable.clone(),
                            creation_date: c.creation_date.clone(),
                        })
                        .collect(),
                )
            };
            login = Some(CipherLogin {
                username: username.clone(),
                password: password.clone(),
                totp: totp.clone(),
                uris,
                fido2_credentials,
                password_revision_date: extras.password_revision_date.clone(),
                autofill_on_page_load: extras.autofill_on_page_load,
            });
        }
        crate::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            card = Some(CipherCard {
                cardholder_name: cardholder_name.clone(),
                number: number.clone(),
                brand: brand.clone(),
                exp_month: exp_month.clone(),
                exp_year: exp_year.clone(),
                code: code.clone(),
            });
        }
        crate::db::EntryData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
            company,
        } => {
            identity = Some(CipherIdentity {
                title: title.clone(),
                first_name: first_name.clone(),
                middle_name: middle_name.clone(),
                last_name: last_name.clone(),
                address1: address1.clone(),
                address2: address2.clone(),
                address3: address3.clone(),
                city: city.clone(),
                state: state.clone(),
                postal_code: postal_code.clone(),
                country: country.clone(),
                phone: phone.clone(),
                email: email.clone(),
                ssn: ssn.clone(),
                license_number: license_number.clone(),
                passport_number: passport_number.clone(),
                username: username.clone(),
                company: company.clone(),
            });
        }
        crate::db::EntryData::SecureNote => {
            secure_note = Some(CipherSecureNote {});
        }
        crate::db::EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            ssh_key = Some(CipherSshKey {
                private_key: private_key.clone(),
                public_key: public_key.clone(),
                fingerprint: fingerprint.clone(),
            });
        }
        crate::db::EntryData::BankAccount(_)
        | crate::db::EntryData::DriversLicense(_)
        | crate::db::EntryData::Passport(_)
        | crate::db::EntryData::Unknown { .. } => {}
    }
    let documents = CipherDocuments::of(data);
    Ok((ty, login, card, identity, secure_note, ssh_key, documents))
}

// The user id is the `sub` claim of the (JWT) access token, so it doesn't
// need to be stored or fetched separately. Only decoded, not verified --
// the server does that; this just echoes the id back to it.
fn user_id_from_access_token(access_token: &str) -> Option<String> {
    let payload = access_token.split('.').nth(1)?;
    let payload =
        crate::base64::decode_url_safe_no_pad(payload.trim_end_matches('='))
            .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("sub")?.as_str().map(str::to_string)
}

#[derive(serde::Serialize, Debug)]
struct CiphersPostReq {
    #[serde(rename = "type")]
    ty: u32, // XXX what are the valid types?
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    // Only for a new item created straight into an organization's
    // collections (`POST /ciphers/create`).
    #[serde(
        rename = "organizationId",
        skip_serializing_if = "Option::is_none"
    )]
    organization_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    fields: Vec<CipherField>,
    #[serde(rename = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(flatten)]
    documents: CipherDocuments,
    // Only sent when the new item asks for master password reprompt.
    #[serde(skip_serializing_if = "Option::is_none")]
    reprompt: Option<CipherRepromptType>,
    // The account's user id, which Vaultwarden >= 1.37.4 (and Bitwarden,
    // since web-v2025.6.0) require on every cipher write and check against
    // the authenticated user. Omitted if it can't be determined.
    #[serde(
        rename = "encryptedFor",
        skip_serializing_if = "Option::is_none"
    )]
    encrypted_for: Option<String>,
}

#[derive(serde::Serialize, Debug)]
struct CiphersPutReq {
    #[serde(rename = "type")]
    ty: u32, // XXX what are the valid types?
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "organizationId")]
    organization_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    fields: Vec<CipherField>,
    #[serde(rename = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(flatten)]
    documents: CipherDocuments,
    #[serde(rename = "passwordHistory")]
    password_history: Vec<CiphersPutReqHistory>,
    reprompt: CipherRepromptType,
    favorite: bool,
    #[serde(rename = "archivedDate")]
    archived_date: Option<String>,
    // The cipher's own individual encryption key (already encrypted under
    // the account/org key), carried through verbatim from the entry being
    // edited. Bitwarden/Vaultwarden treat this PUT as a full-object
    // replace: omitting `Key` on an entry that already has one discards
    // it server-side, leaving every field encrypted under the
    // now-abandoned key permanently undecryptable everywhere.
    // In lower case: Vaultwarden ignores "Key", with the same result.
    #[serde(rename = "key")]
    key: Option<String>,
    // The revision date of the copy this edit is based on. Bitwarden and
    // Vaultwarden reject the PUT ("out of date, resync") if the cipher
    // changed server-side since, instead of letting this full-object
    // replace silently revert someone else's (or our own unsynced) change.
    #[serde(
        rename = "lastKnownRevisionDate",
        skip_serializing_if = "Option::is_none"
    )]
    last_known_revision_date: Option<String>,
    // The account's user id, which Vaultwarden >= 1.37.4 (and Bitwarden,
    // since web-v2025.6.0) require on every cipher write and check against
    // the authenticated user. Omitted if it can't be determined.
    #[serde(
        rename = "encryptedFor",
        skip_serializing_if = "Option::is_none"
    )]
    encrypted_for: Option<String>,
    // Only for a share: each attachment's name and key, encrypted for the
    // new owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    attachments2:
        Option<std::collections::BTreeMap<String, CipherAttachment2>>,
}

#[derive(serde::Serialize, Debug)]
struct CiphersPutReqHistory {
    #[serde(rename = "LastUsedDate")]
    last_used_date: String,
    #[serde(rename = "Password")]
    password: Option<String>,
}

impl CiphersPutReqHistory {
    fn new(entry: &crate::db::HistoryEntry) -> Self {
        Self {
            last_used_date: entry.last_used_date.clone(),
            password: entry.has_password().then(|| entry.password.clone()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cipher_put_req(
    access_token: &str,
    org_id: Option<&str>,
    key: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_uuid: Option<&str>,
    history: &[crate::db::HistoryEntry],
    meta: &crate::db::CipherWriteMeta<'_>,
) -> Result<CiphersPutReq> {
    let (ty, login, card, identity, secure_note, ssh_key, documents) =
        cipher_type_and_fields(data)?;
    Ok(CiphersPutReq {
        ty,
        folder_id: folder_uuid.map(std::string::ToString::to_string),
        organization_id: org_id.map(std::string::ToString::to_string),
        key: key.map(std::string::ToString::to_string),
        name: name.to_string(),
        notes: notes.map(std::string::ToString::to_string),
        login,
        card,
        identity,
        secure_note,
        ssh_key,
        documents,
        fields: fields
            .iter()
            .map(|field| CipherField {
                ty: field.ty,
                name: field.name.clone(),
                value: field.value.clone(),
                linked_id: field.linked_id,
            })
            .collect(),
        password_history: history
            .iter()
            .map(CiphersPutReqHistory::new)
            .collect(),
        last_known_revision_date: meta
            .last_known_revision_date
            .map(std::string::ToString::to_string),
        reprompt: meta.reprompt,
        favorite: meta.favorite,
        archived_date: meta.archived_date.map(str::to_owned),
        encrypted_for: user_id_from_access_token(access_token),
        attachments2: None,
    })
}

fn to_json(value: &impl serde::Serialize) -> Result<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| Error::SealItem {
        reason: e.to_string(),
    })
}

// The last step before a personal item is sent: see
// `actions::set_item_preparer`.
fn prepare_items(
    items: Vec<(Option<String>, serde_json::Value)>,
) -> Result<Vec<serde_json::Value>> {
    crate::actions::prepare_items(items)
}

fn prepare_item(
    id: Option<&str>,
    item: &impl serde::Serialize,
) -> Result<serde_json::Value> {
    prepare_items(vec![(id.map(str::to_string), to_json(item)?)])?
        .pop()
        .ok_or_else(|| Error::SealItem {
            reason: "nothing came back".to_string(),
        })
}

// `POST /ciphers/create`: a new item that belongs to an organization from
// the start, in the given collections (at least one).
#[derive(serde::Serialize, Debug)]
struct CipherCreateReq {
    cipher: CiphersPostReq,
    #[serde(rename = "collectionIds")]
    collection_ids: Vec<String>,
}

#[derive(serde::Serialize, Debug)]
struct CipherShareReq {
    cipher: CiphersPutReq,
    #[serde(rename = "collectionIds")]
    collection_ids: Vec<String>,
}

#[derive(serde::Serialize, Debug)]
struct CipherAttachment2 {
    #[serde(rename = "fileName")]
    file_name: String,
    key: String,
}

#[derive(serde::Serialize, Debug)]
struct CiphersCollectionsPutReq {
    #[serde(rename = "collectionIds")]
    collection_ids: Vec<String>,
}

// The wire format for `POST /ciphers/import` and `/ciphers/import-
// organization` shares one per-cipher shape (Vaultwarden/Bitwarden both
// reuse their single-cipher `CipherData` struct for it) -- `organization_id`
// is always `None` for the personal-vault endpoint and always `Some` for
// the org-scoped one, and `folder_id` is the reverse (org imports never
// carry a personal folder).
#[derive(serde::Serialize, Debug)]
struct ImportCipherReq {
    #[serde(rename = "type")]
    ty: u32,
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "organizationId")]
    organization_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    fields: Vec<CipherField>,
    #[serde(rename = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(flatten)]
    documents: CipherDocuments,
    #[serde(rename = "passwordHistory")]
    password_history: Vec<CiphersPutReqHistory>,
    // Only sent when the entry asks for master password reprompt / is a
    // favorite, as with `CiphersPostReq`.
    #[serde(skip_serializing_if = "Option::is_none")]
    reprompt: Option<CipherRepromptType>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    favorite: bool,
    // The account's user id, which Vaultwarden >= 1.37.4 (and Bitwarden,
    // since web-v2025.6.0) require on every cipher write and check against
    // the authenticated user. Omitted if it can't be determined.
    #[serde(
        rename = "encryptedFor",
        skip_serializing_if = "Option::is_none"
    )]
    encrypted_for: Option<String>,
}

// An entry in `ImportCipherReq`/`ImportOrganizationCiphersReq`'s
// `folders`/`collections` array: `id: Some(existing_id)` means "reuse this
// existing one" (its `name`/`groups`/`users` are then ignored server-side),
// `id: None` means "create a new one with this name" -- rbw only ever uses
// the reuse form, since folders/collections are already resolved-or-
// created by the caller before building the bulk request.
#[derive(serde::Serialize, Debug)]
struct ImportFolderReq {
    id: Option<String>,
    name: String,
}

#[derive(serde::Serialize, Debug)]
struct ImportCollectionReq {
    id: Option<String>,
    name: String,
    #[serde(rename = "externalId")]
    external_id: Option<String>,
    // Only consulted when creating a *new* collection (`id: None`); always
    // empty here since rbw always reuses an existing, already-resolved one.
    groups: Vec<serde_json::Value>,
    users: Vec<serde_json::Value>,
}

// One `(cipher index, folder/collection index)` pair, each index into the
// sibling `ciphers`/`folders`-or-`collections` arrays in the same request.
#[derive(serde::Serialize, Debug)]
struct ImportKvpReq {
    key: usize,
    value: usize,
}

#[derive(serde::Serialize, Debug)]
struct ImportCiphersReq {
    ciphers: Vec<ImportCipherReq>,
    folders: Vec<ImportFolderReq>,
    #[serde(rename = "folderRelationships")]
    folder_relationships: Vec<ImportKvpReq>,
}

#[derive(serde::Serialize, Debug)]
struct ImportOrganizationCiphersReq {
    ciphers: Vec<ImportCipherReq>,
    collections: Vec<ImportCollectionReq>,
    #[serde(rename = "collectionRelationships")]
    collection_relationships: Vec<ImportKvpReq>,
}

#[derive(serde::Serialize, Debug)]
struct CipherIdsReq {
    ids: Vec<String>,
}

#[derive(serde::Serialize, Debug)]
struct PurgeReq {
    #[serde(rename = "masterPasswordHash")]
    master_password_hash: String,
}

#[derive(serde::Serialize, Debug)]
struct CollectionPutReq {
    name: String,
    #[serde(rename = "organizationId")]
    organization_id: String,
    #[serde(rename = "externalId")]
    external_id: Option<String>,
    groups: Vec<serde_json::Value>,
    users: Vec<serde_json::Value>,
}

#[derive(serde::Deserialize, Debug)]
struct CollectionCreateRes {
    #[serde(rename = "Id", alias = "id")]
    id: String,
}

#[derive(serde::Deserialize, Debug)]
struct CipherCreateRes {
    #[serde(rename = "Id", alias = "id")]
    id: String,
}

// The body of the first step of the v2 attachment upload (POST
// /ciphers/{id}/attachment/v2): reserve an upload slot for a file of the given
// (encrypted) size.
#[derive(serde::Serialize, Debug)]
struct AttachmentUploadDataReq {
    #[serde(rename = "fileName")]
    file_name: String,
    key: String,
    #[serde(rename = "fileSize")]
    file_size: i64,
}

// The response to the v2 request: where and how to upload the file data.
#[derive(serde::Deserialize, Debug)]
struct AttachmentUploadDataRes {
    #[serde(rename = "attachmentId", alias = "AttachmentId")]
    attachment_id: String,
    #[serde(rename = "url", alias = "Url")]
    url: String,
    // 0 = Direct (POST multipart back to the Bitwarden API), 1 = Azure (PUT the
    // bytes to the returned blob URL).
    #[serde(rename = "fileUploadType", alias = "FileUploadType")]
    file_upload_type: u32,
}

#[derive(Debug, Clone)]
pub struct OrgUser {
    // The OrganizationUser relationship id -- what confirm/remove/etc (all
    // scoped to `/organizations/{orgId}/users/{id}`) expect.
    pub id: String,
    // The account's own (global, not org-scoped) user id -- only this one
    // works for the general `/users/{id}/public-key` lookup `confirm`
    // needs. `None` until the invited email actually has a registered
    // account (confirmed against a real server: confirming too early
    // fails with "User doesn't exist" using the *other* id instead).
    pub user_id: Option<String>,
    pub email: String,
    pub status: i32,
    // Organization role: 0=Owner, 1=Admin, 2=User, 3=Manager.
    pub role: i32,
    pub access_all: bool,
}

#[derive(serde::Serialize, Debug)]
struct OrgUpdateReq {
    name: String,
    #[serde(rename = "billingEmail")]
    billing_email: String,
}

#[derive(serde::Serialize, Debug)]
struct OrgCreateReq {
    name: String,
    #[serde(rename = "billingEmail")]
    billing_email: String,
    #[serde(rename = "planType")]
    plan_type: i32,
    key: String,
    #[serde(rename = "collectionName")]
    collection_name: String,
}

#[derive(serde::Deserialize, Debug)]
struct OrgCreateRes {
    #[serde(rename = "Id", alias = "id")]
    id: String,
}

#[derive(serde::Deserialize, Debug)]
struct UserPublicKeyRes {
    #[serde(rename = "PublicKey", alias = "publicKey")]
    public_key: String,
}

#[derive(serde::Serialize, Debug)]
struct OrgConfirmReq {
    key: String,
}

#[derive(serde::Serialize, Debug)]
struct OrgAcceptReq {
    token: String,
}

#[derive(serde::Serialize, Debug)]
struct OrgInviteReq {
    emails: Vec<String>,
    #[serde(rename = "type")]
    ty: i32,
    #[serde(rename = "accessAll")]
    access_all: bool,
    collections: Vec<serde_json::Value>,
    groups: Vec<serde_json::Value>,
}

#[derive(serde::Deserialize, Debug)]
struct OrgUsersRes {
    #[serde(rename = "Data", alias = "data")]
    data: Vec<OrgUsersResData>,
}

#[derive(serde::Deserialize, Debug)]
struct OrgUsersResData {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "UserId", alias = "userId", default)]
    user_id: Option<String>,
    #[serde(rename = "Email", alias = "email")]
    email: String,
    #[serde(rename = "Status", alias = "status")]
    status: i32,
    #[serde(rename = "Type", alias = "type")]
    role: i32,
    #[serde(rename = "AccessAll", alias = "accessAll", default)]
    access_all: bool,
}

#[derive(Debug, Clone)]
pub struct CollectionUser {
    pub id: String,
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
}

#[derive(Debug, Clone)]
pub struct CollectionDetail {
    pub id: String,
    pub external_id: Option<String>,
    pub groups: Vec<serde_json::Value>,
    pub users: Vec<CollectionUser>,
}

#[derive(serde::Deserialize, Debug)]
struct CollectionUserData {
    #[serde(rename = "id", alias = "Id")]
    id: String,
    #[serde(rename = "readOnly", alias = "ReadOnly", default)]
    read_only: bool,
    #[serde(rename = "hidePasswords", alias = "HidePasswords", default)]
    hide_passwords: bool,
    #[serde(rename = "manage", alias = "Manage", default)]
    manage: bool,
}

#[derive(serde::Deserialize, Debug)]
struct CollectionDetailsRes {
    #[serde(rename = "Data", alias = "data")]
    data: Vec<CollectionDetailsResData>,
}

#[derive(serde::Deserialize, Debug)]
struct CollectionDetailsResData {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "ExternalId", alias = "externalId", default)]
    external_id: Option<String>,
    #[serde(rename = "Groups", alias = "groups", default)]
    groups: Vec<serde_json::Value>,
    #[serde(rename = "Users", alias = "users", default)]
    users: Vec<CollectionUserData>,
}

#[derive(serde::Deserialize, Debug)]
struct FoldersRes {
    #[serde(rename = "Data", alias = "data")]
    data: Vec<FoldersResData>,
}

#[derive(serde::Deserialize, Debug)]
struct FoldersResData {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, Debug)]
struct FoldersPostReq {
    name: String,
}

// Used for the Bitwarden-Client-Name header. Accepted values:
// https://github.com/bitwarden/server/blob/main/src/Core/Enums/BitwardenClient.cs
const BITWARDEN_CLIENT: &str = "cli";

// DeviceType.LinuxDesktop, as per Bitwarden API device types.
const DEVICE_TYPE: u8 = 8;

// Sent as the Bitwarden-Client-Version header. This must NOT be
// CARGO_PKG_VERSION: the server rejects edits to ciphers holding FIDO2
// credentials when this header sorts below Fido2KeyCipherMinimumVersion
// ("2023.10.0" as of bitwarden/server's Constants.cs), and rbw's own
// version numbering will always sort below that. Other versions it must not
// sort below: 2024.12.0 for SSH keys to be in a sync, and Vaultwarden's
// 2026.10.2 for desktop clients to log in to an account with V2 encryption.
const BITWARDEN_CLIENT_VERSION: &str = "2026.11.0";

// Build an Error from a non-OK, non-401 blocking response, including the body
// when the server sent one.
fn request_failed(
    res: reqwest::blocking::Response,
    status: reqwest::StatusCode,
) -> Error {
    let code = status.as_u16();
    let body = res.text().unwrap_or_default();
    if body.is_empty() {
        Error::RequestFailed { status: code }
    } else {
        Error::RequestFailedWithBody { status: code, body }
    }
}

#[derive(Debug)]
pub struct Client {
    base_url: String,
    identity_url: String,
    ui_url: String,
    client_cert_path: Option<std::path::PathBuf>,
}

impl Client {
    pub fn new(
        base_url: &str,
        identity_url: &str,
        ui_url: &str,
        client_cert_path: Option<&std::path::Path>,
    ) -> Self {
        Self {
            base_url: base_url.to_string(),
            identity_url: identity_url.to_string(),
            ui_url: ui_url.to_string(),
            client_cert_path: client_cert_path
                .map(std::path::Path::to_path_buf),
        }
    }

    fn default_headers() -> axum::http::HeaderMap {
        let mut default_headers = axum::http::HeaderMap::new();
        default_headers.insert(
            "Bitwarden-Client-Name",
            axum::http::HeaderValue::from_static(BITWARDEN_CLIENT),
        );
        default_headers.insert(
            "Bitwarden-Client-Version",
            axum::http::HeaderValue::from_static(BITWARDEN_CLIENT_VERSION),
        );
        default_headers.append(
            "Device-Type",
            // unwrap is safe here because DEVICE_TYPE is a number and digits
            // are valid ASCII
            axum::http::HeaderValue::from_str(&DEVICE_TYPE.to_string())
                .unwrap(),
        );
        default_headers
    }

    fn user_agent() -> String {
        format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
    }

    async fn reqwest_client(&self) -> Result<reqwest::Client> {
        crate::tls::install_default_crypto_provider();
        let builder = reqwest::Client::builder()
            .user_agent(Self::user_agent())
            .default_headers(Self::default_headers());
        let builder = if let Some(client_cert_path) =
            self.client_cert_path.as_ref()
        {
            let mut buf = Vec::new();
            let mut f = tokio::fs::File::open(client_cert_path)
                .await
                .map_err(|e| Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                })?;
            f.read_to_end(&mut buf).await.map_err(|e| {
                Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                }
            })?;
            builder.identity(
                reqwest::Identity::from_pem(&buf)
                    .map_err(|e| Error::CreateReqwestClient { source: e })?,
            )
        } else {
            builder
        };
        builder
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    // The blocking counterpart of `reqwest_client`, for the cipher, folder,
    // attachment and other write calls: the same Bitwarden client headers,
    // user agent and client certificate. A bare `reqwest::blocking::Client`
    // sends none of them, so a server-side version gate (a missing
    // Bitwarden-Client-Version parses as no version at all) or a server that
    // requires the client certificate would reject those calls.
    fn blocking_client(&self) -> Result<reqwest::blocking::Client> {
        crate::tls::install_default_crypto_provider();
        let builder = reqwest::blocking::Client::builder()
            .user_agent(Self::user_agent())
            .default_headers(Self::default_headers());
        let builder = if let Some(client_cert_path) =
            self.client_cert_path.as_ref()
        {
            let pem = std::fs::read(client_cert_path).map_err(|source| {
                Error::LoadClientCert {
                    source,
                    file: client_cert_path.clone(),
                }
            })?;
            builder.identity(
                reqwest::Identity::from_pem(&pem)
                    .map_err(|e| Error::CreateReqwestClient { source: e })?,
            )
        } else {
            builder
        };
        builder
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    pub async fn prelogin(
        &self,
        email: &str,
    ) -> Result<(KdfType, u32, Option<u32>, Option<u32>)> {
        let prelogin = PreloginReq {
            email: email.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/accounts/prelogin"))
            .json(&prelogin)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        let prelogin_res: PreloginRes = res.json_with_path().await?;
        Ok((
            prelogin_res.kdf,
            prelogin_res.kdf_iterations,
            prelogin_res.kdf_memory,
            prelogin_res.kdf_parallelism,
        ))
    }

    pub async fn register(
        &self,
        email: &str,
        device_id: &str,
        apikey: &crate::locked::ApiKey,
    ) -> Result<()> {
        let client_secret =
            String::from_utf8(apikey.client_secret().to_vec())
                .map_err(|_| Error::InvalidApiKey)?;
        let client_id = String::from_utf8(apikey.client_id().to_vec())
            .map_err(|_| Error::InvalidApiKey)?;
        let connect_req = ConnectTokenReq {
            auth: ConnectTokenAuth::ClientCredentials(
                ConnectTokenClientCredentials {
                    username: email.to_string(),
                    client_secret,
                },
            ),
            grant_type: "client_credentials".to_string(),
            scope: "api".to_string(),
            client_id,
            device_type: u32::from(DEVICE_TYPE),
            device_identifier: device_id.to_string(),
            device_name: "rbw".to_string(),
            device_push_token: String::new(),
            two_factor_token: None,
            two_factor_provider: None,
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            let code = res.status().as_u16();
            match res.text().await {
                Ok(body) => match body.clone().json_with_path() {
                    Ok(json) => Err(classify_login_error(&json, code)),
                    Err(e) => {
                        log::warn!("{e}: {body}");
                        Err(Error::RequestFailed { status: code })
                    }
                },
                Err(e) => {
                    log::warn!("failed to read response body: {e}");
                    Err(Error::RequestFailed { status: code })
                }
            }
        }
    }

    pub async fn login(
        &self,
        email: &str,
        sso_id: Option<&str>,
        device_id: &str,
        password_hash: &crate::locked::PasswordHash,
        two_factor_token: Option<&str>,
        two_factor_provider: Option<TwoFactorProviderType>,
    ) -> Result<(String, String, String)> {
        let connect_req = match sso_id {
            Some(sso_id) => {
                let (sso_code, sso_code_verifier, callback_url) =
                    self.obtain_sso_code(sso_id).await?;

                ConnectTokenReq {
                    auth: ConnectTokenAuth::AuthCode(ConnectTokenAuthCode {
                        code: sso_code,
                        code_verifier: sso_code_verifier,
                        redirect_uri: callback_url,
                    }),
                    grant_type: "authorization_code".to_string(),
                    scope: "api offline_access".to_string(),
                    client_id: "cli".to_string(),
                    device_type: u32::from(DEVICE_TYPE),
                    device_identifier: device_id.to_string(),
                    device_name: "rbw".to_string(),
                    device_push_token: String::new(),
                    two_factor_token: two_factor_token
                        .map(std::string::ToString::to_string),
                    two_factor_provider: two_factor_provider
                        .map(|ty| ty as u32),
                }
            }
            None => ConnectTokenReq {
                auth: ConnectTokenAuth::Password(ConnectTokenPassword {
                    username: email.to_string(),
                    password: crate::base64::encode(password_hash.hash()),
                }),

                grant_type: "password".to_string(),
                scope: "api offline_access".to_string(),
                client_id: "cli".to_string(),
                device_type: 8,
                device_identifier: device_id.to_string(),
                device_name: "rbw".to_string(),
                device_push_token: String::new(),
                two_factor_token: two_factor_token
                    .map(std::string::ToString::to_string),
                two_factor_provider: two_factor_provider.map(|ty| ty as u32),
            },
        };

        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            let mut connect_res: ConnectTokenRes =
                res.json_with_path().await?;
            let key = connect_res.protected_key()?;
            Ok((connect_res.access_token, connect_res.refresh_token, key))
        } else {
            let code = res.status().as_u16();
            match res.text().await {
                Ok(body) => match body.clone().json_with_path() {
                    Ok(json) => Err(classify_login_error(&json, code)),
                    Err(e) => {
                        log::warn!("{e}: {body}");
                        Err(Error::RequestFailed { status: code })
                    }
                },
                Err(e) => {
                    log::warn!("failed to read response body: {e}");
                    Err(Error::RequestFailed { status: code })
                }
            }
        }
    }

    pub async fn send_email_login(
        &self,
        email: &str,
        device_id: &str,
        sso_email_2fa_session_token: &str,
    ) -> Result<()> {
        let send_email_login_req = SendEmailLoginReq {
            email: email.to_string(),
            device_identifier: device_id.to_string(),
            sso_email_2fa_session_token: sso_email_2fa_session_token
                .to_string(),
        };

        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url("/two-factor/send-email-login"))
            .json(&send_email_login_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            let code = res.status().as_u16();
            log::warn!("{code}: {:?}", res.text().await);
            Err(Error::RequestFailed { status: code })
        }
    }

    async fn obtain_sso_code(
        &self,
        sso_id: &str,
    ) -> Result<(String, String, String)> {
        let state =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);
        let sso_code_verifier =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);

        let mut hasher = sha2::Sha256::new();
        hasher.update(sso_code_verifier.clone());
        let code_challenge =
            crate::base64::encode_url_safe_no_pad(hasher.finalize());

        let port = find_free_port(8065, 8070).await?;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| Error::CreateSSOCallbackServer { err: e })?;

        let callback_server =
            start_sso_callback_server(listener, state.as_str());

        let callback_url =
            "http://localhost:".to_string() + port.to_string().as_str();

        open::that(
            self.ui_url.clone()
                + "/#/sso?clientId="
                + "cli"
                + "&redirectUri="
                + urlencoding::encode(callback_url.as_str())
                    .into_owned()
                    .as_str()
                + "&state="
                + state.as_str()
                + "&codeChallenge="
                + code_challenge.as_str()
                + "&identifier="
                + sso_id,
        )
        .map_err(|e| Error::FailedToOpenWebBrowser { err: e })?;
        // TODO: probably it'd be better to display the URL in the console if the automatic
        // open operation fails, instead of failing the whole process? E.g. docker container
        // case

        let sso_code = callback_server.await?;

        Ok((sso_code, sso_code_verifier, callback_url))
    }

    // Creates a new organization (`rbw org create`), owned by whoever's
    // `access_token` this is -- `encrypted_key` must already be their own
    // org key, RSA-encrypted to their own public key, and
    // `encrypted_collection_name` the default collection's name,
    // symmetric-encrypted with that same (not-yet-encrypted-for-transit)
    // org key. Both are prepared agent-side, since deriving the account's
    // RSA key pair needs the retained private key.
    pub async fn create_org(
        &self,
        access_token: &str,
        name: &str,
        billing_email: &str,
        encrypted_key: &str,
        encrypted_collection_name: &str,
    ) -> Result<String> {
        let req = OrgCreateReq {
            name: name.to_string(),
            billing_email: billing_email.to_string(),
            plan_type: 0,
            key: encrypted_key.to_string(),
            collection_name: encrypted_collection_name.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url("/organizations"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let create_res: OrgCreateRes = res.json_with_path().await?;
                Ok(create_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    pub async fn sync(&self, access_token: &str) -> Result<Synced> {
        let client = self.reqwest_client().await?;
        let res = client
            .get(self.api_url("/sync"))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let sync_res: SyncRes = res.json_with_path().await?;
                let folders = sync_res.folders.clone();
                let ciphers = sync_res
                    .ciphers
                    .iter()
                    .filter_map(|cipher| cipher.to_entry(&folders))
                    .collect();
                let org_keys = sync_res
                    .profile
                    .organizations
                    .iter()
                    .filter_map(|org| {
                        Some((org.id.clone(), org.key.clone()?))
                    })
                    .collect();
                let organizations = sync_res
                    .profile
                    .organizations
                    .iter()
                    .map(|org| crate::db::Organization {
                        id: org.id.clone(),
                        name: org.name.clone(),
                    })
                    .collect();
                let collections = sync_res
                    .collections
                    .iter()
                    .map(|c| crate::db::Collection {
                        id: c.id.clone(),
                        org_id: c.organization_id.clone(),
                        name: c.name.clone(),
                    })
                    .collect();
                let string = |value: &serde_json::Value| {
                    value.as_str().map(str::to_string)
                };
                let account_keys = &sync_res.profile.account_keys;
                let missing = |what: &str| Error::MissingAccountKey {
                    what: what.to_string(),
                };
                Ok(Synced {
                    // Both are also in newer places, which may one day be
                    // the only ones.
                    protected_key: sync_res
                        .profile
                        .key
                        .or_else(|| {
                            string(
                                &sync_res.user_decryption
                                    ["masterPasswordUnlock"]
                                    ["masterKeyEncryptedUserKey"],
                            )
                        })
                        .ok_or_else(|| missing("user key"))?,
                    protected_private_key: sync_res
                        .profile
                        .private_key
                        .or_else(|| {
                            string(
                                &account_keys["publicKeyEncryptionKeyPair"]
                                    ["wrappedPrivateKey"],
                            )
                        })
                        .ok_or_else(|| missing("private key"))?,
                    protected_org_keys: org_keys,
                    protected_signing_key: string(
                        &account_keys["signatureKeyPair"]
                            ["wrappedSigningKey"],
                    ),
                    security_state: string(
                        &account_keys["securityState"]["securityState"],
                    ),
                    upgrade_token: serde_json::from_value(
                        sync_res.user_decryption["v2UpgradeToken"].clone(),
                    )
                    .ok(),
                    entries: ciphers,
                    collections,
                    organizations,
                })
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // Permanently deletes every entry in the caller's personal vault in a
    // single server-side call (`rbw purge`), rather than a client-driven
    // loop of individual deletes. `master_password_hash` re-proves
    // knowledge of the master password, matching how `login` re-proves it
    // to authenticate -- both send the same base64-encoded PBKDF2/Argon2
    // hash, never the password itself.
    pub async fn purge_vault(
        &self,
        access_token: &str,
        master_password_hash: &str,
    ) -> Result<()> {
        let req = PurgeReq {
            master_password_hash: master_password_hash.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url("/ciphers/purge"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // Permanently deletes an entire organization (`rbw org delete`),
    // re-proving the master password the same way `purge_vault` does.
    // `DELETE /organizations/{id}`: Vaultwarden 1.37 dropped the older
    // `POST .../delete` alias, and Bitwarden's server accepts both.
    pub async fn delete_org(
        &self,
        access_token: &str,
        org_id: &str,
        master_password_hash: &str,
    ) -> Result<()> {
        let req = PurgeReq {
            master_password_hash: master_password_hash.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .delete(self.api_url(&format!("/organizations/{org_id}")))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // POSTs a master key change (`rbw security`: password, KDF or key
    // rotation) to `path`. The bodies are built in `crate::actions`, as
    // JSON rather than typed structs, since key rotation has to round-trip
    // ciphers as the server sent them.
    pub async fn post_master_key_change(
        &self,
        access_token: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<()> {
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(body)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT => {
                Ok(())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // GETs `path` as untyped JSON, for key rotation (see
    // `post_master_key_change`).
    pub async fn get_json(
        &self,
        access_token: &str,
        path: &str,
    ) -> Result<serde_json::Value> {
        let client = self.reqwest_client().await?;
        let res = client
            .get(self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => res.json_with_path().await,
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    pub fn add(
        &self,
        access_token: &str,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_id: Option<&str>,
    ) -> Result<String> {
        self.add_with_reprompt(
            access_token,
            name,
            data,
            fields,
            notes,
            folder_id,
            false,
        )
    }

    pub fn add_with_reprompt(
        &self,
        access_token: &str,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_id: Option<&str>,
        reprompt: bool,
    ) -> Result<String> {
        self.add_in(
            access_token,
            name,
            data,
            fields,
            notes,
            folder_id,
            reprompt,
            None,
        )
    }

    // `add_with_reprompt`, optionally creating the item in organization
    // `org_id`'s collections `collection_ids` (its fields must then be
    // encrypted with that organization's key). Bitwarden and Vaultwarden
    // take such an item at `POST /ciphers/create`, in one request.
    #[allow(clippy::too_many_arguments)]
    pub fn add_in(
        &self,
        access_token: &str,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_id: Option<&str>,
        reprompt: bool,
        organization: Option<(&str, &[String])>,
    ) -> Result<String> {
        let (ty, login, card, identity, secure_note, ssh_key, documents) =
            cipher_type_and_fields(data)?;
        let req = CiphersPostReq {
            ty,
            folder_id: folder_id.map(std::string::ToString::to_string),
            organization_id: organization
                .map(|(org_id, _)| org_id.to_string()),
            name: name.to_string(),
            notes: notes.map(std::string::ToString::to_string),
            login,
            card,
            identity,
            fields: fields
                .iter()
                .map(|field| CipherField {
                    ty: field.ty,
                    name: field.name.clone(),
                    value: field.value.clone(),
                    linked_id: field.linked_id,
                })
                .collect(),
            secure_note,
            ssh_key,
            documents,
            reprompt: reprompt.then_some(CipherRepromptType::Password),
            encrypted_for: user_id_from_access_token(access_token),
        };
        let personal = if organization.is_none() {
            Some(prepare_item(None, &req)?)
        } else {
            None
        };
        let client = self.blocking_client()?;
        let request = if let Some((_, collection_ids)) = organization {
            client.post(self.api_url("/ciphers/create")).json(
                &CipherCreateReq {
                    cipher: req,
                    collection_ids: collection_ids.to_vec(),
                },
            )
        } else {
            client.post(self.api_url("/ciphers")).json(&personal)
        };
        let res = request
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        let status = res.status();
        match status {
            reqwest::StatusCode::OK => {
                let cipher_res: CipherCreateRes = res.json_with_path()?;
                Ok(cipher_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = status.as_u16();
                let body = res.text().unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // One cipher's create/edit `/ciphers/{id}` request, minus the id/org/
    // folder placement, into an `ImportCipherReq` -- shared by
    // `import_ciphers`/`import_organization_ciphers` below.
    fn import_cipher_req(
        entry: &crate::actions::ImportCipherEntry,
        organization_id: Option<String>,
        folder_id: Option<String>,
        encrypted_for: Option<String>,
    ) -> Result<ImportCipherReq> {
        let (ty, login, card, identity, secure_note, ssh_key, documents) =
            cipher_type_and_fields(&entry.data)?;
        Ok(ImportCipherReq {
            ty,
            folder_id,
            organization_id,
            name: entry.name.clone(),
            notes: entry.notes.clone(),
            login,
            card,
            identity,
            fields: entry
                .fields
                .iter()
                .map(|field| CipherField {
                    ty: field.ty,
                    name: field.name.clone(),
                    value: field.value.clone(),
                    linked_id: field.linked_id,
                })
                .collect(),
            secure_note,
            ssh_key,
            documents,
            password_history: entry
                .history
                .iter()
                .map(CiphersPutReqHistory::new)
                .collect(),
            reprompt: entry.reprompt.then_some(CipherRepromptType::Password),
            favorite: entry.favorite,
            encrypted_for,
        })
    }

    // Bulk-creates every entry in the account's personal vault in a single
    // request -- the same `POST /ciphers/import` the official clients'
    // importer uses (confirmed against both the Bitwarden and Vaultwarden
    // server source). Each entry's (already resolved-or-created)
    // `folder_id` is deduplicated into the shared `folders` array with
    // index-based `folderRelationships`, exactly matching the wire format;
    // entries with no folder simply have no relationship entry.
    pub fn import_ciphers(
        &self,
        access_token: &str,
        entries: &[crate::actions::ImportCipherEntry],
    ) -> Result<()> {
        let mut folder_ids: Vec<String> = Vec::new();
        let mut folder_relationships = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            if let Some(folder_id) = &entry.folder_id {
                let folder_index = folder_ids
                    .iter()
                    .position(|id| id == folder_id)
                    .unwrap_or_else(|| {
                        folder_ids.push(folder_id.clone());
                        folder_ids.len() - 1
                    });
                folder_relationships.push(ImportKvpReq {
                    key: index,
                    value: folder_index,
                });
            }
        }

        let req = ImportCiphersReq {
            ciphers: entries
                .iter()
                .map(|entry| {
                    Self::import_cipher_req(
                        entry,
                        None,
                        None,
                        user_id_from_access_token(access_token),
                    )
                })
                .collect::<Result<_>>()?,
            folders: folder_ids
                .into_iter()
                .map(|id| ImportFolderReq {
                    id: Some(id),
                    name: String::new(),
                })
                .collect(),
            folder_relationships,
        };

        let mut req = to_json(&req)?;
        req["ciphers"] = match req["ciphers"].take() {
            serde_json::Value::Array(items) => prepare_items(
                items.into_iter().map(|item| (None, item)).collect(),
            )?
            .into(),
            other => other,
        };
        self.post_import(access_token, "/ciphers/import", &req)
    }

    // Bulk-creates every entry directly into one organization (optionally
    // across several of its collections at once) in a single request --
    // `POST /ciphers/import-organization`, the org-scoped sibling of
    // `import_ciphers` the official clients' org-level import feature
    // uses. Every `collection_id` an entry names is expected to already
    // exist (resolved by the caller) -- this never asks the server to
    // create a new collection, so it never needs the elevated permissions
    // that path requires.
    pub fn import_organization_ciphers(
        &self,
        access_token: &str,
        org_id: &str,
        entries: &[crate::actions::ImportCipherEntry],
    ) -> Result<()> {
        let mut collection_ids: Vec<String> = Vec::new();
        let mut collection_relationships = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            for collection_id in &entry.collection_ids {
                let collection_index = collection_ids
                    .iter()
                    .position(|id| id == collection_id)
                    .unwrap_or_else(|| {
                        collection_ids.push(collection_id.clone());
                        collection_ids.len() - 1
                    });
                collection_relationships.push(ImportKvpReq {
                    key: index,
                    value: collection_index,
                });
            }
        }

        let req = ImportOrganizationCiphersReq {
            ciphers: entries
                .iter()
                .map(|entry| {
                    Self::import_cipher_req(
                        entry,
                        Some(org_id.to_string()),
                        None,
                        user_id_from_access_token(access_token),
                    )
                })
                .collect::<Result<_>>()?,
            collections: collection_ids
                .into_iter()
                .map(|id| ImportCollectionReq {
                    id: Some(id),
                    name: String::new(),
                    external_id: None,
                    groups: Vec::new(),
                    users: Vec::new(),
                })
                .collect(),
            collection_relationships,
        };

        self.post_import(
            access_token,
            &format!("/ciphers/import-organization?organizationId={org_id}"),
            &req,
        )
    }

    fn post_import(
        &self,
        access_token: &str,
        path: &str,
        req: &impl serde::Serialize,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .post(self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        let status = res.status();
        match status {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = status.as_u16();
                let body = res.text().unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    pub fn edit(
        &self,
        access_token: &str,
        id: &str,
        org_id: Option<&str>,
        key: Option<&str>,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_uuid: Option<&str>,
        history: &[crate::db::HistoryEntry],
        meta: &crate::db::CipherWriteMeta<'_>,
    ) -> Result<()> {
        let req = cipher_put_req(
            access_token,
            org_id,
            key,
            name,
            data,
            fields,
            notes,
            folder_uuid,
            history,
            meta,
        )?;
        let path = format!("/ciphers/{id}");
        if org_id.is_some() {
            return self.put_cipher(access_token, &path, &req);
        }
        self.put_cipher(access_token, &path, &prepare_item(Some(id), &req)?)
    }

    // Moves a personal item into an organization and its collections
    // (Bitwarden's "share"): the item comes already encrypted with the
    // organization's key, and so do its attachments' names and keys, which
    // `attachments` carries by attachment id. Unlike a plain edit, which
    // the official server refuses to move between owners, both Bitwarden
    // and Vaultwarden accept this, and it needs at least one collection.
    pub fn share(
        &self,
        id: &str,
        access_token: &str,
        org_id: Option<&str>,
        key: Option<&str>,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_uuid: Option<&str>,
        history: &[crate::db::HistoryEntry],
        meta: &crate::db::CipherWriteMeta<'_>,
        attachments: &[crate::db::SharedAttachment],
        collection_ids: &[String],
    ) -> Result<()> {
        let mut cipher = cipher_put_req(
            access_token,
            org_id,
            key,
            name,
            data,
            fields,
            notes,
            folder_uuid,
            history,
            meta,
        )?;
        cipher.attachments2 = Some(
            attachments
                .iter()
                .map(|a| {
                    (
                        a.id.clone(),
                        CipherAttachment2 {
                            file_name: a.file_name.clone(),
                            key: a.key.clone(),
                        },
                    )
                })
                .collect(),
        );
        let req = CipherShareReq {
            cipher,
            collection_ids: collection_ids.to_vec(),
        };
        self.put_cipher(access_token, &format!("/ciphers/{id}/share"), &req)
    }

    fn put_cipher(
        &self,
        access_token: &str,
        path: &str,
        req: &impl serde::Serialize,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        let status = res.status();
        match status {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = status.as_u16();
                let body = res.text().unwrap_or_default();
                if status == reqwest::StatusCode::CONFLICT
                    || (status == reqwest::StatusCode::BAD_REQUEST
                        && body.to_ascii_lowercase().contains("out of date"))
                {
                    return Err(Error::CipherRevisionConflict);
                }
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // Soft delete (move to trash): both official Bitwarden and Vaultwarden
    // treat the bare `DELETE /ciphers/{id}` as a *permanent*, unrecoverable
    // delete -- the trash-recoverable soft delete is this PUT route
    // instead (confirmed against bitwarden/server's CiphersController.cs
    // `PutDelete`/`SoftDeleteAsync` and vaultwarden's `delete_cipher_put`).
    pub fn remove(&self, access_token: &str, id: &str) -> Result<()> {
        self.cipher_op_with_admin_fallback(
            access_token,
            reqwest::Method::PUT,
            &format!("/ciphers/{id}/delete"),
            &format!("/ciphers/{id}/delete-admin"),
        )
    }

    // The actual permanent, unrecoverable delete -- bypasses trash
    // entirely (or purges an entry already in it). This is what the bare
    // `DELETE /ciphers/{id}` route really does; see `remove()`'s comment.
    // Only reachable via `rbw remove --force`.
    pub fn delete_permanently(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<()> {
        self.cipher_op_with_admin_fallback(
            access_token,
            reqwest::Method::DELETE,
            &format!("/ciphers/{id}"),
            &format!("/ciphers/{id}/admin"),
        )
    }

    // Trashing, restoring or deleting an organization item can be refused
    // on the user endpoint even though the user may do it as an owner or
    // admin of the organization: the server only checks the item's
    // collections there (400 "You do not have permissions to ...", or 404
    // without access to any of them), while the `-admin` variant -- what
    // the web vault's admin console calls -- checks the organization role.
    // So retry a refused call there once. The server still enforces the
    // role; if it refuses that too, report the original error, which is
    // the one that applies to an ordinary member or a personal item.
    fn cipher_op_with_admin_fallback(
        &self,
        access_token: &str,
        method: reqwest::Method,
        path: &str,
        admin_path: &str,
    ) -> Result<()> {
        match self.cipher_op(access_token, method.clone(), path) {
            Err(Error::RequestFailed {
                status: status @ (400 | 403 | 404),
            }) => self.cipher_op(access_token, method, admin_path).map_err(
                |admin_error| match admin_error {
                    Error::RequestUnauthorized => admin_error,
                    _ => Error::RequestFailed { status },
                },
            ),
            result => result,
        }
    }

    fn cipher_op(
        &self,
        access_token: &str,
        method: reqwest::Method,
        path: &str,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .request(method, self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT => {
                Ok(())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn archive(&self, access_token: &str, id: &str) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/ciphers/{id}/archive")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn unarchive(&self, access_token: &str, id: &str) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/ciphers/{id}/unarchive")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn archive_multiple(
        &self,
        access_token: &str,
        ids: &[String],
    ) -> Result<()> {
        let req = CipherIdsReq { ids: ids.to_vec() };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url("/ciphers/archive"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn unarchive_multiple(
        &self,
        access_token: &str,
        ids: &[String],
    ) -> Result<()> {
        let req = CipherIdsReq { ids: ids.to_vec() };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url("/ciphers/unarchive"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn restore(&self, access_token: &str, id: &str) -> Result<()> {
        self.cipher_op_with_admin_fallback(
            access_token,
            reqwest::Method::PUT,
            &format!("/ciphers/{id}/restore"),
            &format!("/ciphers/{id}/restore-admin"),
        )
    }

    pub fn restore_multiple(
        &self,
        access_token: &str,
        ids: &[String],
    ) -> Result<()> {
        let req = CipherIdsReq { ids: ids.to_vec() };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url("/ciphers/restore"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn delete_attachment(
        &self,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .delete(self.api_url(&format!(
                "/ciphers/{cipher_id}/attachment/{attachment_id}"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn edit_collections(
        &self,
        access_token: &str,
        id: &str,
        collection_ids: &[String],
    ) -> Result<()> {
        let req = CiphersCollectionsPutReq {
            collection_ids: collection_ids.to_vec(),
        };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/ciphers/{id}/collections")))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn attachment_url(
        &self,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<String> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url(&format!(
                "/ciphers/{cipher_id}/attachment/{attachment_id}"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let res: AttachmentDataRes = res.json_with_path()?;
                Ok(res.url)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    // Upload a file as an attachment using the two-step v2 flow: first reserve
    // an upload slot (which returns where/how to upload), then send the bytes
    // either to Azure blob storage (bitwarden.com) or back to the API as a
    // multipart POST (self-hosted "direct" uploads). The old single-step
    // /attachment endpoint has been removed from bitwarden.com.
    pub fn create_attachment(
        &self,
        access_token: &str,
        cipher_id: &str,
        encrypted_filename: &str,
        encrypted_key: &str,
        encrypted_data: Vec<u8>,
    ) -> Result<()> {
        let client = self.blocking_client()?;

        // Step 1: reserve an upload slot.
        let req = AttachmentUploadDataReq {
            file_name: encrypted_filename.to_string(),
            key: encrypted_key.to_string(),
            file_size: i64::try_from(encrypted_data.len())
                .unwrap_or(i64::MAX),
        };
        let res = client
            .post(
                self.api_url(&format!("/ciphers/{cipher_id}/attachment/v2")),
            )
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        let upload: AttachmentUploadDataRes = match res.status() {
            reqwest::StatusCode::OK => res.json_with_path()?,
            reqwest::StatusCode::UNAUTHORIZED => {
                return Err(Error::RequestUnauthorized)
            }
            status => return Err(request_failed(res, status)),
        };

        // Step 2: upload the encrypted bytes where step 1 told us to.
        let res = if upload.file_upload_type == 1 {
            // Azure blob: PUT the bytes to the returned SAS URL.
            client
                .put(&upload.url)
                .header("x-ms-blob-type", "BlockBlob")
                .body(encrypted_data)
                .send()
                .map_err(|source| Error::Reqwest { source })?
        } else {
            // Direct: POST the bytes as multipart back to the API.
            let url = if upload.url.starts_with("http") {
                upload.url
            } else {
                self.api_url(&format!(
                    "/ciphers/{cipher_id}/attachment/{}",
                    upload.attachment_id
                ))
            };
            let form = reqwest::blocking::multipart::Form::new().part(
                "data",
                reqwest::blocking::multipart::Part::bytes(encrypted_data)
                    .file_name("blob")
                    .mime_str("application/octet-stream")
                    .map_err(|source| Error::Reqwest { source })?,
            );
            client
                .post(url)
                .header("Authorization", format!("Bearer {access_token}"))
                .multipart(form)
                .send()
                .map_err(|source| Error::Reqwest { source })?
        };

        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            status => Err(request_failed(res, status)),
        }
    }

    pub fn download_attachment(&self, url: &str) -> Result<Vec<u8>> {
        let client = self.blocking_client()?;
        let res = client
            .get(url)
            .header("cache", "no-cache")
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => res
                .bytes()
                .map(|bytes| bytes.to_vec())
                .map_err(|source| Error::Reqwest { source }),
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    // Organization names (unlike collection names) are plaintext, not
    // per-org-key-encrypted -- see the `Organization` doc comment in db.rs.
    // billing_email is required by the server on every update even though
    // this command only ever changes the name; callers pass through
    // whatever the org's current billing email already is.
    pub fn rename_org(
        &self,
        access_token: &str,
        org_id: &str,
        name: &str,
        billing_email: &str,
    ) -> Result<()> {
        let req = OrgUpdateReq {
            name: name.to_string(),
            billing_email: billing_email.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/organizations/{org_id}")))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn rename_collection(
        &self,
        access_token: &str,
        org_id: &str,
        collection_id: &str,
        encrypted_name: &str,
    ) -> Result<()> {
        let req = CollectionPutReq {
            name: encrypted_name.to_string(),
            organization_id: org_id.to_string(),
            external_id: None,
            groups: vec![],
            users: vec![],
        };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!(
                "/organizations/{org_id}/collections/{collection_id}"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn create_collection(
        &self,
        access_token: &str,
        org_id: &str,
        encrypted_name: &str,
    ) -> Result<String> {
        let req = CollectionPutReq {
            name: encrypted_name.to_string(),
            organization_id: org_id.to_string(),
            external_id: None,
            groups: vec![],
            users: vec![],
        };
        let client = self.blocking_client()?;
        let res = client
            .post(
                self.api_url(&format!("/organizations/{org_id}/collections")),
            )
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let collection_res: CollectionCreateRes =
                    res.json_with_path()?;
                Ok(collection_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn delete_collection(
        &self,
        access_token: &str,
        org_id: &str,
        collection_id: &str,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .delete(self.api_url(&format!(
                "/organizations/{org_id}/collections/{collection_id}"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn org_users(
        &self,
        access_token: &str,
        org_id: &str,
    ) -> Result<Vec<OrgUser>> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url(&format!("/organizations/{org_id}/users")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let users_res: OrgUsersRes = res.json_with_path()?;
                Ok(users_res
                    .data
                    .into_iter()
                    .map(|u| OrgUser {
                        id: u.id,
                        user_id: u.user_id,
                        email: u.email,
                        status: u.status,
                        role: u.role,
                        access_all: u.access_all,
                    })
                    .collect())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    // Invites a user by email into an org (`rbw org invite`). No key
    // material changes hands here -- the invitee hasn't accepted yet, so
    // there's nothing to encrypt to them until `confirm_org_user`.
    pub fn invite_org_user(
        &self,
        access_token: &str,
        org_id: &str,
        email: &str,
        role: i32,
    ) -> Result<()> {
        let req = OrgInviteReq {
            emails: vec![email.to_string()],
            ty: role,
            access_all: true,
            collections: vec![],
            groups: vec![],
        };
        let client = self.blocking_client()?;
        let res =
            client
                .post(self.api_url(&format!(
                    "/organizations/{org_id}/users/invite"
                )))
                .header("Authorization", format!("Bearer {access_token}"))
                .json(&req)
                .send()
                .map_err(|source| Error::Reqwest { source })?;
        let status = res.status();
        match status {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = status.as_u16();
                let body = res.text().unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    pub fn remove_org_user(
        &self,
        access_token: &str,
        org_id: &str,
        user_id: &str,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res =
            client
                .delete(self.api_url(&format!(
                    "/organizations/{org_id}/users/{user_id}"
                )))
                .header("Authorization", format!("Bearer {access_token}"))
                .send()
                .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    // Accepts an org invite (`rbw org accept`), called by the invitee
    // using their own token -- `org_id`/`user_id`/`token` all come
    // straight from the invite link/email (`organizationId`,
    // `organizationUserId`, and `token` query params respectively), since
    // an invited-but-not-yet-accepted user generally can't look any of
    // that up for themselves. No key material is involved; that only
    // happens once the *inviter* confirms them afterward.
    pub fn accept_org_invite(
        &self,
        access_token: &str,
        org_id: &str,
        user_id: &str,
        token: &str,
    ) -> Result<()> {
        let req = OrgAcceptReq {
            token: token.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .post(self.api_url(&format!(
                "/organizations/{org_id}/users/{user_id}/accept"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // Fetches a user's RSA public key (raw DER, base64-encoded), needed to
    // encrypt the org key to them in `confirm_org_user`. Deliberately not
    // org-scoped in the API itself -- it's a general user lookup.
    pub fn user_public_key(
        &self,
        access_token: &str,
        user_id: &str,
    ) -> Result<String> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url(&format!("/users/{user_id}/public-key")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let key_res: UserPublicKeyRes = res.json_with_path()?;
                Ok(key_res.public_key)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // Confirms a member who has accepted their invite (`rbw org confirm`),
    // re-encrypting the org's key to their now-known public key.
    // `encrypted_key` must already be prepared that way -- done
    // agent-side, since it needs the org key already cached from unlock.
    pub async fn confirm_org_user(
        &self,
        access_token: &str,
        org_id: &str,
        user_id: &str,
        encrypted_key: &str,
    ) -> Result<()> {
        let req = OrgConfirmReq {
            key: encrypted_key.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url(&format!(
                "/organizations/{org_id}/users/{user_id}/confirm"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => {
                let code = res.status().as_u16();
                let body = res.text().await.unwrap_or_default();
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    pub fn collections_details(
        &self,
        access_token: &str,
        org_id: &str,
    ) -> Result<Vec<CollectionDetail>> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url(&format!(
                "/organizations/{org_id}/collections/details"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let details_res: CollectionDetailsRes =
                    res.json_with_path()?;
                Ok(details_res
                    .data
                    .into_iter()
                    .map(|c| CollectionDetail {
                        id: c.id,
                        external_id: c.external_id,
                        groups: c.groups,
                        users: c
                            .users
                            .into_iter()
                            .map(|u| CollectionUser {
                                id: u.id,
                                read_only: u.read_only,
                                hide_passwords: u.hide_passwords,
                                manage: u.manage,
                            })
                            .collect(),
                    })
                    .collect())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn set_collection_users(
        &self,
        access_token: &str,
        org_id: &str,
        collection_id: &str,
        encrypted_name: &str,
        external_id: Option<&str>,
        groups: &[serde_json::Value],
        users: &[CollectionUser],
    ) -> Result<()> {
        let users: Vec<serde_json::Value> = users
            .iter()
            .map(|u| {
                serde_json::json!({
                    "id": u.id,
                    "readOnly": u.read_only,
                    "hidePasswords": u.hide_passwords,
                    "manage": u.manage,
                })
            })
            .collect();
        let req = CollectionPutReq {
            name: encrypted_name.to_string(),
            organization_id: org_id.to_string(),
            external_id: external_id.map(std::string::ToString::to_string),
            groups: groups.to_vec(),
            users,
        };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!(
                "/organizations/{org_id}/collections/{collection_id}"
            )))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn folders(
        &self,
        access_token: &str,
    ) -> Result<Vec<(String, String)>> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersRes = res.json_with_path()?;
                Ok(folders_res
                    .data
                    .iter()
                    .map(|folder| (folder.id.clone(), folder.name.clone()))
                    .collect())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn create_folder(
        &self,
        access_token: &str,
        name: &str,
    ) -> Result<String> {
        let req = FoldersPostReq {
            name: name.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .post(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersResData = res.json_with_path()?;
                Ok(folders_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    /// Anonymous access to a Send (`rbw send receive`): a POST that needs
    /// no login. `path` is `/sends/access/{access id}` for the Send itself
    /// and `/sends/{send id}/access/file/{file id}` for a file's download
    /// link; `password_hash` is the Send password, hashed with the key
    /// material from the URL. Failures carry the status and the server's
    /// message, so the caller can tell a missing Send from a wrong password.
    pub fn send_access(
        &self,
        path: &str,
        password_hash: Option<&str>,
    ) -> Result<serde_json::Value> {
        let client = self.blocking_client()?;
        let res = client
            .post(self.api_url(path))
            .json(&serde_json::json!({ "password": password_hash }))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        let status = res.status();
        if status.is_success() {
            return res.json_with_path();
        }
        let mut body = res.text().unwrap_or_default();
        body.truncate(300);
        Err(if body.is_empty() {
            Error::RequestFailed {
                status: status.as_u16(),
            }
        } else {
            Error::RequestFailedWithBody {
                status: status.as_u16(),
                body,
            }
        })
    }

    pub fn rename_folder(
        &self,
        access_token: &str,
        folder_id: &str,
        encrypted_name: &str,
    ) -> Result<()> {
        let req = FoldersPostReq {
            name: encrypted_name.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/folders/{folder_id}")))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    /// Deletes a folder. Bitwarden keeps the items that were in it and
    /// moves them to "No folder".
    pub fn delete_folder(
        &self,
        access_token: &str,
        folder_id: &str,
    ) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .delete(self.api_url(&format!("/folders/{folder_id}")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK | reqwest::StatusCode::NO_CONTENT => {
                Ok(())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<(String, Option<String>)> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let connect_res: ConnectRefreshTokenRes =
                    res.json_with_path()?;
                Ok((connect_res.access_token, connect_res.refresh_token))
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            s => {
                let code = s.as_u16();
                let body = res.text().unwrap_or_default();
                log::warn!("refresh token exchange failed ({code}): {body}");
                if let Ok(error_res) =
                    serde_json::from_str::<ConnectErrorRes>(&body)
                {
                    if error_res.error == "invalid_grant" {
                        return Err(Error::SessionExpired);
                    }
                }
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    pub async fn exchange_refresh_token_async(
        &self,
        refresh_token: &str,
    ) -> Result<(String, Option<String>)> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let connect_res: ConnectRefreshTokenRes =
                    res.json_with_path().await?;
                Ok((connect_res.access_token, connect_res.refresh_token))
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            s => {
                let code = s.as_u16();
                let body = res.text().await.unwrap_or_default();
                log::warn!("refresh token exchange failed ({code}): {body}");
                if let Ok(error_res) =
                    serde_json::from_str::<ConnectErrorRes>(&body)
                {
                    if error_res.error == "invalid_grant" {
                        return Err(Error::SessionExpired);
                    }
                }
                if body.is_empty() {
                    Err(Error::RequestFailed { status: code })
                } else {
                    Err(Error::RequestFailedWithBody { status: code, body })
                }
            }
        }
    }

    // Send requests use the same configured endpoint, client identity and headers.
    pub fn send_request(
        &self,
        access_token: &str,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        file: Option<(&[u8], &str)>,
    ) -> Result<serde_json::Value> {
        crate::tls::install_default_crypto_provider();
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = &self.client_cert_path {
            let pem = std::fs::read(path).map_err(|source| {
                Error::LoadClientCert {
                    source,
                    file: path.clone(),
                }
            })?;
            builder =
                builder.identity(reqwest::Identity::from_pem(&pem).map_err(
                    |source| Error::CreateReqwestClient { source },
                )?);
        }
        let client = builder
            .build()
            .map_err(|source| Error::CreateReqwestClient { source })?;
        let mut request = client
            .request(
                reqwest::Method::from_bytes(method.as_bytes())
                    .expect("static HTTP method"),
                self.api_url(path),
            )
            .bearer_auth(access_token)
            .header("Bitwarden-Client-Name", BITWARDEN_CLIENT)
            .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
            .header("Device-Type", DEVICE_TYPE.to_string());
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some((bytes, name)) = file {
            // Vaultwarden only treats a part with a content type as a file
            // and compares its file name byte for byte with the Send's
            // encrypted name, so the name (base64 plus `|`, nothing that
            // needs escaping) must not be percent-encoded either.
            let part =
                reqwest::blocking::multipart::Part::bytes(bytes.to_vec())
                    .file_name(name.to_owned())
                    .mime_str("application/octet-stream")
                    .map_err(|source| Error::Reqwest { source })?;
            request = request.multipart(
                reqwest::blocking::multipart::Form::new()
                    .percent_encode_noop()
                    .part("data", part),
            );
        }
        let response =
            request.send().map_err(|source| Error::Reqwest { source })?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(Error::RequestUnauthorized);
        }
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().unwrap_or_default();
            return Err(if body.is_empty() {
                Error::RequestFailed { status }
            } else {
                Error::RequestFailedWithBody { status, body }
            });
        }
        let bytes = response
            .bytes()
            .map_err(|source| Error::Reqwest { source })?;
        if bytes.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        // Existing API response parsing reports paths, never the response body.
        serde_json::from_slice(&bytes)
            .map_err(|_| Error::RequestFailed { status: 502 })
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn identity_url(&self, path: &str) -> String {
        format!("{}{}", self.identity_url, path)
    }
}

async fn find_free_port(bottom: u16, top: u16) -> Result<u16> {
    for port in bottom..top {
        if tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(port);
        }
    }

    Err(Error::FailedToFindFreePort {
        range: format!("({bottom}..{top})"),
    })
}

#[derive(Clone)]
struct SSOHandlerState {
    state: String,
    sender: tokio::sync::mpsc::Sender<Result<String>>,
}

async fn start_sso_callback_server(
    listener: tokio::net::TcpListener,
    state: &str,
) -> Result<String> {
    let (shut_sender, shut_receiver) = tokio::sync::mpsc::channel(1);
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);

    let sso_handler_state = std::sync::Arc::new(SSOHandlerState {
        state: state.to_string(),
        sender: shut_sender,
    });

    let app = axum::Router::new()
        .route("/", axum::routing::get(handle_sso_callback))
        .with_state(sso_handler_state);

    axum::serve(listener, app)
        .with_graceful_shutdown(sso_server_graceful_shutdown(
            sender,
            shut_receiver,
        ))
        .await
        .map_err(|e| Error::FailedToProcessSSOCallback {
            msg: e.to_string(),
        })?;

    receiver.recv().await.unwrap()
}

async fn sso_server_graceful_shutdown(
    sender: tokio::sync::mpsc::Sender<Result<String>>,
    mut receiver: tokio::sync::mpsc::Receiver<Result<String>>,
) {
    sender.send(receiver.recv().await.unwrap()).await.unwrap();
}

async fn handle_sso_callback(
    axum::extract::State(state): axum::extract::State<
        std::sync::Arc<SSOHandlerState>,
    >,
    axum::extract::Query(params): axum::extract::Query<
        std::collections::HashMap<String, String>,
    >,
) -> axum::http::Response<String> {
    match sso_query_code(&params, state.state.as_str()) {
        Ok(sso_code) => {
            state.sender.send(Ok(sso_code)).await.unwrap();

            axum::http::Response::builder().status(axum::http::StatusCode::OK).
            body(
                "<html><head><title>Success | rbw</title></head><body> \
                  <h1>Successfully authenticated with rbw</h1> \
                  <p>You may now close this tab and return to the terminal.</p> \
                  </body></html>".to_string()).unwrap()
        }
        Err(e) => {
            state.sender.send(Err(e)).await.unwrap();

            axum::http::Response::builder().status(axum::http::StatusCode::BAD_REQUEST).
            body(
                "<html><head><title>Failed | rbw</title></head><body> \
                  <h1>Something went wrong logging into the rbw</h1> \
                  <p>You may now close this tab and return to the terminal.</p> \
                  </body></html>".to_string()).unwrap()
        }
    }
}

fn sso_query_code(
    params: &std::collections::HashMap<String, String>,
    state: &str,
) -> Result<String> {
    let sso_code =
        params
            .get("code")
            .ok_or(Error::FailedToProcessSSOCallback {
                msg: "Could not obtain code from the URL".to_string(),
            })?;

    let received_state =
        params
            .get("state")
            .ok_or(Error::FailedToProcessSSOCallback {
                msg: "Could not obtain state from the URL".to_string(),
            })?;

    if received_state.split("_identifier=").next().unwrap() != state {
        return Err(Error::FailedToProcessSSOCallback {
            msg: format!("SSO callback states do not match, sent: {state}, received: {received_state}"),
        });
    }

    Ok(sso_code.clone())
}

fn classify_login_error(error_res: &ConnectErrorRes, code: u16) -> Error {
    let error_desc = error_res.error_description.clone();
    let error_desc = error_desc.as_deref();
    match error_res.error.as_str() {
        "invalid_grant" => match error_desc {
            Some("invalid_username_or_password") => {
                if let Some(error_model) = error_res.error_model.as_ref() {
                    let message = error_model.message.as_str().to_string();
                    return Error::IncorrectPassword { message };
                }
            }
            Some("Two factor required.") => {
                if let Some(providers) = error_res.provider_types() {
                    return Error::TwoFactorRequired {
                        providers,
                        webauthn: error_res
                            .two_factor_providers2
                            .as_ref()
                            .and_then(|providers| providers.get("7"))
                            .filter(|value| !value.is_null())
                            .cloned(),
                        sso_email_2fa_session_token: error_res
                            .sso_email_2fa_session_token
                            .clone(),
                    };
                }
            }
            Some("Captcha required.") => {
                return Error::RegistrationRequired;
            }
            _ => {}
        },
        "invalid_client" => {
            return Error::IncorrectApiKey;
        }
        ""
            // bitwarden_rs returns an empty error and error_description for
            // this case, for some reason
            if (error_desc.is_none() || error_desc == Some("")) => {
                if let Some(error_model) = error_res.error_model.as_ref() {
                    let message = error_model.message.as_str().to_string();
                    match message.as_str() {
                        "Username or password is incorrect. Try again"
                        | "TOTP code is not a number" => {
                            return Error::IncorrectPassword { message };
                        }
                        s => {
                            if s.starts_with(
                                "Invalid TOTP code! Server time: ",
                            ) {
                                return Error::IncorrectPassword { message };
                            }
                        }
                    }
                }
            }
        _ => {}
    }

    log::warn!("unexpected error received during login: {error_res:?}");
    Error::RequestFailed { status: code }
}

#[cfg(test)]
mod blocking_client_tests {
    use super::*;

    // Every write call goes through `blocking_client`, so it has to carry the
    // Bitwarden client headers and user agent like `reqwest_client` does.
    #[test]
    fn blocking_client_sends_the_bitwarden_client_headers() {
        use std::io::{BufRead as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader =
                std::io::BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                request.push_str(&line.to_ascii_lowercase());
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            request
        });
        let client = Client::new(&base_url, &base_url, &base_url, None);
        client
            .blocking_client()
            .unwrap()
            .get(&base_url)
            .send()
            .unwrap();
        let request = server.join().unwrap();
        assert!(request.contains("bitwarden-client-name: cli"), "{request}");
        assert!(
            request.contains(&format!(
                "bitwarden-client-version: {}",
                BITWARDEN_CLIENT_VERSION.to_ascii_lowercase()
            )),
            "{request}"
        );
        assert!(request.contains("device-type: "), "{request}");
        assert!(request.contains("user-agent: rbw/"), "{request}");
    }

    // Serves one scripted status per request and records "METHOD path".
    fn scripted_server(
        statuses: Vec<u16>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{BufRead as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for status in statuses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader =
                    std::io::BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let mut parts = first.split_whitespace();
                seen.push(format!(
                    "{} {}",
                    parts.next().unwrap(),
                    parts.next().unwrap()
                ));
                write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nconnection: close\r\n\
                    content-length: 0\r\n\r\n"
                )
                .unwrap();
            }
            seen
        });
        (base_url, server)
    }

    #[test]
    fn refused_org_item_operations_retry_the_admin_endpoint() {
        let (base_url, server) =
            scripted_server(vec![400, 200, 404, 200, 200]);
        let client = Client::new(&base_url, &base_url, &base_url, None);
        client.remove("token", "abc").unwrap();
        client.delete_permanently("token", "abc").unwrap();
        client.restore("token", "abc").unwrap();
        assert_eq!(
            server.join().unwrap(),
            [
                "PUT /ciphers/abc/delete",
                "PUT /ciphers/abc/delete-admin",
                "DELETE /ciphers/abc",
                "DELETE /ciphers/abc/admin",
                "PUT /ciphers/abc/restore",
            ]
        );
    }

    #[test]
    fn a_refused_admin_retry_reports_the_original_error() {
        let (base_url, server) = scripted_server(vec![400, 403, 500]);
        let client = Client::new(&base_url, &base_url, &base_url, None);
        assert!(matches!(
            client.remove("token", "abc"),
            Err(Error::RequestFailed { status: 400 })
        ));
        // Other failures are not retried.
        assert!(matches!(
            client.restore("token", "abc"),
            Err(Error::RequestFailed { status: 500 })
        ));
        assert_eq!(
            server.join().unwrap(),
            [
                "PUT /ciphers/abc/delete",
                "PUT /ciphers/abc/delete-admin",
                "PUT /ciphers/abc/restore",
            ]
        );
    }
}

#[cfg(test)]
mod two_factor_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preserves_vaultwarden_webauthn_challenge() {
        let challenge = json!({"challenge": "AQID", "rpId": "vault.example.com", "allowCredentials": []});
        let response: ConnectErrorRes = serde_json::from_value(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["7", "0"],
            "TwoFactorProviders2": {"7": challenge, "0": null},
            "SsoEmail2faSessionToken": "sso-session",
        }))
        .unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            sso_email_2fa_session_token,
        } = classify_login_error(&response, 400)
        else {
            panic!("expected two-factor challenge");
        };
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::WebAuthn,
                TwoFactorProviderType::Authenticator
            ]
        );
        assert_eq!(webauthn, Some(challenge));
        assert_eq!(
            sso_email_2fa_session_token.as_deref(),
            Some("sso-session")
        );
    }

    #[test]
    fn supports_camel_case_metadata_without_legacy_provider_list() {
        let response: ConnectErrorRes = serde_json::from_value(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "twoFactorProviders2": {"7": {"challenge": "AQID"}, "0": null, "99": null},
        })).unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        } = classify_login_error(&response, 400)
        else {
            panic!("expected two-factor challenge");
        };
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::WebAuthn
            ]
        );
        assert!(webauthn.is_some());
    }

    #[test]
    fn retains_legacy_otp_login_without_metadata() {
        let response: ConnectErrorRes = serde_json::from_value(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": [0, 1, 3],
        }))
        .unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        } = classify_login_error(&response, 400)
        else {
            panic!("expected two-factor challenge");
        };
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::Email,
                TwoFactorProviderType::Yubikey
            ]
        );
        assert!(webauthn.is_none());
    }
}
