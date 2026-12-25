use crate::prelude::*;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Entry {
    pub id: String,
    pub org_id: Option<String>,
    pub folder: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub data: EntryData,
    pub fields: Vec<Field>,
    pub notes: Option<String>,
    pub history: Vec<HistoryEntry>,
    pub key: Option<String>,
    pub master_password_reprompt: crate::api::CipherRepromptType,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub archived_date: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    // Server-side last-modified timestamp (RFC 3339), absent in local
    // databases synced before rbw started storing it.
    #[serde(default)]
    pub revision_date: Option<String>,
    // The item as V2 accounts store it, sealed in one piece (see
    // `crate::blob`). The other fields are filled in from it as soon as the
    // account is unlocked; until then the name is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

/// Metadata that must survive a full cipher replacement.
#[derive(Debug, Clone, Copy)]
pub struct CipherWriteMeta<'a> {
    pub reprompt: crate::api::CipherRepromptType,
    pub favorite: bool,
    pub archived_date: Option<&'a str>,
    pub last_known_revision_date: Option<&'a str>,
}

impl Entry {
    /// Whether the item is still sealed, with nothing in here to show.
    pub fn is_sealed(&self) -> bool {
        self.blob.is_some() && self.name.is_empty()
    }

    pub fn cipher_write_meta(&self) -> CipherWriteMeta<'_> {
        CipherWriteMeta {
            reprompt: self.master_password_reprompt,
            favorite: self.favorite,
            archived_date: self.archived_date.as_deref(),
            last_known_revision_date: self.revision_date.as_deref(),
        }
    }

    /// Like `cipher_write_meta`, but with reprompt set as an editor asked
    /// for it. A value that already agrees with the entry (on or off)
    /// leaves the stored one alone, so a reprompt type this build doesn't
    /// know survives an edit that doesn't touch it.
    pub fn cipher_write_meta_with_reprompt(
        &self,
        reprompt: bool,
    ) -> CipherWriteMeta<'_> {
        CipherWriteMeta {
            reprompt: crate::api::CipherRepromptType::requested(
                reprompt,
                self.master_password_reprompt,
            ),
            ..self.cipher_write_meta()
        }
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Collection {
    pub id: String,
    pub org_id: String,
    pub name: String,
}

// Unlike collection names, an organization's own name is plaintext in the
// sync response (needed to show org pickers before anything is
// decrypted), so there's no decrypt step for `rbw org list` at all.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Organization {
    pub id: String,
    pub name: String,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Attachment {
    pub id: String,
    pub url: Option<String>,
    pub file_name: Option<String>,
    pub key: Option<String>,
    pub size: Option<String>,
    pub size_name: Option<String>,
}

/// An attachment's name and key, encrypted for an item's new owner, when
/// it moves into an organization (`rbw::actions::share`).
#[derive(Debug, Clone)]
pub struct SharedAttachment {
    pub id: String,
    pub file_name: String,
    pub key: String,
}

impl Entry {
    pub fn master_password_reprompt(&self) -> bool {
        self.master_password_reprompt != crate::api::CipherRepromptType::None
    }
}

#[derive(serde::Serialize, Debug, Clone, Eq, PartialEq)]
pub struct Uri {
    pub uri: String,
    pub match_type: Option<crate::api::UriMatchType>,
    // The (encrypted) integrity checksum of `uri`; see `uri_match::checksum`.
    // Official clients hide a uri without one if the item has its own key.
    #[serde(default)]
    pub checksum: Option<String>,
}

// A uri entry the server holds without any address (a match type left
// behind by an emptied field, say). Kept so a full replace doesn't delete it.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct EmptyUri {
    pub match_type: Option<crate::api::UriMatchType>,
    #[serde(default)]
    pub checksum: Option<String>,
}

// What a login carries besides what rbw lets you edit. None of it is shown,
// but all of it must survive the full replace every write is.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, Eq, PartialEq,
)]
pub struct LoginExtras {
    // When the password last changed (plaintext RFC 3339, like the server's).
    #[serde(default)]
    pub password_revision_date: Option<String>,
    #[serde(default)]
    pub autofill_on_page_load: Option<bool>,
    #[serde(default)]
    pub empty_uris: Vec<EmptyUri>,
}

// backwards compatibility
impl<'de> serde::Deserialize<'de> for Uri {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StringOrUri;
        impl<'de> serde::de::Visitor<'de> for StringOrUri {
            type Value = Uri;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("uri")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Uri {
                    uri: value.to_string(),
                    match_type: None,
                    checksum: None,
                })
            }

            fn visit_map<M>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut uri = None;
                let mut match_type = None;
                let mut checksum = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "uri" => {
                            if uri.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field("uri"),
                                );
                            }
                            uri = Some(map.next_value()?);
                        }
                        "match_type" => {
                            if match_type.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field(
                                        "match_type",
                                    ),
                                );
                            }
                            match_type = map.next_value()?;
                        }
                        "checksum" => {
                            checksum = map.next_value()?;
                        }
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                &key,
                                &["uri", "match_type", "checksum"],
                            ))
                        }
                    }
                }

                uri.map_or_else(
                    || Err(serde::de::Error::missing_field("uri")),
                    |uri| {
                        Ok(Self::Value {
                            uri,
                            match_type,
                            checksum,
                        })
                    },
                )
            }
        }

        deserializer.deserialize_any(StringOrUri)
    }
}

// A synced passkey. Every field except `creation_date` is an individually
// encrypted CipherString, exactly like `password`/`username` on `Login` --
// `creation_date` is the one plain (unencrypted) field Bitwarden stores on
// a fido2 credential.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq, Default,
)]
pub struct Fido2Credential {
    pub credential_id: Option<String>,
    pub key_type: Option<String>,
    pub key_algorithm: Option<String>,
    pub key_curve: Option<String>,
    pub key_value: Option<String>,
    pub rp_id: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub counter: Option<String>,
    pub rp_name: Option<String>,
    pub user_display_name: Option<String>,
    pub discoverable: Option<String>,
    pub creation_date: Option<String>,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub enum EntryData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Vec<Uri>,
        #[serde(default)]
        fido2_credentials: Vec<Fido2Credential>,
        #[serde(default)]
        extras: LoginExtras,
    },
    Card {
        cardholder_name: Option<String>,
        number: Option<String>,
        brand: Option<String>,
        exp_month: Option<String>,
        exp_year: Option<String>,
        code: Option<String>,
    },
    Identity {
        title: Option<String>,
        first_name: Option<String>,
        middle_name: Option<String>,
        last_name: Option<String>,
        address1: Option<String>,
        address2: Option<String>,
        address3: Option<String>,
        city: Option<String>,
        state: Option<String>,
        postal_code: Option<String>,
        country: Option<String>,
        phone: Option<String>,
        email: Option<String>,
        ssn: Option<String>,
        license_number: Option<String>,
        passport_number: Option<String>,
        username: Option<String>,
        #[serde(default)]
        company: Option<String>,
    },
    SecureNote,
    SshKey {
        private_key: Option<String>,
        public_key: Option<String>,
        fingerprint: Option<String>,
    },
    BankAccount(crate::document::Values),
    DriversLicense(crate::document::Values),
    Passport(crate::document::Values),
    // A cipher type newer than this rbw: it
    // shows up in lists by name and is read-only, because rewriting it
    // from what rbw understands of it would destroy the rest.
    Unknown {
        cipher_type: u32,
    },
}

crate::document_variants!(EntryData);

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Field {
    pub ty: Option<crate::api::FieldType>,
    pub name: Option<String>,
    pub value: Option<String>,
    pub linked_id: Option<crate::api::LinkedIdType>,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct HistoryEntry {
    pub last_used_date: String,
    // The encrypted password. Empty for an entry the server holds without
    // one (it only has a date): kept so a full replace doesn't delete it,
    // but nothing to decrypt or show; see `has_password`.
    pub password: String,
}

impl HistoryEntry {
    pub fn has_password(&self) -> bool {
        !self.password.is_empty()
    }
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct Db {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,

    pub kdf: Option<crate::api::KdfType>,
    pub iterations: Option<u32>,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
    pub protected_key: Option<String>,
    pub protected_private_key: Option<String>,
    pub protected_org_keys: std::collections::HashMap<String, String>,
    // Only V2 accounts have these: the key that signs the security state,
    // encrypted with the user key, and that state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_signing_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_state: Option<String>,
    // Which user key encrypts the items (`locked::Keys::key_id`), so that
    // the server can refuse a write made with one that was replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key_id: Option<String>,

    pub entries: Vec<Entry>,
    #[serde(default)]
    pub collections: Vec<Collection>,
    #[serde(default)]
    pub organizations: Vec<Organization>,
}

// A unique sibling path (same directory, so `rename` stays atomic) for staging
// an atomic db write. Uniqueness across concurrent writers (e.g. agent + a CLI
// invocation) comes from the pid plus a nanosecond timestamp.
fn tmp_path(file: &std::path::Path) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut name = file
        .file_name()
        .map_or_else(std::ffi::OsString::new, std::ffi::OsStr::to_os_string);
    name.push(format!(".tmp.{}.{nanos}", std::process::id()));
    file.with_file_name(name)
}

/// Exclusive access to an account's local database, among all rbw processes.
///
/// Held for as long as it lives. Take it around a load, change and save, and not
/// across the network or a prompt. Where the agent also needs its state's
/// mutex, this lock comes first.
#[must_use]
pub struct Lock(#[allow(dead_code)] std::fs::File);

impl Db {
    /// Waits for the database's lock: a file next to it, which stays there
    /// (removing it would let two processes lock two different files).
    pub fn lock(server: &str, email: &str) -> Result<Lock> {
        let mut file = crate::dirs::db_file(server, email).into_os_string();
        file.push(".lock");
        let file = std::path::PathBuf::from(file);
        let lock = || -> std::io::Result<std::fs::File> {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let fh = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&file)?;
            loop {
                match rustix::fs::flock(
                    &fh,
                    rustix::fs::FlockOperation::LockExclusive,
                ) {
                    Ok(()) => return Ok(fh),
                    Err(rustix::io::Errno::INTR) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        };
        lock().map(Lock).map_err(|source| Error::SaveDb {
            source,
            file: file.clone(),
        })
    }

    /// Writes only this copy's tokens, into the database as it is on disk
    /// now: whoever refreshed them may have loaded the rest long ago.
    pub fn save_tokens(&self, server: &str, email: &str) -> Result<()> {
        let _lock = Self::lock(server, email)?;
        let mut current = Self::load(server, email)?;
        current.access_token.clone_from(&self.access_token);
        current.refresh_token.clone_from(&self.refresh_token);
        current.save(server, email)
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the account uses Bitwarden's V2 encryption.
    pub fn is_v2(&self) -> bool {
        self.protected_private_key
            .as_deref()
            .is_some_and(|key| key.starts_with("7."))
    }

    pub fn load(server: &str, email: &str) -> Result<Self> {
        let file = crate::dirs::db_file(server, email);
        let mut fh =
            std::fs::File::open(&file).map_err(|source| Error::LoadDb {
                source,
                file: file.clone(),
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json)
            .map_err(|source| Error::LoadDb {
                source,
                file: file.clone(),
            })?;
        let slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadDbJson { source, file })?;
        Ok(slf)
    }

    pub async fn load_async(server: &str, email: &str) -> Result<Self> {
        let file = crate::dirs::db_file(server, email);
        let mut fh =
            tokio::fs::File::open(&file).await.map_err(|source| {
                Error::LoadDbAsync {
                    source,
                    file: file.clone(),
                }
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json).await.map_err(|source| {
            Error::LoadDbAsync {
                source,
                file: file.clone(),
            }
        })?;
        let slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadDbJson { source, file })?;
        Ok(slf)
    }

    // Write atomically: serialize to a sibling temp file, then rename over the
    // target. rename(2) is atomic on POSIX, so a concurrent reader always sees
    // either the old or the new complete db, never a truncated one.
    pub fn save(&self, server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        std::fs::create_dir_all(file.parent().unwrap()).map_err(
            |source| Error::SaveDb {
                source,
                file: file.clone(),
            },
        )?;
        let json = serde_json::to_string(self).map_err(|source| {
            Error::SaveDbJson {
                source,
                file: file.clone(),
            }
        })?;
        let tmp = tmp_path(&file);
        let write = || -> std::io::Result<()> {
            // 0600: the db holds access/refresh tokens and protected keys
            // (defense in depth on top of the 0700 data dir).
            let mut fh = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            fh.write_all(json.as_bytes())?;
            fh.sync_all()?;
            drop(fh);
            std::fs::rename(&tmp, &file)
        };
        write().map_err(|source| {
            let _ = std::fs::remove_file(&tmp);
            Error::SaveDb {
                source,
                file: file.clone(),
            }
        })
    }

    pub async fn save_async(&self, server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        tokio::fs::create_dir_all(file.parent().unwrap())
            .await
            .map_err(|source| Error::SaveDbAsync {
                source,
                file: file.clone(),
            })?;
        let json = serde_json::to_string(self).map_err(|source| {
            Error::SaveDbJson {
                source,
                file: file.clone(),
            }
        })?;
        // See `save`: write to a sibling temp file, then atomically rename.
        let tmp = tmp_path(&file);
        let write = || async {
            // 0600: see `save`.
            let mut fh = tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .await?;
            fh.write_all(json.as_bytes()).await?;
            fh.sync_all().await?;
            drop(fh);
            tokio::fs::rename(&tmp, &file).await
        };
        match write().await {
            Ok(()) => Ok(()),
            Err(source) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(Error::SaveDbAsync {
                    source,
                    file: file.clone(),
                })
            }
        }
    }

    pub fn remove(server: &str, email: &str) -> Result<()> {
        let file = crate::dirs::db_file(server, email);
        let res = std::fs::remove_file(&file);
        if let Err(e) = &res {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
        }
        res.map_err(|source| Error::RemoveDb { source, file })?;
        Ok(())
    }

    pub fn needs_login(&self) -> bool {
        self.access_token.is_none()
            || self.refresh_token.is_none()
            || self.iterations.is_none()
            || self.kdf.is_none()
            || self.protected_key.is_none()
    }
}
