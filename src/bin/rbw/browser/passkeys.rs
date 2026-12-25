//! `WebAuthn` responses contain public data and signatures only. Keys stay native.
use anyhow::{ensure, Context as _};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use p256::elliptic_curve::Generate as _;
use serde_cbor::Value as Cbor;
use serde_json::{json, Value};
use sha2::Digest as _;

use crate::{actions, commands, passkey, FindArgs};

/// Why a passkey request was refused. The text is shown to the user, so it
/// says what to do and never includes vault data.
#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    #[error("Passkeys need a secure page (HTTPS). This page is not one, so rbw refused the request.")]
    InsecureOrigin,
    #[error("This site asked for a passkey for a domain ({0}) that does not match the page, so rbw refused the request.")]
    RpMismatch(String),
    #[error("This site asked for a passkey for a public suffix, which is not a valid relying party.")]
    PublicSuffix,
    #[error("This site enforces a credential protection policy that rbw does not support.")]
    CredentialProtection,
    #[error("Passkeys cannot be saved for an IP address.")]
    IpRelyingParty,
    #[error("The site sent an invalid passkey challenge ({0}).")]
    InvalidChallenge(String),
    #[error("This site does not accept ES256 passkeys, the only kind rbw can create.")]
    Es256Required,
    #[error("This site requires a security key (cross-platform authenticator); rbw is a platform authenticator and cannot create one.")]
    PlatformRequired,
    #[error("The site says a passkey for this account is already registered and found it in your vault. Sign in with it, or delete the old passkey first.")]
    AlreadyRegistered,
    #[error("The site sent an invalid user handle for the passkey.")]
    InvalidUserHandle,
    #[error(
        "The site sent a missing or oversized user name for the passkey."
    )]
    InvalidUserName,
    #[error("This item already contains a passkey for this site. Pick another item or choose \"Create a new login\".")]
    AlreadyHasPasskey,
    #[error("The passkey changed. Reopen the request and select it again.")]
    ReplacementUnavailable,
    #[error("Only login items can hold a passkey. Pick a login or create a new one.")]
    NotALogin,
    #[error("That item is not available in the selected vault account. It may have been deleted, belong to another account, or not be synchronized yet. Sync and try again, or pick \"All accounts\".")]
    ItemUnavailable,
    #[error("rbw could not decrypt that item. Unlock the account that holds it, sync, and try again.")]
    ItemUndecryptable,
    #[error("This site requires user verification. Enter your master password to continue.")]
    PasswordRequired,
    #[error("The master password has an invalid length.")]
    PasswordLength,
    #[error("The master password is incorrect.")]
    PasswordRejected,
    #[error("The passkey was saved but did not show up after synchronizing. Sync your vault and check the item before trying again, so you do not end up with duplicates.")]
    NotPersisted,
}

pub fn relying_party(
    origin: &str,
    options: &Value,
    create: bool,
) -> anyhow::Result<String> {
    let url = url::Url::parse(origin)?;
    let host = url.host_str().context("missing host")?;
    ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http" && host == "localhost"),
        PasskeyError::InsecureOrigin
    );
    let rp = if create {
        options["rp"]["id"].as_str()
    } else {
        options["rpId"].as_str()
    }
    .unwrap_or(host);
    ensure!(
        host == rp || host.ends_with(&format!(".{rp}")),
        PasskeyError::RpMismatch(rp.to_owned())
    );
    ensure!(
        rp == "localhost" || psl::domain_str(rp).is_some(),
        PasskeyError::PublicSuffix
    );
    // AppID and AppID exclusion are optional legacy U2F extensions. Our
    // credentials are scoped to the RP ID, so neither extension applies.
    ensure!(
        options["extensions"]["enforceCredentialProtectionPolicy"] != true,
        PasskeyError::CredentialProtection
    );
    ensure!(
        rp.parse::<std::net::IpAddr>().is_err(),
        PasskeyError::IpRelyingParty
    );
    let challenge = options["challenge"].as_str().ok_or_else(|| {
        PasskeyError::InvalidChallenge("it is missing".into())
    })?;
    let bytes = decode(challenge).map_err(|_| {
        PasskeyError::InvalidChallenge("it is not valid base64".into())
    })?;
    // WebAuthn sets no maximum; some relying parties (Google) send large
    // challenges. The native message limit bounds it anyway.
    ensure!(
        !bytes.is_empty() && bytes.len() <= 64 * 1024,
        PasskeyError::InvalidChallenge(format!("{} bytes", bytes.len()))
    );
    Ok(rp.to_owned())
}

fn decode(value: &str) -> anyhow::Result<Vec<u8>> {
    let value = value
        .strip_prefix("b64.")
        .unwrap_or(value)
        .replace('-', "+")
        .replace('_', "/");
    let padded = format!("{value}{}", "=".repeat((4 - value.len() % 4) % 4));
    Ok(rbw::base64::decode(padded)?)
}

fn id_bytes(value: &str) -> anyhow::Result<Vec<u8>> {
    uuid::Uuid::parse_str(value)
        .map_or_else(|_| decode(value), |id| Ok(id.as_bytes().to_vec()))
}

pub fn candidates(origin: &str, options: &Value) -> anyhow::Result<Value> {
    let rp = relying_party(origin, options, false)?;
    let db = commands::load_db()?;
    let allow = options["allowCredentials"].as_array();
    let mut found = Vec::new();
    for entry in db.entries.iter().filter(|e| !e.deleted && !e.archived) {
        let rbw::db::EntryData::Login {
            fido2_credentials, ..
        } = &entry.data
        else {
            continue;
        };
        for credential in fido2_credentials {
            let decrypt = |value: &Option<String>| {
                value
                    .as_deref()
                    .map(|v| super::decrypt(entry, v))
                    .transpose()
            };
            if decrypt(&credential.rp_id)?.as_deref() != Some(&rp) {
                continue;
            }
            let id = B64.encode(id_bytes(
                &decrypt(&credential.credential_id)?
                    .context("missing credential ID")?,
            )?);
            if allow.is_some_and(|a| {
                !a.is_empty()
                    && !a.iter().any(|v| {
                        v["type"] == "public-key"
                            && v["id"].as_str().is_some_and(|v| {
                                v.trim_end_matches('=') == id
                            })
                    })
            }) {
                continue;
            }
            let icon_origin = match &entry.data {
                rbw::db::EntryData::Login { uris, .. } => uris
                    .iter()
                    .filter_map(|uri| super::decrypt(entry, &uri.uri).ok())
                    .filter_map(|uri| url::Url::parse(&uri).ok())
                    .find(|uri| {
                        uri.scheme() == "https"
                            || (uri.scheme() == "http"
                                && uri.host_str() == Some("localhost"))
                    })
                    .map(|uri| uri.origin().ascii_serialization()),
                _ => None,
            };
            let skip_password = crate::item_settings::entry_on(
                entry,
                crate::item_settings::PASSKEY_SKIP_PASSWORD,
            );
            found.push(json!({"id": entry.id, "credential_id": id, "name": super::decrypt(entry, &entry.name)?, "username": decrypt(&credential.user_name)?, "iconOrigin": icon_origin, "skipPassword": skip_password}));
        }
    }
    Ok(json!({"rp": rp, "items": found}))
}

/// A passkey sign-in with everything the vault needs around it, so the
/// client just asks for the signature:
///
/// * It signs straight away. The new counter is written to the server first
///   and guarded by the entry's revision, so a stale local vault is refused
///   instead of signing with an old counter; only then is the vault synced
///   and the sign-in tried once more.
/// * Afterwards (once the response is out, on a thread of its own so the
///   host keeps answering) it syncs and checks the new counter is in the
///   synchronized vault. A failure is reported through the
///   status until a sync succeeds.
pub fn authenticate_synced(
    item: &str,
    origin: &str,
    options: &Value,
    password: Option<&str>,
) -> anyhow::Result<Value> {
    let mut result = match authenticate(item, origin, options, password) {
        Ok(result) => result,
        Err(first) => {
            log::debug!(
                "passkey sign-in failed, syncing and retrying: {first:#}"
            );
            actions::sync().context("could not synchronize the vault")?;
            authenticate(item, origin, options, password)?
        }
    };
    let counter = result["counter"]
        .as_u64()
        .and_then(|counter| u32::try_from(counter).ok())
        .context("the passkey counter could not be confirmed")?;
    if let Some(object) = result.as_object_mut() {
        object.remove("counter");
    }
    let (item, origin, options) =
        (item.to_owned(), origin.to_owned(), options.clone());
    let account = actions::current_account();
    crate::browser::after_response(move || {
        // A thread of its own: target the sign-in's account without moving
        // the process-wide one the host's next requests use.
        actions::bind_thread_account(account);
        let confirmed = actions::sync()
            .and_then(|()| confirm_counter(&item, &origin, &options, counter))
            .is_ok();
        crate::browser::set_passkey_sync_failure(
            (!confirmed).then_some(origin.as_str()),
        );
    });
    Ok(result)
}

pub fn authenticate(
    item: &str,
    origin: &str,
    options: &Value,
    password: Option<&str>,
) -> anyhow::Result<Value> {
    let rp = relying_party(origin, options, false)?;
    let verified = verification(
        &mut LiveVault::default(),
        options,
        false,
        password,
        Some(item),
    )?;
    let found = candidates(origin, options)?;
    ensure!(
        found["items"]
            .as_array()
            .context("missing items")?
            .iter()
            .any(|v| v["id"] == item),
        "credential not allowed"
    );
    let allow = options["allowCredentials"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v["id"].as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let args = FindArgs {
        needles: vec![commands::parse_needle(item)?],
        user: None,
        folder: None,
        collection: None,
        org: None,
        ignorecase: false,
        exact: false,
        fzf: false,
    };
    let mut result = passkey::browser_assert(
        &args,
        Some(&rp),
        origin,
        options["challenge"].as_str().context("missing challenge")?,
        &allow,
        verified,
    )?;
    if let Some(extension) = options["extensions"].get("prf") {
        let credential = result["id"].as_str().unwrap_or_default().to_owned();
        if let Some(results) = prf_for(item, &credential, extension)? {
            result["clientExtensionResults"] =
                json!({"prf": {"results": results}});
        }
    }
    Ok(result)
}

/// The PRF results of the passkey `credential` (base64url) of `item` for
/// the page's `extensions.prf`, from the secret its item data holds
/// (`dev.pschmitt.rbw.passkey.prf`, or Keyguard's `keyguard.passkeys`).
/// `None` when the passkey has no secret or nothing is asked: the site then
/// sees no PRF support, as with an authenticator without it.
fn prf_for(
    item: &str,
    credential: &str,
    extension: &Value,
) -> anyhow::Result<Option<Value>> {
    let db = commands::load_db()?;
    let Some(entry) = db.entries.iter().find(|entry| entry.id == item) else {
        return Ok(None);
    };
    let cipher = commands::decrypt_cipher(entry)?;
    let commands::DecryptedData::Login {
        fido2_credentials, ..
    } = &cipher.data
    else {
        return Ok(None);
    };
    let Some(stored) = fido2_credentials
        .iter()
        .filter_map(|c| c.credential_id.as_deref())
        .find(|id| {
            rbw::passkey::credential_id_bytes(id)
                .is_ok_and(|bytes| B64.encode(bytes) == credential)
        })
    else {
        return Ok(None);
    };
    let data = crate::item_settings::item_data(
        &cipher.fields,
        &cipher.data,
        &crate::item_settings::features(),
    );
    let Some(secret) = data
        .passkey_prf
        .iter()
        .find(|secrets| secrets.credential_id == stored)
        .and_then(|secrets| secrets.prf_secret.as_deref())
    else {
        return Ok(None);
    };
    let secret = zeroize::Zeroizing::new(rbw::passkey::decode(secret)?);
    rbw::passkey::prf_results(&secret, extension, credential)
}

pub fn confirm_counter(
    item: &str,
    origin: &str,
    options: &Value,
    counter: u32,
) -> anyhow::Result<Value> {
    let rp = relying_party(origin, options, false)?;
    passkey::browser_confirm_counter(item, &rp, counter)?;
    Ok(json!(true))
}

/// The vault side of a registration, so the steps around it can be tested
/// without an agent or a server.
pub(super) trait Vault {
    fn verify_master_password(
        &mut self,
        password: &str,
    ) -> anyhow::Result<()>;
    /// Whether the vault already holds one of the credentials in `exclusion`.
    fn holds_excluded(
        &mut self,
        origin: &str,
        exclusion: &Value,
    ) -> anyhow::Result<bool>;
    /// The editable form of an existing item.
    fn load(
        &mut self,
        item: &str,
    ) -> anyhow::Result<commands::EditableCipher>;
    /// Writes the item (a new login when `item` is `None`) and synchronizes.
    fn save(
        &mut self,
        item: Option<&str>,
        editable: &commands::EditableCipher,
    ) -> anyhow::Result<()>;
    /// Whether the credential `id` is in the synchronized vault.
    fn persisted(
        &mut self,
        origin: &str,
        rp: &str,
        challenge: &Value,
        id: &uuid::Uuid,
    ) -> anyhow::Result<bool>;
    /// Takes back a registration that failed after `save` began: the site
    /// never learns of the passkey. Does nothing when it is not in the vault.
    fn discard(&mut self, undo: Undo) -> anyhow::Result<()>;
    /// The item is about to be written: fails when the request has ended.
    fn begin_save(&mut self) -> anyhow::Result<()>;
    /// The passkey is in the vault, and `undo` would take it out again.
    fn registered(&mut self, undo: Undo);
    fn aaguid(&mut self) -> anyhow::Result<[u8; 16]>;
    /// Whether an unlocked vault counts as user verification
    /// (`browser.passkeyAssumeVerified`).
    fn assume_verified(&mut self) -> anyhow::Result<bool>;
    /// Whether the item says the same for its own passkeys
    /// (`dev.pschmitt.rbw.passkey.skipPassword`).
    fn item_skips_password(&mut self, item: &str) -> anyhow::Result<bool>;
}

/// What it takes to undo a registration.
pub(super) struct Undo {
    origin: String,
    rp: String,
    id: uuid::Uuid,
    /// The passkey went into a new login: that goes to the trash.
    new_login: bool,
    /// What the passkey replaced, to be put back.
    replaced: Option<commands::EditableFido2Credential>,
    replaced_prf: Vec<rbw::item_fields::PrfSecrets>,
}

impl Undo {
    /// Takes the passkey out of its existing item again, and leaves the rest
    /// of the item as it is now.
    fn apply(
        self,
        editable: &mut commands::EditableCipher,
    ) -> anyhow::Result<()> {
        let is_it = |credential: Option<&str>| {
            credential
                .and_then(|id| id_bytes(id).ok())
                .is_some_and(|id| id == self.id.as_bytes())
        };
        let commands::EditableData::Login {
            fido2_credentials, ..
        } = &mut editable.data
        else {
            return Err(PasskeyError::NotALogin.into());
        };
        fido2_credentials.retain(|c| !is_it(c.credential_id.as_deref()));
        fido2_credentials.extend(self.replaced);
        let mut edit = crate::item_settings::DataEdit::new(editable);
        let mut secrets = edit.current().passkey_prf;
        let before = secrets.len();
        secrets.retain(|s| !is_it(Some(&s.credential_id)));
        if secrets.len() != before || !self.replaced_prf.is_empty() {
            secrets.extend(self.replaced_prf);
            edit.write(rbw::item_fields::Value::PasskeyPrf(&secrets))?;
            edit.finish();
        }
        Ok(())
    }
}

/// The first value of a login that is in `entry` but did not decrypt:
/// `decrypt_cipher` leaves it out, and saving the item would then erase it.
fn undecrypted(
    entry: &rbw::db::EntryData,
    decrypted: &commands::DecryptedData,
) -> Option<&'static str> {
    let (
        rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
            fido2_credentials,
            ..
        },
        commands::DecryptedData::Login {
            username: plain_username,
            password: plain_password,
            totp: plain_totp,
            uris: plain_uris,
            fido2_credentials: plain_credentials,
        },
    ) = (entry, decrypted)
    else {
        return None;
    };
    let lost = |old: &Option<String>, new: &Option<String>| {
        old.is_some() && new.is_none()
    };
    if lost(username, plain_username) {
        return Some("username");
    }
    if lost(password, plain_password) {
        return Some("password");
    }
    if lost(totp, plain_totp) {
        return Some("TOTP secret");
    }
    if uris.len() != plain_uris.as_ref().map_or(0, Vec::len) {
        return Some("URIs");
    }
    let passkey_lost = fido2_credentials.len() != plain_credentials.len()
        || fido2_credentials.iter().zip(plain_credentials).any(
            |(old, new)| {
                lost(&old.credential_id, &new.credential_id)
                    || lost(&old.key_type, &new.key_type)
                    || lost(&old.key_algorithm, &new.key_algorithm)
                    || lost(&old.key_curve, &new.key_curve)
                    || lost(&old.key_value, &new.key_value)
                    || lost(&old.rp_id, &new.rp_id)
                    || lost(&old.user_handle, &new.user_handle)
                    || lost(&old.user_name, &new.user_name)
                    || lost(&old.counter, &new.counter)
                    || lost(&old.rp_name, &new.rp_name)
                    || lost(&old.user_display_name, &new.user_display_name)
                    || lost(&old.discoverable, &new.discoverable)
            },
        );
    passkey_lost.then_some("passkeys")
}

#[derive(Default)]
struct LiveVault {
    db: Option<rbw::db::Db>,
    entry: Option<rbw::db::Entry>,
    /// The caller vouches for the user (`rbw passkey create`: the vault was
    /// unlocked by a person), whatever `browser.passkeyAssumeVerified` says.
    verified: bool,
    /// For the browser extension, which can still take the passkey back
    /// (see `discard_made`).
    browser: bool,
}

/// The passkey the extension's last request made, and the account it is in.
struct MadePasskey {
    account: Option<String>,
    undo: Undo,
}

static MADE: std::sync::Mutex<Option<MadePasskey>> =
    std::sync::Mutex::new(None);

/// How long a new passkey can be taken back. The undo may hold the private
/// key of a passkey it replaced, so it does not stay around.
const UNDO_TIME: std::time::Duration = std::time::Duration::from_secs(60);

fn made() -> std::sync::MutexGuard<'static, Option<MadePasskey>> {
    MADE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Forget how to take back the last passkey: it is there to stay.
pub fn keep_made() {
    made().take();
}

/// Take back the passkey the last registration made (`credential` is its
/// base64url id): the site never got it. A passkey it replaced is put back.
pub fn discard_made(credential: &str) -> anyhow::Result<()> {
    let taken = made()
        .take_if(|made| B64.encode(made.undo.id.as_bytes()) == credential);
    let made = taken.context("that passkey can no longer be taken back")?;
    actions::set_active_account(made.account)?;
    LiveVault::default().discard(made.undo)
}

impl Vault for LiveVault {
    fn verify_master_password(
        &mut self,
        password: &str,
    ) -> anyhow::Result<()> {
        actions::verify_master_password(password).map_err(|error| {
            // The agent reports a wrong password as text; other failures
            // (locked, unreachable) keep their own wording.
            if format!("{error:#}").contains("Password is incorrect") {
                error.context(PasskeyError::PasswordRejected)
            } else {
                error.context("could not verify the master password")
            }
        })
    }

    fn holds_excluded(
        &mut self,
        origin: &str,
        exclusion: &Value,
    ) -> anyhow::Result<bool> {
        Ok(!candidates(origin, exclusion)?["items"]
            .as_array()
            .is_none_or(Vec::is_empty))
    }

    fn load(
        &mut self,
        item: &str,
    ) -> anyhow::Result<commands::EditableCipher> {
        let db = commands::load_db()?;
        let entry = super::entry(&db, item)
            .context(PasskeyError::ItemUnavailable)?
            .clone();
        let decrypted = commands::decrypt_cipher(&entry)
            .context(PasskeyError::ItemUndecryptable)?;
        let lost = if entry.folder.is_some() && decrypted.folder.is_none() {
            Some("folder")
        } else if entry.notes.is_some() && decrypted.notes.is_none() {
            Some("notes")
        } else {
            undecrypted(&entry.data, &decrypted.data)
        };
        if let Some(lost) = lost {
            return Err(anyhow::anyhow!(
                "the item's {lost} could not be decrypted and would be lost"
            )
            .context(PasskeyError::ItemUndecryptable));
        }
        self.db = Some(db);
        self.entry = Some(entry);
        Ok(commands::decrypted_to_editable(&decrypted))
    }

    fn save(
        &mut self,
        _item: Option<&str>,
        editable: &commands::EditableCipher,
    ) -> anyhow::Result<()> {
        let mut db = match self.db.take() {
            Some(db) => db,
            None => commands::load_db()?,
        };
        if let Some(entry) = &self.entry {
            commands::tui_save_edit(&mut db, entry, editable)
                .context("saving the passkey to the existing item")
        } else {
            commands::tui_save_add(&mut db, editable)
                .context("saving the passkey as a new login")
        }
    }

    fn persisted(
        &mut self,
        origin: &str,
        rp: &str,
        challenge: &Value,
        id: &uuid::Uuid,
    ) -> anyhow::Result<bool> {
        actions::sync().context("synchronizing after saving the passkey")?;
        let fresh = candidates(
            origin,
            &json!({"challenge": challenge, "rpId": rp, "allowCredentials": [{"type": "public-key", "id": B64.encode(id.as_bytes())}]}),
        )?;
        Ok(fresh["items"].as_array().is_some_and(|a| a.len() == 1))
    }

    fn discard(&mut self, undo: Undo) -> anyhow::Result<()> {
        actions::sync()?;
        let found = candidates(
            &undo.origin,
            &json!({
                "challenge": B64.encode([0_u8; 32]),
                "rpId": undo.rp,
                "allowCredentials": [{
                    "type": "public-key",
                    "id": B64.encode(undo.id.as_bytes()),
                }],
            }),
        )?;
        let Some(holder) = found["items"][0]["id"].as_str() else {
            return Ok(());
        };
        if undo.new_login {
            let mut db = commands::load_db()?;
            let entry = super::entry(&db, holder)?.clone();
            return commands::tui_delete(&mut db, &entry);
        }
        let mut editable = self.load(holder)?;
        undo.apply(&mut editable)?;
        self.save(Some(holder), &editable)
    }

    fn begin_save(&mut self) -> anyhow::Result<()> {
        if self.browser {
            return super::announce_saving();
        }
        // Not for a request the user ended meanwhile (`rbw passkey remote`).
        #[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
        crate::hybrid_passkey::begin_save()?;
        Ok(())
    }

    fn registered(&mut self, undo: Undo) {
        if !self.browser {
            return;
        }
        let id = undo.id;
        *made() = Some(MadePasskey {
            account: actions::current_account(),
            undo,
        });
        std::thread::spawn(move || {
            std::thread::sleep(UNDO_TIME);
            made().take_if(|made| made.undo.id == id);
        });
    }

    fn aaguid(&mut self) -> anyhow::Result<[u8; 16]> {
        Ok(rbw::config::Config::load()?.browser.passkey_aaguid()?)
    }

    fn assume_verified(&mut self) -> anyhow::Result<bool> {
        Ok(self.verified
            || rbw::config::Config::load()?.browser.passkey_assume_verified)
    }

    fn item_skips_password(&mut self, item: &str) -> anyhow::Result<bool> {
        let db = commands::load_db()?;
        Ok(db
            .entries
            .iter()
            .find(|entry| entry.id == item)
            .is_some_and(|entry| {
                crate::item_settings::entry_on(
                    entry,
                    crate::item_settings::PASSKEY_SKIP_PASSWORD,
                )
            }))
    }
}

/// `rbw passkey create`: the same registration as the browser extension's,
/// for a caller that answers `navigator.credentials.create()` itself. An
/// unlocked vault counts as user verification, as it does for `passkey
/// assert`. `item` is the id of the login that receives the passkey.
pub fn register_for_cli(
    item: &str,
    replace_credential: Option<&str>,
    origin: &str,
    options: &Value,
) -> anyhow::Result<Value> {
    register_with(
        &mut LiveVault {
            verified: true,
            ..LiveVault::default()
        },
        Some(item),
        origin,
        options,
        None,
        replace_credential,
    )
}

/// `rbw passkey create --new`: the registration into a new login (see
/// `register_for_cli`).
pub fn register_new_for_cli(
    origin: &str,
    options: &Value,
) -> anyhow::Result<Value> {
    register_with(
        &mut LiveVault {
            verified: true,
            ..LiveVault::default()
        },
        None,
        origin,
        options,
        None,
        None,
    )
}

/// Take back the passkey `credential` (its base64url id) that
/// `register_for_cli` or, with `new_login`, `register_new_for_cli` made for
/// `rp`: the other device never got it.
#[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
pub fn discard_for_cli(
    rp: &str,
    credential: &str,
    new_login: bool,
) -> anyhow::Result<()> {
    LiveVault::default().discard(Undo {
        origin: format!("https://{rp}"),
        rp: rp.to_owned(),
        id: uuid::Uuid::from_slice(&decode(credential)?)?,
        new_login,
        replaced: None,
        replaced_prf: Vec::new(),
    })
}

pub fn register(
    item: Option<&str>,
    replace_credential: Option<&str>,
    origin: &str,
    options: &Value,
    password: Option<&str>,
) -> anyhow::Result<Value> {
    keep_made();
    register_with(
        &mut LiveVault {
            browser: true,
            ..LiveVault::default()
        },
        item,
        origin,
        options,
        password,
        replace_credential,
    )
}

fn register_with(
    vault: &mut impl Vault,
    item: Option<&str>,
    origin: &str,
    options: &Value,
    password: Option<&str>,
    replace_credential: Option<&str>,
) -> anyhow::Result<Value> {
    use p256::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
    rbw::audit::note_origin(origin);
    rbw::audit::note_field("passkey");
    let rp = relying_party(origin, options, true)?;
    let verified = verification(vault, options, true, password, item)?;
    ensure!(
        options["pubKeyCredParams"].as_array().is_some_and(|a| a
            .iter()
            .any(|p| p["type"] == "public-key" && p["alg"] == -7)),
        PasskeyError::Es256Required
    );
    ensure!(
        options["authenticatorSelection"]["authenticatorAttachment"].as_str()
            != Some("cross-platform"),
        PasskeyError::PlatformRequired
    );
    // Verify the entire exclude list before generating or persisting a key.
    let exclusion = json!({"challenge": options["challenge"], "rpId": rp, "allowCredentials": options["excludeCredentials"]});
    if options["excludeCredentials"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
    {
        ensure!(
            !vault.holds_excluded(origin, &exclusion)?,
            PasskeyError::AlreadyRegistered
        );
    }
    let user = &options["user"];
    let handle = user["id"]
        .as_str()
        .and_then(|id| decode(id).ok())
        .ok_or(PasskeyError::InvalidUserHandle)?;
    ensure!(
        !handle.is_empty() && handle.len() <= 64,
        PasskeyError::InvalidUserHandle
    );
    let username =
        user["name"].as_str().ok_or(PasskeyError::InvalidUserName)?;
    let display = user["displayName"].as_str().unwrap_or(username);
    ensure!(
        username.len() <= 1024 && display.len() <= 1024,
        PasskeyError::InvalidUserName
    );
    let mut editable = match item {
        Some(id) => vault.load(id)?,
        None => commands::EditableCipher {
            name: rp.strip_prefix("www.").unwrap_or(&rp).to_owned(),
            folder: None,
            notes: None,
            fields: vec![],
            data: commands::EditableData::Login {
                username: Some(username.to_owned()),
                password: None,
                uris: vec![commands::EditableUri {
                    uri: origin.to_owned(),
                    match_type: None,
                }],
                totp: None,
                fido2_credentials: vec![],
            },
            reprompt: false,
        },
    };
    let commands::EditableData::Login {
        fido2_credentials, ..
    } = &mut editable.data
    else {
        return Err(PasskeyError::NotALogin.into());
    };
    rbw::audit::note_item(None, item.unwrap_or(""), Some(&editable.name));
    let mut replaced = None;
    let mut replaced_prf = Vec::new();
    if let Some(expected) = replace_credential {
        ensure!(item.is_some(), PasskeyError::ReplacementUnavailable);
        let index = fido2_credentials
            .iter()
            .position(|credential| {
                credential.rp_id.as_deref() == Some(&rp)
                    && credential
                        .credential_id
                        .as_deref()
                        .and_then(|id| id_bytes(id).ok())
                        .is_some_and(|id| B64.encode(id) == expected)
            })
            .context(PasskeyError::ReplacementUnavailable)?;
        replaced = Some(fido2_credentials.remove(index));
    } else {
        ensure!(
            !fido2_credentials
                .iter()
                .any(|c| c.rp_id.as_deref() == Some(&rp)),
            PasskeyError::AlreadyHasPasskey
        );
    }
    let key = p256::ecdsa::SigningKey::generate();
    let id = uuid::Uuid::new_v4();
    let point = key.verifying_key().to_sec1_point(false);
    let x = point.x().context("missing public x")?;
    let y = point.y().context("missing public y")?;
    let cose = Cbor::Map(std::collections::BTreeMap::from([
        (Cbor::Integer(1), Cbor::Integer(2)),
        (Cbor::Integer(3), Cbor::Integer(-7)),
        (Cbor::Integer(-1), Cbor::Integer(1)),
        (Cbor::Integer(-2), Cbor::Bytes(x.to_vec())),
        (Cbor::Integer(-3), Cbor::Bytes(y.to_vec())),
    ]));
    let mut auth = sha2::Sha256::digest(rp.as_bytes()).to_vec();
    // UP, UV, backup eligible, backed up, attested credential data.
    auth.push(if verified { 0x5d } else { 0x59 });
    auth.extend_from_slice(&0u32.to_be_bytes());
    // Sites label the passkey by AAGUID; the default is Bitwarden's, as
    // the credential lives in the Bitwarden vault (browser.passkeyAaguid).
    auth.extend_from_slice(&vault.aaguid()?);
    auth.extend_from_slice(&16u16.to_be_bytes());
    auth.extend_from_slice(id.as_bytes());
    auth.extend(serde_cbor::to_vec(&cose)?);
    let attestation = Cbor::Map(std::collections::BTreeMap::from([
        (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
        (Cbor::Text("authData".into()), Cbor::Bytes(auth.clone())),
        (
            Cbor::Text("attStmt".into()),
            Cbor::Map(std::collections::BTreeMap::new()),
        ),
    ]));
    fido2_credentials.push(commands::EditableFido2Credential {
        credential_id: Some(id.to_string()),
        key_type: Some("public-key".into()),
        key_algorithm: Some("ECDSA".into()),
        key_curve: Some("P-256".into()),
        key_value: Some(rbw::base64::encode(key.to_pkcs8_der()?.as_bytes())),
        rp_id: Some(rp.clone()),
        user_handle: Some(B64.encode(handle)),
        user_name: Some(username.to_owned()),
        counter: Some("0".into()),
        rp_name: Some(
            options["rp"]["name"].as_str().unwrap_or(&rp).to_owned(),
        ),
        user_display_name: Some(display.to_owned()),
        discoverable: Some("true".into()),
        creation_date: Some(rbw::timefmt::format_rfc3339(
            std::time::SystemTime::now(),
        )),
    });
    // PRF (`hmac-secret`): a secret of its own for the new passkey, in the
    // item's data like Keyguard keeps it, so a later sign-in can evaluate it.
    let prf = match options["extensions"].get("prf") {
        Some(extension) if extension.is_object() => {
            let secret = prf_secret();
            let mut edit = crate::item_settings::DataEdit::new(&mut editable);
            let (mut secrets, old): (Vec<_>, Vec<_>) =
                edit.current().passkey_prf.into_iter().partition(|s| {
                    replace_credential.is_none_or(|replaced| {
                        id_bytes(&s.credential_id).map_or(true, |bytes| {
                            B64.encode(bytes) != replaced
                        })
                    })
                });
            replaced_prf = old;
            secrets.push(rbw::item_fields::PrfSecrets {
                credential_id: id.to_string(),
                prf_secret: Some(B64.encode(*secret)),
                prf_secret_without_uv: None,
            });
            // Off in `features`: the site is told there is no PRF.
            match edit.write(rbw::item_fields::Value::PasskeyPrf(&secrets)) {
                Ok(()) => {
                    edit.finish();
                    let results = rbw::passkey::prf_results(
                        &secret[..],
                        extension,
                        &B64.encode(id.as_bytes()),
                    )?;
                    Some(results.map_or_else(
                        || json!({"enabled": true}),
                        |results| json!({"enabled": true, "results": results}),
                    ))
                }
                Err(_) => Some(json!({"enabled": false})),
            }
        }
        _ => None,
    };
    let client = serde_json::to_vec(
        &json!({"type": "webauthn.create", "challenge": B64.encode(decode(options["challenge"].as_str().context("missing challenge")?)?), "origin": url::Url::parse(origin)?.origin().ascii_serialization(), "crossOrigin": false}),
    )?;
    let mut extensions = json!({"credProps": {"rk": true}});
    if let Some(prf) = prf {
        extensions["prf"] = prf;
    }
    let response = json!({"id": B64.encode(id.as_bytes()), "rawId": B64.encode(id.as_bytes()), "type": "public-key", "authenticatorAttachment": "platform", "clientExtensionResults": extensions, "response": {"clientDataJSON": B64.encode(client), "attestationObject": B64.encode(serde_cbor::to_vec(&attestation)?), "authenticatorData": B64.encode(auth), "publicKey": B64.encode(key.verifying_key().to_public_key_der()?.as_bytes()), "publicKeyAlgorithm": -7, "transports": ["internal"]}});
    // Persist and synchronize before returning a successful registration.
    vault.begin_save()?;
    let stored = vault.save(item, &editable).and_then(|()| {
        ensure!(
            vault.persisted(origin, &rp, &options["challenge"], &id)?,
            PasskeyError::NotPersisted
        );
        Ok(())
    });
    let undo = Undo {
        origin: origin.to_owned(),
        rp,
        id,
        new_login: item.is_none(),
        replaced,
        replaced_prf,
    };
    if let Err(error) = stored {
        // It may be in the vault all the same (only the synchronization
        // failed, say), and the site will never use it.
        if let Err(undo) = vault.discard(undo) {
            log::warn!("could not take back the failed passkey: {undo:#}");
        }
        return Err(error);
    }
    vault.registered(undo);
    Ok(response)
}

/// 32 random bytes, the size Keyguard uses for a PRF secret.
fn prf_secret() -> zeroize::Zeroizing<[u8; 32]> {
    use rand::Rng as _;
    let mut secret = zeroize::Zeroizing::new([0_u8; 32]);
    rand::rng().fill_bytes(&mut secret[..]);
    secret
}

/// `item`: the item whose passkey is used, or which the new one goes into.
fn verification(
    vault: &mut impl Vault,
    options: &Value,
    create: bool,
    password: Option<&str>,
    item: Option<&str>,
) -> anyhow::Result<bool> {
    let requirement = if create {
        options["authenticatorSelection"]["userVerification"].as_str()
    } else {
        options["userVerification"].as_str()
    }
    .unwrap_or("preferred");
    ensure!(
        ["preferred", "discouraged", "required"].contains(&requirement),
        "invalid verification requirement"
    );
    if let Some(password) = password {
        ensure!(
            !password.is_empty() && password.len() <= 4096,
            PasskeyError::PasswordLength
        );
        vault.verify_master_password(password)?;
        Ok(true)
    } else if vault.assume_verified()?
        || item.map_or(Ok(false), |item| vault.item_skips_password(item))?
    {
        // Opted in (for all items, or this one): the unlocked vault stands
        // in for the master password.
        Ok(requirement != "discouraged")
    } else {
        ensure!(requirement != "required", PasskeyError::PasswordRequired);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register_with(
        vault: &mut impl Vault,
        item: Option<&str>,
        origin: &str,
        options: &Value,
        password: Option<&str>,
    ) -> anyhow::Result<Value> {
        super::register_with(vault, item, origin, options, password, None)
    }
    use crate::browser::failure::{describe, Context as FailureContext};

    const ORIGIN: &str = "https://wolle.anika.blue";

    // What a webauthn-rs relying party (Stricknani) sends: ES256 only, user
    // verification required, resident key preferred, no attestation, a
    // 16-byte user handle.
    fn stricknani() -> Value {
        json!({
            "rp": {"name": "Stricknani", "id": "wolle.anika.blue"},
            "user": {
                "id": B64.encode([7u8; 16]),
                "name": "anika",
                "displayName": "Anika"
            },
            "challenge": B64.encode([9u8; 32]),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "timeout": 60000,
            "attestation": "none",
            "extensions": {
                "credentialProtectionPolicy": "userVerificationRequired",
                "enforceCredentialProtectionPolicy": false,
                "uvm": true,
                "credProps": true
            },
            "authenticatorSelection": {
                "residentKey": "preferred",
                "requireResidentKey": false,
                "userVerification": "required"
            }
        })
    }

    #[derive(Default)]
    struct Fake {
        password_error: Option<PasskeyError>,
        excluded: bool,
        existing: Option<anyhow::Result<commands::EditableCipher>>,
        save_error: Option<rbw::error::Error>,
        persisted: bool,
        assume_verified: bool,
        // Items with `dev.pschmitt.rbw.passkey.skipPassword` on.
        skip_password: Vec<String>,
        saved: Vec<(Option<String>, serde_json::Value)>,
        discarded: Vec<Undo>,
        registered: Vec<Undo>,
        // The user ended the request before anything was saved.
        ended: bool,
    }

    impl Vault for Fake {
        fn verify_master_password(&mut self, _: &str) -> anyhow::Result<()> {
            self.password_error
                .take()
                .map_or(Ok(()), |error| Err(anyhow::Error::new(error)))
        }
        fn holds_excluded(
            &mut self,
            _: &str,
            _: &Value,
        ) -> anyhow::Result<bool> {
            Ok(self.excluded)
        }
        fn load(
            &mut self,
            _: &str,
        ) -> anyhow::Result<commands::EditableCipher> {
            self.existing.take().expect("an existing item")
        }
        fn save(
            &mut self,
            item: Option<&str>,
            editable: &commands::EditableCipher,
        ) -> anyhow::Result<()> {
            if let Some(error) = self.save_error.take() {
                // A server refusal surfaces from the write, with the
                // context the real vault adds.
                return Err(anyhow::Error::new(error)
                    .context("saving the passkey to the existing item"));
            }
            self.saved.push((
                item.map(str::to_owned),
                serde_json::to_value(editable)?,
            ));
            Ok(())
        }
        fn persisted(
            &mut self,
            _: &str,
            _: &str,
            _: &Value,
            _: &uuid::Uuid,
        ) -> anyhow::Result<bool> {
            Ok(self.persisted)
        }
        fn discard(&mut self, undo: Undo) -> anyhow::Result<()> {
            self.discarded.push(undo);
            Ok(())
        }
        fn begin_save(&mut self) -> anyhow::Result<()> {
            anyhow::ensure!(!self.ended, "the request has ended");
            Ok(())
        }
        fn registered(&mut self, undo: Undo) {
            self.registered.push(undo);
        }
        fn aaguid(&mut self) -> anyhow::Result<[u8; 16]> {
            Ok(rbw::config::BITWARDEN_AAGUID)
        }
        fn assume_verified(&mut self) -> anyhow::Result<bool> {
            Ok(self.assume_verified)
        }

        fn item_skips_password(
            &mut self,
            item: &str,
        ) -> anyhow::Result<bool> {
            Ok(self.skip_password.iter().any(|skip| skip == item))
        }
    }

    #[test]
    fn an_ended_request_saves_nothing_and_a_saved_one_can_be_undone() {
        let mut vault = Fake {
            assume_verified: true,
            persisted: true,
            ended: true,
            ..Fake::default()
        };
        register_with(&mut vault, None, ORIGIN, &stricknani(), None)
            .unwrap_err();
        assert_eq!(vault.saved.len(), 0);
        assert!(vault.registered.is_empty());

        vault.ended = false;
        let response =
            register_with(&mut vault, None, ORIGIN, &stricknani(), None)
                .unwrap();
        assert_eq!(vault.saved.len(), 1);
        assert!(vault.discarded.is_empty());
        let undo = &vault.registered[0];
        assert!(undo.new_login);
        assert_eq!(response["id"], B64.encode(undo.id.as_bytes()));
    }

    #[test]
    fn a_registration_that_fails_after_saving_is_taken_back() {
        // Saved, but not there after the synchronization.
        let mut vault = Fake {
            assume_verified: true,
            ..Fake::default()
        };
        register_with(&mut vault, None, ORIGIN, &stricknani(), None)
            .unwrap_err();
        assert_eq!(vault.saved.len(), 1);
        assert_eq!(vault.discarded.len(), 1);
        assert!(vault.discarded[0].new_login);
        assert_eq!(vault.discarded[0].rp, "wolle.anika.blue");

        // A successful one stays, and one refused before saving has nothing
        // to take back.
        let mut vault = Fake {
            assume_verified: true,
            persisted: true,
            ..Fake::default()
        };
        register_with(&mut vault, None, ORIGIN, &stricknani(), None).unwrap();
        assert!(vault.discarded.is_empty());
        let mut vault = Fake::default();
        register_with(&mut vault, None, ORIGIN, &stricknani(), None)
            .unwrap_err();
        assert!(vault.discarded.is_empty());
    }

    #[test]
    fn undo_removes_only_the_new_passkey_and_restores_the_replaced_one() {
        let credential = |id: uuid::Uuid| commands::EditableFido2Credential {
            credential_id: Some(id.to_string()),
            ..Default::default()
        };
        let [new, old, other] = std::array::from_fn(|_| uuid::Uuid::new_v4());
        let mut editable = login(None);
        editable.notes = Some("edited meanwhile".into());
        if let commands::EditableData::Login {
            fido2_credentials, ..
        } = &mut editable.data
        {
            fido2_credentials.extend([credential(other), credential(new)]);
        }
        Undo {
            origin: ORIGIN.into(),
            rp: "wolle.anika.blue".into(),
            id: new,
            new_login: false,
            replaced: Some(credential(old)),
            replaced_prf: Vec::new(),
        }
        .apply(&mut editable)
        .unwrap();
        let commands::EditableData::Login {
            fido2_credentials, ..
        } = &editable.data
        else {
            panic!("not a login")
        };
        let ids: Vec<_> = fido2_credentials
            .iter()
            .filter_map(|c| c.credential_id.clone())
            .collect();
        assert_eq!(ids, [other.to_string(), old.to_string()]);
        assert_eq!(editable.notes.as_deref(), Some("edited meanwhile"));
    }

    #[test]
    fn values_that_did_not_decrypt_are_noticed() {
        let some = || Some("x".to_owned());
        let entry = rbw::db::EntryData::Login {
            username: some(),
            password: some(),
            totp: None,
            uris: vec![],
            fido2_credentials: vec![rbw::db::Fido2Credential {
                credential_id: some(),
                key_type: None,
                key_algorithm: None,
                key_curve: None,
                key_value: some(),
                rp_id: None,
                user_handle: None,
                user_name: None,
                counter: None,
                rp_name: None,
                user_display_name: None,
                discoverable: None,
                creation_date: None,
            }],
            extras: rbw::db::LoginExtras::default(),
        };
        let decrypted =
            |username, password, key_value| commands::DecryptedData::Login {
                username,
                password,
                totp: None,
                uris: Some(vec![]),
                fido2_credentials: vec![commands::DecryptedFido2Credential {
                    credential_id: some(),
                    key_type: None,
                    key_algorithm: None,
                    key_curve: None,
                    key_value,
                    rp_id: None,
                    user_handle: None,
                    user_name: None,
                    counter: None,
                    rp_name: None,
                    user_display_name: None,
                    discoverable: None,
                    creation_date: None,
                }],
            };
        assert_eq!(
            undecrypted(&entry, &decrypted(some(), some(), some())),
            None
        );
        assert_eq!(
            undecrypted(&entry, &decrypted(some(), None, some())),
            Some("password")
        );
        assert_eq!(
            undecrypted(&entry, &decrypted(some(), some(), None)),
            Some("passkeys")
        );
    }

    fn login(passkey_for: Option<&str>) -> commands::EditableCipher {
        commands::EditableCipher {
            name: "Stricknani".into(),
            folder: None,
            notes: None,
            fields: vec![],
            data: commands::EditableData::Login {
                username: Some("philipp@schmitt.co".into()),
                password: None,
                uris: vec![],
                totp: None,
                fido2_credentials: passkey_for
                    .map(|rp| commands::EditableFido2Credential {
                        rp_id: Some(rp.into()),
                        ..Default::default()
                    })
                    .into_iter()
                    .collect(),
            },
            reprompt: false,
        }
    }

    fn failed(result: anyhow::Result<Value>) -> (String, String) {
        let failure = describe(
            &result.expect_err("the registration should fail"),
            FailureContext::default(),
        );
        (failure.message, failure.detail)
    }

    // `rbw passkey remote`: the options as the hybrid transport hands them
    // over (no challenge; the client data hash stands in for it), the
    // registration, and its response as the transport reads it back.
    #[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
    #[test]
    fn hybrid_creation_options_register_and_convert_back() {
        use webauthn_rs_proto::{
            PubKeyCredParams, PublicKeyCredentialCreationOptions,
            RegisterPublicKeyCredential, RelyingParty, User,
        };
        let options = PublicKeyCredentialCreationOptions {
            rp: RelyingParty {
                name: "Stricknani".into(),
                id: "wolle.anika.blue".into(),
            },
            user: User {
                id: vec![7; 16],
                name: "anika".into(),
                display_name: "Anika".into(),
            },
            challenge: Vec::new(),
            pub_key_cred_params: vec![PubKeyCredParams {
                type_: "public-key".into(),
                alg: -7,
            }],
            timeout: Some(60_000),
            exclude_credentials: Some(vec![]),
            authenticator_selection: None,
            hints: None,
            attestation: None,
            attestation_formats: None,
            extensions: None,
        };
        let mut options = serde_json::to_value(&options).unwrap();
        options["challenge"] = Value::String(B64.encode([3u8; 32]));
        let mut vault = Fake {
            persisted: true,
            assume_verified: true,
            ..Fake::default()
        };
        let response =
            register_with(&mut vault, None, ORIGIN, &options, None).unwrap();
        let credential: RegisterPublicKeyCredential =
            serde_json::from_value(response).unwrap();
        let Cbor::Map(attestation) = serde_cbor::from_slice(
            credential.response.attestation_object.as_slice(),
        )
        .unwrap() else {
            panic!("attestation is not a map")
        };
        assert_eq!(
            attestation[&Cbor::Text("fmt".into())],
            Cbor::Text("none".into())
        );
        let Cbor::Bytes(auth) = &attestation[&Cbor::Text("authData".into())]
        else {
            panic!("authData is not bytes")
        };
        assert_eq!(
            &auth[..32],
            sha2::Sha256::digest(b"wolle.anika.blue").as_slice()
        );
    }

    #[test]
    fn created_passkey_has_valid_attestation_and_bitwarden_storage() {
        use p256::ecdsa::signature::Verifier as _;
        use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
        let mut vault = Fake {
            persisted: true,
            existing: Some(Ok(login(None))),
            assume_verified: true,
            ..Fake::default()
        };
        let response = register_with(
            &mut vault,
            Some("item-id"),
            ORIGIN,
            &stricknani(),
            None,
        )
        .unwrap();
        let field = |name: &str| {
            B64.decode(response["response"][name].as_str().unwrap())
                .unwrap()
        };
        let raw_id = B64.decode(response["rawId"].as_str().unwrap()).unwrap();
        assert_eq!(response["id"], response["rawId"]);
        assert_eq!(raw_id.len(), 16);
        // authenticatorData: rpIdHash, UP|UV|BE|BS|AT, counter, AAGUID,
        // credential ID, COSE key.
        let auth = field("authenticatorData");
        assert_eq!(
            &auth[..32],
            sha2::Sha256::digest(b"wolle.anika.blue").as_slice()
        );
        assert_eq!(auth[32], 0x5d);
        assert_eq!(&auth[33..37], &0u32.to_be_bytes());
        assert_eq!(&auth[37..53], &rbw::config::BITWARDEN_AAGUID);
        assert_eq!(&auth[53..55], &16u16.to_be_bytes());
        assert_eq!(&auth[55..71], raw_id.as_slice());
        let cose: Cbor = serde_cbor::from_slice(&auth[71..]).unwrap();
        let Cbor::Map(cose) = cose else {
            panic!("COSE key is not a map")
        };
        assert_eq!(cose[&Cbor::Integer(1)], Cbor::Integer(2));
        assert_eq!(cose[&Cbor::Integer(3)], Cbor::Integer(-7));
        assert_eq!(cose[&Cbor::Integer(-1)], Cbor::Integer(1));
        // The attestation object is `none` and repeats the authData.
        let Cbor::Map(attestation) =
            serde_cbor::from_slice(&field("attestationObject")).unwrap()
        else {
            panic!("attestation is not a map")
        };
        assert_eq!(
            attestation[&Cbor::Text("fmt".into())],
            Cbor::Text("none".into())
        );
        assert_eq!(
            attestation[&Cbor::Text("authData".into())],
            Cbor::Bytes(auth)
        );
        let client: Value =
            serde_json::from_slice(&field("clientDataJSON")).unwrap();
        assert_eq!(client["type"], "webauthn.create");
        assert_eq!(client["origin"], ORIGIN);
        assert_eq!(client["challenge"], B64.encode([9u8; 32]));
        // The stored credential is the Bitwarden FIDO2 format and its key
        // matches the public key the site received.
        let (item, saved) = &vault.saved[0];
        assert_eq!(item.as_deref(), Some("item-id"));
        let stored = &saved["data"]["fido2_credentials"][0];
        assert_eq!(stored["key_type"], "public-key");
        assert_eq!(stored["key_algorithm"], "ECDSA");
        assert_eq!(stored["key_curve"], "P-256");
        assert_eq!(stored["counter"], "0");
        assert_eq!(stored["discoverable"], "true");
        assert_eq!(stored["rp_id"], "wolle.anika.blue");
        assert_eq!(stored["user_name"], "anika");
        assert_eq!(stored["user_handle"], B64.encode([7u8; 16]));
        assert_eq!(
            stored["credential_id"],
            uuid::Uuid::from_slice(&raw_id).unwrap().to_string()
        );
        let key = p256::ecdsa::SigningKey::from_pkcs8_der(
            &rbw::base64::decode(stored["key_value"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let public = p256::ecdsa::VerifyingKey::from_public_key_der(&field(
            "publicKey",
        ))
        .unwrap();
        assert_eq!(&public, key.verifying_key());
        // ... and `passkey assert` can sign with it.
        let (client, auth, signature) =
            rbw::passkey::sign_assertion_with_verification(
                &key,
                "wolle.anika.blue",
                ORIGIN,
                "Y2hhbGxlbmdl",
                0,
                true,
            )
            .unwrap();
        let mut signed = auth;
        signed.extend_from_slice(&sha2::Sha256::digest(&client));
        public
            .verify(
                &signed,
                &p256::ecdsa::Signature::from_der(&signature).unwrap(),
            )
            .unwrap();
        // The response never carries the private key.
        let printed = response.to_string();
        assert!(!printed.contains(stored["key_value"].as_str().unwrap()));
    }

    #[test]
    fn legacy_appid_does_not_override_the_rp_id() {
        let mut options = json!({
            "challenge": B64.encode([9u8; 32]),
            "rpId": "wolle.anika.blue",
            "extensions": {"appid": "https://legacy.example.com/facets"}
        });
        assert_eq!(
            relying_party(ORIGIN, &options, false).unwrap(),
            "wolle.anika.blue"
        );

        options["rpId"] = json!("legacy.example.com");
        let error = relying_party(ORIGIN, &options, false).unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(PasskeyError::RpMismatch(_))
        ));
    }

    #[test]
    fn legacy_appid_exclusion_allows_modern_registration() {
        let mut options = stricknani();
        options["extensions"]["appidExclude"] =
            json!("https://legacy.example.com/facets");
        let mut vault = Fake {
            persisted: true,
            ..Fake::default()
        };
        register_with(&mut vault, None, ORIGIN, &options, Some("pw"))
            .unwrap();
        assert_eq!(vault.saved.len(), 1);
    }

    #[test]
    fn bitwarden_aaguid_bytes() {
        let expected =
            uuid::Uuid::parse_str("d548826e-79b4-db40-a3d8-11116f7e8349")
                .unwrap();
        assert_eq!(&rbw::config::BITWARDEN_AAGUID, expected.as_bytes());
    }

    #[test]
    fn new_login_with_password_registers() {
        let mut vault = Fake {
            persisted: true,
            ..Fake::default()
        };
        let response = register_with(
            &mut vault,
            None,
            ORIGIN,
            &stricknani(),
            Some("pw"),
        )
        .unwrap();
        assert_eq!(response["type"], "public-key");
        let (item, saved) = &vault.saved[0];
        assert!(item.is_none());
        assert_eq!(saved["name"], "wolle.anika.blue");
        assert_eq!(saved["data"]["username"], "anika");
        assert_eq!(
            saved["data"]["fido2_credentials"][0]["rp_id"],
            "wolle.anika.blue"
        );
    }

    #[test]
    fn required_verification_without_password_says_so() {
        let (message, detail) = failed(register_with(
            &mut Fake::default(),
            None,
            ORIGIN,
            &stricknani(),
            None,
        ));
        assert!(message.contains("requires user verification"), "{message}");
        assert!(message.contains("master password"));
        assert!(!message.to_lowercase().contains("unlock this account"));
        assert_eq!(detail, message);
    }

    #[test]
    fn preferred_verification_without_password_registers() {
        let mut options = stricknani();
        options["authenticatorSelection"]["userVerification"] =
            json!("preferred");
        let mut vault = Fake {
            persisted: true,
            ..Fake::default()
        };
        register_with(&mut vault, None, ORIGIN, &options, None).unwrap();
    }

    #[test]
    fn an_item_can_skip_the_master_password_for_itself() {
        let mut vault = Fake {
            skip_password: vec!["mine".to_owned()],
            ..Fake::default()
        };
        // The site requires verification: this item counts as verified...
        assert!(verification(
            &mut vault,
            &stricknani(),
            true,
            None,
            Some("mine")
        )
        .unwrap());
        // ...another item, or a new one, still needs the password.
        for item in [Some("other"), None] {
            let error =
                verification(&mut vault, &stricknani(), true, None, item)
                    .unwrap_err();
            assert!(matches!(
                error.downcast_ref::<PasskeyError>(),
                Some(PasskeyError::PasswordRequired)
            ));
        }
    }

    #[test]
    fn assume_verified_skips_the_master_password() {
        let mut vault = Fake {
            assume_verified: true,
            ..Fake::default()
        };
        assert!(verification(&mut vault, &stricknani(), true, None, None)
            .unwrap());
        let mut options = stricknani();
        options["authenticatorSelection"]["userVerification"] =
            json!("discouraged");
        assert!(
            !verification(&mut vault, &options, true, None, None).unwrap()
        );
        // The response carries the UV flag (0x04) of a verified user.
        vault.persisted = true;
        let response =
            register_with(&mut vault, None, ORIGIN, &stricknani(), None)
                .unwrap();
        let auth = B64
            .decode(
                response["response"]["authenticatorData"].as_str().unwrap(),
            )
            .unwrap();
        assert_eq!(auth[32] & 0x04, 0x04);
    }

    #[test]
    fn wrong_master_password_is_reported() {
        let mut vault = Fake {
            password_error: Some(PasskeyError::PasswordRejected),
            ..Fake::default()
        };
        let (message, _) = failed(register_with(
            &mut vault,
            None,
            ORIGIN,
            &stricknani(),
            Some("nope"),
        ));
        assert_eq!(message, "The master password is incorrect.");
        assert_eq!(vault.saved.len(), 0);
    }

    #[test]
    fn existing_item_with_a_passkey_for_the_site_is_refused() {
        let mut vault = Fake {
            existing: Some(Ok(login(Some("wolle.anika.blue")))),
            persisted: true,
            ..Fake::default()
        };
        let (message, _) = failed(register_with(
            &mut vault,
            Some("item-1"),
            ORIGIN,
            &stricknani(),
            Some("pw"),
        ));
        assert!(message.contains("already contains a passkey"), "{message}");
        assert_eq!(vault.saved.len(), 0);
    }

    #[test]
    fn replacement_changes_only_the_selected_passkey() {
        let old = uuid::Uuid::from_bytes([1; 16]);
        let mut cipher = login(Some("wolle.anika.blue"));
        let commands::EditableData::Login {
            fido2_credentials, ..
        } = &mut cipher.data
        else {
            unreachable!();
        };
        fido2_credentials[0].credential_id = Some(old.to_string());
        fido2_credentials.push(commands::EditableFido2Credential {
            credential_id: Some(uuid::Uuid::from_bytes([2; 16]).to_string()),
            rp_id: Some("other.example".into()),
            ..Default::default()
        });
        let other = serde_json::to_value(&fido2_credentials[1]).unwrap();

        let mut vault = Fake {
            existing: Some(
                serde_json::from_value(
                    serde_json::to_value(&cipher).unwrap(),
                )
                .map_err(Into::into),
            ),
            persisted: true,
            ..Fake::default()
        };
        let stale = B64.encode([3; 16]);
        let error = super::register_with(
            &mut vault,
            Some("item-1"),
            ORIGIN,
            &stricknani(),
            Some("pw"),
            Some(&stale),
        )
        .unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(PasskeyError::ReplacementUnavailable)
        ));
        assert_eq!(vault.saved.len(), 0);

        vault.existing = Some(Ok(cipher));
        super::register_with(
            &mut vault,
            Some("item-1"),
            ORIGIN,
            &stricknani(),
            Some("pw"),
            Some(&B64.encode(old.as_bytes())),
        )
        .unwrap();
        let credentials = vault.saved[0].1["data"]["fido2_credentials"]
            .as_array()
            .unwrap();
        assert_eq!(credentials.len(), 2);
        assert_eq!(credentials[0], other);
        assert_eq!(credentials[1]["rp_id"], "wolle.anika.blue");
        assert_ne!(credentials[1]["credential_id"], old.to_string());
    }

    #[test]
    fn existing_item_gets_the_passkey() {
        let mut vault = Fake {
            existing: Some(Ok(login(Some("other.example")))),
            persisted: true,
            ..Fake::default()
        };
        register_with(
            &mut vault,
            Some("item-1"),
            ORIGIN,
            &stricknani(),
            Some("pw"),
        )
        .unwrap();
        let (item, saved) = &vault.saved[0];
        assert_eq!(item.as_deref(), Some("item-1"));
        assert_eq!(
            saved["data"]["fido2_credentials"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn item_in_another_account_is_explained() {
        let mut vault = Fake {
            existing: Some(Err(anyhow::Error::new(
                PasskeyError::ItemUnavailable,
            ))),
            ..Fake::default()
        };
        let (message, _) = failed(register_with(
            &mut vault,
            Some("item-in-bw"),
            ORIGIN,
            &stricknani(),
            Some("pw"),
        ));
        assert!(
            message.contains("not available in the selected vault account")
        );
    }

    #[test]
    fn read_only_organization_item_is_explained() {
        let mut vault = Fake {
            existing: Some(Ok(login(None))),
            save_error: Some(rbw::error::Error::RequestFailedWithBody {
                status: 400,
                body: "Cipher is not write accessible".into(),
            }),
            ..Fake::default()
        };
        let (message, detail) = failed(register_with(
            &mut vault,
            Some("org-item"),
            ORIGIN,
            &stricknani(),
            Some("pw"),
        ));
        assert!(message.contains("do not have permission"), "{message}");
        assert!(message.contains("read-only organization collection"));
        assert!(detail.contains("saving the passkey to the existing item"));
        assert!(detail.contains("Cipher is not write accessible"));
    }

    #[test]
    fn server_failures_name_their_status() {
        let mut vault = Fake {
            save_error: Some(rbw::error::Error::RequestFailed {
                status: 503,
            }),
            ..Fake::default()
        };
        let (message, detail) = failed(register_with(
            &mut vault,
            None,
            ORIGIN,
            &stricknani(),
            Some("pw"),
        ));
        assert!(message.contains("HTTP 503"), "{message}");
        assert!(detail.contains("503"));
    }

    #[test]
    fn unsynchronized_registration_is_not_reported_as_locked() {
        let (message, _) = failed(register_with(
            &mut Fake::default(),
            None,
            ORIGIN,
            &stricknani(),
            Some("pw"),
        ));
        assert!(message.contains("did not show up after synchronizing"));
        assert!(!message.to_lowercase().contains("unlock"));
    }

    #[test]
    fn site_options_rbw_cannot_honor_are_named() {
        let mut options = stricknani();
        options["pubKeyCredParams"] =
            json!([{"type": "public-key", "alg": -257}]);
        let (message, _) = failed(register_with(
            &mut Fake::default(),
            None,
            ORIGIN,
            &options,
            Some("pw"),
        ));
        assert!(message.contains("ES256"));

        let (message, _) = failed(register_with(
            &mut Fake {
                excluded: true,
                ..Fake::default()
            },
            None,
            ORIGIN,
            &{
                let mut o = stricknani();
                o["excludeCredentials"] = json!([{"type": "public-key", "id": B64.encode([1u8; 16])}]);
                o
            },
            Some("pw"),
        ));
        assert!(message.contains("already registered"));

        let (message, _) = failed(register_with(
            &mut Fake::default(),
            None,
            "https://evil.example",
            &stricknani(),
            Some("pw"),
        ));
        assert!(message.contains("does not match the page"), "{message}");
    }
}
