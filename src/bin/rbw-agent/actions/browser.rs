use super::{load_db, lock_db, resolve_account, save_db, sync};
use anyhow::Context as _;
use base64::Engine as _;
use rbw::config::{Account, Config};
use rbw::db::{Db, Entry, EntryData, Fido2Credential};
use rbw::remote_api::{
    ApiError, ClientPolicy, ErrorCode, FieldRef, PasskeyAssertionRequest,
    PasskeyCredential, PasskeyItem, PasskeyListResponse, SearchItem,
    SearchResponse,
};
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Arc;
use tokio::sync::Mutex;

type Agent = Arc<Mutex<crate::state::State>>;

fn unavailable() -> ApiError {
    ApiError::new(ErrorCode::Unavailable)
}

async fn vault(
    agent: &Agent,
    client: &ClientPolicy,
) -> Result<(Account, Db), ApiError> {
    let name = client
        .account
        .as_deref()
        .ok_or_else(|| ApiError::new(ErrorCode::Forbidden))?;
    let account = resolve_account(Some(name))
        .await
        .map_err(|_| unavailable())?;
    if agent.lock().await.needs_unlock(&account.name) {
        return Err(ApiError::new(ErrorCode::VaultLocked));
    }
    let db = load_db(&account).await.map_err(|_| unavailable())?;
    Ok((account, db))
}

fn item_keys<T>(
    state: &crate::state::State,
    account: &Account,
    entry: &Entry,
    use_keys: impl FnOnce(&rbw::locked::Keys) -> T,
) -> anyhow::Result<T> {
    let keys = state
        .key(&account.name, entry.org_id.as_deref())
        .context("vault keys unavailable")?;
    let key = entry
        .key
        .as_deref()
        .map(|key| {
            anyhow::Ok(
                rbw::cipherstring::CipherString::new(key)?
                    .unwrap_key(keys)?,
            )
        })
        .transpose()?;
    Ok(use_keys(key.as_ref().unwrap_or(keys)))
}

fn text(keys: &rbw::locked::Keys, value: Option<&str>) -> Option<String> {
    let encrypted = rbw::cipherstring::CipherString::new(value?).ok()?;
    String::from_utf8(encrypted.decrypt_symmetric(keys, None).ok()?).ok()
}

pub async fn search(
    agent: &Agent,
    client: &ClientPolicy,
    url: Option<&url::Url>,
    query: &str,
    site_only: bool,
) -> Result<SearchResponse, ApiError> {
    let (account, db) = vault(agent, client).await?;
    let default = Config::load_async()
        .await
        .map_err(|_| unavailable())?
        .default_uri_match;
    let query = query.to_lowercase();
    let words: Vec<_> = query.split_whitespace().collect();
    let state = agent.lock().await;
    if state.needs_unlock(&account.name) {
        return Err(ApiError::new(ErrorCode::VaultLocked));
    }
    let mut items = Vec::new();
    for entry in db.entries.iter().filter(|entry| {
        !entry.deleted && !entry.archived && !entry.master_password_reprompt()
    }) {
        let EntryData::Login {
            username,
            password,
            totp,
            uris,
            ..
        } = &entry.data
        else {
            continue;
        };
        let fields = client.fields_for(&entry.id);
        if fields.is_empty() {
            continue;
        }
        let result = item_keys(&state, &account, entry, |keys| {
            let name = text(keys, Some(&entry.name))?;
            let username = if fields.contains(&FieldRef::Username) {
                text(keys, username.as_deref())
            } else {
                None
            };
            let folder = if fields.contains(&FieldRef::Name) {
                let personal_key = state.key(&account.name, None)?;
                text(personal_key, entry.folder.as_deref())
            } else {
                None
            };
            let uris: Vec<_> = uris
                .iter()
                .enumerate()
                .filter(|(index, _)| {
                    fields.contains(&FieldRef::UriAll)
                        || fields.contains(&FieldRef::Uri(*index))
                })
                .filter_map(|(_, uri)| {
                    Some((text(keys, Some(&uri.uri))?, uri))
                })
                .collect();
            let site = url.is_some_and(|url| {
                uris.iter().any(|(uri, stored)| {
                    !rbw::uri_match::skip_insecure_uri(url, uri)
                        && rbw::uri_match::matches_url(
                            uri,
                            stored.match_type,
                            url,
                            default,
                        )
                        && rbw::uri_match::is_intact(
                            entry.key.is_some(),
                            stored,
                            uri,
                            |value| text(keys, Some(value)).ok_or(()),
                        )
                })
            });
            if !site
                && (site_only
                    || url.is_some_and(|url| {
                        rbw::uri_match::skip_insecure_uri(url, "")
                    }))
            {
                return None;
            }
            let wanted = if words.is_empty() {
                true
            } else {
                let haystack = std::iter::once(name.as_str())
                    .chain(username.as_deref())
                    .chain(folder.as_deref())
                    .chain(uris.iter().map(|(uri, _)| uri.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_lowercase();
                words.iter().all(|word| haystack.contains(*word))
            };
            if !wanted {
                return None;
            }
            let favicon_host = uris.iter().find_map(|(uri, _)| {
                let uri = url::Url::parse(uri).ok()?;
                if matches!(uri.scheme(), "http" | "https") {
                    uri.host_str().map(str::to_owned)
                } else {
                    None
                }
            });
            Some(SearchItem {
                id: entry.id.clone(),
                name,
                username,
                folder,
                favicon_host,
                site,
                has_password: fields.contains(&FieldRef::Password)
                    && password.is_some(),
                has_totp: fields.contains(&FieldRef::Totp) && totp.is_some(),
                fields: fields
                    .into_iter()
                    .map(FieldRef::path_token)
                    .collect(),
            })
        });
        if let Ok(Some(item)) = result {
            items.push(item);
        }
    }
    items.sort_by_cached_key(|item| (!item.site, item.name.to_lowercase()));
    items.truncate(50);
    Ok(SearchResponse { items })
}

fn can_use_passkeys(client: &ClientPolicy) -> bool {
    client.all_items.contains(&FieldRef::Passkey)
        || client
            .items
            .values()
            .any(|items| items.contains(&FieldRef::Passkey))
}

fn passkey_entries<'a>(
    db: &'a Db,
    client: &'a ClientPolicy,
) -> impl Iterator<Item = &'a Entry> {
    db.entries.iter().filter(|entry| {
        !entry.deleted
            && !entry.archived
            && !entry.master_password_reprompt()
            && client.permits(&entry.id, &FieldRef::Passkey)
    })
}

pub async fn find_passkeys(
    agent: &Agent,
    client: &ClientPolicy,
    rp: &str,
) -> Result<PasskeyListResponse, ApiError> {
    if !can_use_passkeys(client) {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    if rp.is_empty() || rp.len() > 253 {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }
    let (account, db) = vault(agent, client).await?;
    let state = agent.lock().await;
    if state.needs_unlock(&account.name) {
        return Err(ApiError::new(ErrorCode::VaultLocked));
    }
    let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let items = passkey_entries(&db, client)
        .filter_map(|entry| {
            let EntryData::Login {
                username,
                fido2_credentials,
                ..
            } = &entry.data
            else {
                return None;
            };
            item_keys(&state, &account, entry, |keys| {
                let credentials: Vec<_> = fido2_credentials
                    .iter()
                    .filter(|credential| {
                        text(keys, credential.rp_id.as_deref()).as_deref()
                            == Some(rp)
                    })
                    .map(|credential| {
                        let id =
                            text(keys, credential.credential_id.as_deref())
                                .and_then(|id| {
                                    rbw::passkey::credential_id_bytes(&id)
                                        .ok()
                                })
                                .map(|id| b64url.encode(id));
                        let user = text(
                            keys,
                            credential
                                .user_name
                                .as_deref()
                                .or(credential.user_display_name.as_deref()),
                        );
                        (id, user)
                    })
                    .collect();
                let passkey_user = credentials.first()?.1.clone();
                Some(PasskeyItem {
                    id: entry.id.clone(),
                    name: text(keys, Some(&entry.name)).unwrap_or_default(),
                    user: if client.permits(&entry.id, &FieldRef::Username) {
                        text(keys, username.as_deref())
                    } else {
                        None
                    },
                    rp_id: rp.to_owned(),
                    passkey_user,
                    credentials: credentials
                        .into_iter()
                        .filter_map(|(id, user)| {
                            Some(PasskeyCredential { id: id?, user })
                        })
                        .collect(),
                })
            })
            .ok()
            .flatten()
        })
        .take(50)
        .collect();
    Ok(PasskeyListResponse { items })
}

struct Selection<'a> {
    entry: &'a Entry,
    index: usize,
    raw_id: String,
}

fn select<'a>(
    db: &'a Db,
    client: &'a ClientPolicy,
    state: &crate::state::State,
    account: &Account,
    request: &PasskeyAssertionRequest,
) -> Result<Selection<'a>, ApiError> {
    if state.needs_unlock(&account.name) {
        return Err(ApiError::new(ErrorCode::VaultLocked));
    }
    let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut selected = None;
    for entry in passkey_entries(db, client).filter(|item| {
        request.item_id.as_ref().is_none_or(|id| id == &item.id)
    }) {
        let EntryData::Login {
            fido2_credentials, ..
        } = &entry.data
        else {
            continue;
        };
        let matching = item_keys(state, account, entry, |keys| {
            fido2_credentials
                .iter()
                .enumerate()
                .filter_map(|(index, credential)| {
                    if text(keys, credential.rp_id.as_deref()).as_deref()
                        != Some(&request.rp_id)
                    {
                        return None;
                    }
                    let id = text(keys, credential.credential_id.as_deref())?;
                    let raw_id = b64url
                        .encode(rbw::passkey::credential_id_bytes(&id).ok()?);
                    (request.allow_credentials.is_empty()
                        || request
                            .allow_credentials
                            .iter()
                            .any(|id| id.trim_end_matches('=') == raw_id))
                    .then_some(Selection {
                        entry,
                        index,
                        raw_id,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
        for candidate in matching {
            if selected.replace(candidate).is_some() {
                return Err(ApiError::new(ErrorCode::InvalidRequest));
            }
        }
    }
    selected.ok_or_else(|| ApiError::new(ErrorCode::NotFound))
}

fn credential(
    entry: &Entry,
    index: usize,
) -> anyhow::Result<&Fido2Credential> {
    let EntryData::Login {
        fido2_credentials, ..
    } = &entry.data
    else {
        anyhow::bail!("passkey requires a login item");
    };
    fido2_credentials.get(index).context("passkey missing")
}

fn counter(
    state: &crate::state::State,
    account: &Account,
    selected: &Selection<'_>,
) -> anyhow::Result<u32> {
    let credential = credential(selected.entry, selected.index)?;
    item_keys(state, account, selected.entry, |keys| {
        Ok(text(keys, credential.counter.as_deref())
            .context("missing passkey counter")?
            .parse()?)
    })?
}

/// Writes the counter `next` to the server. The entry's revision guards the
/// write: a stale local copy is refused, never signed with. The local copy
/// is left as it was, for the caller to sync.
async fn reserve_counter(
    agent: &Agent,
    account: &Account,
    db: &Db,
    selected: &Selection<'_>,
    next: u32,
) -> anyhow::Result<()> {
    let mut entry = selected.entry.clone();
    anyhow::ensure!(
        entry.revision_date.is_some(),
        "missing passkey server revision"
    );
    let encrypted = {
        let state = agent.lock().await;
        item_keys(&state, account, &entry, |keys| {
            rbw::cipherstring::CipherString::encrypt_symmetric(
                keys,
                next.to_string().as_bytes(),
            )
        })??
    };
    let EntryData::Login {
        fido2_credentials, ..
    } = &mut entry.data
    else {
        anyhow::bail!("passkey requires a login item");
    };
    fido2_credentials[selected.index].counter = Some(encrypted.to_string());
    let access = db.access_token.clone().context("missing access token")?;
    let refresh =
        db.refresh_token.clone().context("missing refresh token")?;
    let target = account.clone();
    let (tokens, ()) = tokio::task::spawn_blocking(move || {
        rbw::actions::AGENT_ACCOUNT.sync_scope(target, || {
            rbw::actions::edit(
                &access,
                &refresh,
                &entry.id,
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
        })
    })
    .await??;
    if let Some(tokens) = tokens {
        let _lock = lock_db(account).await?;
        let mut db = load_db(account).await?;
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
        save_db(account, &db).await?;
    }
    Ok(())
}

/// How long a sign-in waits for the one before it with the same item, whose
/// vault sync may still be running.
const ITEM_LOCK_WAIT: std::time::Duration =
    std::time::Duration::from_secs(20);

/// The lock on one item's passkey counter, shared with `rbw passkey`.
async fn lock_item(item_id: &str) -> Result<std::fs::File, ApiError> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(
            rbw::dirs::pid_file()
                .with_file_name(format!("passkey-{item_id}.lock")),
        )
        .map_err(|_| unavailable())?;
    wait_for_lock(&lock, ITEM_LOCK_WAIT).await?;
    Ok(lock)
}

async fn wait_for_lock(
    lock: &std::fs::File,
    wait: std::time::Duration,
) -> Result<(), ApiError> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock)
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50))
                    .await;
            }
            Err(_) => return Err(unavailable()),
        }
    }
}

pub async fn assert_passkey(
    agent: Agent,
    client: &ClientPolicy,
    request: &PasskeyAssertionRequest,
) -> Result<serde_json::Value, ApiError> {
    // Match the secret agent's per-value limits. The router also caps the
    // total request, including JSON overhead and URL fields.
    const MAX_WEBAUTHN_VALUE: usize = 16 * 1024;
    const MAX_CREDENTIALS: usize = 64;
    if !can_use_passkeys(client)
        || request
            .item_id
            .as_ref()
            .is_some_and(|id| !client.permits(id, &FieldRef::Passkey))
    {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    if request.rp_id.is_empty()
        || request.rp_id.len() > 253
        || request.challenge.is_empty()
        || request.challenge.len() > MAX_WEBAUTHN_VALUE
        || request.origin.len() > MAX_WEBAUTHN_VALUE
        || request.allow_credentials.len() > MAX_CREDENTIALS
        || request
            .allow_credentials
            .iter()
            .any(|id| id.len() > MAX_WEBAUTHN_VALUE)
        || base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(request.challenge.trim_end_matches('='))
            .is_err()
    {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }
    let origin =
        rbw::passkey::checked_origin(&request.origin, &request.rp_id)
            .map_err(|_| ApiError::new(ErrorCode::InvalidRequest))?;
    let (account, db) = vault(&agent, client).await?;
    rbw::actions::AGENT_ACCOUNT
        .scope(
            account.clone(),
            sign(&agent, client, &account, db, request, &origin),
        )
        .await
}

/// Signs right away: the new counter is written to the server first, guarded by
/// the item's revision, and only if that fails is the vault synced and the
/// sign-in tried once more. The vault is synced after the answer; the item stays
/// locked until then, so the next sign-in never starts from the old counter.
async fn sign(
    agent: &Agent,
    client: &ClientPolicy,
    account: &Account,
    db: Db,
    request: &PasskeyAssertionRequest,
    origin: &str,
) -> Result<serde_json::Value, ApiError> {
    let (item_id, raw_id) = {
        let state = agent.lock().await;
        let selected = select(&db, client, &state, account, request)?;
        (selected.entry.id.clone(), selected.raw_id)
    };
    uuid::Uuid::parse_str(&item_id).map_err(|_| unavailable())?;
    let lock = lock_item(&item_id).await?;
    let target = (item_id.as_str(), raw_id.as_str());
    let first =
        sign_once(agent, client, account, request, origin, target).await;
    let signed = if let Ok(signed) = first {
        signed
    } else {
        log::debug!("passkey sign-in failed, syncing and retrying");
        sync(None, agent.clone(), account)
            .await
            .map_err(|_| unavailable())?;
        sign_once(agent, client, account, request, origin, target).await?
    };
    if signed.reserved {
        let (agent, account) = (agent.clone(), account.clone());
        tokio::spawn(async move {
            let synced = rbw::actions::AGENT_ACCOUNT
                .scope(account.clone(), sync(None, agent, &account))
                .await;
            if let Err(e) = synced {
                // The next sign-in's write is then refused as stale, and it
                // syncs itself.
                log::warn!("failed to sync after a passkey sign-in: {e:#}");
            }
            drop(lock);
        });
    }
    Ok(signed.assertion)
}

struct Signed {
    assertion: serde_json::Value,
    /// A new counter was written to the server.
    reserved: bool,
}

/// One sign-in with the local vault as it is, for the item and credential
/// `target` names.
async fn sign_once(
    agent: &Agent,
    client: &ClientPolicy,
    account: &Account,
    request: &PasskeyAssertionRequest,
    origin: &str,
    (item_id, raw_id): (&str, &str),
) -> Result<Signed, ApiError> {
    let starts_counter = Config::load_async()
        .await
        .map_err(|_| unavailable())?
        .passkey_counter;
    let db = load_db(account).await.map_err(|_| unavailable())?;
    let (selected, key, user_handle, previous) = {
        use p256::pkcs8::DecodePrivateKey as _;
        let state = agent.lock().await;
        let selected = select(&db, client, &state, account, request)?;
        if selected.entry.id != item_id || selected.raw_id != raw_id {
            return Err(ApiError::new(ErrorCode::NotFound));
        }
        let previous =
            counter(&state, account, &selected).map_err(|_| unavailable())?;
        let credential = credential(selected.entry, selected.index)
            .map_err(|_| unavailable())?;
        let (key, handle) =
            item_keys(&state, account, selected.entry, |keys| {
                anyhow::ensure!(
                    text(keys, credential.key_type.as_deref()).as_deref()
                        == Some("public-key")
                        && text(keys, credential.key_algorithm.as_deref())
                            .as_deref()
                            == Some("ECDSA")
                        && text(keys, credential.key_curve.as_deref())
                            .as_deref()
                            == Some("P-256"),
                    "unsupported passkey key type",
                );
                let encoded = zeroize::Zeroizing::new(
                    text(keys, credential.key_value.as_deref())
                        .context("missing passkey key")?,
                );
                let key_bytes =
                    zeroize::Zeroizing::new(rbw::passkey::decode(&encoded)?);
                let key =
                    p256::ecdsa::SigningKey::from_pkcs8_der(&key_bytes)?;
                Ok((
                    key,
                    text(keys, credential.user_handle.as_deref())
                        .as_deref()
                        .map(rbw::passkey::decode)
                        .transpose()?,
                ))
            })
            .and_then(|result: anyhow::Result<_>| result)
            .map_err(|_| unavailable())?;
        (selected, key, handle, previous)
    };
    let reserved = if previous == 0 && !starts_counter {
        0
    } else {
        rbw::passkey::next_counter(previous).map_err(|_| unavailable())?
    };
    if reserved > previous {
        reserve_counter(agent, account, &db, &selected, reserved)
            .await
            .map_err(|e| {
                log::debug!("failed to reserve a passkey counter: {e:#}");
                unavailable()
            })?;
    }
    let state = agent.lock().await;
    if state.needs_unlock(&account.name) {
        return Err(ApiError::new(ErrorCode::VaultLocked));
    }
    let (client_data, auth_data, signature) =
        rbw::passkey::sign_assertion_with_verification(
            &key,
            &request.rp_id,
            origin,
            &request.challenge,
            reserved,
            request.user_verified,
        )
        .map_err(|_| unavailable())?;
    drop(state);
    let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let assertion = serde_json::json!({
        "id": raw_id,
        "rawId": raw_id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64url.encode(client_data),
            "authenticatorData": b64url.encode(auth_data),
            "signature": b64url.encode(signature),
            "userHandle": user_handle.map(|handle| b64url.encode(handle)),
        },
        "counter": reserved,
    });
    Ok(Signed {
        assertion,
        reserved: reserved > previous,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_sign_in_waits_for_the_items_lock() {
        let path = tempfile::NamedTempFile::new().unwrap();
        let open = || std::fs::File::open(path.path()).unwrap();
        let (held, next) = (open(), open());
        held.try_lock().unwrap();
        let short = std::time::Duration::from_millis(120);
        assert!(wait_for_lock(&next, short).await.is_err());
        let release = tokio::spawn(async move {
            tokio::time::sleep(short).await;
            drop(held);
        });
        wait_for_lock(&next, ITEM_LOCK_WAIT).await.unwrap();
        release.await.unwrap();
    }
}
