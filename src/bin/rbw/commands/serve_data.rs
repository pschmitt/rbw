// What `rbw serve` does to the vault, as plain functions: they take and
// return data (no printing, no prompting), work on the active account and
// need it unlocked already. An agent that is locked or gone is a `Failure`
// of kind `Locked`, an unknown id one of kind `NotFound`.

use super::*;

fn serve_unlocked() -> anyhow::Result<()> {
    crate::actions::unlocked()
        .map_err(|e| Failure::locked(format!("the vault is locked ({e:#})")))
}

pub fn serve_status() -> serde_json::Value {
    let status = match crate::actions::unlocked() {
        Ok(()) => "unlocked",
        Err(_) => "locked",
    };
    let account = crate::actions::current_account().or_else(|| {
        rbw::config::Config::load()
            .ok()
            .map(|config| config.primary_account_name())
    });
    serde_json::json!({
        "status": status,
        "account": account,
        "version": env!("CARGO_PKG_VERSION"),
        "redact": redact_enabled(),
    })
}

pub fn serve_sync() -> anyhow::Result<()> {
    crate::actions::sync()
}

pub fn serve_lock() -> anyhow::Result<()> {
    crate::actions::lock()
}

fn cipher_matches(cipher: &DecryptedCipher, needle: &str) -> bool {
    let needle = needle.to_lowercase();
    let has = |s: &str| s.to_lowercase().contains(&needle);
    if has(&cipher.name) {
        return true;
    }
    match &cipher.data {
        DecryptedData::Login { username, uris, .. } => {
            username.as_deref().is_some_and(has)
                || uris.iter().flatten().any(|uri| has(&uri.uri))
        }
        _ => false,
    }
}

/// The entries of the active account, decrypted. `search` matches the name,
/// username and URIs (not the notes, which may be secret); `folder_id` is
/// a folder id, or `null` for the entries in no folder; `trash` selects the
/// trashed entries instead of the live ones.
pub fn serve_list_items(
    search: Option<&str>,
    folder_id: Option<&str>,
    trash: bool,
) -> anyhow::Result<Vec<DecryptedCipher>> {
    serve_unlocked()?;
    let db = load_db()?;
    let entries: Vec<&rbw::db::Entry> = db
        .entries
        .iter()
        .filter(|entry| entry.deleted == trash)
        .filter(|entry| match folder_id {
            None => true,
            Some("null") => entry.folder_id.is_none(),
            Some(id) => entry.folder_id.as_deref() == Some(id),
        })
        .collect();
    let _prefetched = prefetch_cipher_decrypts(entries.iter().copied());
    let mut out: Vec<DecryptedCipher> = entries
        .into_iter()
        .filter_map(|entry| match decrypt_cipher(entry) {
            Ok(cipher) => Some(cipher),
            Err(e) => {
                log::warn!("failed to decrypt entry: {e}");
                None
            }
        })
        .filter(|cipher| search.is_none_or(|s| cipher_matches(cipher, s)))
        .collect();
    out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn find_by_id(db: &rbw::db::Db, id: &str) -> anyhow::Result<rbw::db::Entry> {
    db.entries
        .iter()
        .find(|entry| entry.id == id)
        .cloned()
        .ok_or_else(|| Failure::not_found(format!("no item with id {id:?}")))
}

pub fn serve_get_item(id: &str) -> anyhow::Result<DecryptedCipher> {
    serve_unlocked()?;
    let db = load_db()?;
    decrypt_cipher(&find_by_id(&db, id)?)
}

/// The current TOTP code of a login.
pub fn serve_totp(id: &str) -> anyhow::Result<String> {
    let cipher = serve_get_item(id)?;
    match cipher.data {
        DecryptedData::Login {
            totp: Some(secret), ..
        } => generate_totp(&secret),
        _ => Err(Failure::not_found("this item has no TOTP secret")),
    }
}

fn refuse_masked(cipher: &EditableCipher) -> anyhow::Result<()> {
    if contains_masked_secret(&serde_json::to_value(cipher)?) {
        return Err(InvalidInput::error(format!(
            "the item contains the redaction mask {MASKED_SECRET:?}; send \
             the real values"
        )));
    }
    Ok(())
}

/// Creates an item; returns its id.
pub fn serve_add_item(cipher: &EditableCipher) -> anyhow::Result<String> {
    serve_unlocked()?;
    refuse_masked(cipher)?;
    let mut db = load_db()?;
    add_entry(&mut db, cipher)
}

fn type_of(data: &EditableData) -> Option<String> {
    serde_json::to_value(data)
        .ok()?
        .get("type")?
        .as_str()
        .map(str::to_string)
}

/// Replaces an item with `cipher` (the whole item, as `rbw template`
/// shows it). The type cannot change, and the passkeys of a login, which
/// are not hand-written, stay when the body leaves them out.
pub fn serve_edit_item(
    id: &str,
    mut cipher: EditableCipher,
) -> anyhow::Result<()> {
    serve_unlocked()?;
    refuse_masked(&cipher)?;
    let mut db = load_db()?;
    let entry = find_by_id(&db, id)?;
    let mut current = decrypted_to_editable(&decrypt_cipher(&entry)?);
    if type_of(&cipher.data) != type_of(&current.data) {
        return Err(InvalidInput::error("an item's type cannot be changed"));
    }
    if let (
        EditableData::Login {
            fido2_credentials: new,
            ..
        },
        EditableData::Login {
            fido2_credentials: old,
            ..
        },
    ) = (&mut cipher.data, &mut current.data)
    {
        if new.is_empty() {
            std::mem::swap(new, old);
        }
    }
    tui_save_edit(&mut db, &entry, &cipher)
}

/// Moves an item to the trash, or with `permanent` deletes it for good.
pub fn serve_delete_item(id: &str, permanent: bool) -> anyhow::Result<()> {
    serve_unlocked()?;
    let mut db = load_db()?;
    let entry = find_by_id(&db, id)?;
    if permanent {
        let (access, refresh) = (
            db.access_token
                .clone()
                .ok_or_else(|| Failure::locked("not logged in"))?,
            db.refresh_token
                .clone()
                .ok_or_else(|| Failure::locked("not logged in"))?,
        );
        let (tokens, ()) =
            rbw::actions::delete_permanently(&access, &refresh, &entry.id)?;
        after_server_write(&mut db, tokens)
    } else {
        tui_delete(&mut db, &entry)
    }
}

pub fn serve_restore_item(id: &str) -> anyhow::Result<()> {
    serve_unlocked()?;
    let mut db = load_db()?;
    let entry = find_by_id(&db, id)?;
    tui_restore(&mut db, &entry)
}

pub fn serve_folders() -> anyhow::Result<Vec<FolderInfo>> {
    serve_unlocked()?;
    folder_list_data()
}

pub fn serve_folder_create(name: &str) -> anyhow::Result<String> {
    serve_unlocked()?;
    folder_create_data(name)
}

pub fn serve_folder_rename(
    folder: &str,
    name: &str,
) -> anyhow::Result<FolderInfo> {
    serve_unlocked()?;
    folder_rename_data(folder, name)
}

pub fn serve_folder_delete(folder: &str) -> anyhow::Result<FolderInfo> {
    serve_unlocked()?;
    folder_delete_data(folder)
}
