// `rbw folder list|create|rename|delete`, and the same operations for the
// MCP tools and `rbw serve`. Folder names are encrypted with the account key
// (never an organization's), so the server only ever sees cipherstrings:
// the names are decrypted here for display and matching, and encrypted
// here before they are sent.
//
// The `*_data` functions work on the active account and need it unlocked
// already; the CLI wrappers unlock it first.

use super::*;

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct FolderInfo {
    pub id: String,
    pub name: String,
    /// Entries in the folder, trashed ones not counted.
    pub items: usize,
}

fn store_tokens(
    db: &mut rbw::db::Db,
    tokens: Option<rbw::actions::RefreshedTokens>,
) -> anyhow::Result<()> {
    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
        save_db(db)?;
    }
    Ok(())
}

fn session_tokens(db: &rbw::db::Db) -> anyhow::Result<(String, String)> {
    match (&db.access_token, &db.refresh_token) {
        (Some(access), Some(refresh)) => {
            Ok((access.clone(), refresh.clone()))
        }
        _ => Err(Failure::locked("not logged in; run `rbw unlock`")),
    }
}

fn fetch_folders(db: &mut rbw::db::Db) -> anyhow::Result<Vec<FolderInfo>> {
    let (access, refresh) = session_tokens(db)?;
    let (tokens, folders) = rbw::actions::list_folders(&access, &refresh)?;
    store_tokens(db, tokens)?;
    let mut out = folders
        .into_iter()
        .map(|(id, encrypted)| {
            let name = crate::actions::decrypt(&encrypted, None, None)?;
            let items = db
                .entries
                .iter()
                .filter(|e| !e.deleted && e.folder_id.as_deref() == Some(&id))
                .count();
            Ok(FolderInfo { id, name, items })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
}

/// The folder a name or id refers to. An id wins, then an exact name, then
/// a name that differs only in case when that is unambiguous.
pub fn resolve_folder<'a>(
    folders: &'a [FolderInfo],
    needle: &str,
) -> anyhow::Result<&'a FolderInfo> {
    if let Some(folder) = folders.iter().find(|f| f.id == needle) {
        return Ok(folder);
    }
    let exact: Vec<_> = folders.iter().filter(|f| f.name == needle).collect();
    let candidates = if exact.is_empty() {
        let lower = needle.to_lowercase();
        folders
            .iter()
            .filter(|f| f.name.to_lowercase() == lower)
            .collect()
    } else {
        exact
    };
    match candidates.as_slice() {
        [] => Err(Failure::not_found(format!(
            "no folder named or with id {needle:?}"
        ))),
        [folder] => Ok(folder),
        several => Err(Failure::ambiguous(format!(
            "several folders are named {needle:?} ({}); use the id",
            several
                .iter()
                .map(|f| f.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn check_new_name(
    folders: &[FolderInfo],
    name: &str,
    except_id: Option<&str>,
) -> anyhow::Result<()> {
    if name.trim().is_empty() {
        return Err(InvalidInput::error("the folder name is empty"));
    }
    if folders
        .iter()
        .any(|f| f.name == name && Some(f.id.as_str()) != except_id)
    {
        return Err(InvalidInput::error(format!(
            "a folder named {name:?} already exists"
        )));
    }
    Ok(())
}

pub fn folder_list_data() -> anyhow::Result<Vec<FolderInfo>> {
    let mut db = load_db()?;
    fetch_folders(&mut db)
}

/// Creates a folder and returns its id.
pub fn folder_create_data(name: &str) -> anyhow::Result<String> {
    let mut db = load_db()?;
    let folders = fetch_folders(&mut db)?;
    check_new_name(&folders, name, None)?;
    let encrypted = crate::actions::encrypt(name, None, None)?;
    let (access, refresh) = session_tokens(&db)?;
    let (tokens, id) =
        rbw::actions::create_folder(&access, &refresh, &encrypted)?;
    after_server_write(&mut db, tokens)?;
    Ok(id)
}

/// Renames a folder (by name or id); returns it with its new name.
pub fn folder_rename_data(
    folder: &str,
    new_name: &str,
) -> anyhow::Result<FolderInfo> {
    let mut db = load_db()?;
    let folders = fetch_folders(&mut db)?;
    let target = resolve_folder(&folders, folder)?.clone();
    check_new_name(&folders, new_name, Some(&target.id))?;
    let encrypted = crate::actions::encrypt(new_name, None, None)?;
    let (access, refresh) = session_tokens(&db)?;
    let (tokens, ()) = rbw::actions::rename_folder(
        &access, &refresh, &target.id, &encrypted,
    )?;
    after_server_write(&mut db, tokens)?;
    Ok(FolderInfo {
        name: new_name.to_string(),
        ..target
    })
}

/// What `folder_delete_data` found and removed, for the confirmation
/// message and the callers' replies.
pub fn folder_delete_data(folder: &str) -> anyhow::Result<FolderInfo> {
    let mut db = load_db()?;
    let folders = fetch_folders(&mut db)?;
    let target = resolve_folder(&folders, folder)?.clone();
    let (access, refresh) = session_tokens(&db)?;
    let (tokens, ()) =
        rbw::actions::delete_folder(&access, &refresh, &target.id)?;
    after_server_write(&mut db, tokens)?;
    Ok(target)
}

pub fn list_folders(output: OutputMode) -> anyhow::Result<()> {
    unlock(None, None)?;
    let folders = folder_list_data()?;
    if output_is_structured(output) {
        write_serialized_pretty(
            &folders,
            output,
            "failed to write folders to stdout",
        )?;
    } else if output == OutputMode::Name {
        for folder in &folders {
            println!("{}", folder.name);
        }
    } else {
        let rows = folders
            .iter()
            .map(|f| vec![f.id.clone(), f.name.clone(), f.items.to_string()])
            .collect::<Vec<_>>();
        print_table(
            &[
                TableColumn {
                    header: "id",
                    style: TableColumnStyle::Id,
                },
                TableColumn {
                    header: "name",
                    style: TableColumnStyle::Name,
                },
                TableColumn {
                    header: "items",
                    style: TableColumnStyle::Default,
                },
            ],
            &rows,
            "",
        )?;
    }
    Ok(())
}

pub fn create_folder(name: &str) -> anyhow::Result<()> {
    unlock(None, None)?;
    println!("{}", folder_create_data(name)?);
    Ok(())
}

pub fn rename_folder(old: &str, new: &str) -> anyhow::Result<()> {
    unlock(None, None)?;
    folder_rename_data(old, new)?;
    Ok(())
}

pub fn delete_folder(folder: &str, yes: bool) -> anyhow::Result<()> {
    unlock(None, None)?;
    if !yes {
        let mut db = load_db()?;
        let folders = fetch_folders(&mut db)?;
        let target = resolve_folder(&folders, folder)?;
        let moved = match target.items {
            0 => String::new(),
            n => format!(
                " Its {n} item{} will move to \"No folder\".",
                if n == 1 { "" } else { "s" }
            ),
        };
        if !confirm(&format!(
            "Delete folder {}?{moved}",
            style::name(&target.name, stdout_supports_color())
        ))? {
            return Ok(());
        }
    }
    folder_delete_data(folder)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: &str, name: &str) -> FolderInfo {
        FolderInfo {
            id: id.to_string(),
            name: name.to_string(),
            items: 0,
        }
    }

    #[test]
    fn resolve_prefers_id_then_exact_then_case_insensitive() {
        let folders = [
            folder("a1", "Work"),
            folder("b2", "work"),
            folder("c3", "Home"),
        ];
        assert_eq!(resolve_folder(&folders, "c3").unwrap().name, "Home");
        assert_eq!(resolve_folder(&folders, "work").unwrap().id, "b2");
        assert_eq!(resolve_folder(&folders, "hOME").unwrap().id, "c3");
        let err = resolve_folder(&folders, "wORK").unwrap_err();
        assert_eq!(exit_status(&err), 5);
        let err = resolve_folder(&folders, "nope").unwrap_err();
        assert_eq!(exit_status(&err), 3);
    }

    #[test]
    fn new_names_must_be_unique_and_not_empty() {
        let folders = [folder("a1", "Work")];
        assert!(check_new_name(&folders, "Home", None).is_ok());
        assert!(check_new_name(&folders, "Work", None).is_err());
        assert!(check_new_name(&folders, "Work", Some("a1")).is_ok());
        assert!(check_new_name(&folders, "  ", None).is_err());
    }
}
