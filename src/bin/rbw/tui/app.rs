// Application state and behaviour for the interactive vault browser.
//
// `App` owns the local db plus a batch-decrypted search index (parallel to
// `db.entries`) and drives all interaction. Rendering lives in `super::ui`,
// which reads the public(-in-module) state exposed here.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::commands::{
    self, ArchivedFilter, DecryptedCipher, DecryptedData,
    DecryptedSearchCipher, EditableCipher, EditableData, EditableUri,
    TrashFilter,
};

use super::input::Input;
use super::keymap::{Keymap, TuiAction};

// Collections, passkeys and Sends: see the module.
mod extras;
#[cfg(test)]
pub use extras::PasskeyRow;
pub use extras::{
    send_row, ItemSettingRow, ItemSettingsView, PasskeyView, ReferenceRow,
    SendsView,
};

// What the event loop should do after a keypress. Everything except spawning
// an external editor is handled inline (agent round-trips are synchronous and
// safe while the alternate screen is active); `$EDITOR` needs the real terminal
// back, so it is bounced up to the loop.
pub enum Action {
    None,
    Quit,
    OpenEditor,
    // Unlock the named account; bounced to the event loop because pinentry
    // needs the real terminal (like OpenEditor).
    UnlockAccount(String),
    // Unlock the named account and immediately sync it afterwards.
    UnlockAndSyncAccount(String),
    // Sync the named account entirely inside the TUI.
    SyncAccount(String),
    // Auto-unlock a linked account and sync it entirely inside the TUI.
    AutoUnlockAndSyncAccount(String),
    // Lock the active account and show the TUI lock screen. The subsequent
    // unlock is bounced to the event loop because pinentry needs the real
    // terminal.
    LockScreen,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Success,
    Warn,
    Error,
}

pub struct Status {
    pub text: String,
    pub level: Level,
}

pub enum Mode {
    Normal,
    Search,
    Edit(EditForm),
    // Esc/Ctrl-C on an edit form with unsaved changes: asks before throwing
    // them away. Carries the form so "no" can go straight back to it.
    ConfirmDiscard(Box<EditForm>),
    ConfirmDelete,
    Attachments(AttachmentView),
    // The selected login's passkeys, with delete (after a `y`).
    Passkeys(PasskeyView),
    // rbw's settings of the selected item, toggled in place.
    ItemSettings(ItemSettingsView),
    // The Sends view: list, create, edit, copy link, delete.
    Sends(SendsView),
    Accounts(AccountsView),
    // Confirm clearing the named account's `credential_source` link, from
    // the accounts panel. Carries the account name since this mode replaces
    // `Mode::Accounts` (and its cursor/list) while the dialog is up.
    ConfirmClearCredentialSource(String),
    Prompt(Prompt),
    // A filterable single-select list overlay -- currently only the
    // two-step credential_source account/item picker (see `PickerKind`).
    Picker(PickerView),
    Settings(SettingsView),
    Help,
    // The agent locked the named account out from under us (another process
    // ran `rbw lock`/`rbw stop-agent`, or `lock_timeout` fired) — see
    // `App::poll_agent_lock`. Blocks normal interaction until the user
    // re-unlocks (or quits), same as the other modal overlays.
    LockedPrompt(String),
    // The user manually locked the TUI. Unlike `LockedPrompt`, this modal
    // cannot be dismissed without re-entering the master password.
    ScreenLocked(String),
    // A sync for the named account failed because its refresh token was
    // rejected by the server (`Error::SessionExpired`) -- the local vault
    // is still unlocked and readable, but talking to the server again
    // needs a fresh interactive login, not just a pinentry-cached unlock.
    // Set from the `tui/mod.rs` sync helpers, which recognize the error by
    // its message (the only thing that survives the agent IPC boundary).
    SessionExpiredPrompt(String),
}

// The accounts/settings panel: every configured account with its lock state
// and primary marker, plus a cursor.
pub struct AccountsView {
    pub accounts: Vec<commands::TuiAccount>,
    pub selected: usize,
}

// What a filled-in `Prompt` should do on submit.
pub enum PromptKind {
    // Upload the entered file path as an attachment on the entry with `id` in
    // the vault `owner`.
    AttachmentUpload {
        owner: usize,
        id: String,
    },
    // Add a new account from the entered name / email / server-url fields.
    AddAccount,
    // Create a text (or, with `file`, a file) Send; the Sends view is
    // carried along to go back to.
    SendCreate {
        view: Box<SendsView>,
        file: bool,
    },
    // Edit a Send's name, text (`text`) and expiry.
    SendEdit {
        view: Box<SendsView>,
        id: String,
        text: bool,
    },
    // Set or remove the reference that gives one of rbw's fields of an
    // item (`base`); back to the item settings at `selected` afterwards.
    FieldReference {
        owner: usize,
        id: String,
        base: &'static str,
        selected: usize,
    },
}

pub struct PromptField {
    pub label: &'static str,
    pub input: Input,
    // Shown as bullets (a Send's password).
    pub secret: bool,
}

// Which step of a multi-step `Mode::Picker` flow is showing, and what to do
// once its selection is confirmed. Currently only the credential_source
// account/item picker (opened from the accounts panel's `l`), but the shape
// generalizes to any other "pick one of these strings" flow later.
pub enum PickerKind {
    // Step 1: choose which *other* configured account holds `name`'s master
    // password. Confirming advances to a `CredentialSourceItem` picker
    // scoped to the chosen account rather than submitting anything yet.
    CredentialSourceAccount {
        name: String,
    },
    // Step 2: choose which Login item, in `source_account`'s vault, holds
    // it. Confirming calls `commands::tui_account_set_credential_source`.
    CredentialSourceItem {
        name: String,
        source_account: String,
    },
    // Choose the type of a new item; confirming opens its (blank) form.
    AddType,
    // Choose one field of the selected item to copy (see `copy_targets`).
    // The values are looked up again from the item when confirmed, so no
    // secret is held by the picker.
    CopyField,
    // Choose which of the selected login's URIs to open.
    OpenUri,
    // Choose a previous password of the selected item to copy.
    History,
    // Choose the folder to move the selected item to; a typed name that
    // matches no existing folder creates it.
    MoveFolder,
    // Choose the collections of an organization item (multi-select): `ids`
    // are the collection ids, parallel to the picker's items.
    Collections {
        owner: usize,
        id: String,
        ids: Vec<String>,
    },
    // Choose the collections a new item is created in (multi-select, over
    // the new-item form set aside in `App::form_behind_picker`): `ids` and
    // `labels` are parallel to the picker's items.
    NewItemCollections {
        ids: Vec<String>,
        labels: Vec<String>,
    },
    // Choose the login whose password the item `id` follows: `leaders`
    // are parallel to the picker's items, `None` for "stop following".
    FollowLeader {
        owner: usize,
        id: String,
        leaders: Vec<Option<String>>,
    },
}

const CREDENTIAL_SOURCE_AUTO_ITEM: &str = "(auto by URI)";

// A filterable, single-select list overlay: a typed filter narrows `items`
// down to `filtered`, arrow keys move the highlight within it, and Enter
// confirms. If nothing in `items` matches the typed text (most commonly
// because `items` is empty to begin with -- see `PickerKind`'s doc comment
// on why a locked source account has no candidates to list), Enter instead
// confirms the raw typed text, so the flow degrades to plain free-text entry
// rather than getting stuck.
pub struct PickerView {
    pub title: String,
    pub hint: &'static str,
    items: Vec<String>,
    pub filter: Input,
    filtered: Vec<usize>,
    pub selected: usize,
    kind: PickerKind,
    // `Some` for a multi-select picker: whether each of `items` is ticked.
    checked: Option<Vec<bool>>,
}

impl PickerView {
    pub fn new(
        title: String,
        hint: &'static str,
        items: Vec<String>,
        prefill: Option<String>,
        kind: PickerKind,
    ) -> Self {
        let mut view = Self {
            title,
            hint,
            items,
            filter: Input::new(prefill.unwrap_or_default()),
            filtered: Vec::new(),
            selected: 0,
            kind,
            checked: None,
        };
        view.recompute_filter();
        view
    }

    // A multi-select picker: `checked[i]` is whether `items[i]` starts
    // ticked; Tab toggles the highlighted row.
    pub fn multi(
        title: String,
        hint: &'static str,
        items: Vec<String>,
        checked: Vec<bool>,
        kind: PickerKind,
    ) -> Self {
        let mut view = Self::new(title, hint, items, None, kind);
        view.checked = Some(checked);
        view
    }

    fn toggle_highlighted(&mut self) {
        let Some(i) = self.highlighted_index() else {
            return;
        };
        if let Some(slot) =
            self.checked.as_mut().and_then(|checked| checked.get_mut(i))
        {
            *slot = !*slot;
        }
    }

    // For a multi-select picker, the ticks of the rows `rows` yields.
    pub fn row_checks(&self) -> Option<Vec<bool>> {
        let checked = self.checked.as_ref()?;
        Some(
            self.filtered
                .iter()
                .map(|&i| checked.get(i).copied().unwrap_or(false))
                .collect(),
        )
    }

    fn recompute_filter(&mut self) {
        let needle = self.filter.value().to_ascii_lowercase();
        self.filtered = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                needle.is_empty()
                    || item.to_ascii_lowercase().contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();
        self.selected =
            self.selected.min(self.filtered.len().saturating_sub(1));
    }

    fn move_selected(&mut self, delta: isize) {
        if self.filtered.is_empty() {
            return;
        }
        let cur = isize::try_from(self.selected).unwrap_or(0);
        let last = isize::try_from(self.filtered.len() - 1).unwrap_or(0);
        self.selected =
            usize::try_from((cur + delta).clamp(0, last)).unwrap_or(0);
    }

    // The highlighted item's string, keyed through `filtered`/`items` so
    // callers never see a stale index. Empty only once `items` itself is
    // (an empty `filtered` with a non-empty `items` can't happen: a filter
    // that matches nothing still keeps the previous selection clamped into
    // range by `recompute_filter`, but an all-items-excluded state isn't
    // reachable since an empty needle always matches everything).
    fn highlighted(&self) -> Option<&str> {
        self.filtered
            .get(self.selected)
            .and_then(|&i| self.items.get(i))
            .map(String::as_str)
    }

    // Index into the original `items` of the highlighted row, if any.
    fn highlighted_index(&self) -> Option<usize> {
        self.filtered.get(self.selected).copied()
    }

    // The value Enter should confirm: the highlighted item if the filter
    // matched anything in `items`, else the raw typed text -- see the
    // struct's doc comment for why that fallback matters.
    fn current_value(&self) -> String {
        self.highlighted().map_or_else(
            || self.filter.value().to_string(),
            ToString::to_string,
        )
    }

    // Rows to render: every filtered item's display string, paired with
    // whether it's the highlighted one.
    pub fn rows(&self) -> impl Iterator<Item = (bool, &str)> {
        self.filtered
            .iter()
            .enumerate()
            .map(|(row, &i)| (row == self.selected, self.items[i].as_str()))
    }
}

// A small labelled multi-field text prompt shown as an overlay (file path for
// attachment upload, or the fields for a new account).
pub struct Prompt {
    pub title: String,
    pub hint: &'static str,
    pub fields: Vec<PromptField>,
    pub focus: usize,
    kind: PromptKind,
}

impl Prompt {
    fn attachment_upload(owner: usize, id: String, entry_name: &str) -> Self {
        Self {
            title: format!("Upload attachment → {entry_name}"),
            hint: "⏎ upload · esc cancel",
            fields: vec![PromptField {
                label: "File path",
                input: Input::default(),
                secret: false,
            }],
            focus: 0,
            kind: PromptKind::AttachmentUpload { owner, id },
        }
    }

    pub fn add_account() -> Self {
        Self {
            title: "Add account".to_string(),
            hint:
                "⏎ save · ⇥ next · esc cancel · Server blank = bitwarden.com",
            fields: vec![
                PromptField {
                    label: "Name",
                    input: Input::default(),
                    secret: false,
                },
                PromptField {
                    label: "Email",
                    input: Input::default(),
                    secret: false,
                },
                PromptField {
                    label: "Server",
                    input: Input::default(),
                    secret: false,
                },
            ],
            focus: 0,
            kind: PromptKind::AddAccount,
        }
    }

    fn focus_next(&mut self) {
        if !self.fields.is_empty() {
            self.focus = (self.focus + 1) % self.fields.len();
        }
    }

    fn focus_prev(&mut self) {
        if !self.fields.is_empty() {
            self.focus =
                (self.focus + self.fields.len() - 1) % self.fields.len();
        }
    }

    fn value(&self, i: usize) -> String {
        self.fields
            .get(i)
            .map_or_else(String::new, |f| f.input.value().to_string())
    }
}

// What `submit_prompt` should carry out, extracted from the prompt's fields so
// the (immutable) prompt borrow is released before the app mutates itself.
enum PromptSubmit {
    FieldReference {
        owner: usize,
        id: String,
        base: &'static str,
        selected: usize,
        value: String,
    },
    Upload {
        owner: usize,
        id: String,
        path: String,
    },
    AddAccount {
        name: String,
        email: Option<String>,
        base_url: Option<String>,
    },
    SendCreate {
        file: bool,
        values: Vec<String>,
    },
    SendEdit {
        id: String,
        text: bool,
        values: Vec<String>,
    },
}

// Ctrl+C dismisses any modal overlay the same way Esc does. Raw mode means
// the terminal's usual SIGINT-on-Ctrl+C mapping never fires here -- it
// arrives as a plain keypress like any other -- but users instinctively
// reach for it to back out of a dialog, so every overlay handler treats it
// as an alias for its own Esc/close behavior rather than leaving it a
// silent no-op.
fn is_ctrl_c(key: KeyEvent) -> bool {
    key.code == KeyCode::Char('c')
        && key.modifiers.contains(KeyModifiers::CONTROL)
}

fn expand_tilde(p: &str) -> std::path::PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return std::path::Path::new(&home).join(rest);
        }
    }
    std::path::PathBuf::from(p)
}

// A single row in the attachment picker.
pub struct AttachmentItem {
    pub id: String,
    pub name: String,
    pub size: Option<String>,
}

// The attachment picker overlay: the current entry's attachments plus a cursor.
// `pending_delete` arms a two-press confirm for `d` (so an accidental keypress
// doesn't drop an attachment).
pub struct AttachmentView {
    pub items: Vec<AttachmentItem>,
    pub selected: usize,
    pub pending_delete: bool,
}

// One unlocked account and its local db plus decrypted search index. The
// index is parallel to `db.entries`; the flattened `App::search` (built by
// `rebuild_flat`) concatenates these across all vaults.
struct AccountVault {
    name: String,
    db: rbw::db::Db,
    search: Vec<DecryptedSearchCipher>,
    // Set only for a `--from-file` vault (see `commands::tui_vault_from_file`):
    // full per-entry detail, already decrypted -- the export format is
    // plaintext, so there's no cipherstring to decrypt and no agent to ask.
    // `ensure_detail` reads straight from this instead of calling
    // `decrypt_cipher` when set.
    decrypted: Option<std::collections::HashMap<String, DecryptedCipher>>,
    // Raw attachment bytes for a `--from-file` vault, keyed by attachment
    // id (`DecryptedAttachment` itself only carries metadata). `None` for a
    // live account, which fetches attachment bytes from the server instead.
    attachment_data: Option<std::collections::HashMap<String, Vec<u8>>>,
    // `Some` for a `--from-file` vault: everything needed to resolve
    // organization/collection labels and, when writable, save
    // `decrypted`/`attachment_data` back to disk. `None` for live accounts.
    file_save: Option<commands::FileSaveTarget>,
}

pub struct App {
    // Every currently-unlocked account.
    vaults: Vec<AccountVault>,
    // Configured accounts that are still locked, offered for lazy unlock from
    // the accounts panel.
    locked: Vec<String>,
    // More than one account is configured: controls account badges and the
    // add-target picker.
    multi: bool,

    // Flattened, index-aligned view across all vaults. `search[i]` describes
    // the entry at `vaults[owner[i]].db.entries[slot[i]]`.
    pub search: Vec<DecryptedSearchCipher>,
    owner: Vec<usize>,
    slot: Vec<usize>,

    // Full per-entry detail, decrypted lazily, keyed by (owning vault, id).
    detail_cache: HashMap<(usize, String), DecryptedCipher>,
    // Org/collection names for the detail pane, decrypted alongside
    // `detail_cache` in `ensure_detail` rather than fresh on every draw --
    // collection names need a decrypt round-trip through the agent same as
    // any other field, and re-running it every single redraw made the
    // still-encrypted name visibly flash before the real one landed.
    // Invalidated everywhere `detail_cache` is.
    scope_cache: HashMap<(usize, String), commands::TuiEntryScope>,
    // Each live vault's follow/link relations (`commands::RelationIndex`),
    // built on first use and dropped with that vault's `scope_cache`.
    relation_index: HashMap<usize, commands::RelationIndex>,
    // When each `detail_cache` entry was last used, so decrypted secrets
    // don't stay in memory for as long as the session lives: see
    // `expire_detail_cache`.
    detail_stamp: HashMap<(usize, String), Instant>,
    // The non-secret part of an edit form that was open when its account got
    // locked, restored after the next unlock: see `park_form`.
    parked_form: Option<ParkedForm>,
    // The new-item form behind the collection picker it opened (`^O`).
    form_behind_picker: Option<Box<EditForm>>,
    // Accounts still being loaded by the startup worker thread.
    background: Option<std::sync::mpsc::Receiver<commands::TuiBackground>>,
    pub filter: Input,
    // Indices into the flattened view, filtered by the search term and sorted
    // by (folder, name, user).
    pub filtered: Vec<usize>,
    pub selected: usize,
    pub mode: Mode,
    pub reveal: bool,
    pub status: Option<Status>,
    pub detail_scroll: u16,
    // How far `detail_scroll` can go before the preview stops growing (set
    // by the renderer each frame, from the actual wrapped line count vs. the
    // pane's height). Lets scroll input clamp itself so that scrolling a
    // preview that already fits the pane is a no-op in both directions,
    // rather than accepting keypresses a visible scroll never catches up to.
    pub detail_max_scroll: std::cell::Cell<u16>,
    // Right arrow (or a detail-pane click) moves focus here so Up/Down
    // scroll the preview instead of moving the list selection; Left/Esc (or
    // a list-pane click) moves it back. Only meaningful in `Mode::Normal`.
    pub detail_focused: bool,
    // The help overlay's scroll position, and how far it can scroll (set by
    // the renderer from the overlay's real size), for terminals too small to
    // show every keybinding.
    pub help_scroll: u16,
    pub help_max_scroll: std::cell::Cell<u16>,
    // Resolved once at startup from `tui.keys` (config.yaml) merged
    // over the built-in defaults (see `keymap::Keymap::resolve`). `super::ui`
    // reads it to render live keybinding hints instead of hardcoded text.
    pub keymap: Keymap,
    // Inactivity duration for the automatic screen lock. `None` disables it.
    screen_lock_timeout: Option<std::time::Duration>,
    last_activity: std::time::Instant,
    // Throttle for `poll_agent_lock`: the IPC round trip to the agent is
    // cheap, but there's no need to make it on every ~500ms UI tick, so we
    // only actually check once `LOCK_CHECK_INTERVAL` has elapsed.
    last_lock_check: std::time::Instant,
    // Set for `--from-file`: there's no account/agent/server behind this
    // session, so every mutation (edit, add, delete, sync, attachment
    // upload/delete, the accounts panel) is rejected instead of attempted.
    read_only: bool,
    // Main list's archived-visibility filter, initialized from
    // `hide.archived` (config.yaml) and cycled at runtime by
    // `TuiAction::CycleArchivedFilter`.
    pub archived_filter: ArchivedFilter,
    // Main list's trash-visibility filter, initialized from `hide.trashed`
    // (config.json) and cycled at runtime by `TuiAction::CycleTrashFilter`;
    // a trashed entry can be restored with `TuiAction::RestoreEntry`.
    pub trash_filter: TrashFilter,
}

// How often `poll_agent_lock` actually round-trips to the agent, throttled
// against the UI's ~500ms redraw tick (see `tui::TICK`) so an idle session
// isn't hammering the agent with redundant "are you still unlocked" checks.
const LOCK_CHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(3);

// How long a decrypted entry may sit unused in `detail_cache` before it is
// dropped (and decrypted again on next use).
const DETAIL_CACHE_TTL: Duration = Duration::from_mins(5);

// Stands in for a hidden value in picker rows.
const MASKED: &str = "••••••••";

impl App {
    pub fn new(
        open: commands::TuiOpen,
        initial_term: Option<&str>,
        screen_lock_timeout: Option<u64>,
    ) -> Self {
        let config = rbw::config::Config::load().ok();
        let keymap = config.as_ref().map_or_else(
            || Keymap::resolve(&std::collections::HashMap::new()),
            |config| Keymap::resolve(&config.tui.keys),
        );
        let archived_filter =
            config.as_ref().map_or(ArchivedFilter::Hide, |config| {
                if config.hide.archived {
                    ArchivedFilter::Hide
                } else {
                    ArchivedFilter::Include
                }
            });
        let trash_filter = config.map_or(TrashFilter::Hide, |config| {
            if config.hide.trashed {
                TrashFilter::Hide
            } else {
                TrashFilter::Include
            }
        });
        let screen_lock_timeout = screen_lock_timeout
            .or_else(|| {
                rbw::config::Config::load()
                    .ok()
                    .map(|config| config.tui.lock_timeout)
            })
            .filter(|seconds| *seconds > 0)
            .map(std::time::Duration::from_secs);
        Self::with_keymap(
            open,
            initial_term,
            keymap,
            archived_filter,
            trash_filter,
            screen_lock_timeout,
        )
    }

    // Split out from `new` so tests (including `super::ui`'s) can supply a
    // deterministic keymap instead of picking up whatever the machine
    // running them happens to have in `~/.config/rbw/config.json`.
    pub(crate) fn with_keymap(
        open: commands::TuiOpen,
        initial_term: Option<&str>,
        keymap: Keymap,
        archived_filter: ArchivedFilter,
        trash_filter: TrashFilter,
        screen_lock_timeout: Option<std::time::Duration>,
    ) -> Self {
        let vaults = open
            .vaults
            .into_iter()
            .map(|v| AccountVault {
                name: v.account,
                db: v.db,
                search: v.search,
                decrypted: None,
                attachment_data: None,
                file_save: None,
            })
            .collect();
        Self::finish(
            vaults,
            open.locked,
            open.multi,
            initial_term,
            keymap,
            false,
            archived_filter,
            trash_filter,
            screen_lock_timeout,
        )
    }

    // `--from-file`: a single synthetic, already-decrypted vault (see
    // `commands::tui_vault_from_file`) instead of whatever's configured --
    // no other accounts, no agent, no lock-detection polling. Read-only
    // unless `vault.write` (`--write`) is set.
    pub fn new_from_file(
        vault: commands::TuiFileVault,
        initial_term: Option<&str>,
    ) -> Self {
        let config = rbw::config::Config::load().ok();
        let keymap = config.as_ref().map_or_else(
            || Keymap::resolve(&std::collections::HashMap::new()),
            |config| Keymap::resolve(&config.tui.keys),
        );
        let archived_filter =
            config.as_ref().map_or(ArchivedFilter::Hide, |config| {
                if config.hide.archived {
                    ArchivedFilter::Hide
                } else {
                    ArchivedFilter::Include
                }
            });
        let trash_filter = config.map_or(TrashFilter::Hide, |config| {
            if config.hide.trashed {
                TrashFilter::Hide
            } else {
                TrashFilter::Include
            }
        });
        let read_only = !vault.write;
        let file_save = Some(commands::FileSaveTarget {
            path: vault.path,
            passphrase: vault.passphrase,
            collections: vault.collections,
            entry_extra: vault.entry_extra,
        });
        let account_vault = AccountVault {
            name: vault.label,
            db: vault.db,
            search: vault.search,
            decrypted: Some(vault.decrypted),
            attachment_data: Some(vault.attachment_data),
            file_save,
        };
        Self::finish(
            vec![account_vault],
            Vec::new(),
            false,
            initial_term,
            keymap,
            read_only,
            archived_filter,
            trash_filter,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        vaults: Vec<AccountVault>,
        locked: Vec<String>,
        multi: bool,
        initial_term: Option<&str>,
        keymap: Keymap,
        read_only: bool,
        archived_filter: ArchivedFilter,
        trash_filter: TrashFilter,
        screen_lock_timeout: Option<std::time::Duration>,
    ) -> Self {
        let mut app = Self {
            vaults,
            locked,
            multi,
            search: Vec::new(),
            owner: Vec::new(),
            slot: Vec::new(),
            detail_cache: HashMap::new(),
            scope_cache: HashMap::new(),
            relation_index: HashMap::new(),
            detail_stamp: HashMap::new(),
            parked_form: None,
            form_behind_picker: None,
            background: None,
            filter: initial_term.map_or_else(Input::default, Input::new),
            filtered: Vec::new(),
            selected: 0,
            // Start focused on the filter so typing narrows the list immediately
            // (fzf-style); Tab / Enter drops into the list for single-key actions.
            mode: Mode::Search,
            reveal: false,
            status: None,
            detail_scroll: 0,
            detail_max_scroll: std::cell::Cell::new(0),
            detail_focused: false,
            help_scroll: 0,
            help_max_scroll: std::cell::Cell::new(0),
            keymap,
            screen_lock_timeout,
            last_activity: std::time::Instant::now(),
            // The account(s) handed to us were just unlocked by `tui_open`
            // moments ago, so there's no point re-checking immediately.
            last_lock_check: std::time::Instant::now(),
            read_only,
            archived_filter,
            trash_filter,
        };
        app.rebuild_flat();
        app.recompute_filter();
        app.ensure_detail();
        app
    }

    // ---- multi-account view ---------------------------------------------

    // Rebuild the flattened search index (and its owner/slot maps) from the
    // per-vault indices. Called after any vault is loaded or reloaded.
    fn rebuild_flat(&mut self) {
        self.search.clear();
        self.owner.clear();
        self.slot.clear();
        for (vi, vault) in self.vaults.iter().enumerate() {
            for (si, cipher) in vault.search.iter().enumerate() {
                self.search.push(cipher.clone());
                self.owner.push(vi);
                self.slot.push(si);
            }
        }
    }

    // The vault owning the current selection.
    fn current_owner(&self) -> Option<usize> {
        self.current_index()
            .and_then(|i| self.owner.get(i).copied())
    }

    // The account name owning the current selection.
    fn current_account_name(&self) -> Option<String> {
        self.current_owner().map(|o| self.vaults[o].name.clone())
    }

    // The account badge to show for flattened row `i`, or `None` when only one
    // account is configured (so single-account users see no badge column).
    pub fn badge(&self, i: usize) -> Option<&str> {
        if !self.multi {
            return None;
        }
        self.owner.get(i).map(|&o| self.vaults[o].name.as_str())
    }

    // Point the agent + lib api calls at the account owning the current
    // selection before an operation on it.
    fn activate_current(&self) -> anyhow::Result<()> {
        crate::actions::set_active_account(self.current_account_name())
    }

    // ---- selection / filtering ------------------------------------------

    fn recompute_filter(&mut self) {
        let term = self.filter.value().to_string();
        // Computing an entry's scope decrypts its collection names through
        // the agent, so only do it (once per entry, then cached) when the
        // query actually has an org:/collection: token. Doing it for every
        // entry on every keystroke made typing crawl.
        let needs_scope =
            !term.is_empty() && commands::query_needs_scope(&term);
        let mut filtered = Vec::new();
        for i in 0..self.search.len() {
            let scope = if needs_scope {
                self.cached_scope_for_index(i)
            } else {
                None
            };
            let c = &self.search[i];
            if (term.is_empty()
                || c.search_match_with_scope(
                    &term,
                    None,
                    false,
                    scope.as_ref(),
                ))
                && self.archived_filter.matches(c.archived)
                && self.trash_filter.matches(c.deleted)
            {
                filtered.push(i);
            }
        }
        filtered.sort_by(|&a, &b| {
            let ca = &self.search[a];
            let cb = &self.search[b];
            ca.folder
                .cmp(&cb.folder)
                .then_with(|| {
                    ca.name.to_lowercase().cmp(&cb.name.to_lowercase())
                })
                .then_with(|| {
                    ca.user
                        .as_deref()
                        .unwrap_or("")
                        .cmp(cb.user.as_deref().unwrap_or(""))
                })
        });
        self.filtered = filtered;
        if self.selected >= self.filtered.len() {
            self.selected = self.filtered.len().saturating_sub(1);
        }
    }

    fn current_index(&self) -> Option<usize> {
        self.filtered.get(self.selected).copied()
    }

    pub fn current_search(&self) -> Option<&DecryptedSearchCipher> {
        self.current_index().map(|i| &self.search[i])
    }

    fn current_entry(&self) -> Option<rbw::db::Entry> {
        let i = self.current_index()?;
        let o = *self.owner.get(i)?;
        let s = *self.slot.get(i)?;
        self.vaults.get(o)?.db.entries.get(s).cloned()
    }

    fn cached_scope_for_index(
        &mut self,
        i: usize,
    ) -> Option<commands::TuiEntryScope> {
        let key = (*self.owner.get(i)?, self.search[i].id.clone());
        if let Some(scope) = self.scope_cache.get(&key) {
            return Some(scope.clone());
        }
        if let Err(e) = crate::actions::set_active_account(Some(
            self.vaults[key.0].name.clone(),
        )) {
            log::warn!("{e:#}");
        }
        let mut scope = self.scope_for_index(i)?;
        scope.relations = self.relations_of(key.0, &key.1);
        self.scope_cache.insert(key, scope.clone());
        Some(scope)
    }

    // The follow/link relations of entry `id` in live vault `owner` (none
    // for a `--from-file` vault). Builds the vault's index on first use;
    // the caller has made `owner` the active account.
    fn relations_of(
        &mut self,
        owner: usize,
        id: &str,
    ) -> commands::EntryRelations {
        let Some(vault) = self.vaults.get(owner) else {
            return commands::EntryRelations::default();
        };
        if vault.file_save.is_some() || vault.decrypted.is_some() {
            return commands::EntryRelations::default();
        }
        self.relation_index
            .entry(owner)
            .or_insert_with(|| commands::RelationIndex::build(&vault.db))
            .relations(id)
    }

    fn scope_for_index(&self, i: usize) -> Option<commands::TuiEntryScope> {
        let owner = *self.owner.get(i)?;
        let slot = *self.slot.get(i)?;
        let vault = self.vaults.get(owner)?;
        let entry = vault.db.entries.get(slot)?;
        Some(vault.file_save.as_ref().map_or_else(
            || commands::tui_entry_scope(&vault.db, entry),
            |target| commands::tui_file_entry_scope(target, &entry.id),
        ))
    }

    // Reads the cache `ensure_detail` populates instead of calling
    // `scope_for_index` fresh (falling back to that only if the entry
    // somehow isn't cached yet, e.g. a decrypt error): the detail pane is
    // redrawn far more often than the selection actually changes, and
    // re-decrypting the collection name from scratch on every redraw made
    // its still-encrypted form visibly flash before the real name landed.
    pub fn current_scope(&self) -> Option<commands::TuiEntryScope> {
        let i = self.current_index()?;
        let o = *self.owner.get(i)?;
        let id = self.search[i].id.clone();
        self.scope_cache
            .get(&(o, id))
            .cloned()
            .or_else(|| self.scope_for_index(i))
    }

    pub fn current_detail(&self) -> Option<&DecryptedCipher> {
        let i = self.current_index()?;
        let o = *self.owner.get(i)?;
        let id = self.search[i].id.clone();
        self.detail_cache.get(&(o, id))
    }

    fn select(&mut self, pos: usize) {
        let new = pos.min(self.filtered.len().saturating_sub(1));
        if new != self.selected {
            self.selected = new;
            self.detail_scroll = 0;
        }
        self.ensure_detail();
    }

    fn move_by(&mut self, delta: isize) {
        if self.filtered.is_empty() {
            return;
        }
        let len = self.filtered.len();
        let cur = isize::try_from(self.selected).unwrap_or(0);
        let mut next = cur + delta;
        let last = isize::try_from(len - 1).unwrap_or(0);
        if next < 0 {
            next = 0;
        } else if next > last {
            next = last;
        }
        self.select(usize::try_from(next).unwrap_or(0));
    }

    // Up/Down: scroll the detail preview while it's focused, otherwise move
    // the list selection as usual.
    fn move_or_scroll(&mut self, delta: isize) {
        if self.detail_focused && matches!(self.mode, Mode::Normal) {
            self.scroll_detail(delta);
        } else {
            self.move_by(delta);
        }
    }

    // Adjusts `detail_scroll`, clamped to what the last-rendered pane could
    // actually show, so scrolling past the end of a short preview doesn't
    // silently rack up keypresses a visible scroll never catches up to.
    fn scroll_detail(&mut self, delta: isize) {
        let max = isize::try_from(self.detail_max_scroll.get())
            .unwrap_or(isize::MAX);
        let cur = isize::try_from(self.detail_scroll).unwrap_or(0);
        let next = (cur + delta).clamp(0, max);
        self.detail_scroll = u16::try_from(next).unwrap_or(0);
    }

    // Decrypt full detail for the current selection if not already cached.
    // Routes the decrypt to the owning account.
    fn ensure_detail(&mut self) {
        let Some(i) = self.current_index() else {
            return;
        };
        let o = self.owner[i];
        let id = self.search[i].id.clone();
        self.detail_stamp.insert((o, id.clone()), Instant::now());
        if self.detail_cache.contains_key(&(o, id.clone())) {
            return;
        }
        if let Some(decrypted) = &self.vaults[o].decrypted {
            if let Some(detail) = decrypted.get(&id).cloned() {
                let scope = self.vaults[o].file_save.as_ref().map_or_else(
                    commands::TuiEntryScope::default,
                    |target| commands::tui_file_entry_scope(target, &id),
                );
                self.scope_cache.insert((o, id.clone()), scope);
                self.detail_cache.insert((o, id), redact_detail(detail));
            }
            return;
        }
        let entry = self.vaults[o].db.entries[self.slot[i]].clone();
        if let Err(e) = crate::actions::set_active_account(Some(
            self.vaults[o].name.clone(),
        )) {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        match commands::decrypt_cipher(&entry) {
            Ok(detail) => {
                let mut scope =
                    commands::tui_entry_scope(&self.vaults[o].db, &entry);
                scope.relations = self.relations_of(o, &id);
                self.scope_cache.insert((o, id.clone()), scope);
                self.detail_cache.insert((o, id), redact_detail(detail));
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // Drops decrypted details nobody looked at for `DETAIL_CACHE_TTL`, so
    // secrets don't outlive their use for the whole session. The selected
    // entry is decrypted again on the next key press (see `handle_key`).
    pub fn expire_detail_cache(&mut self) {
        self.expire_detail_cache_at(Instant::now(), DETAIL_CACHE_TTL);
    }

    fn expire_detail_cache_at(&mut self, now: Instant, ttl: Duration) {
        let expired: Vec<(usize, String)> = self
            .detail_stamp
            .iter()
            .filter(|(_, &used)| now.saturating_duration_since(used) >= ttl)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.detail_cache.remove(&key);
            self.scope_cache.remove(&key);
            self.detail_stamp.remove(&key);
        }
        let cache = &self.detail_cache;
        self.detail_stamp.retain(|key, _| cache.contains_key(key));
    }

    // ---- status ---------------------------------------------------------

    fn set_status(&mut self, level: Level, text: impl Into<String>) {
        self.status = Some(Status {
            text: text.into(),
            level,
        });
    }

    // Surface an error in the status line (used by the event loop after the
    // external editor returns).
    pub fn set_error(&mut self, msg: String) {
        self.set_status(Level::Error, msg);
    }

    // Guards every mutating entry point in `--from-file` mode (there's no
    // account/agent/server behind the session to save anything to). Returns
    // whether the caller should bail out.
    fn reject_if_read_only(&mut self) -> bool {
        if self.read_only {
            self.set_status(Level::Warn, "read-only: loaded from a file");
        }
        self.read_only
    }

    // ---- clipboard / open -----------------------------------------------

    fn copy(&mut self, label: &str, value: Option<String>) {
        match value {
            Some(v) if !v.is_empty() => self.copy_value(label, &v),
            _ => self.set_status(Level::Warn, format!("no {label} to copy")),
        }
    }

    // With `--redact` nothing secret goes to the clipboard, and the detail is
    // masked anyway. Returns whether the action was refused.
    fn refuse_if_redacted(&mut self, what: &str) -> bool {
        let refused = commands::redact_enabled();
        if refused {
            self.set_status(
                Level::Warn,
                format!("{what} is disabled by --redact"),
            );
        }
        refused
    }

    fn copy_password(&mut self) {
        if self.refuse_if_redacted("copying the password") {
            return;
        }
        let value = self.current_detail().and_then(detail_password);
        self.copy("password", value);
    }

    fn copy_username(&mut self) {
        let value = self.current_detail().and_then(detail_username);
        self.copy("username", value);
    }

    fn copy_totp(&mut self) {
        if self.refuse_if_redacted("copying the TOTP code") {
            return;
        }
        let secret = self.current_detail().and_then(detail_totp_secret);
        match secret {
            Some(secret) => match commands::generate_totp(&secret) {
                Ok(code) => self.copy_value("TOTP code", &code),
                Err(e) => self.set_status(Level::Error, format!("{e:#}")),
            },
            None => self.set_status(Level::Warn, "no TOTP secret"),
        }
    }

    fn copy_value(&mut self, label: &str, value: &str) {
        match crate::actions::clipboard_store(value) {
            Ok(()) => {
                self.set_status(Level::Success, format!("copied {label}"));
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // Every URL of the selected item (the decrypted details when available,
    // else the search index's), empty ones left out.
    fn current_uris(&self) -> Vec<String> {
        let from_detail: Vec<String> = match self.current_detail() {
            Some(DecryptedCipher {
                data:
                    DecryptedData::Login {
                        uris: Some(uris), ..
                    },
                ..
            }) => uris
                .iter()
                .map(|u| u.uri.clone())
                .filter(|u| !u.is_empty())
                .collect(),
            _ => Vec::new(),
        };
        if !from_detail.is_empty() {
            return from_detail;
        }
        self.current_search()
            .map(|s| {
                s.uris
                    .iter()
                    .map(|(u, _)| u.clone())
                    .filter(|u| !u.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    // Opens the item's URL; with several, asks which one.
    fn open_uri(&mut self) {
        let mut uris = self.current_uris();
        match uris.len() {
            0 => self.set_status(Level::Warn, "no URL to open"),
            1 => {
                let uri = uris.remove(0);
                self.open_uri_str(&uri);
            }
            _ => {
                self.mode = Mode::Picker(PickerView::new(
                    "Open URL".to_string(),
                    "type to filter · ↑/↓ select · ⏎ open · esc cancel",
                    uris,
                    None,
                    PickerKind::OpenUri,
                ));
            }
        }
    }

    fn open_uri_str(&mut self, uri: &str) {
        match open::that(uri) {
            Ok(()) => self.set_status(Level::Info, format!("opened {uri}")),
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // The copy-field picker: every copyable value of the selected item
    // (card number, CVV, SSH keys, custom fields, notes, every URL, ...).
    fn open_copy_picker(&mut self) {
        if self.refuse_if_redacted("copying fields") {
            return;
        }
        self.ensure_detail();
        let Some(detail) = self.current_detail() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let labels: Vec<String> =
            copy_targets(detail).iter().map(CopyTarget::label).collect();
        if labels.is_empty() {
            self.set_status(Level::Info, "nothing to copy");
            return;
        }
        self.mode = Mode::Picker(PickerView::new(
            "Copy field".to_string(),
            "type to filter · ↑/↓ select · ⏎ copy · esc cancel",
            labels,
            None,
            PickerKind::CopyField,
        ));
    }

    fn copy_picked_field(&mut self, index: Option<usize>) {
        self.mode = Mode::Normal;
        if self.refuse_if_redacted("copying fields") {
            return;
        }
        let target = index.and_then(|i| {
            self.current_detail()
                .and_then(|d| copy_targets(d).into_iter().nth(i))
        });
        let Some(target) = target else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        if target.totp {
            match commands::generate_totp(&target.value) {
                Ok(code) => self.copy_value("TOTP code", &code),
                Err(e) => self.set_status(Level::Error, format!("{e:#}")),
            }
        } else {
            self.copy_value(&target.name, &target.value);
        }
    }

    // The password history picker: previous passwords of the selected item,
    // newest first, to copy one.
    fn open_history(&mut self) {
        if self.refuse_if_redacted("the password history") {
            return;
        }
        self.ensure_detail();
        let reveal = self.reveal;
        let Some(detail) = self.current_detail() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let items: Vec<String> = detail
            .history
            .iter()
            .map(|h| history_label(h, reveal))
            .collect();
        if items.is_empty() {
            self.set_status(Level::Info, "no password history");
            return;
        }
        self.mode = Mode::Picker(PickerView::new(
            "Password history".to_string(),
            "type to filter · ↑/↓ select · ⏎ copy · esc cancel",
            items,
            None,
            PickerKind::History,
        ));
    }

    fn copy_history_password(&mut self, index: Option<usize>) {
        self.mode = Mode::Normal;
        if self.refuse_if_redacted("copying a previous password") {
            return;
        }
        let password = index.and_then(|i| {
            self.current_detail()
                .and_then(|d| d.history.get(i))
                .map(|h| h.password.clone())
        });
        self.copy("previous password", password);
    }

    // ---- move / restore / trash -------------------------------------------

    fn start_move_folder(&mut self) {
        if self.reject_if_read_only()
            || self.refuse_if_redacted("moving an entry")
        {
            return;
        }
        let Some(owner) = self.current_owner() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let mut folders: Vec<String> = self
            .search
            .iter()
            .enumerate()
            .filter(|(i, _)| self.owner[*i] == owner)
            .filter_map(|(_, c)| c.folder.clone())
            .filter(|f| !f.is_empty())
            .collect();
        folders.sort();
        folders.dedup();
        self.mode = Mode::Picker(PickerView::new(
            "Move to folder".to_string(),
            "type to filter · ↑/↓ select · ⏎ move · a new name creates the folder · esc cancel",
            folders,
            None,
            PickerKind::MoveFolder,
        ));
    }

    // `F`: pick the login whose password the selected one follows (see
    // `commands::follows`), or stop following.
    fn start_follow(&mut self) {
        if self.reject_if_read_only()
            || self.refuse_if_redacted("following another password")
        {
            return;
        }
        let (Some(owner), Some(entry)) =
            (self.current_owner(), self.current_entry())
        else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        if self.vaults[owner].decrypted.is_some() {
            self.set_status(
                Level::Warn,
                "following needs a live vault, not a --from-file one",
            );
            return;
        }
        if !matches!(entry.data, rbw::db::EntryData::Login { .. }) {
            self.set_status(
                Level::Warn,
                "only a login can follow another login's password",
            );
            return;
        }
        if let Err(e) = self.activate_current() {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        let relations = self.relations_of(owner, &entry.id);
        let Some(index) = self.relation_index.get(&owner) else {
            return;
        };
        let mut items = Vec::new();
        let mut leaders = Vec::new();
        if let Some(follows) = &relations.follows {
            let name = follows
                .leader
                .as_ref()
                .map_or(follows.leader_id.as_str(), |l| l.name.as_str());
            items.push(format!("(stop following {name})"));
            leaders.push(None);
        }
        for candidate in index.leader_candidates(&entry.id) {
            items.push(candidate.user.as_deref().map_or_else(
                || candidate.name.clone(),
                |user| format!("{} ({user})", candidate.name),
            ));
            leaders.push(Some(candidate.id));
        }
        self.mode = Mode::Picker(PickerView::new(
            "Follow the password of".to_string(),
            "type to filter · ↑/↓ select · ⏎ follow (copies its password now) · esc cancel",
            items,
            None,
            PickerKind::FollowLeader {
                owner,
                id: entry.id.clone(),
                leaders,
            },
        ));
    }

    fn set_follow(&mut self, owner: usize, id: &str, leader: Option<&str>) {
        self.mode = Mode::Normal;
        let db = &self.vaults[owner].db;
        let (Some(entry), leader) = (
            db.entries.iter().find(|e| e.id == id).cloned(),
            leader
                .and_then(|l| db.entries.iter().find(|e| e.id == l).cloned()),
        ) else {
            self.set_status(Level::Error, "item unavailable");
            return;
        };
        let result = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        ))
        .and_then(|()| {
            commands::set_follows(
                &mut self.vaults[owner].db,
                &entry,
                leader.as_ref(),
                false,
            )
        });
        match result {
            Ok(()) => {
                self.reload_vault(owner);
                self.set_status(
                    Level::Success,
                    if leader.is_some() {
                        "following; password copied"
                    } else {
                        "no longer following"
                    },
                );
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    fn move_to_folder(&mut self, folder: &str) {
        self.mode = Mode::Normal;
        let folder = folder.trim();
        if folder.is_empty() {
            self.set_status(Level::Warn, "no folder given");
            return;
        }
        let (Some(owner), Some(entry)) =
            (self.current_owner(), self.current_entry())
        else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        self.ensure_detail();
        let Some(detail) =
            self.detail_cache.get(&(owner, entry.id.clone())).cloned()
        else {
            self.set_status(Level::Error, "could not decrypt item");
            return;
        };
        if detail.folder.as_deref() == Some(folder) {
            self.set_status(Level::Info, format!("already in '{folder}'"));
            return;
        }
        let mut base = commands::decrypted_to_editable(&detail);
        base.folder = Some(folder.to_string());

        let from_file = self.vaults[owner].decrypted.is_some();
        let result = if from_file {
            self.submit_form_to_file(owner, Some(&entry.id), &base)
        } else if let Err(e) = self.activate_current() {
            Err(e)
        } else {
            commands::tui_save_edit(&mut self.vaults[owner].db, &entry, &base)
        };
        match result {
            Ok(()) => {
                if from_file {
                    self.reload_file_vault(owner);
                } else {
                    self.reload_vault(owner);
                }
                self.set_status(
                    Level::Success,
                    format!("moved '{}' to '{folder}'", detail.name),
                );
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // `rbw restore` for the selected trashed entry.
    fn restore_entry(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        let (Some(owner), Some(entry)) =
            (self.current_owner(), self.current_entry())
        else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let name = self
            .current_search()
            .map_or_else(String::new, |s| s.name.clone());
        if !entry.deleted {
            self.set_status(
                Level::Info,
                "only a trashed item can be restored",
            );
            return;
        }
        if self.vaults[owner].decrypted.is_some() {
            self.set_status(
                Level::Warn,
                "restoring isn't supported for --from-file vaults",
            );
            return;
        }
        if let Err(e) = self.activate_current() {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        match commands::tui_restore(&mut self.vaults[owner].db, &entry) {
            Ok(()) => {
                self.reload_vault(owner);
                self.set_status(Level::Success, format!("restored '{name}'"));
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // Hide trashed entries -> show only trashed ones -> show both. Purely a
    // local view toggle, like `cycle_archived_filter`.
    fn cycle_trash_filter(&mut self) {
        self.trash_filter = match self.trash_filter {
            TrashFilter::Hide => TrashFilter::Only,
            TrashFilter::Only => TrashFilter::Include,
            TrashFilter::Include => TrashFilter::Hide,
        };
        self.recompute_filter();
        self.select(0);
        let label = match self.trash_filter {
            TrashFilter::Hide => "hide",
            TrashFilter::Only => "only",
            TrashFilter::Include => "include",
        };
        self.set_status(Level::Info, format!("trash filter: {label}"));
    }

    // ---- attachments ----------------------------------------------------

    fn open_attachments(&mut self) {
        self.ensure_detail();
        let Some(detail) = self.current_detail() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let empty = detail.attachments.is_empty();
        let items = detail
            .attachments
            .iter()
            .map(|a| AttachmentItem {
                id: a.id.clone(),
                name: a.file_name.clone().unwrap_or_else(|| a.id.clone()),
                size: a.size_name.clone().or_else(|| a.size.clone()),
            })
            .collect();
        if empty {
            self.set_status(
                Level::Info,
                "no attachments · press a to upload one",
            );
        }
        self.mode = Mode::Attachments(AttachmentView {
            items,
            selected: 0,
            pending_delete: false,
        });
    }

    fn attachment_move(&mut self, delta: isize) {
        if let Mode::Attachments(view) = &mut self.mode {
            let len = view.items.len();
            if len == 0 {
                return;
            }
            let cur = isize::try_from(view.selected).unwrap_or(0);
            let last = isize::try_from(len - 1).unwrap_or(0);
            let next = (cur + delta).clamp(0, last);
            view.selected = usize::try_from(next).unwrap_or(0);
        }
    }

    // Download the highlighted attachment into the current working directory.
    fn download_attachment(&mut self) {
        if self.refuse_if_redacted("downloading an attachment") {
            return;
        }
        let att_id = match &self.mode {
            Mode::Attachments(view) => {
                view.items.get(view.selected).map(|i| i.id.clone())
            }
            _ => None,
        };
        let Some(att_id) = att_id else {
            return;
        };
        let Some(o) = self.current_owner() else {
            return;
        };
        let Some(entry) = self.current_entry() else {
            return;
        };
        self.ensure_detail();
        let Some(detail) =
            self.detail_cache.get(&(o, entry.id.clone())).cloned()
        else {
            self.set_status(Level::Error, "could not decrypt item");
            return;
        };
        let dest = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."));

        // `--from-file`: the bytes are already in memory (embedded in the
        // export by `rbw export --attachments`) -- no server to fetch them
        // from, and nothing else here needs the agent, so this is the one
        // attachment action that stays available in a read-only session.
        if let Some(attachment_data) = &self.vaults[o].attachment_data {
            let Some(data) = attachment_data.get(&att_id) else {
                self.set_status(Level::Error, "attachment data not found");
                return;
            };
            // The name comes from the file being browsed, which isn't
            // trusted: keep only its last path component, and never replace
            // a file that is already there.
            let file_name = detail
                .attachments
                .iter()
                .find(|a| a.id == att_id)
                .and_then(|a| a.file_name.clone());
            let path = commands::attachment_destination(
                &dest,
                file_name.as_deref(),
                &att_id,
            );
            return match commands::write_new_file(&path, data) {
                Ok(()) => {
                    self.mode = Mode::Normal;
                    self.set_status(
                        Level::Success,
                        format!("saved {}", path.display()),
                    );
                }
                Err(e) => self.set_status(Level::Error, format!("{e:#}")),
            };
        }

        if let Err(e) = self.activate_current() {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        match commands::tui_attachment_get(
            &mut self.vaults[o].db,
            &entry,
            &detail,
            &att_id,
            &dest,
        ) {
            Ok(path) => {
                self.mode = Mode::Normal;
                self.set_status(
                    Level::Success,
                    format!("saved {}", path.display()),
                );
            }
            // Keep the picker open so another attachment can be tried.
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // ---- mutations ------------------------------------------------------

    // (owning vault, id) of the current selection, for restoring it after the
    // flattened view is rebuilt.
    fn current_key(&self) -> Option<(usize, String)> {
        let i = self.current_index()?;
        Some((self.owner[i], self.search[i].id.clone()))
    }

    // Re-selects the entry that was selected before the list was rebuilt.
    // When it is gone the selection falls on whatever sits at the old
    // position, which is a different entry: its details start at the top.
    fn restore_selection(&mut self, keep: Option<(usize, String)>) {
        let pos = keep.and_then(|(o, id)| {
            self.filtered
                .iter()
                .position(|&i| self.owner[i] == o && self.search[i].id == id)
        });
        match pos {
            Some(pos) => self.selected = pos,
            None => self.detail_scroll = 0,
        }
    }

    // Reload a single vault from its local db and rebuild the flattened view.
    fn reload_vault(&mut self, owner: usize) {
        if let Err(e) = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        )) {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        match commands::tui_reload() {
            Ok((db, search)) => {
                let keep = self.current_key();
                self.vaults[owner].db = db;
                self.vaults[owner].search = search;
                self.detail_cache.retain(|(o, _), _| *o != owner);
                self.scope_cache.retain(|(o, _), _| *o != owner);
                self.relation_index.remove(&owner);
                self.relation_index.remove(&owner);
                self.rebuild_flat();
                self.recompute_filter();
                self.restore_selection(keep);
                self.ensure_detail();
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // `reload_vault`'s `--from-file` counterpart: rebuilds the placeholder
    // `db.entries`/search index straight from the vault's already-updated
    // `decrypted` map (no agent round trip -- there's nothing to reload
    // from, the in-memory map already reflects the save that was just
    // written to disk).
    fn reload_file_vault(&mut self, owner: usize) {
        let Some(decrypted) = &self.vaults[owner].decrypted else {
            return;
        };
        let (entries, search) =
            commands::rebuild_file_vault_indices(decrypted);
        let keep = self.current_key();
        self.vaults[owner].db.entries = entries;
        self.vaults[owner].search = search;
        self.detail_cache.retain(|(o, _), _| *o != owner);
        self.scope_cache.retain(|(o, _), _| *o != owner);
        self.relation_index.remove(&owner);
        self.rebuild_flat();
        self.recompute_filter();
        self.restore_selection(keep);
        self.ensure_detail();
    }

    // Ctrl-S: pull remote changes for every unlocked account, then rebuild.
    fn sync(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        let keep = self.current_key();
        let names: Vec<String> =
            self.vaults.iter().map(|v| v.name.clone()).collect();
        let mut synced = Vec::new();
        let mut errors = Vec::new();
        // First account whose session expired, if any -- surfaced as the
        // modal prompt below rather than buried in the status line, since
        // it needs an explicit action (a fresh login) to actually recover.
        let mut expired = None;
        for name in names {
            match commands::tui_account_sync(&name) {
                Ok(v) => {
                    if let Some(slot) =
                        self.vaults.iter_mut().find(|x| x.name == name)
                    {
                        slot.db = v.db;
                        slot.search = v.search;
                    }
                    synced.push(name);
                }
                Err(e) => {
                    if expired.is_none() && Self::is_session_expired_error(&e)
                    {
                        expired = Some(name.clone());
                    }
                    errors.push(format!("{name}: {e:#}"));
                }
            }
        }
        self.detail_cache.clear();
        self.detail_stamp.clear();
        self.scope_cache.clear();
        self.relation_index.clear();
        self.rebuild_flat();
        self.recompute_filter();
        self.restore_selection(keep);
        self.ensure_detail();
        if let Some(name) = expired {
            self.show_session_expired(name);
        } else if errors.is_empty() {
            self.set_status(
                Level::Success,
                format!("synced {}", synced.join(", ")),
            );
        } else if synced.is_empty() {
            self.set_status(Level::Error, errors.join("; "));
        } else {
            self.set_status(
                Level::Error,
                format!(
                    "synced {}; failed: {}",
                    synced.join(", "),
                    errors.join("; ")
                ),
            );
        }
    }

    fn start_edit(&mut self) {
        if self.reject_if_read_only()
            || self.refuse_if_redacted("editing an entry")
        {
            return;
        }
        let Some(owner) = self.current_owner() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let Some(detail) = self.current_detail() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let base = commands::decrypted_to_editable(detail);
        if let EditableData::Unknown { cipher_type } = base.data {
            self.set_status(
                Level::Warn,
                format!(
                    "item type {cipher_type} is read-only in rbw; edit it \
                     in the Bitwarden app"
                ),
            );
            return;
        }
        let title = format!("Edit · {}", base.name);
        let form = EditForm::new(title, Some(detail.id.clone()), owner, base);
        self.parked_form = None;
        self.mode = Mode::Edit(form);
    }

    // New entries land in the account owning the current selection, else the
    // first unlocked account. With more than one account the target is shown
    // in the form title.
    fn add_target_owner(&self) -> Option<usize> {
        self.current_owner().or(if self.vaults.is_empty() {
            None
        } else {
            Some(0)
        })
    }

    // `a`: asks for the type of the new item first (login is the default,
    // so a plain Enter opens the usual login form).
    fn start_add(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        if self.add_target_owner().is_none() {
            self.set_status(Level::Warn, "no unlocked account to add to");
            return;
        }
        self.mode = Mode::Picker(PickerView::new(
            "New item".to_string(),
            "↑/↓ select · ⏎ choose · esc cancel",
            NewItemKind::ALL
                .iter()
                .map(|kind| kind.label().to_string())
                .collect(),
            None,
            PickerKind::AddType,
        ));
    }

    fn start_add_kind(&mut self, kind: NewItemKind) {
        let Some(owner) = self.add_target_owner() else {
            self.set_status(Level::Warn, "no unlocked account to add to");
            return;
        };
        let title = if self.multi {
            format!("New {} → {}", kind.label(), self.vaults[owner].name)
        } else {
            format!("New {}", kind.label())
        };
        let mut form = EditForm::new(title, None, owner, kind.blank());
        form.new_kind = Some(kind);
        self.parked_form = None;
        self.mode = Mode::Edit(form);
    }

    // `submit_form`'s `--from-file` branch: same add-or-edit dispatch, but
    // against the vault's in-memory `decrypted` map (via
    // `commands::tui_save_edit_to_file`, which also handles the "add" case
    // when `entry_id` is `None`) instead of the agent/server.
    fn submit_form_to_file(
        &mut self,
        owner: usize,
        entry_id: Option<&str>,
        base: &EditableCipher,
    ) -> anyhow::Result<()> {
        let vault = &mut self.vaults[owner];
        let (Some(decrypted), Some(attachment_data), Some(file_save)) = (
            vault.decrypted.as_mut(),
            vault.attachment_data.as_ref(),
            vault.file_save.as_ref(),
        ) else {
            anyhow::bail!("no file to save to");
        };
        commands::tui_save_edit_to_file(
            decrypted,
            attachment_data,
            file_save,
            entry_id,
            base,
        )
    }

    fn submit_form(&mut self) {
        let Mode::Edit(form) = &self.mode else {
            return;
        };
        let mut base = form.rebuild_editable();
        let is_new = form.entry_id.is_none();
        let entry_id = form.entry_id.clone();
        let owner = form.owner;
        let collections: Vec<String> =
            form.collections.iter().map(|(id, _)| id.clone()).collect();

        let from_file = self.vaults[owner].decrypted.is_some();
        let result = if from_file {
            self.submit_form_to_file(owner, entry_id.as_deref(), &base)
        } else {
            if let Err(e) = crate::actions::set_active_account(Some(
                self.vaults[owner].name.clone(),
            )) {
                self.set_status(Level::Error, format!("{e:#}"));
                return;
            }
            if is_new {
                commands::tui_save_add_in(
                    &mut self.vaults[owner].db,
                    &base,
                    &collections,
                )
            } else if let Some(id) = &entry_id {
                self.vaults[owner]
                    .db
                    .entries
                    .iter()
                    .find(|e| &e.id == id)
                    .cloned()
                    .map_or_else(
                        || Err(anyhow::anyhow!("item no longer exists")),
                        |entry| {
                            commands::tui_save_edit(
                                &mut self.vaults[owner].db,
                                &entry,
                                &base,
                            )
                        },
                    )
            } else {
                Ok(())
            }
        };
        // `base` is consumed only for its name in the status message.
        let name = std::mem::take(&mut base.name);

        match result {
            Ok(()) => {
                self.mode = Mode::Normal;
                if from_file {
                    self.reload_file_vault(owner);
                } else {
                    self.reload_vault(owner);
                }
                self.set_status(
                    Level::Success,
                    if is_new {
                        format!("created '{name}'")
                    } else {
                        format!("saved '{name}'")
                    },
                );
            }
            // Keep the form open on failure so the edit isn't lost.
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    fn attachment_delete_from_file(
        &mut self,
        owner: usize,
        entry_id: &str,
        attachment_id: &str,
    ) -> anyhow::Result<()> {
        let vault = &mut self.vaults[owner];
        let (Some(decrypted), Some(attachment_data), Some(file_save)) = (
            vault.decrypted.as_mut(),
            vault.attachment_data.as_mut(),
            vault.file_save.as_ref(),
        ) else {
            anyhow::bail!("no file to save to");
        };
        commands::tui_attachment_delete_from_file(
            decrypted,
            attachment_data,
            file_save,
            entry_id,
            attachment_id,
        )
    }

    fn attachment_create_to_file(
        &mut self,
        owner: usize,
        entry_id: &str,
        file: &std::path::Path,
    ) -> anyhow::Result<()> {
        let vault = &mut self.vaults[owner];
        let (Some(decrypted), Some(attachment_data), Some(file_save)) = (
            vault.decrypted.as_mut(),
            vault.attachment_data.as_mut(),
            vault.file_save.as_ref(),
        ) else {
            anyhow::bail!("no file to save to");
        };
        commands::tui_attachment_create_to_file(
            decrypted,
            attachment_data,
            file_save,
            entry_id,
            file,
        )
    }

    fn delete_from_file(
        &mut self,
        owner: usize,
        entry_id: &str,
    ) -> anyhow::Result<()> {
        let vault = &mut self.vaults[owner];
        let (Some(decrypted), Some(attachment_data), Some(file_save)) = (
            vault.decrypted.as_mut(),
            vault.attachment_data.as_ref(),
            vault.file_save.as_ref(),
        ) else {
            anyhow::bail!("no file to save to");
        };
        commands::tui_delete_from_file(
            decrypted,
            attachment_data,
            file_save,
            entry_id,
        )
    }

    fn confirm_delete(&mut self) {
        if self.reject_if_read_only() {
            self.mode = Mode::Normal;
            return;
        }
        let Some(owner) = self.current_owner() else {
            self.mode = Mode::Normal;
            return;
        };
        let Some(entry) = self.current_entry() else {
            self.mode = Mode::Normal;
            return;
        };
        let name = self
            .current_search()
            .map_or_else(String::new, |s| s.name.clone());

        let from_file = self.vaults[owner].decrypted.is_some();
        let result = if from_file {
            self.delete_from_file(owner, &entry.id)
        } else {
            if let Err(e) = self.activate_current() {
                self.mode = Mode::Normal;
                self.set_status(Level::Error, format!("{e:#}"));
                return;
            }
            commands::tui_delete(&mut self.vaults[owner].db, &entry)
        };
        match result {
            Ok(()) => {
                self.mode = Mode::Normal;
                if from_file {
                    self.reload_file_vault(owner);
                } else {
                    self.reload_vault(owner);
                }
                self.set_status(Level::Success, format!("deleted '{name}'"));
            }
            Err(e) => {
                self.mode = Mode::Normal;
                self.set_status(Level::Error, format!("{e:#}"));
            }
        }
    }

    // `TuiAction::ToggleArchived`: archives the selected entry if it isn't
    // archived, unarchives it if it is. Unlike `confirm_delete`, this
    // doesn't go through a confirm mode (reversible either way), and isn't
    // available for `--from-file` vaults at all (no local semantics for
    // archiving -- same reasoning as the CLI's `archive`/`unarchive`
    // commands not supporting `--from-file`).
    fn toggle_archived(&mut self) {
        let Some(owner) = self.current_owner() else {
            return;
        };
        let Some(entry) = self.current_entry() else {
            return;
        };
        let name = self
            .current_search()
            .map_or_else(String::new, |s| s.name.clone());

        if self.vaults[owner].decrypted.is_some() {
            self.set_status(
                Level::Warn,
                "archiving isn't supported for --from-file vaults",
            );
            return;
        }

        if let Err(e) = self.activate_current() {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }

        let will_archive = !entry.archived;
        match commands::tui_toggle_archived(
            &mut self.vaults[owner].db,
            &entry,
        ) {
            Ok(()) => {
                self.reload_vault(owner);
                let verb = if will_archive {
                    "archived"
                } else {
                    "unarchived"
                };
                self.set_status(Level::Success, format!("{verb} '{name}'"));
            }
            Err(e) => {
                self.set_status(Level::Error, format!("{e:#}"));
            }
        }
    }

    // `TuiAction::CycleArchivedFilter`: Hide -> Only -> Include -> Hide.
    // Purely a local view toggle, no server round-trip.
    fn cycle_archived_filter(&mut self) {
        self.archived_filter = self.archived_filter.next();
        self.recompute_filter();
        self.select(0);
        self.set_status(
            Level::Info,
            format!("archived filter: {}", self.archived_filter.label()),
        );
    }

    // Called by the event loop once the real terminal has been restored.
    pub fn edit_in_editor(&mut self) -> anyhow::Result<()> {
        if self.reject_if_read_only() {
            return Ok(());
        }
        let Some(owner) = self.current_owner() else {
            return Ok(());
        };
        let Some(entry) = self.current_entry() else {
            return Ok(());
        };
        self.ensure_detail();
        let Some(detail) =
            self.detail_cache.get(&(owner, entry.id.clone())).cloned()
        else {
            anyhow::bail!("could not decrypt item");
        };
        self.activate_current()?;
        let changed = commands::tui_edit_in_editor(
            &mut self.vaults[owner].db,
            &entry,
            &detail,
        )?;
        self.mode = Mode::Normal;
        if changed {
            self.reload_vault(owner);
            self.set_status(Level::Success, "saved changes from editor");
        } else {
            self.set_status(Level::Info, "no changes");
        }
        Ok(())
    }

    // ---- accounts panel -------------------------------------------------

    fn open_accounts(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        match commands::tui_accounts() {
            Ok(accounts) => {
                self.mode = Mode::Accounts(AccountsView {
                    accounts,
                    selected: 0,
                });
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // Rebuild the panel contents in place after a lock-state or primary change,
    // keeping the cursor position.
    fn refresh_accounts_view(&mut self) {
        if let Mode::Accounts(view) = &self.mode {
            let selected = view.selected;
            if let Ok(accounts) = commands::tui_accounts() {
                let selected = selected.min(accounts.len().saturating_sub(1));
                self.mode =
                    Mode::Accounts(AccountsView { accounts, selected });
            }
        }
    }

    fn accounts_move(&mut self, delta: isize) {
        if let Mode::Accounts(view) = &mut self.mode {
            let len = view.accounts.len();
            if len == 0 {
                return;
            }
            let cur = isize::try_from(view.selected).unwrap_or(0);
            let last = isize::try_from(len - 1).unwrap_or(0);
            view.selected =
                usize::try_from((cur + delta).clamp(0, last)).unwrap_or(0);
        }
    }

    fn selected_account(&self) -> Option<(String, bool)> {
        if let Mode::Accounts(view) = &self.mode {
            view.accounts
                .get(view.selected)
                .map(|a| (a.name.clone(), a.unlocked))
        } else {
            None
        }
    }

    // The highlighted account's name and current `credential_source` link,
    // if any.
    fn selected_account_credential_source(
        &self,
    ) -> Option<(String, Option<(String, Option<String>)>)> {
        if let Mode::Accounts(view) = &self.mode {
            view.accounts
                .get(view.selected)
                .map(|a| (a.name.clone(), a.credential_source.clone()))
        } else {
            None
        }
    }

    fn selected_account_is_linked(&self) -> Option<bool> {
        if let Mode::Accounts(view) = &self.mode {
            view.accounts
                .get(view.selected)
                .map(|a| a.credential_source.is_some())
        } else {
            None
        }
    }

    // Sync the highlighted account. If it's locked and linked via
    // `credential_source`, unlock+sync can usually happen entirely inside
    // the TUI with no pinentry round-trip; otherwise the event loop handles
    // the unlock on the real terminal, then syncs immediately afterwards.
    fn sync_selected_account(&self) -> Action {
        let Some((name, unlocked)) = self.selected_account() else {
            return Action::None;
        };
        if !unlocked {
            if self.selected_account_is_linked() == Some(true) {
                return Action::AutoUnlockAndSyncAccount(name);
            }
            return Action::UnlockAndSyncAccount(name);
        }
        Action::SyncAccount(name)
    }

    fn set_primary_selected_account(&mut self) {
        let Some((name, _)) = self.selected_account() else {
            return;
        };
        match commands::tui_set_primary(&name) {
            Ok(()) => {
                self.set_status(Level::Success, format!("primary → {name}"));
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
        self.refresh_accounts_view();
    }

    // Called by the event loop (terminal restored) to unlock an account and
    // fold its entries into the merged list. Doubles as the accept action for
    // both the accounts panel's lazy unlock (account not loaded yet: pushed
    // as a new vault) and the agent lock-detection modal's re-unlock (account
    // already loaded, just locked out from under us: replaced in place, like
    // `reload_vault`, rather than pushed as a duplicate).
    pub fn unlock_account(&mut self, name: &str) -> anyhow::Result<()> {
        let vault = commands::tui_unlock_account(name)?;
        let keep = self.current_key();
        if let Some(pos) = self.vaults.iter().position(|v| v.name == name) {
            self.vaults[pos].db = vault.db;
            self.vaults[pos].search = vault.search;
            self.detail_cache.retain(|(o, _), _| *o != pos);
            self.scope_cache.retain(|(o, _), _| *o != pos);
            self.relation_index.remove(&pos);
        } else {
            self.vaults.push(AccountVault {
                name: vault.account,
                db: vault.db,
                search: vault.search,
                decrypted: None,
                attachment_data: None,
                file_save: None,
            });
        }
        self.locked.retain(|n| n != name);
        self.rebuild_flat();
        self.recompute_filter();
        self.restore_selection(keep);
        self.ensure_detail();
        self.refresh_accounts_view();
        // Resolves the lock-detection modal, if that's what triggered this
        // unlock.
        if matches!(
            &self.mode,
            Mode::LockedPrompt(locked) | Mode::ScreenLocked(locked)
                if locked == name
        ) {
            self.mode = Mode::Normal;
        }
        self.restore_parked_form();
        Ok(())
    }

    pub fn attach_background(
        &mut self,
        rx: std::sync::mpsc::Receiver<commands::TuiBackground>,
    ) {
        self.background = Some(rx);
        self.set_status(Level::Info, "loading other accounts...");
    }

    pub fn loading_in_background(&self) -> bool {
        self.background.is_some()
    }

    // Drain whatever the startup worker has produced so far and fold it in.
    // Returns true if anything changed (the caller redraws on the next tick
    // anyway; this only tells it to poll faster while loading).
    pub fn poll_background(&mut self) -> bool {
        use commands::TuiBackground as Bg;
        let mut changed = false;
        loop {
            let msg = match self
                .background
                .as_ref()
                .map(std::sync::mpsc::Receiver::try_recv)
            {
                Some(Ok(msg)) => msg,
                Some(Err(std::sync::mpsc::TryRecvError::Empty)) | None => {
                    break;
                }
                Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                    Bg::Done
                }
            };
            changed = true;
            match msg {
                Bg::Loading(name) => {
                    self.set_status(
                        Level::Info,
                        format!("loading {name}..."),
                    );
                }
                Bg::Locked(name) => {
                    if !self.locked.contains(&name)
                        && !self.vaults.iter().any(|v| v.name == name)
                    {
                        self.locked.push(name);
                    }
                    self.refresh_accounts_view();
                }
                Bg::Loaded(vault) => {
                    let keep = self.current_key();
                    self.locked.retain(|n| *n != vault.account);
                    if let Some(slot) = self
                        .vaults
                        .iter_mut()
                        .find(|v| v.name == vault.account)
                    {
                        slot.db = vault.db;
                        slot.search = vault.search;
                    } else {
                        self.vaults.push(AccountVault {
                            name: vault.account,
                            db: vault.db,
                            search: vault.search,
                            decrypted: None,
                            attachment_data: None,
                            file_save: None,
                        });
                    }
                    self.rebuild_flat();
                    self.recompute_filter();
                    self.restore_selection(keep);
                    self.ensure_detail();
                    self.refresh_accounts_view();
                }
                Bg::Done => {
                    self.background = None;
                    self.set_status(Level::Success, "all accounts loaded");
                    break;
                }
            }
        }
        changed
    }

    pub fn sync_account(&mut self, name: &str) -> anyhow::Result<()> {
        let vault = commands::tui_account_sync(name)?;
        if let Some(slot) = self.vaults.iter_mut().find(|x| x.name == name) {
            slot.db = vault.db;
            slot.search = vault.search;
        } else {
            self.vaults.push(AccountVault {
                name: vault.account,
                db: vault.db,
                search: vault.search,
                decrypted: None,
                attachment_data: None,
                file_save: None,
            });
        }
        self.detail_cache.clear();
        self.detail_stamp.clear();
        self.scope_cache.clear();
        self.relation_index.clear();
        self.rebuild_flat();
        self.recompute_filter();
        self.ensure_detail();
        self.refresh_accounts_view();
        Ok(())
    }

    pub fn set_unlocked_status(&mut self, name: &str) {
        self.set_status(Level::Success, format!("unlocked {name}"));
    }

    pub fn set_synced_status(&mut self, name: &str) {
        self.set_status(Level::Success, format!("synced {name}"));
    }

    pub fn set_unlocking_status(&mut self, name: &str) {
        self.set_status(Level::Info, format!("unlocking {name}..."));
    }

    pub fn set_syncing_status(&mut self, name: &str) {
        self.set_status(Level::Info, format!("syncing {name}..."));
    }

    // ---- agent lock detection --------------------------------------------

    // Called once per iteration of the event loop's ~500ms tick (see
    // `tui::TICK`/`run_loop`); throttles itself to `LOCK_CHECK_INTERVAL` so
    // it isn't round-tripping to the agent on every redraw.
    //
    // Every account this session holds is checked: the one owning the current
    // selection every time (falling back to the first loaded vault if
    // nothing is selected), the others until one of them is found locked --
    // after that it is listed with the locked accounts (the prompt was shown
    // once; unlocking it again is up to the accounts panel) so a dismissed
    // prompt doesn't come back every few seconds for an account nobody is
    // looking at.
    pub fn poll_agent_lock(&mut self) {
        // `--from-file`: no agent, nothing to lock, regardless of
        // `read_only` (a writable from-file vault still isn't a real
        // account the agent knows anything about).
        if self.vaults.iter().any(|v| v.decrypted.is_some()) {
            return;
        }
        let now = std::time::Instant::now();
        if now.duration_since(self.last_lock_check) < LOCK_CHECK_INTERVAL {
            return;
        }
        self.last_lock_check = now;

        // Already showing the prompt for a lock we detected on an earlier
        // tick; nothing new to do until the user resolves it.
        if matches!(self.mode, Mode::LockedPrompt(_) | Mode::ScreenLocked(_))
        {
            return;
        }

        // Anything other than a confirmed `Ok(true)` (including an IPC
        // error, e.g. the agent process died) is treated as "can no longer
        // be trusted as unlocked" and triggers the same recovery flow.
        for name in self.accounts_to_poll() {
            if matches!(commands::tui_account_unlocked(&name), Ok(true)) {
                continue;
            }
            if self.current_account_name().as_deref() != Some(name.as_str())
                && !self.locked.contains(&name)
            {
                self.locked.push(name.clone());
            }
            self.handle_agent_locked(name);
            return;
        }
    }

    // The accounts `poll_agent_lock` asks the agent about, in order: the
    // current one first, then every other one not already known to be
    // locked.
    fn accounts_to_poll(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(current) = self
            .current_account_name()
            .or_else(|| self.vaults.first().map(|v| v.name.clone()))
        {
            names.push(current);
        }
        for vault in &self.vaults {
            if !names.contains(&vault.name)
                && !self.locked.contains(&vault.name)
            {
                names.push(vault.name.clone());
            }
        }
        names
    }

    // The transition made when a lock is detected: drop cached secrets and
    // switch to the re-unlock modal. Split out from `poll_agent_lock` so it's
    // directly unit-testable without a real agent/IPC round trip.
    fn handle_agent_locked(&mut self, name: String) {
        // Full per-entry detail (passwords, TOTP secrets, notes, attachment
        // contents) — always drop it. The lightweight search index
        // (`AccountVault::search`/`DecryptedSearchCipher`: names, usernames,
        // folder) is left alone; it's not secret material and keeping it
        // lets the list stay populated (read-only) while the modal is up.
        self.detail_cache.clear();
        self.detail_stamp.clear();
        self.scope_cache.clear();
        self.relation_index.clear();
        // Force anything currently displayed unmasked back to hidden.
        self.reveal = false;
        // An unsaved form keeps its non-secret edits, its secrets go.
        self.park_form();
        self.mode = Mode::LockedPrompt(name);
    }

    // Sets an open edit form aside before a lock takes the screen: if it has
    // unsaved changes, what isn't secret is kept to be restored after the
    // next unlock (`restore_parked_form`); everything secret in it is
    // overwritten and dropped right here. A form without changes is simply
    // dropped.
    fn park_form(&mut self) {
        let form = match std::mem::replace(&mut self.mode, Mode::Normal) {
            Mode::Edit(form) => Some(form),
            Mode::ConfirmDiscard(form) => Some(*form),
            Mode::Picker(_) if self.form_behind_picker.is_some() => {
                self.form_behind_picker.take().map(|form| *form)
            }
            other => {
                self.mode = other;
                None
            }
        };
        let Some(mut form) = form else {
            return;
        };
        if form.is_dirty() {
            self.parked_form = Some(form.park());
        } else {
            form.wipe();
        }
    }

    // After an unlock: puts the form back that `park_form` set aside. An
    // edit of an existing item is rebuilt from the freshly decrypted item
    // (so its secrets are the stored ones, not what was typed) with the
    // kept non-secret edits applied again; a new item starts from a blank
    // one of its type.
    fn restore_parked_form(&mut self) {
        if !matches!(self.mode, Mode::Normal) {
            return;
        }
        let Some(parked) = self.parked_form.take() else {
            return;
        };
        let Some(vault) = self.vaults.get(parked.owner) else {
            return;
        };
        let entry_id = parked.entry_id.clone();
        let base = match (&entry_id, parked.new_kind) {
            (None, Some(kind)) => kind.blank(),
            (Some(id), _) => {
                let Some(entry) =
                    vault.db.entries.iter().find(|e| &e.id == id).cloned()
                else {
                    self.set_status(
                        Level::Warn,
                        "the item being edited no longer exists",
                    );
                    return;
                };
                let name = vault.name.clone();
                let decrypted =
                    crate::actions::set_active_account(Some(name))
                        .and_then(|()| commands::decrypt_cipher(&entry));
                match decrypted {
                    Ok(detail) => commands::decrypted_to_editable(&detail),
                    Err(e) => {
                        self.set_status(
                            Level::Warn,
                            format!(
                                "couldn't restore the unsaved form: {e:#}"
                            ),
                        );
                        self.parked_form = Some(parked);
                        return;
                    }
                }
            }
            (None, None) => return,
        };
        let secrets_lost = parked.secret_edits_lost;
        let mut form =
            EditForm::new(parked.title, parked.entry_id, parked.owner, base);
        form.new_kind = parked.new_kind;
        form.collections = parked.collections;
        for (kind, value) in parked.values {
            if let Some(field) =
                form.fields.iter_mut().find(|f| f.kind == kind && !f.secret)
            {
                field.input.set_value(value);
            }
        }
        self.mode = Mode::Edit(form);
        if secrets_lost {
            self.set_status(
                Level::Warn,
                "unsaved form restored; its secret fields were cleared by the lock, enter them again",
            );
        } else {
            self.set_status(Level::Info, "unsaved form restored");
        }
    }

    // Hide the TUI behind a password gate after the agent has locked the
    // selected account. Kept separate from `handle_agent_locked`: that path
    // reacts to an external/automatic agent lock and deliberately permits a
    // dismiss-and-retry flow, while a manual screen lock must stay blocking.
    fn show_screen_locked(&mut self, name: String) {
        self.detail_cache.clear();
        self.detail_stamp.clear();
        self.scope_cache.clear();
        self.relation_index.clear();
        self.reveal = false;
        self.park_form();
        self.mode = Mode::ScreenLocked(name);
    }

    // Lock the account owning the current selection. The agent lock is
    // important here: calling the normal unlock path while the agent remains
    // unlocked would skip pinentry entirely.
    pub fn lock_screen(&mut self) -> anyhow::Result<()> {
        let Some(name) = self
            .current_account_name()
            .or_else(|| self.vaults.first().map(|v| v.name.clone()))
        else {
            self.set_status(Level::Warn, "no unlocked account to lock");
            return Ok(());
        };
        crate::actions::set_active_account(Some(name.clone()))?;
        commands::lock(false)?;
        self.show_screen_locked(name);
        self.last_activity = std::time::Instant::now();
        Ok(())
    }

    pub fn note_activity(&mut self) {
        self.last_activity = std::time::Instant::now();
    }

    pub fn screen_lock_due(&mut self) -> bool {
        let Some(timeout) = self.screen_lock_timeout else {
            return false;
        };
        if self.read_only
            || matches!(self.mode, Mode::ScreenLocked(_))
            || self.last_activity.elapsed() < timeout
        {
            return false;
        }
        self.last_activity = std::time::Instant::now();
        true
    }

    // A sync error's message is the only thing that survives the round
    // trip through the agent (see `Response::Error` and `simple_action`) --
    // matched against `Error::SessionExpired`'s own message rather than a
    // duplicated string literal, so the two can't drift apart.
    pub fn is_session_expired_error(e: &anyhow::Error) -> bool {
        e.to_string() == rbw::error::Error::SessionExpired.to_string()
    }

    // The transition made when a sync fails with `Error::SessionExpired`:
    // by this point the agent has already cleared the account's dead
    // refresh token, so all that's left is prompting for the fresh login
    // that will actually re-authenticate it.
    pub fn show_session_expired(&mut self, name: String) {
        self.mode = Mode::SessionExpiredPrompt(name);
    }

    // y/Y/Enter accepts (bounced to the event loop, same as `AccountUnlock`,
    // since pinentry needs the real terminal); q/Q quits outright (there's no
    // way to do anything useful while locked, so forcing a detour through
    // Normal first would just be an extra keypress); anything else dismisses
    // back to `Normal`, mirroring `ConfirmDelete`'s y/n convention.
    // Deliberately not routed through the keymap: like `ConfirmDelete`'s y/n
    // and Help's "any key closes", this is a small binary confirm tied to the
    // widget's own semantics rather than a freely rebindable action (see the
    // doc comment at the top of `keymap.rs`).
    //
    // Dismissing doesn't leave the session silently half-locked: the agent
    // is still locked, so `poll_agent_lock` pops the prompt right back up on
    // its next tick (at most `LOCK_CHECK_INTERVAL` later) for as long as that
    // remains true.
    fn handle_locked_prompt(&mut self, key: KeyEvent) -> Action {
        let Mode::LockedPrompt(name) = &self.mode else {
            return Action::None;
        };
        match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                Action::UnlockAccount(name.clone())
            }
            KeyCode::Char('q' | 'Q') => Action::Quit,
            _ => {
                self.mode = Mode::Normal;
                Action::None
            }
        }
    }

    // The manually requested screen lock is a true gate: only the explicit
    // unlock keys or quitting are accepted. In particular, an accidental
    // keypress must not expose the vault again without authentication.
    fn handle_screen_locked(&self, key: KeyEvent) -> Action {
        let Mode::ScreenLocked(name) = &self.mode else {
            return Action::None;
        };
        match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                Action::UnlockAccount(name.clone())
            }
            KeyCode::Char('q' | 'Q') => Action::Quit,
            _ => Action::None,
        }
    }

    // Same y/Y/Enter-accepts, q/Q-quits, anything-else-dismisses convention
    // as `handle_locked_prompt`. Accepting fires the same `UnlockAccount`
    // action -- by the time this prompt exists, the agent has already
    // cleared the account's dead refresh token (see `sync` in
    // rbw-agent/actions.rs), so the login half of that action now performs
    // a real interactive re-login instead of silently no-opping.
    fn handle_session_expired_prompt(&mut self, key: KeyEvent) -> Action {
        let Mode::SessionExpiredPrompt(name) = &self.mode else {
            return Action::None;
        };
        match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                Action::UnlockAccount(name.clone())
            }
            KeyCode::Char('q' | 'Q') => Action::Quit,
            _ => {
                self.mode = Mode::Normal;
                Action::None
            }
        }
    }

    fn handle_accounts(&mut self, key: KeyEvent) -> Action {
        let action = if is_ctrl_c(key) {
            Some(TuiAction::AccountClose)
        } else {
            self.keymap.action_in(key, true, TuiAction::ACCOUNT)
        };
        match action {
            Some(TuiAction::AccountClose) => self.mode = Mode::Normal,
            Some(TuiAction::AccountMoveDown) => self.accounts_move(1),
            Some(TuiAction::AccountMoveUp) => self.accounts_move(-1),
            Some(TuiAction::AccountUnlock) => {
                // Unlock the highlighted account if it is locked; the loop
                // handles it (pinentry needs the terminal).
                if let Some((name, unlocked)) = self.selected_account() {
                    if unlocked {
                        self.set_status(
                            Level::Info,
                            format!("{name} already unlocked"),
                        );
                    } else {
                        return Action::UnlockAccount(name);
                    }
                }
            }
            Some(TuiAction::AccountSync) => {
                return self.sync_selected_account();
            }
            Some(TuiAction::AccountSetPrimary) => {
                self.set_primary_selected_account();
            }
            Some(TuiAction::AccountAdd) => self.start_add_account(),
            Some(TuiAction::AccountSetCredentialSource) => {
                self.start_set_credential_source();
            }
            Some(TuiAction::AccountClearCredentialSource) => {
                self.start_clear_credential_source();
            }
            _ => {}
        }
        Action::None
    }

    // ---- prompts (attachment upload / add account) ----------------------

    fn start_attachment_upload(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        let Some(owner) = self.current_owner() else {
            return;
        };
        let Some(entry) = self.current_entry() else {
            return;
        };
        let name = self
            .current_search()
            .map_or_else(String::new, |s| s.name.clone());
        self.mode =
            Mode::Prompt(Prompt::attachment_upload(owner, entry.id, &name));
    }

    fn start_add_account(&mut self) {
        self.mode = Mode::Prompt(Prompt::add_account());
    }

    // Open the account picker (step 1 of linking `credential_source`) for
    // the highlighted account, with the current source account (if any)
    // prefilled into the filter so re-confirming it is a no-op edit. Reads
    // the candidate account list from the already-open accounts panel
    // rather than re-querying `commands::tui_accounts` (which would hit the
    // real config file -- see `app_on_accounts_panel`'s doc comment).
    fn start_set_credential_source(&mut self) {
        let Some((name, current)) = self.selected_account_credential_source()
        else {
            return;
        };
        let Mode::Accounts(view) = &self.mode else {
            return;
        };
        let accounts = view
            .accounts
            .iter()
            .map(|a| a.name.clone())
            .filter(|n| n != &name)
            .collect();
        let prefill_account = current.map(|(account, _)| account);
        self.mode = Mode::Picker(PickerView::new(
            format!("Link '{name}' → account"),
            "type to filter · ↑/↓ select · ⏎ next · esc cancel",
            accounts,
            prefill_account,
            PickerKind::CredentialSourceAccount { name },
        ));
    }

    // Login-item names available to link `name`'s master password to, in
    // `source_account`'s vault -- from that account's already-loaded search
    // index if it's currently unlocked (one of `self.vaults`), else empty.
    // An empty list isn't an error: `PickerView`'s filter degrades to plain
    // free-text entry in that case, since a locked vault's contents can't be
    // enumerated without unlocking it first.
    fn credential_source_item_candidates(
        &self,
        source_account: &str,
    ) -> Vec<String> {
        self.vaults
            .iter()
            .find(|v| v.name == source_account)
            .map_or_else(
                || vec![CREDENTIAL_SOURCE_AUTO_ITEM.to_string()],
                |v| {
                    let mut items =
                        vec![CREDENTIAL_SOURCE_AUTO_ITEM.to_string()];
                    items.extend(
                        v.search
                            .iter()
                            .filter(|s| s.entry_type == "Login")
                            .map(|s| s.name.clone()),
                    );
                    items
                },
            )
    }

    fn handle_picker(&mut self, key: KeyEvent) -> Action {
        let Mode::Picker(view) = &mut self.mode else {
            return Action::None;
        };
        if is_ctrl_c(key) || key.code == KeyCode::Esc {
            self.mode = Mode::Normal;
            self.return_to_form_behind_picker();
            return Action::None;
        }
        match key.code {
            KeyCode::Enter => self.submit_picker(),
            KeyCode::Up => view.move_selected(-1),
            KeyCode::Down => view.move_selected(1),
            KeyCode::Tab if view.checked.is_some() => {
                view.toggle_highlighted();
            }
            _ => {
                if view.filter.handle_key(key) {
                    view.recompute_filter();
                }
            }
        }
        Action::None
    }

    fn submit_picker(&mut self) {
        let Mode::Picker(view) = &self.mode else {
            return;
        };
        match &view.kind {
            PickerKind::CredentialSourceAccount { name } => {
                let value = view.current_value();
                if value.trim().is_empty() {
                    self.set_status(Level::Warn, "nothing selected");
                    return;
                }
                let name = name.clone();
                let items = self.credential_source_item_candidates(&value);
                let hint =
                    "type to filter · ↑/↓ select · blank/(auto by URI) = auto-detect · ⏎ save · esc cancel";
                self.mode = Mode::Picker(PickerView::new(
                    format!("Link '{name}' → item in '{value}'"),
                    hint,
                    items,
                    None,
                    PickerKind::CredentialSourceItem {
                        name,
                        source_account: value,
                    },
                ));
            }
            PickerKind::CredentialSourceItem {
                name,
                source_account,
            } => {
                let value = view.current_value();
                let name = name.clone();
                let source_account = source_account.clone();
                let source_item = match value.trim() {
                    "" | CREDENTIAL_SOURCE_AUTO_ITEM => None,
                    item => Some(item),
                };
                match commands::tui_account_set_credential_source(
                    &name,
                    &source_account,
                    source_item,
                ) {
                    Ok(()) => {
                        let link = source_item.map_or_else(
                            || format!("{source_account}/(auto by URI)"),
                            |item| format!("{source_account}/{item}"),
                        );
                        self.set_status(
                            Level::Success,
                            format!("linked '{name}' → {link}"),
                        );
                        // Back to the (refreshed) accounts panel.
                        self.open_accounts();
                    }
                    Err(e) => self.set_status(Level::Error, format!("{e:#}")),
                }
            }
            PickerKind::AddType => {
                let kind = view
                    .highlighted_index()
                    .and_then(|i| NewItemKind::ALL.get(i).copied());
                match kind {
                    Some(kind) => self.start_add_kind(kind),
                    None => self.set_status(Level::Warn, "nothing selected"),
                }
            }
            PickerKind::CopyField => {
                let index = view.highlighted_index();
                self.copy_picked_field(index);
            }
            PickerKind::History => {
                let index = view.highlighted_index();
                self.copy_history_password(index);
            }
            PickerKind::OpenUri => {
                let uri = view
                    .highlighted_index()
                    .and_then(|i| view.items.get(i))
                    .cloned();
                self.mode = Mode::Normal;
                match uri {
                    Some(uri) => self.open_uri_str(&uri),
                    None => self.set_status(Level::Warn, "nothing selected"),
                }
            }
            PickerKind::MoveFolder => {
                let folder = view.current_value();
                self.move_to_folder(&folder);
            }
            PickerKind::FollowLeader { owner, id, leaders } => {
                let leader = view
                    .highlighted_index()
                    .and_then(|i| leaders.get(i).cloned());
                let (owner, id) = (*owner, id.clone());
                if let Some(leader) = leader {
                    self.set_follow(owner, &id, leader.as_deref());
                } else {
                    self.mode = Mode::Normal;
                    self.set_status(Level::Warn, "nothing selected");
                }
            }
            PickerKind::NewItemCollections { ids, labels } => {
                let chosen: Vec<(String, String)> = view
                    .checked
                    .iter()
                    .flatten()
                    .zip(ids.iter().zip(labels))
                    .filter(|(checked, _)| **checked)
                    .map(|(_, (id, label))| (id.clone(), label.clone()))
                    .collect();
                self.set_new_item_collections(chosen);
            }
            PickerKind::Collections { owner, id, ids } => {
                let chosen: Vec<String> = view
                    .checked
                    .iter()
                    .flatten()
                    .zip(ids)
                    .filter(|(checked, _)| **checked)
                    .map(|(_, id)| id.clone())
                    .collect();
                let (owner, id) = (*owner, id.clone());
                self.set_item_collections(owner, &id, &chosen);
            }
        }
    }

    // Ask for confirmation before clearing the highlighted account's
    // `credential_source` link; a no-op (with a status message) if it has
    // none to clear.
    fn start_clear_credential_source(&mut self) {
        let Some((name, current)) = self.selected_account_credential_source()
        else {
            return;
        };
        if current.is_none() {
            self.set_status(
                Level::Info,
                format!("{name} has no credential_source set"),
            );
            return;
        }
        self.mode = Mode::ConfirmClearCredentialSource(name);
    }

    fn handle_prompt(&mut self, key: KeyEvent) -> Action {
        let Mode::Prompt(prompt) = &mut self.mode else {
            return Action::None;
        };
        if is_ctrl_c(key) {
            self.cancel_prompt();
            return Action::None;
        }
        match key.code {
            KeyCode::Esc => self.cancel_prompt(),
            KeyCode::Enter => self.submit_prompt(),
            KeyCode::Tab | KeyCode::Down => prompt.focus_next(),
            KeyCode::BackTab | KeyCode::Up => prompt.focus_prev(),
            _ => {
                if let Some(field) = prompt.fields.get_mut(prompt.focus) {
                    let _ = field.input.handle_key(key);
                }
            }
        }
        Action::None
    }

    fn submit_prompt(&mut self) {
        // Pull the field values out first so the prompt borrow is released
        // before we mutate the app / vaults below.
        let submit = {
            let Mode::Prompt(p) = &self.mode else {
                return;
            };
            match &p.kind {
                PromptKind::AttachmentUpload { owner, id } => {
                    PromptSubmit::Upload {
                        owner: *owner,
                        id: id.clone(),
                        path: p.value(0),
                    }
                }
                PromptKind::AddAccount => PromptSubmit::AddAccount {
                    name: p.value(0).trim().to_string(),
                    email: non_empty(p.value(1).trim().to_string()),
                    base_url: non_empty(p.value(2).trim().to_string()),
                },
                PromptKind::SendCreate { file, .. } => {
                    PromptSubmit::SendCreate {
                        file: *file,
                        values: (0..p.fields.len())
                            .map(|i| p.value(i))
                            .collect(),
                    }
                }
                PromptKind::SendEdit { id, text, .. } => {
                    PromptSubmit::SendEdit {
                        id: id.clone(),
                        text: *text,
                        values: (0..p.fields.len())
                            .map(|i| p.value(i))
                            .collect(),
                    }
                }
                PromptKind::FieldReference {
                    owner,
                    id,
                    base,
                    selected,
                } => PromptSubmit::FieldReference {
                    owner: *owner,
                    id: id.clone(),
                    base,
                    selected: *selected,
                    value: p.value(0),
                },
            }
        };
        match submit {
            PromptSubmit::FieldReference {
                owner,
                id,
                base,
                selected,
                value,
            } => {
                if self.reject_if_read_only()
                    || self.refuse_if_redacted("changing an item")
                {
                    return;
                }
                self.submit_field_reference(
                    owner, &id, base, selected, &value,
                );
            }
            PromptSubmit::SendCreate { file, values } => {
                self.submit_send_create(file, &values);
            }
            PromptSubmit::SendEdit { id, text, values } => {
                self.submit_send_edit(&id, text, &values);
            }
            PromptSubmit::Upload { owner, id, path } => {
                if path.trim().is_empty() {
                    self.set_status(Level::Warn, "no file path given");
                    return;
                }
                let file = expand_tilde(path.trim());
                if self.vaults[owner].decrypted.is_some() {
                    match self.attachment_create_to_file(owner, &id, &file) {
                        Ok(()) => {
                            self.mode = Mode::Normal;
                            self.reload_file_vault(owner);
                            self.set_status(
                                Level::Success,
                                "attachment uploaded",
                            );
                        }
                        Err(e) => {
                            self.set_status(Level::Error, format!("{e:#}"));
                        }
                    }
                    return;
                }
                let Some(entry) = self.vaults[owner]
                    .db
                    .entries
                    .iter()
                    .find(|e| e.id == id)
                    .cloned()
                else {
                    self.mode = Mode::Normal;
                    self.set_status(Level::Error, "item no longer exists");
                    return;
                };
                if let Err(e) = crate::actions::set_active_account(Some(
                    self.vaults[owner].name.clone(),
                )) {
                    self.set_status(Level::Error, format!("{e:#}"));
                    return;
                }
                match commands::tui_attachment_create(
                    &mut self.vaults[owner].db,
                    &entry,
                    &file,
                ) {
                    Ok(()) => {
                        self.mode = Mode::Normal;
                        self.reload_vault(owner);
                        self.set_status(
                            Level::Success,
                            "attachment uploaded",
                        );
                    }
                    Err(e) => self.set_status(Level::Error, format!("{e:#}")),
                }
            }
            PromptSubmit::AddAccount {
                name,
                email,
                base_url,
            } => match commands::tui_account_add(&name, email, base_url) {
                Ok(()) => {
                    self.set_status(
                        Level::Success,
                        format!("added account '{name}'"),
                    );
                    // Back to the (refreshed) accounts panel.
                    self.open_accounts();
                }
                Err(e) => self.set_status(Level::Error, format!("{e:#}")),
            },
        }
    }

    // ---- settings panel ---------------------------------------------------

    fn open_settings(&mut self) {
        let policy = commands::tui_password_gen_policy();
        self.mode = Mode::Settings(SettingsView::new(&policy));
    }

    fn handle_settings(&mut self, key: KeyEvent) -> Action {
        let Mode::Settings(view) = &mut self.mode else {
            return Action::None;
        };
        if is_ctrl_c(key) {
            self.mode = Mode::Normal;
            return Action::None;
        }
        match key.code {
            KeyCode::Esc => self.mode = Mode::Normal,
            KeyCode::Enter => self.submit_settings(),
            KeyCode::Tab | KeyCode::Down => view.focus_next(),
            KeyCode::BackTab | KeyCode::Up => view.focus_prev(),
            KeyCode::Char(' ') => view.toggle_focused(),
            _ => view.handle_input(key),
        }
        Action::None
    }

    fn submit_settings(&mut self) {
        // Pull the rebuilt policy out first so the `Mode::Settings` borrow is
        // released before saving/closing mutate the app.
        let policy = {
            let Mode::Settings(view) = &self.mode else {
                return;
            };
            view.rebuild_policy()
        };
        match policy {
            Ok(policy) => {
                match commands::tui_save_password_gen_policy(policy) {
                    Ok(()) => {
                        self.mode = Mode::Normal;
                        self.set_status(
                            Level::Success,
                            "saved password-gen settings",
                        );
                    }
                    Err(e) => self.set_status(Level::Error, format!("{e:#}")),
                }
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // ---- mouse handling ---------------------------------------------------

    // Right-arrow equivalent (also used for a detail-pane click): focus the
    // detail pane so Up/Down scroll it instead of moving the list selection.
    // Allowed from Search too (not just Normal) so a mouse click works from
    // the moment the TUI opens, without first having to Tab/Esc out of the
    // filter box -- mirrors `mouse_scroll_list`/`mouse_select_list`, which
    // already work while searching. `move_or_scroll` still only honors
    // `detail_focused` in `Mode::Normal`, so Up/Down keeps moving the list
    // while searching regardless; this only affects the mouse wheel (via
    // `mouse_scroll_detail`, which doesn't consult `detail_focused` at all)
    // and which pane's border renders as focused.
    pub fn focus_detail(&mut self) {
        if matches!(self.mode, Mode::Normal | Mode::Search)
            && !self.filtered.is_empty()
        {
            self.detail_focused = true;
        }
    }

    // Left-arrow/Esc equivalent (also used for a list-pane click): focus
    // back on the list.
    pub fn focus_list(&mut self) {
        if matches!(self.mode, Mode::Normal | Mode::Search) {
            self.detail_focused = false;
        }
    }

    // Mouse wheel over the detail pane. Allowed from Search too, matching
    // `handle_shared`'s Alt-j/k `scroll_detail` calls (shared between Normal
    // and Search) -- the wheel shouldn't be more restrictive than the
    // keyboard equivalent for the same action.
    pub fn mouse_scroll_detail(&mut self, delta: isize) {
        if matches!(self.mode, Mode::Normal | Mode::Search) {
            self.scroll_detail(delta);
        }
    }

    // Mouse wheel over the list pane.
    pub fn mouse_scroll_list(&mut self, delta: isize) {
        if matches!(self.mode, Mode::Normal | Mode::Search) {
            self.move_by(delta);
        }
    }

    // Clicking a row in the list pane selects that item directly, same as
    // arrowing onto it.
    pub fn mouse_select_list(&mut self, index: usize) {
        if matches!(self.mode, Mode::Normal | Mode::Search) {
            self.select(index);
        }
    }

    // ---- key handling ---------------------------------------------------

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        // Checked before any per-mode dispatch (and so before any dialog
        // gets a chance to treat it as its own "close" key instead) so a
        // configured `force_quit` chord exits the whole TUI from any mode.
        // No default chord (see `TuiAction::ForceQuit`), so this is a no-op
        // for anyone who hasn't opted in via `tui_keybindings`.
        if self.keymap.action_for(key, true) == Some(TuiAction::ForceQuit) {
            return Action::Quit;
        }

        // Any interaction clears the transient status line.
        self.status = None;
        // The selected entry's details may have expired while nobody was
        // looking (see `expire_detail_cache`).
        if matches!(self.mode, Mode::Normal | Mode::Search) {
            self.ensure_detail();
        }
        match &mut self.mode {
            Mode::Normal => self.handle_normal(key),
            Mode::Search => self.handle_search(key),
            Mode::Edit(_) => self.handle_edit(key),
            Mode::ConfirmDiscard(_) => {
                self.handle_confirm_discard(key);
                Action::None
            }
            Mode::ConfirmDelete => {
                self.handle_confirm(key);
                Action::None
            }
            Mode::Attachments(_) => {
                self.handle_attachments(key);
                Action::None
            }
            Mode::Passkeys(_) => {
                self.handle_passkeys(key);
                Action::None
            }
            Mode::ItemSettings(_) => {
                self.handle_item_settings(key);
                Action::None
            }
            Mode::Sends(_) => {
                self.handle_sends(key);
                Action::None
            }
            Mode::Accounts(_) => self.handle_accounts(key),
            Mode::ConfirmClearCredentialSource(_) => {
                self.handle_confirm_clear_credential_source(key);
                Action::None
            }
            Mode::Prompt(_) => self.handle_prompt(key),
            Mode::Picker(_) => self.handle_picker(key),
            Mode::Settings(_) => self.handle_settings(key),
            Mode::Help => {
                self.handle_help(key);
                Action::None
            }
            Mode::LockedPrompt(_) => self.handle_locked_prompt(key),
            Mode::ScreenLocked(_) => self.handle_screen_locked(key),
            Mode::SessionExpiredPrompt(_) => {
                self.handle_session_expired_prompt(key)
            }
        }
    }

    // Pasted text (bracketed paste), into whatever text field has focus.
    // Single-line fields get its line breaks as spaces, so a paste can never
    // press Enter for the user; notes and SSH keys keep them.
    pub fn handle_paste(&mut self, text: &str) {
        self.status = None;
        let one_line = text.replace(['\r', '\n'], " ");
        match &mut self.mode {
            Mode::Search => {
                self.filter.insert_str(&one_line);
                self.recompute_filter();
                self.select(0);
            }
            Mode::Edit(form) => {
                if let Some(field) = form.fields.get_mut(form.focus) {
                    field.input.insert_str(if field.multiline {
                        text
                    } else {
                        &one_line
                    });
                }
            }
            Mode::Prompt(prompt) => {
                if let Some(field) = prompt.fields.get_mut(prompt.focus) {
                    field.input.insert_str(&one_line);
                }
            }
            Mode::Picker(view) => {
                view.filter.insert_str(&one_line);
                view.recompute_filter();
            }
            Mode::Settings(view) => {
                if let Some(SettingsField {
                    value: SettingValue::Text(input),
                    ..
                }) = view.fields.get_mut(view.focus)
                {
                    input.insert_str(&one_line);
                }
            }
            _ => {}
        }
    }

    // The help overlay: arrows/j/k/page keys scroll it (it can be taller than
    // the terminal), anything else closes it. Fixed keys like the other
    // small overlays (see `handle_locked_prompt`).
    fn handle_help(&mut self, key: KeyEvent) {
        let max = self.help_max_scroll.get();
        let scroll = |app: &mut Self, delta: i32| {
            let next =
                (i32::from(app.help_scroll) + delta).clamp(0, i32::from(max));
            app.help_scroll = u16::try_from(next).unwrap_or(0);
        };
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => scroll(self, -1),
            KeyCode::Down | KeyCode::Char('j') => scroll(self, 1),
            KeyCode::PageUp => scroll(self, -10),
            KeyCode::PageDown => scroll(self, 10),
            KeyCode::Home => self.help_scroll = 0,
            KeyCode::End => self.help_scroll = max,
            _ => {
                self.help_scroll = 0;
                self.mode = Mode::Normal;
            }
        }
    }

    // Keys that behave identically whether the search bar or the list is
    // focused: list navigation, secret reveal, the external editor, and the
    // Alt-modified quick actions (so a power user never has to leave the
    // filter). Returns `Some` when the key was consumed here.
    // Only resolves actions whose chord isn't a plain, unmodified character
    // (`Keymap::action_for(key, false)`), so a caller with a text-input
    // widget (the search filter) never has typing swallowed by an action.
    fn handle_shared(&mut self, key: KeyEvent) -> Option<Action> {
        match self.keymap.action_for(key, false)? {
            TuiAction::MoveUp => self.move_or_scroll(-1),
            TuiAction::MoveDown => self.move_or_scroll(1),
            TuiAction::PageUp => self.move_by(-10),
            TuiAction::PageDown => self.move_by(10),
            TuiAction::Quit => return Some(Action::Quit),
            TuiAction::OpenEditor => {
                return Some(if self.refuse_if_redacted("the editor") {
                    Action::None
                } else {
                    Action::OpenEditor
                });
            }
            TuiAction::Sync => self.sync(),
            TuiAction::ToggleReveal => {
                if !self.refuse_if_redacted("revealing secrets") {
                    self.reveal = !self.reveal;
                }
            }
            TuiAction::CopyPassword => self.copy_password(),
            TuiAction::CopyUsername => self.copy_username(),
            TuiAction::CopyTotp => self.copy_totp(),
            TuiAction::OpenUri => self.open_uri(),
            TuiAction::OpenAttachments => self.open_attachments(),
            TuiAction::ScrollDetailDown => self.scroll_detail(1),
            TuiAction::ScrollDetailUp => self.scroll_detail(-1),
            _ => return None,
        }
        Some(Action::None)
    }

    fn handle_normal(&mut self, key: KeyEvent) -> Action {
        if let Some(action) = self.handle_shared(key) {
            return action;
        }
        // Esc backs out one level: first out of a focused detail pane, then
        // (a near-universal convention worth keeping even if `quit` is
        // rebound away from it) out of Normal mode entirely.
        if key.code == KeyCode::Esc {
            if self.detail_focused {
                self.detail_focused = false;
                return Action::None;
            }
            return Action::Quit;
        }
        match self.keymap.action_for(key, true) {
            Some(TuiAction::Quit) => return Action::Quit,
            Some(TuiAction::MoveDown) => self.move_or_scroll(1),
            Some(TuiAction::MoveUp) => self.move_or_scroll(-1),
            Some(TuiAction::JumpFirst) => self.select(0),
            Some(TuiAction::JumpLast) => self.select(self.filtered.len()),
            Some(TuiAction::ScrollDetailDown) => self.scroll_detail(1),
            Some(TuiAction::ScrollDetailUp) => self.scroll_detail(-1),
            Some(TuiAction::FocusDetail) => self.focus_detail(),
            Some(TuiAction::FocusList) => self.focus_list(),
            Some(TuiAction::ToggleSearch) => self.mode = Mode::Search,
            Some(TuiAction::ToggleReveal) => {
                if !self.refuse_if_redacted("revealing secrets") {
                    self.reveal = !self.reveal;
                }
            }
            Some(TuiAction::CopyPassword) => self.copy_password(),
            Some(TuiAction::CopyUsername) => self.copy_username(),
            Some(TuiAction::CopyTotp) => self.copy_totp(),
            Some(TuiAction::OpenUri) => self.open_uri(),
            Some(TuiAction::OpenAttachments) => self.open_attachments(),
            Some(TuiAction::StartEdit) => self.start_edit(),
            Some(TuiAction::OpenEditor) => {
                return if self.refuse_if_redacted("the editor") {
                    Action::None
                } else {
                    Action::OpenEditor
                };
            }
            Some(TuiAction::CopyField) => self.open_copy_picker(),
            Some(TuiAction::ShowHistory) => self.open_history(),
            Some(TuiAction::MoveToFolder) => self.start_move_folder(),
            Some(TuiAction::EditCollections) => self.start_collections(),
            Some(TuiAction::FollowPassword) => self.start_follow(),
            Some(TuiAction::ShowPasskeys) => self.open_passkeys(),
            Some(TuiAction::ItemSettings) => self.open_item_settings(),
            Some(TuiAction::OpenSends) => self.open_sends(),
            Some(TuiAction::RestoreEntry) => self.restore_entry(),
            Some(TuiAction::CycleTrashFilter) => self.cycle_trash_filter(),
            Some(TuiAction::StartAdd) => self.start_add(),
            Some(TuiAction::OpenAccounts) => self.open_accounts(),
            Some(TuiAction::OpenSettings) => self.open_settings(),
            // Excludes an already-trashed entry (only reachable at all when
            // trashed entries are shown, see `CycleTrashFilter`) --
            // re-"deleting" a trashed item is a permanent purge
            // server-side, not a second soft-delete, so this key must not
            // offer it. `RestoreEntry` brings a trashed item back.
            Some(TuiAction::DeleteEntry)
                if self.current_search().is_some_and(|s| !s.deleted) =>
            {
                self.mode = Mode::ConfirmDelete;
            }
            Some(TuiAction::ToggleArchived)
                if self.current_search().is_some() =>
            {
                self.toggle_archived();
            }
            Some(TuiAction::CycleArchivedFilter) => {
                self.cycle_archived_filter();
            }
            Some(TuiAction::LockScreen) => return Action::LockScreen,
            Some(TuiAction::Sync) => self.sync(),
            Some(TuiAction::Help) => {
                self.help_scroll = 0;
                self.mode = Mode::Help;
            }
            _ => {}
        }
        Action::None
    }

    fn handle_search(&mut self, key: KeyEvent) -> Action {
        if let Some(action) = self.handle_shared(key) {
            return action;
        }
        match key.code {
            KeyCode::Esc => {
                // First Esc clears a non-empty filter; a second one quits.
                if self.filter.value().is_empty() {
                    return Action::Quit;
                }
                self.filter.clear();
                self.recompute_filter();
                self.select(0);
            }
            // Hand off to the list so single-key actions become available.
            KeyCode::Enter | KeyCode::Tab => self.mode = Mode::Normal,
            _ => {
                if self.filter.handle_key(key) {
                    self.recompute_filter();
                    self.select(0);
                }
            }
        }
        Action::None
    }

    fn handle_attachments(&mut self, key: KeyEvent) {
        let action = if is_ctrl_c(key) {
            Some(TuiAction::AttachmentClose)
        } else {
            self.keymap.action_in(key, true, TuiAction::ATTACHMENT)
        };
        // Any key other than a repeated delete cancels a pending confirm.
        if action != Some(TuiAction::AttachmentDelete) {
            if let Mode::Attachments(v) = &mut self.mode {
                v.pending_delete = false;
            }
        }
        match action {
            Some(TuiAction::AttachmentClose) => self.mode = Mode::Normal,
            Some(TuiAction::AttachmentMoveDown) => self.attachment_move(1),
            Some(TuiAction::AttachmentMoveUp) => self.attachment_move(-1),
            Some(TuiAction::AttachmentDownload) => self.download_attachment(),
            Some(TuiAction::AttachmentUpload) => {
                self.start_attachment_upload();
            }
            Some(TuiAction::AttachmentDelete) => {
                self.attachment_delete_pressed();
            }
            _ => {}
        }
    }

    // `d` in the picker: first press arms the confirm, second deletes.
    fn attachment_delete_pressed(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        let (armed, att_id) = if let Mode::Attachments(v) = &self.mode {
            (
                v.pending_delete,
                v.items.get(v.selected).map(|i| i.id.clone()),
            )
        } else {
            (false, None)
        };
        let Some(att_id) = att_id else {
            return;
        };
        if !armed {
            if let Mode::Attachments(v) = &mut self.mode {
                v.pending_delete = true;
            }
            self.set_status(Level::Warn, "press d again to confirm delete");
            return;
        }
        let Some(owner) = self.current_owner() else {
            return;
        };
        let Some(entry) = self.current_entry() else {
            return;
        };

        let result = if self.vaults[owner].decrypted.is_some() {
            self.attachment_delete_from_file(owner, &entry.id, &att_id)
        } else {
            if let Err(e) = self.activate_current() {
                self.set_status(Level::Error, format!("{e:#}"));
                return;
            }
            commands::tui_attachment_delete(
                &mut self.vaults[owner].db,
                &entry,
                &att_id,
            )
        };
        match result {
            Ok(()) => {
                if self.vaults[owner].decrypted.is_some() {
                    self.reload_file_vault(owner);
                } else {
                    self.reload_vault(owner);
                }
                self.set_status(Level::Success, "attachment deleted");
                // Reopen the picker so the remaining attachments refresh.
                self.open_attachments();
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    fn handle_edit(&mut self, key: KeyEvent) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        // Editor fallback only applies to an existing entry.
        if ctrl && matches!(key.code, KeyCode::Char('e')) {
            if let Mode::Edit(form) = &self.mode {
                if form.entry_id.is_some() {
                    return Action::OpenEditor;
                }
            }
            return Action::None;
        }

        if ctrl && matches!(key.code, KeyCode::Char('c')) {
            self.request_close_form();
            return Action::None;
        }

        let Mode::Edit(form) = &mut self.mode else {
            return Action::None;
        };
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Esc => self.request_close_form(),
            // A line break in a multi-line field (notes, SSH key); Enter
            // alone saves.
            KeyCode::Enter if alt => form.insert_newline(),
            KeyCode::Char('j') if ctrl => form.insert_newline(),
            KeyCode::Enter => self.submit_form(),
            KeyCode::Tab | KeyCode::Down => form.focus_next(),
            KeyCode::BackTab | KeyCode::Up => form.focus_prev(),
            KeyCode::Char('r') if ctrl => form.reveal = !form.reveal,
            KeyCode::Char('g') if ctrl => self.generate_password_into_form(),
            KeyCode::Char('o') if ctrl => self.start_new_item_collections(),
            _ => {
                form.handle_input(key);
            }
        }
        Action::None
    }

    // Esc/Ctrl-C on the edit form: closes it, but asks first when it holds
    // changes that weren't saved.
    fn request_close_form(&mut self) {
        match std::mem::replace(&mut self.mode, Mode::Normal) {
            Mode::Edit(mut form) => {
                if form.is_dirty() {
                    self.mode = Mode::ConfirmDiscard(Box::new(form));
                } else {
                    form.wipe();
                }
            }
            other => self.mode = other,
        }
    }

    // Only an explicit `y` throws the changes away; anything else goes back
    // to the form.
    fn handle_confirm_discard(&mut self, key: KeyEvent) {
        match std::mem::replace(&mut self.mode, Mode::Normal) {
            Mode::ConfirmDiscard(mut form) => {
                if matches!(key.code, KeyCode::Char('y' | 'Y')) {
                    form.wipe();
                    self.set_status(Level::Info, "changes discarded");
                } else {
                    self.mode = Mode::Edit(*form);
                }
            }
            other => self.mode = other,
        }
    }

    // `^G` on the password field: fills it with a password made with the
    // configured generator policy (the settings panel's).
    fn generate_password_into_form(&mut self) {
        let password =
            match generated_password(&commands::tui_password_gen_policy()) {
                Ok(password) => password,
                Err(e) => {
                    self.set_status(
                        Level::Error,
                        format!("password policy: {e}"),
                    );
                    return;
                }
            };
        let Mode::Edit(form) = &mut self.mode else {
            return;
        };
        let filled = match form.fields.get_mut(form.focus) {
            Some(field) if field.kind == FieldKind::Password => {
                field.input.set_value(password);
                true
            }
            _ => false,
        };
        if filled {
            self.set_status(
                Level::Info,
                "generated a new password · ^R to reveal",
            );
        } else {
            self.set_status(
                Level::Warn,
                "move to the password field to generate one",
            );
        }
    }

    // Deleting needs an explicit `y`: Enter (the key most likely to be
    // pressed by reflex) and everything else cancels.
    fn handle_confirm(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y' | 'Y') => {
                self.confirm_delete();
            }
            _ => self.mode = Mode::Normal,
        }
    }

    // Either way (confirm or cancel), back out to the (refreshed) accounts
    // panel rather than all the way to `Mode::Normal` -- this dialog is only
    // reachable from there.
    fn handle_confirm_clear_credential_source(&mut self, key: KeyEvent) {
        let Mode::ConfirmClearCredentialSource(name) = &self.mode else {
            return;
        };
        let name = name.clone();
        if matches!(key.code, KeyCode::Char('y' | 'Y') | KeyCode::Enter) {
            match commands::tui_account_clear_credential_source(&name) {
                Ok(()) => self.set_status(
                    Level::Success,
                    format!("cleared credential_source for '{name}'"),
                ),
                Err(e) => self.set_status(Level::Error, format!("{e:#}")),
            }
        }
        self.open_accounts();
    }
}

// ---- form ---------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FieldKind {
    Name,
    Username,
    Password,
    Totp,
    Url,
    Folder,
    Notes,
    Reprompt,
    Cardholder,
    CardNumber,
    Brand,
    ExpMonth,
    ExpYear,
    Cvv,
    Title,
    FirstName,
    MiddleName,
    LastName,
    Email,
    Phone,
    Address1,
    Address2,
    Address3,
    City,
    State,
    PostalCode,
    Country,
    Ssn,
    License,
    Passport,
    Company,
    SshPrivateKey,
    SshPublicKey,
    SshFingerprint,
    // A field of a bank account, driver's license or passport, by name.
    Document(&'static str),
}

// The types of item the add form can create.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NewItemKind {
    Login,
    Card,
    Identity,
    SecureNote,
    SshKey,
    BankAccount,
    DriversLicense,
    Passport,
}

impl NewItemKind {
    pub const ALL: [Self; 8] = [
        Self::Login,
        Self::Card,
        Self::Identity,
        Self::SecureNote,
        Self::SshKey,
        Self::BankAccount,
        Self::DriversLicense,
        Self::Passport,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::Card => "Card",
            Self::Identity => "Identity",
            Self::SecureNote => "Secure note",
            Self::SshKey => "SSH key",
            Self::BankAccount => rbw::document::Kind::BankAccount.label(),
            Self::DriversLicense => {
                rbw::document::Kind::DriversLicense.label()
            }
            Self::Passport => rbw::document::Kind::Passport.label(),
        }
    }

    // An empty item of this type, to start the add form from.
    pub fn blank(self) -> EditableCipher {
        let data = match self {
            Self::Login => EditableData::Login {
                username: Some(String::new()),
                password: Some(String::new()),
                uris: Vec::new(),
                totp: None,
                fido2_credentials: Vec::new(),
            },
            Self::Card => EditableData::Card {
                cardholder_name: None,
                number: None,
                brand: None,
                exp_month: None,
                exp_year: None,
                code: None,
            },
            Self::Identity => EditableData::Identity {
                title: None,
                first_name: None,
                middle_name: None,
                last_name: None,
                company: None,
                address1: None,
                address2: None,
                address3: None,
                city: None,
                state: None,
                postal_code: None,
                country: None,
                phone: None,
                email: None,
                ssn: None,
                license_number: None,
                passport_number: None,
                username: None,
            },
            Self::SecureNote => EditableData::SecureNote,
            Self::SshKey => EditableData::SshKey {
                private_key: None,
                public_key: None,
                fingerprint: None,
            },
            Self::BankAccount => {
                EditableData::BankAccount(rbw::document::Values::default())
            }
            Self::DriversLicense => {
                EditableData::DriversLicense(rbw::document::Values::default())
            }
            Self::Passport => {
                EditableData::Passport(rbw::document::Values::default())
            }
        };
        EditableCipher {
            name: String::new(),
            folder: None,
            notes: None,
            data,
            fields: Vec::new(),
            reprompt: false,
        }
    }
}

pub struct FormField {
    pub label: &'static str,
    pub kind: FieldKind,
    pub input: Input,
    pub secret: bool,
    // Accepts line breaks (Alt+Enter / Ctrl+J, or a paste): notes and SSH
    // keys. They show as a glyph in the single-line field.
    pub multiline: bool,
}

impl FormField {
    fn text(label: &'static str, kind: FieldKind, value: &str) -> Self {
        Self {
            label,
            kind,
            input: Input::new(value),
            secret: false,
            multiline: false,
        }
    }

    fn secret(label: &'static str, kind: FieldKind, value: &str) -> Self {
        Self {
            secret: true,
            ..Self::text(label, kind, value)
        }
    }

    fn multiline(self) -> Self {
        Self {
            multiline: true,
            ..self
        }
    }
}

// What is kept of an unsaved edit form while its account is locked: the
// values of its non-secret fields (see `App::park_form`).
struct ParkedForm {
    title: String,
    entry_id: Option<String>,
    owner: usize,
    new_kind: Option<NewItemKind>,
    values: Vec<(FieldKind, String)>,
    // The collections chosen for a new item.
    collections: Vec<(String, String)>,
    // A secret field had been changed: that edit is gone.
    secret_edits_lost: bool,
}

pub struct EditForm {
    pub title: String,
    entry_id: Option<String>,
    // Which vault the entry belongs to (for an edit) or will be created in (for
    // an add). Used to route the save to the right account.
    owner: usize,
    // The type of a new item (`None` when editing an existing one).
    new_kind: Option<NewItemKind>,
    // The original editable, preserved so fields the inline form doesn't expose
    // (extra URIs, custom fields, ...) survive a save.
    base: EditableCipher,
    pub fields: Vec<FormField>,
    // Each field's value when the form was opened: what "unsaved changes"
    // is measured against.
    initial: Vec<String>,
    pub focus: usize,
    pub reveal: bool,
    // A new item's collections as (id, label), chosen with `^O`; none
    // creates it in the personal vault.
    pub collections: Vec<(String, String)>,
}

impl EditForm {
    fn new(
        title: String,
        entry_id: Option<String>,
        owner: usize,
        base: EditableCipher,
    ) -> Self {
        let fields = build_fields(&base);
        let initial =
            fields.iter().map(|f| f.input.value().to_string()).collect();
        Self {
            title,
            entry_id,
            owner,
            new_kind: None,
            base,
            fields,
            initial,
            focus: 0,
            reveal: false,
            collections: Vec::new(),
        }
    }

    fn focus_next(&mut self) {
        if !self.fields.is_empty() {
            self.focus = (self.focus + 1) % self.fields.len();
        }
    }

    fn focus_prev(&mut self) {
        if !self.fields.is_empty() {
            self.focus =
                (self.focus + self.fields.len() - 1) % self.fields.len();
        }
    }

    fn handle_input(&mut self, key: KeyEvent) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            let _consumed = field.input.handle_key(key);
        }
    }

    fn insert_newline(&mut self) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            if field.multiline {
                field.input.insert_newline();
            }
        }
    }

    // Whether any field differs from what the form was opened with.
    fn is_dirty(&self) -> bool {
        !self.collections.is_empty()
            || self
                .fields
                .iter()
                .zip(&self.initial)
                .any(|(field, initial)| field.input.value() != initial)
    }

    // Whether this is a new item, which can still choose its collections.
    pub fn is_new(&self) -> bool {
        self.entry_id.is_none()
    }

    // Overwrites every secret value in memory.
    fn wipe(&mut self) {
        for field in &mut self.fields {
            if field.secret {
                field.input.wipe();
            }
        }
    }

    // Splits the form into what survives a lock and what doesn't: the
    // non-secret values are kept, every secret is overwritten.
    fn park(mut self) -> ParkedForm {
        let mut secret_edits_lost = false;
        let mut values = Vec::new();
        for (field, initial) in self.fields.iter().zip(&self.initial) {
            if field.secret {
                secret_edits_lost |= field.input.value() != initial;
            } else {
                values.push((field.kind, field.input.value().to_string()));
            }
        }
        self.wipe();
        ParkedForm {
            title: std::mem::take(&mut self.title),
            entry_id: self.entry_id.take(),
            owner: self.owner,
            new_kind: self.new_kind,
            values,
            collections: std::mem::take(&mut self.collections),
            secret_edits_lost,
        }
    }

    // Fold the edited field values back into a copy of the original editable.
    fn rebuild_editable(&self) -> EditableCipher {
        let mut base = clone_editable(&self.base);
        for field in &self.fields {
            let v = field.input.value().to_string();
            apply_field(&mut base, field.kind, v);
        }
        base
    }
}

fn build_fields(base: &EditableCipher) -> Vec<FormField> {
    let mut f = vec![FormField::text("Name", FieldKind::Name, &base.name)];
    match &base.data {
        EditableData::Login {
            username,
            password,
            uris,
            totp,
            ..
        } => {
            f.push(FormField::text(
                "Username",
                FieldKind::Username,
                opt(username),
            ));
            f.push(FormField::secret(
                "Password",
                FieldKind::Password,
                opt(password),
            ));
            f.push(FormField::secret("TOTP", FieldKind::Totp, opt(totp)));
            let url = uris.first().map_or("", |u| u.uri.as_str());
            f.push(FormField::text("URL", FieldKind::Url, url));
        }
        EditableData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            f.push(FormField::text(
                "Cardholder",
                FieldKind::Cardholder,
                opt(cardholder_name),
            ));
            f.push(FormField::secret(
                "Number",
                FieldKind::CardNumber,
                opt(number),
            ));
            f.push(FormField::text("Brand", FieldKind::Brand, opt(brand)));
            f.push(FormField::text(
                "Exp month",
                FieldKind::ExpMonth,
                opt(exp_month),
            ));
            f.push(FormField::text(
                "Exp year",
                FieldKind::ExpYear,
                opt(exp_year),
            ));
            f.push(FormField::secret("CVV", FieldKind::Cvv, opt(code)));
        }
        EditableData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            company,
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
        } => {
            let text =
                |label, kind, value| FormField::text(label, kind, opt(value));
            f.push(text("Title", FieldKind::Title, title));
            f.push(text("First name", FieldKind::FirstName, first_name));
            f.push(text("Middle", FieldKind::MiddleName, middle_name));
            f.push(text("Last name", FieldKind::LastName, last_name));
            f.push(text("Company", FieldKind::Company, company));
            f.push(text("Username", FieldKind::Username, username));
            f.push(text("Email", FieldKind::Email, email));
            f.push(text("Phone", FieldKind::Phone, phone));
            f.push(text("Address 1", FieldKind::Address1, address1));
            f.push(text("Address 2", FieldKind::Address2, address2));
            f.push(text("Address 3", FieldKind::Address3, address3));
            f.push(text("City", FieldKind::City, city));
            f.push(text("State", FieldKind::State, state));
            f.push(text("ZIP", FieldKind::PostalCode, postal_code));
            f.push(text("Country", FieldKind::Country, country));
            f.push(FormField::secret("SSN", FieldKind::Ssn, opt(ssn)));
            f.push(FormField::secret(
                "License",
                FieldKind::License,
                opt(license_number),
            ));
            f.push(FormField::secret(
                "Passport",
                FieldKind::Passport,
                opt(passport_number),
            ));
        }
        EditableData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            f.push(
                FormField::secret(
                    "Private key",
                    FieldKind::SshPrivateKey,
                    opt(private_key),
                )
                .multiline(),
            );
            f.push(FormField::text(
                "Public key",
                FieldKind::SshPublicKey,
                opt(public_key),
            ));
            f.push(FormField::text(
                "Fingerprint",
                FieldKind::SshFingerprint,
                opt(fingerprint),
            ));
        }
        EditableData::BankAccount(_)
        | EditableData::DriversLicense(_)
        | EditableData::Passport(_)
        | EditableData::SecureNote
        | EditableData::Unknown { .. } => {}
    }
    if let Some((kind, values)) = base.data.document() {
        f.extend(kind.fields().iter().map(|field| {
            let new = if field.secret {
                FormField::secret
            } else {
                FormField::text
            };
            new(
                field.label,
                FieldKind::Document(field.name),
                values.get(field.name).unwrap_or(""),
            )
        }));
    }
    f.push(FormField::text(
        "Folder",
        FieldKind::Folder,
        base.folder.as_deref().unwrap_or(""),
    ));
    f.push(
        FormField::text(
            "Notes",
            FieldKind::Notes,
            base.notes.as_deref().unwrap_or(""),
        )
        .multiline(),
    );
    // A yes/no text field: "yes" asks for the master password before the
    // item is used (reprompt).
    f.push(FormField::text(
        "Reprompt",
        FieldKind::Reprompt,
        if base.reprompt { "yes" } else { "no" },
    ));
    f
}

// What a "Reprompt" form field's text means: yes/true/on/1, any case.
fn parse_reprompt(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "y" | "yes" | "true" | "on" | "1"
    )
}

// The `Option<String>` of an identity or SSH key item that a form field of
// `kind` edits, if it is one of theirs.
fn data_slot(
    data: &mut EditableData,
    kind: FieldKind,
) -> Option<&mut Option<String>> {
    match data {
        EditableData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            company,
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
        } => match kind {
            FieldKind::Title => Some(title),
            FieldKind::FirstName => Some(first_name),
            FieldKind::MiddleName => Some(middle_name),
            FieldKind::LastName => Some(last_name),
            FieldKind::Company => Some(company),
            FieldKind::Address1 => Some(address1),
            FieldKind::Address2 => Some(address2),
            FieldKind::Address3 => Some(address3),
            FieldKind::City => Some(city),
            FieldKind::State => Some(state),
            FieldKind::PostalCode => Some(postal_code),
            FieldKind::Country => Some(country),
            FieldKind::Phone => Some(phone),
            FieldKind::Email => Some(email),
            FieldKind::Ssn => Some(ssn),
            FieldKind::License => Some(license_number),
            FieldKind::Passport => Some(passport_number),
            FieldKind::Username => Some(username),
            _ => None,
        },
        EditableData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => match kind {
            FieldKind::SshPrivateKey => Some(private_key),
            FieldKind::SshPublicKey => Some(public_key),
            FieldKind::SshFingerprint => Some(fingerprint),
            _ => None,
        },
        _ => None,
    }
}

fn apply_field(base: &mut EditableCipher, kind: FieldKind, v: String) {
    if let Some(slot) = data_slot(&mut base.data, kind) {
        *slot = non_empty(v);
        return;
    }
    match kind {
        FieldKind::Document(name) => {
            if let EditableData::BankAccount(values)
            | EditableData::DriversLicense(values)
            | EditableData::Passport(values) = &mut base.data
            {
                values.set(name, v);
            }
        }
        FieldKind::Name => base.name = v,
        FieldKind::Folder => base.folder = non_empty(v),
        FieldKind::Notes => base.notes = non_empty(v),
        FieldKind::Reprompt => base.reprompt = parse_reprompt(&v),
        FieldKind::Username => {
            if let EditableData::Login { username, .. } = &mut base.data {
                *username = non_empty(v);
            }
        }
        FieldKind::Password => {
            if let EditableData::Login { password, .. } = &mut base.data {
                *password = non_empty(v);
            }
        }
        FieldKind::Totp => {
            if let EditableData::Login { totp, .. } = &mut base.data {
                *totp = non_empty(v);
            }
        }
        FieldKind::Url => {
            if let EditableData::Login { uris, .. } = &mut base.data {
                if let Some(first) = uris.first_mut() {
                    first.uri = v;
                } else if !v.is_empty() {
                    uris.push(EditableUri {
                        uri: v,
                        match_type: None,
                    });
                }
            }
        }
        FieldKind::Cardholder => {
            if let EditableData::Card {
                cardholder_name, ..
            } = &mut base.data
            {
                *cardholder_name = non_empty(v);
            }
        }
        FieldKind::CardNumber => {
            if let EditableData::Card { number, .. } = &mut base.data {
                *number = non_empty(v);
            }
        }
        FieldKind::Brand => {
            if let EditableData::Card { brand, .. } = &mut base.data {
                *brand = non_empty(v);
            }
        }
        FieldKind::ExpMonth => {
            if let EditableData::Card { exp_month, .. } = &mut base.data {
                *exp_month = non_empty(v);
            }
        }
        FieldKind::ExpYear => {
            if let EditableData::Card { exp_year, .. } = &mut base.data {
                *exp_year = non_empty(v);
            }
        }
        FieldKind::Cvv => {
            if let EditableData::Card { code, .. } = &mut base.data {
                *code = non_empty(v);
            }
        }
        // Identity and SSH key fields: handled by `data_slot` above (and
        // ignored for an item of another type).
        FieldKind::Title
        | FieldKind::FirstName
        | FieldKind::MiddleName
        | FieldKind::LastName
        | FieldKind::Email
        | FieldKind::Phone
        | FieldKind::Address1
        | FieldKind::Address2
        | FieldKind::Address3
        | FieldKind::City
        | FieldKind::State
        | FieldKind::PostalCode
        | FieldKind::Country
        | FieldKind::Ssn
        | FieldKind::License
        | FieldKind::Passport
        | FieldKind::Company
        | FieldKind::SshPrivateKey
        | FieldKind::SshPublicKey
        | FieldKind::SshFingerprint => {}
    }
}

// A password made with the configured generator policy (`rbw gen`'s rules).
fn generated_password(
    policy: &rbw::config::PasswordGenPolicy,
) -> Result<String, rbw::pwgen::GenError> {
    rbw::pwgen::generate_with(&rbw::pwgen::GenFlags::default(), policy)
}

// ---- settings panel -------------------------------------------------------
//
// A general key/value settings editor, currently populated with just the
// password-generation policy (see `rbw::config::PasswordGenPolicy`). Meant
// to grow other config.json knobs later (e.g. the not-yet-implemented
// cross-account credential linking noted in TODO.md) by adding cases to
// `SettingKind`/`build_settings_fields`/`SettingsView::rebuild_policy`
// rather than restructuring the panel.

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingKind {
    Length,
    Uppercase,
    Lowercase,
    Numbers,
    Special,
    MinNumbers,
    MinSpecial,
    AvoidAmbiguous,
    NoSymbols,
    OnlyNumbers,
    Nonconfusables,
    Diceware,
    Words,
    Separator,
    Capitalize,
    IncludeNumber,
}

// A field's current value: free text (with its own cursor) or an on/off
// toggle. `render_settings` (in `ui.rs`) draws these differently and
// `SettingsView::handle_input`/`toggle_focused` route keys to the right one.
pub enum SettingValue {
    Text(Input),
    Toggle(bool),
}

pub struct SettingsField {
    pub label: &'static str,
    kind: SettingKind,
    pub value: SettingValue,
}

// The settings panel: a flat, navigable list of editable fields plus a
// cursor. Opened from `Mode::Normal` via `TuiAction::OpenSettings`; mirrors
// `EditForm`'s focus/submit/cancel shape (see `handle_settings` in `App`).
pub struct SettingsView {
    pub fields: Vec<SettingsField>,
    pub focus: usize,
}

impl SettingsView {
    pub fn new(policy: &rbw::config::PasswordGenPolicy) -> Self {
        Self {
            fields: build_settings_fields(policy),
            focus: 0,
        }
    }

    fn focus_next(&mut self) {
        if !self.fields.is_empty() {
            self.focus = (self.focus + 1) % self.fields.len();
        }
    }

    fn focus_prev(&mut self) {
        if !self.fields.is_empty() {
            self.focus =
                (self.focus + self.fields.len() - 1) % self.fields.len();
        }
    }

    // Space toggles the focused field if it's a `Toggle`; a no-op on a
    // `Text` field (typing a literal space into the length field has no
    // legitimate use, so this can't shadow real input).
    fn toggle_focused(&mut self) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            if let SettingValue::Toggle(b) = &mut field.value {
                *b = !*b;
            }
        }
    }

    fn handle_input(&mut self, key: KeyEvent) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            if let SettingValue::Text(input) = &mut field.value {
                let _consumed = input.handle_key(key);
            }
        }
    }

    // Fold the edited fields back into a policy, validating the free-text
    // length field along the way.
    fn rebuild_policy(
        &self,
    ) -> anyhow::Result<rbw::config::PasswordGenPolicy> {
        let mut policy = rbw::config::PasswordGenPolicy::default();
        // Free-text number: empty means "not set".
        let number =
            |name: &str, input: &Input| -> anyhow::Result<Option<usize>> {
                let v = input.value().trim();
                if v.is_empty() {
                    return Ok(None);
                }
                v.parse().map(Some).map_err(|_| {
                    anyhow::anyhow!("{name} must be a whole number")
                })
            };
        for field in &self.fields {
            match (field.kind, &field.value) {
                (SettingKind::Length, SettingValue::Text(input)) => {
                    policy.length = number("length", input)?;
                }
                (SettingKind::MinNumbers, SettingValue::Text(input)) => {
                    policy.min_numbers = number("minimum numbers", input)?;
                }
                (SettingKind::MinSpecial, SettingValue::Text(input)) => {
                    policy.min_special = number("minimum special", input)?;
                }
                (SettingKind::Words, SettingValue::Text(input)) => {
                    policy.words = number("words", input)?;
                }
                (SettingKind::Separator, SettingValue::Text(input)) => {
                    let v = input.value();
                    policy.separator = (!v.is_empty()).then(|| v.to_string());
                }
                // On is the default, so only an off switch is stored.
                (SettingKind::Uppercase, SettingValue::Toggle(b)) => {
                    policy.uppercase = (!*b).then_some(false);
                }
                (SettingKind::Lowercase, SettingValue::Toggle(b)) => {
                    policy.lowercase = (!*b).then_some(false);
                }
                (SettingKind::Numbers, SettingValue::Toggle(b)) => {
                    policy.numbers = (!*b).then_some(false);
                }
                (SettingKind::Special, SettingValue::Toggle(b)) => {
                    policy.special = (!*b).then_some(false);
                }
                (SettingKind::AvoidAmbiguous, SettingValue::Toggle(b)) => {
                    policy.avoid_ambiguous = *b;
                }
                (SettingKind::Capitalize, SettingValue::Toggle(b)) => {
                    policy.capitalize = *b;
                }
                (SettingKind::IncludeNumber, SettingValue::Toggle(b)) => {
                    policy.include_number = *b;
                }
                (SettingKind::NoSymbols, SettingValue::Toggle(b)) => {
                    policy.no_symbols = *b;
                }
                (SettingKind::OnlyNumbers, SettingValue::Toggle(b)) => {
                    policy.only_numbers = *b;
                }
                (SettingKind::Nonconfusables, SettingValue::Toggle(b)) => {
                    policy.nonconfusables = *b;
                }
                (SettingKind::Diceware, SettingValue::Toggle(b)) => {
                    policy.diceware = *b;
                }
                // Kinds and values always pair up as built by
                // `build_settings_fields`; nothing else to match.
                _ => {}
            }
        }
        // Refuse a policy that could never generate anything (all
        // character sets off, minimums above the length, ...).
        rbw::pwgen::resolve(
            &rbw::pwgen::GenFlags::default(),
            &rbw::pwgen::GenFlags::from(&policy),
        )
        .validate()?;
        Ok(policy)
    }
}

fn build_settings_fields(
    policy: &rbw::config::PasswordGenPolicy,
) -> Vec<SettingsField> {
    let text = |label, kind, value: Option<String>| SettingsField {
        label,
        kind,
        value: SettingValue::Text(Input::new(value.unwrap_or_default())),
    };
    let toggle = |label, kind, on| SettingsField {
        label,
        kind,
        value: SettingValue::Toggle(on),
    };
    vec![
        text(
            "Length",
            SettingKind::Length,
            policy.length.map(|l| l.to_string()),
        ),
        toggle(
            "Uppercase (A-Z)",
            SettingKind::Uppercase,
            policy.uppercase.unwrap_or(true),
        ),
        toggle(
            "Lowercase (a-z)",
            SettingKind::Lowercase,
            policy.lowercase.unwrap_or(true),
        ),
        toggle(
            "Numbers (0-9)",
            SettingKind::Numbers,
            policy.numbers.unwrap_or(true),
        ),
        toggle(
            "Special (!@#$%^&*)",
            SettingKind::Special,
            policy.special.unwrap_or(true),
        ),
        text(
            "Minimum numbers",
            SettingKind::MinNumbers,
            policy.min_numbers.map(|n| n.to_string()),
        ),
        text(
            "Minimum special",
            SettingKind::MinSpecial,
            policy.min_special.map(|n| n.to_string()),
        ),
        toggle(
            "Avoid ambiguous",
            SettingKind::AvoidAmbiguous,
            policy.avoid_ambiguous,
        ),
        toggle("No symbols", SettingKind::NoSymbols, policy.no_symbols),
        toggle(
            "Only numbers",
            SettingKind::OnlyNumbers,
            policy.only_numbers,
        ),
        toggle(
            "Non-confusables",
            SettingKind::Nonconfusables,
            policy.nonconfusables,
        ),
        toggle("Passphrase", SettingKind::Diceware, policy.diceware),
        text(
            "Words",
            SettingKind::Words,
            policy.words.map(|n| n.to_string()),
        ),
        text(
            "Word separator",
            SettingKind::Separator,
            policy.separator.clone(),
        ),
        toggle("Capitalize", SettingKind::Capitalize, policy.capitalize),
        toggle(
            "Include number",
            SettingKind::IncludeNumber,
            policy.include_number,
        ),
    ]
}

// ---- small helpers ------------------------------------------------------

#[allow(clippy::ref_option)]
fn opt(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("")
}

fn non_empty(v: String) -> Option<String> {
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

// `EditableCipher` isn't `Clone` (it lives in `commands`); round-trip through
// its serde representation to get an independent copy for editing.
fn clone_editable(base: &EditableCipher) -> EditableCipher {
    serde_yaml::from_str(&serde_yaml::to_string(base).unwrap_or_default())
        .unwrap_or_else(|_| EditableCipher {
            name: base.name.clone(),
            folder: base.folder.clone(),
            notes: base.notes.clone(),
            data: EditableData::SecureNote,
            fields: Vec::new(),
            reprompt: base.reprompt,
        })
}

// What the detail pane keeps of a decrypted entry: with `--redact`, the
// masked copy, so nothing secret is ever held for display or copying.
fn redact_detail(detail: DecryptedCipher) -> DecryptedCipher {
    if commands::redact_enabled() {
        detail.redacted()
    } else {
        detail
    }
}

fn detail_password(detail: &DecryptedCipher) -> Option<String> {
    match &detail.data {
        DecryptedData::Login { password, .. } => password.clone(),
        DecryptedData::Card { number, .. } => number.clone(),
        _ => detail
            .notes
            .clone()
            .filter(|_| matches!(detail.data, DecryptedData::SecureNote)),
    }
}

fn detail_username(detail: &DecryptedCipher) -> Option<String> {
    match &detail.data {
        DecryptedData::Login { username, .. }
        | DecryptedData::Identity { username, .. } => username.clone(),
        _ => None,
    }
}

fn detail_totp_secret(detail: &DecryptedCipher) -> Option<String> {
    match &detail.data {
        DecryptedData::Login { totp, .. } => totp.clone(),
        _ => None,
    }
}

// One value of an item the copy-field picker offers.
struct CopyTarget {
    // Shown in the picker, e.g. "Card number" or "URI 2".
    name: String,
    value: String,
    // Hidden in the picker (its row shows only the name).
    secret: bool,
    // `value` is a TOTP secret: the current code is what gets copied.
    totp: bool,
}

impl CopyTarget {
    fn new(name: &str, value: &str, secret: bool) -> Self {
        Self {
            name: name.to_string(),
            value: value.to_string(),
            secret,
            totp: false,
        }
    }

    // The picker row: secrets by name only, other values after the name.
    fn label(&self) -> String {
        if self.secret {
            format!("{}  {MASKED}", self.name)
        } else {
            let one_line: String = self
                .value
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(60)
                .collect();
            format!("{}: {one_line}", self.name)
        }
    }
}

fn push_target(
    out: &mut Vec<CopyTarget>,
    name: &str,
    value: Option<&str>,
    secret: bool,
) {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        out.push(CopyTarget::new(name, value, secret));
    }
}

// Everything worth copying out of an item, in display order: its type's own
// fields, every URL, the custom fields and the notes.
fn copy_targets(detail: &DecryptedCipher) -> Vec<CopyTarget> {
    let mut out = Vec::new();
    match &detail.data {
        DecryptedData::Login {
            username,
            password,
            totp,
            uris,
            ..
        } => {
            push_target(&mut out, "Username", username.as_deref(), false);
            push_target(&mut out, "Password", password.as_deref(), true);
            if let Some(secret) = totp.as_deref().filter(|t| !t.is_empty()) {
                out.push(CopyTarget {
                    totp: true,
                    ..CopyTarget::new("TOTP code", secret, true)
                });
            }
            for (i, uri) in uris.iter().flatten().enumerate() {
                if !uri.uri.is_empty() {
                    out.push(CopyTarget::new(
                        &format!("URI {}", i + 1),
                        &uri.uri,
                        false,
                    ));
                }
            }
        }
        DecryptedData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            push_target(
                &mut out,
                "Cardholder",
                cardholder_name.as_deref(),
                false,
            );
            push_target(&mut out, "Card number", number.as_deref(), true);
            push_target(&mut out, "Brand", brand.as_deref(), false);
            if exp_month.is_some() || exp_year.is_some() {
                let m = exp_month.as_deref().unwrap_or("--");
                let y = exp_year.as_deref().unwrap_or("----");
                out.push(CopyTarget::new(
                    "Expiry",
                    &format!("{m}/{y}"),
                    false,
                ));
            }
            push_target(&mut out, "CVV", code.as_deref(), true);
        }
        DecryptedData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            company,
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
        } => {
            let name: Vec<&str> = [title, first_name, middle_name, last_name]
                .into_iter()
                .filter_map(|v| v.as_deref())
                .filter(|v| !v.is_empty())
                .collect();
            if !name.is_empty() {
                out.push(CopyTarget::new("Name", &name.join(" "), false));
            }
            push_target(&mut out, "Company", company.as_deref(), false);
            push_target(&mut out, "Username", username.as_deref(), false);
            push_target(&mut out, "Email", email.as_deref(), false);
            push_target(&mut out, "Phone", phone.as_deref(), false);
            push_target(&mut out, "Address 1", address1.as_deref(), false);
            push_target(&mut out, "Address 2", address2.as_deref(), false);
            push_target(&mut out, "Address 3", address3.as_deref(), false);
            push_target(&mut out, "City", city.as_deref(), false);
            push_target(&mut out, "State", state.as_deref(), false);
            push_target(&mut out, "ZIP", postal_code.as_deref(), false);
            push_target(&mut out, "Country", country.as_deref(), false);
            push_target(&mut out, "SSN", ssn.as_deref(), true);
            push_target(
                &mut out,
                "License number",
                license_number.as_deref(),
                true,
            );
            push_target(
                &mut out,
                "Passport number",
                passport_number.as_deref(),
                true,
            );
        }
        DecryptedData::BankAccount(_)
        | DecryptedData::DriversLicense(_)
        | DecryptedData::Passport(_) => {
            if let Some((kind, values)) = detail.data.document() {
                for (field, value) in values.fields(kind) {
                    push_target(
                        &mut out,
                        field.label,
                        Some(value),
                        field.secret,
                    );
                }
            }
        }
        DecryptedData::SecureNote | DecryptedData::Unknown { .. } => {}
        DecryptedData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => {
            push_target(
                &mut out,
                "Private key",
                private_key.as_deref(),
                true,
            );
            push_target(&mut out, "Public key", public_key.as_deref(), false);
            push_target(
                &mut out,
                "Fingerprint",
                fingerprint.as_deref(),
                false,
            );
        }
    }
    for field in &detail.fields {
        let hidden = matches!(field.ty, Some(rbw::api::FieldType::Hidden));
        let name = field
            .name
            .as_deref()
            .filter(|n| !n.is_empty())
            .unwrap_or("(unnamed)");
        push_target(
            &mut out,
            &format!("Field {name}"),
            field.value.as_deref(),
            hidden,
        );
    }
    push_target(&mut out, "Notes", detail.notes.as_deref(), true);
    out
}

// One row of the password history picker: when it was replaced, and the
// password itself only if secrets are revealed.
fn history_label(
    entry: &commands::DecryptedHistoryEntry,
    reveal: bool,
) -> String {
    let when: String = entry
        .last_used_date
        .chars()
        .take(19)
        .map(|c| if c == 'T' { ' ' } else { c })
        .collect();
    if reveal {
        format!("{when}  {}", entry.password)
    } else {
        format!("{when}  {MASKED}")
    }
}

#[cfg(test)]
mod test {
    use super::{
        AccountsView, Action, App, ArchivedFilter, AttachmentItem,
        AttachmentView, Keymap, Mode, PickerKind, Prompt, SettingValue,
        TrashFilter,
    };
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn app() -> App {
        App::with_keymap(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db: rbw::db::Db::new(),
                    search: Vec::new(),
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            Keymap::resolve(&std::collections::HashMap::new()),
            ArchivedFilter::Hide,
            TrashFilter::Hide,
            None,
        )
    }

    // Like `app()`, but with `force_quit` bound -- for the one test that
    // needs it configured, since it has no default chord.
    fn app_with_force_quit_bound() -> App {
        let mut overrides = std::collections::HashMap::new();
        overrides.insert("forceQuit".to_string(), vec!["alt-Q".to_string()]);
        App::with_keymap(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db: rbw::db::Db::new(),
                    search: Vec::new(),
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            Keymap::resolve(&overrides),
            ArchivedFilter::Hide,
            TrashFilter::Hide,
            None,
        )
    }

    // Like `app()`, but with `n` selectable entries and focus already handed
    // to the list, for tests that need something to focus/scroll onto. The
    // entries never actually decrypt (no agent in a unit test), but
    // `ensure_detail` still indexes into `db.entries` before finding that
    // out, so a same-length placeholder `Entry` per search result is needed
    // to avoid an out-of-bounds panic.
    fn app_with_entries(n: usize) -> App {
        let mut search = Vec::new();
        let mut entries = Vec::new();
        for i in 0..n {
            let id = format!("entry-{i}");
            search.push(crate::commands::DecryptedSearchCipher::test_entry(
                &id,
            ));
            entries.push(rbw::db::Entry {
                id: id.clone(),
                org_id: None,
                folder: None,
                folder_id: None,
                name: id,
                data: rbw::db::EntryData::Login {
                    username: None,
                    password: None,
                    totp: None,
                    uris: vec![],
                    fido2_credentials: vec![],
                    extras: rbw::db::LoginExtras::default(),
                },
                fields: vec![],
                notes: None,
                history: vec![],
                key: None,
                master_password_reprompt: rbw::api::CipherRepromptType::None,
                archived_date: None,
                favorite: false,
                archived: false,
                deleted: false,
                collection_ids: vec![],
                attachments: vec![],
                revision_date: None,
                blob: None,
            });
        }
        let mut db = rbw::db::Db::new();
        db.entries = entries;
        let mut a = App::with_keymap(
            crate::commands::TuiOpen {
                vaults: vec![crate::commands::TuiVault {
                    account: "default".to_string(),
                    db,
                    search,
                }],
                locked: Vec::new(),
                multi: false,
            },
            None,
            Keymap::resolve(&std::collections::HashMap::new()),
            ArchivedFilter::Hide,
            TrashFilter::Hide,
            None,
        );
        a.mode = Mode::Normal;
        a
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    // Search is the default focus and bare characters filter immediately.
    #[test]
    fn starts_in_search_and_types_to_filter() {
        let mut a = app();
        assert!(matches!(a.mode, Mode::Search));
        a.handle_key(key(KeyCode::Char('g')));
        a.handle_key(key(KeyCode::Char('h')));
        assert_eq!(a.filter.value(), "gh");
        assert!(matches!(a.mode, Mode::Search));
    }

    // Ctrl-E must reach the external editor whether the search bar or the list
    // holds focus.
    #[test]
    fn ctrl_e_opens_editor_from_any_focus() {
        let mut a = app();
        assert!(matches!(a.handle_key(ctrl('e')), Action::OpenEditor));
        a.handle_key(key(KeyCode::Tab)); // hand off to the list
        assert!(matches!(a.mode, Mode::Normal));
        assert!(matches!(a.handle_key(ctrl('e')), Action::OpenEditor));
    }

    // Tab drops into the list for single-key actions; `/` returns to the filter.
    #[test]
    fn tab_and_slash_toggle_focus() {
        let mut a = app();
        a.handle_key(key(KeyCode::Tab));
        assert!(matches!(a.mode, Mode::Normal));
        a.handle_key(key(KeyCode::Char('/')));
        assert!(matches!(a.mode, Mode::Search));
    }

    // The first Esc clears a non-empty filter; a second one quits.
    #[test]
    fn esc_clears_filter_then_quits() {
        let mut a = app();
        a.handle_key(key(KeyCode::Char('x')));
        assert_eq!(a.filter.value(), "x");
        assert!(matches!(a.handle_key(key(KeyCode::Esc)), Action::None));
        assert_eq!(a.filter.value(), "");
        assert!(matches!(a.handle_key(key(KeyCode::Esc)), Action::Quit));
    }

    // Right arrow focuses the detail pane; Left returns focus to the list.
    #[test]
    fn right_and_left_arrows_toggle_detail_focus() {
        let mut a = app_with_entries(2);
        assert!(!a.detail_focused);
        a.handle_key(key(KeyCode::Right));
        assert!(a.detail_focused);
        a.handle_key(key(KeyCode::Left));
        assert!(!a.detail_focused);
    }

    // Right arrow is a no-op with nothing in the list to show.
    #[test]
    fn right_arrow_is_a_noop_on_an_empty_list() {
        let mut a = app_with_entries(0);
        a.handle_key(key(KeyCode::Right));
        assert!(!a.detail_focused);
    }

    // Esc on a focused detail pane backs out to the list instead of quitting;
    // a second Esc then quits as usual.
    #[test]
    fn esc_backs_out_of_detail_focus_before_quitting() {
        let mut a = app_with_entries(2);
        a.handle_key(key(KeyCode::Right));
        assert!(a.detail_focused);
        assert!(matches!(a.handle_key(key(KeyCode::Esc)), Action::None));
        assert!(!a.detail_focused);
        assert!(matches!(a.handle_key(key(KeyCode::Esc)), Action::Quit));
    }

    // Up/Down move the list selection normally, but scroll the detail pane
    // instead once it's focused.
    #[test]
    fn up_down_scroll_detail_instead_of_moving_selection_when_focused() {
        let mut a = app_with_entries(3);
        a.detail_max_scroll.set(5);
        a.handle_key(key(KeyCode::Down));
        assert_eq!(a.selected, 1);
        assert_eq!(a.detail_scroll, 0);

        a.handle_key(key(KeyCode::Right));
        a.handle_key(key(KeyCode::Down));
        assert_eq!(a.selected, 1, "selection shouldn't move while focused");
        assert_eq!(a.detail_scroll, 1);

        a.handle_key(key(KeyCode::Up));
        assert_eq!(a.detail_scroll, 0);
    }

    // A preview that already fits the pane (`detail_max_scroll` still at its
    // default 0) doesn't accumulate scroll either direction.
    #[test]
    fn detail_scroll_is_a_noop_when_nothing_overflows_the_pane() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Right));
        a.handle_key(key(KeyCode::Down));
        assert_eq!(a.detail_scroll, 0);
    }

    // Detail scroll never exceeds what the renderer last reported as
    // scrollable, so repeated Down presses can't rack up a backlog that
    // later Up presses have to silently eat through.
    #[test]
    fn detail_scroll_is_clamped_to_the_rendered_max() {
        let mut a = app_with_entries(1);
        a.detail_max_scroll.set(2);
        a.handle_key(key(KeyCode::Right));
        for _ in 0..10 {
            a.handle_key(key(KeyCode::Down));
        }
        assert_eq!(a.detail_scroll, 2);
    }

    // Mouse: clicking into a pane focuses it, same as the arrow keys.
    #[test]
    fn mouse_focus_matches_arrow_key_focus() {
        let mut a = app_with_entries(2);
        a.focus_detail();
        assert!(a.detail_focused);
        a.focus_list();
        assert!(!a.detail_focused);
    }

    #[test]
    fn mouse_scroll_over_detail_only_affects_detail_scroll() {
        let mut a = app_with_entries(2);
        a.detail_max_scroll.set(5);
        a.mouse_scroll_detail(1);
        assert_eq!(a.detail_scroll, 1);
        assert_eq!(a.selected, 0);
    }

    // Clicking/scrolling the detail pane also works while still searching
    // (Mode::Search), not just once Tab/Esc has left the filter box for
    // Mode::Normal -- the TUI opens straight into Search, so gating the
    // mouse to Normal only meant neither did anything until the user first
    // left the filter box. Alt-j/k already scrolls the detail pane during
    // search (via `handle_shared`), so the wheel shouldn't be more
    // restrictive than the keyboard equivalent.
    #[test]
    fn mouse_focus_and_scroll_detail_work_while_still_searching() {
        let mut a = app_with_entries(2);
        a.mode = Mode::Search;
        a.detail_max_scroll.set(5);

        a.focus_detail();
        assert!(a.detail_focused);

        a.mouse_scroll_detail(1);
        assert_eq!(a.detail_scroll, 1);

        a.focus_list();
        assert!(!a.detail_focused);
    }

    // `S` opens the settings panel from Normal mode; Esc backs out without
    // touching anything (mirrors the Accounts/Prompt panels' cancel path).
    #[test]
    fn s_opens_settings_and_esc_closes_it() {
        let mut a = app_with_entries(1);
        assert!(matches!(a.mode, Mode::Normal));
        a.handle_key(key(KeyCode::Char('S')));
        assert!(matches!(a.mode, Mode::Settings(_)));
        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Ctrl+C dismisses the settings panel exactly like Esc -- raw mode means
    // it never becomes a real SIGINT, so every modal overlay must treat it
    // as an explicit "close" key instead of leaving it a silent no-op.
    #[test]
    fn s_opens_settings_and_ctrl_c_closes_it() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('S')));
        assert!(matches!(a.mode, Mode::Settings(_)));
        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Same regression, for the add/edit entry form.
    #[test]
    fn edit_form_ctrl_c_cancels() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a'))); // start_add -> type picker
        assert!(matches!(a.mode, Mode::Picker(_)));
        a.handle_key(key(KeyCode::Enter)); // Login is the default
        assert!(matches!(a.mode, Mode::Edit(_)));
        // Untouched, so there is nothing to confirm.
        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Tab moves focus to the next field, and Space toggles a focused boolean
    // field in place -- doesn't touch the (unfocused) length field.
    #[test]
    fn settings_tab_and_space_toggle_a_boolean_field() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('S')));

        let Mode::Settings(view) = &a.mode else {
            panic!("expected settings mode");
        };
        assert!(matches!(view.fields[1].value, SettingValue::Toggle(true)));

        a.handle_key(key(KeyCode::Tab)); // Length -> Uppercase
        a.handle_key(key(KeyCode::Char(' '))); // toggle it off

        let Mode::Settings(view) = &a.mode else {
            panic!("expected settings mode");
        };
        assert!(matches!(view.fields[1].value, SettingValue::Toggle(false)));
        // Toggling only affects the focused field.
        let SettingValue::Text(length) = &view.fields[0].value else {
            panic!("expected the length field to stay text");
        };
        assert_eq!(length.value(), "");
    }

    // Typed digits land in the (initially focused) length field.
    #[test]
    fn settings_length_field_accepts_typed_digits() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('S')));
        a.handle_key(key(KeyCode::Char('3')));
        a.handle_key(key(KeyCode::Char('2')));

        let Mode::Settings(view) = &a.mode else {
            panic!("expected settings mode");
        };
        let SettingValue::Text(length) = &view.fields[0].value else {
            panic!("expected the length field to be text");
        };
        assert_eq!(length.value(), "32");
    }

    // What Enter would persist: edits to the length field and a toggle both
    // fold into the rebuilt policy correctly. Stops short of actually
    // exercising `commands::tui_save_password_gen_policy` (which Enter also
    // triggers), since that writes the real config.json -- same reason
    // `tui_account_add`/`tui_set_primary` aren't exercised end-to-end here
    // either.
    #[test]
    fn settings_rebuild_policy_reflects_edits() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('S')));
        a.handle_key(key(KeyCode::Char('2')));
        a.handle_key(key(KeyCode::Char('4')));
        a.handle_key(key(KeyCode::Tab)); // Length -> Uppercase
        a.handle_key(key(KeyCode::Char(' '))); // toggle it off

        let Mode::Settings(view) = &a.mode else {
            panic!("expected settings mode");
        };
        let policy = view.rebuild_policy().unwrap();
        assert_eq!(policy.length, Some(24));
        assert_eq!(policy.uppercase, Some(false));
        // Switches left on are not stored.
        assert_eq!(policy.lowercase, None);
        assert!(!policy.no_symbols);
        assert!(!policy.only_numbers);
        assert!(!policy.nonconfusables);
        assert!(!policy.diceware);
    }

    // A policy that could never generate a password is refused when saving.
    #[test]
    fn settings_rebuild_policy_rejects_impossible_policies() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('S')));
        for _ in 0..4 {
            a.handle_key(key(KeyCode::Tab));
            a.handle_key(key(KeyCode::Char(' '))); // all four sets off
        }
        let Mode::Settings(view) = &a.mode else {
            panic!("expected settings mode");
        };
        let err = view.rebuild_policy().unwrap_err().to_string();
        assert!(err.contains("no character set"), "{err}");
    }

    // A non-numeric length is rejected rather than silently discarded, so a
    // typo can't quietly wipe out the configured length.
    #[test]
    fn settings_rebuild_policy_rejects_non_numeric_length() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('S')));
        a.handle_key(key(KeyCode::Char('x')));

        let Mode::Settings(view) = &a.mode else {
            panic!("expected settings mode");
        };
        assert!(view.rebuild_policy().is_err());
    }

    // ---- agent lock detection --------------------------------------------

    // The transition triggered when a lock is detected: cached detail and
    // the reveal flag are dropped (nothing secret stays on screen), and the
    // modal takes over. This is the directly-testable half of lock
    // detection; `poll_agent_lock` itself needs a real agent round trip and
    // isn't exercised here (see its doc comment).
    #[test]
    fn detecting_a_lock_clears_secrets_and_shows_the_prompt() {
        let mut a = app_with_entries(1);
        a.detail_cache.insert(
            (0, "entry-0".to_string()),
            crate::commands::DecryptedCipher {
                id: "entry-0".to_string(),
                folder: None,
                name: "entry-0".to_string(),
                data: crate::commands::DecryptedData::Login {
                    username: None,
                    password: Some("hunter2".to_string()),
                    totp: None,
                    uris: None,
                    fido2_credentials: Vec::new(),
                },
                fields: Vec::new(),
                notes: None,
                history: Vec::new(),
                attachments: Vec::new(),
                attachment_metadata: crate::commands::AttachmentMetadata {
                    attachment_count: 0,
                },
                archived: false,
                deleted: false,
                account: None,
                revision_date: None,
                reprompt: false,
            },
        );
        a.reveal = true;

        a.handle_agent_locked("default".to_string());

        assert!(a.detail_cache.is_empty());
        assert!(!a.reveal);
        assert!(
            matches!(&a.mode, Mode::LockedPrompt(name) if name == "default")
        );
        // The search index (names/usernames, not secrets) is deliberately
        // left alone so the list stays populated while the modal is up.
        assert_eq!(a.search.len(), 1);
    }

    // Enter/y/Y accepts and bounces to the event loop (pinentry needs the
    // real terminal), same as `AccountUnlock` in the accounts panel.
    #[test]
    fn locked_prompt_accept_keys_request_unlock() {
        let mut a = app_with_entries(1);
        a.handle_agent_locked("default".to_string());

        for k in [
            key(KeyCode::Enter),
            key(KeyCode::Char('y')),
            key(KeyCode::Char('Y')),
        ] {
            a.mode = Mode::LockedPrompt("default".to_string());
            match a.handle_key(k) {
                Action::UnlockAccount(name) => assert_eq!(name, "default"),
                _ => panic!("expected Action::UnlockAccount"),
            }
        }
    }

    // Any other key (Esc/n/anything) dismisses back to Normal, mirroring
    // `ConfirmDelete`'s y/n convention; the periodic poll re-triggers the
    // prompt on its next tick as long as the agent is still locked, so this
    // isn't a way to silently keep working half-locked.
    #[test]
    fn locked_prompt_other_keys_dismiss_to_normal() {
        let mut a = app_with_entries(1);
        a.handle_agent_locked("default".to_string());
        assert!(matches!(a.handle_key(key(KeyCode::Esc)), Action::None));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // q/Q is the one dismiss key that doesn't just back out to Normal --
    // there's nothing useful to do while locked, so it exits the app
    // outright instead of making the user quit again from Normal.
    #[test]
    fn locked_prompt_q_quits() {
        let mut a = app_with_entries(1);
        for k in [KeyCode::Char('q'), KeyCode::Char('Q')] {
            a.mode = Mode::LockedPrompt("default".to_string());
            assert!(matches!(a.handle_key(key(k)), Action::Quit));
        }
    }

    #[test]
    fn lock_key_requests_a_screen_lock() {
        let mut a = app_with_entries(1);
        assert!(matches!(
            a.handle_key(key(KeyCode::Char('l'))),
            Action::LockScreen
        ));
    }

    #[test]
    fn screen_lock_is_blocking_until_unlock_or_quit() {
        let mut a = app_with_entries(1);
        a.reveal = true;
        a.show_screen_locked("default".to_string());
        assert!(!a.reveal);
        assert!(matches!(
            a.mode,
            Mode::ScreenLocked(ref name) if name == "default"
        ));

        assert!(matches!(
            a.handle_key(key(KeyCode::Char('n'))),
            Action::None
        ));
        assert!(matches!(a.mode, Mode::ScreenLocked(_)));

        assert!(matches!(
            a.handle_key(key(KeyCode::Enter)),
            Action::UnlockAccount(name) if name == "default"
        ));
        a.mode = Mode::ScreenLocked("default".to_string());
        assert!(matches!(
            a.handle_key(key(KeyCode::Char('q'))),
            Action::Quit
        ));
    }

    // Same accept/dismiss keybinds as the lock-detection modal, but reached
    // via a failed sync rather than `poll_agent_lock`.
    #[test]
    fn session_expired_prompt_accept_keys_request_unlock() {
        let mut a = app_with_entries(1);
        a.show_session_expired("default".to_string());

        for k in [
            key(KeyCode::Enter),
            key(KeyCode::Char('y')),
            key(KeyCode::Char('Y')),
        ] {
            a.mode = Mode::SessionExpiredPrompt("default".to_string());
            match a.handle_key(k) {
                Action::UnlockAccount(name) => assert_eq!(name, "default"),
                _ => panic!("expected Action::UnlockAccount"),
            }
        }
    }

    #[test]
    fn session_expired_prompt_other_keys_dismiss_to_normal() {
        let mut a = app_with_entries(1);
        a.show_session_expired("default".to_string());
        assert!(matches!(a.handle_key(key(KeyCode::Esc)), Action::None));
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn session_expired_prompt_q_quits() {
        let mut a = app_with_entries(1);
        for k in [KeyCode::Char('q'), KeyCode::Char('Q')] {
            a.mode = Mode::SessionExpiredPrompt("default".to_string());
            assert!(matches!(a.handle_key(key(k)), Action::Quit));
        }
    }

    #[test]
    fn is_session_expired_error_matches_only_that_error() {
        assert!(App::is_session_expired_error(&anyhow::anyhow!(
            rbw::error::Error::SessionExpired
        )));
        assert!(!App::is_session_expired_error(&anyhow::anyhow!(
            "some other failure"
        )));
    }

    // A poll that hasn't reached `LOCK_CHECK_INTERVAL` yet is a pure no-op —
    // in particular it never reaches the IPC call, so this is safe to assert
    // deterministically without a running agent.
    #[test]
    fn poll_agent_lock_is_throttled() {
        let mut a = app_with_entries(1);
        // `with_keymap` just set `last_lock_check` to "now".
        a.poll_agent_lock();
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Once the modal is already up, further polls leave it alone (no need to
    // re-detect a lock we're already surfacing) instead of re-running the
    // check.
    #[test]
    fn poll_agent_lock_skips_while_prompt_already_showing() {
        let mut a = app_with_entries(1);
        a.mode = Mode::LockedPrompt("default".to_string());
        a.last_lock_check = std::time::Instant::now()
            .checked_sub(super::LOCK_CHECK_INTERVAL * 2)
            .unwrap();
        a.poll_agent_lock();
        assert!(
            matches!(&a.mode, Mode::LockedPrompt(name) if name == "default")
        );
    }

    // Builds an `App` already sitting on `Mode::Accounts` with the
    // highlighted "work" account plus one other ("personal", needed as a
    // pickable candidate by the credential_source account-picker tests),
    // bypassing `open_accounts`/`commands::tui_accounts` (which would hit
    // the real config file) since only the accounts-panel keybinding logic
    // is under test here, not the account listing itself.
    fn app_on_accounts_panel(
        credential_source: Option<(String, Option<String>)>,
    ) -> App {
        let mut a = app();
        a.mode = Mode::Accounts(AccountsView {
            accounts: vec![
                crate::commands::TuiAccount {
                    name: "work".to_string(),
                    email: None,
                    server: "bitwarden.com".to_string(),
                    unlocked: false,
                    primary: false,
                    credential_source,
                },
                crate::commands::TuiAccount {
                    name: "personal".to_string(),
                    email: None,
                    server: "bitwarden.com".to_string(),
                    unlocked: false,
                    primary: true,
                    credential_source: None,
                },
            ],
            selected: 0,
        });
        a
    }

    // `s` (sync) on a locked account now requests the event loop's
    // unlock+sync path instead of just refusing with a "locked" status.
    #[test]
    fn accounts_s_on_a_locked_account_requests_unlock_and_sync() {
        let mut a = app_on_accounts_panel(None);
        assert!(matches!(
            a.handle_key(key(KeyCode::Char('s'))),
            Action::UnlockAndSyncAccount(name) if name == "work"
        ));
    }

    #[test]
    fn accounts_s_on_a_linked_locked_account_uses_auto_unlock_path() {
        let mut a = app_on_accounts_panel(Some((
            "personal".to_string(),
            Some("vault".to_string()),
        )));
        assert!(matches!(
            a.handle_key(key(KeyCode::Char('s'))),
            Action::AutoUnlockAndSyncAccount(name) if name == "work"
        ));
    }

    // Regression test: `q`/arrow-down must resolve to `AccountClose`/
    // `AccountMoveDown`, not silently no-op by resolving to the global
    // `Quit`/`MoveDown` (which `handle_accounts` has no arm for) -- see
    // `action_in_scopes_to_the_given_actions_not_the_global_default` in
    // `keymap.rs` for the underlying bug this exercises end to end.
    #[test]
    fn accounts_q_and_down_arrow_are_not_swallowed_by_global_defaults() {
        let mut a = app();
        a.mode = Mode::Accounts(AccountsView {
            accounts: vec![
                crate::commands::TuiAccount {
                    name: "first".to_string(),
                    email: None,
                    server: "bitwarden.com".to_string(),
                    unlocked: false,
                    primary: true,
                    credential_source: None,
                },
                crate::commands::TuiAccount {
                    name: "second".to_string(),
                    email: None,
                    server: "bitwarden.com".to_string(),
                    unlocked: false,
                    primary: false,
                    credential_source: None,
                },
            ],
            selected: 0,
        });

        a.handle_key(key(KeyCode::Down));
        let Mode::Accounts(view) = &a.mode else {
            panic!("expected still Mode::Accounts after moving down");
        };
        assert_eq!(view.selected, 1);

        a.handle_key(key(KeyCode::Char('q')));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Ctrl+C closes the accounts panel too, same as `q`/Esc -- it's not
    // bound to `AccountClose` (or any account action) by default, so
    // without `handle_accounts` special-casing it explicitly it would
    // otherwise be a silent no-op (there's no global `Quit` for it to
    // accidentally resolve to here, unlike the `q`/arrow-key regression
    // above -- this is a distinct gap, not the same bug).
    #[test]
    fn accounts_ctrl_c_closes_panel() {
        let mut a = app();
        a.mode = Mode::Accounts(AccountsView {
            accounts: vec![crate::commands::TuiAccount {
                name: "first".to_string(),
                email: None,
                server: "bitwarden.com".to_string(),
                unlocked: false,
                primary: true,
                credential_source: None,
            }],
            selected: 0,
        });
        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Same regression as `accounts_q_and_down_arrow_are_not_swallowed_by_global_defaults`,
    // for the attachments panel: `AttachmentClose`/`AttachmentMoveDown`
    // share default chords with `Quit`/`MoveDown` too.
    #[test]
    fn attachments_q_and_down_arrow_are_not_swallowed_by_global_defaults() {
        let mut a = app();
        a.mode = Mode::Attachments(AttachmentView {
            items: vec![
                AttachmentItem {
                    id: "1".to_string(),
                    name: "first".to_string(),
                    size: None,
                },
                AttachmentItem {
                    id: "2".to_string(),
                    name: "second".to_string(),
                    size: None,
                },
            ],
            selected: 0,
            pending_delete: false,
        });

        a.handle_key(key(KeyCode::Down));
        let Mode::Attachments(view) = &a.mode else {
            panic!("expected still Mode::Attachments after moving down");
        };
        assert_eq!(view.selected, 1);

        a.handle_key(key(KeyCode::Char('q')));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Ctrl+C closes the attachments panel too, same as `q`/Esc.
    #[test]
    fn attachments_ctrl_c_closes_panel() {
        let mut a = app();
        a.mode = Mode::Attachments(AttachmentView {
            items: vec![AttachmentItem {
                id: "1".to_string(),
                name: "first".to_string(),
                size: None,
            }],
            selected: 0,
            pending_delete: false,
        });
        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // `l` on a highlighted account opens the account picker (step 1 of
    // linking `credential_source`), prefilled with its current source
    // account (if any) so re-confirming it is a no-op edit, and listing
    // every *other* configured account as a candidate.
    #[test]
    fn accounts_l_opens_account_picker_prefilled_with_current_source() {
        let mut a = app_on_accounts_panel(Some((
            "personal".to_string(),
            Some("Work master password".to_string()),
        )));
        a.handle_key(key(KeyCode::Char('l')));

        let Mode::Picker(picker) = &a.mode else {
            panic!("expected Mode::Picker after 'l'");
        };
        assert!(matches!(
            &picker.kind,
            PickerKind::CredentialSourceAccount { name } if name == "work"
        ));
        assert_eq!(picker.filter.value(), "personal");
        assert_eq!(
            picker.rows().map(|(_, s)| s).collect::<Vec<_>>(),
            vec!["personal"]
        );
    }

    // Confirming the account picker advances to the item picker, scoped to
    // the chosen account and prefilled with the current item (if any).
    // Neither account has a loaded vault in this fixture, so the item list
    // is empty and the filter doubles as free-text entry -- confirming it
    // directly (without picking anything from a list) must still call
    // through to `tui_account_set_credential_source`, which fails here
    // (no real config file) but that's fine: only the transition and status
    // side effect are under test, not the config write.
    #[test]
    fn accounts_l_then_enter_advances_to_item_picker() {
        let mut a = app_on_accounts_panel(Some((
            "personal".to_string(),
            Some("Work master password".to_string()),
        )));
        a.handle_key(key(KeyCode::Char('l')));
        a.handle_key(key(KeyCode::Enter));

        let Mode::Picker(picker) = &a.mode else {
            panic!(
                "expected still Mode::Picker after confirming the account"
            );
        };
        assert!(matches!(
            &picker.kind,
            PickerKind::CredentialSourceItem { name, source_account }
                if name == "work" && source_account == "personal"
        ));
        // No vault loaded for "personal" in this fixture, so only the
        // synthetic auto-discovery choice is listed.
        assert_eq!(
            picker.rows().map(|(_, s)| s).collect::<Vec<_>>(),
            vec![super::CREDENTIAL_SOURCE_AUTO_ITEM]
        );
    }

    // Ctrl+C cancels the credential_source picker (either step) same as Esc.
    #[test]
    fn picker_ctrl_c_cancels() {
        let mut a = app_on_accounts_panel(None);
        a.handle_key(key(KeyCode::Char('l')));
        assert!(matches!(a.mode, Mode::Picker(_)));
        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // Ctrl+C cancels the add-account prompt too.
    #[test]
    fn add_account_prompt_ctrl_c_cancels() {
        let mut a = app_on_accounts_panel(None);
        a.handle_key(key(KeyCode::Char('a')));
        assert!(matches!(a.mode, Mode::Prompt(_)));
        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::Normal));
    }

    // A configured `force_quit` chord exits the whole TUI immediately even
    // from inside a dialog -- unlike every other close/cancel key, which
    // only backs out of the current overlay (see the various `_ctrl_c_`
    // tests above). Checked here from `Mode::Prompt`, but the check lives
    // in `handle_key` before any mode dispatch, so it applies uniformly.
    #[test]
    fn force_quit_exits_immediately_even_from_a_dialog() {
        let mut a = app_with_force_quit_bound();
        a.mode = Mode::Prompt(Prompt::add_account());
        let alt_shift_q = KeyEvent::new(
            KeyCode::Char('Q'),
            KeyModifiers::ALT | KeyModifiers::SHIFT,
        );
        assert!(matches!(a.handle_key(alt_shift_q), Action::Quit));
    }

    // Unconfigured (no default chord), the same keypress does nothing
    // dialog-specific -- it's not secretly bound to anything else either.
    #[test]
    fn force_quit_is_a_noop_when_unconfigured() {
        let mut a = app();
        a.mode = Mode::Prompt(Prompt::add_account());
        let alt_shift_q = KeyEvent::new(
            KeyCode::Char('Q'),
            KeyModifiers::ALT | KeyModifiers::SHIFT,
        );
        assert!(matches!(a.handle_key(alt_shift_q), Action::None));
        assert!(matches!(a.mode, Mode::Prompt(_)));
    }

    // `l` with no existing `credential_source` opens the same picker with a
    // blank filter (nothing prefilled).
    #[test]
    fn accounts_l_with_no_credential_source_opens_blank_picker() {
        let mut a = app_on_accounts_panel(None);
        a.handle_key(key(KeyCode::Char('l')));

        let Mode::Picker(picker) = &a.mode else {
            panic!("expected Mode::Picker after 'l'");
        };
        assert_eq!(picker.filter.value(), "");
    }

    // `L` (shift-l) with no `credential_source` to clear is a no-op that
    // just surfaces a status message -- it must not open the confirm dialog
    // (there'd be nothing to confirm).
    #[test]
    fn accounts_shift_l_with_no_credential_source_is_a_noop_with_status() {
        let mut a = app_on_accounts_panel(None);
        a.handle_key(key(KeyCode::Char('L')));

        assert!(matches!(a.mode, Mode::Accounts(_)));
        assert!(a.status.is_some());
    }

    // `L` with a `credential_source` set opens the clear-confirm dialog,
    // carrying the account name along (the dialog replaces `Mode::Accounts`
    // and its cursor/list while it's up).
    #[test]
    fn accounts_shift_l_with_credential_source_opens_confirm() {
        let mut a = app_on_accounts_panel(Some((
            "personal".to_string(),
            Some("item".to_string()),
        )));
        a.handle_key(key(KeyCode::Char('L')));

        assert!(matches!(
            &a.mode,
            Mode::ConfirmClearCredentialSource(name) if name == "work"
        ));
    }

    // Mouse: clicking a row in the list pane jumps selection straight to it.
    #[test]
    fn mouse_select_list_jumps_to_the_clicked_row() {
        let mut a = app_with_entries(3);
        a.mouse_select_list(2);
        assert_eq!(a.selected, 2);
        a.mouse_select_list(0);
        assert_eq!(a.selected, 0);
    }

    #[test]
    fn mouse_select_list_clamps_to_the_last_item() {
        let mut a = app_with_entries(3);
        a.mouse_select_list(99);
        assert_eq!(a.selected, 2);
    }

    // ---- fixtures for the tests below -----------------------------------

    fn login_detail(
        name: &str,
        uris: &[&str],
    ) -> crate::commands::DecryptedCipher {
        detail_with(
            name,
            crate::commands::DecryptedData::Login {
                username: Some("alice".to_string()),
                password: Some("hunter2".to_string()),
                totp: Some("JBSWY3DPEHPK3PXP".to_string()),
                uris: Some(
                    uris.iter()
                        .map(|u| crate::commands::DecryptedUri {
                            uri: (*u).to_string(),
                            match_type: None,
                        })
                        .collect(),
                ),
                fido2_credentials: Vec::new(),
            },
        )
    }

    fn detail_with(
        name: &str,
        data: crate::commands::DecryptedData,
    ) -> crate::commands::DecryptedCipher {
        crate::commands::DecryptedCipher {
            id: "entry-0".to_string(),
            folder: None,
            name: name.to_string(),
            data,
            fields: vec![crate::commands::DecryptedField {
                name: Some("pin".to_string()),
                value: Some("1234".to_string()),
                ty: Some(rbw::api::FieldType::Hidden),
                linked_id: None,
            }],
            notes: Some("a note".to_string()),
            history: vec![crate::commands::DecryptedHistoryEntry {
                last_used_date: "2024-05-06T07:08:09.123Z".to_string(),
                password: "old-pass".to_string(),
            }],
            attachments: Vec::new(),
            attachment_metadata: crate::commands::AttachmentMetadata {
                attachment_count: 0,
            },
            archived: false,
            deleted: false,
            account: None,
            revision_date: None,
            reprompt: false,
        }
    }

    fn app_with_detail(detail: crate::commands::DecryptedCipher) -> App {
        let mut a = app_with_entries(1);
        a.detail_cache.insert((0, "entry-0".to_string()), detail);
        a
    }

    fn type_text(a: &mut App, text: &str) {
        for c in text.chars() {
            a.handle_key(key(KeyCode::Char(c)));
        }
    }

    // ---- add forms for every item type ---------------------------------

    #[test]
    fn add_offers_every_item_type_and_each_form_round_trips() {
        use super::{EditableData, NewItemKind};
        for (i, kind) in NewItemKind::ALL.into_iter().enumerate() {
            let mut a = app_with_entries(1);
            a.handle_key(key(KeyCode::Char('a')));
            for _ in 0..i {
                a.handle_key(key(KeyCode::Down));
            }
            a.handle_key(key(KeyCode::Enter));
            let Mode::Edit(form) = &mut a.mode else {
                panic!("{kind:?}: expected the add form");
            };
            assert!(form.title.contains(kind.label()));
            let edited = form.rebuild_editable();
            let same_type = matches!(
                (kind, &edited.data),
                (NewItemKind::Login, EditableData::Login { .. })
                    | (NewItemKind::Card, EditableData::Card { .. })
                    | (NewItemKind::Identity, EditableData::Identity { .. })
                    | (NewItemKind::SecureNote, EditableData::SecureNote)
                    | (NewItemKind::SshKey, EditableData::SshKey { .. })
                    | (
                        NewItemKind::BankAccount,
                        EditableData::BankAccount(_)
                    )
                    | (
                        NewItemKind::DriversLicense,
                        EditableData::DriversLicense(_)
                    )
                    | (NewItemKind::Passport, EditableData::Passport(_))
            );
            assert!(same_type, "{kind:?}: wrong item type");
        }
    }

    #[test]
    fn identity_and_ssh_forms_write_their_fields_back() {
        use super::{EditForm, EditableData, FieldKind, NewItemKind};
        let mut form = EditForm::new(
            "t".to_string(),
            None,
            0,
            NewItemKind::Identity.blank(),
        );
        for (kind, value) in [
            (FieldKind::Name, "Home"),
            (FieldKind::Address2, "Floor 2"),
            (FieldKind::Address3, "Door 3"),
            (FieldKind::Ssn, "123-45"),
            (FieldKind::Username, "bob"),
        ] {
            let field =
                form.fields.iter_mut().find(|f| f.kind == kind).unwrap();
            field.input.set_value(value);
        }
        let edited = form.rebuild_editable();
        assert_eq!(edited.name, "Home");
        let EditableData::Identity {
            address2,
            address3,
            ssn,
            username,
            ..
        } = edited.data
        else {
            panic!("identity expected");
        };
        assert_eq!(address2.as_deref(), Some("Floor 2"));
        assert_eq!(address3.as_deref(), Some("Door 3"));
        assert_eq!(ssn.as_deref(), Some("123-45"));
        assert_eq!(username.as_deref(), Some("bob"));

        let mut form = EditForm::new(
            "t".to_string(),
            None,
            0,
            NewItemKind::SshKey.blank(),
        );
        let field = form
            .fields
            .iter_mut()
            .find(|f| f.kind == FieldKind::SshPrivateKey)
            .unwrap();
        assert!(field.secret && field.multiline);
        field.input.set_value("-----BEGIN-----\nabc\n-----END-----");
        let edited = form.rebuild_editable();
        let EditableData::SshKey { private_key, .. } = edited.data else {
            panic!("ssh key expected");
        };
        assert_eq!(
            private_key.as_deref(),
            Some("-----BEGIN-----\nabc\n-----END-----")
        );
    }

    #[test]
    fn notes_with_line_breaks_are_editable_and_survive() {
        use super::{EditForm, FieldKind, NewItemKind};
        let mut base = NewItemKind::SecureNote.blank();
        base.notes = Some("one\ntwo".to_string());
        let form =
            EditForm::new("t".to_string(), Some("id".to_string()), 0, base);
        let notes = form
            .fields
            .iter()
            .find(|f| f.kind == FieldKind::Notes)
            .unwrap();
        assert_eq!(notes.input.value(), "one\ntwo");
        assert_eq!(
            form.rebuild_editable().notes.as_deref(),
            Some("one\ntwo")
        );
        assert!(!form.is_dirty());
    }

    #[test]
    fn alt_enter_adds_a_line_break_only_in_multiline_fields() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Down)); // Secure note
        a.handle_key(key(KeyCode::Enter));
        // Fields: Name, Folder, Notes.
        type_text(&mut a, "n");
        a.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT));
        a.handle_key(key(KeyCode::Tab));
        a.handle_key(key(KeyCode::Tab));
        type_text(&mut a, "x");
        a.handle_key(ctrl('j'));
        type_text(&mut a, "y");
        let Mode::Edit(form) = &a.mode else {
            panic!("expected the form");
        };
        assert_eq!(form.fields[0].input.value(), "n");
        assert_eq!(form.fields[2].input.value(), "x\ny");
    }

    // ---- unsaved changes ------------------------------------------------

    #[test]
    fn esc_on_a_changed_form_asks_before_discarding() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Enter));
        type_text(&mut a, "work");

        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(a.mode, Mode::ConfirmDiscard(_)));
        // Anything but `y` goes back to the form, edits intact.
        a.handle_key(key(KeyCode::Enter));
        let Mode::Edit(form) = &a.mode else {
            panic!("expected the form again");
        };
        assert_eq!(form.fields[0].input.value(), "work");

        a.handle_key(ctrl('c'));
        assert!(matches!(a.mode, Mode::ConfirmDiscard(_)));
        a.handle_key(key(KeyCode::Char('y')));
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn locking_keeps_non_secret_edits_and_drops_secrets() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Enter));
        type_text(&mut a, "work"); // Name
        a.handle_key(key(KeyCode::Tab));
        type_text(&mut a, "bob"); // Username
        a.handle_key(key(KeyCode::Tab));
        type_text(&mut a, "s3cret"); // Password

        a.handle_agent_locked("default".to_string());
        assert!(matches!(&a.mode, Mode::LockedPrompt(_)));
        let parked = a.parked_form.as_ref().expect("form was parked");
        assert!(parked.secret_edits_lost);
        assert!(parked.values.iter().all(|(_, v)| v != "s3cret"));
        assert!(parked.values.iter().any(|(_, v)| v == "work"));

        // After the unlock the form is back, minus its secret.
        a.mode = Mode::Normal;
        a.restore_parked_form();
        let Mode::Edit(form) = &a.mode else {
            panic!("form restored");
        };
        assert_eq!(form.fields[0].input.value(), "work");
        assert_eq!(form.fields[1].input.value(), "bob");
        assert_eq!(form.fields[2].input.value(), "");
        assert!(form.is_dirty());
        assert!(a.status.as_ref().is_some_and(|s| s.text.contains("secret")));
    }

    #[test]
    fn screen_lock_parks_the_form_too_and_an_untouched_one_is_dropped() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Enter));
        a.show_screen_locked("default".to_string());
        assert!(a.parked_form.is_none());
        assert!(matches!(&a.mode, Mode::ScreenLocked(_)));

        a.mode = Mode::Normal;
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Enter));
        type_text(&mut a, "x");
        a.show_screen_locked("default".to_string());
        assert!(a.parked_form.is_some());
    }

    // ---- delete / restore / trash ----------------------------------------

    #[test]
    fn delete_needs_an_explicit_y_not_enter() {
        let mut a = app_with_entries(1);
        a.mode = Mode::ConfirmDelete;
        a.handle_key(key(KeyCode::Enter));
        assert!(matches!(a.mode, Mode::Normal));
        assert!(a.status.is_none(), "Enter must not have deleted anything");

        a.mode = Mode::ConfirmDelete;
        a.handle_key(key(KeyCode::Char('n')));
        assert!(matches!(a.mode, Mode::Normal));
        assert!(a.status.is_none());

        // `y` goes ahead (and fails here for lack of a server).
        a.mode = Mode::ConfirmDelete;
        a.handle_key(key(KeyCode::Char('y')));
        assert!(matches!(a.mode, Mode::Normal));
        assert!(a.status.is_some());
    }

    #[test]
    fn trash_filter_cycles_and_restore_refuses_a_live_item() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('T')));
        assert_eq!(a.trash_filter, TrashFilter::Only);
        a.handle_key(key(KeyCode::Char('T')));
        assert_eq!(a.trash_filter, TrashFilter::Include);
        a.handle_key(key(KeyCode::Char('T')));
        assert_eq!(a.trash_filter, TrashFilter::Hide);

        a.handle_key(key(KeyCode::Char('R')));
        assert!(a
            .status
            .as_ref()
            .is_some_and(|s| s.text.contains("trashed")));
    }

    // ---- selection / scrolling ---------------------------------------------

    #[test]
    fn losing_the_selected_entry_resets_the_detail_scroll() {
        let mut a = app_with_entries(3);
        a.select(1);
        a.detail_scroll = 7;
        a.restore_selection(Some((0, "entry-1".to_string())));
        assert_eq!(a.detail_scroll, 7);
        a.restore_selection(Some((0, "entry-gone".to_string())));
        assert_eq!(a.detail_scroll, 0);
        a.detail_scroll = 3;
        a.restore_selection(None);
        assert_eq!(a.detail_scroll, 0);
    }

    #[test]
    fn help_scrolls_and_any_other_key_closes_it() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('?')));
        assert!(matches!(a.mode, Mode::Help));
        a.help_max_scroll.set(5);
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Char('j')));
        assert_eq!(a.help_scroll, 2);
        a.handle_key(key(KeyCode::PageDown));
        assert_eq!(a.help_scroll, 5);
        a.handle_key(key(KeyCode::Up));
        assert_eq!(a.help_scroll, 4);
        a.handle_key(key(KeyCode::Home));
        assert_eq!(a.help_scroll, 0);
        a.handle_key(key(KeyCode::End));
        assert_eq!(a.help_scroll, 5);
        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(a.mode, Mode::Normal));
        assert_eq!(a.help_scroll, 0);
    }

    // ---- agent lock polling / cache expiry -----------------------------------

    #[test]
    fn every_account_is_polled_current_first() {
        let vault = |name: &str| crate::commands::TuiVault {
            account: name.to_string(),
            db: rbw::db::Db::new(),
            search: Vec::new(),
        };
        let mut a = App::with_keymap(
            crate::commands::TuiOpen {
                vaults: vec![vault("one"), vault("two"), vault("three")],
                locked: Vec::new(),
                multi: true,
            },
            None,
            Keymap::resolve(&std::collections::HashMap::new()),
            ArchivedFilter::Hide,
            TrashFilter::Hide,
            None,
        );
        assert_eq!(a.accounts_to_poll(), ["one", "two", "three"]);
        // One already known to be locked is left out.
        a.locked.push("two".to_string());
        assert_eq!(a.accounts_to_poll(), ["one", "three"]);
    }

    #[test]
    fn idle_details_expire_and_recent_ones_stay() {
        let mut a = app_with_entries(1);
        let key = (0, "entry-0".to_string());
        a.detail_cache
            .insert(key.clone(), login_detail("n", &["https://a.example"]));
        let now = std::time::Instant::now();
        a.detail_stamp.insert(key.clone(), now);

        a.expire_detail_cache_at(now, std::time::Duration::from_secs(300));
        assert!(a.detail_cache.contains_key(&key));

        a.expire_detail_cache_at(
            now + std::time::Duration::from_secs(301),
            std::time::Duration::from_secs(300),
        );
        assert!(a.detail_cache.is_empty());
        assert!(a.detail_stamp.is_empty());
    }

    #[test]
    fn an_expired_detail_is_decrypted_again_on_the_next_key() {
        let mut a = app_with_detail(login_detail("n", &[]));
        let now = std::time::Instant::now();
        a.detail_stamp.insert((0, "entry-0".to_string()), now);
        a.expire_detail_cache_at(now, std::time::Duration::ZERO);
        assert!(a.current_detail().is_none());
        // No agent here, so decrypting fails; the point is that a key press
        // tries (and reports it).
        a.handle_key(key(KeyCode::Char('j')));
        assert!(a.status.is_some());
    }

    // ---- copy-field picker / URLs / history ----------------------------------

    #[test]
    fn copy_targets_cover_every_value_of_each_item_type() {
        use super::copy_targets;
        use crate::commands::DecryptedData;
        let login = copy_targets(&login_detail(
            "n",
            &["https://a.example", "", "https://b.example"],
        ));
        let names: Vec<&str> =
            login.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Username",
                "Password",
                "TOTP code",
                "URI 1",
                "URI 3",
                "Field pin",
                "Notes"
            ]
        );
        assert!(login.iter().find(|t| t.name == "TOTP code").unwrap().totp);
        assert!(login.iter().find(|t| t.name == "Password").unwrap().secret);
        assert!(!login.iter().find(|t| t.name == "URI 3").unwrap().secret);

        let card = copy_targets(&detail_with(
            "c",
            DecryptedData::Card {
                cardholder_name: Some("A B".to_string()),
                number: Some("4111".to_string()),
                brand: None,
                exp_month: Some("04".to_string()),
                exp_year: Some("2030".to_string()),
                code: Some("123".to_string()),
            },
        ));
        let by_name = |n: &str| card.iter().find(|t| t.name == n);
        assert_eq!(by_name("Card number").unwrap().value, "4111");
        assert!(by_name("Card number").unwrap().secret);
        assert_eq!(by_name("CVV").unwrap().value, "123");
        assert_eq!(by_name("Expiry").unwrap().value, "04/2030");
        assert!(by_name("Brand").is_none());

        let ssh = copy_targets(&detail_with(
            "k",
            DecryptedData::SshKey {
                public_key: Some("ssh-ed25519 AAA".to_string()),
                fingerprint: Some("SHA256:xyz".to_string()),
                private_key: Some("PRIVATE".to_string()),
            },
        ));
        let names: Vec<&str> = ssh.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(&names[..3], ["Private key", "Public key", "Fingerprint"]);
    }

    #[test]
    fn picker_rows_never_show_a_secret_value() {
        use super::copy_targets;
        let rows: Vec<String> = copy_targets(&login_detail("n", &[]))
            .iter()
            .map(super::CopyTarget::label)
            .collect();
        let all = rows.join("\n");
        assert!(!all.contains("hunter2"));
        assert!(!all.contains("JBSWY3DPEHPK3PXP"));
        assert!(!all.contains("1234"));
        assert!(all.contains("Username: alice"));
    }

    #[test]
    fn c_opens_the_copy_picker_and_esc_closes_it() {
        let mut a = app_with_detail(login_detail("n", &[]));
        a.handle_key(key(KeyCode::Char('c')));
        let Mode::Picker(view) = &a.mode else {
            panic!("expected the copy picker");
        };
        assert!(view.rows().count() > 3);
        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn several_urls_open_a_picker_and_one_does_not() {
        let mut a = app_with_detail(login_detail(
            "n",
            &["https://a.example", "https://b.example"],
        ));
        assert_eq!(a.current_uris().len(), 2);
        a.handle_key(key(KeyCode::Char('o')));
        let Mode::Picker(view) = &a.mode else {
            panic!("expected the URL picker");
        };
        assert_eq!(view.rows().count(), 2);

        // No URL at all: just a message.
        let mut a = app_with_detail(login_detail("n", &[]));
        a.handle_key(key(KeyCode::Char('o')));
        assert!(matches!(a.mode, Mode::Normal));
        assert!(a.status.is_some());
    }

    #[test]
    fn history_rows_hide_the_password_unless_revealed() {
        use super::history_label;
        let entry = crate::commands::DecryptedHistoryEntry {
            last_used_date: "2024-05-06T07:08:09.123Z".to_string(),
            password: "old-pass".to_string(),
        };
        let hidden = history_label(&entry, false);
        assert!(hidden.starts_with("2024-05-06 07:08:09"));
        assert!(!hidden.contains("old-pass"));
        assert!(history_label(&entry, true).contains("old-pass"));

        let mut a = app_with_detail(login_detail("n", &[]));
        a.handle_key(key(KeyCode::Char('H')));
        assert!(matches!(a.mode, Mode::Picker(_)));
    }

    #[test]
    fn m_opens_the_folder_picker() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('m')));
        assert!(matches!(a.mode, Mode::Picker(_)));
    }

    // ---- password generation ---------------------------------------------------

    #[test]
    fn generated_passwords_follow_the_configured_policy() {
        use super::generated_password;
        let policy = rbw::config::PasswordGenPolicy {
            length: Some(31),
            only_numbers: true,
            ..rbw::config::PasswordGenPolicy::default()
        };
        let password = generated_password(&policy).unwrap();
        assert_eq!(password.len(), 31);
        assert!(password.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(
            generated_password(&rbw::config::PasswordGenPolicy {
                length: Some(12),
                ..rbw::config::PasswordGenPolicy::default()
            })
            .unwrap()
            .len(),
            12
        );
    }

    #[test]
    fn ctrl_g_only_fills_the_password_field() {
        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Enter));
        // On Name: refused.
        a.handle_key(ctrl('g'));
        let Mode::Edit(form) = &a.mode else {
            panic!("form");
        };
        assert!(form.fields[0].input.is_empty());
        // On Password: filled.
        a.handle_key(key(KeyCode::Tab));
        a.handle_key(key(KeyCode::Tab));
        a.handle_key(ctrl('g'));
        let Mode::Edit(form) = &a.mode else {
            panic!("form");
        };
        assert!(!form.fields[2].input.is_empty());
    }

    // ---- paste ----------------------------------------------------------------------

    #[test]
    fn paste_never_presses_enter_and_keeps_line_breaks_only_where_allowed() {
        let mut a = app();
        assert!(matches!(a.mode, Mode::Search));
        a.handle_paste("foo\nbar");
        assert_eq!(a.filter.value(), "foo bar");

        let mut a = app_with_entries(1);
        a.handle_key(key(KeyCode::Char('a')));
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Enter)); // Secure note: Name, Folder, Notes
        a.handle_paste("one\ntwo");
        a.handle_key(key(KeyCode::Tab));
        a.handle_key(key(KeyCode::Tab));
        a.handle_paste("l1\r\nl2");
        let Mode::Edit(form) = &a.mode else {
            panic!("form");
        };
        assert_eq!(form.fields[0].input.value(), "one two");
        assert_eq!(form.fields[2].input.value(), "l1\nl2");
    }
}
