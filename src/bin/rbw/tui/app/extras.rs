// Collections, passkeys and Sends in the TUI.
//
// Each reuses what the CLI already does instead of reimplementing it: the
// collection picker sends the request of `rbw collection-assign`
// (`commands::tui_set_collections`), a passkey is deleted by saving the item
// without it through the same path as every other edit
// (`commands::tui_save_edit`), and Sends go through `crate::sends`, the
// module behind `rbw send`.
//
// A child module of `app` so it can reach `App`'s private state.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::{
    commands, expand_tilde, is_ctrl_c, App, DecryptedData, EditableCipher,
    EditableData, Input, Level, Mode, PickerKind, PickerView, Prompt,
    PromptField, PromptKind, TuiAction,
};

use crate::sends::{SendInfo, SendType};

// ---- item settings ---------------------------------------------------------

// One of rbw's settings of the item (`O`), as it is set now: `Some(on)` or
// `None` (no field).
pub struct ItemSettingRow {
    pub setting: &'static crate::item_settings::Setting,
    pub value: Option<bool>,
}

impl ItemSettingRow {
    pub fn line(&self) -> String {
        let mark = match (self.value, self.setting.tri_state) {
            (Some(true), _) => "[x]",
            (Some(false), true) => "[-]",
            _ => "[ ]",
        };
        let state = match (self.value, self.setting.tri_state) {
            (Some(true), true) => " (always)",
            (Some(false), true) => " (never)",
            (None, true) => " (default)",
            _ => "",
        };
        format!("{mark} {}{state}", self.setting.label)
    }
}

// One of rbw's fields that a reference may give (`<field>.ref`), with the
// reference it has now and why that gives nothing, if it does not.
pub struct ReferenceRow {
    pub base: &'static str,
    pub reference: Option<String>,
    pub problem: Option<String>,
}

impl ReferenceRow {
    fn short(&self) -> &'static str {
        self.base
            .strip_prefix(rbw::item_fields::PREFIX)
            .unwrap_or(self.base)
    }

    pub fn label(&self) -> &'static str {
        rbw::item_fields::reference_label(self.short())
    }

    pub fn line(&self) -> String {
        let reference = self.reference.as_deref().unwrap_or("(no reference)");
        let problem = self
            .problem
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        format!("→  {}: {reference}{problem}", self.label())
    }
}

pub struct ItemSettingsView {
    pub items: Vec<ItemSettingRow>,
    pub references: Vec<ReferenceRow>,
    pub selected: usize,
}

impl ItemSettingsView {
    pub fn len(&self) -> usize {
        self.items.len() + self.references.len()
    }
}

// The next value of a setting: on and off, or on, off and none for a
// tri-state one.
fn next_setting_value(tri_state: bool, value: Option<bool>) -> Option<bool> {
    match (tri_state, value) {
        (true, Some(true)) => Some(false),
        (_, None) | (false, Some(false)) => Some(true),
        _ => None,
    }
}

// ---- collections -----------------------------------------------------------

impl App {
    // `C`: a multi-select picker with the collections of the selected
    // organization item's organization, its current ones ticked.
    pub(super) fn start_collections(&mut self) {
        if self.reject_if_read_only() {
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
                "collections aren't supported for --from-file vaults",
            );
            return;
        }
        let Some(org_id) = entry.org_id.clone() else {
            self.set_status(
                Level::Info,
                "not an organization item: it has no collections",
            );
            return;
        };
        if let Err(e) = self.activate_current() {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        let collections =
            commands::tui_org_collections(&self.vaults[owner].db, &org_id);
        if collections.is_empty() {
            self.set_status(
                Level::Info,
                "this organization has no collections",
            );
            return;
        }
        let checked = collections
            .iter()
            .map(|(id, _)| entry.collection_ids.contains(id))
            .collect();
        let (ids, names): (Vec<String>, Vec<String>) =
            collections.into_iter().unzip();
        self.mode = Mode::Picker(PickerView::multi(
            "Collections".to_string(),
            "type to filter · ↑/↓ move · ⇥ tick/untick · ⏎ save · esc cancel",
            names,
            checked,
            PickerKind::Collections {
                owner,
                id: entry.id,
                ids,
            },
        ));
    }

    // Save the ticked collections of item `id` in vault `owner`.
    pub(super) fn set_item_collections(
        &mut self,
        owner: usize,
        id: &str,
        chosen: &[String],
    ) {
        self.mode = Mode::Normal;
        if chosen.is_empty() {
            self.set_status(
                Level::Warn,
                "tick at least one collection (an item needs one)",
            );
            return;
        }
        let Some(entry) = self.vaults[owner]
            .db
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
        else {
            self.set_status(Level::Error, "item no longer exists");
            return;
        };
        if same_set(&entry.collection_ids, chosen) {
            self.set_status(Level::Info, "collections unchanged");
            return;
        }
        if let Err(e) = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        )) {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        match commands::tui_set_collections(
            &mut self.vaults[owner].db,
            &entry,
            chosen,
        ) {
            Ok(()) => {
                self.reload_vault(owner);
                self.set_status(
                    Level::Success,
                    format!("item is now in {} collection(s)", chosen.len()),
                );
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }
}

// ---- collections of a new item ---------------------------------------------

impl App {
    // `^O` in a new item's form: a multi-select picker with every
    // collection of the account it is created in, the chosen ones ticked.
    // The form waits behind the picker and comes back when it closes.
    pub(super) fn start_new_item_collections(&mut self) {
        let Mode::Edit(form) = &self.mode else {
            return;
        };
        if !form.is_new() {
            self.set_status(
                Level::Info,
                "an existing item changes collections with C",
            );
            return;
        }
        let owner = form.owner;
        if self.vaults[owner].decrypted.is_some() {
            self.set_status(
                Level::Warn,
                "collections aren't supported for --from-file vaults",
            );
            return;
        }
        if let Err(e) = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        )) {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        let collections =
            commands::tui_all_collections(&self.vaults[owner].db);
        if collections.is_empty() {
            self.set_status(
                Level::Info,
                "this account has no organization collections",
            );
            return;
        }
        let Mode::Edit(form) =
            std::mem::replace(&mut self.mode, Mode::Normal)
        else {
            return;
        };
        let checked = collections
            .iter()
            .map(|(id, _)| form.collections.iter().any(|(c, _)| c == id))
            .collect();
        self.form_behind_picker = Some(Box::new(form));
        let (ids, labels): (Vec<String>, Vec<String>) =
            collections.into_iter().unzip();
        self.mode = Mode::Picker(PickerView::multi(
            "Create in collections".to_string(),
            "type to filter · ↑/↓ move · ⇥ tick/untick · ⏎ done (none: personal vault) · esc back",
            labels.clone(),
            checked,
            PickerKind::NewItemCollections { ids, labels },
        ));
    }

    // The collections ticked in the picker `start_new_item_collections`
    // opened, back into its form. They must all be of one organization.
    pub(super) fn set_new_item_collections(
        &mut self,
        chosen: Vec<(String, String)>,
    ) {
        let Some(mut form) = self.form_behind_picker.take() else {
            self.mode = Mode::Normal;
            return;
        };
        let ids: Vec<String> =
            chosen.iter().map(|(id, _)| id.clone()).collect();
        match commands::collections_org(&self.vaults[form.owner].db, &ids) {
            Ok(_) => {
                form.collections = chosen;
                let status = if form.collections.is_empty() {
                    "the item goes to the personal vault".to_string()
                } else {
                    format!(
                        "the item is created in {}",
                        form.collections
                            .iter()
                            .map(|(_, label)| label.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                self.mode = Mode::Edit(*form);
                self.set_status(Level::Info, status);
            }
            Err(e) => {
                self.mode = Mode::Edit(*form);
                self.set_status(Level::Warn, format!("{e:#}"));
            }
        }
    }

    // A picker closed without a choice: the form behind it, if any, is
    // back on screen unchanged.
    pub(super) fn return_to_form_behind_picker(&mut self) {
        if let Some(form) = self.form_behind_picker.take() {
            self.mode = Mode::Edit(*form);
        }
    }
}

fn same_set(a: &[String], b: &[String]) -> bool {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    a == b
}

// ---- passkeys --------------------------------------------------------------

// One passkey of the selected login, as listed. Never carries key material.
pub struct PasskeyRow {
    pub credential_id: Option<String>,
    pub rp: String,
    pub user: String,
    pub created: String,
    pub counter: String,
}

impl PasskeyRow {
    fn from_credential(c: &commands::DecryptedFido2Credential) -> Self {
        let rp = c
            .rp_id
            .as_deref()
            .or(c.rp_name.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or("(unknown site)");
        let user = c
            .user_name
            .as_deref()
            .or(c.user_display_name.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or("(no user)");
        // `2026-07-18T10:00:00.000Z` -> `2026-07-18`
        let created = c
            .creation_date
            .as_deref()
            .and_then(|d| d.split('T').next())
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        Self {
            credential_id: c.credential_id.clone(),
            rp: rp.to_string(),
            user: user.to_string(),
            created: created.to_string(),
            counter: c.counter.clone().unwrap_or_else(|| "0".to_string()),
        }
    }

    // One row of the list, fitted to `width` columns: the relying party and
    // user get what the date and counter leave.
    pub fn line(&self, width: usize) -> String {
        let tail = format!("  {}  #{}", self.created, self.counter);
        let head = format!("{} ({})", self.rp, self.user);
        if width <= tail.chars().count() + 8 {
            return fit(&head, width);
        }
        let room = width - tail.chars().count();
        format!("{:<room$}{tail}", fit(&head, room))
    }
}

pub struct PasskeyView {
    pub items: Vec<PasskeyRow>,
    pub selected: usize,
    // `d` was pressed: waiting for the explicit `y`.
    pub confirm: bool,
}

// Shorten `s` to at most `width` characters, ending in `…` when cut.
fn fit(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        return s.to_string();
    }
    let keep = width.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    if width > 0 {
        out.push('…');
    }
    out
}

// Take passkey `index` out of an editable login, if it is the one with
// `credential_id` (the list may be stale).
fn remove_passkey(
    base: &mut EditableCipher,
    index: usize,
    credential_id: Option<&str>,
) -> Option<commands::EditableFido2Credential> {
    let EditableData::Login {
        fido2_credentials, ..
    } = &mut base.data
    else {
        return None;
    };
    if fido2_credentials.get(index)?.credential_id.as_deref() != credential_id
    {
        return None;
    }
    Some(fido2_credentials.remove(index))
}

impl App {
    // `O`: rbw's settings of the selected item, those that apply to its
    // type and that `features` leaves on.
    pub(super) fn open_item_settings(&mut self) {
        self.ensure_detail();
        let Some(detail) = self.current_detail() else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        let features = crate::item_settings::features();
        let ssh_key = matches!(detail.data, DecryptedData::SshKey { .. });
        let items: Vec<ItemSettingRow> = crate::item_settings::SETTINGS
            .iter()
            .filter(|setting| {
                crate::item_settings::honoured(&features, setting.field)
                    && (setting.field
                        != crate::item_settings::SSH_AGENT_PRESENT
                        || ssh_key)
            })
            .map(|setting| {
                let value = detail
                    .fields
                    .iter()
                    .find(|field| {
                        field.name.as_deref().map(str::trim)
                            == Some(setting.field)
                    })
                    .and_then(|field| {
                        let value = field.value.as_deref().unwrap_or("");
                        if setting.tri_state {
                            rbw::config::SshAgentConfig::present_value(value)
                        } else {
                            (value.trim() == "true").then_some(true)
                        }
                    });
                ItemSettingRow { setting, value }
            })
            .collect();
        // The fields a reference may give, for this item's type.
        let switches = rbw::item_fields::Switches::from_features(&features);
        let item = crate::item_settings::item_type(&detail.data);
        let data = crate::item_settings::item_data(
            &detail.fields,
            &detail.data,
            &features,
        );
        let references: Vec<ReferenceRow> = if switches.refs() {
            rbw::item_fields::REFERABLE
                .iter()
                .filter(|(_, kind, _)| {
                    kind.applies_to(item) && switches.ours(*kind)
                })
                .map(|(base, _, _)| {
                    let short = base
                        .strip_prefix(rbw::item_fields::PREFIX)
                        .unwrap_or(base);
                    let current = data.references.get(short);
                    ReferenceRow {
                        base,
                        reference: current.map(|r| r.reference.clone()),
                        problem: current.and_then(|r| r.error.clone()),
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        if items.is_empty() && references.is_empty() {
            self.set_status(
                Level::Info,
                "no settings for this item (or switched off in features)",
            );
            return;
        }
        self.mode = Mode::ItemSettings(ItemSettingsView {
            items,
            references,
            selected: 0,
        });
    }

    // Space on a reference row: a prompt for the reference.
    fn edit_field_reference(&mut self) {
        let picked = match &self.mode {
            Mode::ItemSettings(v) => v
                .selected
                .checked_sub(v.items.len())
                .and_then(|i| v.references.get(i))
                .map(|row| {
                    (
                        v.selected,
                        row.base,
                        row.label(),
                        row.reference.clone().unwrap_or_default(),
                    )
                }),
            _ => None,
        };
        let Some((selected, base, label, current)) = picked else {
            return;
        };
        let (Some(owner), Some(entry)) =
            (self.current_owner(), self.current_entry())
        else {
            self.set_status(Level::Warn, "nothing selected");
            return;
        };
        self.mode = Mode::Prompt(Prompt {
            title: format!("{label} by reference"),
            hint: "#FIELD · ITEM_ID#FIELD · ITEM_ID · empty removes · ⏎ save · esc back",
            fields: vec![field("Reference", &current, false)],
            focus: 0,
            kind: PromptKind::FieldReference {
                owner,
                id: entry.id,
                base,
                selected,
            },
        });
    }

    // Saves a reference from its prompt, then goes back to the settings.
    pub(super) fn submit_field_reference(
        &mut self,
        owner: usize,
        id: &str,
        base: &'static str,
        selected: usize,
        value: &str,
    ) {
        let reference = if value.trim().is_empty() {
            None
        } else if let Some(reference) =
            rbw::item_fields::Reference::parse(value)
        {
            Some(reference)
        } else {
            self.set_status(
                Level::Warn,
                "not a reference: #FIELD, ITEM_ID#FIELD or ITEM_ID",
            );
            return;
        };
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
        self.ensure_detail();
        let Some(detail) =
            self.detail_cache.get(&(owner, id.to_string())).cloned()
        else {
            self.set_status(Level::Error, "could not decrypt item");
            return;
        };
        let mut editable = commands::decrypted_to_editable(&detail);
        let mut edit = crate::item_settings::DataEdit::new(&mut editable);
        if let Err(e) = edit.set_reference(base, reference.as_ref()) {
            self.set_status(Level::Error, format!("{e:#}"));
            return;
        }
        edit.finish();
        match self.persist_editable(owner, &entry, &editable) {
            Ok(()) => {
                self.reopen_item_settings(selected);
                self.set_status(Level::Success, "saved the reference");
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // The settings popup again, at `selected`.
    pub(super) fn reopen_item_settings(&mut self, selected: usize) {
        self.mode = Mode::Normal;
        self.open_item_settings();
        if let Mode::ItemSettings(v) = &mut self.mode {
            v.selected = selected.min(v.len().saturating_sub(1));
        }
    }

    pub(super) fn handle_item_settings(&mut self, key: KeyEvent) {
        let action = if is_ctrl_c(key) {
            Some(TuiAction::PasskeyClose)
        } else {
            self.keymap.action_in(key, true, TuiAction::ITEM_SETTING)
        };
        match action {
            Some(TuiAction::PasskeyClose) => self.mode = Mode::Normal,
            Some(TuiAction::PasskeyMoveDown | TuiAction::PasskeyMoveUp) => {
                let delta = if action == Some(TuiAction::PasskeyMoveDown) {
                    1
                } else {
                    -1
                };
                if let Mode::ItemSettings(v) = &mut self.mode {
                    v.selected = step(v.selected, v.len(), delta);
                }
            }
            Some(TuiAction::ItemSettingToggle) => {
                if self.reject_if_read_only()
                    || self.refuse_if_redacted("changing an item's settings")
                {
                    return;
                }
                let on_reference = matches!(
                    &self.mode,
                    Mode::ItemSettings(v) if v.selected >= v.items.len()
                );
                if on_reference {
                    self.edit_field_reference();
                } else {
                    self.toggle_item_setting();
                }
            }
            _ => {}
        }
    }

    // Switch the highlighted setting and save the item.
    fn toggle_item_setting(&mut self) {
        let picked = match &self.mode {
            Mode::ItemSettings(v) => v.items.get(v.selected).map(|row| {
                (
                    v.selected,
                    row.setting,
                    next_setting_value(row.setting.tri_state, row.value),
                )
            }),
            _ => None,
        };
        let Some((index, setting, value)) = picked else {
            return;
        };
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
        let mut base = commands::decrypted_to_editable(&detail);
        commands::with_settings(&mut base, &[(setting.field, value)]);
        match self.persist_editable(owner, &entry, &base) {
            Ok(()) => {
                if let Mode::ItemSettings(v) = &mut self.mode {
                    if let Some(row) = v.items.get_mut(index) {
                        row.value = value;
                    }
                }
                self.set_status(
                    Level::Success,
                    format!("saved: {}", setting.label),
                );
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // `P`: the selected login's passkeys.
    pub(super) fn open_passkeys(&mut self) {
        self.ensure_detail();
        let items: Result<Vec<PasskeyRow>, &str> = self
            .current_detail()
            .map_or(Err("nothing selected"), |d| match &d.data {
                DecryptedData::Login {
                    fido2_credentials, ..
                } => Ok(fido2_credentials
                    .iter()
                    .map(PasskeyRow::from_credential)
                    .collect()),
                _ => Err("only a login has passkeys"),
            });
        match items {
            Err(msg) => self.set_status(Level::Warn, msg),
            Ok(items) if items.is_empty() => {
                self.set_status(Level::Info, "this login has no passkeys");
            }
            Ok(items) => {
                self.mode = Mode::Passkeys(PasskeyView {
                    items,
                    selected: 0,
                    confirm: false,
                });
            }
        }
    }

    pub(super) fn handle_passkeys(&mut self, key: KeyEvent) {
        // Armed by `d`: only an explicit `y` deletes, anything else backs out.
        if matches!(&self.mode, Mode::Passkeys(v) if v.confirm) {
            let yes = matches!(key.code, KeyCode::Char('y' | 'Y'))
                && !key.modifiers.contains(KeyModifiers::CONTROL);
            if let Mode::Passkeys(v) = &mut self.mode {
                v.confirm = false;
            }
            if yes {
                self.delete_selected_passkey();
            }
            return;
        }
        let action = if is_ctrl_c(key) {
            Some(TuiAction::PasskeyClose)
        } else {
            self.keymap.action_in(key, true, TuiAction::PASSKEY)
        };
        match action {
            Some(TuiAction::PasskeyClose) => self.mode = Mode::Normal,
            Some(TuiAction::PasskeyMoveDown) => self.passkey_move(1),
            Some(TuiAction::PasskeyMoveUp) => self.passkey_move(-1),
            Some(TuiAction::PasskeyDelete) => {
                if self.reject_if_read_only()
                    || self.refuse_if_redacted("deleting a passkey")
                {
                    return;
                }
                if let Mode::Passkeys(v) = &mut self.mode {
                    v.confirm = !v.items.is_empty();
                }
            }
            _ => {}
        }
    }

    fn passkey_move(&mut self, delta: isize) {
        if let Mode::Passkeys(v) = &mut self.mode {
            v.selected = step(v.selected, v.items.len(), delta);
        }
    }

    // Save the item without the highlighted passkey, then list what is left.
    fn delete_selected_passkey(&mut self) {
        let picked = match &self.mode {
            Mode::Passkeys(v) => v.items.get(v.selected).map(|row| {
                (v.selected, row.credential_id.clone(), row.rp.clone())
            }),
            _ => None,
        };
        let Some((index, credential_id, rp)) = picked else {
            return;
        };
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
        let mut base = commands::decrypted_to_editable(&detail);
        if remove_passkey(&mut base, index, credential_id.as_deref())
            .is_none()
        {
            self.mode = Mode::Normal;
            self.set_status(
                Level::Warn,
                "the passkeys changed: open the list again",
            );
            return;
        }
        match self.persist_editable(owner, &entry, &base) {
            Ok(()) => {
                self.mode = Mode::Normal;
                self.open_passkeys();
                self.set_status(
                    Level::Success,
                    format!("deleted the passkey for {rp}"),
                );
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    // Save `base` as the new content of `entry` and reload its vault.
    fn persist_editable(
        &mut self,
        owner: usize,
        entry: &rbw::db::Entry,
        base: &EditableCipher,
    ) -> anyhow::Result<()> {
        if self.vaults[owner].decrypted.is_some() {
            self.submit_form_to_file(owner, Some(&entry.id), base)?;
            self.reload_file_vault(owner);
        } else {
            self.activate_current()?;
            commands::tui_save_edit(&mut self.vaults[owner].db, entry, base)?;
            self.reload_vault(owner);
        }
        Ok(())
    }
}

// Move a list cursor by `delta` within `len` rows.
fn step(selected: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    let cur = isize::try_from(selected).unwrap_or(0);
    let last = isize::try_from(len - 1).unwrap_or(0);
    usize::try_from((cur + delta).clamp(0, last)).unwrap_or(0)
}

// ---- sends -----------------------------------------------------------------

pub struct SendsView {
    pub items: Vec<SendInfo>,
    pub selected: usize,
    // `d` was pressed: waiting for the explicit `y`.
    pub confirm_delete: bool,
    owner: usize,
}

impl SendsView {
    pub fn new(items: Vec<SendInfo>, owner: usize) -> Self {
        Self {
            items,
            selected: 0,
            confirm_delete: false,
            owner,
        }
    }
}

// One row of the Sends list, fitted to `width` columns: name, type, deletion
// date, access count. A narrow terminal drops the right-hand columns before
// it cuts the name.
pub fn send_row(item: &SendInfo, width: usize) -> String {
    let kind = match item.send_type {
        SendType::Text => "text",
        SendType::File => "file",
    };
    let access = item.max_access_count.map_or_else(
        || item.access_count.to_string(),
        |max| format!("{}/{max}", item.access_count),
    );
    let deletes = item.deletion_date.split('T').next().unwrap_or_default();
    let mut name = item.name.clone();
    if item.has_password {
        name.push_str(" [pw]");
    }
    if item.disabled || item.is_expired() {
        name.push_str(" (");
        name.push_str(&item.status_label().to_lowercase());
        name.push(')');
    }
    for tail in [
        format!("  {kind}  del {deletes}  {access} views"),
        format!("  {kind}  {access}"),
        format!("  {kind}"),
    ] {
        let used = tail.chars().count();
        if width >= used + 12 {
            return format!(
                "{:<w$}{tail}",
                fit(&name, width - used),
                w = width - used
            );
        }
    }
    fit(&name, width)
}

// Blank is "not set"; otherwise a whole number of days.
fn parse_days(text: &str) -> Result<Option<u64>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("'{text}' is not a number of days"))
}

fn days_from_now(days: u64) -> String {
    rbw::timefmt::format_rfc3339(
        std::time::SystemTime::now()
            + std::time::Duration::from_secs(days * 86400),
    )
}

fn is_yes(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "y" | "yes" | "true" | "1"
    )
}

fn field(label: &'static str, value: &str, secret: bool) -> PromptField {
    PromptField {
        label,
        input: Input::new(value),
        secret,
    }
}

// The Sends view a prompt was opened from.
fn view_of(mode: Mode) -> Option<SendsView> {
    match mode {
        Mode::Prompt(Prompt {
            kind:
                PromptKind::SendCreate { view, .. }
                | PromptKind::SendEdit { view, .. },
            ..
        }) => Some(*view),
        _ => None,
    }
}

impl App {
    // `W`: the Sends of the selected item's account (the first unlocked
    // account without a selection).
    pub(super) fn open_sends(&mut self) {
        if self.reject_if_read_only() {
            return;
        }
        let Some(owner) = self
            .current_owner()
            .or_else(|| (!self.vaults.is_empty()).then_some(0))
        else {
            self.set_status(Level::Warn, "no unlocked account");
            return;
        };
        if self.vaults[owner].decrypted.is_some() {
            self.set_status(
                Level::Warn,
                "Sends aren't available for a --from-file vault",
            );
            return;
        }
        self.reload_sends(SendsView::new(Vec::new(), owner), None);
        if matches!(&self.mode, Mode::Sends(v) if v.items.is_empty()) {
            self.set_status(
                Level::Info,
                format!(
                    "no Sends · {} creates one",
                    self.keymap.primary_chord(TuiAction::SendNew)
                ),
            );
        }
    }

    // Fetch the Sends again into `view` and show it, keeping the cursor on
    // `keep` (a Send id) when it is still there.
    fn reload_sends(&mut self, mut view: SendsView, keep: Option<&str>) {
        let owner = view.owner;
        view.confirm_delete = false;
        let loaded = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        ))
        .and_then(|()| crate::sends::list_sends(&mut self.vaults[owner].db));
        match loaded {
            Ok(mut items) => {
                items.sort_by_key(|s| s.name.to_lowercase());
                let at = keep
                    .and_then(|id| items.iter().position(|s| s.id == id))
                    .unwrap_or_else(|| {
                        view.selected.min(items.len().saturating_sub(1))
                    });
                view.items = items;
                view.selected = at;
                self.mode = Mode::Sends(view);
            }
            Err(e) => {
                self.set_status(Level::Error, format!("{e:#}"));
                // Only the first load has nothing to show.
                if !view.items.is_empty() || view.selected > 0 {
                    self.mode = Mode::Sends(view);
                }
            }
        }
    }

    fn take_sends(&mut self) -> Option<SendsView> {
        match std::mem::replace(&mut self.mode, Mode::Normal) {
            Mode::Sends(view) => Some(view),
            other => {
                self.mode = other;
                None
            }
        }
    }

    fn selected_send(&self) -> Option<&SendInfo> {
        match &self.mode {
            Mode::Sends(v) => v.items.get(v.selected),
            _ => None,
        }
    }

    pub(super) fn handle_sends(&mut self, key: KeyEvent) {
        // Armed by `d`: only an explicit `y` deletes, anything else backs out.
        if matches!(&self.mode, Mode::Sends(v) if v.confirm_delete) {
            let yes = matches!(key.code, KeyCode::Char('y' | 'Y'))
                && !key.modifiers.contains(KeyModifiers::CONTROL);
            if let Mode::Sends(v) = &mut self.mode {
                v.confirm_delete = false;
            }
            if yes {
                self.delete_selected_send();
            }
            return;
        }
        let action = if is_ctrl_c(key) {
            Some(TuiAction::SendClose)
        } else {
            self.keymap.action_in(key, true, TuiAction::SEND)
        };
        match action {
            Some(TuiAction::SendClose) => self.mode = Mode::Normal,
            Some(TuiAction::SendMoveDown) => self.send_move(1),
            Some(TuiAction::SendMoveUp) => self.send_move(-1),
            Some(TuiAction::SendNew) => self.start_send_create(false),
            Some(TuiAction::SendNewFile) => self.start_send_create(true),
            Some(TuiAction::SendEdit) => self.start_send_edit(),
            Some(TuiAction::SendCopyLink) => self.copy_send_link(),
            Some(TuiAction::SendDelete) => {
                if let Mode::Sends(v) = &mut self.mode {
                    v.confirm_delete = !v.items.is_empty();
                }
            }
            _ => {}
        }
    }

    fn send_move(&mut self, delta: isize) {
        if let Mode::Sends(v) = &mut self.mode {
            v.selected = step(v.selected, v.items.len(), delta);
        }
    }

    fn copy_send_link(&mut self) {
        if self.refuse_if_redacted("copying a Send link") {
            return;
        }
        let Some(url) = self.selected_send().map(|s| s.url.clone()) else {
            return;
        };
        if url.is_empty() {
            self.set_status(Level::Warn, "this Send has no link");
        } else {
            self.copy_value("Send link", &url);
        }
    }

    fn delete_selected_send(&mut self) {
        let Some((id, name)) =
            self.selected_send().map(|s| (s.id.clone(), s.name.clone()))
        else {
            return;
        };
        let Some(view) = self.take_sends() else {
            return;
        };
        let owner = view.owner;
        let deleted = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        ))
        .and_then(|()| {
            crate::sends::delete_send(&mut self.vaults[owner].db, &id)
        });
        match deleted {
            Ok(()) => {
                self.reload_sends(view, None);
                if self.status.is_none() {
                    self.set_status(
                        Level::Success,
                        format!("deleted Send '{name}'"),
                    );
                }
            }
            Err(e) => {
                self.mode = Mode::Sends(view);
                self.set_status(Level::Error, format!("{e:#}"));
            }
        }
    }

    // `a` / `f` in the Sends view: a prompt for a new text / file Send.
    fn start_send_create(&mut self, file: bool) {
        let Some(view) = self.take_sends() else {
            return;
        };
        let (title, fields, hint) = if file {
            (
                "New file Send",
                vec![
                    field("File path", "", false),
                    field("Name", "", false),
                    field("Expire (days)", "", false),
                    field("Password", "", true),
                ],
                "⏎ create · ⇥ next · esc cancel · name blank = file name · expiry 1-30 days, blank = none",
            )
        } else {
            (
                "New text Send",
                vec![
                    field("Name", "", false),
                    field("Text", "", false),
                    field("Expire (days)", "", false),
                    field("Password", "", true),
                    field("Hide text (y/n)", "", false),
                ],
                "⏎ create · ⇥ next · esc cancel · expiry 1-30 days, blank = none · password blank = none",
            )
        };
        self.mode = Mode::Prompt(Prompt {
            title: title.to_string(),
            hint,
            fields,
            focus: 0,
            kind: PromptKind::SendCreate {
                view: Box::new(view),
                file,
            },
        });
    }

    // `e` / Enter in the Sends view: a prompt for the name, text and expiry.
    fn start_send_edit(&mut self) {
        if self.refuse_if_redacted("editing a Send") {
            return;
        }
        let Some(item) = self.selected_send().cloned() else {
            return;
        };
        // A text with line breaks can't round-trip through a one-line field.
        let text = item.text.as_deref().filter(|t| {
            item.send_type == SendType::Text && !t.contains(['\n', '\r'])
        });
        let Some(view) = self.take_sends() else {
            return;
        };
        let mut fields = vec![field("Name", &item.name, false)];
        if let Some(text) = text {
            fields.push(field("Text", text, false));
        }
        fields.push(field("Expire (days)", "", false));
        self.mode = Mode::Prompt(Prompt {
            title: format!("Edit Send '{}'", fit(&item.name, 30)),
            hint: "⏎ save · ⇥ next · esc cancel · expiry: blank keeps it, 0 removes it, 1-30 sets days from now",
            fields,
            focus: 0,
            kind: PromptKind::SendEdit {
                view: Box::new(view),
                id: item.id,
                text: text.is_some(),
            },
        });
    }

    // Esc on a prompt: a Send prompt goes back to the Sends view.
    pub(super) fn cancel_prompt(&mut self) {
        if let Mode::Prompt(Prompt {
            kind: PromptKind::FieldReference { selected, .. },
            ..
        }) = &self.mode
        {
            let selected = *selected;
            self.reopen_item_settings(selected);
            return;
        }
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        match view_of(mode) {
            Some(view) => self.mode = Mode::Sends(view),
            None => self.mode = Mode::Normal,
        }
    }

    // The owner of the Sends view behind the open Send prompt.
    fn prompt_send_owner(&self) -> Option<usize> {
        match &self.mode {
            Mode::Prompt(Prompt {
                kind:
                    PromptKind::SendCreate { view, .. }
                    | PromptKind::SendEdit { view, .. },
                ..
            }) => Some(view.owner),
            _ => None,
        }
    }

    // Back to the Sends view from a finished Send prompt.
    fn finish_send_prompt(&mut self, keep: &str, message: String) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        if let Some(view) = view_of(mode) {
            self.reload_sends(view, Some(keep));
        }
        // Keep a failed reload's error rather than hide it.
        if self.status.is_none() {
            self.set_status(Level::Success, message);
        }
    }

    pub(super) fn submit_send_create(
        &mut self,
        file: bool,
        values: &[String],
    ) {
        let Some(owner) = self.prompt_send_owner() else {
            return;
        };
        let value = |i: usize| values.get(i).map_or("", |v| v.trim());
        let (expiry, password) = (value(2), value(3));
        let (name, content, hidden) = if file {
            let path = expand_tilde(value(0));
            if value(0).is_empty() {
                self.set_status(Level::Warn, "no file path given");
                return;
            }
            let Some(file_name) = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .filter(|_| path.is_file())
            else {
                self.set_status(
                    Level::Error,
                    format!("not a file: {}", path.display()),
                );
                return;
            };
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.set_status(
                        Level::Error,
                        format!("failed to read {}: {e}", path.display()),
                    );
                    return;
                }
            };
            let name = if value(1).is_empty() {
                file_name.clone()
            } else {
                value(1).to_string()
            };
            (
                name,
                crate::sends::SendContent::File { bytes, file_name },
                false,
            )
        } else {
            if value(0).is_empty() {
                self.set_status(Level::Warn, "the Send needs a name");
                return;
            }
            // Not trimmed: the text is what the user typed.
            let text = values.get(1).cloned().unwrap_or_default();
            if text.is_empty() {
                self.set_status(Level::Warn, "the Send needs a text");
                return;
            }
            (
                value(0).to_string(),
                crate::sends::SendContent::Text(text),
                is_yes(value(4)),
            )
        };
        let expire_days = match parse_days(expiry) {
            Ok(Some(d)) if !(1..=30).contains(&d) => {
                self.set_status(Level::Warn, "expiry is 1-30 days");
                return;
            }
            Ok(days) => days,
            Err(e) => {
                self.set_status(Level::Warn, e);
                return;
            }
        };
        let params = crate::sends::CreateParams {
            name,
            content,
            notes: None,
            password: (!password.is_empty()).then(|| password.to_string()),
            hidden,
            // Deleted a week out, or when it expires if that is later.
            days: expire_days.map_or(7, |d| d.max(7)),
            deletion_date: None,
            expiration_date: expire_days.map(days_from_now),
            max_access_count: None,
            hide_email: true,
        };
        let created = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        ))
        .and_then(|()| {
            crate::sends::create_send(&mut self.vaults[owner].db, params)
        });
        match created {
            Ok(item) => {
                let copy = self.keymap.primary_chord(TuiAction::SendCopyLink);
                self.finish_send_prompt(
                    &item.id,
                    format!(
                        "created Send '{}' · {copy} copies its link",
                        item.name
                    ),
                );
            }
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }

    pub(super) fn submit_send_edit(
        &mut self,
        id: &str,
        text: bool,
        values: &[String],
    ) {
        let Some(owner) = self.prompt_send_owner() else {
            return;
        };
        let name = values.first().map_or("", |v| v.trim());
        if name.is_empty() {
            self.set_status(Level::Warn, "the Send needs a name");
            return;
        }
        let new_text = if text {
            let t = values.get(1).cloned().unwrap_or_default();
            if t.is_empty() {
                self.set_status(Level::Warn, "the Send needs a text");
                return;
            }
            Some(t)
        } else {
            None
        };
        let expiry =
            values.get(usize::from(text) + 1).map_or("", |v| v.trim());
        let expiration_date = match parse_days(expiry) {
            Ok(None) => None,
            Ok(Some(0)) => Some(None),
            Ok(Some(d)) if d <= 30 => Some(Some(days_from_now(d))),
            Ok(Some(_)) => {
                self.set_status(Level::Warn, "expiry is 1-30 days, or 0");
                return;
            }
            Err(e) => {
                self.set_status(Level::Warn, e);
                return;
            }
        };
        let params = crate::sends::UpdateParams {
            name: Some(name.to_string()),
            text: new_text,
            expiration_date,
            ..Default::default()
        };
        let updated = crate::actions::set_active_account(Some(
            self.vaults[owner].name.clone(),
        ))
        .and_then(|()| {
            let db = &mut self.vaults[owner].db;
            let (existing, _) = crate::sends::find_send(db, id)?;
            crate::sends::update_send(db, existing, params)
        });
        match updated {
            Ok(item) => self.finish_send_prompt(
                &item.id,
                format!("updated Send '{}'", item.name),
            ),
            Err(e) => self.set_status(Level::Error, format!("{e:#}")),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn item_settings_cycle() {
        // On and off: a plain setting has no "false" (off removes it).
        assert_eq!(next_setting_value(false, None), Some(true));
        assert_eq!(next_setting_value(false, Some(true)), None);
        // Tri-state: on, off (an explicit false), default (no field).
        assert_eq!(next_setting_value(true, None), Some(true));
        assert_eq!(next_setting_value(true, Some(true)), Some(false));
        assert_eq!(next_setting_value(true, Some(false)), None);
    }
    use crate::tui::app::{ArchivedFilter, TrashFilter};
    use crate::tui::keymap::Keymap;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn press(a: &mut App, c: char) {
        a.handle_key(key(KeyCode::Char(c)));
    }

    fn send(name: &str, kind: SendType) -> SendInfo {
        SendInfo {
            id: format!("id-{name}"),
            access_id: "access".to_string(),
            name: name.to_string(),
            send_type: kind,
            disabled: false,
            has_password: false,
            hide_email: true,
            deletion_date: "2030-01-31T10:00:00Z".to_string(),
            expiration_date: None,
            access_count: 2,
            max_access_count: Some(5),
            file_name: None,
            file_size: None,
            notes: None,
            text: Some("hello".to_string()),
            hidden: false,
            url: "https://example.com/#/send/a/b".to_string(),
        }
    }

    fn passkey(rp: &str, id: &str) -> commands::EditableFido2Credential {
        commands::EditableFido2Credential {
            credential_id: Some(id.to_string()),
            rp_id: Some(rp.to_string()),
            ..Default::default()
        }
    }

    fn login_with(
        passkeys: Vec<commands::EditableFido2Credential>,
    ) -> EditableCipher {
        EditableCipher {
            name: "Site".to_string(),
            folder: None,
            notes: None,
            data: EditableData::Login {
                username: None,
                password: None,
                uris: Vec::new(),
                totp: None,
                fido2_credentials: passkeys,
            },
            fields: Vec::new(),
            reprompt: false,
        }
    }

    fn org_entry(collections: &[&str]) -> rbw::db::Entry {
        rbw::db::Entry {
            id: "org-entry".to_string(),
            org_id: Some("org".to_string()),
            folder: None,
            folder_id: None,
            name: "org-entry".to_string(),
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
            collection_ids: collections
                .iter()
                .map(ToString::to_string)
                .collect(),
            attachments: vec![],
            revision_date: None,
            blob: None,
        }
    }

    fn app_with(entry: rbw::db::Entry) -> App {
        let search =
            vec![crate::commands::DecryptedSearchCipher::test_entry(
                &entry.id,
            )];
        let mut db = rbw::db::Db::new();
        db.entries = vec![entry];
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

    fn status(a: &App) -> String {
        a.status
            .as_ref()
            .map(|s| s.text.clone())
            .unwrap_or_default()
    }

    #[test]
    fn new_actions_have_default_keys_and_scoped_resolution() {
        let keymap = Keymap::resolve(&std::collections::HashMap::new());
        let k = |c: char| KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
        // `d` is both the global delete and the scoped passkey/Send delete.
        assert_eq!(
            keymap.action_in(k('d'), true, TuiAction::PASSKEY),
            Some(TuiAction::PasskeyDelete)
        );
        assert_eq!(
            keymap.action_in(k('d'), true, TuiAction::SEND),
            Some(TuiAction::SendDelete)
        );
        assert_eq!(
            keymap.action_in(k('f'), true, TuiAction::SEND),
            Some(TuiAction::SendNewFile)
        );
        assert_eq!(
            keymap.action_in(k('y'), true, TuiAction::SEND),
            Some(TuiAction::SendCopyLink)
        );
        // The Sends key also closes the view.
        assert_eq!(
            keymap.action_in(k('W'), true, TuiAction::SEND),
            Some(TuiAction::SendClose)
        );
    }

    #[test]
    fn new_item_collection_picker_returns_to_its_form() {
        use crate::tui::app::{EditForm, NewItemKind};
        let mut a = app_with(org_entry(&["c2"]));
        let open = |a: &mut App| {
            let mut form = EditForm::new(
                "New Login".to_string(),
                None,
                0,
                NewItemKind::ALL[0].blank(),
            );
            form.new_kind = Some(NewItemKind::ALL[0]);
            a.form_behind_picker = Some(Box::new(form));
            a.mode = Mode::Picker(PickerView::multi(
                "Create in collections".to_string(),
                "",
                vec!["one".to_string(), "two".to_string()],
                vec![false, false],
                PickerKind::NewItemCollections {
                    ids: vec!["c1".to_string(), "c2".to_string()],
                    labels: vec!["one".to_string(), "two".to_string()],
                },
            ));
        };
        // Esc goes back to the form, unchanged.
        open(&mut a);
        a.handle_key(key(KeyCode::Esc));
        let Mode::Edit(form) = &a.mode else {
            panic!("form not restored");
        };
        assert_eq!(form.collections, Vec::<(String, String)>::new());
        assert!(a.form_behind_picker.is_none());
        // Ticking none keeps the personal vault and returns as well.
        open(&mut a);
        a.handle_key(key(KeyCode::Enter));
        assert!(matches!(&a.mode, Mode::Edit(f) if f.collections.is_empty()));
    }

    #[test]
    fn multi_picker_ticks_with_tab_and_not_by_typing() {
        let mut a = app_with(org_entry(&["c2"]));
        a.mode = Mode::Picker(PickerView::multi(
            "Collections".to_string(),
            "",
            vec!["one".to_string(), "two".to_string()],
            vec![false, true],
            PickerKind::Collections {
                owner: 0,
                id: "org-entry".to_string(),
                ids: vec!["c1".to_string(), "c2".to_string()],
            },
        ));
        let checks = |a: &App| match &a.mode {
            Mode::Picker(v) => v.row_checks(),
            _ => None,
        };
        assert_eq!(checks(&a), Some(vec![false, true]));
        a.handle_key(key(KeyCode::Tab));
        assert_eq!(checks(&a), Some(vec![true, true]));
        a.handle_key(key(KeyCode::Down));
        a.handle_key(key(KeyCode::Tab));
        assert_eq!(checks(&a), Some(vec![true, false]));
        // Typing filters instead of toggling.
        press(&mut a, 't');
        let Mode::Picker(v) = &a.mode else {
            panic!("picker closed");
        };
        assert_eq!(v.rows().count(), 1);
        assert_eq!(v.row_checks(), Some(vec![false]));
    }

    #[test]
    fn collections_need_an_org_item_and_at_least_one_tick() {
        let mut personal = org_entry(&[]);
        personal.org_id = None;
        let mut a = app_with(personal);
        press(&mut a, 'C');
        assert!(matches!(a.mode, Mode::Normal));
        assert!(status(&a).contains("not an organization item"));

        let mut a = app_with(org_entry(&["c1"]));
        a.set_item_collections(0, "org-entry", &[]);
        assert!(status(&a).contains("at least one"));
        // Same set, any order: nothing to send.
        a.set_item_collections(0, "org-entry", &["c1".to_string()]);
        assert_eq!(status(&a), "collections unchanged");
    }

    #[test]
    fn same_set_ignores_order_and_duplicates() {
        let s = |v: &[&str]| -> Vec<String> {
            v.iter().map(ToString::to_string).collect()
        };
        assert!(same_set(&s(&["a", "b"]), &s(&["b", "a", "a"])));
        assert!(!same_set(&s(&["a"]), &s(&["a", "b"])));
    }

    #[test]
    fn remove_passkey_checks_the_credential_id() {
        let mut base = login_with(vec![
            passkey("a.example", "1"),
            passkey("b.example", "2"),
        ]);
        // A stale index does not delete somebody else's passkey.
        assert!(remove_passkey(&mut base, 0, Some("2")).is_none());
        assert!(remove_passkey(&mut base, 5, Some("2")).is_none());
        let removed = remove_passkey(&mut base, 1, Some("2")).unwrap();
        assert_eq!(removed.rp_id.as_deref(), Some("b.example"));
        let EditableData::Login {
            fido2_credentials, ..
        } = &base.data
        else {
            panic!("not a login");
        };
        assert_eq!(fido2_credentials.len(), 1);
        assert_eq!(fido2_credentials[0].credential_id.as_deref(), Some("1"));
    }

    #[test]
    fn passkey_row_shows_site_user_date_and_counter() {
        let row = PasskeyRow::from_credential(
            &commands::DecryptedFido2Credential {
                rp_id: Some("github.com".to_string()),
                user_name: Some("octocat".to_string()),
                counter: Some("7".to_string()),
                creation_date: Some("2026-07-18T10:00:00.000Z".to_string()),
                ..Default::default()
            },
        );
        let line = row.line(60);
        assert!(line.contains("github.com (octocat)"), "{line}");
        assert!(line.contains("2026-07-18"), "{line}");
        assert!(line.ends_with("#7"), "{line}");
        assert_eq!(line.chars().count(), 60);
        // Narrow: the date and counter go before the site is cut.
        assert!(row.line(20).chars().count() <= 20);
        assert!(row.line(20).contains("github.com"));
    }

    #[test]
    fn deleting_a_passkey_needs_an_explicit_y() {
        let mut a = app_with(org_entry(&[]));
        a.mode = Mode::Passkeys(PasskeyView {
            items: vec![PasskeyRow {
                credential_id: Some("1".to_string()),
                rp: "a.example".to_string(),
                user: "me".to_string(),
                created: "-".to_string(),
                counter: "0".to_string(),
            }],
            selected: 0,
            confirm: false,
        });
        press(&mut a, 'd');
        assert!(matches!(&a.mode, Mode::Passkeys(v) if v.confirm));
        // Anything but `y` (Enter included) backs out and deletes nothing.
        a.handle_key(key(KeyCode::Enter));
        assert!(matches!(&a.mode, Mode::Passkeys(v) if !v.confirm));
        assert!(a.status.is_none());
        press(&mut a, 'd');
        press(&mut a, 'n');
        assert!(matches!(&a.mode, Mode::Passkeys(v) if !v.confirm));
        // Esc closes the list.
        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn send_row_fits_the_width_and_drops_columns_first() {
        let item = send("quarterly numbers", SendType::Text);
        let wide = send_row(&item, 70);
        assert_eq!(wide.chars().count(), 70);
        assert!(wide.contains("quarterly numbers"));
        assert!(wide.contains("del 2030-01-31"));
        assert!(wide.contains("2/5"));
        let narrow = send_row(&item, 30);
        assert!(narrow.chars().count() <= 30, "{narrow}");
        assert!(!narrow.contains("del"), "{narrow}");
        assert!(narrow.contains("text"));
        let tiny = send_row(&item, 10);
        assert!(tiny.chars().count() <= 10, "{tiny}");

        let mut file = send("report", SendType::File);
        file.has_password = true;
        file.disabled = true;
        let row = send_row(&file, 80);
        assert!(row.contains("file") && row.contains("(disabled)"));
    }

    #[test]
    fn day_and_flag_parsing() {
        assert_eq!(parse_days(" "), Ok(None));
        assert_eq!(parse_days("14"), Ok(Some(14)));
        assert!(parse_days("soon").is_err());
        assert!(is_yes("Y") && is_yes("true") && !is_yes("") && !is_yes("n"));
    }

    fn sends_app(items: Vec<SendInfo>) -> App {
        let mut a = app_with(org_entry(&[]));
        a.mode = Mode::Sends(SendsView {
            items,
            selected: 0,
            confirm_delete: false,
            owner: 0,
        });
        a
    }

    #[test]
    fn sends_view_navigates_and_confirms_delete_with_y_only() {
        let mut a = sends_app(vec![
            send("a", SendType::Text),
            send("b", SendType::File),
        ]);
        press(&mut a, 'j');
        assert!(matches!(&a.mode, Mode::Sends(v) if v.selected == 1));
        press(&mut a, 'j');
        assert!(matches!(&a.mode, Mode::Sends(v) if v.selected == 1));
        press(&mut a, 'd');
        assert!(matches!(&a.mode, Mode::Sends(v) if v.confirm_delete));
        a.handle_key(key(KeyCode::Enter));
        assert!(matches!(&a.mode, Mode::Sends(v) if !v.confirm_delete
            && v.items.len() == 2));
        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn new_text_send_prompt_validates_and_esc_returns_to_the_list() {
        let mut a = sends_app(vec![send("a", SendType::Text)]);
        press(&mut a, 'a');
        let Mode::Prompt(p) = &a.mode else {
            panic!("expected the create prompt");
        };
        let labels: Vec<_> = p.fields.iter().map(|f| f.label).collect();
        assert_eq!(
            labels,
            [
                "Name",
                "Text",
                "Expire (days)",
                "Password",
                "Hide text (y/n)"
            ]
        );
        assert!(p.fields[3].secret && !p.fields[1].secret);
        // Empty name / text are refused before any request.
        a.handle_key(key(KeyCode::Enter));
        assert_eq!(status(&a), "the Send needs a name");
        for c in "memo".chars() {
            press(&mut a, c);
        }
        a.handle_key(key(KeyCode::Enter));
        assert_eq!(status(&a), "the Send needs a text");
        a.handle_key(key(KeyCode::Tab));
        for c in "hi".chars() {
            press(&mut a, c);
        }
        a.handle_key(key(KeyCode::Tab));
        for c in "99".chars() {
            press(&mut a, c);
        }
        a.handle_key(key(KeyCode::Enter));
        assert_eq!(status(&a), "expiry is 1-30 days");
        // Still in the prompt; Esc goes back to the Sends list, not Normal.
        a.handle_key(key(KeyCode::Esc));
        assert!(matches!(&a.mode, Mode::Sends(v) if v.items.len() == 1));
    }

    #[test]
    fn file_send_prompt_rejects_a_missing_path() {
        let mut a = sends_app(vec![]);
        press(&mut a, 'f');
        let Mode::Prompt(p) = &a.mode else {
            panic!("expected the file prompt");
        };
        assert_eq!(p.fields[0].label, "File path");
        a.handle_key(key(KeyCode::Enter));
        assert_eq!(status(&a), "no file path given");
        for c in "/nonexistent/rbw-send-test".chars() {
            press(&mut a, c);
        }
        a.handle_key(key(KeyCode::Enter));
        assert!(status(&a).starts_with("not a file"));
    }

    #[test]
    fn edit_prompt_prefills_and_omits_text_it_cannot_round_trip() {
        let mut a = sends_app(vec![send("memo", SendType::Text)]);
        press(&mut a, 'e');
        let Mode::Prompt(p) = &a.mode else {
            panic!("expected the edit prompt");
        };
        assert_eq!(p.fields.len(), 3);
        assert_eq!(p.fields[0].input.value(), "memo");
        assert_eq!(p.fields[1].input.value(), "hello");
        a.handle_key(key(KeyCode::Esc));

        let mut multiline = send("poem", SendType::Text);
        multiline.text = Some("one\ntwo".to_string());
        let mut a = sends_app(vec![multiline, send("blob", SendType::File)]);
        press(&mut a, 'e');
        let Mode::Prompt(p) = &a.mode else {
            panic!("expected the edit prompt");
        };
        assert_eq!(p.fields.len(), 2, "no text field for multi-line text");
        a.handle_key(key(KeyCode::Esc));
        press(&mut a, 'j');
        press(&mut a, 'e');
        let Mode::Prompt(p) = &a.mode else {
            panic!("expected the edit prompt");
        };
        assert_eq!(p.fields.len(), 2, "no text field for a file Send");
    }

    #[test]
    fn edit_prompt_rejects_a_bad_expiry_before_any_request() {
        let mut a = sends_app(vec![send("memo", SendType::Text)]);
        press(&mut a, 'e');
        a.handle_key(key(KeyCode::Tab));
        a.handle_key(key(KeyCode::Tab));
        press(&mut a, 'x');
        a.handle_key(key(KeyCode::Enter));
        assert!(status(&a).contains("not a number of days"));
        assert!(matches!(a.mode, Mode::Prompt(_)));
    }
}
