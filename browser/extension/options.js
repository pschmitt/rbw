const api = globalThis.browser || chrome;
const $ = id => document.getElementById(id);
for (const el of document.querySelectorAll("[data-icon]")) el.replaceChildren(icon(el.dataset.icon));
document.querySelector("[data-extension-version]").textContent = `v${api?.runtime?.getManifest?.()?.version || "0.2.27"}`;
async function request(action, values = {}) {
  const response = await api.runtime.sendMessage({ action, account: ["import", "export", "folders"].includes(action) ? $("account").value || null : null, ...values });
  if (!response || response.error) throw new Error(response?.error || t("backgroundUnavailableShort"));
  return response.result;
}
async function attempt(fn) { $("message").classList.remove("is-error"); $("message").setAttribute("role", "status"); try { await fn(); } catch (error) { $("message").textContent = error.message; $("message").classList.add("is-error"); $("message").setAttribute("role", "alert"); } }
function theme(value) { document.documentElement.dataset.theme = value === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : value; }
const uriMatchNames = { domain: t("domainAndSubdomains"), base_domain: t("baseDomain"), host: t("host"), starts_with: t("startsWith"), exact: t("exact"), regular_expression: t("regularExpression"), never: t("never") };
// 86400 -> "1 day", 3600 -> "1 hour", 90 -> "90 seconds".
function duration(seconds) {
  if (seconds >= 86400 && seconds % 86400 === 0) return tn("durationDays", seconds / 86400);
  if (seconds >= 3600 && seconds % 3600 === 0) return tn("durationHours", seconds / 3600);
  if (seconds >= 60 && seconds % 60 === 0) return tn("durationMinutes", seconds / 60);
  return tn("durationSeconds", seconds);
}
function showPolicy(policy) {
  const match = uriMatchNames[policy.defaultUriMatch] || uriMatchNames.domain;
  // One setting per line.
  $("agent-policy").replaceChildren(...[
    [t("policyAutoLock"), duration(policy.lockTimeout)],
    [t("policySync"), t("syncEvery", duration(policy.syncInterval))],
    [t("clipboard"), policy.clipboard],
    [t("policyGenLength"), policy.passwordGen.length || 20],
    [t("policyUriMatching"), match],
  ].map(([name, value]) => { const line = document.createElement("div"); const label = document.createElement("span"); label.className = "policy-name"; label.textContent = `${name}: `; line.append(label, String(value)); return line; }));
  $("uri-match").options[0].textContent = t("useRbwDefaultWith", match);
}
// Which accounts the extension covers: the rbw CLI's choice, or the ones
// ticked here (two or more are merged). The legacy single `account`
// preference counts as a selection of one.
function chosenAccounts(prefs) { return Array.isArray(prefs.accounts) ? prefs.accounts : []; }
let accountTarget = null, accountPrefs = {};
async function saveAccountColor(name, value) {
  const colors = { ...(accountPrefs.accountColors || {}), [name]: value };
  if (value === null) delete colors[name];
  const prefs = await request("set_preferences", { preferences: { accountColors: colors } });
  renderAccountChoices(await status(), prefs); $("message").textContent = t("colorSaved");
}
$("account").onchange = () => { accountTarget = $("account").value; };
function renderAccountChoices(state, prefs) {
  const names = state.accounts || [], chosen = chosenAccounts(prefs).filter(name => names.includes(name));
  $("accounts-section").hidden = names.length < 2;
  $("accounts-cli").checked = !chosen.length;
  accountPrefs = prefs;
  // Always listed: lock state and colors matter even when the CLI picks the accounts.
  const list = $("accounts-list"); list.hidden = false;
  list.replaceChildren(...names.map(name => {
    const label = document.createElement("div"); label.className = "switch-row";
    const color = document.createElement("input"); color.type = "color"; color.className = "account-color"; color.value = accountColor(name, names, prefs.accountColors, state.accountColors); color.title = t("colorFor", name); color.setAttribute("aria-label", t("colorFor", name));
    color.onchange = () => attempt(() => saveAccountColor(name, color.value));
    const text = document.createElement("span"); text.textContent = state.primary === name ? t("accountPrimary", name) : name;
    // Locked accounts can't be searched or autofilled until unlocked.
    const lock = (state.accountStates || []).find(s => s.name === name);
    if (lock && !lock.unlocked) { const hint = document.createElement("small"); hint.textContent = t("accountLockedHint", name); text.append(hint); }
    else if (lock) { const hint = document.createElement("small"); hint.textContent = t("unlocked"); text.append(hint); }
    const input = document.createElement("input"); input.type = "checkbox"; input.className = "switch"; input.value = name; input.checked = chosen.includes(name); input.disabled = $("accounts-cli").checked;
    text.onclick = () => { if (!input.disabled) input.click(); };
    // A color picked here overrides the rbw config's; reset follows it again.
    const reset = document.createElement("button"); reset.type = "button"; reset.className = "icon account-color-reset"; reset.append(icon("undo"));
    reset.title = t("resetColor"); reset.setAttribute("aria-label", reset.title);
    reset.hidden = !prefs.accountColors?.[name]; reset.onclick = () => attempt(() => saveAccountColor(name, null));
    label.append(color, text, reset, input); return label;
  }));
  const picked = chosen.length ? chosen : names;
  $("account-target-row").hidden = names.length < 2;
  $("account").replaceChildren(...picked.map(name => new Option((name === state.primary ? `${name} *` : name) + ((state.accountStates || []).find(s => s.name === name)?.unlocked === false ? ` ${t("lockedParen")}` : ""), name)));
  // The primary account unless the user picked another one here.
  $("account").value = picked.includes(accountTarget) ? accountTarget : picked.includes(state.primary) ? state.primary : picked[0];
}
async function saveAccountChoice() {
  const chosen = $("accounts-cli").checked ? [] : [...$("accounts-list").querySelectorAll("input:checked")].map(input => input.value);
  if (!$("accounts-cli").checked && !chosen.length) { $("accounts-cli").checked = true; }
  const prefs = await request("set_preferences", { preferences: { accounts: chosen } });
  renderAccountChoices(await status(), prefs); $("message").textContent = t("accountsSaved");
}
$("accounts-cli").onchange = () => attempt(async () => {
  // Turning the CLI default off starts from every account selected.
  if (!$("accounts-cli").checked) for (const input of $("accounts-list").querySelectorAll("input")) input.checked = true;
  await saveAccountChoice();
});
$("accounts-list").onchange = () => attempt(saveAccountChoice);
async function status() {
  const state = await request("status_all");
  $("connection").textContent = state.remote ? t("connectedRemote") : t("connectedNative");
  const states = state.accountStates || [], open = states.filter(s => s.unlocked).length;
  $("lock-state").textContent = states.length > 1 ? t("accountsUnlockedCount", open, states.length) : state.unlocked ? t("unlocked") : t("locked");
  return state;
}
for (const id of ["passkeys", "inline", "autofill", "allow-http-fill", "autofill-blocklist", "animations", "animation-speed", "card-security-code", "copy-totp", "autofill-totp", "save-prompts", "theme", "show-generator", "show-send", "show-health", "favicons", "uri-match"]) $(id).onchange = () => attempt(async () => {
  const preferences = { passkeys: $("passkeys").checked, savePrompts: $("save-prompts").checked, inlineSuggestions: $("inline").checked, autoFill: $("autofill").checked, allowHttpFill: $("allow-http-fill").checked, autofillBlocklist: $("autofill-blocklist").value, animations: $("animations").value, animationSpeed: $("animation-speed").value, cardSecurityCode: $("card-security-code").value, copyTotp: $("copy-totp").checked, autofillTotp: $("autofill-totp").checked, theme: $("theme").value, showGenerator: $("show-generator").checked, showSend: $("show-send").checked, showHealth: $("show-health").checked, favicons: $("favicons").checked, uriMatchDefault: $("uri-match").value };
  await request("set_preferences", { preferences }); $("animation-speed").disabled = preferences.animations === "off"; $("animation-speed").closest(".switch-row").hidden = preferences.animations === "off"; theme(preferences.theme); $("message").textContent = t("settingsSaved"); await status();
  await refreshPolicy();
});
// Browser-account sync of the preferences (not the vault); see background.js.
function showSyncState(state) {
  const box = $("sync-settings"), note = $("sync-settings-note");
  box.checked = state.enabled; box.disabled = !state.available; note.hidden = state.available && !state.skipped.length;
  note.textContent = !state.available ? t("syncNotAvailable") : state.skipped.length ? t("syncTooLarge", state.skipped.join(", ")) : "";
}
async function refreshPolicy() {
  const connection = await request("agent_connection");
  if (connection.mode === "remote") {
    $("agent-policy").textContent = t("remotePolicyHint");
  } else {
    showPolicy(await request("agent_settings"));
  }
}
function renderConnection(connection) {
  $("agent-mode").value = connection.mode;
  $("remote-agent-url").value = connection.origin;
  $("remote-agent-url-row").hidden = connection.mode !== "remote";
  $("remote-agent-pairing").hidden = connection.mode !== "remote";
  $("connection").textContent = connection.mode === "remote" ? t("remoteAgent") : t("nativeBridge");
  $("lock").hidden = connection.mode === "remote";
  $("sync").hidden = connection.mode === "remote";
}
$("agent-mode").onchange = () => {
  $("remote-agent-url-row").hidden = $("agent-mode").value !== "remote";
};
$("agent-connection-form").onsubmit = event => {
  event.preventDefault();
  attempt(async () => {
    const connection = await request("set_agent_connection", { mode: $("agent-mode").value, origin: $("remote-agent-url").value });
    renderConnection(connection);
    location.reload();
  });
};
$("pair-remote-agent").onclick = () => attempt(async () => {
  const result = await request("pair_remote_agent", { name: $("remote-agent-name").value });
  $("remote-pairing-result").textContent = t("pairingCompare", result.code, result.id);
});
$("check-remote-pairing").onclick = () => attempt(async () => {
  const result = await request("remote_pairing_status");
  $("remote-pairing-result").textContent = result.state === "approved" ? t("pairingApproved", result.policy) : t("pairingState", result.state);
  if (result.state === "approved") await status();
});
attempt(async () => renderConnection(await request("agent_connection")));
$("sync-settings").onchange = () => attempt(async () => {
  showSyncState(await request("set_sync_settings", { enabled: $("sync-settings").checked }));
  if ($("sync-settings").checked) location.reload(); // Pick up whatever the sync area brought in.
  else $("message").textContent = t("syncTurnedOff");
});
for (const action of ["sync", "lock"]) $(action).onclick = () => attempt(async () => {
  if (action === "lock" && !await confirmLock()) return;
  // The sync icon spins while syncing, like the popup's header button.
  const button = $(action); if (action === "sync") { button.classList.add("is-syncing"); button.disabled = true; }
  try { await request(action); } finally { button.classList.remove("is-syncing"); button.disabled = false; }
  await status(); $("message").textContent = action === "sync" ? t("vaultSynchronized") : t("vaultLockedDone"); });
// Firefox can't open about:addons from an extension, but has its own API
// for the shortcut settings (Firefox 137+); Chromium opens its page. A
// failure is explained right below the button.
$("shortcuts").onclick = async () => {
  $("shortcuts-hint").hidden = true;
  try {
    if (api.commands?.openShortcutSettings) await api.commands.openShortcutSettings();
    else await api.tabs.create({ url: "chrome://extensions/shortcuts" });
  } catch (_) { $("shortcuts-hint").hidden = false; }
};
attempt(async () => {
  showSyncState(await request("sync_settings"));
  const prefs = await request("preferences"); theme(prefs.theme);
  const managedPreferences = await request("managed_preferences");
  $("favicons").checked = prefs.favicons; $("show-generator").checked = prefs.showGenerator; $("show-send").checked = prefs.showSend; $("show-health").checked = prefs.showHealth;
  const state = await status();
  renderAccountChoices(state, prefs);
  $("autofill").checked = prefs.autoFill; $("copy-totp").checked = prefs.copyTotp === true; $("autofill-totp").checked = prefs.autofillTotp === true; $("allow-http-fill").checked = prefs.allowHttpFill === true; $("allow-http-fill").disabled = Object.hasOwn(managedPreferences, "allowHttpFill"); $("allow-http-fill-managed").hidden = !Object.hasOwn(managedPreferences, "allowHttpFill"); $("autofill-blocklist").value = prefs.autofillBlocklist || ""; $("animations").value = prefs.animations; $("animation-speed").value = prefs.animationSpeed; $("animation-speed").disabled = prefs.animations === "off"; $("animation-speed").closest(".switch-row").hidden = prefs.animations === "off"; $("card-security-code").value = ["fill", "clipboard"].includes(prefs.cardSecurityCode) ? prefs.cardSecurityCode : "off"; $("inline").checked = prefs.inlineSuggestions; $("passkeys").checked = prefs.passkeys; $("save-prompts").checked = prefs.savePrompts; $("theme").value = prefs.theme; $("uri-match").value = prefs.uriMatchDefault || ""; await status();
  lockManagedControls(managedPreferences, { copyTotp: "copy-totp", autofillTotp: "autofill-totp", cardSecurityCode: "card-security-code" });
  await refreshPolicy();
});
// Independent of the panels above, so their failures don't leave it loading.
folders().catch(() => { $("folders").replaceChildren(Object.assign(document.createElement("p"), { className: "hint", textContent: t("unlockToManageFolders") })); });

// One row per folder: its name with icon-only rename and delete buttons.
// Rename edits the name in place (Enter saves, Escape cancels).
function iconButton(name, label, onclick, className = "") {
  const button = document.createElement("button"); button.type = "button"; button.className = `icon ${className}`.trim();
  button.title = label; button.setAttribute("aria-label", label); button.append(icon(name)); button.onclick = onclick;
  return button;
}
function folderRow(folder) {
  const row = document.createElement("div"); row.className = "switch-row folder-row";
  const name = document.createElement("span"); name.className = "folder-name"; name.append(icon("folder"), document.createTextNode(folder.name));
  const actions = document.createElement("span"); actions.className = "folder-actions";
  const view = () => {
    actions.replaceChildren(
      iconButton("edit", t("renameFolder", folder.name), edit),
      iconButton("trash", t("deleteFolderNamed", folder.name), () => attempt(async () => {
        if (!await confirmDialog({ title: t("deleteFolderTitle", folder.name), text: t("itemsStayInVault"), confirm: t("deleteFolder"), danger: true })) return;
        await request("folders", { method: "delete", id: folder.id }); await folders();
      }), "danger"));
    row.replaceChildren(name, actions);
  };
  const edit = () => {
    const input = document.createElement("input"); input.value = folder.name; input.maxLength = 1024; input.setAttribute("aria-label", t("folderName"));
    const save = () => attempt(async () => {
      const value = input.value.trim();
      if (!value || value === folder.name) { view(); return; }
      await request("folders", { method: "rename", id: folder.id, name: value }); await folders();
    });
    input.onkeydown = event => { if (event.key === "Enter") { event.preventDefault(); save(); } else if (event.key === "Escape") { event.preventDefault(); view(); } };
    actions.replaceChildren(iconButton("check", t("save"), save), iconButton("close", t("cancel"), view));
    row.replaceChildren(input, actions); input.focus(); input.select();
  };
  view(); return row;
}
async function folders() {
  const list = (await request("folders", { method: "list" })).slice().sort((x, y) => x.name.localeCompare(y.name, undefined, { sensitivity: "base" }));
  $("folder-count").textContent = list.length ? `${list.length}` : "";
  $("folders").replaceChildren(...(list.length ? list.map(folderRow) : [Object.assign(document.createElement("p"), { className: "hint", textContent: t("noFoldersYet") })]));
}
$("folder-form").onsubmit = event => { event.preventDefault(); attempt(async () => { const name = $("folder-name").value.trim(); if (!name) return; await request("folders", { method: "create", name }); $("folder-name").value = ""; await folders(); }); };

// Only the encrypted Bitwarden format takes (and requires) an export password.
function syncExportPassword() {
  const encrypted = $("export-format").value === "bitwarden-encrypted-json";
  $("export-password-field").hidden = !encrypted; $("export-password").required = encrypted;
  if (!encrypted) $("export-password").value = "";
}
$("export-format").onchange = syncExportPassword; syncExportPassword();
$("export-form").onsubmit = event => { event.preventDefault(); attempt(async () => {
  const format = $("export-format").value;
  const password = $("export-password").value; $("export-password").value = "";
  if (format === "bitwarden-encrypted-json" && !password) throw new Error(t("enterExportPassword"));
  if (format !== "bitwarden-encrypted-json" && !await confirmDialog({ title: t("exportUnencryptedTitle"), text: t("exportUnencryptedText"), confirm: t("exportAction"), icon: "download", danger: true })) return;
  $("message").textContent = t("exportingVault");
  const result = await request("export", { format, password: password || null, attachments: $("export-attachments").checked }); $("message").textContent = t("exportSavedTo", result.path);
}); };
$("import-form").onsubmit = event => { event.preventDefault(); attempt(async () => {
  const file = $("import-file").files[0]; if (!file) throw new Error(t("chooseExportFile"));
  if (!await confirmDialog({ title: t("importThisFileTitle"), text: t("importThisFileText", file.name), confirm: t("importAction"), icon: "upload" })) return;
  const password = $("import-password").value; $("import-password").value = "";
  const token = await request("upload_begin", { item: "", name: file.name, size: file.size });
  try {
    for (let offset = 0; offset < file.size; offset += 192 * 1024) {
      const bytes = new Uint8Array(await file.slice(offset, offset + 192 * 1024).arrayBuffer()); let text = ""; for (const byte of bytes) text += String.fromCharCode(byte);
      await request("upload_chunk", { token, offset, data: btoa(text) }); $("message").textContent = t("transferringImport");
    }
    $("message").textContent = t("importingAndSyncing");
    await request("import", { token, password: password || null, overwrite: $("import-overwrite").checked }); $("import-file").value = ""; $("message").textContent = t("importCompleted");
  } finally { await request("upload_cancel", { token }).catch(() => {}); }
}); };
