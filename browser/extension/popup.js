if (new URLSearchParams(location.search).get("surface") === "window") document.documentElement.dataset.surface = "window";
const api = globalThis.browser || chrome;
const $ = id => document.getElementById(id);
for (const label of document.querySelectorAll("[data-extension-version]")) {
  label.textContent = `v${api?.runtime?.getManifest?.()?.version || "0.2.27"}`;
  label.title = t("extensionVersionTitle");
}
const labels = { login: t("login"), card: t("card"), identity: t("identity"), secure_note: t("secureNote"), ssh_key: t("sshKey"), bank_account: t("bankAccount"), drivers_license: t("driversLicense"), passport: t("passport") };
const icons = { login: "key", card: "card", identity: "identity", secure_note: "note", ssh_key: "terminal", bank_account: "bank", drivers_license: "license", passport: "passport" };
const cardFieldOrder = ["cardholder_name", "brand", "number", "exp_month", "exp_year", "code"];
const cardFieldLabels = {
  cardholder_name: t("cardholder"),
  number: t("cardNumber"),
  exp_month: t("expiryMonth"),
  exp_year: t("expiryYear"),
  code: "CVV",
  brand: t("cardBrand"),
};
// Labels of the vault's fields by their names in the host's data; any other
// name is shown as the host sends it, made readable.
const fieldNames = {
  username: t("fieldLabelUsername"), password: t("password"), title: t("fieldLabelTitle"), first_name: t("fieldLabelFirstName"), middle_name: t("fieldLabelMiddleName"),
  last_name: t("fieldLabelLastName"), company: t("fieldLabelCompany"), address1: t("fieldLabelAddress1"), address2: t("fieldLabelAddress2"), address3: t("fieldLabelAddress3"),
  city: t("fieldLabelCity"), state: t("fieldLabelState"), postal_code: t("fieldLabelPostalCode"), country: t("fieldLabelCountry"), phone: t("fieldLabelPhone"), email: t("fieldLabelEmail"),
  ssn: t("fieldLabelSsn"), license_number: t("fieldLabelLicenseNumber"), passport_number: t("fieldLabelPassportNumber"),
  public_key: t("fieldLabelPublicKey"), fingerprint: t("fingerprint"), private_key: t("fieldLabelPrivateKey"),
  bank_name: t("fieldLabelBankName"), name_on_account: t("fieldLabelNameOnAccount"), account_type: t("fieldLabelAccountType"), account_number: t("fieldLabelAccountNumber"),
  routing_number: t("fieldLabelRoutingNumber"), branch_number: t("fieldLabelBranchNumber"), pin: "PIN", swift_code: "SWIFT/BIC", iban: "IBAN", bank_contact_phone: t("fieldLabelBankContactPhone"),
  given_name: t("fieldLabelFirstName"), surname: t("fieldLabelLastName"), date_of_birth: t("fieldLabelDateOfBirth"), sex: t("fieldLabelSex"), birth_place: t("fieldLabelBirthPlace"), nationality: t("fieldLabelNationality"),
  passport_type: t("fieldLabelPassportType"), national_identification_number: t("fieldLabelNationalId"), issuing_country: t("fieldLabelIssuingCountry"), issuing_state: t("fieldLabelIssuingState"),
  issuing_authority: t("fieldLabelIssuingAuthority"), issue_date: t("fieldLabelIssueDate"), expiration_date: t("fieldLabelExpirationDate"), license_class: t("fieldLabelLicenseClass"),
};
const fieldLabel = (type, name) => name === "totp" ? "TOTP" : (type === "card" ? cardFieldLabels[name] : null) || fieldNames[name] || pretty(name);
function getCardBrandIcon(brand, name = "") {
  const str = `${brand || ""} ${name || ""}`.toLowerCase();
  if (str.includes("visa")) return "visa";
  if (str.includes("master") || str.includes("mc")) return "mastercard";
  if (str.includes("amex") || str.includes("american express")) return "amex";
  return "card";
}
for (const el of document.querySelectorAll("[data-icon]")) el.replaceChildren(icon(el.dataset.icon));
const schema = {
  login: ["username", "password", "totp"],
  card: cardFieldOrder,
  identity: ["title", "first_name", "middle_name", "last_name", "company", "address1", "address2", "address3", "city", "state", "postal_code", "country", "phone", "email", "username", "ssn", "license_number", "passport_number"],
  secure_note: [], ssh_key: ["public_key", "fingerprint", "private_key"],
  // As in src/document.rs.
  bank_account: ["bank_name", "name_on_account", "account_type", "account_number", "routing_number", "branch_number", "pin", "swift_code", "iban", "bank_contact_phone"],
  drivers_license: ["first_name", "middle_name", "last_name", "date_of_birth", "license_number", "issuing_country", "issuing_state", "issue_date", "expiration_date", "issuing_authority", "license_class"],
  passport: ["surname", "given_name", "date_of_birth", "sex", "birth_place", "nationality", "issuing_country", "passport_number", "passport_type", "national_identification_number", "issuing_authority", "issue_date", "expiration_date"],
};
const isoDates = ["date_of_birth", "issue_date", "expiration_date"];
// The types that can be filled into a page.
const FILLABLE = ["login", "card", "identity", "bank_account"];
const secret = name => ["password", "totp", "code", "number", "ssn", "license_number", "passport_number", "private_key", "account_number", "pin", "swift_code", "iban", "national_identification_number"].includes(name);
let sendId = null;
let totpTimer;
function stopTotp() { clearTimeout(totpTimer); }
const initialSearch = new URLSearchParams(location.search).get("search");
const initialSettings = new URLSearchParams(location.search).get("settings") === "1";
const initialGenerator = new URLSearchParams(location.search).get("page") === "generator";
const initialEdit = new URLSearchParams(location.search).get("edit");
let epoch = 0, timer, currentPage = "vault", currentItem = null, currentDetail = null, detailFrom = null, healthScroll = 0, sendCount = 0, healthState = "idle", healthRun = 0, unlocked = false, preference = {}, approvalId = new URLSearchParams(location.search).get("request");
// The last list rbw sent, narrowed locally while typing.
let lastRender = null, renderEpoch = 0;
let accountNames = [], accountStates = [], allAccounts = [], cliAccountColors = {}, primaryAccount = "";
const colorOf = name => accountColor(name, allAccounts, preference.accountColors, cliAccountColors);
const needsPassword = new Set(); // locked accounts whose row shows a password field
let loadingRequests = 0, loadingTimer, notificationTimer, notificationLeaving, stateTimer, ready = false;
const filterIds = ["query", "kind", "folder", "collection", "view"];
function remember() {
  if (!ready || !unlocked || approvalId || initialSearch || ["approval", "locked", "diagnostic"].includes(currentPage)) return;
  const page = currentPage === "editor" ? (currentItem ? "detail" : "vault") : currentPage === "send-editor" ? "send" : currentPage;
  const state = { page, item: currentItem, expanded: !$("filters").hidden, scroll: document.querySelector("main").scrollTop,
    filters: Object.fromEntries(filterIds.map(id => [id, $(id).value])) };
  request("save_popup_state", { state }).catch(() => {});
}
function loading(active) {
  loadingRequests = Math.max(0, loadingRequests + (active ? 1 : -1));
  document.querySelector("main")?.setAttribute("aria-busy", String(!!loadingRequests));
}
function updateFab() {
  const main = document.querySelector("main");
  const fab = $("add");
  const threshold = fab.classList.contains("collapsed") ? 8 : 24;
  fab.classList.toggle("collapsed", main.scrollTop > threshold);
}
window.addEventListener("pagehide", remember);
document.addEventListener("visibilitychange", () => { if (document.hidden) remember(); });
document.querySelector("main").addEventListener("scroll", () => {
  for (const m of document.querySelectorAll("details.menu[open]")) m.open = false;
  updateFab();
  clearTimeout(stateTimer);
  stateTimer = setTimeout(remember, 80);
}, { passive: true });
async function request(action, values = {}) {
  const busy = !["preferences", "pending", "save_offers", "popup_notice", "passkey_sync_failure", "status", "favicon", "popup_state", "save_popup_state", "edit_draft", "save_edit_draft", "totp"].includes(action);
  if (busy) loading(true);
  // A changed vault makes the breach check's answers stale: it runs again.
  if (["save", "mutate", "move", "history_restore", "import", "follow", "sync_follows"].includes(action)) dropExposed();
  try {
    const response = await api.runtime.sendMessage({ action, account: $("account").value, ...values });
    if (response?.error) {
      const error = new Error(response.error);
      if (response.diagnostic) error.diagnostic = response.diagnostic;
      if (response.detail) error.detail = response.detail;
      throw error;
    }
    if (!response) throw new Error(t("backgroundUnavailable"));
    return response.result;
  } finally { if (busy) loading(false); }
}
// An optional action ({ label, run }) adds a button and keeps the notification
// open until it is used or dismissed. The detail is the native host's sanitized
// technical reason; it is shown behind a "Details" disclosure and only when it
// adds something to the text. `kind` ("success", "warning", "info", or "quiet"
// for progress that needs no banner) is independent of the text's language.
// The two live regions are always rendered; setting their text announces it
// (cleared first, so the same text twice is read twice). The banner itself is silent.
function announce(text, error) {
  $("live-polite").textContent = ""; $("live-alert").textContent = "";
  if (text) setTimeout(() => { $(error ? "live-alert" : "live-polite").textContent = text; }, 60);
}
function message(text, error = false, action = null, detail = "", kind = "info") {
  clearTimeout(notificationTimer);
  if (!error && kind === "quiet") return;
  const level = error ? "error" : kind;
  const notification = $("message");
  notification.dataset.kind = level;
  $("message-icon").replaceChildren(icon(level === "success" ? "check" : level === "info" ? "info" : "warning"));
  $("message-text").textContent = text;
  const showDetail = typeof detail === "string" && detail.trim() !== "" && detail.trim() !== text;
  $("message-details").hidden = !showDetail; $("message-details").open = false;
  $("message-detail").textContent = showDetail ? detail : "";
  $("message-action").hidden = !action; $("message-action").textContent = action?.label || "";
  $("message-action").onclick = action ? () => { message(""); attempt(action.run); } : null;
  notification.classList.toggle("is-error", error);
  announce(text, error);
  clearTimeout(notificationLeaving); notification.classList.remove("is-leaving");
  if (!text) { hideNotification(); return; }
  const appearing = notification.hidden;
  notification.hidden = false;
  notification.classList.remove("is-entering", "is-swapping");
  if (bannerAnimated()) { void notification.offsetWidth; notification.classList.add(appearing ? "is-entering" : "is-swapping"); }
  // The bar under the notice counts down the time it has left.
  notification.classList.remove("is-timed"); void notification.offsetWidth;
  if (!error && !action) { notification.classList.add("is-timed"); notificationTimer = setTimeout(hideNotification, 4500); }
}
// Notices are banners (like the locked-accounts one): they slide out when done.
function hideNotification() {
  const notification = $("message");
  if (notification.hidden) return;
  if (!bannerAnimated()) { notification.hidden = true; return; }
  notification.classList.add("is-leaving");
  clearTimeout(notificationLeaving); notificationLeaving = setTimeout(() => { notification.hidden = true; notification.classList.remove("is-leaving"); }, 330);
}
// Shorthands for the kinds of notice (see message()).
const noticeQuiet = text => message(text, false, null, "", "quiet");
const noticeOk = (text, action = null) => message(text, false, action, "", "success");
const noticeWarn = (text, action = null) => message(text, false, action, "", "warning");
$("dismiss-message").onclick = () => message("");
async function attempt(fn) { try { await fn(); } catch (error) {
  if (error.diagnostic) { showDiagnostic(error.diagnostic, error.message); return; }
  if (error.message.startsWith("Browser access denied.")) {
    unlocked = false; clearVault(); show("locked");
    $("unlock-panel").hidden = true; $("locked").hidden = true;
  }
  if (error.message === "rbw does not fill passwords into insecure HTTP pages.") {
    message(t("httpUnencrypted"), true, { label: t("openSettings"), run: async () => show("settings") });
    return;
  }
  message(error.message, true, null, error.detail);
} }
function showDiagnostic(diagnostic, summary) {
  const trace = {
    ...diagnostic,
    summary,
    extension: {
      id: api.runtime.id,
      version: api.runtime.getManifest()?.version || "unknown",
    },
    browser: navigator.userAgent,
    platform: navigator.platform,
  };
  $("diagnostic-summary").textContent = summary;
  $("diagnostic-trace").textContent = JSON.stringify(trace, null, 2);
  $("diagnostic-copy-status").textContent = "";
  show("diagnostic");
}
$("diagnostic-copy").onclick = () => {
  const trace = $("diagnostic-trace").textContent;
  const field = element("textarea");
  field.value = trace; field.setAttribute("readonly", "");
  field.style.position = "fixed"; field.style.opacity = "0";
  document.body.append(field); field.select();
  const copied = document.execCommand("copy"); field.remove();
  $("diagnostic-copy-status").textContent = copied ? t("traceCopied") : t("traceCopyFailed");
};
$("diagnostic-retry").onclick = () => window.location.reload();
// Text with the [start, end) UTF-16 ranges of a search hit in <mark>.
function highlighted(tag, text, ranges, cls) {
  const el = element(tag, null, cls); let at = 0;
  for (const range of Array.isArray(ranges) ? ranges : []) {
    const [start, end] = Array.isArray(range) ? range : [];
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < at || end <= start || end > text.length) continue;
    if (start > at) el.append(text.slice(at, start));
    el.append(element("mark", text.slice(start, end))); at = end;
  }
  el.append(text.slice(at));
  return el;
}
function element(tag, text, cls) { const el = document.createElement(tag); if (text != null) el.textContent = text; if (cls) el.className = cls; return el; }
function button(label, action, cls) { const el = element("button", label, cls); el.type = "button"; el.onclick = () => attempt(async () => { el.disabled = true; try { await action(); } finally { el.disabled = false; } }); return el; }
function actionButton(label, name, action, cls) {
  const el = button("", action, cls); el.append(icon(name));
  // Copy buttons are never disabled while copying: spamming replays the confirmation.
  if (name === "copy") el.onclick = () => attempt(action);
  if (label && !cls?.split(" ").includes("icon")) el.append(element("span", label)); el.title = label; el.setAttribute("aria-label", label); return el;
}
function pretty(value) { return value.replaceAll("_", " ").replace(/^./, c => c.toUpperCase()); }
function countVisibleTabs() {
  const visibility = { generator: preference.showGenerator !== false, send: preference.showSend === true, health: preference.showHealth === true };
  let count = 0;
  for (const el of document.querySelectorAll("#title-dropdown button")) {
    if (el.dataset.tab === "vault" || visibility[el.dataset.tab] !== false) count++;
  }
  return count;
}
function updateTitleMenuState() {
  const isTopTab = ["vault", "generator", "send", "health"].includes(currentPage) && unlocked;
  const hasMultiple = countVisibleTabs() > 1 && isTopTab;
  $("title-chevron").hidden = !hasMultiple;
  $("title-menu").classList.toggle("is-disabled", !hasMultiple);
  if (!hasMultiple && $("title-menu").open) $("title-menu").open = false;
}
function show(page) {
  stopTotp();
  if (page === "vault") requestAnimationFrame(() => { if (currentPage === "vault" && !$("vault").hidden && document.activeElement?.closest?.("#vault") == null) $("query").focus({ preventScroll: true }); });
  // Resume and discard prompts only make sense inside the editor.
  if (currentPage === "editor" && page !== "editor") { forgetEditDraft(); if (!$("message-action").hidden) message(""); }
  if (currentPage !== page) { $("account-menu").hidden = true; $("account-details").open = false; }
  remember();
  currentPage = page; document.documentElement.dataset.page = page;
  if (!["detail", "editor"].includes(page)) detailFrom = null;
  if (page === "generator") { if (!generatedValue) regenerateSoon(); renderGeneratorSite().catch(() => {}); }
  else if (!$("gen-picker").hidden) closeGeneratorPicker();
  const subpage = ["detail", "editor", "send-editor", "settings", "diagnostic"].includes(page);
  $("back").hidden = !subpage;
  $("account-toggle").classList.toggle("is-subpage", subpage);
  $("account-toggle").setAttribute("aria-label", subpage ? t("back") : t("accountMenu"));
  $("account-toggle").title = subpage ? t("back") : t("accountMenuDoubleClickTo");
  $("unlock-panel").hidden = unlocked || !["locked", "approval"].includes(page);
  for (const id of ["vault", "generator", "send", "send-editor", "health", "settings", "detail", "editor", "approval", "locked", "diagnostic"]) $(id).hidden = id !== page;
  $("title").textContent = ({ vault: t("vault"), generator: t("generator"), health: t("vaultHealth"), settings: t("settings"), send: t("send"), "send-editor": t("editSend"), detail: t("item"), editor: currentItem ? t("editItem") : t("newItem"), approval: t("passkeyRequest"), locked: t("vault"), diagnostic: t("connectionProblem") })[page];
  // The Send list only offers Add once it has entries; until it has loaded (or on a refresh) the last count decides, so the button doesn't flash.
  $("add").hidden = !["vault", "send"].includes(page) || !unlocked || (page === "send" && !sendCount);
  $("add").classList.remove("collapsed");
  $("open-options").hidden = subpage;
  $("detail-header-actions").hidden = page !== "detail";
  $("edit-header-actions").hidden = page !== "editor";
  $("send-header-actions").hidden = page !== "send-editor";
  $("send-list-header-actions").hidden = page !== "send";
  $("health-header-actions").hidden = page !== "health";
  // The check runs when the view opens; going back from an item keeps its results.
  if (page === "health" && healthState === "idle") attempt(runAudit);
  $("settings-header-actions").hidden = page !== "settings";
  if ($("title-menu").open) $("title-menu").open = false;
  const tab = ["detail", "editor", "approval", "locked", "diagnostic"].includes(page) ? "vault" : page === "send-editor" ? "send" : page;
  document.querySelectorAll("#title-dropdown button").forEach(el => {
    const selected = el.dataset.tab === tab; el.classList.toggle("selected", selected);
    if (selected) el.setAttribute("aria-current", "page"); else el.removeAttribute("aria-current");
  });
  updateTitleMenuState();
  document.querySelector("main").scrollTop = 0;
  remember();
}
let remoteMode = false;
function applyTabs() {
  const visibility = {
    generator: !remoteMode && preference.showGenerator !== false,
    send: !remoteMode && preference.showSend === true,
    health: !remoteMode && preference.showHealth === true,
  };
  for (const el of document.querySelectorAll("#title-dropdown button")) {
    el.hidden = el.dataset.tab !== "vault" && visibility[el.dataset.tab] === false;
  }
  for (const [page, visible] of Object.entries(visibility)) {
    const el = $("setting-" + page);
    if (el) el.checked = visible;
  }
  updateTitleMenuState();
  if (["generator", "send", "health"].includes(currentPage) && visibility[currentPage] === false) show(unlocked ? "vault" : "locked");
}
api?.storage?.onChanged?.addListener((changes, area) => {
  if (area !== "local" || !changes.preferences) return;
  preference = { ...preference, ...changes.preferences.newValue };
  applyTheme(preference.theme); applyTabs();
});
function clearVault() {
  lastRender = null;
  facetsGeneration++; vaultListed = false; stopTotp(); sendCount = 0; document.documentElement.removeAttribute("data-send-empty"); healthState = "idle"; ++healthRun;
  faviconObserver.disconnect();
  ++epoch; currentItem = null; currentDetail = null;
  for (const id of ["items", "suggestions", "detail-content", "edit-fields", "custom-fields", "edit-attachments", "edit-collections", "audit-results", "approval-items", "send-items"]) $(id).replaceChildren();
  $("send-file").value = "";
  generatedValue = ""; $("generated").replaceChildren(); closeGeneratorPicker(); delete $("generated").closest(".gen-card").dataset.strength;
  for (const id of ["unlock-password", "approval-password", "edit-name", "edit-folder", "edit-notes", "send-name", "send-text", "send-notes", "send-password"]) $(id).value = "";
}
// The filters are chips that open a menu. What a menu offers depends on the
// others: the account narrows the folders and collections to its own.
const VIEW_ICONS = { home: "home", vault: "grid", favorites: "star", archive: "archive", trash: "trash" };
const VIEWS = [["home", t("favoritesAndSuggestions")], ["vault", t("allItems")], ["favorites", t("favorites")], ["archive", t("archiveView")], ["trash", t("trash")]];
const KINDS = [["", t("allTypes")], ["login", t("login")], ["passkey", t("passkey")], ["card", t("card")], ["identity", t("identity")], ["secure_note", t("secureNote")], ["ssh_key", t("sshKey")], ["bank_account", t("bankAccount")], ["drivers_license", t("driversLicense")], ["passport", t("passport")]];
const filterInput = { view: "view", account: "account-filter", collection: "collection", folder: "folder", kind: "kind" };
const filterTitle = { view: t("viewFilter"), account: t("accountFilter"), collection: t("collectionFilter"), folder: t("folderFilter"), kind: t("typeFilter") };
const filterDefaults = { view: "home", account: "", collection: "", folder: "", kind: "" };
let facets = { folders: [], collections: [] }; // folders: {name, accounts}; collections: {id, name, account}
let facetsKey = "", facetsGeneration = 0; // facets are fetched again only when the account scope, type or view change, or after a sync, unlock or lock
let openMenu = null;
const several = () => accountNames.length > 1;
// Entries of a chip's menu: {value, label, group, color, dots, indent}.
function menuEntries(filter) {
  const all = label => ({ value: "", label });
  if (filter === "view") return VIEWS.map(([value, label]) => ({ value, label }));
  if (filter === "kind") return KINDS.map(([value, label]) => ({ value, label }));
  if (filter === "account") return [all(t("allAccounts")), ...accountNames.map(name => ({ value: name, label: name === primaryAccount ? `${name} *` : name, color: colorOf(name) }))];
  const byAccount = several() && !$("account-filter").value;
  if (filter === "folder") {
    const names = new Set(facets.folders.map(f => f.name));
    return [all(t("allFolders")), ...[...facets.folders].sort((a, b) => a.name.localeCompare(b.name)).map(({ name, accounts }) => {
      const parts = name.split("/"); let depth = 0;
      for (let i = 1; i < parts.length; i++) if (names.has(parts.slice(0, i).join("/"))) depth = i;
      return { value: name, label: parts.slice(depth).join("/"), indent: depth, dots: byAccount ? accounts.map(account => colorOf(account)) : [] };
    })];
  }
  const sorted = [...facets.collections].sort((a, b) => a.name.localeCompare(b.name));
  const entries = [all(t("allCollections"))];
  const accounts = byAccount ? [...new Set(sorted.map(c => c.account))].sort() : [null];
  for (const account of accounts) {
    if (account) entries.push({ group: account, color: colorOf(account) });
    for (const c of sorted) if (!account || c.account === account) entries.push({ value: c.id, label: c.name });
  }
  return entries;
}
function filterLabel(filter) {
  const value = $(filterInput[filter]).value;
  // The view always names itself: "Favorites + suggestions" is not "All items".
  if (filter === "view") return VIEWS.find(([id]) => id === value)?.[1] || value;
  if (value === filterDefaults[filter]) return filterTitle[filter];
  if (filter === "collection") return facets.collections.find(c => c.id === value)?.name || filterTitle.collection;
  return menuEntries(filter).find(entry => entry.value === value)?.label || value;
}
function showFilters(shown) {
  $("filters").hidden = !shown; $("filter-toggle").setAttribute("aria-expanded", String(shown));
}
function syncChips() {
  let active = 0;
  for (const chip of document.querySelectorAll("#filters .chip")) {
    const filter = chip.dataset.filter, value = $(filterInput[filter]).value, set = value !== filterDefaults[filter];
    chip.querySelector(".chip-text").textContent = filterLabel(filter);
    if (filter === "view" && chip.dataset.icon !== value) { chip.dataset.icon = value; chip.firstElementChild.replaceWith(icon(VIEW_ICONS[value] || "star")); }
    chip.classList.toggle("is-set", filter === "view" ? value !== "vault" : set); // any view but "All items" narrows the list
    if (set && filter !== "view") active++;
    const account = filter === "account" ? value : filter === "collection" ? facets.collections.find(c => c.id === value)?.account : null;
    if (set && account && several()) { chip.style.setProperty("--account-color", colorOf(account)); chip.classList.add("has-account"); }
    else { chip.style.removeProperty("--account-color"); chip.classList.remove("has-account"); }
  }
  active += $("view").value !== "home" ? 1 : 0;
  $("filters-clear").hidden = !active;
  if (active) showFilters(true); // an active filter is never hidden
  $("filter-toggle").classList.toggle("has-filters", active > 0);
}
function closeMenu() {
  if (!openMenu) return;
  openMenu.menu.remove(); openMenu.chip.setAttribute("aria-expanded", "false"); openMenu = null;
}
function showMenu(chip) {
  const filter = chip.dataset.filter, again = openMenu?.chip === chip;
  closeMenu(); if (again) return;
  const menu = element("div", null, "filter-menu"); menu.setAttribute("role", "listbox"); menu.setAttribute("aria-label", filterTitle[filter]);
  const current = $(filterInput[filter]).value;
  for (const entry of menuEntries(filter)) {
    if (entry.group) { const head = element("div", null, "filter-menu-group"); head.style.setProperty("--account-color", entry.color); head.append(element("span", null, "dot"), element("span", entry.group)); menu.append(head); continue; }
    const item = element("button", null, "filter-menu-item"); item.type = "button"; item.setAttribute("role", "option");
    const selected = entry.value === current; item.setAttribute("aria-selected", String(selected)); item.classList.toggle("is-selected", selected);
    if (entry.indent) item.style.paddingLeft = `${8 + entry.indent * 14}px`;
    if (entry.color) { const dot = element("span", null, "dot"); dot.style.setProperty("--account-color", entry.color); item.append(dot); }
    if (filter === "view") item.append(icon(VIEW_ICONS[entry.value] || "star"));
    item.append(element("span", entry.label, "filter-menu-label"));
    for (const color of entry.dots || []) { const dot = element("span", null, "dot small"); dot.style.setProperty("--account-color", color); item.append(dot); }
    item.append(selected ? icon("check") : element("span", null, "filter-menu-check"));
    item.onclick = () => { closeMenu(); chooseFilter(filter, entry.value); };
    menu.append(item);
  }
  document.body.append(menu);
  const rect = chip.getBoundingClientRect();
  menu.style.top = `${rect.bottom + 4}px`; menu.style.maxHeight = `${window.innerHeight - rect.bottom - 12}px`;
  menu.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - menu.offsetWidth - 8))}px`;
  chip.setAttribute("aria-expanded", "true"); openMenu = { chip, menu };
  (menu.querySelector(".is-selected") || menu.querySelector("button"))?.focus();
}
function chooseFilter(filter, value) {
  $(filterInput[filter]).value = value;
  if (filter === "account") { $("collection").value = ""; $("folder").value = ""; $("account").value = value; $("account").onchange(); return; }
  syncChips(); remember(); attempt(search);
}
// The folders and collections on offer: those of the chosen account (or each
// one's), for the current search words, type and view.
async function loadFacets(result) {
  const filter = $("account-filter").value, accounts = filter ? [filter] : accountNames;
  if (!several()) {
    facets = { folders: result.folders.map(name => ({ name, accounts: [] })), collections: result.collections };
    return;
  }
  // The search words are left out of the key and the request: typing must not
  // cost one search per account per keystroke, and a folder stays on offer.
  const base = { kind: $("kind").value, view: ({ home: "vault", vault: "all" })[$("view").value] || $("view").value };
  const key = JSON.stringify([facetsGeneration, accounts, base]);
  if (key === facetsKey) return;
  const parts = await Promise.all(accounts.map(account => request("search", { ...base, account }).then(r => [account, r], () => null)));
  const folders = new Map(), collections = [];
  for (const part of parts) {
    if (!part) continue;
    for (const name of part[1].folders) folders.set(name, [...(folders.get(name) || []), part[0]]);
    for (const c of part[1].collections) collections.push({ ...c, account: part[0] });
  }
  facets = { folders: [...folders].map(([name, accounts]) => ({ name, accounts })), collections };
  facetsKey = parts.every(Boolean) ? key : ""; // a failed account is retried
}
// A folder or collection the other filters leave out is dropped.
function validFilters() {
  let changed = false;
  if ($("folder").value && !facets.folders.some(f => f.name === $("folder").value)) { $("folder").value = ""; changed = true; }
  if ($("collection").value && !facets.collections.some(c => c.id === $("collection").value)) { $("collection").value = ""; changed = true; }
  return !changed;
}
// With several accounts the empty value means "All accounts" (the default);
// with one, the account is always named.
const lockSignature = states => JSON.stringify((states || []).map(state => [state.name, Boolean(state.unlocked)]));
let accountLockSignature = "";
function renderAccounts(accounts, primary, chosen, states = [], cliColors = {}) {
  accountLockSignature = lockSignature(states);
  cliAccountColors = cliColors || {}; primaryAccount = primary || "";
  allAccounts = accounts.slice(); // every configured account: default colors go by this list
  // Only the accounts picked in the settings (if any) are on offer.
  const picked = Array.isArray(preference.accounts) ? preference.accounts.filter(name => accounts.includes(name)) : [];
  if (picked.length) accounts = picked;
  const select = $("account"), multiple = accounts.length > 1;
  trackFollowers(states);
  accountNames = accounts; accountStates = states.filter(state => accounts.includes(state.name));
  const active = multiple ? (chosen ?? preference.popupAccount ?? "") : (chosen || preference.popupAccount || primary || (accounts[0] || ""));
  select.replaceChildren(...(multiple ? [new Option(t("allAccounts"), "")] : []), ...accounts.map(name => new Option(name === primary ? `${name} *` : name, name)));
  select.value = active;
  preference.popupAccount = select.value;
  $("account-filter").value = select.value;
  document.querySelector('#filters [data-filter="account"]').hidden = !multiple; syncChips();
  renderAccountStates(primary);
}
// An account whose master password lives in another account's vault is
// unlocked by rbw-agent in the background right after that one. When this
// popup sees the source get unlocked, its locked followers show as
// "Unlocking…" instead of locked for a while, so the locked warning doesn't
// flash; one that is still locked after that gets the warning as usual.
const followGrace = 15000;
let followPending = new Map(), lockStatesSeen = null, followTimer;
function trackFollowers(states) {
  const before = lockStatesSeen, now = Date.now();
  lockStatesSeen = new Map(states.map(state => [state.name, state.unlocked]));
  for (const state of states) {
    if (state.unlocked || !state.follows || !lockStatesSeen.get(state.follows) || (followPending.get(state.name) ?? Infinity) <= now) { followPending.delete(state.name); continue; }
    if (!followPending.has(state.name) && before?.get(state.follows) === false) followPending.set(state.name, now + followGrace);
  }
  clearTimeout(followTimer);
  if (followPending.size) followTimer = setTimeout(() => attempt(checkFollowers), 1000);
}
const isUnlocking = account => (followPending.get(account.name) ?? 0) > Date.now();
// Lists the newly unlocked followers' items, or re-renders the account
// states (the warning, once the grace is over) while they're still pending.
async function checkFollowers() {
  if (!unlocked || !followPending.size) return;
  const status = await request("status");
  if (!status.unlocked) return;
  const pending = [...followPending.keys()];
  if ((status.accountStates || []).some(state => pending.includes(state.name) && state.unlocked)) { await refresh(status); return; }
  renderAccounts(status.accounts || [], status.primary, $("account").value, status.accountStates || [], status.accountColors);
}
// Merged view: which accounts are locked, each with a way to unlock it.
function renderAccountStates(primary) {
  const list = $("account-states"), details = $("account-details");
  details.hidden = $("account").value !== "" || accountStates.length < 2;
  // Collapsed by default so several accounts don't crowd the popup; the
  // summary says how many are unlocked, and a password prompt opens it.
  const unlockedCount = accountStates.filter(account => account.unlocked).length;
  const summary = $("account-summary");
  summary.replaceChildren(...accountStates.map(account => { const dot = element("span", null, account.unlocked ? "account-dot is-unlocked" : "account-dot"); dot.style.setProperty("--account-color", colorOf(account.name)); dot.title = account.unlocked ? t("accountStateTitleUnlocked", account.name) : t("accountStateTitleLocked", account.name); return dot; }), element("span", t("accountsUnlockedCount", unlockedCount, accountStates.length), "account-summary-text"));
  if (needsPassword.size && accountStates.some(account => needsPassword.has(account.name) && !account.unlocked)) details.open = true;
  list.replaceChildren(...accountStates.map(account => {
    const row = element("li", null, account.unlocked ? "is-unlocked" : "is-locked");
    const nameLabel = element("span", account.name === primary ? `${account.name} *` : account.name); nameLabel.style.setProperty("--account-color", colorOf(account.name)); nameLabel.classList.add("account-name");
    const status = element("small", account.excluded ? t("excludedFromSearch") : account.unlocked ? t("unlocked") : isUnlocking(account) ? t("unlockingState") : t("locked")); status.dataset.state = account.excluded ? "excluded" : account.unlocked ? "unlocked" : isUnlocking(account) ? "unlocking" : "locked";
    row.append(element("div", null, "account-info"));
    row.firstChild.append(nameLabel, status);
    if (!account.unlocked) {
      // Unlock tries the account's own policy first (as `rbw unlock` does: a
      // credential source, a phone approval, chained unlocking); the key
      // button, or a failed attempt, opens a password field in the row.
      const form = element("form", null, "account-unlock"), input = element("input"), submit = element("button", t("unlock"));
      input.type = "password"; input.dataset.noEcho = ""; input.title = t("tabShowsOrHidesThe"); input.placeholder = t("masterPasswordFor", account.name); input.autocomplete = "off"; input.maxLength = 4096; input.required = true; input.spellcheck = false;
      submit.type = "submit"; form.append(input, submit); form.hidden = !needsPassword.has(account.name);
      form.onsubmit = event => {
        event.preventDefault(); const password = input.value; input.value = "";
        attempt(async () => { noticeQuiet(t("unlockingState")); await request("unlock", { account: account.name, password }); needsPassword.delete(account.name); await refresh(); if (accountStates.every(a => a.unlocked || a.excluded)) { $("account-menu").hidden = true; $("account-details").open = false; } });
      };
      const unlock = actionButton(t("unlock"), "unlock", async () => {
        try { await request("unlock", { account: account.name }); needsPassword.delete(account.name); await refresh(); if (accountStates.every(a => a.unlocked || a.excluded)) { $("account-menu").hidden = true; $("account-details").open = false; } }
        catch (_) { needsPassword.add(account.name); form.hidden = false; input.focus(); message(t("needsMasterPassword", account.name)); }
      }, "primary");
      unlock.title = t("unlockWithConfiguredMethod", account.name);
      const key = actionButton(t("usePassword"), "key", () => { form.hidden = !form.hidden; if (!form.hidden) input.focus(); }, "icon");
      key.title = t("unlockWithMasterPassword");
      const actions = element("div", null, "account-actions");
      // An account with an enrolled fingerprint also offers the scan.
      if (account.fingerprint) {
        const scan = actionButton(t("fingerprint"), "fingerprint", () => fingerprintUnlock(account.name), "icon");
        scan.title = t("unlockWithFingerprintReader", account.name); actions.append(scan);
      }
      actions.append(key, unlock);
      row.append(actions, form);
    }
    return row;
  }));
  const locked = accountStates.filter(account => !account.unlocked && !account.excluded && !isUnlocking(account)).map(account => account.name);
  renderLockedBanner(locked);
  const bulk = $("account-bulk");
  bulk.hidden = details.hidden || locked.length < 2;
  bulk.replaceChildren(...(locked.length > 1 ? [actionButton(t("unlockAllAccounts", locked.length), "unlock", () => unlockAccounts(locked), "primary")] : []));
}
// Warns above the list that locked accounts' items are missing from it.
// The warning above the list turns, in place, into an "unlocked" notice when
// an account gets unlocked, and goes away (or back to the warning for the
// accounts still locked) after a moment.
let lockedSeen = null, bannerHoldUntil = 0, bannerTimer, bannerLeaving;
function bannerAnimated() { return preference.animations !== "off" && !matchMedia("(prefers-reduced-motion: reduce)").matches; }
// Shows the banner (sliding in when it wasn't visible; a swap pop when it only changes).
function showBanner(kind, ...children) {
  const banner = $("locked-accounts");
  clearTimeout(bannerLeaving); banner.classList.remove("is-leaving");
  const wasVisible = !banner.hidden && banner.dataset.kind !== kind;
  const appearing = banner.hidden;
  banner.dataset.kind = kind; banner.hidden = false;
  banner.replaceChildren(...children);
  if (!bannerAnimated()) return;
  banner.classList.remove("is-entering", "is-swapping"); void banner.offsetWidth;
  banner.classList.add(appearing ? "is-entering" : wasVisible ? "is-swapping" : "is-entering");
}
function hideBanner() {
  const banner = $("locked-accounts");
  if (banner.hidden) return;
  if (!bannerAnimated()) { banner.hidden = true; return; }
  banner.classList.add("is-leaving");
  clearTimeout(bannerLeaving); bannerLeaving = setTimeout(() => { banner.hidden = true; banner.classList.remove("is-leaving"); }, 330);
}
function renderLockedBanner(locked) {
  const unlockedNow = lockedSeen ? lockedSeen.filter(name => !locked.includes(name)) : [];
  lockedSeen = locked;
  if ($("account").value !== "") { clearTimeout(bannerTimer); hideBanner(); return; }
  if (unlockedNow.length) {
    bannerHoldUntil = Date.now() + 2500;
    clearTimeout(bannerTimer); bannerTimer = setTimeout(() => { bannerHoldUntil = 0; renderLockedBanner(lockedSeen); }, 2600);
    showBanner("success", icon("check"), element("span", t("accountsUnlockedBanner", unlockedNow.join(", "))));
    return;
  }
  if (Date.now() < bannerHoldUntil) return; // still showing the notice
  if (!locked.length) { hideBanner(); return; }
  const text = element("span", tn("accountsLockedBanner", locked.length, locked.join(", ")));
  showBanner("warning", icon("lock"), text, button(t("unlock"), () => unlockAccounts(locked), "banner-unlock"));
}
// Unlocks each account by its own policy; the ones that need a password
// are reported (use their Unlock button).
async function unlockAccounts(names) {
  const failed = [];
  for (const name of names) {
    noticeQuiet(t("unlockingAccount", name));
    try { await request("unlock", { account: name }); needsPassword.delete(name); } catch (_) { failed.push(name); needsPassword.add(name); }
  }
  await refresh();
  $("account-menu").hidden = !failed.length; // their rows now ask for a password
  message(failed.length ? tn("needMasterPassword", failed.length, failed.join(", ")) : "", failed.length > 0);
}
// Accounts an item could be saved or moved to.
function fillAccountSelect(select, except = null, preferred = null) {
  select.replaceChildren(...accountNames.filter(name => name !== except).map(name => new Option(name, name)));
  const primary = accountStates.find(a => a.primary)?.name;
  select.value = [preferred, $("account").value, primary].find(name => name && name !== except && accountNames.includes(name)) || select.options[0]?.value || "";
}
async function activeApproval() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  const requests = await request("pending");
  return requests.find(p => p.tabId === tab?.id)?.id || null;
}
// Hosts browsers keep every extension off by default: Firefox's
// extensions.webextensions.restrictedDomains (161) and the Chrome Web Store.
// A user can shorten Firefox's list, so a host counts only when scripting it
// fails too; the list keeps error pages (which can't be scripted either) out.
const BLOCKED_HOSTS = new Set([
  "accounts-static.cdn.mozilla.net", "accounts.firefox.com", "addons.cdn.mozilla.net", "addons.mozilla.org",
  "api.accounts.firefox.com", "content.cdn.mozilla.net", "discovery.addons.mozilla.org", "oauth.accounts.firefox.com",
  "profile.accounts.firefox.com", "support.mozilla.org", "sync.services.mozilla.com",
  "chromewebstore.google.com", "chrome.google.com",
]);
// The host of the active tab when the browser keeps rbw off it, so fills and
// passkeys can't work there.
async function blockedSite() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true }).catch(() => []);
  let url;
  try { url = new URL(tab?.url); } catch { return null; }
  if (!["https:", "http:"].includes(url.protocol) || !BLOCKED_HOSTS.has(url.hostname)) return null;
  if (!await api.permissions.contains({ origins: [`${url.origin}/*`] }).catch(() => false)) return null;
  try { await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func: () => true }); return null; } catch { return url.host; }
}
async function finishApproval(text, kind = "info") {
  approvalId = null; message(text, false, null, "", kind);
  // The window opened just for this request (see `approvalWindow`) closes too.
  if (document.documentElement.dataset.surface !== "window" || new URLSearchParams(location.search).has("request")) window.close();
  else await refresh();
}
// A popup restored onto another page skips the vault search; leaving that
// page for the vault must load it then.
let vaultListed = false;
// `browser.passkeyAssumeVerified` in rbw's config: an unlocked vault counts as
// WebAuthn user verification, so required verification asks for nothing.
let passkeyAssumeVerified = false;
// Settings of rbw for one item, kept as custom fields named `dev.pschmitt.rbw.<area>.<setting>` (on when "true"):
// they sync with the item and can be set in Bitwarden's web vault too. See `item_settings.rs`.
const ITEM_SKIP_PASSWORD = "dev.pschmitt.rbw.passkey.skipPassword";
// `features.*` in rbw's config: a field it does not honour is a plain custom field (no switch, not hidden).
const defaultFeatures = { passkeySkipPasswordField: true, sshAgentPresentField: true, follows: true, links: true, fieldRefs: true, keyguardCompat: { enabled: true, links: true } };
// rbw's fields that a reference may give (`dev.pschmitt.rbw.<name>.ref`): their name, the item types that hold
// them (null: every type), the label's message and their `features` switch. Kept in step with REFERABLE in
// src/item_fields.rs.
const RBW_PREFIX = "dev.pschmitt.rbw.";
const REFERABLE = [
  ["icon", null, "icon", "icon"],
  ["ssh.certificate", ["ssh_key"], "sshCertificate", "sshCertificate"],
  ["gpg.privateKey", ["secure_note"], "privateKey", "gpgKey"],
  ["gpg.publicKey", ["secure_note"], "publicKey", "gpgKey"],
  ["gpg.fingerprint", ["secure_note"], "fingerprint", "gpgKey"],
  ["gpg.passphrase", ["secure_note"], "gpgPassphrase", "gpgKey"],
];
function referableFor(type) {
  if (rbwFeatures.fieldRefs === false) return [];
  return REFERABLE.filter(([, types, , feature]) => (!types || types.includes(type)) && rbwFeatures[feature] !== false);
}
// The name of the field a reference field stands in for, if rbw follows it on an item of `type`.
function referenceName(field, type) {
  const match = /^dev\.pschmitt\.rbw\.(.+)\.ref$/.exec(field.name || "");
  return match && (field.type === "text" || !field.type) && referableFor(type).some(([name]) => name === match[1]) ? match[1] : null;
}
function referenceLabel(name) { const entry = REFERABLE.find(([n]) => n === name); return entry ? t(entry[2]) : name; }
let rbwFeatures = { ...defaultFeatures };
const ITEM_SSH_PRESENT = "dev.pschmitt.rbw.sshAgent.present";
const ITEM_SETTINGS = { [ITEM_SKIP_PASSWORD]: "passkeySkipPasswordField", [ITEM_SSH_PRESENT]: "sshAgentPresentField" };
// A tri-state setting: "true", "false", or "" (no field).
function itemSettingValue(fields, name) {
  const value = (fields || []).find(field => field?.name?.trim() === name)?.value?.trim();
  return value === "true" || value === "false" ? value : "";
}
function isItemSetting(field) { const feature = ITEM_SETTINGS[field?.name?.trim()]; return !!feature && rbwFeatures[feature] !== false; }
function itemSettingOn(fields, name) { return (fields || []).some(field => field?.name?.trim() === name && String(field.value ?? "").trim() === "true"); }
// The account has an enrolled fingerprint: a scan can verify a passkey too.
let passkeyFingerprint = false;
async function refresh(knownStatus = null, skipList = false) {
  loading(true);
  try {
  clearVault();
  const status = knownStatus || await request("status"); unlocked = status.unlocked; passkeyAssumeVerified = status.passkeyAssumeVerified === true; rbwFeatures = { ...defaultFeatures, ...(status.features || {}) }; passkeyFingerprint = status.fingerprint === true;
  renderAccounts(status.accounts || [], status.primary, preference.popupAccount, status.accountStates || [], status.accountColors);
  $("state").textContent = unlocked ? (status.merged ? t("accountsUnlockedShared", status.accountStates.filter(a => a.unlocked).length, status.accountStates.length) : t("unlockedShared")) : t("locked");
  if (remoteMode !== (status.remote === true)) {
    remoteMode = status.remote === true;
    if (remoteMode) $("view").value = "vault";
    applyTabs();
  }
  $("sync").hidden = remoteMode;
  $("header-sync").hidden = remoteMode;
  $("header-lock").hidden = remoteMode;
  $("unlock-form").hidden = status.remote === true && !status.canUnlock;
  $("unlock").disabled = unlocked; $("lock").disabled = !unlocked;
  $("header-lock").disabled = !unlocked;
  if (!$("header-sync").classList.contains("is-syncing")) $("header-sync").disabled = !unlocked;
  $("unlock-fingerprint").hidden = unlocked || !status.fingerprint;
  if (!unlocked && status.fingerprint_auto_start && !fingerprintAutoStarted.has($("account").value)) {
    fingerprintAutoStarted.add($("account").value); fingerprintUnlock();
  }
  if (approvalId) { await showApproval(approvalId); return; }
  // Locked: show the accounts (with Unlock buttons) right away.
  // With several accounts each row has its own unlock, so the page-level one and
  // the (pointless while locked) Lock button go away and the hero shrinks.
  const several = accountStates.length > 1;
  $("unlock").hidden = several; $("lock").hidden = !unlocked || status.remote === true; $("state").hidden = several;
  // The host replaces an older agent itself; one it can't use is newer than
  // the host, i.e. the browser still runs the host from before an upgrade.
  const stale = !unlocked && status.staleAgent;
  $("locked").classList.toggle("is-multi", several && !unlocked && !stale);
  $("locked").classList.toggle("is-stale", Boolean(stale));
  $("locked").querySelector("h2").textContent = stale ? t("hostOutOfDate") : t("vaultLocked");
  $("unlock-title").hidden = Boolean(stale);
  const staleNote = $("locked").querySelector("p");
  const needsRemoteUnlock = status.remote === true && !status.canUnlock;
  staleNote.hidden = !stale && !needsRemoteUnlock;
  // rbw already started a fresh host for this browser; it is still the old
  // one, so the native host manifest points to an old rbw-browser.
  staleNote.textContent = stale ? t("staleHostNote", status.staleAgent, status.hostVersion) : needsRemoteUnlock ? t("unlockOnAgentHost") : "";
  if (!unlocked) {
    show("locked"); if (several) $("account-menu").hidden = false;
    // The master password is what the popup is for; leave focus alone only if
    // it's already in an account row's own password field.
    if (!document.activeElement?.closest?.("#account-states")) $("unlock-password").focus();
    return;
  }
  vaultListed = !skipList;
  show("vault"); if (!skipList) { await search(); await suggestions(); }
  remember();
  } finally { loading(false); }
}
async function search(retry = false) {
  const current = ++epoch;
  // A search from Home or All items also finds archived and trashed items;
  // renderSearch shows them in a collapsed section below the live hits.
  const view = $("view").value === "vault" || ($("view").value === "home" && $("query").value.trim()) ? "all" : $("view").value;
  const filters = { query: $("query").value, kind: $("kind").value, folder: $("folder").value, collection: $("collection").value, view };
  const snapshot = await request("search", { ...filters, snapshot: true });
  if (current !== epoch) return;
  if (snapshot) renderSearch(snapshot);
  const result = await request("search", filters);
  if (current !== epoch) return;
  renderSearch(result); remember();
  // The menus follow after the list is shown. With several accounts they
  // cost one listing of each account, which would hold up the next search
  // (rbw-browser answers one request at a time), so they wait until the
  // filters are open or in use.
  if (!several() || $("folder").value || $("collection").value || !$("filters").hidden) { await loadFacets(result); if (current !== epoch) return; }
  if (!validFilters() && !retry) { syncChips(); return search(true); }
  syncChips();
}
// Whether the archived and trash section of the search is open (it starts closed).
let inactiveOpen = false;
function renderSearch(result, preview = false) {
  if (!preview) lastRender = { query: $("query").value.trim().toLowerCase(), result };
  clearItemSelection();
  syncChips();
  $("folder-list").replaceChildren(...result.folders.map(f => new Option(f)));
  const favorites = $("view").value === "favorites" || ($("view").value === "home" && !$("query").value);
  const sections = [
    ["suggestions", t("autofillSuggestions"), t("autofillSuggestions")], ["card", t("cards"), t("favoriteCards")], ["login", t("logins"), t("favoriteLogins")],
    ["secure_note", t("secureNotes"), t("favoriteSecureNotes")], ["identity", t("identities"), t("favoriteIdentities")], ["ssh_key", t("sshKeys"), t("favoriteSshKeys")],
    ["bank_account", t("bankAccounts"), t("favoriteBankAccounts")], ["drivers_license", t("driversLicenses"), t("favoriteDriversLicenses")], ["passport", t("passports"), t("favoritePassports")],
  ];
  // Outside the Archive and Trash views, archived and trashed hits go below
  // the live ones, in a section that starts collapsed.
  const separate = !["archive", "trash"].includes($("view").value);
  const inactive = separate ? result.items.filter(item => item.archived || item.deleted) : [];
  const live = separate ? result.items.filter(item => !item.archived && !item.deleted) : result.items;
  const groups = new Map(sections.map(([key]) => [key, []]));
  for (const item of live) (groups.get(item.matched ? "suggestions" : item.type) || groups.get("login")).push(item);
  faviconObserver.disconnect(); $("items").replaceChildren();
  // The first rows show at once, the rest follow frame by frame; a newer
  // render drops what is left of this one.
  const rows = [];
  for (const [key, title, favoriteTitle] of sections) {
    const items = groups.get(key); if (!items.length) continue;
    const heading = favorites ? favoriteTitle : title;
    rows.push(() => element("h3", `${heading} · ${items.length}`));
    for (const item of items) rows.push(() => itemRow(item));
  }
  const render = ++renderEpoch;
  const draw = count => {
    if (render !== renderEpoch) return;
    const part = document.createDocumentFragment();
    for (const row of rows.splice(0, count)) part.append(row());
    $("items").insertBefore(part, $("items-tail"));
    if (rows.length) requestAnimationFrame(() => draw(80));
  };
  const tail = element("div", null, "items-tail"); tail.id = "items-tail"; $("items").append(tail);
  draw(40);
  if (!live.length) {
    const empty = element("div", null, "empty");
    // Favorites + suggestions is empty for an account without favorites: offer the rest.
    if ($("view").value === "home" && !$("query").value) {
      const all = element("button", t("showAllItems")); all.type = "button";
      all.onclick = () => { $("view").value = "vault"; syncChips(); remember(); attempt(search); };
      empty.append(element("p", t("noFavorites")), all);
    } else empty.append(element("p", t("noItems")));
    $("items").append(empty);
  }
  if (inactive.length) {
    const section = element("details", null, "collapsible-section inactive-section");
    section.open = inactiveOpen; section.ontoggle = () => { inactiveOpen = section.open; };
    const summary = element("summary"); summary.append(element("h3", `${t("archivedAndTrash")} · ${inactive.length}`), icon("chevron-down"));
    section.append(summary, ...inactive.map(item => itemRow(item)));
    $("items").append(section);
  }
  const total = result.total - inactive.length;
  $("count").textContent = result.total > result.limit ? t("itemsOfTotal", result.limit, result.total) : tn("itemCount", total);

}
const faviconObserver = new IntersectionObserver(entries => {
  for (const entry of entries) if (entry.isIntersecting) {
    faviconObserver.unobserve(entry.target);
    const target = entry.target;
    request("favicon", { origin: target.dataset.origin }).then(value => {
      if (!value || !target.isConnected) return;
      const image = element("img"); image.alt = ""; image.src = value; image.width = 24; image.height = 24;
      image.onerror = () => target.replaceChildren(icon(target.dataset.fallback)); target.replaceChildren(image);
    }).catch(() => {});
  }
}, { root: document.querySelector("main"), rootMargin: "80px" });
const selectedItems = new Map();
let selectionAnchor = null;
let selectionWorking = false;
new ResizeObserver(entries => $("selection-bar").style.setProperty("--selection-top", `${entries[0].target.offsetHeight}px`)).observe(document.querySelector("#vault .search-row"));
const selectionKey = item => JSON.stringify([item.account || $("account").value || "", item.id]);
function updateItemSelection() {
  if (selectionWorking) return;
  $("selection-bar").style.setProperty("--selection-top", `${document.querySelector("#vault .search-row").offsetHeight}px`);
  $("selection-bar").hidden = selectedItems.size === 0;
  $("selection-count").textContent = t("selectedCount", selectedItems.size);
  if (!selectedItems.size) $("selection-menu").open = false;
  for (const row of $("items").querySelectorAll("article[data-selection-key]")) {
    const selected = selectedItems.has(row.dataset.selectionKey);
    row.classList.toggle("is-selected", selected);
    // The row opens the item, so it is no toggle: the state is part of its name.
    const main = row.querySelector(".item-main");
    let state = main?.querySelector(".sr-only.item-selected-state");
    if (main && selected && !state) { state = element("span", t("selectedState"), "sr-only item-selected-state"); main.append(state); }
    else if (state && !selected) state.remove();
  }
}
function clearItemSelection() { selectedItems.clear(); selectionAnchor = null; updateItemSelection(); }
$("selection-clear").onclick = clearItemSelection;
$("selection-trash").onclick = () => attempt(async () => {
  const items = [...selectedItems.values()]; if (!items.length || selectionWorking) return;
  $("selection-menu").open = false;
  if (!await confirmDialog({ title: tn("moveItemsToTrashTitle", items.length), text: t("restoreFromTrashView"), confirm: t("moveToTrash"), danger: true })) return;
  const moved = [], failed = [], bar = $("selection-bar");
  bar.style.setProperty("--selection-top", `${document.querySelector("#vault .search-row").offsetHeight}px`);
  selectionWorking = true; bar.classList.add("is-working"); bar.setAttribute("aria-busy", "true");
  $("selection-clear").hidden = true; $("selection-menu").hidden = true; $("selection-progress-icon").hidden = false;
  const progress = done => { $("selection-count").textContent = t("movingProgress", done, items.length); bar.style.setProperty("--selection-progress", `${done / items.length * 100}%`); };
  progress(0);
  try {
    for (const item of items) {
      try {
        await request("mutate", { item: item.id, account: item.account || null, mutation: "delete" }); moved.push(item);
        const row = [...$("items").querySelectorAll("article[data-selection-key]")].find(candidate => candidate.dataset.selectionKey === selectionKey(item));
        if (row && bannerAnimated()) { row.style.height = `${row.offsetHeight}px`; void row.offsetHeight; row.classList.add("is-leaving"); }
      } catch (_) { failed.push(item.name); }
      progress(moved.length + failed.length);
    }
  } finally {
    selectionWorking = false; bar.classList.remove("is-working"); bar.removeAttribute("aria-busy"); bar.style.removeProperty("--selection-progress");
    $("selection-clear").hidden = false; $("selection-menu").hidden = false; $("selection-progress-icon").hidden = true;
  }
  await search();
  const undo = moved.length ? { label: t("undo"), run: async () => {
    let restored = 0; const restoreFailed = [];
    for (const item of moved) {
      noticeQuiet(t("restoringProgress", restored + restoreFailed.length, moved.length));
      try { await request("mutate", { item: item.id, account: item.account || null, mutation: "restore" }); restored++; }
      catch (_) { restoreFailed.push(item.name); }
    }
    await search();
    if (restoreFailed.length) message(t("restoredPartial", restored, moved.length, restoreFailed.join(", ")), true);
    else noticeOk(tn("restoredFromTrashCount", restored));
  } } : null;
  if (failed.length) message(t("movedPartial", moved.length, items.length, failed.join(", ")), true, undo);
  else noticeOk(tn("movedToTrashCount", moved.length), undo);
});
function itemRow(item, from) {
  const row = element("article"); const image = element("span", null, "item-icon");
  const fallback = item.type === "card"
    ? getCardBrandIcon(item.brand || item.username?.split(",")?.[0], item.name)
    : (item.passkeys ? "key" : (icons[item.type] || "note"));
  image.dataset.fallback = fallback; image.append(icon(fallback));
  // With several accounts, an emblem on the icon's corner says which one holds the item.
  const lead = element("span", null, "item-lead"); lead.append(image);
  // The primary account is the default one: its items carry no emblem. A search
  // of a single account does not tag its items, so the chosen one stands in.
  const account = item.account || $("account").value;
  if (account && accountNames.length > 1 && account !== primaryAccount) {
    const emblem = element("span", account.slice(0, 2).toUpperCase(), "account-emblem"); const color = colorOf(account);
    emblem.style.setProperty("--account-color", color); emblem.style.setProperty("--emblem-text", accountTextColor(color)); emblem.title = account; emblem.setAttribute("aria-label", t("accountLabel", account));
    lead.append(emblem);
  }
  row.append(lead);
  if (preference.favicons && item.iconOrigin) { image.dataset.origin = item.iconOrigin; faviconObserver.observe(image); }
  const main = button("", async () => { if (from === "health") healthScroll = document.querySelector("main").scrollTop; await openDetail(item.id, item.deleted, from); }, "item-main");
  if (!from && !item.deleted && !item.remote) {
    main.title = t("shiftClickToSelect");
    const key = selectionKey(item); row.dataset.selectionKey = key;
    const selectionItem = { id: item.id, name: item.name, account: item.account || $("account").value || null };
    row.addEventListener("click", event => {
      if (selectionWorking) { event.preventDefault(); event.stopPropagation(); return; }
      if (event.target.closest(".item-actions") || !(event.shiftKey || event.ctrlKey || event.metaKey || selectedItems.size)) return;
      event.preventDefault(); event.stopPropagation();
      const rows = [...$("items").querySelectorAll("article[data-selection-key]")];
      if (event.shiftKey && selectionAnchor && rows.some(candidate => candidate.dataset.selectionKey === selectionAnchor)) {
        const start = rows.findIndex(candidate => candidate.dataset.selectionKey === selectionAnchor), end = rows.indexOf(row);
        for (const candidate of rows.slice(Math.min(start, end), Math.max(start, end) + 1)) selectedItems.set(candidate.dataset.selectionKey, candidate.rbwSelectionItem);
      } else if (selectedItems.has(key) && !event.shiftKey) selectedItems.delete(key);
      else selectedItems.set(key, selectionItem);
      if (!event.shiftKey || !selectionAnchor) selectionAnchor = key;
      updateItemSelection();
    }, true);
    row.rbwSelectionItem = selectionItem;
  }
  const title = element("div", null, "item-title");
  if (item.favorite) { const star = icon("star"); star.classList.add("favorite-icon"); title.append(star); }
  title.append(highlighted("strong", item.name, item.nameRanges));
  // Master password re-prompt: viewing or filling this item asks for the master password.
  if (item.protected) { const badge = element("span", null, "protected-icon"); badge.title = t("asksForMasterPassword"); const lock = icon("lock"); lock.setAttribute("aria-hidden", "true"); badge.append(lock, element("span", t("asksForMasterPasswordSr"), "sr-only")); title.append(badge); }
  // Archived and trashed items can show up beside live ones (search, the trash view).
  const status = item.deleted ? [t("trash"), "trash"] : item.archived ? [t("archivedStatus"), "archive"] : null;
  if (status) {
    const badge = element("span", null, "item-status"); badge.dataset.status = status[1]; badge.append(icon(status[1]), status[0]);
    title.append(badge); row.classList.add("is-inactive");
  }
  main.append(title, highlighted("small", item.username || labels[item.type], item.username ? item.userRanges : null));
  // What else matched the search (URI, notes, folder, custom fields).
  for (const hit of Array.isArray(item.hits) ? item.hits : []) {
    const line = highlighted("small", hit.text, hit.ranges, "item-hit");
    line.prepend(element("span", hit.label, "item-hit-label"));
    main.append(line);
  }
  row.append(main);
  const autofillExcluded = Array.isArray(preference.autofillExcludedItems) && preference.autofillExcludedItems.includes(item.id);
  if (autofillExcluded) title.append(element("small", t("autofillOff"), "item-autofill-disabled"));
  const actions = element("div", null, "item-actions");
  if (item.deleted) actions.append(
    actionButton(t("restore"), "undo", async () => { await restoreItem(item.id); await search(); }),
    actionButton(t("deletePermanently"), "trash", async () => { if (await purgeItem(item.id, item.name)) await search(); }, "danger"));
  else {
    if (!autofillExcluded && (item.matched || (item.type !== "login" && FILLABLE.includes(item.type)))) { const fill = actionButton(t("fill"), "fill", async () => { try { await request("fill", { item: item.id, type: item.type }); flashCopied(fill, "", "ok"); } catch (_) { flashCopied(fill, "", "error"); } }); fill.title = t("fill"); fill.classList.add("item-fill"); fill.setAttribute("aria-label", t("fillItem", item.name)); actions.append(fill); }
    const field = item.type === "login" ? "password" : item.type === "card" ? "number" : item.type === "identity" ? "email" : ({ ssh_key: "public_key", bank_account: "iban", drivers_license: "license_number", passport: "passport_number" })[item.type] || "notes";
    const copy = actionButton(t("copy"), "copy", () => copyField(item.id, field, true, copy)); copy.title = t("copy"); copy.setAttribute("aria-label", t("copyValueLabel", copyNames[field] || t("fieldGeneric"))); actions.append(copy);
    const menu = element("details", null, "menu"); const summary = element("summary"); summary.append(icon("more")); summary.setAttribute("aria-label", t("actionsFor", item.name)); menu.append(summary);
    const entries = element("div");
    menu.addEventListener("toggle", () => {
      if (menu.open) {
        for (const other of document.querySelectorAll("details.menu[open]")) {
          if (other !== menu) other.open = false;
        }
        const rect = summary.getBoundingClientRect();
        const menuHeight = entries.offsetHeight || 220;
        const spaceBelow = window.innerHeight - rect.bottom;
        const spaceAbove = rect.top;
        if (spaceBelow < menuHeight + 10 && spaceAbove > spaceBelow) {
          menu.classList.add("drop-up");
        } else {
          menu.classList.remove("drop-up");
        }
      } else {
        menu.classList.remove("drop-up");
      }
    });
    entries.addEventListener("click", event => {
      if (event.target.closest("button")) menu.open = false;
    });
    // Fill the active page from here; "and save" also adds the page's URL to the login.
    if (!autofillExcluded && FILLABLE.includes(item.type)) {
      entries.append(actionButton(t("autofill"), "fill", () => autofillItem(item.id, item.type)));
      if (item.type === "login" && !item.remote) entries.append(actionButton(t("autofillAndSave"), "plus", async () => { if (await autofillAndSave(item.id)) await search(); }));
    }
    entries.append(actionButton(t("viewItem"), "note", () => openDetail(item.id)));
    if (!item.remote) {
      entries.append(actionButton(t("edit"), "edit", async () => { await openDetail(item.id); editItem(); }));
      entries.append(actionButton(t("duplicate"), "copy", () => duplicateItem(item.id)));
    }
    if (item.type === "login") {
      entries.append(
        actionButton(t("copyUsername"), "identity", () => copyField(item.id, "username")),
        actionButton(t("copyPassword"), "key", () => copyField(item.id, "password")),
        actionButton(t("copyTotp"), "generator", () => copyField(item.id, "totp"))
      );
    }
    if (!item.remote) entries.append(actionButton(item.favorite ? t("removeFavorite") : t("favorite"), "star", async () => { await mutateItem(item.id, "favorite", item.favorite); await search(); }),
      actionButton(item.archived ? t("unarchive") : t("archive"), "archive", async () => { await mutateItem(item.id, "archive", item.archived, row); await search(); }),
      actionButton(t("moveToTrash"), "trash", async () => { if (!await confirmDialog({ title: t("moveItemToTrashTitle", item.name), text: t("restoreItemFromTrashView"), confirm: t("moveToTrash"), danger: true })) return; await mutateItem(item.id, "delete", false, row); await search(); }, "danger"));
    menu.append(entries); actions.append(menu);
  }
  row.append(actions); return row;
}
if (typeof window !== "undefined") window.itemRow = itemRow;
const copyNames = { password: t("fieldPassword"), username: t("fieldUsername"), totp: "TOTP", number: t("fieldCardNumber"), email: t("fieldEmail"), public_key: t("fieldPublicKey"), iban: "IBAN", license_number: t("fieldLabelLicenseNumber"), passport_number: t("fieldLabelPassportNumber"), notes: t("fieldNotes") };
// A copy button confirms in place (feedback.js); a toast is only used where
// there is no button to change, like the row's menu.
function flashCopied(trigger, text, kind = "ok") {
  const speed = { slow: 1.6, fast: 0.65 }[preference.animationSpeed] || 1;
  if (!stampResult(trigger, { kind, motion: bannerAnimated(), speed })) noticeOk(text);
}
async function copyValue(item, field) {
  const result = await request("copy", { item, field });
  if (typeof result?.clipboardText === "string") await navigator.clipboard.writeText(result.clipboardText);
}
async function copyField(item, field, allowFallback = false, trigger = null) {
  try {
    await copyValue(item, field);
    flashCopied(trigger, t("copiedValue", copyNames[field] || t("fieldGeneric")));
  } catch (err) {
    if (!allowFallback) throw err;
    if (field === "notes") {
      try {
        await copyValue(item, "custom/0");
        flashCopied(trigger, t("copiedValue", t("fieldGeneric")));
        return;
      } catch (_) {}
    } else if (field === "password") {
      for (const alt of ["totp", "username", "custom/0"]) {
        try {
          await copyValue(item, alt);
          flashCopied(trigger, t("copiedValue", copyNames[alt] || t("fieldGeneric")));
          return;
        } catch (_) {}
      }
    } else if (field === "iban") {
      try { await copyValue(item, "account_number"); } catch (_) { throw err; }
      flashCopied(trigger, t("copiedValue", t("fieldLabelAccountNumber")));
      return;
    }
    throw err;
  }
}
// With "Show favicons" on, a URI row starts with the site's favicon, or an
// Android logo for androidapp:// URIs (drawn locally; Play Store icons would
// mean asking Google about every app in the vault).
// A web URL from a vault URI. Like Bitwarden, a bare host such as
// "example.com" or "10.0.0.1:8443/path" counts as https.
function webUrl(value) {
  const text = String(value || "").trim();
  if (!text || /\s/.test(text)) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
  if (!hasScheme && !/^[^/:?#@]+\.[^/:?#@]+(:\d+)?([/?#]|$)/.test(text)) return null;
  try {
    const url = new URL(hasScheme ? text : `https://${text}`);
    return ["http:", "https:"].includes(url.protocol) ? url : null;
  } catch (_) { return null; }
}
function uriIcon(uri, row, stillCurrent) {
  if (/^androidapp:/i.test(uri)) {
    const badge = element("span", null, "uri-icon uri-icon-android"); badge.title = t("androidApp");
    badge.append(icon("android")); row.prepend(badge); return;
  }
  const url = webUrl(uri);
  if (!url) return;
  // A globe stands in until (or unless) the favicon loads.
  const placeholder = element("span", null, "uri-icon uri-icon-placeholder"); placeholder.append(icon("globe")); row.prepend(placeholder);
  request("favicon", { origin: url.origin }).then(favicon => {
    if (!favicon || !stillCurrent()) return;
    const image = element("img", null, "uri-icon"); image.src = favicon; image.alt = "";
    image.onload = () => placeholder.replaceWith(image); // a broken image keeps the globe
  }).catch(() => {});
}
let fieldLabelCount = 0;
function detailField(label, value, item, field, hidden = false, isUrl = false) {
  const section = element("div", null, "field"), labelId = `field-label-${++fieldLabelCount}`;
  const labelText = element("span", label); labelText.id = labelId; section.append(labelText);
  section.setAttribute("role", "group"); section.setAttribute("aria-labelledby", labelId);
  const row = element("div", null, "field-value");
  let input, textDisplay;
  // A focusable text block is a read-only textbox named by the label (an aria-label on a plain div is ignored).
  const textBlock = text => { const block = element("div", text, "field-text-wrapped"); block.tabIndex = 0; block.setAttribute("role", "textbox"); block.setAttribute("aria-readonly", "true"); block.setAttribute("aria-multiline", "true"); block.setAttribute("aria-labelledby", labelId); return block; };
  if (hidden) {
    input = element("input"); input.readOnly = true; input.value = value; input.type = "password"; input.setAttribute("aria-labelledby", labelId); row.append(input);
  } else {
    textDisplay = textBlock(value); row.append(textDisplay);
  }
  const actions = element("div", null, "field-actions");
  if (hidden) {
    let revealed = false;
    const showBtn = actionButton(t("show"), "eye", () => {
      revealed = !revealed;
      if (revealed) {
        showBtn.replaceChildren(icon("eye-off")); showBtn.title = t("hide"); showBtn.setAttribute("aria-label", t("hide"));
        if (input) input.hidden = true;
        if (!textDisplay) { textDisplay = textBlock(value); row.prepend(textDisplay); }
        else textDisplay.hidden = false;
      } else {
        showBtn.replaceChildren(icon("eye")); showBtn.title = t("show"); showBtn.setAttribute("aria-label", t("show"));
        if (textDisplay) textDisplay.hidden = true;
        if (input) input.hidden = false;
      }
    }, "icon");
    actions.append(showBtn);
  }
  const visitUrl = isUrl ? webUrl(value) : null;
  if (visitUrl) {
    const visitBtn = actionButton(t("visitWebsite"), "popout", () => { api.tabs.create({ url: visitUrl.href }); }, "icon");
    actions.append(visitBtn);
  }
  if (field) {
    const copyBtn = actionButton(t("copy"), "copy", () => copyField(item, field, false, copyBtn), "icon");
    actions.append(copyBtn);
  }
  row.append(actions); section.append(row); return section;
}
function noteField(text, item) {
  const section = element("section", null, "field note-field"); const toolbar = element("div", null, "note-toolbar"); toolbar.append(element("strong", t("notes")));
  const content = element("div", null, "markdown"); let raw = false;
  const render = () => {
    if (raw) { content.replaceChildren(element("pre", text)); return; }
    const fragment = DOMPurify.sanitize(marked.parse(text, { gfm: true, breaks: true }), {
      RETURN_DOM_FRAGMENT: true, USE_PROFILES: { html: true }, FORBID_TAGS: ["img", "style", "form", "input", "button", "textarea", "select", "video", "audio", "source"], FORBID_ATTR: ["style", "id", "name", "src", "srcset", "background", "poster", "ping"],
    });
    for (const link of fragment.querySelectorAll("a")) {
      const href = link.getAttribute("href") || "";
      if (!/^(https?:|mailto:)/i.test(href)) { link.replaceWith(...link.childNodes); continue; }
      link.target = "_blank"; link.rel = "noopener noreferrer"; link.referrerPolicy = "no-referrer";
    }
    content.replaceChildren(fragment);
  };
  const toggle = actionButton(t("plainText"), "note", async () => { raw = !raw; toggle.replaceChildren(icon("note"), element("span", raw ? t("markdown") : t("plainText"))); render(); });
  const copyNotes = actionButton(t("copy"), "copy", () => copyField(item, "notes", false, copyNotes)); toolbar.append(toggle, copyNotes); section.append(toolbar, content); render(); return section;
}
function totpField(item) {
  const section = element("div", null, "field totp-field"); section.append(element("span", "TOTP"));
  const row = element("div", null, "field-value"); const code = element("div", "••• •••", "totp-code");
  const actions = element("div", null, "field-actions");
  const copy = actionButton(t("copyTotp"), "copy", () => copyField(item, "totp", false, copy), "icon"); copy.disabled = true;
  actions.append(copy); row.append(code, actions);
  const countdown = element("small", t("generatingCode"), "hint");
  // A continuously shrinking bar, like the inline dialogs' auto-close progress.
  const progress = element("div", null, "totp-progress"); progress.setAttribute("role", "progressbar"); progress.setAttribute("aria-label", t("totpValidity"));
  const fill = element("span", null, "totp-progress-fill"); progress.append(fill);
  section.append(row, countdown, progress);
  let state;
  const current = () => section.isConnected && currentPage === "detail" && currentItem === item && unlocked;
  const tick = async () => {
    if (!current()) return;
    if (document.hidden) { totpTimer = setTimeout(tick, 1000); return; }
    try {
      if (!state || state.expiresAt * 1000 <= Date.now()) {
        copy.disabled = true; code.textContent = "••• •••";
        state = await request("totp", { item });
        if (!current()) return;
        code.textContent = /^\d{6}$/.test(state.code) ? `${state.code.slice(0, 3)} ${state.code.slice(3)}` : state.code;
        copy.disabled = false;
      }
      const left = Math.max(0, state.expiresAt - Date.now() / 1000), remaining = Math.ceil(left);
      countdown.textContent = t("secondsRemaining", remaining);
      progress.setAttribute("aria-valuemax", String(state.period)); progress.setAttribute("aria-valuenow", String(remaining));
      fill.style.transform = `scaleX(${Math.min(1, left / state.period)})`; progress.classList.toggle("is-expiring", remaining <= 5);
    } catch (_) {
      if (!current()) return;
      state = null; code.textContent = t("unavailable"); copy.disabled = true; countdown.textContent = t("couldNotGenerateTotp");
    }
    if (current()) totpTimer = setTimeout(tick, state ? 250 : 3000);
  };
  // The detail DOM is attached by the caller in the current task.
  totpTimer = setTimeout(tick, 0); return section;
}
function revealButton(input) {
  const toggle = actionButton(t("show"), "eye", () => {
    const area = input.tagName === "TEXTAREA", reveal = area ? input.classList.contains("is-masked") : input.type === "password";
    if (area) input.classList.toggle("is-masked", !reveal); else input.type = reveal ? "text" : "password";
    toggle.replaceChildren(icon(reveal ? "eye-off" : "eye"));
    toggle.title = reveal ? t("hide") : t("show"); toggle.setAttribute("aria-label", toggle.title); toggle.setAttribute("aria-pressed", String(reveal));
  }, "icon reveal-secret"); toggle.setAttribute("aria-controls", input.id); toggle.setAttribute("aria-pressed", "false"); return toggle;
}
// Archive, favorite and trash changes: say what happened, offer Undo where it
// hides the item, and slide the row out of the list when it leaves the view.
const MUTATION_NOTICES = {
  favorite: wasSet => wasSet ? t("removedFromFavorites") : t("addedToFavorites"),
  archive: wasSet => wasSet ? t("unarchived") : t("archived"),
  delete: () => t("movedToTrash")
};
async function mutateItem(item, mutation, wasSet, row = null) {
  await request("mutate", { item, mutation });
  const undo = mutation === "favorite" ? null : { label: t("undo"), run: async () => {
    await request("mutate", { item, mutation: mutation === "delete" ? "restore" : mutation });
    noticeOk(mutation === "delete" ? t("restoredFromTrash") : wasSet ? t("archived") : t("unarchived"));
    await refresh();
  } };
  noticeOk(MUTATION_NOTICES[mutation](wasSet), undo);
  // Rows leave the list when the change takes the item out of the current view.
  const view = $("view").value;
  const leaves = mutation === "delete" ? view !== "vault"
    : mutation === "archive" && (wasSet ? view === "archive" : ["home", "favorites"].includes(view));
  if (row && leaves && bannerAnimated()) {
    row.style.height = `${row.offsetHeight}px`; void row.offsetHeight; row.classList.add("is-leaving");
    await new Promise(resolve => setTimeout(resolve, 260));
  }
}
// Trash actions: restore, or delete for good after confirming.
async function restoreItem(item) {
  await request("mutate", { item, mutation: "restore" }); noticeOk(t("restoredFromTrash"));
}
async function purgeItem(item, name) {
  if (!await confirmDialog({ title: t("deleteItemPermanentlyTitle", name), text: t("cannotBeUndone"), confirm: t("deletePermanently"), danger: true })) return false;
  await request("mutate", { item, mutation: "purge" }); noticeOk(t("deletedPermanently")); return true;
}
// `trashed` opens an item from the trash: read-only, without copy actions
// (the native host only serves those for items outside the trash).
async function openDetail(item, trashed = false, from) {
  const current = ++epoch;
  const detail = await request("detail", { item, trashed }); if (current !== epoch) return;
  if (from !== undefined) detailFrom = from;
  currentItem = item; currentDetail = detail; show("detail");
  $("detail-header-actions").hidden = trashed || detail.remote === true;
  const copyable = field => trashed || detail.remote === true ? null : field;
  $("header-move").hidden = accountNames.length < 2 && !moveCollections(detail).length;
  // Filling the page applies to logins (and cards, identities and bank accounts) outside the trash.
  const itemType = detail.cipher.data.type;
  const fillable = !trashed && FILLABLE.includes(itemType);
  $("header-autofill").hidden = !fillable; $("header-autofill-save").hidden = !fillable || itemType !== "login";
  const content = $("detail-content");
  const data = detail.cipher.data;
  const title = element("h2", null, "detail-title");
  title.append(element("span", detail.cipher.name));
  if (detail.protected) { const badge = element("span", null, "protected-icon"); badge.title = t("asksForMasterPassword"); const lock = icon("lock"); lock.setAttribute("aria-hidden", "true"); badge.append(lock, element("span", t("asksForMasterPasswordSr"), "sr-only")); title.append(badge); }
  let trashBanner = null;
  if (trashed) {
    const banner = element("div", null, "trash-banner");
    const text = element("p"); text.append(icon("trash"), element("span", t("itemInTrash")));
    const actions = element("div", null, "trash-banner-actions");
    actions.append(
      actionButton(t("restore"), "undo", async () => { await restoreItem(item); await openDetail(item); }, ""),
      actionButton(t("deletePermanently"), "trash", async () => { if (await purgeItem(item, detail.cipher.name)) { show("vault"); await search(); } }, "danger"));
    banner.append(text, actions); trashBanner = banner;
  }
  const firstUri = (data.uris || []).map(uri => webUrl(uri.uri)).find(Boolean);
  content.replaceChildren(title, ...(trashBanner ? [trashBanner] : []));
  // Where the item lives: folder, account (with several) and collections.
  const collectionNames = (detail.collection_options || []).filter(c => detail.collection_ids?.includes(c.id)).map(c => c.name);
  const meta = [["folder", t("folderFilter"), detail.cipher.folder], ["vault", t("accountFilter"), accountNames.length > 1 ? detail.account : null], ["collections", collectionNames.length === 1 ? t("collectionFilter") : t("collectionsLabel"), collectionNames.join(", ")]].filter(([, , value]) => value);
  if (meta.length) {
    const row = element("div", null, "detail-meta");
    for (const [name, label, value] of meta) { const chip = element("span", null, "meta-chip"); if (name === "vault") chip.style.setProperty("--account-color", colorOf(value)); chip.title = `${label}: ${value}`; chip.append(icon(name), element("small", label), element("strong", value)); row.append(chip); }
    content.append(row);
  }
  if (preference.favicons && firstUri) {
    request("favicon", { origin: firstUri.origin }).then(favicon => {
      if (!favicon || current !== epoch || currentItem !== item) return;
      const image = element("img", null, "detail-favicon"); image.src = favicon; image.alt = "";
      image.onerror = () => image.remove(); title.prepend(image);
    }).catch(() => {});
  }
  const entries = Object.entries(data);
  const orderedEntries = data.type === "login"
    ? ["username", "password"].map(name => entries.find(([field]) => field === name)).filter(Boolean)
      .concat(entries.filter(([field]) => !["username", "password"].includes(field)))
    : data.type === "card"
      ? cardFieldOrder.map(name => entries.find(([field]) => field === name)).filter(Boolean)
        .concat(entries.filter(([field]) => !cardFieldOrder.includes(field)))
      : schema[data.type] ? [...entries].sort(([a], [b]) => schema[data.type].indexOf(a) - schema[data.type].indexOf(b)) : entries;
  for (const [field, value] of orderedEntries) {
    if (["type", "uris", "fido2_credentials", "totp"].includes(field) || value == null || value === "") continue;
    const label = fieldLabel(data.type, field);
    content.append(detailField(label, String(value), item, copyable(field), secret(field)));
  }
  if (data.totp && !trashed) content.append(totpField(item));
  if (data.uris?.length) {
    content.append(element("h3", t("uris")));
    for (const uri of data.uris) {
      const field = detailField(uri.match_type in uriMatchNames ? t("uriWithMatch", uriMatchNames[uri.match_type]) : "URI", uri.uri, item, null, false, true);
      if (preference.favicons) uriIcon(uri.uri, field.querySelector(".field-value"), () => current === epoch && currentItem === item);
      content.append(field);
    }
  }
  if (detail.cipher.notes) content.append(noteField(detail.cipher.notes, item));
  const itemData = detail.item_data || {};
  // Fields that carry item data (tags, a certificate, a GPG key, ...) are shown as that data below.
  const dataFields = new Set(itemData.fields || []);
  // Each field keeps its index among all the item's fields: copying asks the host for `custom/<index>`.
  const customFields = (detail.cipher.fields || []).map((field, index) => ({ ...field, originalIndex: index }))
    .filter(field => !isItemSetting(field) && !dataFields.has(field.originalIndex));
  const orderedCustomFields = data.type === "card"
    ? [...customFields].sort((left, right) => {
        const leftIsPin = left.name?.trim().toLowerCase() === "pin";
        const rightIsPin = right.name?.trim().toLowerCase() === "pin";
        return Number(leftIsPin) - Number(rightIsPin);
      })
    : customFields;
  for (const field of orderedCustomFields) {
    const sourceIndex = field.originalIndex;
    // Shown as the entries they point at (relationsSection) when the host knows them.
    if (detail.relations && isRelationField(field)) continue;
    if (field.type === "linked") { content.append(detailField(field.name || t("customField"), field.linked ? t("linkedTo", fieldLabel("login", field.linked)) : t("linkedToLogin"), item, null)); continue; }
    content.append(detailField(field.name || t("customField"), field.value || "", item, copyable(`custom/${sourceIndex}`), field.type === "hidden"));
  }
  for (const section of itemDataSections(itemData, item)) content.append(section);
  const relations = relationsSection(detail, item, trashed || detail.remote === true);
  if (relations) content.append(relations);
  if (detail.attachments?.length) {
    content.append(element("h3", t("attachmentsCount", detail.attachments.length)));
    for (const attachment of detail.attachments) {
      const row = element("div", null, "field attachment-row");
      const label = element("div", null, "attachment-info");
      label.append(icon("note"), element("strong", attachment.file_name || t("attachment")), element("small", attachment.size_name || (attachment.size ? t("bytes", attachment.size) : "")));
      row.append(label);
      if (!trashed) row.append(actionButton(t("download"), "download", async () => { const result = await request("attachment_download", { item, attachment: attachment.id }); noticeOk(t("savedTo", result.path)); }, "icon"));
      content.append(row);
    }
  }
  if (detail.passkeys.length) content.append(element("h3", detail.passkeys.length === 1 ? t("passkey") : t("passkeysCount", detail.passkeys.length)));
  for (const passkey of detail.passkeys) content.append(passkeyCard(passkey, () => current === epoch && currentItem === item));
  if (detail.history.length) { const history = element("details", null, "history-section"); const historyHeader = element("summary"); historyHeader.append(element("h3", t("passwordHistoryCount", detail.history.length)), icon("chevron-down")); history.append(historyHeader); for (const [index, entry] of detail.history.entries()) history.append(detailField(formatDate(entry.last_used_date), entry.password, item, copyable(`history/${index}`), true)); content.append(history); }
  // About the item, not one of its fields: footer lines. The ID is no secret, so copying skips the host's clipboard.
  const idLine = element("p", null, "detail-meta detail-id");
  const copyId = actionButton(t("copyItemId"), "copy", async () => { await navigator.clipboard.writeText(item); flashCopied(copyId, t("copiedValue", t("itemId"))); }, "icon");
  idLine.append(icon("hash"), element("span", t("itemId")), element("code", item), copyId);
  content.append(idLine);
  if (detail.revision) {
    const updated = element("p", null, "detail-meta detail-updated"); updated.title = formatDate(detail.revision);
    updated.append(icon("clock"), element("span", t("lastUpdated", relativeAge(detail.revision))));
    content.append(updated);
  }
  $("header-favorite-label").textContent = detail.favorite ? t("unfavorite") : t("favorite");
  $("header-favorite").classList.toggle("is-favorite", detail.favorite);
  $("header-archive-label").textContent = detail.archived ? t("unarchive") : t("archive");
}
// What an item's custom fields carry for rbw (or Keyguard): tags, an icon, an SSH key's certificate and
// bookmarks, a GPG key, an environment, passkey PRF secrets. The host decodes them (`detail.item_data`).
function itemDataSections(itemData, item) {
  const sections = [];
  const facts = [];
  if (itemData.tags?.length) facts.push(detailField(t("tags"), itemData.tags.join(", "), item, null));
  if (itemData.icon) facts.push(detailField(t("icon"), itemData.icon, item, null));
  if (itemData.passkey_prf) facts.push(detailField(t("passkeyPrf"), t("passkeyPrfSecrets", itemData.passkey_prf), item, null));
  sections.push(...facts);
  if (itemData.ssh_certificate || itemData.ssh_bookmarks?.length) {
    sections.push(element("h3", "SSH"));
    if (itemData.ssh_certificate) sections.push(detailField(t("sshCertificate"), itemData.ssh_certificate.trim(), item, null));
    for (const bookmark of itemData.ssh_bookmarks || []) sections.push(detailField(bookmark.name, bookmark.url, item, null));
  }
  const gpg = itemData.gpg_key;
  if (gpg) {
    sections.push(element("h3", t("gpgKey")));
    if (gpg.fingerprint) sections.push(detailField(t("fingerprint"), gpg.fingerprint, item, null));
    if (gpg.public_key) sections.push(detailField(t("publicKey"), gpg.public_key.trim(), item, null));
    if (gpg.private_key) sections.push(detailField(t("privateKey"), gpg.private_key.trim(), item, null, true));
    if (gpg.passphrase) sections.push(detailField(t("gpgPassphrase"), gpg.passphrase, item, null, true));
  }
  // References that give one of these fields (`<field>.ref`): from a field of this item (`#field`) or of another.
  const references = Object.entries(itemData.references || {});
  if (references.length) {
    sections.push(element("h3", t("fieldReferences")));
    for (const [name, reference] of references) {
      const status = reference.error ? ` (${reference.error})` : reference.resolved ? "" : ` (${t("referenceReadWhereUsed")})`;
      sections.push(detailField(referenceLabel(name), `→ ${reference.reference}${status}`, item, null));
    }
  }
  const environment = itemData.environment;
  if (environment) {
    sections.push(element("h3", t("environment")));
    for (const variable of environment.variables || []) {
      const source = variable.source || {};
      if (source.kind === "literal") sections.push(detailField(variable.name, source.value || "", item, null, true));
      else if (source.kind === "reference") sections.push(detailField(variable.name, t("environmentReference", source.field || t("password")), item, null));
      else sections.push(detailField(variable.name, source.kind === "unset" ? t("environmentUnset") : t("environmentUnsupported"), item, null));
    }
  }
  return sections;
}
// Relation fields: rbw's `dev.pschmitt.rbw.follows` (this login's password follows another login's) and
// `dev.pschmitt.rbw.link.N` (linked items), and the ones rbw also reads: `rbw.follows` (the old name) and
// Keyguard's item links (`keyguard.link.N`). Values are an item id or `keyguard://cipher/<uuid>`.
// Each only while its `features.*` switch is on.
function isRelationField(field) {
  const name = field.name || "";
  const honoured = (rbwFeatures.follows !== false && /^(dev\.pschmitt\.rbw\.(follows|follower\.[1-9]\d*)|rbw\.follows)$/.test(name))
    || (rbwFeatures.links !== false && /^dev\.pschmitt\.rbw\.link\.[1-9]\d*$/.test(name))
    || (rbwFeatures.links !== false && rbwFeatures.keyguardCompat?.enabled !== false && rbwFeatures.keyguardCompat?.links !== false && /^keyguard\.link\.[1-9]\d*$/.test(name));
  return (field.type === "text" || !field.type) && honoured
    && /^\s*(keyguard:\/\/cipher\/)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\s*$/i.test(field.value || "");
}
const followStatusKeys = { in_sync: "followInSync", drifted: "followDrifted", missing_leader: "followMissing", refused: "followRefused", loop: "followLoop" };
// One related item: opens it on click, with the follow status when there is one.
function relationRow(label, entry, status) {
  const row = element("button", null, "relation-row"); row.type = "button";
  row.append(element("small", label), element("strong", entry ? entry.name : t("missingItem")));
  if (status) row.append(element("span", t(followStatusKeys[status] || "followDrifted"), `relation-status is-${status.replace("_", "-")}`));
  if (entry) row.onclick = () => attempt(() => openDetail(entry.id));
  else row.disabled = true;
  return row;
}
// What the follow picker offers, by unique text: logins that look the same also show their site (newer
// hosts send it) and, if that is not enough, the start of their id.
function candidateLabels(candidates) {
  const count = texts => { const seen = new Map(); for (const text of texts) seen.set(text, (seen.get(text) || 0) + 1); return seen; };
  const named = candidates.map(candidate => candidate.user ? `${candidate.name} (${candidate.user})` : candidate.name);
  const names = count(named), sited = candidates.map((candidate, i) => names.get(named[i]) > 1 && candidate.site ? `${named[i]} · ${candidate.site}` : named[i]);
  const sites = count(sited), labels = new Map();
  candidates.forEach((candidate, i) => {
    let label = sites.get(sited[i]) > 1 ? `${sited[i]} · ${candidate.id.slice(0, 8)}` : sited[i];
    if (labels.has(label)) label = `${sited[i]} · ${candidate.id}`;
    labels.set(label, candidate);
  });
  return labels;
}
// What the item follows, what follows it and what it links to, with the controls to change that.
function relationsSection(detail, item, readOnly) {
  const relations = detail.relations || {};
  const candidates = detail.follow_candidates;
  const followers = relations.followers || [], links = relations.links || [], linkedFrom = relations.linked_from || [];
  const canFollow = !readOnly && Array.isArray(candidates);
  if (!relations.follows && !followers.length && !links.length && !linkedFrom.length && !canFollow) return null;
  const section = element("div", null, "relations");
  section.append(element("h3", t("relations")));
  const drifted = [relations.follows, ...followers].some(relation => relation && relation.status === "drifted");
  if (relations.follows) section.append(relationRow(t("follows"), relations.follows.leader, relations.follows.status));
  for (const follower of followers) section.append(relationRow(t("followedBy"), follower.follower, follower.status));
  for (const link of links) section.append(relationRow(t("linkedItem"), link));
  for (const link of linkedFrom) section.append(relationRow(t("linkedFrom"), link));
  if (readOnly) return section;
  const actions = element("div", null, "relation-actions");
  if (drifted) actions.append(actionButton(t("syncFollowers"), "refresh", async () => {
    const result = await request("sync_follows", { item, ...(detail.account ? { account: detail.account } : {}) }); noticeOk(tn("followersSynced", result.updated || 0)); await openDetail(item);
  }, ""));
  if (relations.follows) actions.append(actionButton(t("stopFollowing"), "close", async () => {
    await request("follow", { item, leader: null }); noticeOk(t("noLongerFollowing")); await openDetail(item);
  }, ""));
  if (canFollow && candidates.length) {
    const picker = element("div", null, "follow-picker"); picker.hidden = true;
    const input = element("input"); input.type = "search"; input.placeholder = t("followSearch"); input.setAttribute("aria-label", t("followSearch"));
    const list = element("datalist"); list.id = `follow-candidates-${++fieldLabelCount}`; input.setAttribute("list", list.id);
    const labels = candidateLabels(candidates);
    for (const label of labels.keys()) { const option = element("option"); option.value = label; list.append(option); }
    const confirm = actionButton(t("follow"), "check", async () => {
      const leader = labels.get(input.value) || labels.get(input.value.trim());
      if (!leader) throw new Error(t("followPickLogin"));
      await request("follow", { item, leader: leader.id }); noticeOk(t("nowFollowing", leader.name)); await openDetail(item);
    }, "");
    picker.append(input, list, confirm);
    const open = actionButton(relations.follows ? t("followAnother") : t("followPassword"), "link", async () => { picker.hidden = false; open.hidden = true; input.focus(); }, "");
    open.title = t("followPasswordHint");
    actions.append(open);
    section.append(actions, picker);
  } else section.append(actions);
  return section;
}
// Dates from the vault are ISO timestamps; show them in the user's locale.
function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(i18nLocale(), { dateStyle: "medium", timeStyle: "short" });
}
function relativeAge(value) {
  const date = new Date(value), seconds = (date.getTime() - Date.now()) / 1000;
  if (Number.isNaN(seconds)) return String(value);
  const units = [["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]];
  const [unit, size] = units.find(([, size]) => Math.abs(seconds) >= size) || [];
  if (!unit) return t("justNow");
  return new Intl.RelativeTimeFormat(i18nLocale(), { numeric: "auto" }).format(Math.round(seconds / size), unit);
}
function passkeyCard(passkey, stillCurrent) {
  const card = element("div", null, "field passkey-card");
  const emblem = element("div", null, "passkey-card-icon"); emblem.append(icon("key"));
  const text = element("div", null, "passkey-card-text");
  text.append(element("strong", passkey.rp || t("unknownSite")));
  if (passkey.user) text.append(element("span", passkey.user));
  const created = element("small", passkey.created ? t("createdOn", formatDate(passkey.created)) : t("creationDateUnknown"));
  if (passkey.created) created.title = t("createdOn", relativeAge(passkey.created));
  text.append(created);
  card.append(emblem, text);
  if (preference.favicons && passkey.rp) {
    request("favicon", { origin: `https://${passkey.rp}` }).then(favicon => {
      if (!favicon || !stillCurrent()) return;
      const image = element("img"); image.src = favicon; image.alt = "";
      image.onload = () => emblem.replaceChildren(image);
    }).catch(() => {});
  }
  return card;
}
let attachmentBusy = false;
async function attachmentOperation(item, operation) {
  if (attachmentBusy) throw new Error(t("waitForAttachment"));
  attachmentBusy = true; $("header-save-edit").disabled = true;
  try {
    await operation();
    const fresh = await request("detail", { item });
    if (currentPage !== "editor" || currentItem !== item) return;
    // Accept our attachment-only revision change, but preserve the guard if
    // another client also changed the editable fields while the editor was open.
    if (JSON.stringify(fresh.cipher) === JSON.stringify(currentDetail.cipher)
      && JSON.stringify(fresh.passkeys) === JSON.stringify(currentDetail.passkeys)) {
      if (editRevision === currentDetail.revision) editRevision = fresh.revision;
      currentDetail = fresh;
    }
    else message(t("itemChangedElsewhere"), true);
    renderAttachments(fresh, item);
  } finally { attachmentBusy = false; $("header-save-edit").disabled = false; }
}
function renderAttachments(detail, item) {
  const content = $("edit-attachments"); content.replaceChildren(element("h3", t("attachments")));
  if (!item) { content.append(element("p", t("saveBeforeAttachments"), "hint")); return; }
  content.append(element("p", t("attachmentChangesImmediate"), "hint"));
  for (const attachment of detail.attachments || []) {
    const row = element("div", null, "field"); row.append(element("p", `${attachment.file_name || t("attachment")} · ${attachment.size_name || attachment.size || ""}`));
    const actions = element("div", null, "actions");
    actions.append(actionButton(t("download"), "download", async () => { const result = await request("attachment_download", { item, attachment: attachment.id }); noticeOk(t("savedTo", result.path)); }), actionButton(t("delete"), "trash", async () => {
      if (!await confirmDialog({ title: t("deleteAttachmentTitle"), text: t("attachmentRemovedPermanently", attachment.file_name || t("theAttachment")), confirm: t("delete"), danger: true })) return;
      await attachmentOperation(item, () => request("attachment_delete", { item, attachment: attachment.id }));
    }, "danger")); row.append(actions); content.append(row);
  }
  const upload = element("input"); upload.type = "file"; upload.hidden = true; upload.setAttribute("aria-label", t("uploadAttachment"));
  upload.onchange = () => attempt(async () => {
    const file = upload.files[0]; if (!file) return;
    await attachmentOperation(item, async () => {
      const token = await request("upload_begin", { item, name: file.name, size: file.size });
      try {
        for (let offset = 0; offset < file.size; offset += 192 * 1024) {
          const bytes = new Uint8Array(await file.slice(offset, offset + 192 * 1024).arrayBuffer());
          let text = ""; for (const byte of bytes) text += String.fromCharCode(byte);
          await request("upload_chunk", { token, offset, data: btoa(text) });
        }
        await request("upload_finish", { token }); noticeOk(t("attachmentUploaded"));
      } finally { await request("upload_cancel", { token }).catch(() => {}); }
    });
  });
  content.append(upload, actionButton(t("addAttachment"), "upload", () => upload.click()));
}
function renderEditFields(data = {}) {
  const type = $("edit-type").value; $("edit-fields").replaceChildren();
  for (const name of schema[type]) {
    const label = element("label", fieldLabel(type, name)); const input = element(name === "private_key" || name === "public_key" ? "textarea" : "input");
    input.id = `field-${name}`; putText(input, data[name]); input.autocomplete = "off"; input.spellcheck = false;
    if (isoDates.includes(name)) input.placeholder = "YYYY-MM-DD";
    if (input.tagName === "INPUT") input.type = secret(name) ? "password" : "text";
    else if (secret(name)) input.classList.add("is-masked"); // a textarea has no password type: CSS hides the text
    if (input.type === "password" || input.classList.contains("is-masked")) {
      const row = element("div", null, "editor-secret"); row.append(input);
      if (name === "password") {
        const generate = actionButton(t("generatePassword"), "generator", async () => {
          input.value = await request("generate");
          noticeOk(t("generatedPasswordAdded"));
        }, "icon");
        generate.classList.add("generate-password"); row.append(generate);
      }
      if (name === "totp") {
        const scan = actionButton(t("scanQrOnPage"), "qr", async () => {
          input.value = await scanPageQr(api);
          input.dispatchEvent(new Event("input", { bubbles: true }));
          noticeOk(t("totpKeyRead"));
        }, "icon");
        scan.classList.add("scan-qr"); row.append(scan);
      }
      row.append(revealButton(input)); label.append(row);
    } else label.append(input);
    $("edit-fields").append(label);
  }
  $("uri-label").hidden = type !== "login";
  $("edit-advanced").hidden = !FILLABLE.includes(type);
}
// Per-URI match detection, as in Bitwarden. "Default" follows this browser's
// override of rbw's defaultUriMatch (see the add-on options).
const uriMatchNames = { domain: t("baseDomain"), host: t("host"), starts_with: t("startsWith"), exact: t("exact"), regular_expression: t("regularExpression"), never: t("never") };
function uriMatchSelect(value = "") {
  const select = element("select", null, "uri-match"); select.setAttribute("aria-label", t("matchDetection"));
  select.append(new Option(t("default"), ""), ...Object.entries(uriMatchNames).map(([key, name]) => new Option(name, key)));
  select.value = value in uriMatchNames ? value : "";
  return select;
}
function addUri(uri = {}) {
  const row = element("div", null, "uri-row");
  const input = element("input", null, "uri-input"); input.value = uri.uri || ""; input.placeholder = "https://example.com"; input.spellcheck = false; input.setAttribute("aria-label", t("websiteUri"));
  // The site's favicon (or the Android icon for androidapp://) leads the URI; it follows what's typed.
  const lead = element("span", null, "uri-edit-icon"); let iconTimer, iconToken = 0;
  const refreshIcon = () => {
    const token = ++iconToken; lead.replaceChildren();
    const value = input.value.trim();
    if (value.startsWith("androidapp:") || preference.favicons) uriIcon(value, lead, () => token === iconToken);
    if (!lead.childElementCount) { const globe = element("span", null, "uri-icon uri-icon-placeholder"); globe.append(icon("globe")); lead.append(globe); }
  };
  input.addEventListener("input", () => { clearTimeout(iconTimer); iconTimer = setTimeout(refreshIcon, 400); });
  refreshIcon();
  const top = element("div", null, "uri-top"); top.append(lead, input);
  // Match detection and remove sit on a line below the URI.
  const meta = element("div", null, "uri-meta");
  meta.append(element("span", t("matchDetection"), "uri-meta-label"), uriMatchSelect(uri.match_type || ""), actionButton(t("removeUri"), "trash", () => row.remove(), "icon danger"));
  row.append(top, meta);
  $("edit-uris").append(row);
  return input;
}
async function labelUriDefaults() {
  const [prefs, policy] = await Promise.all([request("preferences"), request("agent_settings")]);
  // Defaults also include rbw's own host-and-subdomains matching, which a
  // single URI cannot select (its "domain" is Bitwarden's base domain).
  const defaultNames = { ...uriMatchNames, domain: t("domainAndSubdomains"), base_domain: t("baseDomain") };
  const uriDefaultName = defaultNames[prefs.uriMatchDefault || policy.defaultUriMatch] || defaultNames.domain;
  $("uri-default").textContent = t(prefs.uriMatchDefault ? "uriDefaultOverride" : "uriDefaultRbw", uriDefaultName);
}
$("add-uri").onclick = () => addUri().focus();
$("add-current-uri").onclick = () => attempt(async () => {
  const item = currentItem;
  const page = await currentWebsite();
  if (currentPage !== "editor" || currentItem !== item || editSaving || $("edit-type").value !== "login") return;
  if (!page) throw new Error(t("openHttpPageFirst"));
  const inputs = [...$("edit-uris").querySelectorAll(".uri-input")];
  const existing = inputs.find(input => input.value.trim() === page.uri);
  if (existing) {
    existing.focus();
    message(t("uriAlreadyListed"));
    return;
  }
  const empty = inputs.find(input => !input.value.trim() && !input.closest(".uri-row").querySelector(".uri-match").value);
  if (empty) {
    empty.value = page.uri;
    empty.dispatchEvent(new Event("input", { bubbles: true }));
    empty.focus();
  } else {
    addUri({ uri: page.uri }).focus();
    rememberEditDraft();
  }
});
$("uri-apply-all").append(new Option(t("default"), ""), ...Object.entries(uriMatchNames).map(([key, name]) => new Option(name, key)));
$("uri-apply-all").onchange = () => {
  if ($("uri-apply-all").value !== "keep") for (const select of document.querySelectorAll(".uri-match")) select.value = $("uri-apply-all").value;
  $("uri-apply-all").value = "keep";
};
// Form controls change line breaks: an <input> drops them, a <textarea> turns CRLF into LF. What was loaded is
// kept, so a value that nobody touched is saved exactly as it was.
const loadedTexts = new WeakMap();
function putText(input, text) {
  input.value = text || "";
  loadedTexts.set(input, { text: text || "", shown: input.value });
}
function readText(input) {
  const loaded = loadedTexts.get(input), value = input.value;
  if (!loaded) return value;
  if (value === loaded.shown) return loaded.text;
  return loaded.text.includes("\r\n") && !/(^|[^\r])\n/.test(loaded.text) ? value.replace(/\r?\n/g, "\r\n") : value;
}
function addCustom(field = {}) {
  const card = element("div", null, "custom-card");
  const header = element("div", null, "custom-card-header");
  const nameLabel = element("label", null, "custom-name-label");
  nameLabel.append(element("span", t("fieldNameKey"), "custom-mini-label"));
  const name = element("input", null, "custom-name-input");
  name.placeholder = t("fieldNamePlaceholder");
  putText(name, field.name);
  name.setAttribute("aria-label", t("customFieldName"));
  nameLabel.append(name);
  const removeBtn = actionButton(t("removeField"), "trash", () => card.remove(), "icon danger remove-custom-btn");
  header.append(nameLabel, removeBtn);

  const body = element("div", null, "custom-card-body");
  // A linked field only points at the login's username or password. It is
  // never created here, and an existing one goes back to the host untouched
  // (`linked`); a host that omits `linked` must not get one saved as a copy.
  if (field.type === "linked") {
    card.dataset.linked = field.linked || "";
    body.append(element("p", field.linked ? t("linkedTo", fieldLabel("login", field.linked)) : t("linkedFieldUnknown"), "custom-linked"));
    card.append(header, body); $("custom-fields").append(card); return;
  }
  const valueLabel = element("label", null, "custom-value-label");
  valueLabel.append(element("span", t("value"), "custom-mini-label"));
  const multiline = field.type !== "boolean" && /[\r\n]/.test(field.value || "");
  const value = element(multiline ? "textarea" : "input", null, "custom-value-input");
  if (multiline) value.rows = 3;
  value.placeholder = t("value"); value.spellcheck = false;
  putText(value, field.type === "boolean" ? "" : field.value);
  // A textarea has no password type: CSS hides the text.
  const mask = hidden => { if (multiline) value.classList.toggle("is-masked", hidden); else value.type = hidden ? "password" : "text"; };
  mask(field.type === "hidden");
  value.setAttribute("aria-label", t("customFieldValue"));
  value.id = `custom-secret-${crypto.randomUUID()}`;
  const valueRow = element("div", null, "editor-secret"); const reveal = revealButton(value); reveal.hidden = field.type !== "hidden";
  valueRow.append(value, reveal); valueLabel.append(valueRow);
  // A boolean is a checkbox, stored as "true" or "false".
  const check = element("input", null, "custom-bool-input"); check.type = "checkbox"; check.checked = field.value === "true"; check.setAttribute("aria-label", t("customFieldValue"));
  const checkLabel = element("label", null, "custom-value-label custom-bool-label"); checkLabel.append(element("span", t("value"), "custom-mini-label"), check);
  const showValue = kind => { valueLabel.hidden = kind === "boolean"; checkLabel.hidden = kind !== "boolean"; };
  showValue(field.type);

  const typeLabel = element("label", null, "custom-type-label");
  typeLabel.append(element("span", t("type"), "custom-mini-label"));
  const type = element("select", null, "custom-type-select");
  for (const [kind, name] of [["text", t("text")], ["hidden", t("customTypeHidden")], ["boolean", t("customTypeBoolean")]]) {
    type.append(new Option(name, kind));
  }
  type.value = field.type || "text";
  type.setAttribute("aria-label", t("customFieldType"));
  type.onchange = () => {
    if (type.value === "boolean") check.checked = value.value === "true";
    mask(type.value === "hidden"); reveal.hidden = type.value !== "hidden"; reveal.replaceChildren(icon("eye")); reveal.title = t("show"); reveal.setAttribute("aria-label", t("show")); reveal.setAttribute("aria-pressed", "false");
    showValue(type.value);
  };
  typeLabel.append(type);

  body.append(valueLabel, checkLabel, typeLabel);
  card.append(header, body);
  $("custom-fields").append(card);
}
// The editor's folder: a select of the account's folders (from the last
// search), "No folder", or "New folder…", which reveals a name field; saving
// an unknown name creates that folder.
const NEW_FOLDER = "\u0000new";
function fillFolderSelect(names, selected) {
  const sorted = [...new Set(names.concat(selected ? [selected] : []))]
    .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  const select = $("edit-folder-select");
  select.replaceChildren(new Option(t("noFolder"), ""), ...sorted.map(folder => new Option(folder, folder)), new Option(t("newFolderOption"), NEW_FOLDER));
  select.value = selected;
}
function setEditFolder(name) {
  fillFolderSelect([...$("folder-list").options].map(option => option.value), name);
  $("edit-folder").value = ""; $("edit-folder").required = false; $("edit-folder-new").hidden = true;
  // The editor can open before any search filled the list; fetch it.
  request("folders", { method: "list" }).then(list => {
    const select = $("edit-folder-select");
    if (select.value === NEW_FOLDER) return;
    fillFolderSelect(list.map(folder => folder.name), select.value);
  }).catch(() => {});
}
function editFolder() {
  const select = $("edit-folder-select");
  if (select.value !== NEW_FOLDER) return select.value || null;
  return $("edit-folder").value.trim() || null;
}
$("edit-folder-select").onchange = () => {
  const creating = $("edit-folder-select").value === NEW_FOLDER;
  $("edit-folder-new").hidden = !creating; $("edit-folder").required = creating;
  if (creating) $("edit-folder").focus();
  updatePlacementSummary();
};
// Collections are edited with the item, not in the read-only view. A
// personal item moves into an organization's collection from the Move
// dialog instead.
function renderEditCollections(detail) {
  const box = $("edit-collections"); box.replaceChildren();
  if (!currentItem || !detail?.org_id || !detail?.collection_options?.length) return;
  box.append(element("span", t("collections"), "placement-label"));
  const card = element("div", null, "settings-card switch-list");
  for (const collection of detail.collection_options) {
    const row = element("label", null, "switch-row"); const input = element("input", null, "switch"); input.type = "checkbox"; input.value = collection.id; input.dataset.name = collection.name; input.checked = (detail.collection_ids || []).includes(collection.id);
    row.append(element("span", collection.name), input); card.append(row);
  }
  box.append(card);
}
// A new item can be created straight in collections of one organization;
// none keeps it in the personal vault. The choice is per account, so it is
// offered again when the account changes.
let newCollectionsGeneration = 0;
// The choice while its switches are not there (still loading, or the list failed to load): neither a draft nor
// a save may take that for "personal vault".
let unlistedCollections = [];
async function renderNewCollections(chosen = []) {
  const box = $("edit-collections"), generation = ++newCollectionsGeneration; box.replaceChildren();
  unlistedCollections = chosen;
  if (currentItem) return;
  let options;
  try { options = await request("collections", $("edit-account-row").hidden ? {} : { account: $("edit-account").value }); } catch (_) { return; }
  if (generation !== newCollectionsGeneration || currentItem || !Array.isArray(options) || !options.length) {
    if (generation === newCollectionsGeneration && Array.isArray(options)) unlistedCollections = [];
    updatePlacementSummary(); return;
  }
  // The list comes sorted by organization: each one gets a heading.
  const card = element("div", null, "settings-card switch-list");
  let org = null;
  for (const collection of options) {
    if (collection.org_id !== org) { org = collection.org_id; card.append(element("div", collection.organization || t("organization"), "placement-group")); }
    const row = element("label", null, "switch-row"); const input = element("input", null, "switch"); input.type = "checkbox"; input.value = collection.id; input.dataset.org = collection.org_id; input.dataset.name = collection.name; input.checked = chosen.includes(collection.id);
    // An item belongs to one organization: ticking a collection unticks those of the others.
    input.onchange = () => { if (input.checked) for (const other of card.querySelectorAll("input")) if (other.dataset.org !== collection.org_id) other.checked = false; };
    row.append(element("span", collection.name), input); card.append(row);
  }
  unlistedCollections = [];
  box.append(element("span", t("collections"), "placement-label"), card, element("p", t("newItemCollectionsHint"), "hint"));
  updatePlacementSummary();
}
$("edit-account").addEventListener("change", () => { renderAccountPicker(); updatePlacementSummary(); if (!currentItem) renderNewCollections(); });
// The type as tiles above the name: it decides which fields follow. The
// hidden select stays the source of truth.
const TYPE_TILES = [["login", "login", "key"], ["card", "card", "card"], ["identity", "identity", "identity"], ["secure_note", "secureNote", "note"], ["ssh_key", "sshKey", "terminal"], ["bank_account", "bankAccount", "bank"], ["drivers_license", "driversLicense", "license"], ["passport", "passport", "passport"]];
function renderTypeTiles() {
  const select = $("edit-type");
  $("edit-type-tiles").replaceChildren(...TYPE_TILES.map(([value, key, name]) => {
    const tile = element("button", null, "type-tile"); tile.type = "button"; tile.disabled = select.disabled;
    tile.setAttribute("aria-pressed", String(select.value === value));
    tile.append(icon(name), element("span", t(key)));
    tile.onclick = () => { if (select.disabled || select.value === value) return; select.value = value; select.onchange(); };
    return tile;
  }));
}
// Where a new item goes: one pill per account, in its color.
function renderAccountPicker() {
  const select = $("edit-account");
  $("edit-account-picker").replaceChildren(...[...select.options].map(({ value: name }) => {
    const pill = element("button", null, "account-pill"); pill.type = "button";
    pill.setAttribute("role", "radio"); pill.setAttribute("aria-checked", String(select.value === name));
    pill.style.setProperty("--account-color", colorOf(name));
    pill.append(element("span", null, "dot"), element("span", name));
    if (accountStates.find(state => state.name === name)?.unlocked === false) { const lock = icon("lock"); lock.setAttribute("aria-label", t("locked")); pill.title = t("locked"); pill.append(lock); }
    pill.onclick = () => { if (select.value === name) return; select.value = name; select.dispatchEvent(new Event("change", { bubbles: true })); };
    return pill;
  }));
}
// The collapsed card's summary: account, collections and folder as chips.
function updatePlacementSummary() {
  const chips = [];
  const chip = (name, text, color, title = text) => {
    const el = element("span", null, "meta-chip"); el.title = title;
    if (color) { el.style.setProperty("--account-color", color); el.append(element("span", null, "dot")); } else el.append(icon(name));
    el.append(element("strong", text)); chips.push(el);
  };
  const account = currentItem ? (accountNames.length > 1 ? currentDetail?.account : null) : ($("edit-account-row").hidden ? null : $("edit-account").value);
  if (account) chip("vault", account, colorOf(account));
  const inputs = [...$("edit-collections").querySelectorAll("input")], chosen = inputs.filter(input => input.checked).map(input => input.dataset.name);
  // Several collections show as the first one and a count, so the summary stays one line.
  if (chosen.length) chip("collections", chosen.length > 1 ? `${chosen[0]} +${chosen.length - 1}` : chosen[0], null, chosen.join(", "));
  else if (inputs.length && !currentItem) chip("collections", t("personalVault"));
  chip("folder", editFolder() || t("noFolder"));
  $("edit-placement-summary").replaceChildren(...chips);
}
$("edit-collections").addEventListener("change", updatePlacementSummary);
$("edit-folder").addEventListener("input", updatePlacementSummary);
// A required field inside the closed card could not be shown otherwise.
$("edit-folder").addEventListener("invalid", () => { $("edit-placement").open = true; });
function editedCollections() {
  const inputs = [...$("edit-collections").querySelectorAll("input")];
  return inputs.length ? inputs.filter(input => input.checked).map(input => input.value) : null;
}
// A new item's collections.
function chosenCollections() { return editedCollections() || unlistedCollections; }
async function currentWebsite() {
  for (const query of [{ active: true, currentWindow: true }, { active: true, lastFocusedWindow: true }]) {
    let tab;
    try { [tab] = await api.tabs.query(query); } catch (_) { continue; }
    if (!/^https?:\/\//.test(tab?.url || "")) continue;
    const url = new URL(tab.url);
    // Query strings and fragments can contain sign-in tokens.
    return { uri: `${url.origin}${url.pathname}`, name: tab.title?.trim() || url.hostname.replace(/^www\./, "") };
  }
  return null;
}
async function newLoginForPage(password = null) {
  const page = await currentWebsite();
  return { name: page?.name || "", data: { type: "login", password, uris: page ? [{ uri: page.uri }] : [] } };
}
function editItem(fresh = false, draft = null, defaults = null) {
  if (fresh) { currentItem = null; currentDetail = null; }
  const cipher = draft?.cipher || currentDetail?.cipher || defaults || { name: "", data: { type: "login" } };
  putText($("edit-name"), cipher.name); setEditFolder(cipher.folder || ""); putText($("edit-notes"), cipher.notes);
  // New items choose their account; existing ones stay where they are.
  $("edit-account-row").hidden = !!currentItem || accountNames.length < 2;
  if (!$("edit-account-row").hidden) { fillAccountSelect($("edit-account"), null, draft?.account); renderAccountPicker(); }
  $("edit-type").value = cipher.data.type; $("edit-type").disabled = !!currentDetail?.passkeys.length; renderTypeTiles();
  $("edit-placement").open = false;
  $("edit-uris").replaceChildren(); for (const uri of cipher.data.uris || []) addUri(uri);
  if (!$("edit-uris").children.length) addUri();
  labelUriDefaults().catch(() => {});
  // rbw's own settings of the item are fields too (`dev.pschmitt.rbw.…`): known ones get a switch instead.
  // Item data (tags, certificates, GPG keys, environments, PRF secrets; `detail.item_data.fields`) is kept
  // unchanged and not listed, so a save can neither break nor drop it.
  // A new item (a duplicate, or its resumed draft) says itself which of its fields those are.
  const dataIndexes = new Set((currentItem ? currentDetail?.item_data?.fields : draft?.dataFields) || []);
  keptFields = ((currentItem ? currentDetail?.cipher : cipher)?.fields || []).filter((_, index) => dataIndexes.has(index));
  const kept = field => keptFields.some(other => other.name === field.name && other.value === field.value && other.type === field.type);
  // References (`<field>.ref`) get rows of their own; saving replaces them.
  const type = cipher.data.type;
  keptFields = keptFields.filter(field => !referenceName(field, type));
  $("edit-references").replaceChildren();
  for (const field of cipher.fields || []) { const name = referenceName(field, type); if (name) addReference(name, field.value); }
  $("custom-fields").replaceChildren(); for (const field of cipher.fields || []) if (!isItemSetting(field) && !kept(field) && !referenceName(field, type)) addCustom(field);
  refreshReferences();
  $("edit-item-data-hint").hidden = !keptFields.length;
  $("edit-passkey-skip-password").checked = itemSettingOn(cipher.fields, ITEM_SKIP_PASSWORD);
  $("edit-passkey-skip-password").closest(".switch-row").hidden = rbwFeatures.passkeySkipPasswordField === false;
  $("edit-ssh-present").value = itemSettingValue(cipher.fields, ITEM_SSH_PRESENT);
  showSshPresent();
  // Autofill exclusion is a browser preference keyed by item ID, so new items get it after saving.
  $("edit-no-autofill").checked = !!currentItem && (draft ? draft.noAutofill : Array.isArray(preference.autofillExcludedItems) && preference.autofillExcludedItems.includes(currentItem));
  $("edit-no-autofill").disabled = !currentItem;
  $("edit-reprompt").checked = cipher.reprompt === true;
  $("edit-no-autofill-hint").textContent = currentItem ? t("noAutofillHintExisting") : t("noAutofillHintNew");
  removedPasskeys = new Set(draft?.removePasskeys || []);
  renderEditPasskeys();
  renderAttachments(currentDetail, currentItem);
  if (currentItem) renderEditCollections(currentDetail); else renderNewCollections(draft?.collections || []);
  updatePlacementSummary();
  renderEditFields(cipher.data); show("editor"); $("edit-name").focus();
  // A resumed draft keeps the revision it started from, so saving still
  // refuses to overwrite changes made elsewhere in the meantime.
  editRevision = draft ? draft.revision : currentDetail?.revision || null;
  editBase = draft ? "" : JSON.stringify(editorDraft());
}
// One unsaved edit survives closing the popup. The background page keeps it
// in memory until it is saved, cancelled or restarted, or the vault locks.
let editBase = null, editRevision = null, draftTimer;
let removedPasskeys = new Set(), keptFields = [];
function renderEditPasskeys() {
  const content = $("edit-passkeys");
  content.replaceChildren();
  const passkeys = currentDetail?.passkeys || [];
  if (!passkeys.length) return;
  content.append(element("h3", t("passkeys")));
  for (const passkey of passkeys) {
    const row = element("div", null, "field"), actions = element("div", null, "actions");
    const removed = removedPasskeys.has(passkey.index);
    row.append(element("p", [passkey.rp, passkey.user].filter(Boolean).join(" · ")));
    row.append(element("p", removed ? t("willBeRemoved") : passkey.created ? t("createdOn", formatDate(passkey.created)) : t("creationDateUnknown"), "hint"));
    if (Number.isInteger(passkey.index)) {
      actions.append(actionButton(removed ? t("undoRemoval") : t("removePasskey"), removed ? "close" : "trash", async () => {
        if (removed) removedPasskeys.delete(passkey.index);
        else {
          if (!await confirmDialog({ title: t("removePasskeyTitle"), text: t("removePasskeyText"), confirm: t("markForRemoval"), danger: true })) return;
          removedPasskeys.add(passkey.index);
        }
        renderEditPasskeys();
        rememberEditDraft();
      }, removed ? "" : "danger"));
    }
    row.append(actions);
    content.append(row);
  }
}
function editorCipher() {
  const type = $("edit-type").value; const data = { type };
  for (const name of schema[type]) data[name] = readText($(`field-${name}`)) || null;
  if (type === "login") data.uris = [...$("edit-uris").children].map(row => ({ uri: row.querySelector(".uri-input").value.trim(), match_type: row.querySelector(".uri-match").value || undefined })).filter(uri => uri.uri);
  const fields = [...$("custom-fields").children].map(card => {
    const nameInput = card.querySelector(".custom-name-input"), valueInput = card.querySelector(".custom-value-input");
    const name = nameInput ? readText(nameInput) : "";
    if (card.dataset.linked !== undefined) return { name, value: "", type: "linked", linked: card.dataset.linked || undefined };
    const type = card.querySelector(".custom-type-select")?.value || "text";
    return { name, value: type === "boolean" ? String(card.querySelector(".custom-bool-input")?.checked === true) : valueInput ? readText(valueInput) : "", type };
  });
  // A reference replaces the field's own value (and its `.v1.part.N` chunks).
  const references = [...$("edit-references").children].map(row => ({ name: row.querySelector(".reference-name").dataset.wanted, value: row.querySelector(".reference-value").value.trim() }))
    .filter(reference => reference.name && reference.value);
  // One for a field that this item type lacks (the type was changed) stays as it is and replaces nothing.
  const replaced = references.filter(reference => referableFor(type).some(([name]) => name === reference.name)).map(reference => RBW_PREFIX + reference.name);
  fields.push(...keptFields.filter(field => !replaced.some(base => field.name === base || (field.name || "").startsWith(`${base}.v1.`))));
  fields.push(...references.map(reference => ({ name: `${RBW_PREFIX}${reference.name}.ref`, value: reference.value, type: "text" })));
  if (rbwFeatures.passkeySkipPasswordField !== false && $("edit-passkey-skip-password").checked) fields.push({ name: ITEM_SKIP_PASSWORD, value: "true", type: "boolean" });
  if (rbwFeatures.sshAgentPresentField !== false && type === "ssh_key" && $("edit-ssh-present").value) fields.push({ name: ITEM_SSH_PRESENT, value: $("edit-ssh-present").value, type: "boolean" });
  return { name: readText($("edit-name")), folder: editFolder(), notes: readText($("edit-notes")) || null, data, fields, ...($("edit-reprompt").checked ? { reprompt: true } : {}) };
}
function editorDraft() {
  const cipher = editorCipher();
  return { account: $("edit-account-row").hidden ? null : $("edit-account").value, item: currentItem, revision: editRevision, cipher, removePasskeys: [...removedPasskeys], noAutofill: $("edit-no-autofill").checked,
    ...(currentItem ? {} : { collections: chosenCollections(), dataFields: cipher.fields.flatMap((field, index) => keptFields.includes(field) ? [index] : []) }) };
}
function rememberEditDraft() {
  clearTimeout(draftTimer);
  if (currentPage !== "editor" || editSaving || editBase === null) return;
  const draft = editorDraft();
  request("save_edit_draft", { draft: JSON.stringify(draft) === editBase ? null : draft }).catch(() => {});
}
// Leaving the editor with changes asks first; the same exit again (or the
// notification's Discard) confirms.
const discardText = t("discardChanges");
async function leaveEditor(go) {
  const asked = !$("message").hidden && $("message-text").textContent === discardText;
  if (currentPage !== "editor" || editBase === null || asked || JSON.stringify(editorDraft()) === editBase) { if (asked) message(""); await go(); return; }
  message(discardText, false, { label: t("discard"), run: go });
}
function forgetEditDraft() {
  clearTimeout(draftTimer); editBase = null;
  request("save_edit_draft", { draft: null }).catch(() => {});
}
for (const type of ["input", "change", "click"]) $("edit-form").addEventListener(type, () => { clearTimeout(draftTimer); draftTimer = setTimeout(rememberEditDraft, 300); });
window.addEventListener("pagehide", rememberEditDraft);
document.addEventListener("visibilitychange", () => { if (document.hidden) rememberEditDraft(); });
async function resumeEditDraft(draft) {
  try {
    if (draft.item) await openDetail(draft.item);
  } catch (_) {
    forgetEditDraft(); message(t("draftNotResumed"), true); return;
  }
  const changed = !!draft.item && draft.revision !== currentDetail?.revision;
  editItem(!draft.item, draft);
  noticeOk(changed ? t("draftResumedChanged") : t("draftResumed"), {
    label: t("restart"), run: async () => { forgetEditDraft(); if (draft.item) { await openDetail(draft.item); editItem(); } else editItem(true, null, await newLoginForPage()); noticeOk(t("restartedFromCurrent")); }
  });
}
let editSaving = false;
// Saving waits for rbw to write and sync, which can take a few seconds, so
// show progress and lock the form instead of leaving the popup looking stuck.
function setEditSaving(active) {
  editSaving = active;
  const save = $("header-save-edit");
  // Keep the button's width, so "Saving…" does not make the header jump.
  if (active) save.style.minWidth = `${save.offsetWidth}px`; else save.style.minWidth = "";
  save.classList.toggle("is-saving", active);
  save.disabled = active || attachmentBusy; $("header-cancel-edit").disabled = active;
  save.replaceChildren(...(active ? [element("span", null, "spinner"), ` ${t("saving")}`] : [icon("check"), ` ${t("save")}`]));
  $("editor").classList.toggle("is-saving", active); $("editor").inert = active;
  $("editor").setAttribute("aria-busy", String(active));
}
$("edit-form").onsubmit = event => { event.preventDefault(); if (editSaving) return; attempt(async () => {
  if (attachmentBusy) throw new Error(t("waitBeforeSaving"));
  setEditSaving(true);
  try {
    const cipher = editorCipher(), type = cipher.data.type;
    // Saving would drop the link and keep a plain empty field.
    if (cipher.fields.some(field => field.type === "linked" && !field.linked)) throw new Error(t("linkedFieldNotSupported"));
    const collections = currentItem ? editedCollections() : null, before = currentDetail?.collection_ids || [];
    const newCollections = currentItem ? [] : chosenCollections();
    await request("save", { item: currentItem, revision: editRevision, cipher, remove_passkeys: [...removedPasskeys], ...(!currentItem && !$("edit-account-row").hidden ? { account: $("edit-account").value } : {}), ...(newCollections.length ? { collections: newCollections } : {}) });
    // The item itself is saved by now. If a later step fails, the item's
    // revision has moved on: take the new one, or the next Save would claim
    // the item changed, and say what was and was not saved.
    const failed = [];
    if (collections && (collections.length !== before.length || collections.some(id => !before.includes(id)))) {
      try { await request("set_collections", { item: currentItem, collections }); } catch (error) { failed.push([reason => t("savedButCollections", reason), error]); }
    }
    if (currentItem && FILLABLE.includes(type)) {
      const excluded = new Set(Array.isArray(preference.autofillExcludedItems) ? preference.autofillExcludedItems : []);
      if ($("edit-no-autofill").checked) excluded.add(currentItem); else excluded.delete(currentItem);
      if (excluded.size !== (preference.autofillExcludedItems || []).length) {
        try { preference = await request("set_preferences", { preferences: { autofillExcludedItems: [...excluded] } }); } catch (error) { failed.push([reason => t("savedButAutofill", reason), error]); }
      }
    }
    if (failed.length) {
      if (currentItem) { try { const saved = await request("detail", { item: currentItem }); currentDetail = saved; editRevision = saved.revision; } catch (_) { /* the next Save reports it */ } }
      const [what, error] = failed[0];
      throw new Error(what(error?.message || error), { cause: error });
    }
    noticeOk(t("savedAndSynced")); await refresh();
  } finally { setEditSaving(false); }
}); };
async function suggestions() {
  const area = $("suggestions"); area.replaceChildren();
  for (const pending of await request("pending")) area.append(actionButton(pending.method === "create" ? t("savePasskeyOrigin", pending.origin) : t("signInOrigin", pending.origin), "key", () => showApproval(pending.id)));
  // Save suggestions that were dismissed or expired stay here until saved or
  // dismissed. Their passwords never leave the background page.
  const unsaved = await request("unsaved_logins").catch(() => []);
  if (!unsaved.length) return;
  area.append(element("h3", t("unsavedLoginsCount", unsaved.length)));
  for (const entry of unsaved) {
    const row = element("article", null, "unsaved-login"), main = element("div", null, "item-main"), actions = element("div", null, "item-actions");
    main.append(element("strong", entry.host), element("small", entry.update ? t("unsavedChangedPassword", entry.username || t("noUsername"), entry.update.name) : t("unsavedNewLogin", entry.username || t("noUsername"))));
    const target = element("select", null, "save-account"); target.setAttribute("aria-label", t("saveToAccount"));
    if (accountNames.length > 1 && !entry.update) fillAccountSelect(target); else target.hidden = true;
    const apply = async (item, text) => { await request("unsaved_login_apply", { id: entry.id, item, ...(!item && !target.hidden ? { account: target.value } : {}) }); noticeOk(text); await refresh(); };
    if (entry.update) actions.append(actionButton(t("updateName", entry.update.name), "check", () => apply(entry.update.id, t("updatedName", entry.update.name)), "icon"));
    actions.append(actionButton(entry.update ? t("saveAsNewLogin") : t("saveLogin"), entry.update ? "plus" : "check", () => apply(null, t("savedLoginFor", entry.host)), "icon"));
    actions.append(actionButton(t("dismiss"), "close", async () => { await request("unsaved_login_dismiss", { id: entry.id }); await suggestions(); }, "icon"));
    row.append(icon("key"), main, target, actions); area.append(row);
  }
}
// One page: the site, the matching accounts (a click signs in with that one,
// after the master password when the site requires verification), another
// authenticator, or cancel. The chosen row shows the progress.
// While a finger is awaited (`scanning`), Cancel stays and stops the scan.
function setApprovalBusy(busy, text = null, scanning = false) {
  $("approval-items").classList.toggle("is-busy", busy);
  $("approval-alternatives").hidden = busy && !scanning; $("use-device").hidden = scanning;
  if (text != null) { $("approval-description").textContent = text; $("approval-description").classList.remove("is-done"); }
}
async function showApproval(id) {
  approvalId = id; show("approval"); $("approval-items").replaceChildren();
  const pending = (await request("pending")).find(p => p.id === id);
  if (!pending) { approvalId = null; noticeWarn(t("passkeyExpired")); show(unlocked ? "vault" : "locked"); return; }
  const create = pending.method === "create";
  const host = new URL(pending.origin).host;
  $("title").textContent = create ? t("passkeyRegistrationRequested") : t("passkeyLoginRequested");
  $("approval-title").textContent = create ? t("savePasskey") : t("signInWithPasskey");
  $("approval-emblem").replaceChildren(icon("key"));
  request("favicon", { origin: pending.origin }).then(favicon => {
    if (!favicon || approvalId !== id) return;
    const image = document.createElement("img"); image.src = favicon; image.alt = "";
    $("approval-emblem").replaceChildren(image);
  }).catch(() => {});
  const intro = create ? t("savePasskeyFor", pending.user || t("thisAccount")) : t("chooseAccountToContinue");
  $("approval-verification").hidden = true; $("approval-items").classList.remove("is-verifying");
  $("approval-password").value = ""; $("approval-password").type = "password";
  $("approval-reveal").replaceChildren(icon("eye")); $("approval-reveal").title = t("show"); $("approval-reveal").setAttribute("aria-label", t("show"));
  setApprovalBusy(false, intro);
  if (!unlocked) { $("unlock-password").focus(); return; }
  const result = await request("passkey_choices", { request: id });
  const state = (row, content) => row.querySelector(".passkey-choice-state").replaceChildren(content);
  const reset = row => {
    row.classList.remove("is-selected"); state(row, icon("chevron-left"));
    $("approval-items").classList.remove("is-verifying"); $("approval-verification").hidden = true;
    setApprovalBusy(false, intro);
  };
  const complete = async (row, item, replacement, password = null, fingerprint = false) => {
    if (fingerprint && fingerprintPort) return;
    $("approval-verification").hidden = true; $("approval-items").classList.remove("is-verifying");
    row.classList.add("is-selected"); state(row, element("span", null, "spinner"));
    // As for an unlock: closing the popup drops the port, which ends the scan.
    if (fingerprint) { fingerprintPort = api.runtime.connect({ name: "rbw-fingerprint" }); fingerprintCancelled = false; }
    setApprovalBusy(true, fingerprint ? t("touchSensor") : create ? t("savingPasskey") : row.dataset.username ? t("signingInAs", row.dataset.username) : t("signingIn"), fingerprint);
    try { await request("passkey_approve", { request: id, item, password, fingerprint, replaceCredential: replacement?.credential_id }); }
    catch (err) { reset(row); if (fingerprint && fingerprintCancelled && err.message !== t("passkeyNotRemoved")) return; throw err; }
    finally { if (fingerprint) { fingerprintPort.disconnect(); fingerprintPort = null; } }
    setApprovalBusy(true);
    row.classList.add("is-done"); state(row, icon("check"));
    $("approval-description").textContent = create ? t("passkeySaved") : t("signedIn"); $("approval-description").classList.add("is-done");
    // Let the checkmark show before the popup closes.
    await new Promise(resolve => setTimeout(resolve, 600));
    await finishApproval(t("passkeyCompleted"), "success");
  };
  const approve = async (item, row, replacement) => {
    if (replacement && !await confirmDialog({
      title: t("replacePasskeyTitle"),
      text: replacement.username ? t("replacePasskeyTextUser", pending.rp || host, replacement.username) : t("replacePasskeyText", pending.rp || host),
      confirm: t("replacePasskey"), danger: true
    })) return;
    // The item's own setting (`dev.pschmitt.rbw.passkey.skipPassword`) does the same for it alone.
    const itemSkips = !!item && result.items.some(entry => entry.id === item && entry.skipPassword === true);
    if (pending.verification !== "required" || passkeyAssumeVerified || itemSkips) return complete(row, item, replacement);
    // Required WebAuthn verification comes after choosing the account: an
    // unlocked agent alone is never reported as user verification unless
    // the user opted in (`passkeyAssumeVerified`).
    row.classList.add("is-selected");
    $("approval-items").classList.add("is-verifying"); $("approval-verification").hidden = false;
    $("approval-description").textContent = t("verifyItIsYou", row.dataset.name);
    $("approval-password").focus();
    $("approval-fingerprint").hidden = !passkeyFingerprint;
    $("approval-fingerprint").onclick = () => { $("approval-password").value = ""; attempt(() => complete(row, item, replacement, null, true)); };
    $("approval-verify-back").onclick = () => { $("approval-password").value = ""; reset(row); };
    $("approval-verification").onsubmit = event => {
      event.preventDefault(); const password = $("approval-password").value; $("approval-password").value = "";
      attempt(() => complete(row, item, replacement, password));
    };
  };
  $("approval-reveal").onclick = () => { const input = $("approval-password"); const reveal = input.type === "password"; input.type = reveal ? "text" : "password"; $("approval-reveal").replaceChildren(icon(reveal ? "eye-off" : "eye")); $("approval-reveal").title = reveal ? t("hide") : t("show"); $("approval-reveal").setAttribute("aria-label", $("approval-reveal").title); };
  const choice = (name, username, item, isNew = false, iconOrigin = null, replacement = null) => {
    let row;
    row = button("", () => approve(item, row, replacement), "passkey-choice");
    row.dataset.name = name;
    row.dataset.username = username || "";
    const emblem = element("span", null, "passkey-choice-icon"); emblem.append(icon(isNew ? "plus" : "key"));
    const text = element("span", null, "passkey-choice-text"); text.append(element("strong", name)); if (username) text.append(element("small", username));
    if (replacement) text.append(element("small", t("replaceExistingPasskey")));
    const trailing = element("span", null, "passkey-choice-state"); trailing.append(icon("chevron-left"));
    row.append(emblem, text, trailing);
    if (iconOrigin) request("favicon", { origin: iconOrigin }).then(favicon => {
      if (!favicon || !row.isConnected) return;
      const image = document.createElement("img"); image.src = favicon; image.alt = "";
      emblem.replaceChildren(image);
    }).catch(() => {});
    return row;
  };
  if (create) $("approval-items").append(choice(t("createNewLogin"), pending.user || t("saveInYourVault"), null, true, pending.origin));
  for (const item of result.items) {
    const replacements = result.replacementChoices?.filter(candidate => candidate.id === item.id && candidate.account === item.account) || [];
    if (replacements.length) {
      for (const candidate of replacements) {
        $("approval-items").append(choice(item.name, candidate.username || item.username, item.id, false, item.iconOrigin, candidate));
      }
    } else $("approval-items").append(choice(item.name, item.username || (create ? t("addToThisLogin") : ""), item.id, false, item.iconOrigin));
  }
  if (!create && !result.items.length) {
    $("approval-description").textContent = "";
    const empty = element("div", null, "passkey-empty"); empty.append(icon("key"), element("strong", t("noPasskeyFor", host)), element("p", t("tryAnotherAccount"), "hint")); $("approval-items").append(empty);
  }
}
async function declineApproval(fallback) {
  setApprovalBusy(true, fallback ? t("switchingAuthenticator") : t("cancelingPasskey"));
  try {
    await request("passkey_decline", { request: approvalId, ...(fallback ? { fallback: true } : {}) });
    await finishApproval(t("passkeyDeclined"));
  } catch (err) { setApprovalBusy(false, ""); throw err; }
}
$("use-device").onclick = () => attempt(() => declineApproval(true));
$("cancel-passkey").onclick = () => attempt(() => fingerprintPort ? cancelFingerprint() : declineApproval(false));
for (const action of ["lock", "sync"]) $(action).onclick = () => attempt(async () => { if (action === "lock" && !await confirmLock()) return; noticeQuiet(t("working")); await request(action); message(""); await refresh(); });
// The master password is tried on every locked account when "All accounts" is
// selected (accounts with a different password just stay locked); with one
// account chosen it unlocks that one.
async function unlockWithPassword(password) {
  const targets = $("account").value === "" ? accountStates.filter(account => !account.unlocked && !account.excluded).map(account => account.name) : [];
  if (targets.length < 2) { await request("unlock", { password }); return; }
  let unlockedAny = false, lastError;
  for (const name of targets) {
    try { await request("unlock", { password, account: name }); unlockedAny = true; } catch (error) { lastError = error; }
  }
  if (!unlockedAny) throw lastError;
}
$("unlock-form").onsubmit = event => {
  event.preventDefault();
  const password = $("unlock-password").value; $("unlock-password").value = "";
  attempt(async () => { await cancelFingerprint(); noticeQuiet(t("unlockingState")); await unlockWithPassword(password); lockedSeen = null; await refresh(); noticeOk(t("vaultUnlocked")); });
};
// Fingerprint unlock runs in rbw-browser (fprintd, then the enrolled keyring
// password); the popup only sees the outcome. The "rbw-fingerprint" port lets
// the background cancel the scan when this popup closes.
let fingerprintPort = null, fingerprintCancelled = false;
const fingerprintAutoStarted = new Set();
function fingerprintScanning(scanning) {
  $("unlock-fingerprint").disabled = scanning;
  $("unlock-fingerprint").classList.toggle("is-scanning", scanning);
  $("unlock-fingerprint-label").textContent = scanning ? t("touchSensor") : t("fingerprint");
}
async function cancelFingerprint() {
  if (!fingerprintPort) return;
  fingerprintCancelled = true;
  await request("cancel_unlock").catch(() => {});
}
async function fingerprintUnlock(account = null) {
  if (fingerprintPort) return;
  fingerprintPort = api.runtime.connect({ name: "rbw-fingerprint" }); fingerprintCancelled = false;
  if (account) noticeQuiet(t("touchSensorToUnlock", account)); else fingerprintScanning(true);
  try {
    await attempt(async () => {
      try { await request("unlock", account ? { fingerprint: true, account } : { fingerprint: true }); }
      catch (error) { if (fingerprintCancelled) return; throw error; }
      lockedSeen = null; await refresh();
      if (accountStates.every(a => a.unlocked || a.excluded)) { $("account-menu").hidden = true; $("account-details").open = false; }
      noticeOk(t("vaultUnlocked"));
    });
  } finally { fingerprintPort.disconnect(); fingerprintPort = null; if (!account) fingerprintScanning(false); }
}
$("unlock-fingerprint").onclick = () => fingerprintUnlock();
$("unlock").onclick = () => { show(approvalId ? "approval" : "locked"); $("account-menu").hidden = true; $("unlock-password").focus(); };
$("header-lock").onclick = $("lock").onclick;
// Syncs in place (the settings page stays open), spinning the icon meanwhile.
$("header-sync").onclick = () => attempt(async () => {
  const button = $("header-sync");
  button.classList.add("is-syncing"); button.disabled = true;
  try { await request("sync"); noticeOk(t("vaultSynced")); }
  finally { button.classList.remove("is-syncing"); button.disabled = !unlocked; }
});
let accountMenuTimer;
$("account-toggle").onclick = event => {
  clearTimeout(accountMenuTimer);
  // As Back it acts at once (no wait for a double click, which then does nothing).
  if (!$("back").hidden) { if (event.detail <= 1) attempt(navigateBack); return; }
  const toggle = () => { $("account-menu").hidden = !$("account-menu").hidden; };
  if (event.detail === 0) toggle();
  else if (event.detail === 1) accountMenuTimer = setTimeout(toggle, 250);
};
$("account-toggle").ondblclick = () => {
  if (!$("back").hidden) return;
  clearTimeout(accountMenuTimer); $("account-menu").hidden = true; remember();
  attempt(async () => {
    await api.windows.create({ url: api.runtime.getURL("popup.html?surface=window"), type: "popup", width: 460, height: 680 });
    if (document.documentElement.dataset.surface !== "window") window.close();
  });
};
$("account").onchange = () => attempt(async () => { await request("set_preferences", { preferences: { popupAccount: $("account").value } }); await refresh(); });
$("filter-toggle").onclick = () => { showFilters($("filters").hidden || !$("filters-clear").hidden); remember(); };
// Keyboard navigation: arrows move a highlight through the item cards (from
// the search field or the list), Enter opens the highlighted item and
// Shift+Enter fills it where filling is offered.
let activeRow = -1;
// Rows in a collapsed section are skipped.
const itemRows = () => [...$("items").querySelectorAll("article")].filter(row => !row.closest("details:not([open])"));
function highlightRow(index, focus) {
  const rows = itemRows(); activeRow = index >= 0 && rows.length ? Math.min(index, rows.length - 1) : -1;
  rows.forEach((row, i) => row.classList.toggle("is-active", i === activeRow));
  rows[activeRow]?.scrollIntoView({ block: "nearest" });
  if (focus) (rows[activeRow]?.querySelector(".item-main") || $("query")).focus({ preventScroll: true });
}
new MutationObserver(() => { activeRow = -1; }).observe($("items"), { childList: true });
$("vault").addEventListener("keydown", event => {
  if (currentPage !== "vault" || event.altKey || event.ctrlKey || event.metaKey) return;
  const inSearch = event.target === $("query"), row = event.target.closest?.("#items article");
  if (!inSearch && !row) return;
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    // In the search field the highlight moves while typing continues; in the
    // list, focus follows the rows (up from the first returns to search).
    const current = row ? itemRows().indexOf(row) : activeRow;
    highlightRow(current < 0 ? (event.key === "ArrowDown" ? 0 : -1) : current + (event.key === "ArrowDown" ? 1 : -1), !inSearch);
  } else if (event.key === "Enter" && (inSearch || event.shiftKey)) {
    const target = row || itemRows()[activeRow >= 0 ? activeRow : 0]; if (!target) return;
    event.preventDefault();
    (event.shiftKey ? target.querySelector(".item-fill") : target.querySelector(".item-main"))?.click();
  }
});
// Typing narrows what is already shown at once: a longer query only drops
// hits, so the list filters locally on the names and hits rbw returned, and
// rbw's own answer replaces it a moment later.
function localRanges(text, terms) {
  const lower = String(text || "").toLowerCase(), ranges = [];
  for (const term of terms) for (let at = lower.indexOf(term); at >= 0; at = lower.indexOf(term, at + term.length)) ranges.push([at, at + term.length]);
  ranges.sort((a, b) => a[0] - b[0]);
  return ranges.reduce((out, range) => { const last = out[out.length - 1]; if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]); else out.push(range); return out; }, []);
}
function narrowShown() {
  const query = $("query").value.trim().toLowerCase();
  if (!query) return;
  const complete = result => result && result.total <= result.limit;
  const source = lastRender?.query && query.startsWith(lastRender.query) && complete(lastRender.result) ? lastRender.result : null;
  if (!source) return;
  const terms = query.split(/\s+/).filter(Boolean);
  const items = source.items.flatMap(item => {
    const texts = [item.name, item.username, ...(Array.isArray(item.hits) ? item.hits.map(hit => hit.text) : [])].map(text => String(text || "").toLowerCase());
    if (!terms.every(term => texts.some(text => text.includes(term)))) return [];
    return [{ ...item, nameRanges: localRanges(item.name, terms), userRanges: localRanges(item.username, terms), hits: (item.hits || []).map(hit => ({ ...hit, ranges: localRanges(hit.text, terms) })).filter(hit => hit.ranges.length) }];
  });
  renderSearch({ ...source, items, total: items.length }, true);
}
// rbw-browser answers one request at a time, so searches sent per keystroke
// queue behind each other and the one for what was typed last comes last.
// One search runs at a time; whatever was typed meanwhile follows at once.
let typedSearch = null, typedAgain = false;
function searchTyped() {
  if (typedSearch) { typedAgain = true; return; }
  typedAgain = false;
  typedSearch = attempt(search).finally(() => { typedSearch = null; if (typedAgain) searchTyped(); });
}
$("query").oninput = () => { remember(); clearTimeout(timer); ++epoch; narrowShown(); if (typedSearch) typedAgain = true; else timer = setTimeout(searchTyped, 30); };
for (const chip of document.querySelectorAll("#filters .chip")) chip.onclick = () => attempt(async () => {
  if (["folder", "collection"].includes(chip.dataset.filter) && lastRender) await loadFacets(lastRender.result);
  showMenu(chip);
});
$("filters-clear").onclick = () => {
  for (const [id, value] of Object.entries({ view: "home", folder: "", collection: "", kind: "" })) $(id).value = value;
  // With several accounts "All accounts" is the default; picking it reloads the list itself.
  if (several() && $("account-filter").value) { $("account-filter").value = ""; $("account").value = ""; syncChips(); remember(); $("account").onchange(); return; }
  syncChips(); remember(); attempt(search);
};
document.addEventListener("pointerdown", event => { if (openMenu && !openMenu.menu.contains(event.target) && !openMenu.chip.contains(event.target)) closeMenu(); });
document.addEventListener("keydown", event => {
  if (!openMenu) return;
  if (event.key === "Escape") { event.stopPropagation(); openMenu.chip.focus(); closeMenu(); }
  else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault(); const items = [...openMenu.menu.querySelectorAll("button")], at = items.indexOf(document.activeElement);
    items[(at + (event.key === "ArrowDown" ? 1 : -1) + items.length) % items.length]?.focus();
  }
}, true);
$("add").onclick = () => attempt(async () => {
  if (currentPage === "send") { editSend(); return; }
  const cipher = await newLoginForPage();
  if (currentPage === "vault") editItem(true, null, cipher);
});
$("header-edit").onclick = () => editItem();
// A duplicate is a new item prefilled from the original; it exists once saved.
// Attachments and passkeys stay with the original.
async function duplicateItem(item) {
  const detail = await request("detail", { item });
  const cipher = { ...detail.cipher, name: t("copySuffix", detail.cipher.name) };
  editItem(true, { account: detail.account, revision: null, noAutofill: false, cipher, dataFields: detail.item_data?.fields });
}
$("header-duplicate").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  await duplicateItem(currentItem);
});
$("header-favorite").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  await mutateItem(currentItem, "favorite", currentDetail.favorite);
  await openDetail(currentItem);
});
$("header-archive").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  await mutateItem(currentItem, "archive", currentDetail.archived);
  await openDetail(currentItem);
});
// Fills the active page with an item.
async function autofillItem(item, type) {
  const n = await request("fill", { item, type });
  noticeOk(tn("filledFields", n));
}
// Like autofillItem, but first adds the page's URL (without query and
// fragment) to the login when it has no URI for that site yet, so it matches
// from now on. Returns whether a URI was added.
async function autofillAndSave(item, knownDetail = null) {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  let url; try { url = new URL(tab?.url || ""); } catch (error) { throw new Error(t("openHttpPageFirst"), { cause: error }); }
  if (!["http:", "https:"].includes(url.protocol)) throw new Error(t("openHttpPageFirst"));
  const detail = knownDetail || await request("detail", { item });
  const data = detail.cipher.data, uris = data.uris || [];
  const known = uris.some(entry => webUrl(entry.uri)?.hostname === url.hostname); // a scheme-less "example.com" counts too
  if (!known) await request("save", { item, revision: detail.revision, cipher: { ...detail.cipher, data: { ...data, uris: [...uris, { uri: `${url.origin}${url.pathname}` }] } } });
  const n = await request("fill", { item, type: data.type });
  noticeOk(known ? tn("filledFields", n) : tn("addedHostFilled", n, url.hostname));
  return !known;
}
$("header-autofill").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  await autofillItem(currentItem, currentDetail.cipher.data.type);
});
$("header-autofill-save").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  if (await autofillAndSave(currentItem, currentDetail)) await openDetail(currentItem);
});
// A personal item can move into any organization's collection of its
// account; an organization's item changes collections in the editor.
function moveCollections(detail) {
  return detail && !detail.org_id ? detail.collection_options || [] : [];
}
$("header-move").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  const from = currentDetail?.account, name = currentDetail?.cipher.name || t("thisItem");
  const accounts = accountNames.filter(account => account !== from).map(account => ({ value: `account:${account}`, label: account, group: t("accountsGroup"), text: t("copiedBetweenAccounts", from, account) }));
  const collections = [...moveCollections(currentDetail)].sort((a, b) => (a.organization || "").localeCompare(b.organization || "") || a.name.localeCompare(b.name)).map(collection => ({ value: `collection:${collection.id}`, label: collection.name, group: collection.organization || t("organization"), text: t("movesIntoOrganization", collection.organization || t("theOrganization"), collection.name) }));
  const choices = [...accounts, ...collections];
  if (!from || !choices.length) return;
  const to = await confirmDialog({ title: t("moveTitle", name), confirm: t("moveAction"), icon: "upload", choices, choiceLabel: `${t("moveTo")} ` });
  if (!to) return;
  if (to.startsWith("collection:")) {
    const collection = moveCollections(currentDetail).find(c => `collection:${c.id}` === to);
    await request("set_collections", { item: currentItem, collections: [collection.id] });
    noticeOk(t("movedToCollection", `${collection.organization ? `${collection.organization} · ` : ""}${collection.name}`)); await refresh();
    return;
  }
  const account = to.slice("account:".length);
  await request("move", { item: currentItem, to: account });
  noticeOk(t("movedToAccount", account, from)); await refresh();
});
$("header-delete").onclick = () => attempt(async () => {
  $("detail-menu").removeAttribute("open");
  if (!await confirmDialog({ title: t("moveThisItemToTrash"), text: t("restoreItemFromTrashView"), confirm: t("moveToTrash"), danger: true })) return;
  await mutateItem(currentItem, "delete", false);
  await refresh();
});
$("header-cancel-edit").onclick = () => attempt(() => leaveEditor(async () => {
  if (currentItem) await openDetail(currentItem);
  else await refresh();
}));
$("header-save-edit").onclick = () => $("edit-form").requestSubmit();
$("header-cancel-send").onclick = () => attempt(loadSends);
$("header-save-send").onclick = () => $("send-form").requestSubmit();

// The SSH agent setting only means something on an SSH key.
function showSshPresent() { $("edit-ssh-present-row").hidden = rbwFeatures.sshAgentPresentField === false || $("edit-type").value !== "ssh_key"; }
$("edit-type").onchange = () => { renderTypeTiles(); renderEditFields(); showSshPresent(); refreshReferences(); };
$("add-reference").onclick = () => addReference();
// One reference row: which field, and what gives it (#field, ITEM_ID#field or ITEM_ID).
function addReference(name = "", value = "") {
  const row = element("div", null, "reference-row");
  const select = element("select", null, "reference-name");
  select.setAttribute("aria-label", t("referenceField"));
  select.dataset.wanted = name;
  select.onchange = () => { select.dataset.wanted = select.value; };
  const input = element("input", null, "reference-value");
  input.placeholder = "#passphrase"; input.value = value; input.autocomplete = "off"; input.spellcheck = false;
  input.setAttribute("aria-label", t("reference"));
  row.append(select, input, actionButton(t("removeReference"), "trash", () => { row.remove(); refreshReferences(); }, "icon danger"));
  $("edit-references").append(row);
  refreshReferences();
}
// The rows offer the fields this item type holds; the block is hidden when there are none. A row for a field that
// only another type holds is hidden, never switched to another field.
function refreshReferences() {
  const available = referableFor($("edit-type").value);
  $("edit-references-block").hidden = !available.length;
  for (const select of $("edit-references").querySelectorAll(".reference-name")) {
    const wanted = select.dataset.wanted ||= available[0]?.[0] || "", offered = available.some(([name]) => name === wanted);
    select.closest(".reference-row").hidden = !offered;
    select.replaceChildren(...available.map(([name, , label]) => { const option = element("option", t(label)); option.value = name; return option; }));
    select.value = offered ? wanted : "";
  }
}
$("add-custom").onclick = () => addCustom();
async function navigateBack() { if (currentPage === "detail" && detailFrom === "health") { show("health"); document.querySelector("main").scrollTop = healthScroll; } else if (currentPage === "editor") await leaveEditor(() => currentItem ? openDetail(currentItem) : refresh()); else if (currentPage === "send-editor") await loadSends(); else if (currentPage === "settings" && vaultListed) show("vault"); else await refresh(); }
for (const el of document.querySelectorAll("#title-dropdown button")) el.onclick = () => attempt(async () => {
  $("title-menu").open = false;
  const tab = el.dataset.tab;
  await leaveEditor(async () => { if (tab === "vault") await refresh(); else if (tab === "send") await loadSends(); else show(tab); });
});
$("title-summary").onclick = event => {
  if ($("title-menu").classList.contains("is-disabled")) event.preventDefault();
};
// Menu keys: ArrowDown/Up on the title opens it, the arrows, Home and End move
// between the views, Escape closes it and returns to the title.
$("title-summary").setAttribute("aria-haspopup", "menu");
$("title-menu").addEventListener("keydown", event => {
  const views = [...document.querySelectorAll("#title-dropdown button")].filter(view => !view.hidden), from = views.indexOf(document.activeElement);
  if (event.key === "Escape" && $("title-menu").open) { event.preventDefault(); $("title-menu").open = false; $("title-summary").focus(); return; }
  const next = event.key === "Home" ? 0 : event.key === "End" ? views.length - 1 : event.key === "ArrowDown" ? from + 1 : event.key === "ArrowUp" ? from - 1 : null;
  if (next === null || $("title-menu").classList.contains("is-disabled")) return;
  event.preventDefault();
  if (!$("title-menu").open) { $("title-menu").open = true; (views.find(view => view.classList.contains("selected")) || views[0])?.focus(); return; }
  views[(next + views.length) % views.length]?.focus();
});
document.addEventListener("click", event => {
  if (!event.target.closest("#title-menu")) $("title-menu").open = false;
  for (const m of document.querySelectorAll("details.menu[open]")) {
    if (!m.contains(event.target)) m.open = false;
  }
});
window.addEventListener("keydown", event => {
  // Left arrow goes back from read-only subpages, like the header chevron.
  // Text controls keep it for the caret, and editors never discard edits on it.
  if (event.key === "ArrowLeft" && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey && !$("back").hidden && !["editor", "send-editor"].includes(currentPage)) {
    const target = event.target;
    if (target.isContentEditable || target.closest?.("input,textarea,select,details.menu[open]")) return;
    event.preventDefault(); attempt(navigateBack); return;
  }
  // Ctrl+C on the generator page copies the generated value, unless some text is selected.
  if ((event.key === "c" || event.key === "C") && (event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && currentPage === "generator" && !$("copy-generated").disabled) {
    const selected = window.getSelection()?.toString() || "";
    const field = event.target;
    const fieldSelected = typeof field?.selectionStart === "number" && field.selectionStart !== field.selectionEnd;
    if (!selected && !fieldSelected) { event.preventDefault(); $("copy-generated").click(); return; }
  }
  // "e" edits the open item (not while typing, with a menu or dialog open, or in the trash).
  if (event.key === "e" && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey && currentPage === "detail" && !$("detail-header-actions").hidden) {
    const target = event.target;
    if (target.isContentEditable || target.closest?.("input,textarea,select,dialog[open],details.menu[open]")) return;
    event.preventDefault(); $("header-edit").click(); return;
  }
  if (event.key === "Escape") {
    const hadOpenMenu = !!document.querySelector("details.menu[open]");
    if ($("title-menu").open) $("title-menu").open = false;
    for (const m of document.querySelectorAll("details.menu[open]")) {
      m.open = false;
    }
    if (!hadOpenMenu && currentPage === "vault" && selectedItems.size) { event.preventDefault(); clearItemSelection(); }
  }
});
// Generator: it offers Bitwarden's options and the host (src/pwgen.rs) does
// the generating; the strength hint below uses the same alphabet sizes.
// Passphrases draw from the 7776-word EFF long list.
const GENERATOR_TYPES = {
  password: { label: t("characters"), min: 8, max: 128, initial: 40 },
  passphrase: { label: t("words"), min: 3, max: 12, initial: 6 },
  pin: { label: t("digits"), min: 4, max: 32, initial: 8 },
};
const generator = (() => {
  const fallback = { type: "password", lengths: {}, uppercase: true, lowercase: true, numbers: true, special: true, minNumbers: 0, minSpecial: 0, avoidAmbiguous: false, separator: " ", capitalize: false, includeNumber: false };
  try {
    const saved = JSON.parse(localStorage.getItem("rbw-generator") || "{}");
    // Settings saved before the options existed: "Symbols" became Special
    // characters, "Easy to read" (lowercase and digits, no look-alikes)
    // became its parts.
    if (saved.symbols === false && saved.special === undefined) saved.special = false;
    if (saved.readable) Object.assign(saved, { uppercase: false, special: false, avoidAmbiguous: true });
    delete saved.symbols; delete saved.readable;
    return { ...fallback, ...saved };
  } catch (_) { return fallback; }
})();
let generatedValue = ""; let generateTimer = null; let copiedTimer = null;
function saveGenerator() { try { localStorage.setItem("rbw-generator", JSON.stringify(generator)); } catch (_) { /* Per-viewer convenience only. */ } }
function generatorLength() {
  const spec = GENERATOR_TYPES[generator.type];
  const length = Number(generator.lengths[generator.type]);
  return Number.isInteger(length) ? Math.min(spec.max, Math.max(spec.min, length)) : spec.initial;
}
// What the host is asked for. A PIN is the host's digits-only shortcut.
function generatorRequest() {
  const length = generatorLength();
  if (generator.type === "pin") return { length, passphrase: false, mode: "numbers" };
  if (generator.type === "passphrase") return { length, passphrase: true, separator: generator.separator, capitalize: generator.capitalize, include_number: generator.includeNumber };
  return { length, passphrase: false, uppercase: generator.uppercase, lowercase: generator.lowercase, numbers: generator.numbers, special: generator.special, min_numbers: generator.minNumbers, min_special: generator.minSpecial, avoid_ambiguous: generator.avoidAmbiguous };
}
// Keep the options satisfiable, as the host would otherwise refuse them: at
// least one character set, a minimum only for a set that is on, and the
// minimums within the length. Returns a note when it had to change something.
function normalizeGenerator(changed) {
  let note = null;
  const sets = ["uppercase", "lowercase", "numbers", "special"];
  if (!sets.some(set => generator[set])) { generator[changed] = true; note = t("keepOneCharset"); }
  if (!generator.numbers) generator.minNumbers = 0;
  if (!generator.special) generator.minSpecial = 0;
  const length = generatorLength();
  generator.minNumbers = Math.max(0, Math.min(length, Math.floor(Number(generator.minNumbers)) || 0));
  generator.minSpecial = Math.max(0, Math.min(length - generator.minNumbers, Math.floor(Number(generator.minSpecial)) || 0));
  return note;
}
function generatorBits(value) {
  if (generator.type === "passphrase") {
    const words = Math.max(1, generatorLength());
    return words * Math.log2(7776) + (generator.includeNumber ? Math.log2(10 * words) : 0);
  }
  if (generator.type === "pin") return value.length * Math.log2(10);
  // Alphabet sizes as in rbw::pwgen: 26 + 26 + 10 + 32, minus I O l 1 0.
  const pool = (generator.uppercase ? 26 - (generator.avoidAmbiguous ? 2 : 0) : 0) + (generator.lowercase ? 26 - (generator.avoidAmbiguous ? 1 : 0) : 0)
    + (generator.numbers ? 10 - (generator.avoidAmbiguous ? 2 : 0) : 0) + (generator.special ? 32 : 0);
  return value.length * Math.log2(Math.max(2, pool));
}
// Radio groups: only the checked radio is in the tab order, the arrow keys
// move between them (and select, as native radios do), Home and End jump.
function syncRadios(group) {
  const radios = [...group.querySelectorAll('[role="radio"]')];
  const stop = radios.find(radio => radio.getAttribute("aria-checked") === "true" && !radio.disabled) || radios.find(radio => !radio.disabled);
  for (const radio of radios) radio.tabIndex = radio === stop ? 0 : -1;
}
for (const id of ["gen-type", "send-type", "send-days-chips"]) $(id).addEventListener("keydown", event => {
  const keys = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
  const radios = [...$(id).querySelectorAll('[role="radio"]')].filter(radio => !radio.disabled), from = radios.indexOf(event.target);
  if (from < 0 || event.altKey || event.ctrlKey || event.metaKey) return;
  const next = event.key === "Home" ? 0 : event.key === "End" ? radios.length - 1 : keys[event.key] ? (from + keys[event.key] + radios.length) % radios.length : -1;
  if (next < 0) return;
  event.preventDefault(); radios[next].focus(); radios[next].click();
});
function renderGeneratorControls() {
  const spec = GENERATOR_TYPES[generator.type]; const length = generatorLength();
  for (const option of $("gen-type").querySelectorAll("button")) option.setAttribute("aria-checked", String(option.dataset.type === generator.type));
  syncRadios($("gen-type"));
  Object.assign($("length"), { min: spec.min, max: spec.max, value: length });
  $("length").style.setProperty("--fill", `${(length - spec.min) / (spec.max - spec.min) * 100}%`);
  $("gen-length-label").textContent = spec.label; $("gen-length-value").textContent = length;
  $("gen-range-min").textContent = spec.min; $("gen-range-max").textContent = spec.max;
  $("gen-password-options").hidden = generator.type !== "password";
  $("gen-passphrase-options").hidden = generator.type !== "passphrase";
  for (const [id, key] of [["gen-uppercase", "uppercase"], ["gen-lowercase", "lowercase"], ["gen-numbers", "numbers"], ["gen-special", "special"], ["gen-ambiguous", "avoidAmbiguous"], ["gen-capitalize", "capitalize"], ["gen-include-number", "includeNumber"]]) $(id).checked = generator[key];
  $("gen-min-numbers").value = generator.minNumbers; $("gen-min-numbers").max = length - generator.minSpecial; $("gen-min-numbers").disabled = !generator.numbers;
  $("gen-min-special").value = generator.minSpecial; $("gen-min-special").max = length - generator.minNumbers; $("gen-min-special").disabled = !generator.special;
  if (document.activeElement !== $("gen-separator")) $("gen-separator").value = generator.separator;
}
function renderGenerated(value) {
  generatedValue = value; const out = $("generated");
  out.classList.toggle("is-passphrase", generator.type === "passphrase");
  if (generator.type === "passphrase" && generator.separator) out.replaceChildren(...value.split(generator.separator).flatMap((word, index) => index ? [document.createTextNode(generator.separator), element("span", word, "w")] : [element("span", word, "w")]));
  else if (generator.type === "passphrase") out.replaceChildren(element("span", value, "w"));
  else out.replaceChildren(...[...value].map(c => /[0-9]/.test(c) ? element("span", c, "d") : /[A-Za-z]/.test(c) ? document.createTextNode(c) : element("span", c, "s")));
  out.classList.remove("is-fresh"); void out.offsetWidth; out.classList.add("is-fresh");
  const bits = Math.round(generatorBits(value));
  const [strength, label] = bits < 45 ? ["weak", t("strengthWeak")] : bits < 65 ? ["fair", t("strengthFair")] : bits < 100 ? ["strong", t("strengthStrong")] : ["excellent", t("strengthExcellent")];
  $("generated").closest(".gen-card").dataset.strength = strength;
  $("gen-meter-fill").style.width = `${Math.min(100, Math.max(6, bits / 160 * 100))}%`;
  $("gen-strength-label").textContent = label; $("gen-entropy").textContent = t("entropyBits", bits);
}
async function generatePassword() {
  clearTimeout(generateTimer);
  $("generate").classList.remove("is-spinning"); void $("generate").offsetWidth; $("generate").classList.add("is-spinning");
  renderGenerated(await request("generate", generatorRequest()));
}
function regenerateSoon(delay = 0) { clearTimeout(generateTimer); generateTimer = setTimeout(() => attempt(generatePassword), delay); }
renderGeneratorControls();
$("gen-type").onclick = event => {
  const type = event.target.closest("button")?.dataset.type; if (!type || type === generator.type) return;
  generator.type = type; saveGenerator(); renderGeneratorControls(); regenerateSoon();
};
$("length").oninput = () => {
  generator.lengths[generator.type] = Number($("length").value); normalizeGenerator(); renderGeneratorControls(); regenerateSoon(120);
};
$("length").onchange = () => { saveGenerator(); regenerateSoon(); };
for (const [id, key] of [["gen-uppercase", "uppercase"], ["gen-lowercase", "lowercase"], ["gen-numbers", "numbers"], ["gen-special", "special"], ["gen-ambiguous", "avoidAmbiguous"], ["gen-capitalize", "capitalize"], ["gen-include-number", "includeNumber"]]) {
  $(id).onchange = () => {
    generator[key] = $(id).checked;
    const note = normalizeGenerator(key);
    saveGenerator(); renderGeneratorControls(); regenerateSoon();
    if (note) message(note);
  };
}
for (const [id, key] of [["gen-min-numbers", "minNumbers"], ["gen-min-special", "minSpecial"]]) {
  $(id).onchange = () => { generator[key] = Number($(id).value); normalizeGenerator(); saveGenerator(); renderGeneratorControls(); regenerateSoon(); };
}
$("gen-separator").oninput = () => { generator.separator = $("gen-separator").value; saveGenerator(); regenerateSoon(250); };
$("generate").onclick = () => attempt(generatePassword);
// Save the generated value: into a new login for the current site, or as the
// new password of an existing login. Both open the editor for review.
async function renderGeneratorSite() {
  const { data } = await newLoginForPage();
  const site = data.uris[0]?.uri;
  $("gen-save-site").textContent = site ? t("saveForHost", new URL(site).hostname.replace(/^www\./, "")) : t("saveAsANewVault");
}
function requireGenerated() {
  if (!generatedValue) throw new Error(t("generateFirst"));
  if (!unlocked) throw new Error(t("unlockToSave"));
  return generatedValue;
}
function closeGeneratorPicker() { $("gen-picker").hidden = true; $("gen-save-existing").setAttribute("aria-expanded", "false"); }
$("gen-save-new").onclick = () => attempt(async () => {
  const cipher = await newLoginForPage(requireGenerated());
  closeGeneratorPicker(); editItem(true, { item: null, revision: null, cipher, noAutofill: false });
  $("field-username")?.focus();
  noticeOk(t("generatedFilledIn"));
});
let pickerEpoch = 0; let pickerTimer = null;
async function loadGeneratorPicker() {
  const current = ++pickerEpoch; const query = $("gen-picker-query").value.trim();
  const result = await request("search", query ? { query, kind: "login", view: "vault" } : { query: "", siteOnly: true, kind: "login" });
  if (current !== pickerEpoch) return;
  const items = result.items.filter(item => item.type === "login" && !item.deleted).slice(0, 50);
  const list = $("gen-picker-items"); list.replaceChildren();
  if (items.length) list.append(element("h4", query ? t("matchingLogins") : t("loginsForThisSite")));
  for (const item of items) {
    const choice = element("button"); choice.type = "button";
    choice.append(element("strong", item.name), element("small", item.username || t("noUsername")));
    choice.onclick = () => attempt(() => updateWithGenerated(item.id)); list.append(choice);
  }
  if (!items.length) list.append(element("p", query ? t("noLoginsMatch") : t("noLoginsForSite"), "empty"));
}
async function updateWithGenerated(id) {
  const password = requireGenerated();
  await openDetail(id);
  const cipher = structuredClone(currentDetail.cipher); cipher.data = { ...cipher.data, password };
  const noAutofill = Array.isArray(preference.autofillExcludedItems) && preference.autofillExcludedItems.includes(id);
  closeGeneratorPicker(); editItem(false, { item: id, revision: currentDetail.revision, cipher, noAutofill });
  noticeOk(t("newPasswordFilledIn"));
}
$("gen-save-existing").onclick = () => attempt(async () => {
  requireGenerated();
  if (!$("gen-picker").hidden) { closeGeneratorPicker(); return; }
  $("gen-picker").hidden = false; $("gen-save-existing").setAttribute("aria-expanded", "true");
  $("gen-picker-query").value = ""; await loadGeneratorPicker(); $("gen-picker-query").focus();
});
$("gen-picker-query").oninput = () => { clearTimeout(pickerTimer); pickerTimer = setTimeout(() => attempt(loadGeneratorPicker), 150); };
$("copy-generated").onclick = () => attempt(async () => {
  if (!generatedValue) throw new Error(t("generateFirst"));
  await request("copy_text", { text: generatedValue });
  clearTimeout(copiedTimer); $("copy-generated").classList.remove("is-copied"); $("copy-generated").dataset.motion = bannerAnimated() ? "on" : "off"; void $("copy-generated").offsetWidth; $("copy-generated").classList.add("is-copied"); $("copy-generated-label").textContent = t("copied");
  copiedTimer = setTimeout(() => { $("copy-generated").classList.remove("is-copied"); $("copy-generated-label").textContent = t("copy"); }, 1600);
});
// Vault health: tiles that jump to the sections below, each listing the logins
// to open. Long lists show a page at a time.
const AUDIT_PAGE = { groups: 12, items: 25 };
$("audit").onclick = () => attempt(runAudit);
$("open-options").onclick = event => {
  if (event.ctrlKey || event.metaKey || event.shiftKey) api.runtime.openOptionsPage();
  else show("settings");
};
$("settings-open-options").onclick = () => api.runtime.openOptionsPage();
function applyTheme(theme) { document.documentElement.dataset.theme = theme === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : theme; }
for (const id of ["setting-autofill", "setting-http-fill", "setting-animations", "setting-animation-speed", "setting-card-code", "setting-copy-totp", "setting-autofill-totp", "setting-passkeys", "setting-save", "theme", "setting-generator", "setting-send", "setting-health", "setting-favicons"]) $(id).onchange = () => attempt(async () => {
  $("setting-animation-speed").disabled = $("setting-animations").value === "off";
  $("setting-animation-speed").closest(".switch-row").hidden = $("setting-animations").value === "off";
  preference = await request("set_preferences", { preferences: { autoFill: $("setting-autofill").checked, allowHttpFill: $("setting-http-fill").checked, animations: $("setting-animations").value, animationSpeed: $("setting-animation-speed").value, cardSecurityCode: $("setting-card-code").value, copyTotp: $("setting-copy-totp").checked, autofillTotp: $("setting-autofill-totp").checked, passkeys: $("setting-passkeys").checked, savePrompts: $("setting-save").checked, theme: $("theme").value, showGenerator: $("setting-generator").checked, showSend: $("setting-send").checked, showHealth: $("setting-health").checked, favicons: $("setting-favicons").checked } }); applyTheme(preference.theme); applyTabs();
});
setInterval(() => attempt(async () => {
  if (!approvalId) {
    const id = await activeApproval();
    if (id) { approvalId = id; await refresh(); return; }
  }
  const status = await request("status");
  if (!unlocked && status.unlocked) { await refresh(); noticeOk(t("vaultUnlocked")); return; }
  // refresh() redraws the lock state (buttons, fingerprint, account rows) from
  // the status; it sets `unlocked`, so this cannot fire twice for one change.
  if (unlocked && !status.unlocked) { await refresh(status); noticeWarn(t("vaultLockedByAgent")); return; }
  // One account locked (or unlocked) elsewhere while the others stay as they were.
  if (unlocked && status.unlocked && lockSignature(status.accountStates) !== accountLockSignature) {
    const locked = (status.accountStates || []).filter(state => !state.unlocked && accountStates.some(known => known.name === state.name && known.unlocked)).map(state => state.name);
    await refresh(status); if (locked.length) message(t("accountsLockedByAgent", locked.join(", ")));
  }
}), 3000);
attempt(async () => {
  loading(true);
  try {
    const initial = await request("bootstrap");
    preference = initial.preferences; applyTheme(preference.theme); applyTabs();
    $("setting-autofill").checked = preference.autoFill === true;
    $("setting-http-fill").checked = preference.allowHttpFill === true;
    const managedPreferences = await request("managed_preferences");
    if (Object.hasOwn(managedPreferences, "allowHttpFill")) {
      $("setting-http-fill").disabled = true;
      $("setting-http-fill-managed").hidden = false;
    }
    lockManagedControls(managedPreferences, { copyTotp: "setting-copy-totp", autofillTotp: "setting-autofill-totp", cardSecurityCode: "setting-card-code" });
    $("setting-animations").value = preference.animations;
    $("setting-animation-speed").value = preference.animationSpeed; $("setting-animation-speed").disabled = preference.animations === "off"; $("setting-animation-speed").closest(".switch-row").hidden = preference.animations === "off";
    $("setting-card-code").value = ["fill", "clipboard"].includes(preference.cardSecurityCode) ? preference.cardSecurityCode : "off";
    $("setting-passkeys").checked = preference.passkeys; $("setting-copy-totp").checked = preference.copyTotp === true; $("setting-autofill-totp").checked = preference.autofillTotp === true; $("setting-save").checked = preference.savePrompts; $("theme").value = preference.theme; $("setting-favicons").checked = preference.favicons;
    if (!approvalId) approvalId = await activeApproval();
    const status = initial.status;
    renderAccounts(status.accounts || [], status.primary, preference.popupAccount, status.accountStates || [], status.accountColors);
    const saved = status.unlocked && !approvalId && !initialSearch && !initialEdit ? initial.saved : null;
    if (initialSearch) {
      $("view").value = "vault";
      $("kind").value = initialSearch === "cards" ? "card" : initialSearch === "logins" ? "login" : "";
      $("filters").hidden = false;
      $("filter-toggle").setAttribute("aria-expanded", "true");
    }
    if (saved) {
      for (const id of filterIds) {
        const value = saved.filters[id];
        $(id).value = value || (id === "view" ? "home" : "");
      }
      showFilters(saved.expanded); syncChips();
    }
    await refresh(status, !!saved && saved.page !== "vault");
    if (initialEdit && unlocked && !approvalId) {
      if (new URLSearchParams(location.search).get("account") || status.primary) $("account").value = new URLSearchParams(location.search).get("account") || status.primary;
      await openDetail(initialEdit); editItem();
    } else if (initialSettings) show("settings"); else if (initialGenerator && unlocked) show("generator");
    else if (saved && unlocked && !approvalId) {
      if (saved.page === "detail" && saved.item) await openDetail(saved.item);
      else if (saved.page === "send" && preference.showSend) await loadSends();
      else if (["settings", "generator", "health"].includes(saved.page)) {
        show(saved.page); applyTabs();
      }
      document.querySelector("main").scrollTop = saved.scroll;
      updateFab();
    }
    ready = true; remember();
    const draft = unlocked && !approvalId && !initialSearch && !initialEdit ? await request("edit_draft") : null;
    if (draft) await resumeEditDraft(draft);
    const notice = await request("popup_notice");
    if (notice && !approvalId && !draft) message(notice.text, notice.error);
    const syncFailure = !notice && !approvalId && !draft ? await request("passkey_sync_failure").catch(() => null) : null;
    if (syncFailure) message(t("passkeySyncFailed", new URL(syncFailure.origin).host), true, { label: t("syncNow"), run: async () => { noticeQuiet(t("working")); await request("sync"); message(""); await refresh(); } });
    const blockedHost = !notice && !approvalId && !draft && !syncFailure ? await blockedSite().catch(() => null) : null;
    if (blockedHost) noticeWarn(t("siteBlocksExtensions", blockedHost));
  } finally { loading(false); }
});

async function send(method, data = {}) { return request("send", { method, data }); }
const SEND_DAYS = [1, 2, 3, 7, 14, 30];
let sendType = "text";
function relativeDays(date) {
  const hours = (new Date(date).getTime() - Date.now()) / 3600000;
  if (hours < 1) return t("withinTheHour");
  if (hours < 24) return tn("inHours", Math.round(hours));
  return tn("inDays", Math.round(hours / 24));
}
async function loadSends() {
  const refresh = $("refresh-sends"); refresh.classList.add("is-syncing"); refresh.disabled = true;
  try { await listSends(); } finally { refresh.classList.remove("is-syncing"); refresh.disabled = false; }
}
async function listSends() {
  show("send"); noticeQuiet(t("loadingSends"));
  const items = await send("list"); $("send-items").replaceChildren();
  // With nothing to list, the empty state's own button is the way in, and the popup only needs its height.
  sendCount = items.length; document.documentElement.toggleAttribute("data-send-empty", !items.length); $("add").hidden = !items.length;
  const files = items.filter(item => item.type === 1).length;
  $("send-summary").textContent = items.length ? t("sendSummary", items.length, tn("sendFiles", files)) : "";
  for (const item of items) {
    const row = element("article", null, `send-row${item.disabled ? " is-disabled" : ""}`);
    const badge = element("span", null, "send-badge"); badge.append(icon(item.type === 1 ? "upload" : "note")); row.append(badge);
    const main = button("", async () => editSend(await send("detail", { id: item.id })), "item-main");
    const meta = element("div", null, "send-meta");
    const chip = (text, cls, name) => { const el = element("span", null, cls); if (name) el.append(icon(name)); el.append(document.createTextNode(text)); meta.append(el); };
    if (item.disabled) chip(t("disabledChip"), "is-off");
    if (item.deletionDate) { const soon = new Date(item.deletionDate).getTime() - Date.now() < 86400000 * 2; chip(t("deletesIn", relativeDays(item.deletionDate)), soon ? "is-soon" : ""); }
    chip(item.maxAccessCount ? t("viewsLimit", item.accessCount || 0, item.maxAccessCount) : tn("views", item.accessCount || 0), item.maxAccessCount && (item.accessCount || 0) >= item.maxAccessCount ? "is-off" : "");
    if (item.hasPassword) chip(t("password"), "", "lock");
    main.append(element("strong", item.name), meta); row.append(main);
    const actions = element("div", null, "item-actions");
    actions.append(actionButton(t("copyLink"), "copy", async () => { await send("copy", { id: item.id }); noticeOk(t("sendLinkCopied")); }));
    if (item.hasPassword) actions.append(actionButton(t("removePassword"), "unlock", async () => { if (!await confirmDialog({ title: t("removeAccessPasswordTitle"), text: t("removeAccessPasswordText", item.name), confirm: t("removePassword"), icon: "unlock", danger: true })) return; await send("remove_password", { id: item.id }); await loadSends(); }));
    actions.append(actionButton(t("delete"), "trash", async () => { if (!await confirmDialog({ title: t("deleteSendTitle", item.name), text: t("deleteSendText"), confirm: t("deleteSend"), danger: true })) return; await send("delete", { id: item.id }); await loadSends(); }, "danger"));
    row.append(actions);
    $("send-items").append(row);
  }
  if (!items.length) {
    const empty = element("div", null, "send-empty"); const art = element("span", null, "send-empty-art"); art.append(icon("send"));
    const create = actionButton(t("newSend"), "plus", async () => editSend(), "primary");
    empty.append(art, element("h3", t("shareSecurely")), element("p", t("shareSecurelyText")), create);
    $("send-items").append(empty);
  }
  message("");
}
function setSendType(type) {
  sendType = type;
  for (const option of $("send-type").querySelectorAll("button")) option.setAttribute("aria-checked", String(option.dataset.type === type));
  syncRadios($("send-type"));
  $("send-text-field").hidden = type !== "text"; $("send-file-field").hidden = type !== "file";
}
function setSendDays(days) {
  $("send-days").value = days;
  for (const chip of $("send-days-chips").children) chip.setAttribute("aria-checked", String(Number(chip.dataset.days) === days));
  syncRadios($("send-days-chips"));
}
function renderSendFile() {
  const file = $("send-file").files[0]; const locked = $("send-file").disabled;
  $("send-file-field").classList.toggle("has-file", !!file); $("send-file-field").classList.toggle("is-locked", locked);
  $("send-file-name").textContent = file ? file.name : locked ? t("fileCannotBeReplaced") : t("chooseAFile");
  $("send-file-hint").textContent = file ? t("fileSizeEncrypted", (file.size / 1048576).toFixed(file.size < 1048576 ? 2 : 1)) : locked ? t("createNewSendForFile") : t("orDropItHereEncrypted");
}
function editSend(item = null) {
  sendId = item?.id || null;
  for (const [id, value] of [["send-name", item?.name], ["send-text", item?.text], ["send-notes", item?.notes], ["send-password", ""], ["send-max", item?.maxAccessCount], ["send-expiration", item?.expirationDate ? new Date(new Date(item.expirationDate).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : ""]]) $(id).value = value || "";
  $("send-file").value = ""; $("send-file").disabled = !!item; $("send-text").disabled = item?.type === 1;
  $("send-password").type = "password"; $("send-password").placeholder = item ? t("leaveBlankToKeep") : t("optional"); $("send-password-reveal").replaceChildren(icon("eye"));
  setSendType(item?.type === 1 ? "file" : "text");
  for (const option of $("send-type").querySelectorAll("button")) option.disabled = !!item;
  setSendDays(7);
  for (const chip of $("send-days-chips").children) chip.disabled = !!item;
  $("send-days").disabled = !!item; $("send-days-chips").closest(".send-card").querySelector(".send-field-label").textContent = item ? t("deletesIn", relativeDays(item.deletionDate)) : t("deleteAfter");
  $("send-hidden").checked = !!item?.hidden; $("send-hide-email").checked = item?.hideEmail !== false; $("send-disabled").checked = !!item?.disabled;
  renderSendFile();
  show("send-editor");
}
for (const days of SEND_DAYS) {
  const chip = element("button", t("daysShort", days)); chip.type = "button"; chip.setAttribute("aria-label", tn("daysLabel", days)); chip.dataset.days = days; chip.setAttribute("role", "radio");
  chip.onclick = () => setSendDays(days); $("send-days-chips").append(chip);
}
$("send-type").onclick = event => { const option = event.target.closest("button"); if (option && !option.disabled) setSendType(option.dataset.type); };
$("send-file").onchange = renderSendFile;
for (const [type, dragging] of [["dragenter", true], ["dragover", true], ["dragleave", false], ["drop", false]]) $("send-file-field").addEventListener(type, () => $("send-file-field").classList.toggle("is-dragging", dragging));
$("send-password-reveal").onclick = () => { const input = $("send-password"); const reveal = input.type === "password"; input.type = reveal ? "text" : "password"; $("send-password-reveal").replaceChildren(icon(reveal ? "eye-off" : "eye")); $("send-password-reveal").title = reveal ? t("hide") : t("show"); $("send-password-reveal").setAttribute("aria-label", $("send-password-reveal").title); };
$("refresh-sends").onclick = () => attempt(loadSends);
$("send-form").onsubmit = event => { event.preventDefault(); attempt(async () => {
  let token;
  try {
    if (sendType === "file" && !sendId && !$("send-file").files[0]) throw new Error(t("chooseFileToSend"));
    const file = sendType === "file" ? $("send-file").files[0] : null;
    if (file) {
      token = await request("upload_begin", { item: "", name: file.name, size: file.size });
      for (let offset = 0; offset < file.size; offset += 192 * 1024) {
        const bytes = new Uint8Array(await file.slice(offset, offset + 192 * 1024).arrayBuffer());
        let text = ""; for (const byte of bytes) text += String.fromCharCode(byte);
        await request("upload_chunk", { token, offset, data: btoa(text) }); noticeQuiet(t("uploadingFile"));
      }
    }
    const password = $("send-password").value; $("send-password").value = "";
    await send("save", { id: sendId, name: $("send-name").value, text: sendType === "text" ? $("send-text").value : "", notes: $("send-notes").value, password, days: Number($("send-days").value), maxAccessCount: $("send-max").value ? Number($("send-max").value) : null, expirationDate: $("send-expiration").value ? new Date($("send-expiration").value).toISOString() : null, hidden: $("send-hidden").checked, hideEmail: $("send-hide-email").checked, disabled: $("send-disabled").checked, file_token: token || null });
    $("send-text").value = ""; $("send-notes").value = ""; $("send-file").value = ""; await loadSends(); noticeOk(t("sendSaved"));
  } finally { if (token) await request("upload_cancel", { token }).catch(() => {}); }
}); };

// Hovering an entry for a couple of seconds scrolls the names and subtitles
// that the row cuts off with an ellipsis, so the rest can be read; leaving
// puts them back.
const MARQUEE_DELAY = 2000, MARQUEE_PAUSE = 900, MARQUEE_SPEED = 45; // ms, ms, px/s
let marqueeRow = null, marqueeTimer = 0, marqueeFrame = 0, marqueeTexts = [];
function stopMarquee() {
  clearTimeout(marqueeTimer); cancelAnimationFrame(marqueeFrame);
  for (const text of marqueeTexts) { text.scrollLeft = 0; text.style.textOverflow = ""; }
  marqueeTexts = [];
}
function startMarquee(row) {
  marqueeTexts = [...row.querySelectorAll("strong, small")].filter(text => text.scrollWidth > text.clientWidth);
  if (!marqueeTexts.length) return;
  for (const text of marqueeTexts) text.style.textOverflow = "clip";
  const distances = marqueeTexts.map(text => text.scrollWidth - text.clientWidth);
  const scrolling = Math.max(...distances) / MARQUEE_SPEED * 1000, period = MARQUEE_PAUSE + scrolling + MARQUEE_PAUSE;
  let begin = null;
  const step = now => {
    if (!row.isConnected) { stopMarquee(); return; }
    begin ??= now;
    const phase = (now - begin) % period, progress = Math.min(1, Math.max(0, (phase - MARQUEE_PAUSE) / scrolling));
    marqueeTexts.forEach((text, index) => { text.scrollLeft = distances[index] * progress; });
    marqueeFrame = requestAnimationFrame(step);
  };
  marqueeFrame = requestAnimationFrame(step);
}
document.addEventListener("mouseover", event => {
  const row = event.target.closest?.(".item-main") || null;
  if (row === marqueeRow) return;
  stopMarquee(); marqueeRow = row;
  if (row && !matchMedia("(prefers-reduced-motion: reduce)").matches) marqueeTimer = setTimeout(() => startMarquee(row), MARQUEE_DELAY);
});
document.addEventListener("mouseleave", () => { stopMarquee(); marqueeRow = null; });
// Tab on a master password field hides the typed characters altogether (no
// dots), as in the terminal and GTK unlock dialogs; Tab again shows them.
// The choice is kept for the next time the popup opens.
try { if (localStorage.getItem("rbw-no-echo") === "1") document.documentElement.classList.add("no-echo"); } catch (_) { /* Storage unavailable. */ }
document.addEventListener("keydown", event => {
  const field = event.target;
  if (event.key !== "Tab" || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey || !event.isTrusted || !(field instanceof HTMLInputElement) || !("noEcho" in field.dataset)) return;
  event.preventDefault();
  const hidden = document.documentElement.classList.toggle("no-echo");
  try { localStorage.setItem("rbw-no-echo", hidden ? "1" : "0"); } catch (_) { /* Storage unavailable. */ }
}, true);
