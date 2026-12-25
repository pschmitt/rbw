/* Native operations are only exposed to our own UI, never directly to pages. */
if (typeof importScripts === "function") importScripts("i18n.js", "fill.js", "toolbar-icon.js", "remote-agent.js");
const api = globalThis.browser || chrome;
let serial = 0;
let queue = Promise.resolve();
const pending = new Map();
const offers = new Map();
// Items the user filled by hand into a page none of their URIs match, per tab: when that sign-in goes through, offer to add the page to the item.
const manualFills = new Map();
const loginSteps = new Map(); // tab -> { origin, username, at }: the username of a sign-in's first step
// The login last filled (or submitted) in each tab. It outlives navigation
// for a while, so a later step of the same sign-in (the password page, the
// 2FA code) uses that login rather than the first match.
const fillCycles = new Map();
const LOGIN_FLOW_MS = 10 * 60 * 1000;
function rememberFill(tabId, account, item, url = null, passkey = false) { fillCycles.set(tabId, { url, account, item, passkey, at: Date.now() }); }
// A passkey login you just approved: the sign-in's next step (the password
// page) is filled from the same login even with page-load autofill off.
const PASSKEY_FLOW_MS = 2 * 60 * 1000;
function passkeyFlow(tabId) {
  const entry = lastFill(tabId);
  return entry?.passkey === true && Date.now() - entry.at < PASSKEY_FLOW_MS ? entry : null;
}
function lastFill(tabId) {
  const entry = fillCycles.get(tabId);
  return entry && Date.now() - entry.at < LOGIN_FLOW_MS ? entry : null;
}
const fillUndos = new Map();
const suggestionCounts = new Map();
const badgeRequests = new Map();
const badgeTabs = new Set();
const popupNotices = new Map();
const shortcutTimers = new Map();
const contentShortcutTimes = new Map();
// Only list metadata lives here. No details, notes, passwords or persistent storage.
const listCache = new Map();
const searchPending = new Map();
// Navigation only; never save forms or item details. Cleared when the vault locks.
const popupStates = new Map();
// The one unsaved item edit, so a closed popup can resume it. Memory only,
// like popupStates, and dropped when the vault locks.
let editDraft = null;
// Save suggestions that were dismissed, expired or lost with their tab, so the
// popup can still offer them. Memory only, newest first, dropped on lock.
let unsavedLogins = [];
// Set when the background sync after a passkey sign-in fails; any later
// successful sync clears it.
let passkeySyncFailure = null;
let vaultUnlocked = null;
// Accounts in scope that are locked while others work: the badge still says L.
let lockedAccounts = [];
function noteStatus(status) {
  setPasskeySyncFailure(status.passkeySyncFailure || null);
  const locked = (status.accountStates || []).filter(account => !account.unlocked && !account.excluded).map(account => account.name);
  const changed = locked.join("\n") !== lockedAccounts.join("\n");
  lockedAccounts = locked;
  if (vaultUnlocked === status.unlocked) { if (changed) badge(); return; }
  setVaultUnlocked(status.unlocked);
}
function setVaultUnlocked(unlocked) {
  if (vaultUnlocked === unlocked) return;
  vaultUnlocked = unlocked;
  badge();
}
function setPasskeySyncFailure(value) {
  if (!value && !passkeySyncFailure) return;
  passkeySyncFailure = value; badge();
}
function rememberUnsaved(offer) {
  if (!offer || offer.addUri) return;
  clearTimeout(offer.timer);
  unsavedLogins = [{ id: crypto.randomUUID(), origin: offer.origin, url: offer.url, username: offer.username, password: offer.password, time: Date.now() },
    ...unsavedLogins.filter(entry => entry.origin !== offer.origin || entry.username !== offer.username)].slice(0, 10);
}
const faviconCache = new Map();
const faviconPending = new Map();
let metadataEpoch = 0;
function clearMetadata() {
  ++metadataEpoch; searchPending.clear();
  const tabs = [...new Set([...suggestionCounts.keys(), ...badgeRequests.keys()])]; suggestionCounts.clear(); badgeRequests.clear();
  for (const tabId of tabs) badge(tabId);
  for (const map of [listCache, faviconCache]) { for (const entry of map.values()) clearTimeout(entry.timer); map.clear(); }
  faviconPending.clear();
}
function cacheFor(map, key, value, milliseconds, maximum) {
  if (map.size >= maximum) { const first = map.keys().next().value; clearTimeout(map.get(first).timer); map.delete(first); }
  clearTimeout(map.get(key)?.timer);
  const entry = { value, expires: Date.now() + milliseconds }; map.set(key, entry);
  entry.timer = setTimeout(() => { if (map.get(key) === entry) map.delete(key); }, milliseconds);
}
// Coalesce focus, on-load, shortcut and popup lookups. Credentials never enter this cache.
async function cachedSearch(values) {
  const query = { action: "search", account: values.account || null, query: values.query || "", url: values.url || null, site_only: !!values.site_only, kind: values.kind || null, folder: values.folder || null, collection: values.collection || null, view: values.view || null };
  const key = JSON.stringify(query);
  if (searchPending.has(key)) return searchPending.get(key);
  const generation = metadataEpoch;
  const operation = (async () => {
    const cached = listCache.get(key);
    if (cached && cached.expires > Date.now()) {
      const state = await native({ action: "status", account: query.account });
      noteStatus(state);
      if (!state.unlocked) { clearMetadata(); popupStates.clear(); editDraft = null; unsavedLogins = []; throw new Error("Vault locked by rbw-agent."); }
      if (generation !== metadataEpoch) throw new Error("Vault changed. Retry the operation.");
      return cached.value;
    }
    const result = await native(query);
    if (generation !== metadataEpoch) throw new Error("Vault changed. Retry the operation.");
    setVaultUnlocked(true);
    cacheFor(listCache, key, result, 300000, 32);
    return result;
  })();
  searchPending.set(key, operation);
  try { return await operation; } finally { if (searchPending.get(key) === operation) searchPending.delete(key); }
}
async function favicon(origin) {
  if (faviconPending.has(origin)) return faviconPending.get(origin);
  const operation = fetchFavicon(origin); faviconPending.set(origin, operation);
  try { return await operation; } finally { if (faviconPending.get(origin) === operation) faviconPending.delete(origin); }
}
// Fetch an icon without cookies or referrer and return it as a bounded data
// URL, or null. SVG is fine: images cannot run scripts.
const ICON_TYPES = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon", "image/vnd.microsoft.icon", "image/avif", "image/svg+xml"];
async function iconDataUrl(source) {
  try {
    const response = await fetch(source, { credentials: "omit", referrerPolicy: "no-referrer", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(3000) });
    const type = response.headers.get("content-type")?.split(";")[0].trim();
    if (!response.ok || !ICON_TYPES.includes(type)) return null;
    if (Number(response.headers.get("content-length")) > 128 * 1024) return null;
    const reader = response.body.getReader(); let length = 0; const chunks = [];
    while (true) {
      const { done, value: chunk } = await reader.read(); if (done) break;
      length += chunk.length;
      if (length > 128 * 1024) { await reader.cancel(); return null; }
      chunks.push(chunk);
    }
    const bytes = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    let binary = ""; for (const byte of bytes) binary += String.fromCharCode(byte);
    return `data:${type};base64,${btoa(binary)}`;
  } catch (_) { return null; /* Missing icons retain the local item-type icon. */ }
}
async function fetchFavicon(origin) {
  const generation = metadataEpoch;
  const url = new URL(origin);
  if (url.origin !== origin || url.username || url.password || !(url.protocol === "https:" || (url.protocol === "http:" && url.hostname === "localhost"))) return null;
  const cached = faviconCache.get(origin); if (cached) return cached.value;
  const value = await iconDataUrl(origin + "/favicon.ico");
  if (generation === metadataEpoch) cacheFor(faviconCache, origin, value, 5 * 60 * 1000, 128); return value;
}
const defaults = { passkeys: true, savePrompts: true, inlineSuggestions: true, autoFill: false, allowHttpFill: false, autofillBlocklist: "", autofillExcludedItems: [], animations: "on", animationSpeed: "normal", cardSecurityCode: "off", copyTotp: false, autofillTotp: false, theme: "dark", popupAccount: "", accounts: [], accountColors: {}, showGenerator: true, showSend: false, showHealth: false, showSettings: true, favicons: true, uriMatchDefault: "" };
// Empty means "use rbw's defaultUriMatch"; otherwise an override for this browser.
const URI_MATCH_TYPES = ["domain", "base_domain", "host", "starts_with", "exact", "regular_expression", "never"];
let uriMatchOverride = null;
function isAutofillBlocked(pageUrl, blocklist) {
  let page;
  try { page = new URL(pageUrl); } catch (_) { return false; }
  for (const raw of String(blocklist || "").split(/\r?\n/)) {
    const entry = raw.trim();
    if (!entry || entry.startsWith("#")) continue;
    if (/^https?:\/\//i.test(entry)) {
      let target;
      try { target = new URL(entry); } catch (_) { continue; }
      if (page.origin !== target.origin) continue;
      const path = target.pathname.replace(/\/+$/, "") || "/";
      if (path === "/" || page.pathname === path || page.pathname.startsWith(`${path}/`)) return true;
      continue;
    }
    if (entry.includes("/") || entry.includes("?") || entry.includes("#")) continue;
    let domain;
    try { domain = new URL(`https://${entry.replace(/^\*\./, "")}`).hostname.toLowerCase(); } catch (_) { continue; }
    if (page.hostname.toLowerCase() === domain || page.hostname.toLowerCase().endsWith(`.${domain}`)) return true;
  }
  return false;
}
function isItemAutofillExcluded(item, excludedItems) {
  return typeof item === "string" && Array.isArray(excludedItems) && excludedItems.includes(item);
}
// Which accounts requests without an explicit account cover: nothing named
// (the rbw CLI's choice), one account, or a list to merge. The legacy single
// `account` preference counts as a selection of one.
let accountScope = {};
function accountScopeOf(prefs) {
  const names = prefs.accounts || [];
  return names.length === 1 ? { account: names[0] } : names.length > 1 ? { accounts: names } : {};
}
function normalizePreferences(next) {
  next.autofillBlocklist = String(next.autofillBlocklist || "").slice(0, 16384);
  next.accountColors = Object.fromEntries(Object.entries(next.accountColors && typeof next.accountColors === "object" ? next.accountColors : {}).filter(([name, color]) => name.length <= 256 && /^#[0-9a-f]{6}$/i.test(color)).slice(0, 64));
  next.accounts = Array.isArray(next.accounts) ? [...new Set(next.accounts.filter(name => typeof name === "string" && name.length <= 256))].slice(0, 64) : [];
  next.autofillExcludedItems = Array.isArray(next.autofillExcludedItems) ? [...new Set(next.autofillExcludedItems.filter(item => typeof item === "string" && item.length > 0 && item.length <= 128))].slice(0, 10000) : [];
  if (!["off", "on", "plaid"].includes(next.animations)) next.animations = "on";
  if (!["slow", "normal", "fast"].includes(next.animationSpeed)) next.animationSpeed = "normal";
  if (!["off", "fill", "clipboard"].includes(next.cardSecurityCode)) next.cardSecurityCode = "off";
  if (!URI_MATCH_TYPES.includes(next.uriMatchDefault)) next.uriMatchDefault = "";
  uriMatchOverride = next.uriMatchDefault || null;
  return next;
}
// Browser sync (Firefox Sync / Chrome sync) is opt-in per browser. Each
// setting is its own sync item with a timestamp, so the newest change to a
// setting wins without one device overwriting another's unrelated changes.
// Accounts are driven by the rbw CLI on each machine and stay local.
const LOCAL_ONLY_KEYS = ["accounts", "popupAccount", "accountColors"];
const SYNC_KEYS = Object.keys(defaults).filter(key => !LOCAL_ONLY_KEYS.includes(key));
const SYNC_ITEM_MAX = 7000; // Browsers cap a sync item at 8 KiB.
let syncQueue = Promise.resolve();
let syncSkipped = [];
async function syncSettingsState() {
  const enabled = (await api.storage.local.get("syncSettings")).syncSettings === true;
  return { available: !!api.storage?.sync, enabled: enabled && !!api.storage?.sync, skipped: syncSkipped };
}
async function pushNow(keys, next) {
  if (!keys.length || !(await syncSettingsState()).enabled) return;
  const { prefStamps = {} } = await api.storage.local.get("prefStamps");
  const now = Date.now(), items = {};
  for (const key of keys) {
    const item = { v: next[key], t: now };
    if (JSON.stringify(item).length > SYNC_ITEM_MAX) { if (!syncSkipped.includes(key)) syncSkipped.push(key); continue; }
    syncSkipped = syncSkipped.filter(skipped => skipped !== key);
    items[`pref:${key}`] = item; prefStamps[key] = now;
  }
  // Local stamps first: the echo of our own write then finds nothing newer.
  await api.storage.local.set({ prefStamps });
  await api.storage.sync.set(items);
}
function pushSyncedPreferences(keys, next) {
  syncQueue = syncQueue.then(() => pushNow(keys, next)).catch(() => { /* Sync is best effort; local settings always apply. */ });
  return syncQueue;
}
// Applies newer synced values; with `upload`, also sends the local values the
// sync area lacks (turning sync on in a browser that already has settings).
function mergeSyncedPreferences(upload = false) {
  syncQueue = syncQueue.then(async () => {
    if (!(await syncSettingsState()).enabled) return;
    const remote = await api.storage.sync.get(null);
    const { preferences = {}, prefStamps = {} } = await api.storage.local.get(["preferences", "prefStamps"]);
    const next = { ...preferences }, applied = [], missing = [];
    for (const key of SYNC_KEYS) {
      const item = remote[`pref:${key}`];
      if (item && typeof item === "object" && typeof item.t === "number" && typeof item.v === typeof defaults[key]) {
        if (item.t > (prefStamps[key] || 0) && JSON.stringify(item.v) !== JSON.stringify(preferences[key])) { next[key] = item.v; applied.push(key); }
        prefStamps[key] = Math.max(prefStamps[key] || 0, item.t);
      } else if (upload && key in preferences) missing.push(key);
    }
    if (applied.length) {
      normalizePreferences(next);
      if (applied.includes("favicons") || applied.includes("uriMatchDefault")) clearMetadata();
    }
    await api.storage.local.set({ preferences: next, prefStamps });
    if (missing.length) await pushNow(missing, next);
    if (applied.length) refreshActiveBadge().catch(() => {});
  }).catch(() => { /* Sync is best effort; local settings always apply. */ });
  return syncQueue;
}
async function settings() {
  const stored = (await api.storage.local.get("preferences")).preferences || {};
  let managed = {};
  try { managed = await api.storage.managed.get(null); } catch (_) { /* Managed storage is optional. */ }
  const result = { ...defaults, ...stored, ...managed };
  result.allowHttpFill = result.allowHttpFill === true;
  result.accounts = Array.isArray(result.accounts) ? result.accounts.filter(name => typeof name === "string" && name) : [];
  accountScope = accountScopeOf(result);
  result.animations = ["off", "on", "plaid"].includes(stored.animations) ? stored.animations : stored.crabify === true ? "plaid" : "on";
  result.animationSpeed = ["slow", "normal", "fast"].includes(stored.animationSpeed) ? stored.animationSpeed : "normal";
  delete result.crabify;
  if (!URI_MATCH_TYPES.includes(result.uriMatchDefault)) result.uriMatchDefault = "";
  uriMatchOverride = result.uriMatchDefault || null;
  return result;
}
async function refreshVaultLockState(preferences = null) {
  try {
    if (!preferences) await settings();
    const status = await native({ action: "status", account: null });
    noteStatus(status);
  } catch (_) { /* The toolbar badge is cosmetic; the popup reports connection errors. */ }
}
// Toolbar feedback while the vault syncs: the crab gets a small badge with
// rotating sync arrows in the top-right corner, standing in for the match
// count until the sync ends. Writes sync afterwards, so they count as well.
const SYNCING_ACTIONS = ["sync", "save", "save_with_passkey_removals", "save_in_collections", "mutate", "import", "set_collections", "upload_finish", "attachment_delete", "follow", "sync_follows"];
const { redEyeFrame, syncFrame, hopFrame, playHop, spinner } = globalThis.rbwToolbarIcon;
const syncAnimation = { active: 0, timer: null, frame: 0, bitmaps: null };
// Locked: the crab's eyes turn red (drawn in toolbar-icon.js).
let redEyeIcon = null;
async function redEyeImages() {
  redEyeIcon ||= toolbarBitmaps().then(bitmaps => Object.fromEntries(bitmaps.map(([size, bitmap]) => [size, redEyeFrame(bitmap, size)])));
  return redEyeIcon;
}
async function toolbarBitmaps() {
  const icons = api.runtime.getManifest().action?.default_icon || {};
  syncAnimation.bitmaps ||= Promise.all([16, 32, 48].map(async size => [size, await createImageBitmap(await (await fetch(api.runtime.getURL(icons[size] || `icons/toolbar-${size}.png`))).blob())]));
  return syncAnimation.bitmaps;
}
// Toolbar button updates only when something changes: each one redraws the
// button, and a popup open asks for the status (and so the badge) again.
let restingIcon = null;
const actionState = new Map();
function setAction(kind, details) {
  const key = `${kind}:${details.tabId ?? ""}`, value = JSON.stringify(details);
  if (actionState.get(key) === value) return;
  actionState.set(key, value);
  Promise.resolve(api.action[kind](details)).catch(() => { actionState.delete(key); });
}
function forgetActionState(tabId) { for (const key of actionState.keys()) if (key.endsWith(`:${tabId}`)) actionState.delete(key); }
// The icon at rest: red eyes while the vault is locked, the packaged icon otherwise.
async function restoreIcon() {
  try {
    if (syncAnimation.active || hopAnimation.running) return;
    const wanted = vaultUnlocked === false ? "locked" : "default";
    if (restingIcon === wanted) return;
    restingIcon = wanted;
    if (wanted === "locked") await api.action.setIcon({ imageData: await redEyeImages() });
    else await api.action.setIcon({ path: api.runtime.getManifest().action?.default_icon });
  } catch (_) { restingIcon = null; }
}
const sync = spinner(syncAnimation, async angle => {
  try {
    const bitmaps = await toolbarBitmaps(); if (!syncAnimation.active) return;
    restingIcon = null; await api.action.setIcon({ imageData: Object.fromEntries(bitmaps.map(([size, bitmap]) => [size, syncFrame(bitmap, size, angle)])) });
  } catch (_) { /* Cosmetic only. */ }
}, spinning => { if (spinning) badge(); else { restoreIcon(); badge(); } });
const syncStarted = sync.begin, syncFinished = sync.end;
// Toolbar feedback after a successful fill: the crab squashes, hops twice and
// a sparkle pops (drawn in toolbar-icon.js). Skipped while a sync spinner owns the icon.
const hopAnimation = { running: false };
async function hopIcon(prefs) {
  if (prefs?.animations === "off" || hopAnimation.running || syncAnimation.active) return;
  hopAnimation.running = true;
  try {
    const bitmaps = await toolbarBitmaps();
    restingIcon = null; await playHop(t => api.action.setIcon({ imageData: Object.fromEntries(bitmaps.map(([size, bitmap]) => [size, hopFrame(bitmap, size, t)])) }), () => syncAnimation.active);
  } catch (_) { /* Cosmetic only. */ } finally {
    hopAnimation.running = false;
    restoreIcon();
  }
}
let nativePort;
const nativeRequests = new Map();
async function native(request) {
  const { mode, origin } = await remoteAgent.connection();
  if (mode === "remote") return remoteAgent.call(origin, request);
  if (!request.account && !request.accounts) request = { ...request, ...accountScope };
  if (!SYNCING_ACTIONS.includes(request.action) && !(request.action === "folders" && request.method !== "list")) return nativeCall(request);
  syncStarted();
  const call = (async () => nativeCall(request))();
  call.then(syncFinished, syncFinished);
  if (request.action === "sync") call.then(() => setPasskeySyncFailure(null), () => {});
  return call;
}
// The rbw-browser process lives as long as its port, so after an upgrade the
// browser keeps talking to the old one. The manifest already points to the
// new rbw-browser, and connectNative reads it each time: a fresh port starts
// the current host. A retired port is closed once its requests have answered.
function connectNativePort() {
  let port;
  try { port = api.runtime.connectNative("org.rbw.browser"); }
  catch (cause) {
    const error = new Error(`Could not open the rbw native host connection. Check its manifest and installation, then check browser.clients.${cause?.message ? ` Browser detail: ${cause.message}` : ""}`);
    error.diagnostic = { kind: "native-host-connect-error", occurredAt: new Date().toISOString(), host: "org.rbw.browser", browserDetail: cause?.message || null };
    throw error;
  }
  const rejectPort = error => {
    for (const [id, entry] of nativeRequests) if (entry.port === port) { nativeRequests.delete(id); entry.reject(error); }
  };
  port.onMessage.addListener(response => {
    if (response.code === "browser_not_authorized") {
      clearMetadata(); popupStates.clear(); editDraft = null; unsavedLogins = [];
      const error = new Error(response.error);
      error.diagnostic = { kind: "native-host-authorization-denied", occurredAt: new Date().toISOString(), host: "org.rbw.browser", browserDetail: response.error };
      rejectPort(error);
      return;
    }
    const entry = nativeRequests.get(response.id); if (!entry || entry.port !== port) return;
    // The passkey is being written: cancelling now takes it back afterwards.
    if (response.progress) { entry.saving = true; return; }
    nativeRequests.delete(response.id);
    if (response.error) {
      const error = new Error(response.error);
      // Technical reason from the host, already sanitized there; shown behind "Details".
      if (typeof response.detail === "string") error.detail = response.detail.slice(0, 2000);
      entry.reject(error);
    } else {
      if (entry.undo) undoneSaves.add(response.result);
      entry.resolve(response.result);
    }
    closeIfRetired(port);
  });
  port.onDisconnect.addListener(() => {
    const browserError = api.runtime.lastError?.message;
    if (nativePort === port) nativePort = null;
    clearMetadata(); popupStates.clear(); editDraft = null; unsavedLogins = [];
    const detail = browserError ? ` Browser detail: ${browserError}` : "";
    const error = new Error(`The rbw native host disconnected before replying. Check that rbw-browser, rbw, and rbw-agent are installed together, that the native host manifest points to rbw-browser, and that this extension is allowed by browser.clients.${detail}`);
    error.diagnostic = {
      kind: "native-host-disconnect",
      occurredAt: new Date().toISOString(),
      host: "org.rbw.browser",
      browserDetail: browserError || null,
    };
    rejectPort(error);
  });
  return port;
}
const retiredPorts = new Set();
function closeIfRetired(port) {
  if (!retiredPorts.has(port) || [...nativeRequests.values()].some(entry => entry.port === port)) return;
  retiredPorts.delete(port); port.disconnect();
}
function retireNativePort() {
  if (!nativePort) return;
  const port = nativePort; nativePort = null;
  retiredPorts.add(port); closeIfRetired(port);
}
function nativeSend(request) {
  if (!nativePort) nativePort = connectNativePort();
  const port = nativePort;
  return new Promise((resolve, reject) => {
    const id = ++serial; nativeRequests.set(id, { resolve, reject, port });
    // URI matching follows this browser's override of rbw's default, if set.
    if (["search", "credential"].includes(request.action) && request.match_default === undefined) request = { ...request, match_default: uriMatchOverride };
    try { port.postMessage({ ...request, id }); } catch (error) { nativeRequests.delete(id); reject(error); }
  });
}
// "2.41.0" -> [2, 41, 0]; compares the way rbw orders its versions.
const versionParts = value => String(value || "").split(".").map(part => Number.parseInt(part, 10) || 0);
const versionBefore = (a, b) => {
  const [x, y] = [versionParts(a), versionParts(b)];
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0);
  return false;
};
// The host predates what it talks to: an agent it cannot use that is newer
// than the host (it replaces older ones itself), or this extension from a
// newer release, patch releases included. Both come from an upgrade the host
// process outlived.
function hostOutdated(status) {
  const host = status?.hostVersion;
  if (!host) return false;
  if (status.staleAgent && versionBefore(host, status.staleAgent)) return true;
  return versionBefore(host, api.runtime.getManifest()?.version);
}
// Start a fresh host at most once per outdated version and ten minutes: if
// the manifest still points to the old rbw-browser, a new port won't help,
// and the extension says so instead.
let hostRestart = null;
async function nativeCall(request) {
  let result;
  try { result = await nativeSend(request); }
  catch (error) {
    // The host went away (an upgrade can garbage-collect its binary): one
    // more try on a fresh port, for the read-only status only.
    if (request.action !== "status" || error.diagnostic?.kind !== "native-host-disconnect") throw error;
    result = await nativeSend(request);
  }
  if (request.action !== "status" || !hostOutdated(result)) return result;
  if (hostRestart?.from === result.hostVersion && Date.now() - hostRestart.at < 600000) return result;
  hostRestart = { from: result.hostVersion, at: Date.now() };
  retireNativePort();
  return nativeSend(request);
}

// The native host handles one request at a time, so a pending fingerprint
// scan can only be stopped by closing the port: that ends rbw-browser and
// fprintd releases the reader. The next request reconnects. A new passkey that
// is being written is not cut off (it, or the one it replaces, could get
// lost): the host finishes, and the caller has it taken back.
const undoneSaves = new WeakSet();
function cancelNative(reason) {
  if (!nativePort) return;
  const saves = [...nativeRequests.values()].filter(entry => entry.port === nativePort && entry.saving);
  if (saves.length) { for (const entry of saves) entry.undo = true; return; }
  const port = nativePort; nativePort = null;
  port.disconnect();
  for (const [id, entry] of nativeRequests) if (entry.port === port) { nativeRequests.delete(id); entry.reject(new Error(reason)); }
}

// The site never got this new passkey: take it out of the vault again. Only
// the host that made it can.
async function discardPasskey(credential) {
  try { await nativeSend({ action: "passkey_discard", credential }); }
  catch (cause) { throw new Error(t("passkeyNotRemoved"), { cause }); }
}

// A popup holds an "rbw-fingerprint" port while its scan runs; closing the
// popup drops the port, which cancels the scan.
let fingerprintScans = 0;
async function whileScanning(run) {
  fingerprintScans++;
  try { return await run(); } finally { fingerprintScans--; }
}
function fingerprintUnlock(account) {
  return whileScanning(() => native({ action: "unlock", account, password: null, fingerprint: true }));
}
// What the popup may keep of an unsaved edit. A new item also remembers where it goes and which of its fields
// carry item data (a duplicate's).
function cleanEditDraft(value) {
  if (!value || !value.cipher || typeof value.cipher !== "object" || JSON.stringify(value.cipher).length > 1000000) return null;
  const item = typeof value.item === "string" ? value.item.slice(0, 128) : null;
  return { item, revision: typeof value.revision === "string" ? value.revision.slice(0, 128) : null,
    cipher: value.cipher, removePasskeys: Array.isArray(value.removePasskeys) ? value.removePasskeys.filter(Number.isSafeInteger) : [], noAutofill: value.noAutofill === true,
    ...(item ? {} : {
      account: typeof value.account === "string" && value.account ? value.account.slice(0, 256) : null,
      collections: Array.isArray(value.collections) ? value.collections.filter(id => typeof id === "string" && id && id.length <= 128).slice(0, 100) : [],
      dataFields: Array.isArray(value.dataFields) ? value.dataFields.filter(index => Number.isSafeInteger(index) && index >= 0) : [],
    }) };
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || !/^https?:\/\//.test(tab.url)) throw new Error(t("openHttpPageFirst"));
  return tab;
}
function isSecureFillUrl(url, allowHttpFill = false) {
  try { const u = new URL(url); return u.protocol === "https:" || (u.protocol === "http:" && (["localhost", "127.0.0.1", "[::1]"].includes(u.hostname) || allowHttpFill)); } catch (_) { return false; }
}
function badge(tabId) {
  const locked = vaultUnlocked === false;
  const partial = !locked && lockedAccounts.length > 0;
  const partialTitle = t("actionTitlePartial", lockedAccounts.join(", "));
  if (tabId === undefined) {
    setAction("setBadgeBackgroundColor", { color: locked ? "#b3261e" : partial ? "#87642a" : "#555555" });
    setAction("setBadgeText", { text: locked || partial ? "L" : "" });
    restoreIcon();
    setAction("setTitle", { title: locked ? t("actionTitleLocked") : partial ? partialTitle : "rbw" });
    for (const id of new Set([...badgeTabs, ...suggestionCounts.keys(), ...[...pending.values()].map(p => p.tabId), ...offers.keys()])) badge(id);
    return;
  }
  badgeTabs.add(tabId);
  const approval = [...pending.values()].some(p => p.tabId === tabId);
  const offer = offers.has(tabId);
  const syncFailed = !!passkeySyncFailure;
  const count = suggestionCounts.get(tabId)?.count || 0;
  setAction("setBadgeBackgroundColor", { tabId, color: locked || syncFailed ? "#b3261e" : approval || offer || partial ? "#87642a" : "#555555" });
  const text = locked ? "L" : syncAnimation.active ? "" : approval || offer || syncFailed ? "!" : partial ? "L" : count ? (count > 99 ? "99+" : String(count)) : "";
  setAction("setBadgeText", { tabId, text });
  setAction("setTitle", { tabId, title: locked ? t("actionTitleLocked") : approval ? t("actionTitleApproval") : offer ? t("actionTitleOffer") : syncFailed ? t("actionTitleSyncFailed") : partial ? partialTitle : count ? tn("actionTitleMatches", count) : "rbw" });
}
async function updateSuggestionsBadge(tabId, knownTab) {
  const token = {}; badgeRequests.set(tabId, token);
  try {
    const tab = knownTab || await api.tabs.get(tabId);
    const url = new URL(tab.url);
    if (!["https:", "http:"].includes(url.protocol)) throw new Error("No login matching on internal pages.");
    const prefs = await settings();
    if (isAutofillBlocked(tab.url, prefs.autofillBlocklist)) {
      if (badgeRequests.get(tabId) !== token) return;
      suggestionCounts.set(tabId, { url: tab.url, count: 0 }); badge(tabId);
      return;
    }
    const result = await cachedSearch({ account: null, url: tab.url, site_only: true, kind: "login" });
    if (badgeRequests.get(tabId) !== token) return;
    const count = result.items.filter(item => !isItemAutofillExcluded(item.id, prefs.autofillExcludedItems)).length;
    suggestionCounts.set(tabId, { url: tab.url, count }); badge(tabId);
  } catch (_) {
    if (badgeRequests.get(tabId) !== token) return;
    suggestionCounts.delete(tabId); badge(tabId);
  } finally { if (badgeRequests.get(tabId) === token) badgeRequests.delete(tabId); }
}
async function refreshActiveBadge() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  if (tab?.id !== undefined) await updateSuggestionsBadge(tab.id, tab);
}
// Bundled images as data URLs, for UI injected into pages (which cannot load
// extension resources). The toolbar crab brands inline headers.
const bundledIcons = new Map();
function bundledIcon(path) {
  if (!bundledIcons.has(path)) bundledIcons.set(path, fetch(api.runtime.getURL(path)).then(async response => {
    const bytes = new Uint8Array(await response.arrayBuffer()); let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return "data:image/png;base64," + btoa(binary);
  }).catch(() => null));
  return bundledIcons.get(path);
}
const getNotificationIcon = () => bundledIcon("icons/rbw-32.png");
// The page-side notice (showFillNotice, which runs in the page and cannot call
// t()) gets its fixed texts along with the notice.
const fillNoticeLabels = () => ({
  autofilled: t("noticeAutofilled"), item: t("item"), dismiss: t("noticeDismiss"), settings: t("settings"), openGenerator: t("noticeOpenGenerator"),
  nextLogin: t("noticeNextLogin"), undo: t("noticeUndo"), undone: t("noticeUndone"), kept: t("noticeKept"), restoredText: t("noticeRestoredText"),
  keptText: t("noticeKeptText"), undoUnavailable: t("noticeUndoUnavailable"),
});
async function notifyFill(tab, notice) {
  // Bundle the local brand image into the isolated notice; no public resources
  // or website requests are needed for notification branding.
  const prefs = await settings();
  await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, files: ["top-layer.js"] }).catch(() => {});
  return api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func: showFillNotice, args: [tab.url, { ...notice, labels: fillNoticeLabels(), animations: prefs.animations, animationSpeed: prefs.animationSpeed, icon: await getNotificationIcon() }] });
}
// Inline UI sessions: a content script opens one and hands its token only to
// the extension frame it created. The frame's port is the sole way to act.
const inlineSessions = new Map();
function openInlineSession(values) {
  for (const [token, session] of inlineSessions) if (session.tabId === values.tabId && session.frameId === values.frameId && session.mode === values.mode) closeInlineSession(token);
  if (inlineSessions.size >= 32) closeInlineSession(inlineSessions.keys().next().value);
  const token = crypto.randomUUID();
  inlineSessions.set(token, { ...values, token, port: null, timer: setTimeout(() => closeInlineSession(token), 600000) });
  return token;
}
function closeInlineSession(token, notify = false) {
  const session = inlineSessions.get(token); if (!session) return;
  inlineSessions.delete(token); clearTimeout(session.timer);
  try { session.port?.disconnect(); } catch (_) { /* Already closed. */ }
  if (notify) api.tabs.sendMessage(session.tabId, { action: "rbw_inline_close", token }, { frameId: session.frameId }).catch(() => {});
}
// Fills that start elsewhere (shortcut, popup, page load) keep an open inline
// chooser of the same kind in step: the row shows Filling… / Filled.
function inlineFillState(tabId, kind, state) {
  for (const session of inlineSessions.values()) {
    if (session.tabId !== tabId || session.mode !== "choices" || session.kind !== kind || !session.port) continue;
    try { session.port.postMessage({ type: "state", ...state }); } catch (_) { /* Closing. */ }
  }
}
function closeTabInlineSessions(tabId) { for (const [token, session] of inlineSessions) if (session.tabId === tabId) closeInlineSession(token); }
// Pages can hide or cover the frame. Briefly force every page element to be
// hit-testable (a user-origin !important rule beats any page style, including
// pointer-events:none decoys), then let the content script check that the
// frame is unclipped, untransformed, opaque and topmost at the click point.
const inlineVerificationErrors = {
  closed: t("promptClosed"),
  settling: t("inlineStillOpening"),
  unfocused: t("inlineNotForeground"),
  hidden: t("promptHidden"),
  altered: t("promptAltered"),
  translucent: t("promptTranslucent"),
  clipped: t("promptClipped"),
  coordinates: t("promptCoordinates"),
  covered: t("promptCovered"),
  unavailable: t("promptUnavailable"),
};
async function verifyInlineClick(session, x, y) {
  if (!Number.isFinite(x) || !Number.isFinite(y)) return inlineVerificationErrors.coordinates;
  const target = { tabId: session.tabId, frameIds: [session.frameId] };
  const css = "*,*::before,*::after{pointer-events:auto!important}";
  try { await api.scripting.insertCSS({ target, css, origin: "USER" }); } catch (_) { return inlineVerificationErrors.unavailable; }
  try {
    const result = await api.tabs.sendMessage(session.tabId, { action: "rbw_inline_verify", token: session.token, x, y }, { frameId: session.frameId });
    return result && result.reason === null ? null : inlineVerificationErrors[result?.reason] || inlineVerificationErrors.unavailable;
  } catch (_) { return inlineVerificationErrors.unavailable; }
  finally { await api.scripting.removeCSS({ target, css, origin: "USER" }).catch(() => {}); }
}
async function inlineMessage(port, message, state) {
  if (!state.session) {
    const session = message?.type === "init" && inlineSessions.get(message.token);
    if (!session || session.port || session.tabId !== port.sender.tab.id) { port.disconnect(); return; }
    session.port = port; state.session = session;
    port.onDisconnect.addListener(() => { if (session.port === port) closeInlineSession(session.token, true); });
    port.postMessage({ type: "init", ...session.payload });
    return;
  }
  const session = state.session;
  const relay = action => api.tabs.sendMessage(session.tabId, { action, token: session.token, height: message.height }, { frameId: session.frameId }).catch(() => {});
  if (message.type === "size") { if (Number.isFinite(message.height)) relay("rbw_inline_size"); return; }
  if (message.type === "close") { closeInlineSession(session.token, true); return; }
  if (message.type === "edit_saved" && session.mode === "save" && session.savedItem) {
    const verificationError = await verifyInlineClick(session, message.x, message.y);
    if (verificationError) { port.postMessage({ type: "rejected", error: verificationError }); return; }
    const query = new URLSearchParams({ surface: "window", edit: session.savedItem });
    if (session.savedAccount) query.set("account", session.savedAccount);
    await api.windows.create({ url: api.runtime.getURL(`popup.html?${query}`), type: "popup", width: 460, height: 680 });
    closeInlineSession(session.token, true); return;
  }
  const prefs = await settings(); const account = null;
  if (session.mode === "choices") {
    if (message.type === "icons") {
      if (session.kind !== "login" || !prefs.favicons || isAutofillBlocked(session.url, prefs.autofillBlocklist)) return;
      const result = await cachedSearch({ account, url: session.url, site_only: true, kind: "login" });
      const items = await Promise.all(result.items.filter(item => session.allowed.has(item.id)).slice(0, 50).map(async item => ({ id: item.id, favicon: item.iconOrigin ? await favicon(item.iconOrigin) : null })));
      port.postMessage({ type: "icons", items });
    } else if (message.type === "search") {
      // Logins: only this site's matches, which rbw rechecks natively on fill.
      const query = String(message.query || "").slice(0, 256);
      if (session.kind === "login" && isAutofillBlocked(session.url, prefs.autofillBlocklist)) return;
      const result = await cachedSearch(session.kind === "card" ? { account, query, kind: "card" } : { account, query, url: session.url, site_only: true, kind: "login" });
      const eligible = result.items.filter(item => !item.protected && !isItemAutofillExcluded(item.id, prefs.autofillExcludedItems));
      const items = eligible.slice(0, 50).map(item => session.kind === "card"
        ? { id: item.id, name: item.name, brand: String(item.username || "").split(",", 1)[0].trim() }
        : { id: item.id, name: item.name, username: item.username, favicon: prefs.favicons ? faviconCache.get(item.iconOrigin)?.value || null : null });
      for (const item of items) { session.allowed.add(item.id); session.items.set(item.id, item); }
      port.postMessage({ type: "results", sequence: message.sequence, items, total: Math.max(eligible.length, (result.total ?? result.items.length) - (result.items.length - eligible.length)) });
    } else if (message.type === "availability" && session.kind === "login" && Array.isArray(message.items)) {
      const ids = [...new Set(message.items)].filter(id => session.allowed.has(id)).slice(0, 50);
      const items = await Promise.all(ids.map(async id => {
        try {
          const credential = await native({ action: "credential", account, item: id, url: session.url });
          let totp = false;
          if (credential.hasTotp === true) {
            try { totp = !!(await native({ action: "totp", account, item: id })).code; } catch (_) { /* Empty or invalid authenticator key. */ }
          }
          return { id, username: !!credential.username, password: !!credential.password, totp };
        } catch (_) { return { id, username: false, password: false, totp: false }; }
      }));
      port.postMessage({ type: "availability", items });
    } else if (message.type === "copy" && session.kind === "login" && session.allowed.has(message.item) && ["username", "password", "totp"].includes(message.field)) {
      const verificationError = await verifyInlineClick(session, message.x, message.y);
      if (verificationError) { port.postMessage({ type: "rejected", error: verificationError }); return; }
      try {
        const tab = await activeTab();
        if (tab.id !== session.tabId || new URL(tab.url).origin !== new URL(session.url).origin) throw new Error("Page changed.");
        const credential = await native({ action: "credential", account, item: message.item, url: tab.url });
        const available = message.field === "totp" ? credential.hasTotp : credential[message.field];
        if (!available) throw new Error(t("loginHasNoField", { username: t("fieldUsername"), password: t("fieldPassword"), totp: t("fieldAuthCode") }[message.field] || message.field));
        await native({ action: "copy", account, item: message.item, field: message.field });
        port.postMessage({ type: "copied", item: message.item, field: message.field });
      } catch (error) { port.postMessage({ type: "rejected", error: error.message || t("couldNotCopy") }); }
    } else if (["fill", "generate_fill"].includes(message.type) && session.allowed.has(message.item)) {
      const item = session.items.get(message.item) || {};
      const generate = message.type === "generate_fill";
      if (generate && !session.setPassword) return;
      const verificationError = await verifyInlineClick(session, message.x, message.y);
      if (verificationError) { port.postMessage({ type: "rejected", error: verificationError }); return; }
      const tab = await activeTab();
      if (tab.id !== session.tabId || new URL(tab.url).origin !== new URL(session.url).origin) throw new Error("Page changed.");
      await api.tabs.sendMessage(session.tabId, { action: "rbw_inline_refocus", token: session.token }, { frameId: session.frameId }).catch(() => {});
      port.postMessage({ type: "state", item: message.item, active: true, name: item.name, text: generate ? t("savingNewPasswordTo", item.name) : null });
      try {
        // Saved before it reaches the page, so a new password is never lost;
        // the old one moves to the item's password history.
        if (generate) await saveGeneratedPassword(message.item, tab.url);
        const count = await fill({ item: message.item, type: session.kind, displayName: item.name, expectedTab: tab.id, expectedUrl: tab.url }, account);
        port.postMessage({ type: "state", item: message.item, active: false, filled: count > 0, name: item.name });
      } catch (error) { port.postMessage({ type: "state", item: message.item, active: false, error: error.message || t("couldNotFillPage") }); }
    }
    return;
  }
  const offer = offers.get(session.tabId);
  if (!offer || offer.origin !== session.origin) { port.postMessage({ type: "save_result", error: t("saveSuggestionExpired") }); return; }
  if (message.type === "save_choices") {
    try {
      // Only this site's logins can be updated (rbw rechecks the URI natively).
      const result = await cachedSearch({ account, url: offer.url, site_only: true, kind: "login" });
      const user = (offer.username || "").trim().toLowerCase();
      const items = result.items.filter(item => !item.protected).sort((a, b) => (String(b.username || "").toLowerCase() === user) - (String(a.username || "").toLowerCase() === user));
      port.postMessage({ type: "save_choices", items: items.slice(0, 30).map(item => ({ id: item.id, name: item.name, username: item.username })) });
    } catch (_) { port.postMessage({ type: "save_choices", items: [] }); }
  } else if (message.type === "save") {
    const verificationError = await verifyInlineClick(session, message.x, message.y);
    if (verificationError) { port.postMessage({ type: "save_result", error: verificationError }); return; }
    port.postMessage({ type: "save_started" });
    try { await applySaveOffer(session.tabId, typeof message.item === "string" ? message.item : null, account); }
    catch (error) { port.postMessage({ type: "save_result", error: error.message || t("couldNotSaveLogin") }); return; }
    session.savedItem = offer.addUri?.id || message.item || (await classifySaveOffer(account, offer.url, offer.username, offer.password)).item || null;
    session.savedAccount = offer.addUri?.account || account;
    port.postMessage({ type: "save_result", success: offer.addUri ? "site" : message.item ? "updated" : "saved", editable: !!session.savedItem });
    settings().then(() => refreshActiveBadge()).catch(() => {});
  } else if (message.type === "dismiss") {
    rememberUnsaved(offer); offers.delete(session.tabId); badge();
    closeInlineSession(session.token, true);
  }
}
api.runtime.onConnect.addListener(port => {
  if (port.name === "rbw-fingerprint") {
    if (port.sender?.id !== api.runtime.id || port.sender.url?.split(/[?#]/)[0] !== api.runtime.getURL("popup.html")) { port.disconnect(); return; }
    port.onDisconnect.addListener(() => { if (fingerprintScans) cancelNative("Fingerprint unlock cancelled."); });
    return;
  }
  if (port.name !== "rbw-inline") return;
  const sender = port.sender;
  if (sender?.id !== api.runtime.id || !sender.tab || sender.url?.split(/[?#]/)[0] !== api.runtime.getURL("inline.html")) { port.disconnect(); return; }
  const state = { session: null };
  let chain = Promise.resolve();
  port.onMessage.addListener(message => {
    // Resizing must not wait for a slow save or sync in the action queue.
    if (message.type === "size" && state.session) { inlineMessage(port, message, state); return; }
    chain = chain.then(() => inlineMessage(port, message, state)).catch(error => { try { port.postMessage({ type: "rejected", error: error.message || t("requestFailed") }); } catch (_) { /* Closed. */ } });
  });
});
// Compare a submitted login with this site's stored logins, natively and in
// memory only: identical credentials (e.g. just autofilled) need no prompt; a
// stored username with another password becomes an update suggestion.
// Reprompt-protected logins are never decrypted here, so they never prompt.
async function classifySaveOffer(account, url, username, password) {
  let result;
  try { result = await cachedSearch({ account, url, site_only: true, kind: "login" }); } catch (_) { return { saved: false, update: null }; }
  const user = username.trim().toLowerCase();
  let update = null;
  for (const item of result.items) {
    if (user && String(item.username || "").trim().toLowerCase() !== user) continue;
    if (item.protected) return { saved: true, update: null };
    let stored;
    try { stored = await native({ action: "credential", account, item: item.id, url }); } catch (_) { continue; }
    if (stored.password === password) return { saved: true, update: null, item: item.id };
    if (user && !update) update = { id: item.id, name: item.name, username: item.username || "" };
  }
  return { saved: false, update };
}
// The page's own icon, which the browser already loaded; the user is on this
// site, so unlike vault favicons this reveals nothing new to it.
async function saveOfferIcon(tabId, offer) {
  try {
    const source = (await api.tabs.get(tabId)).favIconUrl;
    if (typeof source === "string" && source.length <= 180000 && /^data:image\/(png|jpeg|gif|webp|x-icon|vnd\.microsoft\.icon|avif|svg\+xml)[;,]/i.test(source)) return source;
    if (typeof source === "string" && /^https:\/\//i.test(source)) {
      const value = await iconDataUrl(source); if (value) return value;
    }
    return await favicon(offer.origin);
  } catch (_) { return null; }
}
async function notifySaveOffer(tabId, offer) {
  const token = openInlineSession({ mode: "save", tabId, frameId: 0, origin: offer.origin, url: offer.url, payload: { mode: "save", host: new URL(offer.origin).host, username: offer.username, update: offer.update || null, addUri: offer.addUri ? { name: offer.addUri.name } : null, favicon: await saveOfferIcon(tabId, offer) } });
  return api.tabs.sendMessage(tabId, { action: "rbw_save_offer", token, origin: offer.origin }, { frameId: 0 });
}

async function saveGeneratedPassword(item, url) {
  const detail = await native({ action: "detail", account: null, item });
  if (detail.cipher.data?.type !== "login") throw new Error("Only a login can get a new password.");
  // Recheck the site with the same native matcher used for fill.
  await native({ action: "credential", account: null, item, url, manual: true });
  detail.cipher.data.password = await native({ action: "generate", account: null, length: null, passphrase: false, mode: null });
  await native({ action: "save", account: null, item, revision: detail.revision, cipher: detail.cipher });
  clearMetadata();
}
async function applySaveOffer(tabId, item, account) {
  const offer = offers.get(tabId); if (!offer) throw new Error(t("saveSuggestionExpired"));
  await saveOfferLogin(offer, item, account);
  clearTimeout(offer.timer); offers.delete(tabId); badge();
  return true;
}
async function saveOfferLogin(offer, item, account) {
  if (offer.addUri) {
    const detail = await native({ action: "detail", account: offer.addUri.account, item: offer.addUri.id });
    const data = detail.cipher.data, uris = data.uris || [];
    if (!uris.some(entry => { try { return new URL(entry.uri).origin === offer.origin; } catch (_) { return false; } })) {
      await native({ action: "save", account: offer.addUri.account, item: offer.addUri.id, revision: detail.revision, cipher: { ...detail.cipher, data: { ...data, uris: [...uris, { uri: offer.origin }] } } });
    }
    clearMetadata();
    return;
  }
  if (item) {
    const detail = await native({ action: "detail", account, item });
    // Recheck the originating site with the same native matcher used for fill.
    await native({ action: "credential", account, item, url: offer.url });
    detail.cipher.data.password = offer.password;
    if (offer.username) detail.cipher.data.username = offer.username;
    await native({ action: "save", account, item, revision: detail.revision, cipher: detail.cipher });
  } else {
    await native({ action: "save", account, item: null, revision: null, cipher: { name: new URL(offer.origin).hostname.replace(/^www\./, ""), data: { type: "login", username: offer.username, password: offer.password, uris: [{ uri: offer.origin }] }, fields: [] } });
  }
  unsavedLogins = unsavedLogins.filter(entry => entry.origin !== offer.origin || entry.username !== offer.username);
  clearMetadata();
}

function finish(id, response) {
  const operation = pending.get(id);
  if (!operation) return;
  clearTimeout(operation.timer); pending.delete(id); badge(); operation.respond(response);
  if (operation.approvalWindow != null) api.windows.remove(operation.approvalWindow).catch(() => {});
}
function originOf(url) {
  try { return new URL(url).origin; } catch (_) { return null; }
}
async function checkDocument(operation) {
  // Compare origins, not exact URLs: single-page apps (Authelia, ...) rewrite
  // their URL in place, and browsers disagree on when sender.url, tab.url and
  // the frame URL pick that up. A cross-document navigation of the requesting
  // frame cancels the request (webNavigation.onCommitted), and the document ID
  // pins the document down where the browser provides one.
  const tab = await api.tabs.get(operation.tabId);
  const topOrigin = originOf(operation.topUrl);
  if (originOf(tab.url) !== topOrigin) throw new Error(`The requesting page changed (${topOrigin} → ${originOf(tab.url) || "unknown"}).`);
  const frame = await api.webNavigation.getFrame({ tabId: operation.tabId, frameId: operation.frameId });
  if (!frame) throw new Error("The requesting frame is gone.");
  if (originOf(frame.url) !== operation.origin) throw new Error(`The requesting document changed (${operation.origin} → ${originOf(frame.url) || "unknown"}).`);
  if (operation.documentId && frame.documentId && frame.documentId !== operation.documentId) throw new Error("The requesting document was replaced.");
  return tab;
}
async function pageMessage(message, sender, respond) {
  if (sender.id !== api.runtime.id || !sender.tab || !sender.url) return respond({ error: "Invalid sender." });
  const url = new URL(sender.url);
  if (!sender.tab.url || new URL(sender.tab.url).origin !== url.origin) return respond({ fallback: true });
  if (message.action === "open_generator") {
    return api.windows.create({ url: api.runtime.getURL("popup.html?surface=window&page=generator"), type: "popup", width: 460, height: 680 }).then(() => respond({ result: true }), () => respond({ result: false }));
  }
  if (message.action === "open_settings") {
    return api.windows.create({ url: api.runtime.getURL("popup.html?surface=window&settings=1"), type: "popup", width: 460, height: 680 }).then(() => respond({ result: true }), () => respond({ result: false }));
  }
  const prefs = await settings();
  if (!isSecureFillUrl(sender.url, prefs.allowHttpFill)) return respond({ fallback: true });
  if (message.action === "passkey_cancel") {
    for (const [id, p] of pending) if (p.tabId === sender.tab.id && p.pageRequest === message.request) finish(id, { error: "Cancelled." });
    return respond({ result: true });
  }
  if (["undo_fill", "dismiss_fill"].includes(message.action)) {
    const undo = fillUndos.get(sender.tab.id);
    if (!undo || undo.token !== message.token || undo.url !== sender.tab.url || sender.url !== undo.url) return respond({ result: 0 });
    fillUndos.delete(sender.tab.id); clearTimeout(undo.timer);
    let restored = 0;
    for (const frame of undo.frames) {
      try {
        const results = await api.scripting.executeScript({ target: { tabId: sender.tab.id, frameIds: [frame.frameId] }, func: undoPageFill, args: [frame.url, undo.token, message.action === "undo_fill"] });
        restored += results[0]?.result || 0;
      } catch (_) { /* A navigated or removed frame has no surviving undo state. */ }
    }
    return respond({ result: restored });
  }
  const autofillBlocked = isAutofillBlocked(sender.url, prefs.autofillBlocklist);
  if (message.action === "passkey_available") return respond({ result: prefs.passkeys });
  if (message.action === "autofill_load") {
    if (!(prefs.autoFill || passkeyFlow(sender.tab.id)) || autofillBlocked || sender.frameId !== 0 || !sender.tab.active) return respond({ result: false });
    const results = await cachedSearch({ account: null, url: sender.url, site_only: true, kind: "login" });
    const eligible = results.items.filter(item => !item.protected && !isItemAutofillExcluded(item.id, prefs.autofillExcludedItems));
    if (!eligible.length) return respond({ result: false });
    const last = lastFill(sender.tab.id)?.item;
    if (message.otp) {
      // A 2FA step: fill the code of the login last filled here, else of the
      // first matching login that has an authenticator key.
      if (!prefs.autofillTotp) return respond({ result: false });
      for (const item of [...eligible].sort((a, b) => (b.id === last) - (a.id === last)).slice(0, 5)) {
        try {
          if ((await native({ action: "credential", account: null, item: item.id, url: sender.url })).hasTotp !== true) continue;
          return respond({ result: await fill({ item: item.id, totpOnly: true, automatic: true, expectedTab: sender.tab.id, expectedUrl: sender.tab.url }, null) });
        } catch (_) { /* Try the next login. */ }
      }
      return respond({ result: false });
    }
    const index = Math.max(0, eligible.findIndex(item => item.id === last));
    return respond({ result: await fill({ item: eligible[index].id, automatic: true, cycleIndex: index + 1, cycleCount: eligible.length, expectedTab: sender.tab.id, expectedUrl: sender.tab.url }, null) });
  }
  if (message.action === "inline_open") {
    if (!prefs.inlineSuggestions || autofillBlocked) return respond({ result: null });
    const kind = message.kind === "card" ? "card" : "login";
    // With auto-fill on page load the login is filled for you (the page may
    // focus its field before that has started); only an explicit request
    // (the inline icon) lists logins.
    if (kind === "login" && (prefs.autoFill || passkeyFlow(sender.tab.id)) && message.explicit !== true) return respond({ result: null });
    try {
      const result = await cachedSearch(kind === "card"
        ? { account: null, kind: "card" }
        : { account: null, url: sender.url, site_only: true, kind: "login" });
      const eligible = result.items.filter(v => !v.protected && !isItemAutofillExcluded(v.id, prefs.autofillExcludedItems));
      if (!eligible.length) return respond({ result: null });
      // The login of this sign-in so far comes first.
      const last = kind === "login" ? lastFill(sender.tab.id)?.item : null;
      eligible.sort((a, b) => (b.id === last) - (a.id === last));
      const items = eligible.slice(0, 5).map(v => ({ id: v.id, name: v.name, username: v.username, brand: kind === "card" ? String(v.username || "").split(",", 1)[0].trim() : null,
        favicon: kind === "login" && prefs.favicons ? faviconCache.get(v.iconOrigin)?.value || null : null }));
      const total = Math.max(eligible.length, (result.total ?? result.items.length) - (result.items.length - eligible.length));
      const setPassword = kind === "login" && message.setPassword === true;
      const token = openInlineSession({ mode: "choices", kind, setPassword, tabId: sender.tab.id, frameId: sender.frameId, url: sender.url, allowed: new Set(items.map(v => v.id)), items: new Map(items.map(v => [v.id, v])), payload: { mode: "choices", kind, items, total, setPassword, animations: prefs.animations, animationSpeed: prefs.animationSpeed } });
      return respond({ result: token, appIcon: await bundledIcon("icons/toolbar-48.png") });
    } catch (_) { return respond({ result: null }); }
  }
  if (message.action === "keyboard_fill_shortcut") {
    const tabId = sender.tab.id;
    contentShortcutTimes.set(tabId, Date.now());
    clearTimeout(shortcutTimers.get(tabId)); shortcutTimers.delete(tabId);
    const operation = queue.then(() => fillShortcut(tabId));
    queue = operation.catch(() => {});
    return respond({ result: await operation });
  }
  if (message.action === "login_step") {
    // The user submitted a username on its own: remember it for the password step that follows.
    if (!(prefs.savePrompts || prefs.autoFill) || typeof message.username !== "string" || !message.username || message.username.length > 1024) return respond({ result: false });
    loginSteps.set(sender.tab.id, { origin: url.origin, username: message.username, at: Date.now() });
    return respond({ result: true });
  }
  if (message.action === "save_offer") {
    if ((await remoteAgent.connection()).mode === "remote") return respond({ result: false });
    if (!(prefs.savePrompts || prefs.autoFill) || typeof message.username !== "string" || typeof message.password !== "string" || message.password.length > 4096 || message.username.length > 1024) return respond({ result: false });
    if (!isSecureFillUrl(sender.url, prefs.allowHttpFill)) return respond({ result: false });
    const tabId = sender.tab.id;
    // A sign-in in two steps: the password page names no user, the one before did (same origin, minutes, memory only).
    const step = loginSteps.get(tabId); loginSteps.delete(tabId);
    const username = message.username || (step && step.origin === url.origin && Date.now() - step.at < 300000 ? step.username : "");
    const manual = manualFills.get(tabId);
    if (manual) manualFills.delete(tabId);
    if (prefs.savePrompts && manual && manual.origin === url.origin && Date.now() - manual.at < 600000) {
      // The user filled this item by hand and the same credentials were submitted: suggest remembering the site.
      let stored = null;
      try { stored = await native({ action: "credential", account: manual.account, item: manual.item, url: sender.url, manual: true }); } catch (_) { /* Item gone. */ }
      if (stored && stored.password === message.password && String(stored.username || "").trim().toLowerCase() === username.trim().toLowerCase()) {
        const previous = offers.get(tabId); if (previous) clearTimeout(previous.timer);
        const offer = { origin: url.origin, url: sender.url, username: username, password: null, addUri: { id: manual.item, account: manual.account, name: manual.name || "this login" }, update: null, timer: setTimeout(() => { offers.delete(tabId); badge(); api.tabs.sendMessage(tabId, { action: "rbw_save_offer_clear" }).catch(() => {}); }, 120000) };
        offers.set(tabId, offer);
        rememberFill(tabId, manual.account, manual.item);
        notifySaveOffer(tabId, offer).catch(() => {});
        badge(); return respond({ result: true });
      }
    }
    const known = await classifySaveOffer(null, sender.url, username, message.password);
    // Typed in by hand: the next steps of this sign-in follow that login too.
    if (known.item) rememberFill(tabId, null, known.item);
    if (known.saved || !prefs.savePrompts) return respond({ result: false });
    const previous = offers.get(tabId); if (previous && (previous.origin !== url.origin || previous.username !== username)) rememberUnsaved(previous); else if (previous) clearTimeout(previous.timer);
    const offer = { origin: url.origin, url: sender.url, username: username, password: message.password, update: known.update, timer: setTimeout(() => { rememberUnsaved(offers.get(tabId)); offers.delete(tabId); badge(); api.tabs.sendMessage(tabId, { action: "rbw_save_offer_clear" }).catch(() => {}); }, 120000) };
    offers.set(tabId, offer);
    notifySaveOffer(tabId, offer).catch(() => {});
    badge(); return respond({ result: true });
  }
  if (!prefs.passkeys) return respond({ fallback: true });
  if (message.method === "create" && (await remoteAgent.connection()).mode === "remote") return respond({ fallback: true });
  if (!["get", "create"].includes(message.method) || typeof message.request !== "string" || JSON.stringify(message.options || {}).length > 65536) return respond({ error: "Invalid passkey request." });
  if ([...pending.values()].some(p => p.tabId === sender.tab.id) || pending.size >= 8) return respond({ error: "Another request is already pending." });
  const id = crypto.randomUUID();
  const operation = { id, method: message.method, origin: url.origin, options: structuredClone(message.options), tabId: sender.tab.id, frameId: sender.frameId, documentId: sender.documentId, topUrl: sender.tab.url, url: sender.url, pageRequest: message.request, respond, timer: setTimeout(() => finish(id, { error: "Passkey request expired." }), 305000) };
  pending.set(id, operation); badge();
  if (!message.conditional) {
    try {
      const tab = await api.tabs.get(sender.tab.id);
      const window = await api.windows.getLastFocused();
      // Open the toolbar UI only for the active page in the focused window.
      // If the browser refuses, keep the request badged for a manual click.
      if (pending.has(id) && tab.active && window.focused && tab.windowId === window.id) {
        // A window.open() sign-in popup (Google, Microsoft, ...) has no
        // toolbar, so neither openPopup nor a manual click can reach the
        // approval: show it in a window of its own.
        if (window.type === "normal") await api.action.openPopup({ windowId: tab.windowId });
        else {
          const approval = await api.windows.create({ url: api.runtime.getURL(`popup.html?surface=window&request=${id}`), type: "popup", width: 460, height: 680 });
          if (pending.has(id)) operation.approvalWindow = approval.id;
          else api.windows.remove(approval.id).catch(() => {});
        }
      }
    } catch (_) { /* The toolbar badge remains available until cancellation/expiry. */ }
  }
}
// Writes `text` to the system clipboard from the page's isolated world (a
// background worker has no clipboard access). The textarea fallback lives in
// a closed shadow root so the page can't read the value from the DOM.
async function copyToClipboard(tab, token, documentId, text) {
  const target = documentId ? { tabId: tab.id, documentIds: [documentId] } : { tabId: tab.id, frameIds: [0] };
  const [result] = await api.scripting.executeScript({ target, args: [tab.url, token, text], func: async (expectedUrl, fillToken, value) => {
    if (location.href !== expectedUrl || globalThis.__rbwClipboardFillToken !== fillToken) return false;
    delete globalThis.__rbwClipboardFillToken;
    try { await navigator.clipboard.writeText(value); return true; } catch (_) { /* Fall back to execCommand. */ }
    const host = document.createElement("div"); host.style.cssText = "position:fixed;top:-1000px;opacity:0";
    const area = document.createElement("textarea"); area.value = value; area.setAttribute("readonly", "");
    host.attachShadow({ mode: "closed" }).append(area); document.documentElement.append(host);
    area.select(); let ok = false; try { ok = document.execCommand("copy"); } catch (_) { /* Not allowed. */ }
    host.remove(); return ok;
  } });
  if (!result?.result) throw new Error(t("clipboardWriteFailed"));
}
async function fill(message, account) {
  const tab = await activeTab();
  const prefs = await settings();
  if (!isSecureFillUrl(tab.url, prefs.allowHttpFill)) throw new Error("rbw does not fill passwords into insecure HTTP pages.");
  if (message.expectedTab !== undefined && (tab.id !== message.expectedTab || tab.url !== message.expectedUrl)) throw new Error(t("activePageChanged"));
  if (isAutofillBlocked(tab.url, prefs.autofillBlocklist)) throw new Error(t("autofillBlockedSite"));
  if (isItemAutofillExcluded(message.item, prefs.autofillExcludedItems)) throw new Error(t("itemNotAutofilled"));
  const token = crypto.randomUUID();
  await api.tabs.sendMessage(tab.id, { action: "rbw_fill_state", token, active: true, item: message.item, name: message.displayName }).catch(() => {});
  const fillKind = message.type && message.type !== "login" ? message.type : "login";
  let shownName = message.displayName;
  inlineFillState(tab.id, fillKind, { item: message.item, active: true, name: shownName });
  let count = 0;
  let securityCodeFieldPresent = false;
  try {
    let credential, label, totpCode = null, shownUsername = null;
    if (message.type && message.type !== "login") {
      const detail = await native({ action: "detail", account, item: message.item });
      credential = { ...detail.cipher.data, custom: detail.cipher.fields };
      label = detail.cipher.name;
      if (!["card", "identity", "bank_account"].includes(credential.type)) throw new Error(t("itemCannotFill"));
      // Never into a page.
      if (credential.type === "bank_account") delete credential.pin;
    } else {
      credential = { type: "login", ...await native({ action: "credential", account, item: message.item, url: tab.url, manual: message.manual === true }) };
      if (message.totpOnly && !(credential.hasTotp === true && prefs.autofillTotp)) throw new Error(t("noAuthenticatorCodeToFill"));
      // The code is generated per fill and goes to the page like the password.
      if (credential.hasTotp === true && prefs.autofillTotp) totpCode = (await native({ action: "totp", account, item: message.item })).code;
      shownUsername = credential.username; if (message.totpOnly) credential = { type: "login", name: credential.name, totpOnly: true, totpCode };
      else if (totpCode) credential.totpCode = totpCode;
    }
    await api.tabs.sendMessage(tab.id, { action: "rbw_fill_state", token, active: true, item: message.item, name: label || credential.name || message.displayName }).catch(() => {});
    const current = await activeTab();
    if (current.id !== tab.id || current.url !== tab.url) throw new Error(t("pageChangedChooseFill"));
    const frames = await api.webNavigation.getAllFrames({ tabId: tab.id });
    const filledFrames = [];
    let topDocumentId;
    let topDocumentReady = false;
    const cardSecurityCode = ["fill", "clipboard"].includes(prefs.cardSecurityCode) ? prefs.cardSecurityCode : "off";
    const fillOptions = { automatic: message.automatic === true, animations: prefs.animations, animationSpeed: prefs.animationSpeed, icon: prefs.animations === "plaid" ? await getNotificationIcon() : null, cardSecurityCode };
    for (const frame of frames.filter(f => { try { return new URL(f.url).origin === new URL(tab.url).origin; } catch (_) { return false; } })) {
      try {
        await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [frame.frameId] }, files: ["fill-targets.js"] });
        const results = await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [frame.frameId] }, func: fillPage, args: [frame.url, credential, token, fillOptions] });
        const result = results[0]?.result || {};
        const filled = typeof result === "number" ? result : result.count || 0;
        count += filled;
        securityCodeFieldPresent ||= result.securityCodeFieldPresent === true;
        if (filled) filledFrames.push({ frameId: frame.frameId, url: frame.url });
        if (frame.frameId === 0 && results[0]?.result) { topDocumentReady = true; topDocumentId = results[0]?.documentId; }
      } catch (error) { if (frame.frameId === 0 && frames.length === 1) throw error; }
    }
    if (!count) throw new Error(t("noSupportedFields"));
    // Automatic, inline and popup fills all establish the shortcut's position.
    // Remember the item rather than its index: matching order can change.
    if (credential.type === "login") rememberFill(tab.id, account, message.item, tab.url);
    if (credential.type === "login" && message.manual === true && credential.matched === false) manualFills.set(tab.id, { account, item: message.item, origin: new URL(tab.url).origin, name: credential.name, at: Date.now() });
    const hasSecurityCode = credential.type === "card" && typeof credential.code === "string" && credential.code.length > 0;
    let copiedSecurityCode = false;
    let securityCodeCopyFailed = false;
    if (cardSecurityCode === "clipboard" && hasSecurityCode) {
      try { await native({ action: "copy_text", account, text: credential.code }); copiedSecurityCode = true; }
      catch (_) { securityCodeCopyFailed = true; }
    }
    // A login with TOTP: copy the current code (the native host generates and
    // copies it, so it never reaches the extension) for the site's next step.
    let copiedTotp = false;
    let totpCopyFailed = false;
    if (credential.type === "login" && credential.hasTotp === true && prefs.copyTotp) {
      // Copied by the extension itself, not the agent: the agent may have no
      // clipboard (no display), and then reported success without copying.
      try {
        if (!topDocumentReady) throw new Error("The requesting document changed.");
        await copyToClipboard(tab, token, topDocumentId, totpCode || (await native({ action: "totp", account, item: message.item })).code);
        copiedTotp = true;
      }
      catch (_) { totpCopyFailed = true; }
    }
    clearTimeout(fillUndos.get(tab.id)?.timer);
    fillUndos.set(tab.id, { token, url: tab.url, frames: filledFrames, timer: setTimeout(() => { if (fillUndos.get(tab.id)?.token === token) fillUndos.delete(tab.id); }, 10000) });
    // Only public display metadata goes to the notice, never the credential.
    shownName = label || credential.name || shownName;
    const notice = { undoToken: token, name: label || credential.name || t("item"), username: credential.type === "login" ? credential.username ?? shownUsername : null, position: message.cycleIndex, total: message.cycleCount, message: message.totpOnly ? t("noticeTwoFaFilled", label || credential.name || t("item")) : totpCopyFailed ? t("noticeTotpCopyFailed") : securityCodeCopyFailed ? t("noticeSecurityCopyFailed") : hasSecurityCode && securityCodeFieldPresent && cardSecurityCode === "off" ? t("noticeSecurityBlank") : hasSecurityCode && !securityCodeFieldPresent && cardSecurityCode === "fill" ? t("noticeNoSecurityField") : null,
      // The line below the title then names the item (and login) whose code is on the clipboard.
      clipboard: copiedTotp ? t("noticeTotpClipboard") : copiedSecurityCode ? t("noticeSecurityClipboard") : null };
    await notifyFill(tab, notice).catch(() => {});
    if (count > 0) hopIcon(prefs);
    return count;
  } finally {
    await api.tabs.sendMessage(tab.id, { action: "rbw_fill_state", token, active: false, item: message.item, filled: count > 0 }).catch(() => {});
    inlineFillState(tab.id, fillKind, { item: message.item, active: false, filled: count > 0, name: shownName });
  }
}
async function handle(message) {
  const account = message.account || null;
  if (["lock", "sync", "save", "mutate", "set_collections", "folders", "import", "save_offer_apply", "unsaved_login_apply", "passkey_approve", "move", "follow", "sync_follows"].includes(message.action)) clearMetadata();
  switch (message.action) {
    case "agent_connection": return remoteAgent.connection();
    case "set_agent_connection": {
      const connection = await remoteAgent.configure(message.mode, message.origin);
      cancelNative("Agent connection changed.");
      clearMetadata();
      popupStates.clear();
      editDraft = null;
      unsavedLogins = [];
      return connection;
    }
    case "pair_remote_agent": {
      const connection = await remoteAgent.connection();
      if (connection.mode !== "remote") throw new Error("Enable remote agent mode first.");
      return remoteAgent.pair(connection.origin, message.name);
    }
    case "remote_pairing_status": {
      const connection = await remoteAgent.connection();
      if (connection.mode !== "remote") throw new Error("Enable remote agent mode first.");
      return remoteAgent.send(connection.origin, "pairing_status");
    }
    case "bootstrap": {
      const preferences = await settings();
      const account = null;
      const status = await native({ action: "status", account });
      noteStatus(status);
      if (!status.unlocked) { clearMetadata(); popupStates.clear(); editDraft = null; unsavedLogins = []; }
      const selected = status.primary || status.accounts?.[0] || null;
      return { preferences, status, saved: status.unlocked ? popupStates.get(selected) || popupStates.get(account) || null : null };
    }
    case "unlock": {
      const result = message.fingerprint === true
        ? await fingerprintUnlock(account)
        : await native({ action: "unlock", account, password: typeof message.password === "string" ? message.password : null });
      setVaultUnlocked(true);
      return result;
    }
    case "cancel_unlock":
      cancelNative("Fingerprint unlock cancelled.");
      return true;
    case "status": {
      const state = await native({ action: "status", account });
      setVaultUnlocked(state.unlocked);
      if (!state.unlocked) { clearMetadata(); popupStates.clear(); editDraft = null; unsavedLogins = []; } return state;
    }
    case "sync": case "audit": case "audit_exposed":
      return native({ action: message.action, account });
    case "lock": {
      fillCycles.clear(); popupNotices.clear(); popupStates.clear(); editDraft = null; unsavedLogins = [];
      for (const id of [...pending.keys()]) finish(id, { error: "Vault locked." });
      for (const offer of offers.values()) clearTimeout(offer.timer); offers.clear();
      const result = await native({ action: "lock", account });
      setVaultUnlocked(false);
      return result;
    }
    case "export": return native({ action: "export", account, format: message.format, password: message.password || null, attachments: !!message.attachments });
    case "import": return native({ action: "import", account, token: message.token, password: message.password || null, overwrite: !!message.overwrite });
    case "agent_settings": return native({ action: "agent_settings", account });
    case "popup_notice": {
      const [tab] = await api.tabs.query({ active: true, currentWindow: true });
      const notice = popupNotices.get(tab?.id); popupNotices.delete(tab?.id);
      return notice && notice.url === tab.url && notice.expires > Date.now() ? notice : null;
    }
    case "passkey_sync_failure": return passkeySyncFailure;
    case "popup_state": return popupStates.get(account) || null;
    case "save_popup_state": {
      const value = message.state || {};
      const page = ["vault", "detail", "generator", "settings", "send", "health"].includes(value.page) ? value.page : "vault";
      const state = { page, item: typeof value.item === "string" ? value.item.slice(0, 128) : null, expanded: value.expanded === true,
        scroll: Math.max(0, Math.min(Number(value.scroll) || 0, 1000000)), filters: {} };
      for (const key of ["query", "kind", "folder", "collection", "view"]) state.filters[key] = typeof value.filters?.[key] === "string" ? value.filters[key].slice(0, 1024) : "";
      if (popupStates.size >= 8 && !popupStates.has(account)) popupStates.delete(popupStates.keys().next().value);
      popupStates.set(account, state); return true;
    }
    case "edit_draft": return editDraft?.account === account ? editDraft.draft : null;
    case "save_edit_draft": {
      const draft = cleanEditDraft(message.draft);
      editDraft = draft && { account, draft };
      return true;
    }
    case "preferences": return settings();
    case "managed_preferences": {
      try { return await api.storage.managed.get(null); } catch (_) { return {}; }
    }
    case "set_preferences": {
      const old = await settings();
      const next = normalizePreferences({ ...old, ...Object.fromEntries(Object.entries(message.preferences || {}).filter(([k, v]) => (k in defaults) && typeof v === typeof defaults[k])) });
      if (next.popupAccount !== old.popupAccount || JSON.stringify(next.accounts) !== JSON.stringify(old.accounts) || !next.favicons || next.uriMatchDefault !== old.uriMatchDefault) clearMetadata();
      await api.storage.local.set({ preferences: next });
      await pushSyncedPreferences(SYNC_KEYS.filter(key => JSON.stringify(next[key]) !== JSON.stringify(old[key])), next);
      return next;
    }
    case "sync_settings": return syncSettingsState();
    case "set_sync_settings": {
      await api.storage.local.set({ syncSettings: message.enabled === true });
      if (message.enabled === true) await mergeSyncedPreferences(true);
      return syncSettingsState();
    }
    case "search": {
      let tab; try { tab = await activeTab(); } catch (_) { /* Search also works on internal pages. */ }
      const query = { action: "search", account, query: String(message.query || ""), url: tab?.url || null, site_only: !!message.siteOnly, kind: message.kind || null, folder: message.folder || null, collection: message.collection || null, view: message.view || null };
      const prefs = await settings();
      const blockedPage = query.url && isAutofillBlocked(query.url, prefs.autofillBlocklist);
      if (blockedPage && query.site_only) return { items: [], total: 0 };
      if (query.view === "home" && !query.query && !query.site_only) {
        // Favorites are independent of the active tab; only suggestions need site matching.
        const favoritesQuery = { ...query, url: null, view: "favorites" };
        const snapshotKey = JSON.stringify({ action: "search", account, query: "", url: null, site_only: false, kind: query.kind, folder: query.folder, collection: query.collection, view: "favorites" });
        if (message.snapshot) {
          const entry = listCache.get(snapshotKey);
          const favorites = entry?.expires > Date.now() ? entry.value : null;
          if (!favorites) return null;
          if (blockedPage) return favorites;
          const matchingKey = JSON.stringify({ ...query, site_only: true, kind: query.kind || "login", view: null });
          const site = listCache.get(matchingKey);
          const matching = site?.expires > Date.now() ? site.value : null;
          if (!matching) return favorites;
          const ids = new Set(matching.items.map(item => item.id));
          const items = [...matching.items, ...favorites.items.filter(item => !ids.has(item.id))];
          return { ...favorites, items, total: items.length };
        }
        const [favorites, matching] = await Promise.all([
          cachedSearch(favoritesQuery),
          query.url && !blockedPage ? cachedSearch({ ...query, site_only: true, kind: query.kind || "login", view: null }) : Promise.resolve({ items: [] }),
        ]);
        const eligibleMatches = matching.items.filter(item => !isItemAutofillExcluded(item.id, prefs.autofillExcludedItems));
        const ids = new Set(eligibleMatches.map(item => item.id));
        const items = [...eligibleMatches, ...favorites.items.filter(item => !ids.has(item.id))];
        return { ...favorites, items, total: items.length };
      }
      if (message.snapshot) return null;
      const result = await cachedSearch(query);
      if (query.site_only) {
        const items = result.items.filter(item => !isItemAutofillExcluded(item.id, prefs.autofillExcludedItems));
        return { ...result, items, total: items.length };
      }
      return result;
    }
    case "favicon": return (await settings()).favicons ? favicon(message.origin) : null;
    case "folders": return native({ action: "folders", account, method: message.method, id: message.id || null, name: message.name || null });
    case "set_collections": return native({ action: "set_collections", account, item: message.item, collections: message.collections });
    case "collections": return native({ action: "collections", account });
    case "send": return native({ action: "send", account, method: message.method, data: message.data || {} });
    case "copy_text": return native({ action: "copy_text", account, text: message.text });
    case "attachment_download": return native({ action: "attachment_download", account, item: message.item, attachment: message.attachment });
    case "attachment_delete": return native({ action: "attachment_delete", account, item: message.item, attachment: message.attachment });
    case "upload_begin": return native({ action: "upload_begin", account, item: message.item, name: message.name, size: message.size });
    case "upload_chunk": return native({ action: "upload_chunk", account, token: message.token, offset: message.offset, data: message.data });
    case "upload_finish": return native({ action: "upload_finish", account, token: message.token });
    case "upload_cancel": return native({ action: "upload_cancel", account, token: message.token });
    case "totp": return native({ action: "totp", account, item: message.item });
    // Every configured account with its lock state, whatever the selection (settings page).
    case "status_all": return native({ action: "status", account: null, accounts: [] });
    case "detail": return native({ action: "detail", account, item: message.item });
    case "move": return native({ action: "move", account, item: message.item, to: message.to });
    case "save": {
      const removals = message.remove_passkeys, collections = message.collections?.length ? message.collections : undefined;
      // Older hosts must reject a removal request instead of silently preserving the key,
      // and a new item's collections instead of silently creating it in the personal vault.
      return native({ action: removals?.length ? "save_with_passkey_removals" : collections ? "save_in_collections" : "save",
        account, item: message.item || null, revision: message.revision || null, cipher: message.cipher, remove_passkeys: removals, collections });
    }
    case "mutate": return native({ action: "mutate", account, item: message.item, mutation: message.mutation });
    // Make a login follow another login's password (`leader: null` stops it), or resync every drifted follower.
    case "follow": return native({ action: "follow", account, item: message.item, leader: message.leader || null });
    case "sync_follows": return native({ action: "sync_follows", account, item: typeof message.item === "string" ? message.item : null });
    case "copy": {
      const { mode, origin } = await remoteAgent.connection();
      if (mode === "remote") return {
        clipboardText: await remoteAgent.call(origin, { action: "copy_value", item: message.item, field: message.field }),
      };
      return native({ action: "copy", account, item: message.item, field: message.field });
    }
    case "generate": return native({ action: "generate", account, length: message.length || null, passphrase: !!message.passphrase, mode: message.mode || null, ...generatorOptions(message) });
    case "fill": return fill({ ...message, manual: true }, account);
    case "pending": return [...pending.values()].map(p => ({ id: p.id, tabId: p.tabId, method: p.method, origin: p.origin, user: p.options.user?.name, rp: p.options.rp?.id || p.options.rpId || new URL(p.origin).hostname, verification: (p.method === "create" ? p.options.authenticatorSelection?.userVerification : p.options.userVerification) || "preferred" }));
    case "passkey_choices": {
      const p = pending.get(message.request); if (!p) throw new Error("This request has expired.");
      await checkDocument(p);
      if (p.method === "get") return native({ action: "passkey_candidates", account, origin: p.origin, options: p.options });
      const logins = await native({ action: "search", account, query: "", url: p.url, site_only: true, kind: "login" });
      if (!logins.items.some(item => item.passkeys)) return logins;
      const { items } = await native({
        action: "passkey_candidates", account, origin: p.origin,
        options: { challenge: p.options.challenge, rpId: p.options.rp?.id }
      }).catch(() => ({ items: [] }));
      return { ...logins, replacementChoices: items };
    }
    case "passkey_approve": {
      const p = pending.get(message.request); if (!p) throw new Error("This request has expired.");
      await checkDocument(p);
      const fingerprint = message.fingerprint === true, approve = call => fingerprint ? whileScanning(() => native(call)) : native(call);
      let result;
      if (p.method === "get") {
        if (!pending.has(p.id)) throw new Error("The request was cancelled.");
        await checkDocument(p);
        // The agent side does the rest: it syncs when its copy is stale, and
        // confirms the new counter after answering (see `passkeySyncFailure`).
        result = await approve({ action: "passkey_get", account, item: message.item || null, password: typeof message.password === "string" ? message.password : null, fingerprint, origin: p.origin, options: p.options });
      } else {
        result = await approve({ action: "passkey_create", progress: true, account, item: message.item || null, replace_credential: message.replaceCredential, password: typeof message.password === "string" ? message.password : null, fingerprint, origin: p.origin, options: p.options });
      }
      try {
        if (undoneSaves.has(result)) throw new Error("The request was cancelled.");
        await checkDocument(p);
        if (!pending.has(p.id)) throw new Error("The request was cancelled.");
      } catch (error) {
        if (p.method !== "get" && typeof result?.id === "string") await discardPasskey(result.id);
        throw error;
      }
      // The next steps of this sign-in (Authelia's password page after a
      // passkey) follow the login the passkey belongs to.
      if (p.method === "get" && typeof message.item === "string") rememberFill(p.tabId, account, message.item, p.url, true);
      finish(p.id, { result }); return true;
    }
    case "passkey_decline": finish(message.request, message.fallback ? { fallback: true } : { error: "Passkey request cancelled." }); return true;
    case "save_offers": return [...offers.entries()].map(([tabId, offer]) => ({ tabId, origin: offer.origin, username: offer.username }));
    case "save_offer_apply": {
      return applySaveOffer(message.tabId, message.item || null, account);
    }
    case "unsaved_logins": {
      // Drop entries the vault caught up with (saved elsewhere since), and
      // recheck which stored login each one would update.
      const entries = [];
      for (const entry of unsavedLogins) {
        const known = await classifySaveOffer(account, entry.url, entry.username, entry.password);
        if (known.saved) unsavedLogins = unsavedLogins.filter(other => other !== entry);
        else entries.push({ id: entry.id, host: new URL(entry.origin).host, username: entry.username, update: known.update, time: entry.time });
      }
      return entries;
    }
    case "unsaved_login_apply": {
      const entry = unsavedLogins.find(other => other.id === message.id); if (!entry) throw new Error("This unsaved login is no longer available.");
      await saveOfferLogin(entry, typeof message.item === "string" ? message.item : null, account); return true;
    }
    case "unsaved_login_dismiss": unsavedLogins = unsavedLogins.filter(entry => entry.id !== message.id); return true;
    case "save_offer_dismiss": {
      const offer = offers.get(message.tabId); if (offer) clearTimeout(offer.timer);
      offers.delete(message.tabId); badge(); return true;
    }
    default: throw new Error("Unknown action.");
  }
}
api.runtime.onMessage.addListener((message, sender, respond) => {
  const page = sender.url?.split(/[?#]/)[0];
  const trustedUI = sender.id === api.runtime.id && [api.runtime.getURL("popup.html"), api.runtime.getURL("options.html")].includes(page);
  // Options and pop-out pages may themselves live in a tab. Authenticate the
  // exact extension document before handling the narrower content-script API.
  if (trustedUI) {
    const independent = ["cancel_unlock", "preferences", "managed_preferences", "pending", "save_offers", "popup_notice", "favicon", "popup_state", "save_popup_state", "edit_draft", "save_edit_draft"].includes(message.action);
    const operation = independent ? handle(message) : queue.then(() => handle(message));
    if (!independent) queue = operation.catch(() => {});
    operation.then(result => {
      respond({ result });
      if (["unlock", "sync", "save", "mutate", "set_preferences", "import", "save_offer_apply", "unsaved_login_apply", "passkey_approve"].includes(message.action)) settings().then(() => refreshActiveBadge()).catch(() => {});
    }, error => respond({ error: error.message || "Operation failed.", diagnostic: error.diagnostic || null, detail: error.detail || null })); return true;
  }
  if (!sender.tab || !["passkey_request", "passkey_cancel", "passkey_available", "save_offer", "inline_open", "keyboard_fill_shortcut", "autofill_load", "undo_fill", "dismiss_fill", "open_settings", "open_generator"].includes(message?.action)) return false;
  pageMessage(message, sender, respond).catch(() => respond({ error: "Request failed." })); return true;
});

api.tabs.onRemoved.addListener(tabId => {
  suggestionCounts.delete(tabId); badgeRequests.delete(tabId);
  fillCycles.delete(tabId); popupNotices.delete(tabId); manualFills.delete(tabId); loginSteps.delete(tabId);
  for (const [id, p] of pending) if (p.tabId === tabId) finish(id, { error: "Page closed." });
  closeTabInlineSessions(tabId);
  const offer = offers.get(tabId); if (offer) { rememberUnsaved(offer); offers.delete(tabId); badge(); }
  badgeTabs.delete(tabId); forgetActionState(tabId);
});
// Firefox drops a tab's own badge and title when the tab loads a new page.
api.tabs.onUpdated.addListener((tabId, change) => { if (change.url || change.status === "loading") forgetActionState(tabId); });
// Closing a dedicated approval window declines its request, as nothing
// else would show it.
api.windows.onRemoved.addListener(windowId => {
  for (const [id, p] of pending) if (p.approvalWindow === windowId) { p.approvalWindow = null; finish(id, { error: "Passkey request cancelled." }); }
});
api.tabs.onActivated.addListener(({ tabId }) => { updateSuggestionsBadge(tabId).catch(() => {}); });
api.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.url || change.status === "loading") {
    suggestionCounts.delete(tabId); badgeRequests.delete(tabId); badge(tabId);
    // Keep the login for the sign-in's next page, but not the cycle position.
    const filled = fillCycles.get(tabId); if (filled) filled.url = null;
    popupNotices.delete(tabId);
    for (const [id, p] of pending) if (p.tabId === tabId) finish(id, { error: "Page navigated." });
    closeTabInlineSessions(tabId);
  }
  const offer = offers.get(tabId);
  if (change.status === "complete" && tab?.url && offer && new URL(tab.url).origin === offer.origin) {
    notifySaveOffer(tabId, offer).catch(() => {});
  }
  if (change.status === "complete" && tab?.active) updateSuggestionsBadge(tabId, tab).catch(() => {});
});
api.windows?.onFocusChanged?.addListener(windowId => {
  if (windowId >= 0) { refreshVaultLockState(); refreshActiveBadge().catch(() => {}); }
});
api.runtime.onInstalled.addListener(() => {
  api.contextMenus.removeAll().then(() => {
    api.contextMenus.create({ id: "rbw-open", title: t("fillWithRbw"), contexts: ["editable"] });
    api.contextMenus.create({ id: "rbw-generate", title: t("generatePassword"), contexts: ["editable"], documentUrlPatterns: ["https://*/*", "http://*/*"] });
  });
  api.alarms.create("rbw-vault-lock-state", { periodInMinutes: 1 });
  refreshVaultLockState();
});
api.runtime.onStartup.addListener(() => { refreshVaultLockState(); mergeSyncedPreferences(); });
api.storage.onChanged.addListener((_changes, area) => { if (area === "sync") mergeSyncedPreferences(); });
api.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === "rbw-vault-lock-state") refreshVaultLockState();
});
api.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab?.id) return;
  const target = { frameId: info.frameId || 0 };
  if (info.menuItemId === "rbw-open") {
    api.tabs.sendMessage(tab.id, { action: "open_inline_suggestions" }, target).catch(() => {});
  }
  if (info.menuItemId === "rbw-generate") {
    generateIntoField(tab, info.frameUrl || info.pageUrl, target).catch(() => {});
  }
});
async function generateIntoField(tab, url, target) {
  try {
    const prefs = await settings();
    if (!isSecureFillUrl(tab.url, prefs.allowHttpFill) || !isSecureFillUrl(url, prefs.allowHttpFill)) {
      throw new Error(t("httpUnencrypted"));
    }
    if ([tab.url, url].some(page => isAutofillBlocked(page, prefs.autofillBlocklist))) {
      throw new Error(t("autofillBlockedSite"));
    }
    const request = crypto.randomUUID();
    const limits = await api.tabs.sendMessage(tab.id, { action: "rbw_password_limits", url, request }, target);
    if (!limits) throw new Error(t("rightClickPasswordField"));
    const { min, max } = limits;
    if (max !== null && min > max) throw new Error(t("conflictingLimits"));
    const fits = password => password.length >= min && (max === null || password.length <= max);
    let password = await generateDefaultPassword();
    if (!fits(password)) {
      const length = Math.max(min, Math.min(password.length, max ?? 128, 128));
      if (length > 128) throw new Error(t("passwordTooLong"));
      password = await generateDefaultPassword(length);
      // A configured passphrase length counts words. Use characters if it cannot fit.
      if (!fits(password)) password = await generateDefaultPassword(length, "all");
    }
    if (!fits(password)) throw new Error(t("passwordWithinLimits"));
    const filled = await api.tabs.sendMessage(tab.id, { action: "rbw_generated_password", url, request, password }, target);
    if (!filled) throw new Error(t("passwordFieldChanged"));
    // Keep a copy on the clipboard (the agent's, so its clearing timeout
    // applies) for the sites that want it typed again somewhere else.
    await native({ action: "copy_text", account: null, text: password }).catch(() => {});
  } catch (err) {
    if ((await api.tabs.get(tab.id)).url === tab.url) {
      await notifyFill(tab, { title: t("noticePasswordNotFilled"), error: true, message: err.message });
    }
  }
}
async function fillShortcut(tabId) {
  let tab;
  try {
    tab = tabId === undefined ? await activeTab() : await api.tabs.get(tabId);
    if (!tab?.url || !/^https?:\/\//.test(tab.url)) throw new Error(t("openHttpPageFirst"));
    const prefs = await settings();
    if (!isSecureFillUrl(tab.url, prefs.allowHttpFill)) {
      await notifyFill(tab, { title: t("noticeAutofillBlocked"), error: true, message: t("httpUnencrypted"), settingsAction: true }).catch(() => {});
      return;
    }
    const account = null;
    if (isAutofillBlocked(tab.url, prefs.autofillBlocklist)) throw new Error(t("autofillBlockedSite"));
    const status = await native({ action: "status", account });
    noteStatus(status);
    if (!status.unlocked) {
      fillCycles.delete(tab.id);
      await notifyFill(tab, { title: t("noticeLocked"), error: true, message: t("noticeUnlockToAutofill") }).catch(() => {});
      return;
    }
    const result = await cachedSearch({ account, url: tab.url, site_only: true, kind: "login" });
    const eligible = result.items.filter(item => !isItemAutofillExcluded(item.id, prefs.autofillExcludedItems));
    if (!eligible.length) {
      fillCycles.delete(tab.id);
      await notifyFill(tab, { title: t("noticeNoMatches"), error: true, message: t("noticeNoMatchesText") }).catch(() => {});
      return;
    }
    // On the page it filled, the shortcut moves on to the next login; on a
    // later page of the same sign-in it starts with that login again.
    const previous = lastFill(tab.id);
    const previousIndex = previous?.account === account ? eligible.findIndex(item => item.id === previous.item) : -1;
    const index = previousIndex < 0 ? 0 : previous.url === tab.url ? (previousIndex + 1) % eligible.length : previousIndex;
    await fill({ item: eligible[index].id, displayName: eligible[index].name, expectedTab: tab.id, expectedUrl: tab.url, cycleIndex: index + 1, cycleCount: eligible.length }, account);
    popupNotices.delete(tab.id);
  } catch (err) {
    if (tab) {
      fillCycles.delete(tab.id);
      await notifyFill(tab, { title: t("noticeAutofillFailed"), error: true, message: err?.message || t("noticeCouldNotAutofill") }).catch(() => {});
    }
  }
}
// Bitwarden's generator options (see rbw::pwgen), passed on to the host when
// the generator page sets them; anything left out follows rbw's policy.
const GENERATOR_OPTIONS = ["uppercase", "lowercase", "numbers", "special", "min_numbers", "min_special", "avoid_ambiguous", "separator", "capitalize", "include_number"];
function generatorOptions(message) {
  return Object.fromEntries(GENERATOR_OPTIONS.filter(key => message[key] !== undefined && message[key] !== null).map(key => [key, message[key]]));
}
function generateDefaultPassword(length = null, mode = null) {
  return native({ action: "generate", account: null, length, passphrase: false, mode });
}
// Generates a password with rbw's defaults, puts it on the clipboard (the
// agent's, so its clearing timeout applies) and says so on the page. The
// password itself never reaches the page or the notice.
async function generateToClipboard() {
  let notice = { title: t("noticePasswordCopied"), message: t("noticeNewPasswordOnClipboard"), clipboard: t("noticePasswordCopiedClipboard"), generatorAction: true };
  try {
    const text = await generateDefaultPassword();
    await native({ action: "copy_text", account: null, text });
  } catch (err) {
    notice = { title: t("noticeCouldNotGenerate"), message: err?.message || t("noticeNoAnswer"), error: true };
  }
  try {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) throw new Error("no tab");
    await notifyFill(tab, notice);
  } catch (_) {
    // Internal pages take no overlay: flash the toolbar badge instead.
    setAction("setBadgeText", { text: notice.error ? "!" : "✓" });
    setTimeout(() => refreshActiveBadge().catch(() => {}), 2500);
  }
}
api.commands.onCommand.addListener(command => {
  if (command === "generate-password") { const operation = queue.then(generateToClipboard); queue = operation.catch(() => {}); return; }
  if (command === "open-vault") { api.action.openPopup().catch(() => {}); return; }
  if (command === "fill-login") {
    // Firefox may reserve this shortcut for a browser action. The content
    // fallback handles the page key event; delay the command path briefly to
    // avoid filling twice when both events are delivered.
    api.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
      if (!tab?.id) return;
      if (Date.now() - (contentShortcutTimes.get(tab.id) || 0) < 500) return;
      clearTimeout(shortcutTimers.get(tab.id));
      const timer = setTimeout(() => {
        shortcutTimers.delete(tab.id);
        if (Date.now() - (contentShortcutTimes.get(tab.id) || 0) >= 500) {
          const operation = queue.then(() => fillShortcut(tab.id));
          queue = operation.catch(() => {});
        }
      }, 100);
      shortcutTimers.set(tab.id, timer);
    }).catch(() => {});
  }
});

api.webNavigation.onCommitted.addListener(details => {
  for (const [id, p] of pending) if (p.tabId === details.tabId && p.frameId === details.frameId) finish(id, { error: "Document navigated." });
});

api.alarms.create("rbw-vault-lock-state", { periodInMinutes: 1 });
settings().then(async preferences => {
  await refreshVaultLockState(preferences);
  await refreshActiveBadge();
}).catch(() => {});
