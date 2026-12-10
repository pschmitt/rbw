"use strict";
// The passkey prompt: a page started from the live view wants a passkey. As
// the rbw popup's approval page: the site, the vault's accounts for it (one
// click signs in with that one), another authenticator, or cancel. The live
// view does the signing once this frame has answered.
let current = null;   // {id, abort}

function answer(use, entry = null, device = false, extra = {}) {
  if (!current) return;
  const { id, abort } = current;
  current = null;
  abort.abort();
  bd.answerPasskey(id, use, use ? entry : null, device, use ? extra : {});
}
$("close").onclick = () => answer(false);
$("cancel-passkey").onclick = () => answer(false);
// The browser's own way (a security key, the phone): the page goes on without rbw.
$("use-device").onclick = () => answer(false, null, true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.preventDefault(); answer(false); } });

// The site's favicon instead of the key (the live view asks its node), as on
// the popup's approval page.
let siteIcon = Promise.resolve(null);
function withFavicon(target) {
  siteIcon.then((src) => {
    if (!src || !target.isConnected) return;
    const image = document.createElement("img");
    image.alt = "";
    image.src = src;
    image.onerror = () => target.replaceChildren(icon("key"));
    target.replaceChildren(image);
  });
}

function choice(e, rpId) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "passkey-choice";
  const iconBox = document.createElement("span");
  iconBox.className = "passkey-choice-icon";
  iconBox.append(icon("key"));
  const text = document.createElement("span");
  text.className = "passkey-choice-text";
  const strong = document.createElement("strong");
  strong.textContent = e.name || "Passkey";
  const small = document.createElement("small");
  small.textContent = e.user || e.passkey_user || rpId;
  text.append(strong, small);
  b.append(iconBox, text);
  withFavicon(iconBox);
  b.onclick = () => {
    b.classList.add("is-selected");
    $("approval-items").classList.add("is-busy");
    answer(true, e.id);
  };
  return b;
}

bd.on("passkey.end", (m) => { if (current?.id === m.id) { current.abort.abort(); current = null; } });
bd.on("passkey", async (m) => {
  $("create-search-row").hidden = true;
  $("create-new").hidden = true;
  $("create-new").classList.remove("passkey-choice", "is-selected");
  $("approval-title").textContent = "Sign in with a passkey";
  current?.abort.abort();
  const abort = new AbortController();
  current = { id: m.id, abort };
  const rpId = m.site;
  const info = $("approval-description"), items = $("approval-items"), cancel = $("cancel-passkey");
  const set = (text, cls = "") => { if (current?.id === m.id) { info.textContent = text; info.className = "hint " + cls; } };
  $("approval-origin").textContent = rpId;
  siteIcon = bd.request("favicon", { url: `https://${rpId}` }).catch(() => null);
  const emblem = document.querySelector(".passkey-emblem");
  emblem.replaceChildren(icon("key"));
  withFavicon(emblem);
  warning($("public"), m.warning);
  cancel.lastChild.textContent = "Cancel";
  items.classList.remove("is-busy");
  items.replaceChildren();
  set("Checking the vault…", "checking");
  cancel.focus();
  try {
    // The lookup stops with the prompt (closed, or answered).
    const found = await bd.request("passkey.find", {}, { signal: abort.signal });
    if (current?.id !== m.id) return;
    if (found?.locked) {
      set("Your vault is locked. Continue to unlock it from your phone.", "locked");
      const unlock = document.createElement("button");
      unlock.type = "button";
      unlock.className = "primary passkey-locked";
      unlock.append(icon("unlock"), "Unlock and continue");
      unlock.onclick = () => answer(true, null);
      items.replaceChildren(unlock);
      unlock.focus();
    } else if (!Array.isArray(found) || !found.length) {
      // Nothing to approve: say so and get out of the way. The site hears "cancelled"
      // and usually offers another way to sign in (password, code, ...).
      set(`No passkey for ${rpId} in your vault: sign in another way.`, "bad");
      cancel.lastChild.textContent = "OK";
      cancel.focus();
      setTimeout(() => { if (current?.id === m.id) answer(false); }, 6000);
    } else {
      set("Choose an account to continue.");
      items.replaceChildren(...found.map((e) => choice(e, rpId)));
    }
  } catch (err) {
    if (err.aborted || current?.id !== m.id) return;
    set(err.message, "bad");
    // The lookup itself failed: rbw may still find the entry.
    if (!/no passkey|no matching|no entry|No secret agent/i.test(err.message)) {
      const anyway = document.createElement("button");
      anyway.type = "button";
      anyway.className = "primary passkey-locked";
      anyway.append(icon("key"), "Try the vault anyway");
      anyway.onclick = () => answer(true, null);
      items.replaceChildren(anyway);
    }
  }
});

// ---------------------------------------------------------------------------
// The registration prompt: a page started from the live view wants to create a
// passkey (a site's "Create a passkey"). Pick the login that receives it (the
// site's logins first, or search the vault), or save it to a new login; an
// entry that already has a passkey for the site is replaced only after a second,
// explicit click. The live view has the secret agent create it (rbw passkey
// create) once this frame has answered.
let created = null;   // {rpId, user, held: Set of entry ids with a passkey for the site}

function entryChoice(e) {
  const rpId = created.rpId;
  const held = created.held.has(e.id);
  const b = document.createElement("button");
  b.type = "button";
  b.className = "passkey-choice";
  const iconBox = document.createElement("span");
  iconBox.className = "passkey-choice-icon";
  iconBox.append(icon("key"));
  const text = document.createElement("span");
  text.className = "passkey-choice-text";
  const strong = document.createElement("strong");
  strong.textContent = e.name || "Login";
  const small = document.createElement("small");
  const base = e.user || "no username";
  small.textContent = held ? `${base} · has a passkey for ${rpId}: click to replace it` : base;
  if (held) small.style.color = "var(--warn)";
  text.append(strong, small);
  b.append(iconBox, text);
  withFavicon(iconBox);
  let armed = false;
  b.onclick = () => {
    if (held && !armed) {
      // Replacing loses the old passkey: ask again, explicitly.
      armed = true;
      small.textContent = `Click again to replace its passkey for ${rpId}`;
      b.classList.add("is-selected");
      return;
    }
    b.classList.add("is-selected");
    $("approval-items").classList.add("is-busy");
    answer(true, e.id, false, held ? { replace: true } : {});
  };
  return b;
}

// Which logins already hold a passkey for the site (they need an explicit replace).
async function loadHeld(m) {
  try {
    const held = await bd.request("passkey.find", {}, { signal: current.abort.signal });
    if (current?.id === m.id && Array.isArray(held)) created.held = new Set(held.map((e) => e.id));
  } catch { /* "no passkey for the site" is the usual answer: nothing to replace */ }
}

async function listLogins(m, query, unlock = false) {
  const items = $("approval-items"), info = $("approval-description");
  const set = (text, cls = "") => { if (current?.id === m.id) { info.textContent = text; info.className = "hint " + cls; } };
  const abort = current.abort;
  let found;
  try {
    found = await bd.request("passkey.logins", { query: query || null, unlock }, { signal: abort.signal, onNote: (n) => set(n, "locked checking") });
  } catch (err) {
    if (err.aborted || current?.id !== m.id) return;
    set(err.message, "bad");
    return;
  }
  if (current?.id !== m.id) return;
  if (found?.locked) {
    set("Your vault is locked. Unlock it from your phone to pick a login.", "locked");
    const unlockButton = document.createElement("button");
    unlockButton.type = "button";
    unlockButton.className = "primary passkey-locked";
    unlockButton.append(icon("unlock"), "Unlock from your phone");
    unlockButton.onclick = async () => {
      set("Unlocking the vault…", "checking");
      await listLogins(m, query, true);
      loadHeld(m).then(() => { if (current?.id === m.id && !$("approval-items").classList.contains("is-busy")) listLogins(m, query); });
    };
    items.replaceChildren(unlockButton);
    unlockButton.focus();
    return;
  }
  const list = Array.isArray(found) ? found : [];
  set(list.length ? (query ? "Matches in your vault. Choose the login that receives the passkey." : `Choose the login that receives the passkey for ${created.rpId}.`)
    : (query ? `Nothing in your vault matches “${query}”.` : `No logins for ${created.rpId} in your vault: search for one, or save it to a new login.`));
  items.replaceChildren(...list.map(entryChoice));
}

bd.on("passkey.create", async (m) => {
  current?.abort.abort();
  const abort = new AbortController();
  current = { id: m.id, abort };
  const rpId = m.site;
  created = { rpId, user: m.user || "", held: new Set() };
  const info = $("approval-description"), items = $("approval-items"), cancel = $("cancel-passkey");
  $("approval-title").textContent = "Create a passkey";
  $("approval-origin").textContent = m.user ? `${rpId} · ${m.user}` : rpId;
  siteIcon = bd.request("favicon", { url: `https://${rpId}` }).catch(() => null);
  const emblem = document.querySelector(".passkey-emblem");
  emblem.replaceChildren(icon("key"));
  withFavicon(emblem);
  warning($("public"), m.warning);
  cancel.lastChild.textContent = "Cancel";
  items.classList.remove("is-busy");
  items.replaceChildren();
  info.textContent = "Checking the vault…";
  info.className = "hint checking";
  const search = $("create-search"), row = $("create-search-row"), fresh = $("create-new");
  search.value = "";
  row.hidden = false;
  // A new login: the site, the request's user name and its address; nothing else.
  fresh.replaceChildren();
  fresh.className = "passkey-choice";
  const box = document.createElement("span");
  box.className = "passkey-choice-icon";
  box.append(icon("key"));
  const text = document.createElement("span");
  text.className = "passkey-choice-text";
  const strong = document.createElement("strong");
  strong.textContent = `Save to a new login for ${rpId}`;
  const small = document.createElement("small");
  small.textContent = m.user ? `User name ${m.user}` : "Without a user name";
  text.append(strong, small);
  fresh.append(box, text);
  fresh.hidden = false;
  fresh.onclick = () => {
    fresh.classList.add("is-selected");
    items.classList.add("is-busy");
    answer(true, null, false, { newEntry: true });
  };
  let timer = null;
  search.oninput = () => {
    clearTimeout(timer);
    timer = setTimeout(() => { if (current?.id === m.id) listLogins(m, search.value.trim()); }, 300);
  };
  cancel.focus();
  await loadHeld(m);
  if (current?.id === m.id) listLogins(m, "");
});
