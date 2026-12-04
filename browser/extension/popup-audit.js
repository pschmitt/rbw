function auditItem(item) {
  // The vault list's own card; older hosts send names only, which can't be opened.
  if (item.id) return itemRow(item, "health");
  const row = element("div", null, "health-item"); row.append(element("strong", item.name)); return row;
}
function auditPaged(container, entries, size, render) {
  const more = element("button", null, "health-more"); more.type = "button"; let shown = 0;
  const step = () => {
    for (const entry of entries.slice(shown, shown + size)) container.insertBefore(render(entry), more);
    shown = Math.min(entries.length, shown + size);
    if (shown >= entries.length) more.remove(); else more.textContent = `Show ${Math.min(size, entries.length - shown)} more · ${entries.length - shown} left`;
  };
  more.onclick = step; container.append(more); step();
}
function auditSection(id, iconName, title, tone, count, note, fill) {
  const section = element(count ? "details" : "div", null, `health-section tone-${count ? tone : "ok"}`); section.id = id;
  const head = element(count ? "summary" : "div", null, count ? "" : "health-head");
  const badge = element("span", null, "health-badge small"); badge.append(icon(count ? iconName : "check"));
  const text = element("span", null, "health-section-title"); text.append(element("strong", title), element("small", count ? note : "All clear"));
  head.append(badge, text);
  if (!count) { section.append(head); return section; }
  const chevron = element("span", null, "health-chevron"); chevron.append(icon("chevron-down"));
  head.append(element("span", String(count), "health-count"), chevron); section.append(head);
  const body = element("div", null, "health-body"); fill(body); section.append(body);
  return section;
}
// The breach check is opt-in per run: it is the one health check that talks
// to a third party, so nothing is sent until the button is pressed. Results
// live as long as the unlocked vault view (healthRun changes on lock).
let auditLast = null, auditExposed = null;
function dropExposed() { auditExposed = null; }
function exposedPrompt(note, again) {
  const section = element("details", null, "health-section tone-idle"); section.id = "health-exposed"; section.dataset.pending = "1";
  const head = element("summary"), badge = element("span", null, "health-badge small"); badge.append(icon("warning"));
  const text = element("span", null, "health-section-title"); text.append(element("strong", "Exposed passwords"), element("small", again ? "Some passwords could not be checked" : "Not checked yet"));
  const chevron = element("span", null, "health-chevron"); chevron.append(icon("chevron-down"));
  head.append(badge, text, chevron); section.append(head);
  const body = element("div", null, "health-body"), check = element("button", again ? "Try again" : "Check for exposed passwords", "primary health-check"); check.type = "button";
  check.onclick = () => attempt(runExposed);
  body.append(element("p", note, "hint"), check); section.append(body);
  return section;
}
const EXPOSED_NOTE = "Looks your passwords up in Have I Been Pwned’s list of known data breaches. For each password only the first 5 characters of its SHA-1 hash are sent to api.pwnedpasswords.com, so neither the password nor the rest of the hash leaves this device. Nothing else about your vault is sent.";
function exposedSection(card) {
  const result = auditExposed && auditExposed.run === healthRun ? auditExposed.result : null;
  if (!result) return [exposedPrompt(EXPOSED_NOTE, false), null];
  const items = result.exposed_items || [];
  if (result.unchecked && !items.length) return [exposedPrompt(result.checked ? `${result.unchecked} of ${result.checked + result.unchecked} passwords could not be checked.` : "Could not reach Have I Been Pwned. Check your connection and try again.", true), null];
  const section = auditSection("health-exposed", "warning", "Exposed passwords", "danger", items.length, `Found in known data breaches${result.unchecked ? `; ${result.unchecked} could not be checked` : ""}`, body => card(body, items));
  return [section, items.length];
}
function renderAudit(result) {
  auditLast = result;
  // Older hosts only list names: show those, without links.
  const named = items => items.map(item => typeof item === "string" ? { name: item } : item);
  const reused = result.reused_items || result.reused.map(named), short = result.short_items || named(result.short);
  const noTotp = result.without_totp_items || [], noTotpCount = result.without_totp_items ? noTotp.length : result.without_totp;
  const weak = result.weak_items || [], insecure = result.insecure_items || [];
  const sharing = reused.reduce((total, group) => total + group.length, 0);
  const card = (body, entries) => { const box = element("div", null, "health-group"); body.append(box); auditPaged(box, entries, AUDIT_PAGE.items, auditItem); };
  const [exposed, exposedCount] = exposedSection(card);
  const sections = [
    auditSection("health-reused", "warning", "Reused passwords", "danger", reused.length, `${sharing} logins share ${reused.length} ${reused.length === 1 ? "password" : "passwords"}`, body => auditPaged(body, reused, AUDIT_PAGE.groups, group => {
      const box = element("div", null, "health-group"); box.append(element("div", `Shared by ${group.length} logins`, "health-group-head"), ...group.map(auditItem)); return box;
    })),
    exposed,
    auditSection("health-weak", "lock", "Weak passwords", "danger", weak.length, "Easy to guess: common words, patterns or too little variety", body => card(body, weak)),
    auditSection("health-short", "lock", "Short passwords", "warn", short.length, "Fewer than 12 characters", body => card(body, short)),
    auditSection("health-insecure", "warning", "Unsecured websites", "warn", insecure.length, "Saved with an http:// address, so the password travels unencrypted", body => card(body, insecure)),
    auditSection("health-totp", "shield", "No authenticator code", "warn", noTotpCount, "Says nothing about the site’s other 2FA options", body => {
      if (noTotp.length) card(body, noTotp); else body.append(element("p", `${noTotpCount} password logins have no TOTP saved.`, "hint"));
    }),
  ];
  const tiles = element("div", null, "health-tiles");
  for (const [label, count, tone, section] of [["Reused", reused.length, "danger", sections[0]], ["Exposed", exposedCount, "danger", sections[1]], ["Weak", weak.length, "danger", sections[2]], ["Short", short.length, "warn", sections[3]], ["Unsecured", insecure.length, "warn", sections[4]], ["No TOTP", noTotpCount, "warn", sections[5]]]) {
    const unchecked = count === null;
    const tile = element("button", null, `health-tile${unchecked ? "" : ` tone-${count ? tone : "ok"}`}`); tile.type = "button"; tile.append(element("strong", unchecked ? "?" : String(count)), element("small", label));
    tile.onclick = () => { if (section.tagName === "DETAILS") section.open = true; section.scrollIntoView({ block: "start", behavior: "smooth" }); };
    tiles.append(tile);
  }
  const note = result.logins == null ? "Checked locally." : `${result.logins} ${result.logins === 1 ? "login" : "logins"} checked locally.`;
  $("audit-results").replaceChildren(tiles, ...sections, element("p", `${note} Passwords never leave rbw${auditExposed && auditExposed.run === healthRun ? ", apart from the hash prefixes of the breach check" : ""}.`, "hint health-foot"));
  const first = sections.find(section => section.tagName === "DETAILS" && !section.dataset.pending); if (first) first.open = true;
}
async function runExposed() {
  const run = healthRun, button = document.querySelector(".health-check");
  if (button) { button.disabled = true; button.textContent = "Checking…"; }
  try {
    const result = await request("audit_exposed");
    if (run !== healthRun) return;
    auditExposed = { run, result };
    if (auditLast) renderAudit(auditLast);
    const section = $("health-exposed"); if (section) { if (section.tagName === "DETAILS") section.open = true; section.scrollIntoView({ block: "start" }); }
  } finally { if (button && button.isConnected) { button.disabled = false; button.textContent = "Check for exposed passwords"; } }
}
function renderAuditLoading() {
  const box = element("div", null, "health-loading"), spin = element("span", null, "health-spinner"); spin.append(icon("refresh"));
  box.append(spin, element("strong", "Checking your vault"), element("small", "Looking for reused, weak and short passwords and unsecured sites. This stays on this device."));
  $("audit-results").replaceChildren(box);
}
async function runAudit() {
  if (healthState === "loading") return;
  healthState = "loading"; const run = healthRun;
  // A re-check keeps the old results in view while it runs.
  if (!$("audit-results").children.length) renderAuditLoading();
  $("audit").classList.add("is-syncing"); $("audit").disabled = true;
  try {
    const result = await request("audit");
    if (run !== healthRun) return;
    // Different findings mean the vault changed (maybe by a sync): the breach check ran on the old one.
    if (auditLast && JSON.stringify(auditLast) !== JSON.stringify(result)) auditExposed = null;
    renderAudit(result); healthState = "done";
  } catch (error) {
    if (run === healthRun) { healthState = "idle"; $("audit-results").replaceChildren(); }
    throw error;
  } finally { $("audit").classList.remove("is-syncing"); $("audit").disabled = false; }
}
