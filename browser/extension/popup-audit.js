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
    if (shown >= entries.length) more.remove(); else more.textContent = t("showMoreLeft", Math.min(size, entries.length - shown), entries.length - shown);
  };
  more.onclick = step; container.append(more); step();
}
// rbw-browser shortens very long lists to fit its answer: say so under what there is.
function auditShortened(container, shown, total) {
  if (shown < total) container.append(element("p", t("showingLogins", shown, total), "hint"));
}
function auditSection(id, iconName, title, tone, count, note, fill) {
  const section = element(count ? "details" : "div", null, `health-section tone-${count ? tone : "ok"}`); section.id = id;
  const head = element(count ? "summary" : "div", null, count ? "" : "health-head");
  const badge = element("span", null, "health-badge small"); badge.append(icon(count ? iconName : "check"));
  const text = element("span", null, "health-section-title"); text.append(element("strong", title), element("small", count ? note : t("allClear")));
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
  const text = element("span", null, "health-section-title"); text.append(element("strong", t("exposedPasswords")), element("small", again ? t("someNotChecked") : t("notCheckedYet")));
  const chevron = element("span", null, "health-chevron"); chevron.append(icon("chevron-down"));
  head.append(badge, text, chevron); section.append(head);
  const body = element("div", null, "health-body"), check = element("button", again ? t("tryAgain") : t("checkExposed"), "primary health-check"); check.type = "button";
  check.onclick = () => attempt(runExposed);
  body.append(element("p", note, "hint"), check); section.append(body);
  return section;
}
function exposedSection(card) {
  const result = auditExposed && auditExposed.run === healthRun ? auditExposed.result : null;
  if (!result) return [exposedPrompt(t("exposedNote"), false), null];
  const items = result.exposed_items || [], total = result.exposed ?? items.length;
  if (result.unchecked && !items.length) return [exposedPrompt(result.checked ? t("uncheckedOfTotal", result.unchecked, result.checked + result.unchecked) : t("couldNotReachHibp"), true), null];
  const section = auditSection("health-exposed", "warning", t("exposedPasswords"), "danger", total, result.unchecked ? t("foundInBreachesUnchecked", result.unchecked) : t("foundInBreaches"), body => card(body, items, total));
  return [section, total];
}
function renderAudit(result) {
  auditLast = result;
  // Older hosts only list names: show those, without links.
  const named = items => items.map(item => typeof item === "string" ? { name: item } : item);
  const reused = result.reused_items || result.reused.map(named), short = result.short_items || named(result.short);
  const noTotp = result.without_totp_items || [], noTotpCount = result.without_totp ?? noTotp.length;
  const weak = result.weak_items || [], insecure = result.insecure_items || [], drifted = result.drifted_items || [];
  // Newer hosts count; a list can be shorter than its count.
  const counts = { reused: reused.length, reused_logins: reused.reduce((total, group) => total + group.length, 0), weak: weak.length, short: short.length, insecure: insecure.length, drifted: drifted.length, ...result.counts };
  const card = (body, entries, total = entries.length) => { const box = element("div", null, "health-group"); body.append(box); auditPaged(box, entries, AUDIT_PAGE.items, auditItem); auditShortened(body, entries.length, total); };
  const [exposed, exposedCount] = exposedSection(card);
  const sections = [
    auditSection("health-reused", "warning", t("reusedPasswords"), "danger", counts.reused, tn("loginsSharePasswords", counts.reused, counts.reused_logins), body => auditPaged(body, reused, AUDIT_PAGE.groups, group => {
      const box = element("div", null, "health-group"); box.append(element("div", t("sharedByLogins", result.reused_sizes?.[reused.indexOf(group)] ?? group.length), "health-group-head"), ...group.map(auditItem)); return box;
    })),
    exposed,
    auditSection("health-weak", "lock", t("weakPasswords"), "danger", counts.weak, t("weakNote"), body => card(body, weak, counts.weak)),
    auditSection("health-short", "lock", t("shortPasswords"), "warn", counts.short, t("fewerThan12"), body => card(body, short, counts.short)),
    auditSection("health-insecure", "warning", t("unsecuredWebsites"), "warn", counts.insecure, t("unsecuredNote"), body => card(body, insecure, counts.insecure)),
    auditSection("health-totp", "shield", t("noAuthenticatorCode"), "warn", noTotpCount, t("noTotpNote"), body => {
      if (noTotp.length) card(body, noTotp, noTotpCount); else body.append(element("p", t("noTotpSaved", noTotpCount), "hint"));
    }),
  ];
  const tileList = [[t("tileReused"), counts.reused, "danger", sections[0]], [t("tileExposed"), exposedCount, "danger", sections[1]], [t("tileWeak"), counts.weak, "danger", sections[2]], [t("tileShort"), counts.short, "warn", sections[3]], [t("tileUnsecured"), counts.insecure, "warn", sections[4]], [t("tileNoTotp"), noTotpCount, "warn", sections[5]]];
  // Logins following another login's password (`dev.pschmitt.rbw.follows`) that no longer have it; only shown when there are some.
  if (drifted.length) {
    const section = auditSection("health-drifted", "refresh", t("driftedPasswords"), "warn", counts.drifted, t("driftedNote"), body => {
      const sync = element("button", t("syncFollowers"), "health-check"); sync.type = "button";
      sync.onclick = () => attempt(async () => { await request("sync_follows"); await runAudit(); });
      body.append(sync); card(body, drifted, counts.drifted);
    });
    sections.push(section); tileList.push([t("tileDrifted"), counts.drifted, "warn", section]);
  }
  const tiles = element("div", null, "health-tiles");
  for (const [label, count, tone, section] of tileList) {
    const unchecked = count === null;
    const tile = element("button", null, `health-tile${unchecked ? "" : ` tone-${count ? tone : "ok"}`}`); tile.type = "button"; tile.append(element("strong", unchecked ? "?" : String(count)), element("small", label));
    tile.onclick = () => { if (section.tagName === "DETAILS") section.open = true; section.scrollIntoView({ block: "start", behavior: "smooth" }); };
    tiles.append(tile);
  }
  const note = result.logins == null ? t("checkedLocally") : tn("loginsCheckedLocally", result.logins);
  $("audit-results").replaceChildren(tiles, ...sections, element("p", t(auditExposed && auditExposed.run === healthRun ? "passwordsNeverLeaveBreach" : "passwordsNeverLeave", note), "hint health-foot"));
  const first = sections.find(section => section.tagName === "DETAILS" && !section.dataset.pending); if (first) first.open = true;
}
async function runExposed() {
  const run = healthRun, button = document.querySelector(".health-check");
  if (button) { button.disabled = true; button.textContent = t("checking"); }
  try {
    const result = await request("audit_exposed");
    if (run !== healthRun) return;
    auditExposed = { run, result };
    if (auditLast) renderAudit(auditLast);
    const section = $("health-exposed"); if (section) { if (section.tagName === "DETAILS") section.open = true; section.scrollIntoView({ block: "start" }); }
  } finally { if (button && button.isConnected) { button.disabled = false; button.textContent = t("checkExposed"); } }
}
function renderAuditLoading() {
  const box = element("div", null, "health-loading"), spin = element("span", null, "health-spinner"); spin.append(icon("refresh"));
  box.append(spin, element("strong", t("checkingYourVault")), element("small", t("checkingYourVaultText")));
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
