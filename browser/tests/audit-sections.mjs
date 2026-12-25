import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import vm from "node:vm";
import {english} from "./i18n-helper.mjs";

const source = readFileSync(new URL("../extension/popup-audit.js", import.meta.url), "utf8");

function node(tag, text, cls) {
  return {
    tagName: tag.toUpperCase(), children: [], className: cls || "", text: text ?? "", dataset: {}, id: "",
    classList: {add() {}, remove() {}}, remove() {}, scrollIntoView() {},
    append(...items) { this.children.push(...items); },
    insertBefore(child) { this.children.push(child); },
    replaceChildren(...items) { this.children = items; },
  };
}
const everything = root => [root, ...(root.children || []).flatMap(child => typeof child === "string" ? [] : everything(child))];
const textOf = root => typeof root === "string" ? root : [root.text, ...(root.children || []).map(textOf)].join(" ");

function harness(requests) {
  const results = node("div"), calls = [];
  const context = vm.createContext({
    ...english,
    element: node, icon: name => node("span", name), itemRow: item => node("article", item.name),
    $: id => id === "audit-results" ? results : everything(results).find(entry => entry.id === id) || node("div"),
    request: async (action, values) => { calls.push(action); return requests[action](values); },
    attempt: fn => fn(), AUDIT_PAGE: {groups: 12, items: 25}, healthState: "idle", healthRun: 1,
    document: {querySelector: selector => selector === ".health-check" ? everything(results).find(entry => entry.className.includes("health-check")) : null},
  });
  vm.runInContext(source, context);
  return {results, calls, context};
}

const item = (id, name) => ({id, name});
const audit = {
  logins: 5, reused_items: [], reused: [], short_items: [], without_totp_items: [], without_totp: 0,
  weak_items: [item("a", "Weak one")], insecure_items: [item("b", "Plain http")],
};
const titles = results => everything(results).filter(entry => entry.className.includes("health-section-title")).map(textOf);

test("weak and unsecured sites get their own sections", () => {
  const {results, context} = harness({});
  context.renderAudit(audit);
  const text = titles(results).join("|");
  assert.match(text, /Weak passwords/);
  assert.match(text, /Unsecured websites/);
  assert.match(text, /Exposed passwords/);
});

test("an older host's answer without the new lists still renders", () => {
  const {results, context} = harness({});
  const older = {...audit};
  delete older.weak_items; delete older.insecure_items;
  context.renderAudit(older);
  assert.ok(titles(results).length >= 4);
});

test("nothing is sent before the explicit check, and the prompt says what is", () => {
  const {results, calls, context} = harness({});
  context.renderAudit(audit);
  assert.deepEqual(calls, []);
  const prompt = everything(results).find(entry => entry.id === "health-exposed");
  const text = textOf(prompt);
  assert.match(text, /first 5 characters/);
  assert.match(text, /api\.pwnedpasswords\.com/);
  assert.ok(everything(prompt).some(entry => entry.tagName === "BUTTON" && /Check for exposed passwords/.test(entry.text)));
});

test("the check lists the exposed logins", async () => {
  const {results, calls, context} = harness({audit_exposed: async () => ({checked: 5, unchecked: 0, exposed_items: [item("c", "Leaked")]})});
  context.renderAudit(audit);
  const button = everything(results).find(entry => entry.className.includes("health-check"));
  await button.onclick();
  assert.deepEqual(calls, ["audit_exposed"]);
  const section = everything(results).find(entry => entry.id === "health-exposed");
  assert.match(textOf(section), /Leaked/);
  assert.match(textOf(section), /known data breaches/);
});

test("an offline check reports it and offers to retry", async () => {
  const {results, context} = harness({audit_exposed: async () => ({checked: 0, unchecked: 5, exposed_items: []})});
  context.renderAudit(audit);
  await everything(results).find(entry => entry.className.includes("health-check")).onclick();
  const section = everything(results).find(entry => entry.id === "health-exposed");
  assert.match(textOf(section), /Could not reach Have I Been Pwned/);
  assert.ok(everything(section).some(entry => entry.tagName === "BUTTON" && entry.text === "Try again"));
});

test("a clean check says all clear", async () => {
  const {results, context} = harness({audit_exposed: async () => ({checked: 5, unchecked: 0, exposed_items: []})});
  context.renderAudit(audit);
  await everything(results).find(entry => entry.className.includes("health-check")).onclick();
  assert.match(textOf(everything(results).find(entry => entry.id === "health-exposed")), /All clear/);
});

test("results from before a lock are not shown again", async () => {
  const {results, context} = harness({audit_exposed: async () => ({checked: 5, unchecked: 0, exposed_items: [item("c", "Leaked")]})});
  context.renderAudit(audit);
  await everything(results).find(entry => entry.className.includes("health-check")).onclick();
  vm.runInContext("healthRun = 2", context);
  context.renderAudit(audit);
  assert.doesNotMatch(textOf(everything(results).find(entry => entry.id === "health-exposed")), /Leaked/);
});

test("out-of-sync followers get a section and a tile, with a sync button", async () => {
  const {results, calls, context} = harness({sync_follows: () => ({updated: 1}), audit: () => audit});
  context.renderAudit({...audit, drifted_items: [item("c", "SSO portal")]});
  assert.match(titles(results).join("|"), /Out-of-sync followers/);
  assert.ok(everything(results).some(entry => entry.className.includes("health-tile") && textOf(entry).includes("Out of sync")));
  const sync = everything(results).find(entry => entry.text === "Sync passwords");
  await sync.onclick();
  assert.deepEqual(calls.slice(0, 1), ["sync_follows"]);
});

test("no section when every follower is in sync", () => {
  const {results, context} = harness({});
  context.renderAudit({...audit, drifted_items: []});
  assert.doesNotMatch(titles(results).join("|"), /Out-of-sync/);
});

test("a shortened list still shows the real numbers", () => {
  const {results, context} = harness({});
  context.renderAudit({...audit, counts: {weak: 3000}});
  const text = textOf(results);
  assert.match(text, /3000/);
  assert.match(text, /Showing 1 of 3000 logins/);
});

test("follow candidates that look the same get distinct labels", () => {
  const popup = readFileSync(new URL("../extension/popup.js", import.meta.url), "utf8");
  const start = popup.indexOf("function candidateLabels"), context = vm.createContext({});
  vm.runInContext(popup.slice(start, popup.indexOf("\n}\n", start) + 3), context);
  const twins = [
    {id: "11111111-a", name: "Mail", user: "me", site: "a.example"}, {id: "22222222-b", name: "Mail", user: "me", site: "b.example"},
    {id: "33333333-c", name: "Shop"}, {id: "33333333-d", name: "Shop"}, {id: "4", name: "Bank", user: "me", site: "bank.example"},
  ];
  const labels = [...context.candidateLabels(twins)];
  assert.equal(labels.length, twins.length);
  assert.deepEqual(labels.map(([, candidate]) => candidate.id), twins.map(twin => twin.id));
  assert.equal(labels[0][0], "Mail (me) · a.example");
  assert.equal(labels[4][0], "Bank (me)");
});
