import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import vm from "node:vm";
import {english} from "./i18n-helper.mjs";

const background = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
const copySource = background.slice(background.indexOf("async function copyToClipboard("), background.indexOf("async function fill("));

function harness({url = "https://login.example/", token = "fill-token", documentId} = {}) {
  const writes = [], targets = [];
  const page = vm.createContext({location: {href: url}, __rbwClipboardFillToken: token,
    navigator: {clipboard: {writeText: async value => { writes.push(value); }}}});
  const api = {scripting: {executeScript: async ({target, args, func}) => {
    targets.push(target);
    if (target.documentIds && target.documentIds[0] !== documentId) throw new Error("Document no longer exists");
    const injected = vm.runInContext(`(${func.toString()})`, page);
    return [{result: await injected(...args)}];
  }}};
  const context = vm.createContext({api, ...english});
  vm.runInContext(copySource, context);
  return {writes, targets, copy: () => context.copyToClipboard({id: 1, url: "https://login.example/"}, "fill-token", documentId, "test-code")};
}

test("TOTP copy succeeds only once in the original document", async () => {
  const h = harness();
  await h.copy();
  assert.deepEqual(h.writes, ["test-code"]);
  await assert.rejects(h.copy(), /Could not write/);
  assert.deepEqual(h.writes, ["test-code"]);
  assert.deepEqual(Array.from(h.targets[0].frameIds), [0]);
});

test("a redirect cannot receive the TOTP clipboard operation", async () => {
  const h = harness({url: "https://other.example/"});
  await assert.rejects(h.copy(), /Could not write/);
  assert.deepEqual(h.writes, []);
});

test("a replacement document at the same URL cannot receive the code", async () => {
  const h = harness({token: null});
  await assert.rejects(h.copy(), /Could not write/);
  assert.deepEqual(h.writes, []);
});

test("document IDs pin Chromium injection without a frame-ID fallback", async () => {
  const h = harness({documentId: "original-document"});
  await h.copy();
  assert.deepEqual(Array.from(h.targets[0].documentIds), ["original-document"]);
  assert.equal(h.targets[0].frameIds, undefined);
});

test("filling the top document establishes a token even when only a subframe has fields", async () => {
  const timers = [];
  const context = vm.createContext({...english, location: {href: "https://login.example/"},
    document: {querySelectorAll: () => []},
    setTimeout: fn => { timers.push(fn); },
  });
  for (const file of ["fill-targets.js", "fill.js"]) vm.runInContext(readFileSync(new URL(`../extension/${file}`, import.meta.url), "utf8"), context);
  const result = await context.fillPage("https://login.example/", {type: "login"}, "fill-token", {animations: "off"});
  assert.equal(result.count, 0);
  assert.equal(context.__rbwClipboardFillToken, "fill-token");
  timers.at(-1)();
  assert.equal(context.__rbwClipboardFillToken, undefined);
});

const slice = (from, to) => background.slice(background.indexOf(from), background.indexOf(to, background.indexOf(from)));
test("an unsaved new item keeps its account, collections and item data fields, checked", () => {
  const context = vm.createContext({});
  vm.runInContext(slice("function cleanEditDraft", "\n}\n") + "\n}", context);
  const clean = value => JSON.parse(JSON.stringify(context.cleanEditDraft(value)));
  const cipher = {name: "n", data: {type: "login"}};
  const kept = clean({cipher, account: "work", collections: ["c1", 5, "", "x".repeat(200), "c2"], dataFields: [0, -1, "1", 2]});
  assert.equal(kept.account, "work");
  assert.deepEqual(kept.collections, ["c1", "c2"]);
  assert.deepEqual(kept.dataFields, [0, 2]);
  const wrong = clean({cipher, account: {}, collections: "c1"});
  assert.equal(wrong.account, null); assert.deepEqual(wrong.collections, []);
  // An existing item stays where it is.
  assert.ok(!("account" in clean({cipher, item: "i1", account: "work", collections: ["c1"]})));
  assert.equal(clean({cipher: null}), null); assert.equal(clean({cipher: {name: "x".repeat(1000001)}}), null);
});
test("a fingerprint approval counts as a running scan", async () => {
  const context = vm.createContext({});
  vm.runInContext(slice("let fingerprintScans", "function fingerprintUnlock") + "\nglobalThis.scans = () => fingerprintScans;", context);
  let fail; const run = context.whileScanning(() => new Promise((_, reject) => { fail = reject; }));
  assert.equal(context.scans(), 1); fail(new Error("cancelled"));
  await assert.rejects(run); assert.equal(context.scans(), 0);
  assert.match(slice('case "passkey_approve"', "case \"passkey_decline\""), /fingerprint \? whileScanning/);
});
