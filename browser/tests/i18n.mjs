import assert from "node:assert/strict";
import {readdirSync, readFileSync} from "node:fs";
import {test} from "node:test";
import vm from "node:vm";
import {loadMessages, makeTranslator} from "./i18n-helper.mjs";

const dir = new URL("../extension/", import.meta.url);
const en = loadMessages("en");
const de = loadMessages("de");
const read = name => readFileSync(new URL(name, dir), "utf8");
const scripts = readdirSync(dir).filter(name => name.endsWith(".js") && name !== "i18n.js");
const pages = readdirSync(dir).filter(name => name.endsWith(".html"));
const placeholders = text => [...text.matchAll(/\$P?(\d)\$?/g)].map(match => match[1]).sort();

test("both languages have the same keys, with the same placeholders", () => {
  assert.deepEqual(Object.keys(de).sort(), Object.keys(en).sort());
  for (const key of Object.keys(en)) {
    assert.deepEqual(placeholders(de[key].message), placeholders(en[key].message), `placeholders of ${key}`);
    assert.deepEqual(Object.keys(de[key].placeholders || {}).sort(), Object.keys(en[key].placeholders || {}).sort(), `placeholder blocks of ${key}`);
    assert.ok(de[key].message.trim(), `${key} is empty in de`);
  }
});

test("every placeholder in a message is declared", () => {
  for (const messages of [en, de]) {
    for (const [key, entry] of Object.entries(messages)) {
      for (const [, name] of entry.message.matchAll(/\$([A-Za-z]\w*)\$/g)) {
        assert.ok(entry.placeholders?.[name.toLowerCase()], `${key} uses undeclared $${name}$`);
      }
    }
  }
});

test("plural messages come in one/other pairs", () => {
  for (const key of Object.keys(en)) {
    if (key.endsWith("_one")) assert.ok(en[`${key.slice(0, -4)}_other`], `${key} has no _other`);
    if (key.endsWith("_other")) assert.ok(en[`${key.slice(0, -6)}_one`], `${key} has no _one`);
  }
});

function usedKeys() {
  const used = new Map();
  const add = (key, where) => used.set(key, where);
  for (const name of scripts) {
    const source = read(name);
    for (const match of source.matchAll(/(?<![\w$.])t\(\s*"([A-Za-z]\w*)"/g)) add(match[1], name);
    for (const match of source.matchAll(/(?<![\w$.])t\(\s*[^"()`]+\?\s*"([A-Za-z]\w*)"\s*:\s*"([A-Za-z]\w*)"/g)) { add(match[1], name); add(match[2], name); }
    for (const match of source.matchAll(/(?<![\w$.])tn\(\s*"([A-Za-z]\w*)"/g)) { add(`${match[1]}_one`, name); add(`${match[1]}_other`, name); }
  }
  for (const name of pages) {
    for (const match of read(name).matchAll(/data-i18n(?:-[a-z-]+)?="([^"]+)"/g)) add(match[1], name);
  }
  for (const match of readFileSync(new URL("../build.py", import.meta.url), "utf8").matchAll(/__MSG_(\w+)__/g)) add(match[1], "build.py");
  return used;
}

test("every key the code and the pages use exists in both languages", () => {
  const used = usedKeys();
  assert.ok(used.size > 200, "the scan found the keys");
  for (const [key, where] of used) {
    assert.ok(en[key], `${key} (${where}) is missing in en`);
    assert.ok(de[key], `${key} (${where}) is missing in de`);
  }
});

test("t() and tn() use the browser's messages and fall back to the key", () => {
  const calls = [];
  const api = {getMessage: (key, subs) => { calls.push([key, subs]); return key === "known" ? "Known" : ""; }, getUILanguage: () => "en"};
  const context = vm.createContext({chrome: {i18n: api}, Intl});
  vm.runInContext(`${read("i18n.js").split("// Only the extension's own pages")[0]}\nglobalThis.t = t; globalThis.tn = tn;`, context);
  assert.equal(context.t("known", 3), "Known");
  assert.equal(JSON.stringify(calls[0]), JSON.stringify(["known", ["3"]]));
  assert.equal(context.t("missing"), "missing");
  context.tn("things", 1, "x");
  context.tn("things", 2, "x");
  assert.equal(JSON.stringify(calls.slice(-2)), JSON.stringify([["things_one", ["1", "x"]], ["things_other", ["2", "x"]]]));
});

test("plurals follow each language's rule", () => {
  const german = makeTranslator("de");
  assert.equal(german.tn("loginCount", 1), "1 Zugangsdaten");
  assert.equal(makeTranslator("en").tn("loginCount", 1), "1 login");
  assert.equal(makeTranslator("en").tn("loginCount", 2), "2 logins");
});

test("the popup's notice kind does not depend on the language", () => {
  const source = read("popup.js");
  const start = source.indexOf("function message(");
  const body = source.slice(start, source.indexOf("\n}\n", start));
  assert.match(body, /kind === "quiet"/);
  assert.doesNotMatch(body, /\/\^?\(?[A-Za-z|]+.*\)\/i?\.test/);
  const elements = {};
  const el = () => ({hidden: true, open: false, textContent: "", dataset: {}, classList: {toggle() {}, remove() {}, add() {}}, setAttribute() {}, replaceChildren() {}, offsetWidth: 0});
  const context = vm.createContext({
    $: id => elements[id] ??= el(), icon: () => ({}), bannerAnimated: () => false, hideNotification() {},
    setTimeout, clearTimeout, notificationTimer: 0, notificationLeaving: 0, announce() {}, attempt() {},
  });
  vm.runInContext(source.slice(start, source.indexOf("\n}\n", start) + 2), context);
  context.message("Wird geladen…", false, null, "", "quiet");
  assert.equal(elements["message-text"], undefined, "a quiet notice is not shown");
  context.message("Gespeichert", false, null, "", "success");
  assert.equal(elements.message.dataset.kind, "success");
  context.message("Fehler", true, null, "", "success");
  assert.equal(elements.message.dataset.kind, "error");
});
