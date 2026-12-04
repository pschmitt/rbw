import {readFileSync} from "node:fs";

// English-backed t/tn for tests that run extension code in a vm context.
export function loadMessages(locale = "en") {
  return JSON.parse(readFileSync(new URL(`../extension/_locales/${locale}/messages.json`, import.meta.url), "utf8"));
}

export function makeTranslator(locale = "en") {
  const messages = loadMessages(locale);
  const t = (key, ...subs) => {
    const entry = messages[key];
    if (!entry) return key;
    return entry.message.replace(/\$P(\d)\$/g, (_, n) => String(subs[Number(n) - 1] ?? ""));
  };
  const rules = new Intl.PluralRules(locale);
  const tn = (key, count, ...subs) => t(`${key}_${rules.select(count) === "one" ? "one" : "other"}`, count, ...subs);
  return {t, tn};
}

export const english = makeTranslator("en");
