/* Localized text for every page and script of the extension, from
   _locales/<language>/messages.json (English is the fallback). Written with
   the browser's own i18n API, so it needs no loader and no network.
   t("key", ...subs)         the message; $1, $2 ... in it are the subs
   tn("key", count, ...subs) "key_one" or "key_other" by the language's plural
                             rule; $1 is the count, the subs follow as $2 ...
   HTML marks its text with data-i18n (all text of the element),
   data-i18n-text (the element's own text next to other children),
   data-i18n-html (text with <code>, <kbd>, <strong>, <em> and <br>) and
   data-i18n-title, -aria-label and -placeholder (that attribute). */
const i18nApi = (globalThis.browser || globalThis.chrome)?.i18n;
function t(key, ...subs) {
  return i18nApi?.getMessage?.(key, subs.map(String)) || key;
}
// The language for dates and numbers: the one of the browser's UI, like the text.
const i18nLocale = () => i18nApi?.getUILanguage?.() || undefined;
function tn(key, count, ...subs) {
  const rule = new Intl.PluralRules(i18nApi?.getUILanguage?.() || undefined).select(count);
  return t(`${key}_${rule === "one" ? "one" : "other"}`, count, ...subs);
}
// Fills `target` with a message that may hold <code>, <kbd>, <strong>, <em>
// and <br>; everything else is text, so a message can never inject markup.
function i18nRich(target, text) {
  const nodes = [];
  let open = null;
  const add = node => (open ? open.append(node) : nodes.push(node));
  for (const part of text.split(/(<\/?(?:code|kbd|strong|em)>|<br>)/)) {
    const tag = /^<(\/?)(code|kbd|strong|em|br)>$/.exec(part);
    if (!tag) { if (part) add(part); }
    else if (tag[2] === "br") add(document.createElement("br"));
    else if (tag[1]) { if (open) { nodes.push(open); open = null; } }
    else open = document.createElement(tag[2]);
  }
  if (open) nodes.push(open);
  target.replaceChildren(...nodes);
}
// Marked HTML keeps its English text when a message is missing.
function applyI18n(root = document) {
  const text = key => i18nApi?.getMessage?.(key) || null;
  for (const el of root.querySelectorAll("[data-i18n]")) { const message = text(el.dataset.i18n); if (message) el.textContent = message; }
  for (const el of root.querySelectorAll("[data-i18n-html]")) { const message = text(el.dataset.i18nHtml); if (message) i18nRich(el, message); }
  for (const el of root.querySelectorAll("[data-i18n-text]")) {
    const message = text(el.dataset.i18nText);
    const node = message && [...el.childNodes].find(child => child.nodeType === 3 && child.nodeValue.trim());
    if (node) node.nodeValue = node.nodeValue.match(/^\s*/)[0] + message + node.nodeValue.match(/\s*$/)[0];
  }
  for (const attribute of ["title", "aria-label", "placeholder"]) {
    for (const el of root.querySelectorAll(`[data-i18n-${attribute}]`)) { const message = text(el.getAttribute(`data-i18n-${attribute}`)); if (message) el.setAttribute(attribute, message); }
  }
}
// Only the extension's own pages carry marked HTML.
if (typeof document !== "undefined" && location.protocol.endsWith("-extension:")) {
  const language = i18nApi?.getUILanguage?.();
  if (language) document.documentElement.lang = language;
  applyI18n(); // the page's scripts sit at the end of its body, after its markup
}
