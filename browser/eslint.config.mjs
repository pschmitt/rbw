import js from "@eslint/js";
import globals from "globals";

// The extension is plain classic scripts (no bundler); vendored libraries
// are not ours to lint.
// Top-level functions shared between the scripts one page loads together
// (see the <script> tags in the .html files and background.scripts).
const shared = Object.fromEntries(
  ["icon", "t", "tn", "i18nLocale", "stampResult", "accountColor", "accountTextColor", "confirmDialog", "confirmLock", "lockManagedControls",
   "fillPage", "rbwFillTargets", "undoPageFill", "showFillNotice", "marked", "DOMPurify", "importScripts"].map(name => [name, "readonly"]),
);

export default [
  { ignores: ["dist/**", "packages/**", "extension/vendor/**"] },
  js.configs.recommended,
  {
    files: ["extension/**/*.js"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "script",
      globals: { ...globals.browser, ...globals.webextensions, ...shared, browser: "readonly", chrome: "readonly" },
    },
    rules: {
      // Top-level declarations are the other scripts' API, so only locals
      // count; ignored catch bindings and arguments are deliberate.
      "no-unused-vars": ["error", { vars: "local", args: "none", caughtErrors: "none" }],
      "no-empty": ["error", { allowEmptyCatch: true }],
      "no-redeclare": ["error", { builtinGlobals: false }],
    },
  },
  {
    files: ["extension/popup-audit.js"],
    languageOptions: { globals: { itemRow: "readonly", element: "readonly", AUDIT_PAGE: "readonly", $: "readonly", healthState: "writable", healthRun: "readonly", request: "readonly", attempt: "readonly" } },
  },
  { files: ["extension/popup.js"], languageOptions: { globals: { runAudit: "readonly", dropExposed: "readonly", scanPageQr: "readonly" } } },
  { files: ["extension/qr-scan.js"], languageOptions: { globals: { jsQR: "readonly" } } },
  { files: ["extension/background.js"], languageOptions: { globals: { remoteAgent: "readonly" } } },
  {
    // browser-daemon's live-view extension: classic scripts too; bridge.js
    // gives the others bd, $, esc, ico, warning and motion.
    files: ["browser-daemon/**/*.js"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "script",
      globals: { ...globals.browser, icon: "readonly", stampResult: "readonly", bd: "readonly", $: "readonly", esc: "readonly", ico: "readonly", warning: "readonly", motion: "readonly", rbwToolbarIcon: "readonly" },
    },
    rules: {
      "no-unused-vars": ["error", { vars: "local", args: "none", caughtErrors: "none" }],
      "no-redeclare": ["error", { builtinGlobals: false }],
    },
  },
  {
    files: ["tests/**/*.mjs"],
    languageOptions: { ecmaVersion: 2023, sourceType: "module", globals: globals.node },
  },
];
