/* Isolated world, no extension APIs. Which input of a page is the username, the
   password and the one-time-code field of its login. The fill (fill.js), the
   autofill prompt (content.js) and browser-daemon, which vendors this file, all
   use it, so keep it self-contained. Leaves `rbwFillTargets` on the global. */
(() => {
  // Authenticator-code fields: autocomplete=one-time-code, or a name that says so
  // (signInMFA, ci-otpCode-0, totp, 2fa, ...).
  const isOtpField = el => ["text", "tel", "number", ""].includes(el.type) && !el.autocomplete.split(/\s+/).includes("username") && (el.autocomplete.split(/\s+/).includes("one-time-code") || /(^|[^a-z])(otp|totp|mfa|2fa|tfa|authenticator|one[\s_-]*time|verification[\s_-]*code|auth(entication)?[\s_-]*code)([^a-z]|$)/i.test([el.id, el.name, el.getAttribute("aria-label"), el.placeholder].filter(Boolean).join(" ").replace(/([a-z])([A-Z])/g, "$1 $2")));
  /* The login form's targets among the fillable `fields`. Throws when several
     password fields leave no choice. `scoped` is the form's own fields. */
  function loginTargets(fields, focusedSecret = null) {
    // Masked integration credentials are not login passwords, even on a
    // matching site. Include associated labels (Rails often labels API keys).
    const isIntegrationSecret = el => {
      const text = [el.id, el.name, el.placeholder, el.getAttribute("aria-label"),
        ...Array.from(el.labels || [], label => label.textContent),
        ...(el.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean).map(id => document.getElementById(id)?.textContent)]
        .filter(Boolean).join(" ").replace(/([a-z])([A-Z])/g, "$1 $2");
      return /api[\s_-]*key|access[\s_-]*key|token|client[\s_-]*secret|private[\s_-]*key|secret[\s_-]*key/i.test(text);
    };
    // Only an explicitly focused secret field may receive a login password.
    if (fields.includes(focusedSecret) && ["text", "password"].includes(focusedSecret.type) && isIntegrationSecret(focusedSecret)) {
      return { user: undefined, password: focusedSecret, newPasswords: [], otp: undefined, scoped: [focusedSecret] };
    }
    const passwords = fields.filter(el => el.type === "password" && !el.autocomplete.split(/\s+/).includes("new-password") && !isIntegrationSecret(el));
    if (passwords.length > 1) throw new Error("Several password fields found. Select a login form.");
    const password = passwords[0];
    // A set-password step (Keycloak's UPDATE_PASSWORD, a reset link) has only
    // new-password fields: the new one and its confirmation. With no current
    // password to fill, those take the item's password (manual fills only).
    const newPasswords = password ? [] : fields.filter(el => el.type === "password" && el.autocomplete.split(/\s+/).includes("new-password") && !isIntegrationSecret(el));
    const newPasswordForm = newPasswords[0]?.form;
    const setPasswords = newPasswords.filter(el => el.form === newPasswordForm).slice(0, 2);
    const isSearch = el => el.type === "search" || el.closest('[role="search"],form[action*="search"]') || /search|(^|[\s_-])q($|[\s_-])/i.test([el.id, el.name, el.autocomplete, el.getAttribute("aria-label"), el.placeholder].filter(Boolean).join(" "));
    const users = fields.filter(el => (!password?.form || el.form === password.form) && ["text", "email", "tel"].includes(el.type) && !isSearch(el) && !isOtpField(el));
    const recognizable = el => el.autocomplete?.split(/\s+/).includes("username") || el.type === "email" || /(^|[\s_-])(user(name)?|email|login|identifier|account)([\s_-]|$)/i.test([el.id, el.name, el.getAttribute("aria-label")].filter(Boolean).join(" "));
    // Generic text fields are only eligible inside the same real login form.
    // Username-only flows require explicit login semantics; never guess a search box.
    const usernameOnly = el => el.autocomplete?.split(/\s+/).includes("username") || /username|identifier|login|e-?mail/i.test([el.id, el.name, el.placeholder, el.getAttribute("aria-label")].filter(Boolean).join(" ")) || (recognizable(el) && /login|sign.?in|auth/i.test([el.form?.id, el.form?.name, el.form?.getAttribute("action"), el.form?.getAttribute("aria-label")].filter(Boolean).join(" ")));
    const user = password ? users.find(recognizable) || (password.form ? users.filter(el => el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING).at(-1) : null) : users.find(usernameOnly);
    const scopeForm = password ? password.form : newPasswordForm;
    const scoped = scopeForm ? fields.filter(el => el.form === scopeForm) : fields;
    return { user, password, newPasswords: setPasswords, otp: fields.find(isOtpField), scoped };
  }
  /* The field that repeats a new password: the next usable password field
     after `input` (in its form, or the page without one), when it is empty
     and says it is a confirmation (autocomplete=new-password, or a name,
     label or placeholder like "repeat", "confirm", "bestätigen"), or when
     the form holds just these two password fields. Null when there is none. */
  function confirmationField(input) {
    const usable = el => el instanceof HTMLInputElement && el.type === "password" && el.isConnected && !el.matches(":disabled, [readonly]") && el.getClientRects().length;
    const scope = input.form ? Array.from(input.form.elements) : Array.from(input.getRootNode().querySelectorAll("input"));
    const passwords = scope.filter(usable);
    const index = passwords.indexOf(input);
    const next = index < 0 ? null : passwords[index + 1];
    const tokens = el => el.autocomplete.split(/\s+/);
    if (!next || next.value || tokens(input).includes("current-password") || tokens(next).includes("current-password")) return null;
    const text = [next.id, next.name, next.placeholder, next.getAttribute("aria-label"),
      ...Array.from(next.labels || [], label => label.textContent)].filter(Boolean).join(" ").replace(/([a-z])([A-Z])/g, "$1 $2");
    const repeats = /confirm|repeat|retype|re[\s_-]*enter|again|verif|wiederhol|bestätig|bestaetig|erneut|confirmar|répéte|ripet|conferm|(pass(word)?|pwd)[\s_-]*2($|[^0-9])/i.test(text);
    return tokens(next).includes("new-password") || repeats || (input.form && passwords.length === 2) ? next : null;
  }
  // What a field of a bank form asks for. No autocomplete tokens exist for
  // these, so it goes by the words in the field's name, id and labels.
  const BANK_FIELDS = [
    ["iban", /\biban\b/],
    ["swift_code", /\b(bic|swift)\b/],
    ["name_on_account", /\b(account|konto) ?(holder|owner|inhaber(in)?)\b|\bname on (the |your )?(bank )?account\b|\baccount name\b/],
    ["routing_number", /\brouting\b|\baba (number|no|nr)\b|\bbankleitzahl\b|\bblz\b|\bsort ?code\b/],
    ["account_number", /\b(account|acct) ?(number|num|no|nr)\b|\bkonto ?(nummer|nr)\b/],
    ["bank_name", /\bbank ?name\b|\bname (of (the |your )?|der )bank\b|\b(kredit|geld)institut\b/],
  ];
  /* The bank account field (its name in rbw) that `el` asks for, or null.
     The first of name, id and labels that names exactly one field decides,
     so "BIC (not needed with an IBAN)" doesn't outweigh name="bic". A PIN is
     deliberately not among them: no page should ask for it. */
  function bankField(el, labelText = "") {
    if (!["text", "tel", "number", ""].includes(el.type) || /(^|\s)(cc-|one-time-code|username)/.test(el.autocomplete || "")) return null;
    const byId = (el.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean).map(id => document.getElementById(id)?.textContent).filter(Boolean).join(" ");
    for (const text of [el.name, el.id, el.getAttribute("aria-label"), byId, ...Array.from(el.labels || [], label => label.textContent), labelText, el.placeholder]) {
      if (!text) continue;
      const words = text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[^\p{L}\p{N}]+/gu, " ").trim().toLowerCase();
      const found = BANK_FIELDS.filter(([, pattern]) => pattern.test(words));
      if (found.length === 1) return found[0][0];
    }
    return null;
  }
  /* The form an IBAN is typed into may have no room for its spaces. Null when
     the value doesn't fit at all, such as in an IBAN split over several fields. */
  function fitValue(el, value) {
    if (value == null) return null;
    const room = el.maxLength > 0 ? el.maxLength : Infinity;
    const compact = value.replace(/\s+/g, "");
    if (el.type === "number") return /^\d+$/.test(compact) && compact.length <= room ? compact : null;
    return value.length <= room ? value : compact.length <= room ? compact : null;
  }
  function passwordLengthBounds(...fields) {
    let min = 1, max = Infinity;
    const add = (lower, upper) => {
      if (Number.isSafeInteger(lower) && lower >= 0) min = Math.max(min, lower);
      if (Number.isSafeInteger(upper) && upper >= 0) max = Math.min(max, upper);
    };
    for (const field of fields) {
      add(field.minLength, field.maxLength);
      for (const rule of (field.getAttribute("passwordrules") || "").split(";")) {
        const match = /^\s*(minlength|maxlength)\s*:\s*(\d+)\s*$/i.exec(rule);
        if (match?.[1].toLowerCase() === "minlength") add(Number(match[2]));
        if (match?.[1].toLowerCase() === "maxlength") add(undefined, Number(match[2]));
      }
      const root = field.getRootNode();
      const descriptions = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean)
        .map(id => root.getElementById?.(id));
      descriptions.push(field.nextElementSibling, field.parentElement?.nextElementSibling);
      for (const description of descriptions) {
        if (!description || description.querySelector("input, select, textarea")) continue;
        const text = description.textContent.trim();
        const range = /^(?:password\s+)?(?:(?:must\s+)?(?:contain|contains|be)\s+)?(?:between\s+)?(\d+)\s*(?:[-–—]|to|and)\s*(\d+)\s+characters?\s*(?:long)?\.?$/i.exec(text);
        const limit = /^(?:password\s+)?(?:max(?:imum)?(?:\s+length)?\s*:?\s*|(?:must\s+)?(?:contain|be)\s+(?:at\s+most|up\s+to)\s+)(\d+)\s+characters?\.?$/i.exec(text);
        const minimum = /^(?:password\s+)?(?:(?:must\s+)?(?:contain|be)\s+)?(?:at\s+least|min(?:imum)?(?:\s+length)?\s*:?)\s*(\d+)\s+characters?\.?$/i.exec(text);
        if (range && Number(range[1]) <= Number(range[2])) add(Number(range[1]), Number(range[2]));
        if (limit) add(undefined, Number(limit[1]));
        if (minimum) add(Number(minimum[1]));
      }
    }
    return { min, max: Number.isFinite(max) ? max : null };
  }
  Object.defineProperty(globalThis, "rbwFillTargets", { configurable: true, value: { isOtpField, loginTargets, bankField, fitValue, confirmationField, passwordLengthBounds } });
})();
