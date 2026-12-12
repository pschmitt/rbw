# Configuration

Configuration is YAML with camelCase keys. `rbw config show` prints the
readable YAML form by default; pass `--json` for JSON. The complete file can
be edited with `rbw config edit`.

The main sections are:

* `accounts` and `primaryAccount`: account connection settings use keys such
  as `ssoId`, `baseUrl`, `identityUrl`, `uiUrl`, `notificationsUrl`, and
  `clientCertPath`. Per-account unlock settings live under `unlock`, and
  account exclusions under `excludeFrom`, and the account's `color`.
* `agent`: `syncInterval` controls background synchronization and
  `lockTimeout` controls how long unlocked keys remain in memory.
* `upgrade`: `autoRestart` replaces a running agent older than `rbw` with the
  new `rbw-agent`, keeping every account unlocked, on the first `rbw` command
  after an upgrade (`rbw agent restart --if-outdated`; the Home Manager module
  also runs that on activation). Off by default: an older agent keeps running
  until `rbw agent restart`. `lockOnChange` (paranoia, off by default) locks
  every account instead when rbw's binaries change under a running agent: one
  of the `rbw*` files next to the agent's binary changes or disappears, or an
  rbw client from another build (another directory, such as a new Nix store
  path after an upgrade) or from a changed file talks to it. The new state is
  then trusted, so each change locks once. A re-exec (`autoRestart`,
  `rbw agent restart`) then never keeps the keys either. Every rbw program
  that talks to the agent must come from the agent's installation, or each
  other build locks it once. Linux only.
* `audit`: local security event logging, enabled by default; `retentionDays`
  keeps 15 calendar days by default (valid range: 1–3650). See
  [Audit log](audit-log.md) for event coverage and privacy details.
* `sshAgent`: which SSH keys the agent's ssh agent serves: `keys` (item
  names with `*`/`?` wildcards, or ids), `folders` (folder names) and
  `field` (a custom field that must be explicitly true). With none set, every
  key is served. See [SSH agent](ssh-agent.md).
* `pinentry`: `command` selects the pinentry executable and `timeout` sets
  its input timeout.
* `tui`: `lockTimeout` controls inactivity locking and `keys` contains
  camelCase action names such as `forceQuit` and `copyPassword`. Newer
  actions and their default keys: `copyField` (`c`, pick any field to copy),
  `showHistory` (`H`, password history), `moveToFolder` (`m`), `restore`
  (`R`, bring back a trashed item), `cycleTrashFilter` (`T`),
  `editCollections` (`C`), `followPassword` (`F`, follow another login's
  password), `showPasskeys` (`P`) and `openSends` (`W`). The
  passkey list and the Sends view have their own actions, active only there:
  `passkeyClose`, `passkeyMoveDown`, `passkeyMoveUp`, `passkeyDelete`,
  `sendClose`, `sendMoveDown`, `sendMoveUp`, `sendNew`, `sendNewFile`,
  `sendEdit`, `sendCopyLink` and `sendDelete`.
* `hide`: `archived` and `trashed` control default list/search visibility.
* `termux.keyAlias`: the default Android Keystore alias; the
  `RBW_TERMUX_KEY_ALIAS` environment variable overrides it.
* `fzf`: `enabled` picks ambiguous matches with fzf even without `--fzf`
  (on a terminal only), and `options` adds fzf options after rbw's defaults;
  the `RBW_FZF_OPTS` environment variable overrides `options`.
* `passwordGen`: the default generation policy, used by `rbw gen`,
  `rbw create --generate`, the TUI (`^G`, and `S` to edit it) and the browser
  extension. It mirrors Bitwarden's generator. Passwords: `length`,
  `uppercase`, `lowercase`, `numbers` and `special` (each on unless set to
  `false`), `minNumbers`, `minSpecial` and `avoidAmbiguous` (leaves out
  `I l 1 O 0`). Passphrases (`diceware: true`): `words`, `separator`
  (default a space), `capitalize` and `includeNumber`. The original keys
  keep working: `noSymbols` (special off), `onlyNumbers` (digits only),
  `nonconfusables` (the 24-character legacy alphabet) and `diceware` (a
  passphrase; `length` counts words unless `words` is set). Settings that
  cannot work (every set off, minimums above the length) make generation
  fail with an explanation. Every key is also an `rbw config set
  passwordGen.KEY` key and a `programs.rbw.settings.passwordGen` option.
* `clipboard`: one of `auto`, `system`, or `osc52`. `system` goes through
  the agent; `osc52` writes the escape sequence to the controlling terminal
  (`/dev/tty`, never to stdout, so `rbw get x -c | tee f` and
  `ssh host 'rbw get x -c > f'` stay clean). Without a controlling terminal
  (a plain `ssh host rbw get x -c`) OSC 52 isn't used.
* `clipboardClearAfter`: seconds after which `rbw-agent` clears a value it
  copied to the system clipboard (`-c`, the TUI, the browser extension's
  native copies), default `30`, `0` never. It only clears if the clipboard
  still holds what the agent put there (it keeps a keyed hash of the value,
  not the value, to compare), so something you copied meanwhile stays. The
  agent also clears it when it locks. A restart of the agent in place forgets
  a pending clear. OSC 52 can't be cleared: the terminal never says what its
  clipboard holds, so the value stays until you copy something else.
  `rbw config set clipboardClearAfter 60` changes it.
* `passkeyCounter`: `false` by default. When `true`, `rbw passkey` starts
  tracking a signature counter on passkeys that have none (counter 0). Off,
  counter 0 stays 0, as in Bitwarden's own clients, so every client can still
  sign in; passkeys that already carry a counter keep advancing it either way.
  See [Passkeys](passkeys.md#signature-counter-and-authenticator-id).
* `passkeyRemoteSkipPassword`: `false` by default. When `true`,
  `rbw passkey remote` does not ask for the master password before it approves
  a sign-in on another device. Off, it asks every time, unless it had to
  unlock the vault for that run. See [Passkeys](passkeys.md).
* `browser`: native messaging access and passkey behavior of the browser
  extension. `clients` is the allowlist of browsers (see
  [Browser extension](browser.md)); `passkeyAaguid` is the authenticator ID
  reported when the extension registers a passkey (a UUID; see
  [Passkeys](passkeys.md#signature-counter-and-authenticator-id));
  `passkeyAssumeVerified` and `fingerprintAutoStart` are described in
  [Browser extension](browser.md).
* `aliases`: a list of shortcut names for `rbw get`. Each entry has an
  `alias` (a single name, or a list of names sharing the same target), an
  `item` (name or UUID, matched the same way as `rbw get NAME`), and
  optional `account`, `field`, `collection`, and `org` keys:

  ```yaml
  aliases:
    - alias: [gpg, gnupg]
      account: work   # unset, "primary", or "default" all mean the primary account
      item: GPG key
      field: passphrase
  ```

  `rbw get gpg` (and `rbw get gnupg`) then behaves like
  `rbw get --field passphrase "GPG key"` against the `work` account. Alias
  resolution only applies to a bare `rbw get NAME` -- passing
  `--user`/`--folder`/`--collection`/`--org` skips it in favor of a normal
  search -- and can be disabled entirely with `rbw get --no-alias NAME`.
  With `--verbose`, a resolved alias logs which account/item/field it
  expanded to.

Scalar settings can also be changed with dotted paths, for example
`rbw config set pinentry.command pinentry-curses` or
`rbw config set agent.lockTimeout 3600`.

## Profiles

`rbw` supports different configuration profiles, which can be switched
between by using the `RBW_PROFILE` environment variable. Setting it to a name
(for example, `RBW_PROFILE=work` or `RBW_PROFILE=personal`) can be used to
switch between several different vaults - each will use its own separate
configuration, local vault, and agent.
