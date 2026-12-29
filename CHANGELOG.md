# Changelog

## [Unreleased]

### Changed

* Home Assistant integration: the device is described without the dict access
  that stops working in Home Assistant 2027.12.

## [2.63.0] - 2026-12-29

### Added

* `rbw passkey find` and `GET /v1/passkeys` list each item's `credentials`: the
  credential IDs and users of its passkeys for the site, so a client can offer
  only those the site accepts.

### Changed

* Remote API: signing with a passkey that has a counter no longer waits for two
  vault syncs. The counter is written to the server, the assertion returned, and
  the vault synced afterwards, as the browser extension's native host does.
* Updated Rust dependencies, among them tokio 1.55.1, zbus 6.9, flate2 1.2 and
  thiserror 2.0.27.

### Fixed

* Browser extension with a remote agent: the passkey prompt offers only the
  passkeys the site accepts, not every one stored for it.

## [2.62.3] - 2026-12-27

### Changed

* Browser extension: the item ID and "Last updated" at the bottom of the item
  page are left-aligned, with the ID first.

## [2.62.2] - 2026-12-26

### Added

* Browser extension: the item page shows the item's ID at the bottom, with a copy
  button.

## [2.62.1] - 2026-12-25

### Added

* Remote API and Home Assistant: the fields of bank accounts, driver's
  licenses and passports can be granted and read, as `bank_account/iban`,
  `drivers_license/license_number` or `passport/passport_number`. Agents
  before 2.62.1 can't read a policy with such grants.
* `rbw follows set --allow-wider`: let a shared entry follow one that fewer
  people can see. The leader keeps the permission, so editing the shared entry
  can't grant it. Without it, such a relation is still refused.

### Fixed

* Browser extension: a new passkey no longer stays in the vault when its
  request is cancelled, or its page goes away, while it is being saved. A
  passkey it replaced is put back.

## [2.62.0] - 2026-12-25

### Added

* Browser extension: bank accounts can be filled into web forms (IBAN, BIC,
  account holder, account and routing number, bank name). Click into the form
  first, then choose Fill. The PIN is never filled.

### Fixed

* Stopping the agent right after unlocking an account that others follow no
  longer brings it back: the background unlock of the followers could start a
  new agent and ask for the master password.

## [2.61.0] - 2026-12-25

### Added

* Bank accounts, driver's licenses and passports, the item types Bitwarden
  added in 2026: `rbw get`, `show`, `add`, `edit`, `inject`, the TUI, the MCP
  server and the browser extension show, create and change them, and exports,
  backups, `rbw mirror`, `move` and `copy` carry their contents.
  `rbw template item.bankaccount` (or `item.driverslicense`, `item.passport`)
  prints the fields. Run `rbw sync` once if you already have such items.

## [2.60.0] - 2026-12-25

### Changed

* Followers in an organization only get the password of an entry in the same
  organization that is in all of the follower's collections. Before, anyone
  who could edit a shared item could have a personal password copied into it.
  `rbw follows` and `rbw audit` show relations that are refused for this.
* `rbw backup` fails when items can't be decrypted: it still writes the
  backup, but leaves `LAST_BACKUP` and `bw-export-latest` alone. A backup that
  lacks the contents of some items, also those of a type rbw doesn't support,
  names them and no longer deletes older backups.
* `rbw move` and `rbw copy` refuse items that can't be decrypted completely.
* In the Nix store, the agent hands its keys over only to an `rbw-agent` that
  is installed in a profile (the system's, or your own if the system has
  none). Restarting into a build from `nix run` is refused.
* `passkey remote`: only a typed master password or a fingerprint counts as
  the approval, not an unlock nobody was asked for. Items and configurations
  that skip the password are still not asked about.
* `rbw attachment get` and the TUI create files that only you can read.
* Docker images are published only after the tests have passed.

### Fixed

* The vault locks on time with virtual GPG cards enabled. A sync restarted the
  lock timer, could ask for the master password and unblocked a card's PIN.
* SSH and GPG keys in the trash are no longer served.
* rbw processes running at the same time no longer overwrite each other's
  changes to the local database.
* `rbw mirror` neither overwrites nor prunes copies whose source can't be
  read, and `--purge-dest` refuses to run when the source is empty or has such
  items.
* `rbw edit --env*` and `--gpg-*` refuse to change data they can't read,
  instead of replacing it. So do adding a passkey to an item and editing one
  in the TUI or the browser extension.
* One follower that can't be updated no longer stops the others, and an entry
  that couldn't be updated doesn't pass its old password on.
* URIs that rbw adds or changes have a checksum. Bitwarden's own clients hide
  those without one when the item has its own key.
* A passkey that was stored but never reached the site or the other device is
  removed again.
* `passkey remote`: a slow approval no longer lets the request time out after
  the passkey was saved, and malformed QR codes and messages are errors.
* Browser extension: editing keeps line breaks in custom fields; a resumed
  draft of a new item keeps its account, collections and item data; "Sync
  followers" uses the shown item's account; the follow picker tells logins
  with the same name apart; a very large answer no longer ends the connection.
* Browser extension: duplicated items keep their tags, certificates and other
  item data; changing an item's type no longer moves its references to
  another field; a fingerprint approval of a passkey can be cancelled; searches
  across accounts list live items before archived and trashed ones.
* Home Manager: an empty list in `tui.keys` unbinds an action, and the agent
  is restarted only once the new rbw is installed.

### Security

* Approvals of a passkey always show the end of the site's domain.
* Unlocking through the remote API checks the password also when the account
  is already unlocked.
* Encrypted values of the old kind without an integrity check are rejected.
* A login is not offered on a site whose stored URI doesn't match its checksum
  (items with their own key).
* `--redact` and the MCP server also mask GPG keys, passphrases, PRF secrets
  and environments kept in text fields.
* Chained commands to a virtual GPG card have a maximum length.
* Home Assistant: an integration can't have its access logged under another
  integration's name.

## [2.59.0] - 2026-12-24

### Added

* Post-quantum TLS key exchange (`X25519MLKEM768`), for connections to the
  server and for the remote API. Servers that accept nothing else used to
  answer with a `HandshakeFailure`. The classical key exchanges are still
  offered, so other servers work as before.

### Changed

* TLS uses the `aws-lc-rs` crypto library instead of `ring`.
* Updated Rust dependencies: pgp 0.23.1, thiserror 2.0.24 and psl 2.1.284.

## [2.58.0] - 2026-12-23

### Added

* Support for accounts with Bitwarden's V2 encryption (XAES-256-GCM account
  keys, ML-DSA-44 signed account state, items encrypted as a whole), which
  Vaultwarden offers since 1.38. Works without configuration.
* `rbw security upgrade-encryption` switches your own account and its whole
  personal vault to V2 encryption. This can't be undone and locks out clients
  without V2 support; see `docs/usage.md`.

### Changed

* rbw identifies itself to servers as client version 2026.11.0 (was
  2024.6.0), which V2 encryption requires.
* An organization key that rbw can't decrypt no longer keeps the whole
  account from unlocking, only that organization's items.
* Updated Rust dependencies: uuid 1.30, thiserror 2.0.23 and psl 2.1.283.

### Fixed

* Editing an item that has its own encryption key (as Bitwarden's clients
  create them), or moving one into an organization, made it undecryptable on
  Vaultwarden: rbw sent the key under a name (`Key`) that Vaultwarden
  ignores, so the server dropped it.
* `rbw import` skips the items of an `rbw export` that rbw couldn't read (such
  as types it doesn't know) with a warning, instead of refusing the whole file.

## [2.57.1] - 2026-12-22

### Changed

* Updated Rust dependencies, among them base32 1.0, pgp 0.23, ssh-key 0.7.1,
  tokio 1.55, rmcp 3.17 and zip 9.10.

### Fixed

* Creating and editing Sends works with Vaultwarden 1.38, which requires
  their access control (`authType`) on every write.

## [2.57.0] - 2026-12-19

### Added

* rbw-agent's SSH agent offers and signs with post-quantum ML-DSA SSH
  keys (`ssh-mldsa44-ed25519`, which OpenSSH 10.6 makes with `ssh-keygen
  -t mldsa44-ed25519`, and `ssh-mldsa87-p384`) and with ECDSA keys. Store
  one like any other SSH key item; rbw keeps the key as OpenSSH wrote it.
* The SSH agent answers clients that ask for a legacy `ssh-rsa` (SHA-1)
  signature instead of failing.

### Changed

* `rbw list --older-than` takes years and months as calendar time counted
  back from now (before: 365.25 and 30.44 days), and also accepts ISO 8601
  durations (`P90D`). rbw no longer depends on the unmaintained humantime
  crate (RUSTSEC-2026-0542); timestamps are written exactly as before.
* rbw needs Rust 1.95 or newer to build (was 1.92): a dependency of the
  camera support (`uoctl`, through `linuxvideo`) requires it.

### Fixed

* rbw-agent's SSH agent offered no key at all, and could sign with none,
  as soon as the vault held one SSH key whose public key it could not read
  (a key type it does not know yet, such as `ssh-mldsa44-ed25519`, or a
  damaged item). It now leaves that key out, logs a warning, and goes on
  with the others.

## [2.56.2] - 2026-12-14

### Changed

* The browser extension's item editor shows the type as tiles above the
  name, and the account (as colored pills), collections and folder in a
  card that starts collapsed and sums them up in one line.

### Fixed

* A short search in the browser extension (one or two letters, matching
  much of the vault) took seconds: rbw-browser decrypted each hit's URIs
  one agent call at a time for its favicon, though the search had them
  already. The popup also no longer lists every account to fill its
  filter menus before the first search (it does so when the filters are
  opened), keeps one search in flight instead of queueing one per
  keystroke, and narrows the shown list while rbw answers.
* The browser extension updates its toolbar icon, badge and title only
  when they change.
* Searching in the browser extension is faster: with "All accounts" the
  accounts are searched at the same time instead of one after another,
  and their lock states checked at once; collection names are decrypted
  with the rest of the search; the popup draws the first rows at once and
  the rest frame by frame.
* rbw-agent decrypts a batch (as a browser search sends: thousands of
  values) under one look at its keys, unwraps each item key once and uses
  several CPU cores, instead of one full decryption per value.

## [2.56.1] - 2026-12-13

### Added

* A new item can be created straight in an organization's collections
  instead of the personal vault, in one request encrypted with the
  organization's key: `rbw add --collection NAME` and `rbw generate NAME
  --collection NAME` (repeatable, `--org` to narrow the names), `collections` in the MCP `create` tool, Ctrl-O in the
  TUI's new-item form, and a collection list in the browser extension's
  editor for a new item.

## [2.56.0] - 2026-12-13

### Added

* `rbw status` shows rbw-agent's SSH agent (socket listening,
  `SSH_AUTH_SOCK` pointing at it) and its virtual GPG cards (count, ports,
  pcscd connected); its JSON has them under `agent.ssh_agent` and
  `agent.gpg_card`.
* `rbw gpg import` has gpg-agent learn every virtual card, so each key
  gets its stub; `gpg --card-status` only learns the card scdaemon shows.
* rbw reads the item data that Keyguard keeps in custom fields, and has its
  own field for each kind (`docs/special-custom-fields.md`): tags
  (`dev.pschmitt.rbw.tag`, Keyguard's `Tag`), an icon, an SSH key's
  certificate and bookmarks, the PRF secrets of passkeys, a GPG key and an
  environment in a secure note. rbw's field wins when an item has both, and
  long values are split into `<name>.v1.part.N` fields with a SHA-256 the way
  Keyguard does it. `rbw show`, the TUI and the browser extension show the
  data in sections of their own instead of the raw fields. Each kind has a
  switch in `features`, and Keyguard's names one in `features.keyguardCompat`.
* `rbw edit` sets this data without an editor: `--tag`, `--icon`,
  `--ssh-certificate`, `--ssh-bookmark`, `--gpg-private-key`,
  `--gpg-public-key`, `--gpg-fingerprint`, and an environment's variables
  with `--env`, `--env-ref`, `--env-unset`, `--env-remove`. rbw writes its own
  fields, and Keyguard's too when the item already has them.
* The browser extension answers the WebAuthn `prf` extension: a passkey it
  creates for a site that asks for PRF gets a secret, and sign-ins evaluate
  it, also with the secrets Keyguard keeps (`keyguard.passkeys`).
* The SSH agent offers a key's certificate (`dev.pschmitt.rbw.ssh.certificate`
  or Keyguard's `keyguard.ssh.certificate`) next to the key.
* `rbw env NOTE` prints a secure note's environment as `export` lines
  (`--format dotenv|json` too), or runs a command with it: `rbw env NOTE --
  CMD`.
* rbw-agent offers the vault's GPG keys to GnuPG as virtual OpenPGP
  smartcards (`docs/gpg.md`), through pcscd and vsmartcard's vpcd reader:
  the stock scdaemon and gpg-agent sign and decrypt with them like with a
  YubiKey, the secret keys never leave the vault, and real cards keep
  working. The card's PIN is the master password. Config `gpgCard`
  (`enable`, `port`, `cards`), the NixOS module `nixosModules.gpg-card` for
  pcscd, and `programs.rbw.gpgCard.enable` in Home Manager, which leaves
  `programs.gpg` and `services.gpg-agent` as they are. `rbw gpg import`
  imports the keys' public keys, `rbw gpg cards` lists the cards.
* A GPG key's passphrase has a field of its own,
  `dev.pschmitt.rbw.gpg.passphrase` (`rbw edit --gpg-passphrase FILE`), which
  the virtual card uses to unlock a protected key. `--gpg-private-key` also
  takes a binary key and fills in the public key and the fingerprint.
* References in rbw's fields: `<field>.ref` gives the value of an icon, an
  SSH certificate or a GPG key's parts (private and public key, fingerprint,
  passphrase) from another field: `#FIELD` of the same item, `ITEM_ID#FIELD`
  or `ITEM_ID` (a password) of another (`docs/special-custom-fields.md`).
  `rbw edit --ref FIELD=REFERENCE` sets one, the TUI's item settings (`O`)
  and the extension's editor edit them, and `rbw show`, the TUI and the
  extension show them with what is wrong with one. rbw-agent follows those
  to other items for the GPG card and SSH certificates. Switch:
  `features.fieldRefs`.
* `programs.rbw.sshAgent.enable` sets `SSH_AUTH_SOCK` to rbw-agent's SSH
  agent.

### Changed

* The deprecated `sshAgent.field` serves a key only when its field is exactly
  `true`, like rbw's own fields; `yes`, `1`, `on` and other spellings no
  longer count.
* Update ed25519-dalek and x25519-dalek to 3.0.

### Fixed

* Copying a custom field in the browser extension could copy another field
  of the item when an rbw setting field came before it.

## [2.55.0] - 2026-12-12

### Changed

* Following a password and linking items use rbw's own field names now,
  `dev.pschmitt.rbw.follows` and `dev.pschmitt.rbw.link.N`, with the bare
  item id as value. rbw still reads `rbw.follows` and Keyguard's
  `keyguard.link.N` (its own fields win when both are there), replaces
  `rbw.follows` when it next changes what an item follows, and keeps writing
  Keyguard's link alongside its own so Keyguard shows the items as linked.
* `sshAgent.field` is deprecated in favour of the item field
  `dev.pschmitt.rbw.sshAgent.present`; it still works, and
  `rbw config set sshAgent.field` says so.
* Updated the psl and rustls (0.23.49) Rust crates.
* `rbw passkey hybrid` is now `rbw passkey remote` and `--qr-image` is
  `--image`; the old names still work. `--camera` and `--image` complete file
  paths in the shell.
* `rbw passkey remote` unlocks the vault first, before the QR code is read
  (it used to fail with "the vault is locked" after the scan), and then does
  not ask for the master password a second time. `--ui` chooses the interface
  for the unlock, the approval, the entry list and the camera preview. Desktop
  notifications carry the rbw icon.
* `passkeyRemoteSkipPassword` (off by default; Home Manager
  `settings.passkeyRemoteSkipPassword`): `rbw passkey remote` approves without
  asking for the master password again.
* In the terminal, `q`, Escape or Ctrl-C cancels the camera scan, and typed
  characters no longer echo into the kitty preview. Under tmux the preview no
  longer flashes: each picture is drawn over the old one before that is removed.
* A fingerprint scan approves a passkey like the master password does: in the
  `rbw passkey remote` dialog and in the extension popup when a site requires
  user verification (accounts with an enrolled fingerprint unlock).
* The kitty camera preview is smoother: zlib-compressed pictures, a shorter
  interval, and the QR search no longer runs on every frame.
* The desktop notifications of `rbw passkey remote` update in place as the
  sign-in goes (looking for the QR code, connecting, waiting for approval,
  approved or failed) instead of piling up, and come only when nothing else
  shows it: not with the window, the full-screen interface or a terminal.
* A launcher entry, "Passkey via QR code" (`rbw-gtk` package), for signing in
  and creating passkeys alike: it runs `rbw passkey remote --camera --ui gtk`.
* In the GTK interface, the camera window stays open after the QR code is
  read and shows how the sign-in goes (connecting, waiting for approval,
  approved or failed); Cancel or closing it stops the sign-in.
* The passkey approval takes over the camera window instead of opening a
  second one, so the GTK sign-in is a single window; Escape and Ctrl+C cancel
  wherever the focus is. Cancelling is reported as cancelled (exit status 130,
  a "cancelled" notification), not as a failure.
* With a locked vault, the GTK camera window opens first and the unlock
  (password or fingerprint) happens inside it too, as does the choice between
  several passkeys. The vault work and the desktop notifications no longer
  run on the window's thread, so its spinner keeps turning between steps.
* The camera previews (window and terminal) mark a QR code they read, as
  phone scanners do: green corners for the passkey request, amber for any
  other code. The passkey's code stays marked a moment before the sign-in
  goes on.
* After reading the QR code, `rbw passkey remote` says what it holds (sign-in
  or create request, how old the code is, the tunnel servers the other device
  knows, whether it offers linking) in the terminal and in the window, never
  its secret.
* The progress and result lines of `rbw passkey remote` are coloured.
* The GTK window of `rbw passkey remote` shows its steps (unlock, scan,
  connect, approve, then sign or create) as a strip above the camera and the
  dialogs, and as a checklist with what each step is doing once the camera
  is done ("Saving the passkey's signature counter in the vault…"). It no
  longer stays on "approval needed" after the password was accepted. The
  approval card names the site, the entry and the account; a request to
  create a passkey says so throughout. On success it ends on a check mark
  with a countdown before the window closes.
* The camera preview also works in a terminal that speaks the kitty graphics
  protocol (kitty, WezTerm, Ghostty), and in a window whenever there is a
  display, not only when the unlock interface auto-detects as GTK.

### Fixed

* `rbw passkey remote` no longer fails when several vault entries hold a
  passkey for the site and the site does not name one (a usernameless
  sign-in): a list window (GTK) or numbered prompt (terminal) asks which one
  to use. With pinentry, the error names the candidates.

### Added

* Per-item settings, kept on the item as custom fields named
  `dev.pschmitt.rbw.<area>.<setting>` (on when exactly `true`), so they sync and can
  be set in Bitwarden's web vault too. The first,
  `dev.pschmitt.rbw.passkey.skipPassword`, uses (or creates) the item's
  passkeys without the master password, also when the site requires user
  verification: `browser.passkeyAssumeVerified` and
  `passkeyRemoteSkipPassword` for one item. The browser extension's editor
  shows it as a switch in the item's Advanced section. `docs/special-custom-fields.md`
  lists every custom field rbw reads or writes.
* A `features` block in the config (and the Home Manager module) switches
  off what rbw honours on items, all on by default:
  `features.passkeySkipPasswordField`, `features.follows`, `features.links`
  and `features.keyguardCompat` (`enabled` for all of Keyguard's fields,
  `links` for its links, which also need `features.links`). A switched-off
  field is an ordinary custom field again, and the extension's editor drops
  its switch.
* `dev.pschmitt.rbw.sshAgent.present` on an SSH key (the per-item field
  proposed in #215 and #216): `true` makes rbw's SSH agent always offer the
  key, `false` never; once any key says `true`, only those are offered. Keys
  without it follow the `sshAgent` config as before. It needs no config
  (`features.sshAgentPresentField` switches it off). The extension's editor
  has an "always / never / default" choice on SSH keys.
* Shorthands for these settings: `rbw edit ITEM --setting NAME=on|off|default`
  (repeatable, no editor, completes in bash, zsh and fish), a SETTINGS
  section in `rbw show`, and `O` in the TUI for a list of the item's settings
  that space switches. `rbw config set`/`unset` complete the config keys.
* `rbw passkey remote --camera` can switch cameras while it looks for the
  code: a list in the window's header, `c` for the list in the full-screen
  interface (the next camera in the line preview). It offers the cameras
  that give pictures it can read: not an infrared one, nor the raw nodes
  of cameras that need a media pipeline (Intel IPU6 laptops show dozens).
  A camera that gives no picture within 8 seconds, or fails, is left for
  the one before, with a word why; the camera stays responsive while one
  hangs. The window says "Starting the camera…" until the first picture.
* `rbw passkey remote` also creates passkeys: when the other device asks for
  a new one (a site's "add a passkey" or "sign up" with a phone), rbw
  registers it as the browser extension and `rbw passkey create` do, after
  the same approval, stores it in the entry named on the command line or
  else in a new login, synchronizes the vault and sends the registration
  back.
* `rbw passkey remote --ui tui`, the default in a terminal: the whole
  request in one full-screen terminal interface, like the GTK window: the
  strip of steps, the camera picture (kitty graphics where the terminal has
  them, else coloured half blocks), the password prompt, the approval and
  the choice of passkey in the same screen, then the checklist and the end.
  What rbw prints meanwhile comes once the screen is gone. `--ui terminal`
  keeps the lines and separate prompts. `unlockUi` accepts `tui` (for an
  unlock on its own, the same as `terminal`; Home Manager too).
* `rbw passkey remote --camera` shows the live camera picture in a window
  (GTK) while it looks for the QR code, so you can see whether the screen is
  in view.

## [2.54.0] - 2026-12-12

### Added

* `rbw passkey hybrid` (Linux): sign in on another device with a vault passkey
  through its "use a passkey on another device" QR code (the CTAP hybrid
  transport, over Bluetooth LE). Give it the code as a picture (`--qr-image`),
  with a camera (`--camera`; the device comes from the new `hybridCamera`
  setting, also a Home Manager option, else `/dev/video0`) or on standard
  input. The master password is asked in the unlock dialog, which names the
  vault entry and its account like the browser extension's passkey prompt. The
  command ends with a message on stderr and a desktop notification. The
  transport library is vendored and has had no security review; builds with
  `--no-default-features` leave the command out. See `docs/passkeys.md`.

### Changed

* The extension's passkey prompt and browser-daemon's live view no longer show
  a rounded badge with the site: the account row below already names it.
* Updated tokio and rustls; the agent's mTLS server uses rustls'
  `builder_with_provider`, as rustls 0.23.49 deprecates `builder`.

## [2.53.1] - 2026-12-11

### Added

* `upgrade.lockOnChange` (off by default; Home Manager
  `settings.upgrade.lockOnChange`): paranoia mode. The agent locks every
  account when rbw's binaries change under it (a file next to its own binary
  changes or disappears) or an rbw client from another build, or from a changed
  file, talks to it, as after an upgrade or a replaced binary. Each change
  locks once; a re-exec (`autoRestart`, `rbw agent restart`) then never keeps
  the keys. Audit event `agent.binary_change_lock`. Linux only. See
  `docs/configuration.md`.

### Changed

* `nix develop` now builds and tests with `--all-features` (GTK 4, OpenSSL,
  udev, pkg-config, and Python for the strict TLS test).

## [2.53.0] - 2026-12-10

### Added

* `rbw passkey create ENTRY --origin ORIGIN` (the page's
  `PublicKeyCredentialCreationOptions` as JSON on stdin) registers a passkey
  in the named login and prints the WebAuthn registration response, for callers
  that answer `navigator.credentials.create()` themselves (browser-daemon).
  Same credential record and checks as the browser extension's registration;
  an entry that already holds a passkey for the site is refused unless
  `--replace`. `--new` saves it to a new login instead. See `docs/passkeys.md`.
* browser-daemon live-view bundle: the passkey prompt also handles a page's
  registration ("Create a passkey"): pick the login that receives it (the
  site's logins or a vault search), save it to a new login, or replace an
  existing passkey after a second click.

## [2.52.1] - 2026-12-10

### Changed

* Browser extension: a search lists archived and trashed matches below the
  live ones, in an "Archived and trash" section that starts collapsed
  (from Home too, which used to leave them out; All items used to mix
  them in). The 200-item limit now drops them before any live match.
* Update the ecdsa Rust dependency (0.17.0 was yanked) and the pinned
  dtolnay/rust-toolchain action.

## [2.52.0] - 2026-12-09

### Added

* SSH agent: the new `sshAgent` config section picks which SSH keys this
  machine's agent offers and signs with, by item name or id (`keys`, with
  `*`/`?` wildcards), folder (`folders`) or a custom field that is explicitly
  true (`field`). Unset, every key is served as before. Also a
  `programs.rbw.settings.sshAgent` Home Manager option and
  `rbw config set sshAgent.*` keys. See "Choosing which keys are served" in
  `docs/ssh-agent.md`. Based on a proposal by @adamjacobmuller (#215, #216).

### Fixed

* `services.rbw`: the `rbw-mirror` unit defaults to `TasksMax=4096`, so
  mirroring a large vault no longer fails with "OS can't spawn worker
  thread" on hosts with a low task limit.

### Changed

* Update the env_logger, psl, rand, rmcp and serde (1.0.229 was yanked) Rust
  crates.

## [2.51.0] - 2026-12-08

### Added

* Entries that share a password: `rbw follows set ENTRY --leader LEADER`
  makes a login follow another login's password (the `rbw.follows` custom
  field). Whenever rbw changes the leader's password (`set`, `edit`, the TUI,
  the browser extension), it copies it into the followers. `rbw follows`
  lists them, `rbw follows sync` fixes the ones changed in other clients,
  and `rbw audit` and the vault health page report them as out of sync
  instead of as reused passwords. Following also adds a Keyguard item link
  (`keyguard.link.N`).
* `rbw show`, the TUI and the extension's item view show an entry's related
  items: what it follows, what follows it, and Keyguard's linked items both
  ways. The TUI's `F` and the extension's *Related items* section set or stop
  following. See "Entries that share a password" in `docs/usage.md`.

### Changed

* SSH agent: each key's comment is now its item's name, so `ssh-add -l`
  shows which vault item a key belongs to.

## [2.50.1] - 2026-12-08

### Added

* Browser: the popup says when the browser keeps every extension off the
  current site (Firefox's `extensions.webextensions.restrictedDomains`, such
  as accounts.firefox.com and addons.mozilla.org, or the Chrome Web Store), so
  rbw can neither fill nor answer passkey prompts there and the browser shows
  its own security-key prompt instead. `docs/browser.md` explains how to
  allow accounts.firefox.com.

### Changed

* Update the psl, rcgen and serde_json Rust crates, refresh the lock file and
  run the Home Assistant tests on Python 3.15.

## [2.50.0] - 2026-12-04

### Security

* The remote API's `/v1/unlock` (and the paired-browser unlock) now limits
  wrong master passwords: three failures per client certificate or browser
  key, then a backoff of 30 seconds doubling up to 15 minutes, and a shared
  limit across all clients. A locked-out client gets HTTP 429 with
  `retryAfterSecs` and `Retry-After` and its password is not tested. A leaked
  certificate with unlock permission can no longer brute-force the master
  password online. The counters live in memory and survive listener restarts.
* The key derivation of a remote unlock runs on a blocking thread, so
  concurrent unlock calls no longer stall the agent's async runtime.
* The remote API's certificates now expire: new client certificates after 365
  days (`api.clientCertificateDays`, `rbw api client create --valid-days`),
  a new CA after ten years, and the server certificate after one year; the
  listener replaces the server certificate 30 days before it expires. Existing
  CAs and client certificates keep working and are not replaced.
* Remote API requests have a 150-second time limit and `/v1/unlock` a 16 KiB
  body limit.
* MCP: the `rbw` tool now runs only an allowlist of commands (resolved with
  rbw's own argument parser, so `-a NAME` can no longer hide the command):
  read-only ones, `send list/remove`, `collection list/create`, `org list`,
  `attachment list`, `config show/get`. Configuration changes, file sends,
  API exposure, agent control and anything reading local files are refused.
* `--redact` (and MCP) now masks Send text, notes and the key of the access
  URL in `send list`, `send create/edit`; `send link` refuses.
* MCP `secret_to_file` and `generate` create their file new (never following
  a symlink or overwriting an existing file).

### Added

* `rbw api client reissue ID` issues a new certificate for an existing remote
  API client, keeping its grants. `rbw api status` and `rbw api client list`
  show certificate expiry dates.
* `rbw folder list|create|rename|delete`, with the same operations as MCP
  tools (`folders`, `folder_create`, `folder_rename`, `folder_delete`).
  Deleting a folder moves its items to "No folder".
* Distinct exit codes: 3 not found, 4 vault locked or unlock failed or
  cancelled, 5 ambiguous match, 6 network or server error. 1 stays the
  generic error and 2 still means a committed write whose follow-up failed.
  See "Exit codes" in docs/usage.md.
* `rbw send receive URL` opens someone else's Send (text or file, with
  `--password`, `--password-file` or `$RBW_SEND_PASSWORD`) without an
  account or an unlocked vault.
* `rbw template TYPE` (alias `get-template`) prints the skeleton that
  `rbw add --json` and `rbw edit --json` take, for item, item.login,
  item.card, item.identity, item.securenote, item.sshkey, item.field,
  item.uri and folder.
* `rbw serve`: a local REST API over the vault for scripts, on a 0600 unix
  socket or a loopback port, behind a bearer token, honouring `--redact`.
  See docs/serve.md.
* Master password reprompt is editable everywhere: a `reprompt` key in
  `rbw edit --yaml/--json` (and `--patch`, MCP `create`/`edit`),
  `rbw add --reprompt`, `rbw edit --reprompt/--no-reprompt`, a toggle in the
  browser extension's editor, and a Reprompt field in the TUI form. The
  detail views (CLI, TUI, extension) show it too. A reprompt value rbw does
  not know is kept unless you change it.
* Vault health (browser extension) reports weak passwords, logins saved with
  an `http://` address and, on an explicit button press, passwords found in
  known breaches (Have I Been Pwned range API; only a 5-character SHA-1
  prefix is sent). The checks run in rbw, so passwords never go to the
  extension.
* `rbw audit` flags `http://` login URIs.
* Home Manager module: `unlock.files` (password, TOTP secret and API key
  files for unattended unlock). `agent.lockTimeout` must now be positive, as
  rbw always required.
* The `services.rbw` jobs run with `PrivateUsers`, a memory and task limit
  and, per backup job, without access to the other jobs' directories; two
  backup jobs may no longer share or nest directories.
* The Home Assistant integration reads its certificates outside the event
  loop, marks its entities unavailable when the API is unreachable, keeps its
  state in the config entry's `runtime_data`, closes its repair issues when it
  unloads or is removed and carries rbw's version.
* Documented `passkeyCounter` and `browser.passkeyAaguid`.
* The TUI gained add forms for every item type (card, identity, note, SSH
  key), a copy picker for any field (`c`), password generation in forms
  (Ctrl-G), a password history viewer (`H`), moving to a folder (`m`) or
  to collections (`C`), restoring trashed items (`R`), a passkey list with
  delete (`P`) and a Sends view (`W`).
* The password generator offers Bitwarden's options everywhere (`rbw gen`,
  `passwordGen` config, the TUI and the browser extension): character sets,
  minimum numbers and special characters, avoiding ambiguous characters, and
  passphrase separator, capitalization and an included number.
* The browser extension is available in German; it follows the browser's
  language.
* Identity items have a `company` field (CLI, TUI, extension, MCP, import
  and export).

### Changed

* Restarting the agent in place (`rbw agent restart`) only runs a binary that
  root protects (Nix store, `/usr/bin`) or that sits next to the running
  agent, and only for a requesting `rbw` that passes the same check.
* OSC 52 is written to the controlling terminal instead of stdout, so a
  redirected or piped `rbw get -c` no longer puts the base64 secret into the
  output. Without a controlling terminal OSC 52 isn't used.
* The agent drops a client that sends no request for 30 seconds, refuses
  oversized requests, and serves only connections of its own user.
* The password strength estimate (`rbw audit`, vault health) recognises
  dictionary words, look-alike substitutions, repeats, sequences, keyboard
  rows and years instead of only counting characters.
* `rbw audit --hibp` looks up prefixes concurrently and caches them in
  memory.
* The strength estimate recognises patterns in pieces of at most 24
  characters and no longer allocates per piece, so auditing a vault of long
  passwords is fast.
* A URI match type rbw does not know (from a newer client) now matches
  nothing instead of falling back to host matching.
* Bitwarden JSON, encrypted JSON, zip and CSV exports keep master password
  reprompt, favorite and the dates the vault stores (revision, archive)
  instead of stamping the export time; imports restore reprompt and
  favorite. Zip exports file attachments under `attachments/<item id>/`, so
  items with the same name no longer swap files (imports still read the
  older name-keyed layout).

### Fixed

* MCP: `search` by `url` honors `limit`/`full`; oversized JSON output is no
  longer cut off mid-structure; `get --field password` without `reveal`
  points to `secret_to_file`.
* `clipboardClearAfter` (also `rbw config set` and a Home Manager option,
  default 30 seconds, `0` never): `rbw-agent` clears what it copied to the
  system clipboard after that time, and when it locks, if the clipboard still
  holds that value. Until now nothing ever cleared it, although the browser
  documentation said so. OSC 52 copies can't be cleared.
* Editing an item from an older browser extension no longer turns off
  master password reprompt, clears an identity's company or breaks linked
  custom fields: what the request does not send keeps its stored value.
* A password-protected Bitwarden export with absurd KDF settings is refused
  with a clear error instead of overflowing or exhausting memory.
* `rbw send edit --remove-password` reports a failed request instead of
  ignoring it.
* `rbw move` drops the checksums of empty-address URIs along with the rest
  (they were encrypted with the old key).
* Vault health: the exposed-passwords result is discarded when an item
  changes or the findings differ, instead of staying on screen.
* The browser extension's save offer needs a visible password field inside
  the form or container of the click or Enter, never anywhere on the page.
* The agent no longer stalls while a master password reprompt is open: the
  prompt used to hold the global state lock, which froze lock, status, the
  remote API, the ssh agent and new connections for up to 15 minutes.
* Concurrent unlocks of one account (an ssh client plus `rbw get`, say)
  share a single pinentry instead of opening several; a client that
  disconnects while waiting is dropped from the queue.
* The push-notification websocket connects with a timeout and outside the
  state lock, and reconnects with backoff (and syncs) when the connection
  drops, instead of silently going deaf. Failures are logged as warnings.
* An auto-lock timeout that had already fired when a request re-armed the
  timer no longer locks the vault right after that request.
* `sync` no longer creates an empty key entry for a locked account, which a
  re-exec handover counted as an unlocked account.
* `rbw agent kill` only kills the pid file's process if it is an `rbw-agent`
  of yours, not whatever process reused a stale pid.
* An agent that went away mid-request is reported as "rbw-agent closed the
  connection" instead of "EOF while parsing"; an agent that doesn't know a
  request says so with its version, which points at a client and agent
  version mismatch.
* Text passed to pinentry (server error messages included) is
  percent-escaped, so a newline in it can't inject Assuan commands.
* The agent's request buffer and `BW_ACCOUNT_PASSWORD` copy are wiped after
  use, and `Debug` output of protocol requests and responses redacts
  passwords, decrypted values and clipboard text.
* Editing an item no longer drops data the server holds but rbw did not
  model: identity company, a login's password revision date and autofill
  setting, URI checksums, linked custom fields, password history entries
  without a password and URIs without an address. Unknown enum values from
  the server no longer fail a sync, and item types rbw does not know are
  listed read-only instead of disappearing.
* Editing a password-protected Send no longer replaces its password with a
  hash of the stored hash.
* Browser extension: the filter count and "Clear filters" work again, the
  popup redraws when rbw-agent locks the vault (also for one of several
  accounts), the SSH private key is masked in the editor, a half-failed save
  no longer leaves the editor on a stale revision, Back reacts at once,
  linked custom fields are shown read-only, and the save offer also works for
  single-page and multi-step sign-ins. Keyboard and screen reader support is
  better throughout.
* The extension replaces a running native host that is older than itself,
  patch releases included, instead of only a whole minor version behind.
* TUI: search highlighting no longer panics on characters whose lowercase
  form has a different length or duplicates overlapping matches, the help
  lists every key and scrolls, long fields scroll, an attachment read from an
  export can no longer be written outside the chosen directory, unsaved
  forms ask before being discarded and survive a lock, and deleting needs an
  explicit `y`.

## [2.49.3] - 2026-12-04

### Fixed

* The browser extension fills the next step of a sign-in right after a
  passkey (Authelia's password page) instead of waiting seconds: the native
  host now checks the passkey's new counter in the synchronized vault on a
  thread of its own, so it keeps answering requests during that sync.

## [2.49.2] - 2026-12-03

### Added

* `rbw set --notes-file FILE` reads the new notes from a file (one trailing
  newline is stripped, an empty file clears the notes; not with `--notes`).
* The MCP `update` tool takes `notes_file` and the `edit` tool `patch_file`
  (a JSON file with the merge patch), mutually exclusive with `notes` and
  `patch`, so notes and secrets in a patch stay out of the AI transcript.
  File contents are never echoed in results or errors.
* The MCP `update` tool takes `remove_fields` (custom field names to
  delete) and `field_types` (name -> text, hidden or boolean, keeping the
  value), so one custom field can be removed or retyped without passing, or
  seeing, the values of the others.

## [2.49.1] - 2026-12-01

### Fixed

* `rbw remove` (with or without `--force`) and `rbw restore` work on
  organization items that the server only lets an owner or admin change
  through its admin endpoints, as the web vault's admin console does:
  when the user endpoint refuses, rbw retries the admin one once.

## [2.49.0] - 2026-12-01

### Added

* Move a personal item into an organization's collection, re-encrypted
  for the organization with its id, history, passkeys and attachments
  kept: `rbw collection assign ENTRY --collection C` now also takes
  personal entries, `rbw move ENTRY --to-collection C` does the same, and
  the browser extension's "Move..." menu lists the organizations'
  collections next to the other accounts. The agent re-encrypts the item
  (new protocol action `Reencrypt`), so its plaintext never leaves it.
* The browser extension's item view shows passkeys as cards with the
  site, user and creation date, and when the item was last updated.

### Changed

* Update the ipnet, psl, sha2 (0.11.2 was yanked) and zbus Rust crates and
  the lock files. curve25519-dalek's AVX-512 advisory
  (RUSTSEC-2026-0620) does not apply: that backend only exists in nightly
  builds of the 4.x line that ssh-agent-lib still uses.

### Fixed

* The browser extension treats a URI stored without a scheme as https: it
  gets its icon and a Visit button.
* The passkey card's icon is centered.

## [2.48.5] - 2026-11-28

### Added

* The browser extension's item editor reads a site's 2FA QR code: the QR
  button in the TOTP field captures the visible part of the tab and fills in
  the `otpauth://totp/` URI.

### Changed

* Update the arrayvec, psl and zip Rust crates and the extension's ESLint.

### Fixed

* The browser extension's password generator respects the site's password
  length limits.
* Filling a generated password also fills a "repeat password" field that the
  page replaces while filling.

## [2.48.4] - 2026-11-27

### Changed

* Generating a password from the browser context menu also fills the
  "repeat password" field that follows it and copies the password to the
  clipboard.
* Update the rmcp and psl Rust crates.

## [2.48.3] - 2026-11-26

### Added

* Remove individual passkeys when editing a browser login, and confirm
  replacing an existing passkey during registration.

### Fixed

* Accept modern passkeys on sites that include the optional legacy WebAuthn
  AppID extensions, including GitLab.

### Changed

* Refresh Rust, Nix, and browser lint dependency lockfiles.

## [2.48.2] - 2026-11-23

### Added

* Generate a password for the selected password field from the browser context menu.
* Use the active page title and URI as defaults for new browser logins.
* Add the active page URI to a login from the browser item editor.

### Changed

* Run version preparation and tagging through the shared release workflow tooling.
* Refresh the Nix and browser lint dependency lockfiles.

## [2.48.1] - 2026-11-23

### Added

* `browser.passkeyAssumeVerified` (off by default) lets an unlocked vault
  count as passkey user verification, so sites that require it no longer ask
  for the master password in the browser extension.

### Changed

* Update the anyhow, nix (0.32), psl, secret-service (6) and zip
  dependencies, and refresh the lock file.

## [2.48.0] - 2026-11-22

### Added

* The browser extension can connect directly to rbw-agent over HTTPS using a
  browser-generated key. Approve or deny pairing from the CLI and assign a
  shared API policy.
* A single mTLS client can use a server-managed policy with distinct item,
  field, status, and unlock grants for each account. Policy updates take effect
  on the next request using the existing certificate.
* Restrict individual mTLS clients to allowed source IP addresses or networks.
* Inspect effective grants with `rbw policy show`. API commands support
  `-o yaml` and `-o json` for structured output.

### Changed

* API and collection access commands use aligned terminal tables with headers
  and semantic status colors. JSON and YAML are highlighted on a terminal,
  and piped command output remains uncolored.
* Build ARM Nix packages through Circus and use the shared Nix setup in CI.

## [2.47.4] - 2026-11-22

### Fixed

* Native Android Keystore unlock uses the integrated `tpp` commands on
  TermuxPP and nixpp and continues to support Termux:API on regular Termux.
* Home Assistant repair dialogs show the instructions for resolving rbw
  access issues.

### Changed

* Use the shared Home Assistant CI workflow.

## [2.47.3] - 2026-11-21

### Added

* Browser vault: select multiple entries with Shift-click and move them to
  Trash together, with progress, partial-failure reporting and Undo.
* Browser save prompts show saving and success states, with an Edit button
  to open the saved login.

### Fixed

* The autofill chooser avoids covering visible form fields and buttons when
  there is room, and explicitly selected access-token fields can receive a
  login's password.
* Browser save prompts resize while saving, verify clicks before changing
  their layout, and do not reappear after returning to a resolved prompt in
  browser history. Visibility failures now explain what blocked the action.
* Termux Keystore operations time out with a useful error when Termux:API
  does not answer, instead of waiting indefinitely.

### Changed

* Update the clap, env_logger, region, url, zbus and zip dependencies.
* Use the shared consumer-build CI workflow for the NixOS configuration pin.

## [2.47.2] - 2026-11-19

### Fixed

* `rbw security unlock enroll --termux` asks for the master password in the
  same terminal unlock screen as the keyring enrollment (pinentry only where
  no terminal UI is available), instead of always using pinentry.
* Termux enrollment no longer hangs silently when the device never shows
  its fingerprint prompt: rbw says what to confirm, waits up to 60 seconds
  for `termux-fingerprint` and 30 seconds for the key signature, then fails
  with a hint (Termux:API installed, screen on, Termux in the foreground).
* A failed Termux fingerprint authentication says why: rbw shows the
  Android error name and message that `termux-fingerprint` reports.

## [2.47.1] - 2026-11-19

### Fixed

* Native Termux unlock is detected in Termux forks such as TermuxPP, which
  live under another Android app ID: any `/data/data/<app>/files/usr`
  `PREFIX`, `TERMUX__PREFIX`, `TERMUX_APP__DATA_DIR` and nixpp's
  `NIXPP_RUNTIME` count, so `rbw security unlock enroll` picks the Android
  Keystore even where `TERMUX_VERSION` is missing.

## [2.47.0] - 2026-11-19

### Added

* The remote field API can listen on several IP endpoints or follow the
  addresses of named network interfaces. Additional certificate names keep
  existing client URLs working through the same CA and access grants.
* The remote API supports granted browser URL search, passkey discovery and
  signing, and bulk text and linked custom fields. Passkey use requires a
  separate grant, and signing keys stay in rbw.
* Interactive `rbw login` opens a terminal setup form when run from a
  terminal on Linux or Android. New accounts can enter the server URL,
  email address, master password and optional authenticator code together.
  Use `--ui gtk` for the compact graphical form in builds with GTK support.
* The terminal setup form supports mouse clicks, Tab and Shift+Tab to focus
  fields. Wide layouts show the full-size unlocker crab.

### Fixed

* First-time `rbw unlock` honors the selected terminal or GTK interface
  before a local database exists. Server-side password retries and
  two-factor authentication use the existing agent login flow.
* Native Termux builds provide the integrated terminal UI for first sign-in
  and for unlocking a cached vault.

### Changed

* Refresh rmcp, regex, the public suffix list, ZIP handling and the Python setup
  action used for advisory-exception checks.

## [2.46.1] - 2026-11-17

### Security

* Remote API unlock now requires an explicit per-account `unlockAccounts`
  grant. Status visibility, account scope and field grants no longer authorize
  unlock implicitly. **Existing API clients cannot unlock after upgrading**
  until granted permission with `rbw api unlock-grant CLIENT --account ACCOUNT`.
  Field reads still never unlock the vault, and there is no remote lock endpoint.

### Added

* `rbw api unlock-grant` and `unlock-revoke` manage unlock permissions
  independently of status and field access. `rbw api client-list` shows them.

### Changed

* Refresh dependencies and lockfiles, including Clap, shell completions, UUID,
  Zeroize, the public suffix list, ESLint and the Rust container toolchain.
  Run the maintenance-exception CI check on Python 3.15.
* Temporarily accept the maintenance-only notices for `humantime` and `chrono`.
  CI enforces a December 17, 2026 deadline and the approved dependency versions
  and direct dependers; other advisory checks remain unchanged.
* Consolidate Docker and Nix lint CI, split native ARM builds from checks, and
  keep scarce macOS runners from blocking releases. Fix redundant clones
  reported by the updated linter.

## [2.46.0] - 2026-11-12

### Added

* Browser extension: a failed request shows a specific message, with the
  sanitized error chain behind a "Details" disclosure; the native host also
  logs it, and with a `browser-debug` file next to the agent's pidfile writes
  full chains to `browser-errors.log`.
* `rbw backup DIR`: a rotated, optionally encrypted export for scheduled
  jobs, with a `bw-export-latest` link, a `LAST_BACKUP` timestamp and
  `--retention-days`.
* Accounts can unlock unattended from files: `unlock.files` names the
  master password, an optional TOTP secret (a fresh code per login) and
  the personal API key, which rbw uses to register a new device when
  bitwarden.com asks for it. A leading `$CREDENTIALS_DIRECTORY` is
  expanded, for systemd credentials.
* NixOS module `services.rbw` (`nixosModules.auto`): accounts with their
  credential files, `backups.<name>` and one `mirror`, run as sandboxed
  systemd units that call rbw directly with `LoadCredential`.

* `rbw mirror --dest-collection` reconciles one way by source id: the
  pairing of copies and source entries lives in a state item in a "rbw
  mirror state" collection of the destination organization, so unchanged
  entries are skipped, same-name entries no longer overwrite each other,
  and attachments follow their own entry. `--prune` (config `prune`,
  `services.rbw.mirror.prune`) moves copies whose source entry is gone to
  the trash.
* `rbw mirror --personal-only` (config `fallbackToPersonalVault`,
  `services.rbw.mirror.collections.fallback = "personal-vault"`) copies only
  the source's personal vault, so organization entries are not mirrored
  twice.

### Changed

* Upgrade the RSA implementation used for organization keys and SSH signing
  to 0.10, which includes the upstream Marvin timing-attack mitigations.
* The `rbw-auto` container image runs rbw directly: `rbw` is the
  entrypoint, cron (with a mounted `/etc/cron.d/rbw`) runs schedules, and
  accounts unlock from mounted credential files. The `rbw-auto-backup` and
  `rbw-auto-sync` scripts, their Nix packages and the environment-variable
  interface are removed (breaking for container users).
* rbw-auto's files are MIT-licensed like the rest of rbw.
* `services.rbw-auto` is replaced by `services.rbw`; the old options fail
  evaluation with a pointer to the new ones. Environment files become one
  file per credential, backups are kept for `retentionDays`, and a mirror
  fallback never purges its destination collection unless
  `purgeDestination` is set.
* `rbw mirror` syncs both accounts before it starts. Collection mirrors
  download source attachments only for entries they create or rewrite; the
  change digest covers attachment ids instead of their contents.

### Fixed

* Browser extension: rbw's page overlays (inline chooser, save-login prompt,
  fill notice) appear above a page's modal `<dialog>` and stay clickable.
* When mirroring into a collection, don't overwrite an existing item whose
  organization doesn't match the destination collection; create the correct
  copy and leave the existing item untouched.
* Import duplicate-key entries into organizations through the organization
  import endpoint, avoiding personal-cipher edits that Vaultwarden rejects.
* Treat an empty login username as no username when matching imported
  entries. The server stores no empty usernames, so such an entry never
  matched its own copy: imports reported it as not created, and mirrors
  created a new copy on every run.

## [2.45.3] - 2026-11-10

### Added

* The inline autofill chooser offers copy buttons for available usernames,
  passwords and authenticator codes, with the same feedback as the vault.

### Fixed

* Recognize email placeholders on username-only sign-in pages, so a matching
  login can fill the first step of a sign-in.

## [2.45.2] - 2026-11-10

### Added

* `rbw status` warns about other `rbw-agent` processes of the same user (another
  profile's, or a stray one started without `XDG_RUNTIME_DIR`) and how to stop
  them; `--json` lists them as `agent.other_pids`.

### Fixed

* Without `XDG_RUNTIME_DIR` (cron jobs, `ssh host rbw ...`, system services),
  rbw now uses the user's `/run/user/UID` when it exists, so it talks to the
  agent the desktop session runs instead of starting a second agent, with its
  own unlock, in the temp directory. A stray second agent also fought the
  first for the remote API port.
* When the remote API can't bind its address (another program holds the
  port), the agent retries less and less often (up to once a minute) and logs
  the error once, instead of twice every 500 ms (141 MB of log on one host).
* On Termux without `TMPDIR` (Termux:Boot, the job scheduler), rbw put its
  socket under `/data/local/tmp`, which apps can't write to; it now uses
  `$PREFIX/tmp`, the same directory a Termux session uses.

## [2.45.1] - 2026-11-10

### Changed

* `rbw status` paints only the agent's state ("running", "not running"), not
  the word "agent", leaves a blank line before the accounts, and right-aligns
  their item counts so the columns line up.
* rbw no longer asks an agent older than 2.45 to restart in place (it can't),
  and says so plainly instead of reporting "failed to parse agent request".

## [2.45.0] - 2026-11-10

### Added

* `rbw agent restart` keeps every account unlocked: the agent execs the new
  `rbw-agent` in place (same pid, same socket) and hands it the unlocked keys
  through memory (a memfd), never the filesystem. It first lets running
  requests finish and holds new connections for the new agent, so clients
  don't notice. Linux only; an agent older than 2.45 is stopped as before,
  and `--lock` always stops it. New `Reexec` agent request.
* `upgrade.autoRestart` (config, `rbw config set upgrade.autoRestart true`,
  Home Manager `settings.upgrade.autoRestart`): the first `rbw` command after an
  upgrade replaces the older agent that way by itself, and Home Manager
  activation does it right away (`rbw agent restart --if-outdated`).

### Changed

* `rbw status` shows account emails in cyan instead of green, so they no
  longer blend into the green "unlocked" before them.

## [2.44.4] - 2026-11-09

### Added

* `rbw status` warns, in yellow, when the agent is a different version than rbw,
  even one that still works with it (usually an agent that outlived an upgrade
  and still runs the old code), and says how to restart it. `--json` reports
  it as `agent.version_differs`.

### Fixed

* The browser extension's password audit and `rbw passkey` (finding a passkey,
  `counter --all`) decrypted every field of the entries they look at in its own
  agent request; they now decrypt in batches (`counter --all`: 579 requests down
  to 3).

## [2.44.3] - 2026-11-09

### Fixed

* `rbw search` decrypted the collection names of every entry in a collection one
  agent request at a time, and `rbw search --json` every field of every entry; both
  now decrypt in batches (8 s and 109 s down to under a second on a large vault).

## [2.44.2] - 2026-11-09

### Fixed

* `rbw list --json`/`--yaml`, `rbw export` and `rbw audit` no longer stall every other
  rbw command for minutes. They decrypted each field of each entry in its own agent
  request, each written and synced to the audit log under its lock; they now decrypt
  in batches (a large vault: from 96 s to about 1 s).
* The audit log removes expired files once a day instead of listing its directory on
  every event.

## [2.44.1] - 2026-11-07

### Added

* Home Assistant integration: deny by default which integrations may read which
  vault items. Choose in the integration's options, or allow a denied request from
  its repair. Items that integrations are already set up to read stay allowed.
* `GET /v1/items` lists the items a client has grants for, with names and granted
  fields, and never a value or the rest of the vault. The Home Assistant integration
  shows names from it and offers `async_list_items` to other integrations.
* Home Assistant integration: the integration access form is one page, with a row of
  allowed items per integration.
* `rbw agent restart` starts a new agent, which locks every account. With `--unlock`
  it unlocks right away, like `rbw agent stop; rbw unlock`.

### Fixed

* TUI: typing no longer crawls. Every keystroke decrypted the collection names of
  every entry through the agent, even for plain searches; this now only happens for
  `org:` and `collection:` queries, and the result is cached.

### Changed

* The TUI loads only the target account on startup. Other accounts load in the
  background and appear in the list as they arrive.
* Update axum-server to 0.9. Its built-in TLS information replaces our own code for
  reading a client's certificate.

## [2.44.0] - 2026-11-07

### Added

* Home Assistant integration: an audit event entity, and a repair to unlock the
  default account.

### Fixed

* Remote TOTP URIs accept case-insensitive schemes and spaced or lowercase
  `otpauth` secrets, keeping token parameters and Steam codes.
* Home Assistant integration: handle successful audit outcomes, and the first
  step of the unlock repair.

### Changed

* Update flate2, psl, rmcp and zip.

## [2.43.1] - 2026-11-03

2.43.0 was tagged but never published (its release waited on a macOS
runner); its changes ship with this release.

### Changed

* A client never stops an `rbw-agent` newer than itself anymore. A program
  still running an old rbw (an MCP server or browser host started before an
  upgrade) reports that it is out of date instead of replacing the agent,
  which locked the vault for everyone else.

### Added

* `rbw mcp --cli PATH`: the rbw binary the tools run. Point it at a path an
  upgrade updates (a profile's `bin/rbw`) so a long-running MCP server uses
  the installed rbw instead of the one it started with.
  The Home Manager module's `programs.rbw.mcp` server now runs rbw from the
  profile's `bin/rbw` and passes it as `--cli`.

* The audit log records which program stopped or locked the agent (`client`,
  e.g. `rbw-2.40.0/bin/rbw`, on Linux); `rbw status` shows it with the last
  lock.

## [2.43.0] - 2026-11-03

### Added

* The audit log now says why the vault was locked: the agent records when
  it starts and stops (with the reason: `rbw stop-agent`, replaced by a newer
  client, a config change, a signal such as a service restart, ...), a
  server logout separately from the idle timeout, key-rotation locks, and
  whether `rbw lock` locked one account or all. `rbw status` shows the most
  recent lock while an account is locked. See
  [docs/audit-log.md](docs/audit-log.md#why-the-vault-was-locked).

### Changed

* Agent protocol: `Quit` carries an optional reason (a minor protocol
  change; older agents ignore it).

## [2.42.0] - 2026-11-03

### Changed

* An `rbw-agent` from a newer minor release (one started after an upgrade)
  now serves clients and browser hosts that still run the previous minor
  of the same major, instead of each side treating the other as stale and
  replacing it (which locked the vault). Within a major the agent protocol
  only grows; `tests/protocol/` pins what each release sends and receives.

* Browser extension: after an upgrade the extension starts a fresh native
  host by itself when the running one is older than the extension or than
  the agent, so it no longer asks for a browser restart. It only reports
  the host as out of date when its manifest still points to an old
  `rbw-browser`.

* rbw-auto is now part of the repository's layout: its documentation is
  [docs/auto.md](docs/auto.md), its Nix packages and NixOS module moved to
  `nix/`, and its packages and container image carry rbw's version (a
  release also publishes `ghcr.io/pschmitt/rbw-auto:X.Y.Z`). The scripts are
  now `auto/rbw-auto-backup.sh` and `auto/rbw-auto-sync.sh`; installed names,
  module options, users and state directories are unchanged.

### Removed

* rbw-auto's legacy `decrypt.sh`: read backups with `rbw --from-file` or
  `rbw import --decrypt` (see [docs/auto.md](docs/auto.md#restoring)).

## [2.41.0] - 2026-11-03

### Added

* Browser extension: set-password pages that have only new-password fields
  (for example Keycloak's "Update password" step) can now be filled. Filling
  a login puts its password into the new and confirm fields, and the inline
  menu's "New" action generates a password, saves it to the login (the old
  one moves to the password history) and then fills it. Automatic fills on
  page load never touch these fields.

## [2.40.0] - 2026-11-01

### Added

* Home Assistant diagnostics can report connection and lock status for
  explicitly granted rbw accounts through the status API, without accessing
  item data or prompting to unlock.

* Optional local audit log, enabled by default, records secret-free metadata
  for CLI, agent API, browser and SSH-agent operations. Retention is configurable
  from 1 to 3650 days and defaults to 15 days. See [docs/audit-log.md](docs/audit-log.md).

### Fixed

* New and rotated rbw API server certificates include an Authority Key
  Identifier. Existing certificates missing it are rotated on startup without
  replacing the CA, client certificates or grants, so strict TLS clients such
  as Home Assistant can verify the API.

## [2.39.0] - 2026-11-01

### Added

* `rbw-auto` now lives in this repository under `auto/`, keeping its backup and
  sync scripts, container, NixOS modules and documentation alongside rbw.
  Docker publication keeps the existing `ghcr.io/pschmitt/rbw-auto` image name
  and publishes only when the matching rbw image is available, so both stay in
  sync.
* The Home Assistant integration now includes rbw branding, copied from the
  canonical icon asset and included in installer archives.

## [2.38.0] - 2026-11-01

### Added

* Optional remote field API, disabled by default, with rbw-managed TLS
  certificates, mutual TLS client identities, and per-client account, item and
  field grants. Policy is checked on every request before the field is read;
  TOTP access returns the current code, never the stored seed. See
  [docs/remote-api.md](docs/remote-api.md).
* Policy-only `rbw mcp` mode exposes one explicitly granted remote field read
  over mutual TLS, with the existing sensitive-field masking controls. See
  [docs/mcp.md](docs/mcp.md).
* Home Assistant integration for explicit, policy-checked field reads, with
  repair flows for API and authentication failures. An installer exports a
  deterministic source archive or deploys a versioned copy over SSH. See
  [docs/home-assistant.md](docs/home-assistant.md).

### Changed

* Updated the `zip` Rust dependency to 9.2.1 and the browser lint `globals`
  dependency to 17.14.0.

## [2.37.0] - 2026-10-31

### Added

* Unlock dialog (terminal and GTK): Ctrl+Delete clears the master password field.
* browser-daemon live view: the vault popover looks like the extension's when the
  vault is locked (red-eyed crab on the toolbar button and in the header, red "L"
  badge, lock card), unlocks with the master password as well as from the
  phone (not in publicly shared sessions), spins the sync ring while the vault is
  asked, hops after a fill, fills with Ctrl+Alt+L (and the next login on each
  press), and warns when the node's rbw and the bundle differ in major.minor.
  Needs a browser-daemon that speaks these messages.

### Fixed

* browser-daemon live view: the vault popover's ⋮ menu is no longer cropped.

### Changed

* The toolbar crab's pictures (red eyes, sync ring, fill hop) are drawn by one
  shared script (`toolbar-icon.js`) that the extension and the live view both load.

## [2.36.0] - 2026-10-31

### Added

* Browser extension: a search marks what matched, like `grep --color`: the hits
  in the name and username get a soft accent tint, and a line under the item shows where
  else it matched (URI, notes, folder, custom field) with the hit marked.

## [2.35.0] - 2026-10-31

### Added

* Browser extension: after you autofill an item by hand into a page none of its
  URIs match and submit the same credentials, a prompt offers to add the site
  to the item, like the prompt for a changed password.

### Changed

* Browser extension: search matches words like `rbw search`. Every word must
  match the name, username, folder, URIs, notes or a plain custom field, in any
  order, and `u:`, `uri:` and the other prefixes scope a word to one field.
* Browser extension: login capture (save, update and add-site prompts) works on
  plain-HTTP pages when filling is allowed there (`allowHttpFill`), not only on
  secure pages.

### Fixed

* Browser extension: Autofill from an item's menu fills items whose URIs do not
  match the page. It failed with a generic "Operation failed" message; a real
  mismatch now says so.

## [2.34.4] - 2026-10-31

### Changed

* Browser extension: the fake passkey credential and the platform-authenticator
  answers moved from `webauthn.js` into `passkey-shim.js`, a self-contained file
  that browser-daemon vendors, so both share one implementation.
* Browser extension: which input is the login's username, password and
  one-time-code field is decided in `fill-targets.js`, shared by the fill, the
  autofill prompt and browser-daemon, instead of three copies of the rules.

## [2.34.3] - 2026-10-31

### Fixed

* Browser extension: the credential handed to the page has a writable
  `toJSON`, so sites that assign it (GitHub) no longer end the passkey sign-in
  with a TypeError.
* `rbw passkey assert` without a named entry picks the one whose passkey is on
  the site's allow list when several entries hold a passkey for the site.

## [2.34.2] - 2026-10-29

### Changed

* Browser extension: the autofill notice's crab hops and sparkles after a
  successful fill, unless animations are disabled or reduced motion is on.

### Fixed

* Unlock enrollment keeps the previous credential until its replacement is
  safely written, so a failed replacement no longer loses the enrollment.
  Private credential writes also ignore stale temporary files.
* Browser extension: passkey requests now allow five minutes for approval
  before timing out.
* `rbw-unlockd`: invalid UTF-8 in a pinentry error no longer causes a panic.

## [2.34.1] - 2026-10-29

### Changed

* Home Manager: the module's options moved from `programs.rbw.declarative` to
  `programs.rbw`, replacing Home Manager's own `programs.rbw` module (which it
  now disables). The old path still works, with a deprecation warning.

### Fixed

* `rbw mcp`: an empty `list`/`search` result names the locked accounts (which
  aren't searched) and points to `unlock`, and the server no longer logs the
  MCP SDK's internal spans to stderr.
* Browser extension: a passkey request from a sign-in popup window (such as
  "Log in with Google") opens the approval in a window of its own; such
  windows have no toolbar, so the approval never showed.

## [2.34.0] - 2026-10-29

### Added

* `rbw mcp`: a Model Context Protocol server (built on the official `rmcp`
  SDK) so AI agents can list, search, read, create, update, patch, archive,
  delete and restore entries, manage attachments and collections, audit
  passwords and run other rbw commands. Output is redacted; secrets are passed
  to rbw through its environment or stdin, and `secret_to_file` writes one to
  a file instead of returning it. `--allow-secrets` and `--read-only` widen or
  narrow that. See [docs/mcp.md](docs/mcp.md). Home Manager:
  `programs.rbw.declarative.mcp`.
* `rbw edit --patch`: apply a JSON merge patch (RFC 7396) from stdin to an
  entry's `--json` form. It prints nothing, works with `--redact` and refuses
  the redaction mask.

### Fixed

* `rbw set --diff` with `--redact` printed the start and end of the old and
  new passwords, TOTP secrets and custom field values; it now masks them
  completely.
* `rbw edit` and editing in the TUI added a password history entry even when
  the password didn't change.

## [2.33.0] - 2026-10-28

### Changed

* `rbw list` and `rbw search`: with `--fields`, exactly the named columns are
  printed. The `account` and `attachments` columns used to be appended to any
  listing (so `--fields name` printed `name<TAB>account<TAB>none`); now they
  only appear on their own when `--fields` is not given, and `account` and
  `attachments` are valid `--fields` values (as is `password`, which `--help`
  now lists). `--output name` is unchanged.

### Added

* `rbw unlock --no-fingerprint`, `RBW_NO_FINGERPRINT=1` and the
  `unlockFingerprint` setting (`auto`, `always`, `never`; also
  `programs.rbw.declarative.settings.unlockFingerprint`) skip the fingerprint
  scan of an enrolled account and ask for the master password. With the default
  `auto`, SSH sessions skip it, because the reader (a desktop's PolicyKit
  fingerprint device, or the Android prompt of a Termux enrollment) is out of
  reach there, and say so with a note. A failed scan is still an error.

## [2.32.7] - 2026-10-28

### Fixed

* Browser extension: after a passkey login, the next step of the same sign-in
  (Authelia's password page as second factor) is autofilled from the login the
  passkey belongs to, instead of the first matching login or a chooser. This works with "Autofill on
  page load" off too, for two minutes after the passkey approval.

### Changed

* Browser extension: once a login is filled from the inline autofill window, it
  slides to the bottom right and closes after a five second countdown bar (the
  behaviour payment cards already had); "Keep open" stops the timer. The window also follows fills started elsewhere
  (shortcut, popup, page load): the filled login shows as Filled.
  In the corner the window is dimmed; touching it or "Keep open" restores it.
* Browser extension: the toolbar crab hops and sparkles after a successful
  autofill (unless animations are off).
* Browser extension: Tab in the master password field of the unlock panel hides
  the typed characters entirely (no dots) and shows them again, like the
  terminal and GTK unlock dialogs. The choice is remembered.
* Browser extension: the locked popup no longer shows a card. The header crab
  gets a pulsing pixel 💢 on its head and shuts its eyes, and the password
  prompt says "Vault locked!".
* Browser extension: while the vault is locked the toolbar crab has red eyes.
* Browser extension: the "Lock vault" confirmation is red and its button has a
  lock icon.

## [2.32.6] - 2026-10-28

### Added

* Unlock dialogs (terminal and GTK): Tab shows or hides the dots while you
  type the master password, as in systemd-ask-password. It starts from the
  `unlock_no_echo` setting. In the GTK dialog Tab no longer moves focus out of
  the password field; Shift+Tab still does.

### Changed

* The terminal unlock dialog shows the pixel-art crab beside the form (a tiny
  one above it on small terminals), and its success animation is faster.

## [2.32.5] - 2026-10-28

### Fixed

* The release workflow's Android build installs `qemu-user`, since
  `qemu-user-static` is gone on the Ubuntu 26.04 runners. The `v2.32.4` tag
  failed there and was never published; this release carries its changes.

## [2.32.4] - 2026-10-28

### Changed

* The logo is now a pixel-art version of the ninja crab: the browser extension's
  toolbar button, popup, settings and notification icons, the unlock dialogs
  and the desktop icon. The toolbar icon fills its full width, and
  `assets/rbw.svg` and `assets/rbw-toolbar.svg` redraw the sprite on its pixel
  grid.

## [2.32.3] - 2026-10-27

### Added

* Browser extension: Ctrl+Shift+9 generates a password with rbw's generator
  settings and copies it to the clipboard (through the agent, so its clipboard
  timeout applies). A notice on the page confirms it and has an "Open
  generator" button; internal browser pages flash the toolbar badge instead.
* Browser extension: an opt-in "Browser sync" switch in the settings syncs the
  extension's preferences (theme, autofill options, blocklist, excluded items,
  tabs, ...) through Firefox Sync or Chrome sync. Each setting syncs on its
  own and the newest change wins. Accounts, the popup account and account
  colors stay per machine, since the rbw command line owns them. Values too
  large for a sync item (8 KiB) are skipped and listed in the settings.

## [2.32.2] - 2026-10-26

### Changed

* Browser extension: the vault health view is redesigned. It no longer repeats
  its title, shows summary tiles, and lists the affected logins (reused
  passwords grouped, short passwords, logins without TOTP) as the vault's own
  item cards, which open the item; going back returns to the view. The native
  host's audit reply now carries the item fields a search result has (the old
  name lists are still sent, and show without links). The check runs when the
  view opens (with a loading state); a refresh button in the header re-runs it.
* Browser extension: the Send list's refresh button moved into the header,
  next to the settings cog, and its duplicate "Sends" title is gone.
* Browser extension: with no Sends yet, the Send view drops the floating Add
  button (the empty state has its own New Send button) and the popup shrinks to
  fit.
* Browser extension: the Send and vault health refresh buttons spin while they
  work, like the sync button.

## [2.32.1] - 2026-10-26

### Fixed

* `move`, `collection assign` and `collection unassign` find the entry in
  whichever account holds it, like `get`, instead of only the primary account
  (they no longer need `-a`).
* With `--redact`, the `set` confirmation diff masks only the secret fields
  (password, TOTP, notes, custom fields) and shows the rest.

## [2.32.0] - 2026-10-26

### Fixed

* Passkey logins in the browser extension failed with "invalid challenge" for
  relying parties that send WebAuthn challenges over 4 KiB (Google).

### Added

* `--redact` (aliases `--mask`, `--no-secrets`; `RBW_REDACT`, the `redact`
  config option and `programs.rbw.declarative.redact`) never shows secret
  material: `get`, `show`, `history`, `list`, `search`, the `set` diff and the
  TUI mask it, and commands that exist to output a secret (`code`, `inject`,
  `run`, `copy`, `export`, `edit`, ...) refuse. It replaces `show --mask`,
  which the `--fzf` preview keeps using.
* `edit`, `set`, `remove`, `archive`, `unarchive`, `history` and `attachment`
  find the entry in whichever account holds it, like `get`, instead of only
  looking in the primary account without `--account`.
* While `$XDG_RUNTIME_DIR/rbw/browser-debug` exists, the browser host appends
  the real error behind a generic "Operation failed" to
  `browser-errors.log` next to it.
* `unlockHideFingerprintNotice` (`rbw config set`, `programs.rbw.declarative`
  option of the same name) hides the "Fingerprint not configured." line in the
  integrated unlock dialogs. Off by default: the notice still shows.

### Changed

* `rbw account list` shows the primary account first, and the public Bitwarden server as `https://vault.bitwarden.com`.

* rbw, the browser host and rbw-agent of the same `major.minor` work
  together: an agent from another patch release is no longer replaced (and
  every account locked) by the CLI's next command, nor reported as out of
  date. Protocol changes now always come with a minor version bump.

* `rbw status` is now a short report: rbw and its agent on one line, then one
  line per account (lock state, email, item count, last sync). The previous
  report moved to `rbw status --full`; `--json` is unchanged.

### Fixed

* Browser extension: unlocking an account no longer flashes the "locked"
  warning for the accounts that rbw-agent unlocks right after it from its
  vault (`unlock.credentials`). They show "Unlocking…" until they are
  unlocked; one still locked after 15 seconds gets the warning as before.

## [2.31.6] - 2026-10-25

### Changed

* The GTK unlock dialog: Unlock sits next to the password field instead of in
  the header bar. On submit the field gives way to a spinner, then to a green
  "Unlocked", or comes back after a wrong password with a red message.
  "Fingerprint not configured" is no longer shown.

### Fixed

* The GTK unlock dialog no longer hangs after the password is accepted, which
  window managers reported as "not responding". Its window stayed on screen,
  without handling events, while rbw went on to unlock and sync.

## [2.31.5] - 2026-10-25

### Fixed

* An rbw-agent left running from an older rbw (one started before an
  upgrade) no longer makes the browser extension show every account as
  locked while the CLI says they are unlocked. The browser host can't use
  such an agent, so it now replaces it, as the CLI does on its next command,
  and you unlock again. When the agent is newer than the browser's host (the
  browser still runs the one from before the upgrade), the popup says so with
  a red lock. `rbw status` shows an agent from another version in red and
  `rbw account list` warns, since the lock states they show come from it.

## [2.31.4] - 2026-10-25

### Changed

* Browser extension: a sign-in that spans several pages stays with one login.
  For ten minutes, the tab's next pages (password, 2FA code) fill, list first
  and start the fill shortcut with the login last filled there, or the saved
  login that was typed in and submitted, instead of the first match. Picking
  the second account no longer fills the first account's TOTP code.

* Browser extension: a simpler passkey prompt. The site's header is centred
  with a round emblem so it no longer looks like an account to click, and the
  chosen account row shows the progress (spinner, then a checkmark) in place
  of the old progress card. browser-daemon's passkey prompt shares the look.

* The logo sources and icons moved to `assets/`.

### Fixed

* Browser extension: Firefox's sidebar uses the round toolbar icon instead of
  the full crab.

## [2.31.3] - 2026-10-24

### Changed

* The terminal unlock prompt draws the ninja crab instead of the shield crab.

## [2.31.2] - 2026-10-24

### Changed

* The ninja crab logo is back to the original artwork with its full outline in
  the READMEs, the extension and the unlock dialogs, and it is larger in the
  popup header. The toolbar button shows the crab's round face, without an
  outline and with bolder eyes, so it holds up at 16px.

* The terminal unlock prompt shows "✓ Unlocked" where the master password
  field was.

## [2.31.1] - 2026-10-24

### Added

* Browser extension: a "Duplicate" action in the item list and item menus
  opens a new item prefilled from the original.

* Browser extension: archiving, trashing and favoriting show a notice (with
  Undo for archive and trash), and a row that leaves the list slides out.
  Archived and trashed items carry a pill in the list, and every view of the
  filter has its own icon.

### Fixed

* Browser extension: "All items" now lists archived and trashed items too.

* Browser extension: secret fields in the editor no longer draw a second focus
  frame, and the Save button keeps its width and stays legible while saving.

## [2.31.0] - 2026-10-24

### Changed

* New logo: a blue ninja crab replaces the shield crab in the browser
  extension, its toolbar button (the crab's round face) and the unlock
  dialogs.

* Browser extension: the vault filters are chips that open a styled menu
  instead of native selects. They name the current view, light up while set
  and stay visible while a filter is active, with a "Clear" link. A new
  Account filter sits beside them, and folders and collections follow it:
  collections are grouped by account, nested folders are indented. Items of
  every account but the primary one carry the account emblem, also when one
  account is chosen. An empty "Favorites + suggestions" offers "Show all
  items".

## [2.30.0] - 2026-10-24

### Added

* `rbw status`: the rbw version, agent state and config, and per account the
  lock state, server, unlock policy, last sync and the local database's
  contents (item counts by type, folders, collections, organizations), the
  primary account first, in color (account names in their configured color).
  `--json` for scripts.
* `rbw search --url URL [TERM]`: the logins saved for a page by rbw's URI
  matching (the browser extension's), or with a term every login whose name,
  user, folder or URIs contain each word, the page's first. One batched
  decrypt; never matches notes, custom fields or secrets, and `--json` prints
  metadata only (id, name, user, folder, uris, site, has_password, has_totp).
  browser-daemon's secret agent uses it instead of an index of its own.

### Changed

* Browser extension: the locked popup focuses the master password, shows a
  plain "Vault locked" with a lock icon, and centers the multi-account view.
* browser-daemon's vault popover and passkey prompt (`browser/browser-daemon`)
  now use the extension's own `popup.css` and markup: the header with rbw's
  version, the slim search with a folder filter, favicons, fill, copy and the
  ⋮ menu, and the approval page's account choices ("Use another
  authenticator").
* `rbw passkey find --rp-id` answers in milliseconds: it decrypts only names,
  users and the passkeys' sites, in one batch, and no longer syncs first
  (signing still does, for fresh counters). It no longer decrypts the passkeys'
  keys just to list them.
* The terminal and GTK unlock dialogs show the rbw version; `rbw status`
  shows it muted.

### Fixed

* crypto-bigint 0.7.6 (RUSTSEC-2026-0387, a timing side channel); the 0.5.5
  copy pulled in by `authenticator` and `ssh-key` has no fix and is ignored.

## [2.29.0] - 2026-10-24

### Added

* browser-daemon's live view gets its vault popover and passkey prompt from
  here (`browser/browser-daemon`): a live-view extension in the browser
  extension's look (its theme, icons and logo). `browser/build.py` writes it to
  `browser/dist/browser-daemon`, the flake exports it as
  `browser-daemon-extension`. Its fills confirm in place like the popup's
  (the stamped check, red cross on a failure).

### Changed

* Browser extension: the stamped confirmation of copy and fill buttons moved
  out of the popup into `feedback.css` and `feedback.js`, shared with
  browser-daemon's live view. It looks and behaves as before.

## [2.28.0] - 2026-10-23

### Added

* `rbw unlock --force` stops the unlock already in progress for the account
  (and its dialog) and shows a new one, even when the account is already
  unlocked.
* Browser extension: copy and fill buttons confirm in place with a stamped
  check (red cross on a failed fill) instead of a notification. The animation
  follows the animations setting and its speed.
* Browser extension: Ctrl+C on the generator page copies the generated value.

### Changed

* The unlock dialogs (terminal, GTK, extension popup) show much less text. The
  GTK dialog is now a horizontal GNOME-style window that follows the system
  theme, and `rbw` no longer prints "Master password accepted." to the terminal.
* The terminal dialog's fingerprint status ("Fingerprint not configured.") sits
  below the password field, which has the same size at every window size.
* The shield is gone from the icons everywhere: the crab alone is used in the
  README, the extension, the GTK dialog and the desktop icon.
* Browser extension: the locked popup shows one way to unlock (the password
  field) with the accounts collapsed below it. Popup notifications show a
  countdown bar.

### Fixed

* Browser extension: the master password entered in the popup is tried on every
  locked account when "All accounts" is selected, not just the active one.
* Browser extension: a full unlock no longer also shows an "<account> unlocked"
  banner next to the "Vault unlocked." notification.

## [2.27.6] - 2026-10-23

### Fixed

* The browser extension pins TOTP clipboard copies to the original filled
  document, including on browsers without document IDs, so a redirect or reload
  cannot receive the operation.

## [2.27.5] - 2026-10-23

### Added

* `rbw passkey counter --reset` sets a passkey's counter back to 0, as
  Bitwarden's own clients use (sites that stored a higher one flag a clone
  until they are reset too), and `rbw passkey counter --all` lists every
  passkey in the vault with its counter (JSON, no secrets).
* Browser extension: hovering an entry in the list for two seconds scrolls its
  name and subtitle when they are cut off by an ellipsis, so the rest can be
  read. Leaving the entry puts them back; reduced-motion settings turn it off.

### Changed

* Passkey counter tracking is opt-in. With `passkeyCounter` off (the default),
  `rbw passkey inject`/`assert` keep a counter-less passkey at 0 instead of
  starting to count, so clients that never increment it (Keyguard, Bitwarden
  mobile) are not flagged as clones. Passkeys that already count keep advancing;
  set `passkeyCounter` (also a Home Manager option) to start tracking.

## [2.27.4] - 2026-10-23

### Changed

* Browser extension: with several accounts, the locked state is tidier. Each
  account is a card with a status pill and aligned fingerprint, password and
  Unlock buttons, "Unlock all" is a full-width button, the page-level Unlock
  and Lock buttons stay out of the way while the rows have their own, and the
  large "Your vault is locked" block shrinks to a one-line header. The per-account
  list is collapsed by default behind a one-line summary (a dot per account and
  how many are unlocked); a failed unlock that needs a master password opens it.
* Browser extension: the settings header shows Lock before Sync.

### Fixed

* Unlocking one account no longer logs it in twice when an unlock cascade
  overlaps with the unlock that triggered it (which could use the same TOTP code
  twice); unlocks of one account now take turns.

* Creating, editing and deleting items, folders, attachments and the like now
  send the same Bitwarden client headers, user agent and client certificate as
  sync and login do, instead of a bare HTTP client. Servers that require the
  client certificate, or gate features on the client version, no longer reject
  those calls. A non-UTF-8 API key is reported as an error instead of
  panicking.

## [2.27.3] - 2026-10-23

### Added

* Unlocking an account now also unlocks the accounts whose master password is
  stored in its vault (`unlock.credentials`), in the background and without
  prompting, so unlocking the primary account in the browser extension (or with
  `rbw unlock`) opens the accounts that follow it. Accounts with
  `unlock.policy: never` are left alone.

### Changed

* Passkey sign-in in the browser extension no longer syncs the vault first. The
  native host signs right away (the counter write is guarded by the entry's server
  revision, so a stale vault is refused), syncs and retries once if it was, and
  confirms the new counter in a sync after answering. The extension only asks for
  the signature; a failed final sync is reported through the status.

## [2.27.2] - 2026-10-23

### Added

* Browser extension: the clipboard marker in the autofill notice wiggles once.
* Browser extension: pressing "e" in the item view opens the editor.
* Browser extension: copy notices say what was copied ("Copied password",
  "Copied TOTP", ...).
* Browser extension: the editor's URIs have more room between them, show the
  site's favicon (the Android icon for androidapp://; it follows what you type),
  and "Match for all" is now "Bulk edit match detection".
* Browser extension: the editor's URI list is redesigned: each URI is a card with
  the URI on the full width and its match detection and remove button on a line
  below, instead of three cramped columns.
* Browser extension: an item's menu (in the item view and in the list) has "Autofill" (fills the active page) and
  "Autofill and save" (for logins: adds the page's URL to the login if it has no
  URI for that site yet, then fills).
* Browser extension: in the item list the account is an emblem (its first two
  letters, in the account's color) on the corner of the item's icon instead of a
  badge after the name, which leaves the name more room Items of the primary
  account have no emblem.
* Browser extension settings: the Agent policy lists one setting per line, with
  durations in readable units ("24 hours" instead of "86400 seconds").
* Browser extension: an item's collections are edited in the editor (switches,
  saved with the item), not in the read-only item view, which just shows them as
  a chip; the editor's "Authenticator key" field is called "TOTP".
* Browser extension: the in-page autofill notice has a countdown bar along its
  bottom edge (like the suggestion window's) that pauses while you hover it.
* Browser extension: the in-page autofill notice has a "next" button when several
  logins match, to fill the next one (the fill shortcut's cycle).
* Browser extension: clicks on the in-page autofill notice no longer fall through to
  the page underneath; clicking the notice dismisses it, and hovering it keeps
  it open.
* Browser extension: the autofill suggestion window and the save-login prompt
  injected into pages slide and fade in and out (not with reduced motion).
* Accounts have a `color` (`rbw account set NAME --color #rrggbb` or
  `--clear-color`; `accounts.<name>.color` in the Nix module). The native host
  reports it and the extension uses it as the default badge color, so the
  "use the rbw command line's accounts" setting covers colors too; a color
  picked in the extension overrides it, with a reset button.
* Browser extension: each account has a color (picker in the settings page's
  Accounts section, distinct defaults from a palette) used for its badge in the
  item list and item view and for its name in the account menu. The Accounts
  section is always listed now, so lock state and colors are visible even when
  the rbw command line picks the accounts.
### Fixed

* `rbw account unlock enroll` (desktop keyring) asks for the master password in
  the same dialog `rbw unlock` uses, checked against the local vault, instead of
  a bare pinentry; pinentry is only the fallback.
* Desktop keyring entries are labelled "rbw account unlock (ACCOUNT)" instead of
  all sharing one label, so several enrollments can be told apart in the
  keyring UI (they were always separate items, keyed by their own unlock id).
  Existing entries keep their old label until you enroll again.
* pinentry-curses no longer prints "no LC_CTYPE known - assuming UTF-8": rbw now
  passes it the client's locale (`LC_ALL`/`LC_CTYPE`/`LANG`, else `C.UTF-8`).

### Changed

* Browser extension: every checkbox is a switch now, including "Do not
  autofill this item" and the collection picker; any checkbox added later gets
  the switch look by default.

## [2.27.1] - 2026-10-23

### Added

* Browser extension: while syncing, the toolbar icon gets a spinning amber ring
  around the crab (a comet-tail arc) instead of a tiny badge; it stays legible
  on dark and light toolbars and at 16, 32 and 48 px.
* The item view lists the item's attachments (name and size) with a download
  button; before they only showed in the editor.
* Browser extension: unlocking an account turns the locked-accounts banner, in
  place and animated, into a short "unlocked" notice, then it goes away.
* Browser extension: all popup notices use that banner style: in the layout
  under the header (so they push the content down instead of covering it),
  colored by kind, and animated in and out.

### Changed

* Browser extension: with several accounts, a locked account is flagged: a
  banner above the list (with Unlock), an amber "L" on the toolbar icon
  while some accounts are locked (red when all are), and the account menu
  opens by itself when everything is locked.
* Browser extension: a locked account with an enrolled fingerprint gets a
  fingerprint button in the popup's account menu (before, the scan was only
  offered on the all-locked screen, for the primary account).
* Browser extension: a locked account's row in the popup's account menu can
  take its master password inline (key button, or automatically when the
  account's own unlock method fails), so "Unlock all" works with a mix of
  chained and password accounts.
* Browser extension: the popup's account menu has an Unlock button per locked
  account and "Unlock all". They first use the account's own unlock policy
  (like `rbw unlock`, so chained unlocking works) and ask for the master
  password only if that fails.
* The item view's collection picker is expanded by default.
* Browser extension settings: the account for import, export and folders
  defaults to the primary account.
* Browser extension settings: the Accounts section shows each account's lock
  state (and how to unlock a locked one), and "Vault state" counts unlocked
  accounts.
* Browser extension: the item list says which accounts are locked and so
  missing from it.
* The in-page autofill notice is larger, names the item whose TOTP or card
  code was copied, and shows a clipboard icon when something was put on the
  clipboard; its messages are shorter.

## [2.27.0] - 2026-10-22

### Added

* `rbw move ENTRY --to ACCOUNT` (alias `mv`) moves an entry, attachments
  included, to another configured account; the original goes to the trash
  (`--trash`, default), is deleted (`--delete`) or kept (`--keep`).
  `rbw copy` (alias `cp`) is `move --keep`.
* Browser extension: an "All accounts" view (the default with several
  accounts) merges search results with an account badge per item, shows
  which accounts are locked with an Unlock button each, offers "Save to
  account" for new items and unsaved logins, and "Move to account..." in the
  item menu.

### Changed

* Browser extension: "Autofill TOTP codes" (off by default, settable by
  browser policy) fills the current code into authenticator-code fields
  (`autocomplete=one-time-code`, or an id/name such as `otp`, `mfa`, `2fa`),
  on 2FA pages with "Auto-fill on page load" and whenever a login is filled.
  The "Copy TOTP after filling" copy is now done by the extension (new
  `clipboardWrite` permission) instead of the agent.
* With "Auto-fill on page load" on, the inline login suggestions no longer
  pop up on focus (they raced the autofill); the inline icon still opens them.
* The item view shows the item's folder, collections and (with several
  accounts) account as chips under its name.
* The item view's password history has a proper section header with a
  chevron, like the other sections.
* The item view shows a globe placeholder for a URI whose favicon can't be
  fetched.
* Browser extension settings: an Accounts section chooses which accounts
  the extension covers: the rbw command line's (default) or any number you
  tick, whose items are all listed and autofilled together.
* Browser extension: the on-load autofill notice shows how many logins
  matched the page ("Autofilled (1/3)"), so you know the fill shortcut can
  cycle through more. The toolbar icon's syncing badge now uses the same
  sync icon as the popup. The options page's "Sync vault" icon spins while
  syncing, like the popup's.
* Browser extension settings: Sync and Lock moved into the header as icon
  buttons (the sync icon spins while syncing), settings are grouped into
  cards of switch rows, switches have a white knob, and "Detailed settings"
  is now a full-width "More settings" button.
* "Show website icons" is now "Show favicons" and on by default, with a
  warning that fetching them lets the saved sites (and the network) see
  which ones are in the vault. A browser that already stored its settings
  keeps its current choice.
* The item view shows each URI's favicon again (with "Show favicons" on),
  and an Android logo for `androidapp://` URIs.
* Locking the vault from the browser extension asks for confirmation first,
  since it locks rbw-agent for every client, including the command line.
* The extension's options page ("More settings") uses the popup's design:
  switch rows instead of checkboxes, selects aligned on the right, and icons
  on the section headings. "Animation speed" is hidden while animations are
  off (popup too), and the export password only shows for the encrypted
  Bitwarden format, which needs it.

### Added

* "Copy TOTP after filling" (off by default, like copying the card security
  code): filling a login that has a TOTP copies the current code to the
  clipboard (through rbw-agent, so its clipboard clearing applies) and the
  in-page fill notification says so, ready for the site's second step.
* Browser policy (managed storage) can set `copyTotp` and
  `cardSecurityCode`; both settings views lock policy-set controls.
* The options page's folder manager loads on its own, lists folders
  alphabetically with a count, renames in place and uses icon buttons.

* The item editor picks the folder from a dropdown of the account's folders
  (or "No folder"); "New folder…" reveals a name field and saving creates it.

* Trashed items open in a read-only item view with Restore and "Delete
  permanently" (confirmed; only for items already in the trash), and trash
  rows offer "Delete permanently" next to Restore.

### Fixed

* `rbw-agent` no longer reports a clipboard copy as done when it has no
  clipboard (e.g. it started without a display): it adopts the asking
  client's display and retries, or returns an error. This is what made the
  browser's TOTP copy silently do nothing.
* `rbw unlock` names the account in "✓ Vault unlocked (NAME).", which
  matters when one run unlocks several accounts.
* "Manage keyboard shortcuts" did nothing in Firefox (extensions can't open
  `about:addons`); it now opens Firefox's shortcut settings directly.
* Releases commit the signed browser packages on top of the tag and point a
  new `release` branch at that commit (then merge it into `main`), so commits
  landing on `main` during a release no longer break it. Nix consumers
  should follow `github:pschmitt/rbw/release`.

## [2.26.0] - 2026-10-22

### Added

* Desktop unlock can store the master password outside the keyring:
  `rbw security unlock enroll --store tpm2` seals it with `systemd-creds` to
  the machine's TPM (and host key), `--secure-boot` also binds it to the
  Secure Boot state (PCR 7), and `--store file` keeps it in an owner-only
  file.
* `rbw-unlockd`, a root-owned unlock broker with a NixOS module
  (`nixosModules.default`, `services.rbw-unlockd.enable`). With `rbw
  security unlock enroll --broker` it holds the credential and only releases
  it after fprintd verifies a finger of the requesting user, so the
  fingerprint is enforced rather than checked by rbw alone. Requests are
  logged with the calling program, and repeated failed scans lock the user
  out for a growing period.
* Enrollment and `rbw security unlock status` warn that the fingerprint is
  only a convenience check when the user's own programs can read the saved
  password (any store without `--broker`), and when it is stored
  unencrypted.

## [2.25.1] - 2026-10-22

### Added

* `rbw show --mask` prints dots instead of secret values (password, TOTP
  seed, card number and CVV, SSN, SSH private key, hidden custom fields),
  without revealing their length.

### Changed

* The `--fzf` preview uses `rbw show --mask`, so passwords and other secrets
  no longer appear in it.

## [2.25.0] - 2026-10-22

### Added

* The browser extension unlocks with the fingerprint reader for accounts
  enrolled with `rbw security unlock enroll --keyring --fingerprint`: an
  **Unlock with fingerprint** button in the locked view runs the scan in the
  native host, and typing the password or closing the popup cancels it. The
  new `browser.fingerprintAutoStart` setting (off by default, also a Home
  Manager option) starts the scan as soon as the popup opens.

### Changed

* The terminal unlock dialog has a compact layout for terminals smaller than
  40×27 (narrow tmux panes, phones) instead of asking to enlarge the window:
  it keeps the password field and drops decoration, status and hint lines as
  space runs out. Only below 16×4 does it still pause input.

## [2.24.1] - 2026-10-22

### Fixed

* The `--fzf` preview failed with "no entry found" when the matches were
  pooled from several accounts; it now looks each entry up in its own
  account.

## [2.24.0] - 2026-10-22

### Added

* `--fzf` on `get`, `show`, `code`, `edit`, `set`, `remove`, `archive`,
  `unarchive`, `restore`, `history`, `attachment` and `passkey` lookups picks
  among several matching entries with fzf (`--select-1`, colored `rbw show`
  preview) instead of failing. Extra fzf options come from `RBW_FZF_OPTS` or
  the `fzf.options` setting; `fzf.enabled` turns the picker on without the
  flag when rbw runs on a terminal. `CLICOLOR_FORCE` forces colored output.
* `rbw security change-password`, `rbw security rotate-key` and `rbw security
  kdf` change the master password, rotate the account key (re-encrypting the
  personal vault) and show or change the KDF settings. `change-password
  --rotate-key` does both in one request. A Secret Service unlock credential
  is updated with a new password.
* `rbw security unlock enroll|remove|status` sets up native unlock with one
  command: the desktop keyring (`--fingerprint` optional) or, detected inside
  Termux, the Android Keystore; `--keyring`/`--termux` choose explicitly.

### Changed

* `rbw secret-service` and `rbw termux` are superseded by `rbw security
  unlock` and hidden from the help; they keep working.

### Fixed

* `rbw purge` no longer fails on systems without `termux-keystore`.
* The browser extension's light theme uses its own palette again: the old grey
  light colors overrode it. The palette now lives in `theme.css`, which
  browser-daemon's live view shares.
* `rbw org delete` uses `DELETE /organizations/{id}`; Vaultwarden 1.37 dropped
  the `POST .../delete` route it used.
* `rbw send create --file` uploads work against Vaultwarden again (the file
  part lacked a content type and had its encrypted name percent-encoded).
* Send API errors include the server's message.
* Per-item results and errors of bulk commands (`collection assign`, import,
  mirror, ...) are printed when stderr is not a terminal instead of dropped.

## [2.23.0] - 2026-10-22

### Added

* Native Linux fingerprint unlock and encrypted Secret Service enrollment for
  individual accounts, with password and fingerprint unlock available together.
* Integrated terminal unlock dialog and optional GTK4 window (`gtk-ui` feature,
  Nix `rbw-gtk` package), with live fingerprint status, verification animations,
  disabled submit while checking, and success feedback.
* `unlock --ui`, optional `--no-echo`, persistent `unlockUi` / `unlockNoEcho`
  settings, and matching Home Manager options. `unlock --pinentry` remains an
  explicit password-only recovery path.

### Changed

* Update `zbus` to 6, `gtk4` to 0.11 and `open` to 5.4.5. The minimum supported
  Rust version is now 1.92.

### Security

* Require Tokio 1.54.1 or newer, fixing the timer race in RUSTSEC-2026-0384.
* Integrated unlock input uses isolated, locked memory with wiping on edit and
  exit; Linux dialogs disable process dumps and suppress background logging.
* D-Bus wire diagnostics are disabled to keep credential traffic out of logs.
* Enrollment verifies the master password against the cached encrypted vault.
  Fingerprint approval is an application policy over the keyring, rather than
  hardware enforcement; see `docs/desktop-unlock.md` for the security model.

## [2.22.16] - 2026-10-21

### Changed

* Browser popup: remove the Open sidebar button from the header.

## [2.22.15] - 2026-10-21

### Changed

* Browser popup: compact the locked view, put Unlock beside the master
  password field, and show a toolbar badge while locked. Popup notifications
  now use color and leading icons, with a right-side entrance animation.

## [2.22.14] - 2026-10-21

## [2.22.13] - 2026-10-21

### Added

* `rbw get --raw` includes `linked_id` (the Bitwarden number, for example 100
  for the login username and 101 for the password) on linked custom fields.

## [2.22.12] - 2026-10-20

### Added

* Browser autofill can be enabled on plain HTTP sites in extension settings;
  it remains disabled by default. The warning shown when autofill is blocked
  links directly to settings.

## [2.22.11] - 2026-10-20

### Fixed

* Browser passkeys recover when another extension replaces a WebAuthn handler
  during startup, with at most five reinstalls per method in ten seconds. rbw
  cooperates with browser-daemon’s live-view wrapper and keeps captured older
  rbw handlers from prompting a second time during fallback.

## [2.22.10] - 2026-10-20

### Added

* Browser generator: save the generated password straight into a vault
  item. "New login" opens the editor prefilled for the current site (name
  and URI from the active tab); "Update a login" picks a login for this site
  (or any login, via search) and opens it with the new password filled in.
  Both wait for you to review and save.

### Changed

* Browser passkeys are registered with Bitwarden's AAGUID instead of the
  anonymous all-zero one, so sites label them "Bitwarden" rather than with a
  generic fallback name. The credential is stored in the Bitwarden vault and
  works from every Bitwarden client. Configurable with
  `browser.passkeyAaguid` (and the home-manager option of the same name);
  all zeros restores the anonymous AAGUID.
* Browser confirmations (deleting items, attachments, Sends and folders,
  removing a Send password, exports and imports) use an in-popup sheet
  instead of the browser's native `confirm()` dialog. Destructive actions
  start focused on Cancel.
* New items created from a saved login or a new passkey drop a leading
  `www.` from the site name (`passkeys.io`, not `www.passkeys.io`).

* Dependencies: tokio 1.54.0, a lock file refresh of transitive crates and
  the Nix flake inputs, and web-ext 10 for signing the Firefox package.
  Renovate now also tracks `flake.lock`, transitive `Cargo.lock` updates
  and the web-ext pin.

### Fixed

* Browser passkey popup: the second and later account choices are no longer
  indented relative to the first.

## [2.22.9] - 2026-10-19

### Changed

* Browser passkey popup: dropped the redundant spinner below the progress
  steps, and the toolbar popup now sizes to its content on the passkey
  approval page instead of always being 600px tall.
* Browser generator redesign: a large colour-coded result card (digits and
  symbols highlighted) with a strength meter and entropy in bits, a
  Password / Passphrase / PIN switch, a length slider (default 40
  characters, 6 words or 8 digits) and switches for symbols and easy-to-read
  output. It regenerates on every change and remembers its settings.
* Browser Send redesign: Send cards show type, expiry, view count, password
  and disabled state as chips; a friendlier empty state; and an editor with
  a Text / File switch, a file drop zone, one-tap expiry chips, a revealable
  access password and switch-style options.

## [2.22.8] - 2026-10-19

### Fixed

* Browser: a browser still running from before a Nix upgrade replaced its
  store path is accepted as the same enrolled `browser.clients` executable
  (same package name, same binary path inside the store entry), instead of
  failing with "Browser access denied" until it is restarted.
* Browser passkeys: the request's page and frame are matched by origin and
  document ID rather than exact URL, so single-page login apps (Authelia)
  that rewrite their URL no longer fail with "The requesting document
  changed." The error now names the origins that differed.

## [2.22.7] - 2026-10-19

### Changed

* Re-release of 2.22.6, whose release run failed before publishing
  (no macOS runner); AMO signs each version only once.

## [2.22.6] - 2026-10-19

### Changed

* CI: the release workflow signs the browser extension on the version tag
  (AMO and CRX), publishes it and commits the signed packages to `main`, so
  `just release-packages` is gone. Pushes and pull requests build the
  unsigned packages in one `browser` job.
* Browser passkey sign-in returns the assertion right after signing; the
  follow-up vault sync and counter confirmation run in the background
  instead of holding up the login. If that sync fails, the toolbar badge
  shows a red "!" and the popup offers "Sync now" until a sync succeeds.

### Fixed

* Browser passkey popup: "Cancel request" is now as wide as "Use another
  authenticator".

## [2.22.5] - 2026-10-19

### Changed

* The toolbar sync indicator sits in the top-right corner of the rbw icon,
  where the matching-login count is, and replaces that count until the sync
  finishes instead of overlapping it.
* The browser fill button shows a filled-in form field instead of an arrow.
* Passkey sign-in progress spins a refresh icon on the running sync step and
  marks finished steps with a green checkmark, shown briefly before the popup
  closes.
* The popup header no longer shows the settings button on the settings page.
* The left arrow key goes back from the popup's item, settings and diagnostic
  pages, like the header's back chevron.
* An unsaved item edit survives closing the popup: reopening it resumes the
  edit with a notice and a Restart button that starts over from the current
  vault state. Only the latest edit is kept, in memory, until it is saved,
  cancelled or restarted, or the vault locks.
* Leaving the item editor with unsaved changes (Cancel, back or a tab switch)
  asks "Discard your unsaved changes?"; Discard or the same exit again
  confirms.
* Login save suggestions that were dismissed, expired or lost with their tab
  show up under "Unsaved logins" in the popup, where they can still be saved
  (or update the matching login) or dismissed. Up to 10 are kept in memory,
  never shown with their password, and dropped when the vault locks or once
  the vault already has them.

### Fixed

* Going back from the settings page of a reopened popup showed an empty
  vault; the list now loads.

## [2.22.4] - 2026-10-19

### Changed

* Browser custom fields also match a form field by its label, placeholder,
  `aria-label` or `autocomplete` value (ignoring case and punctuation), so
  either `company` or `Company ID` fills the HR WORKS company field.
* The browser popup shows a "Saving…" spinner and locks the item editor while
  a save is in progress, instead of appearing to hang.

### Fixed

* Animated browser fills dispatched `change` on every typed character, which
  broke pages that post each change to their server (HR WORKS: "Invalid nonce
  while updating forms"). Only the final value now fires `change`.

## [2.22.3] - 2026-10-19

### Added

* Keyboard navigation in the browser: the popup focuses its search field when
  opened; arrow keys move through items, Enter opens one and Shift+Enter
  fills it. The inline login and card choosers accept arrow keys and Enter
  in their search field.

### Changed

* The browser popup labels verification codes "TOTP".
* Much shorter README and browser README; the detailed documentation moved
  unchanged into `docs/`.
* The Nix package builds with crane: dependencies are a separate,
  version-independent derivation, so CI and hosts reuse them instead of
  recompiling every crate on each rbw change. Tests still run in the build.
* CI: rustdoc skips dependencies, and the browser extension is only signed on
  release commits.

## [2.22.2] - 2026-10-18

### Added

* `defaultUriMatch: base_domain` (also selectable in the browser add-on
  options) opts into Bitwarden's base-domain matching for URIs without their
  own match type.
* The inline login chooser has the same search field as the card chooser; it
  searches this site's matching logins.
* The toolbar icon shows an animated sync badge while the extension syncs or
  saves.

### Changed

* `defaultUriMatch: domain` is rbw's matching again (the stored host and its
  subdomains) and remains the default, reverting 2.22.1's switch to
  Bitwarden's base domain. URIs explicitly set to "Base domain" keep
  Bitwarden's meaning.
* "Do not autofill this item" moved from the item view to an "Advanced"
  section at the bottom of the item editor.

### Fixed

* The add-on options page no longer cuts off below 600 pixels.

## [2.22.1] - 2026-10-18

### Added

* `defaultUriMatch` config option (`rbw config set defaultUriMatch host`, Home
  Manager `defaultUriMatch`): the match type for login URIs without their own,
  like Bitwarden's "Default URI match detection". The browser extension shows
  rbw's default and can override it per browser in its options.
* The browser item editor lists URIs one per row with their own match
  detection (Default, Base domain, Host, Starts with, Exact, Regular
  expression, Never) and a "Match for all" shortcut; item details show
  non-default match types.

### Changed

* `Domain` URI matching now works like Bitwarden's "Base domain": hosts match
  when they share a registrable domain (eTLD+1 per the public suffix list), so
  a login for `login.example.com` also matches `www.example.com`, and ports
  are ignored for such domains. IP addresses, `localhost` and other hosts
  without a registrable domain still need the exact host and port.

## [2.22.0] - 2026-10-18

### Changed

* The browser extension now shares rbw's version and is released together
  with it: `v*` releases ship the CLI, native host and both signed browser
  packages. `tools/release.sh` (`prepare`, `packages`, `tag`) drives a release;
  the separate browser extension release workflow is gone.
* Browser autofill hardening (extension 0.2.34–0.2.35): inline suggestions and
  the save prompt render in extension frames with background click
  verification against clickjacking; fills skip hidden, tiny or off-page fields
  and stay within the focused form; hidden custom fields and linked
  SSN/passport/license values are not auto-filled; on-load autofill and website
  icons default to off; plain-HTTP pages are never filled.
* The browser save prompt shares the autofill chooser's header (Keep open,
  close button, auto-close progress) and hides after 20 seconds; buttons have
  icons and the site's icon or the rbw logo is shown. Submitted credentials
  are compared with this site's stored logins: an identical login (for
  example one just autofilled) no longer prompts, and a stored username with a
  different password offers "Update password" directly.
* CI builds unsigned browser packages on every push and pull request
  (`browser-extensions-unsigned` artifact). Docker images build natively per
  architecture (no QEMU) with cargo-chef dependency caching.

### Fixed

* URI matching: `StartsWith` now requires the same origin, so
  `https://example.com` no longer matches `https://example.com.evil.net/`.
  Scheme-less URIs no longer match plain-HTTP pages in the browser.

## [2.21.2] - 2026-10-18

### Added

* Browser passkey authentication reports before-sync, signing and after-sync
  progress, retries a failed sync once, and confirms the reserved passkey
  counter from the synchronized vault before returning the assertion.
* Browser autofill supports credit cards, animated fills and notifications,
  inline search, and per-site and per-item autofill exclusions.

## [2.21.1] - 2026-10-17

### Fixed

* Shell completions: add dynamic completions for `rbw send` (`remove`, `view`, `edit`, `link`, etc.) resolving Send names dynamically across zsh, bash, and fish.
* Shell completions: complete configured accounts dynamically for `-a`/`--account` across zsh, bash, and fish.
* Shell completions: complete output formats (`name`, `json`, `yaml`) for `-o`/`--output`.

## [2.21.0] - 2026-10-17

### Added

* `rbw send`: Full Bitwarden Send management from the command line:
  * `rbw send list` (alias `ls`): List active and expired Sends with status, type, access count, and expiration date. Supports `--json` and `--yaml`.
  * `rbw send view` (aliases `get`, `show`): View detailed metadata and decrypted content for a Send, or print decrypted text directly with `-t`/`--text`.
  * `rbw send create` (aliases `new`, `add`): Create text or file Sends with optional password protection, expiration timestamps, access count limits, and clipboard link copying (`-c`/`--copy`).
  * `rbw send edit` (alias `update`): Update Send metadata, notes, text, access password, expiration date, max access limit, disabled state, and email visibility.
  * `rbw send remove` (aliases `rm`, `delete`): Delete a Send by name or ID with confirmation prompt (`-y`/`--yes` to skip).
  * `rbw send link` (alias `url`): Print or copy (`-c`/`--copy`) the direct shareable web access URL for a Send.
* Browser extension 0.2.14 with updated crab-and-shield icon and transparent toolbar icons for Firefox and Chromium.

### Added

* Browser preview 0.2.3: passkey registration/authentication, in-popup master
  password entry, Bitwarden-inspired vault layout and a generated shield/gear
  icon, full item editing, inline suggestions, save/update offers, cards and
  identities, generator modes, attachments, Sends, local vault reports,
  import/export, folder/collection management and a dedicated options page.
* Native messaging allowlist (`browser.clients`), denying browser access until
  both the browser executable and extension ID are explicitly enrolled.
* Firefox sidebar and Chromium side panel, context menu and keyboard commands.
* Agent operations for explicit master password verification and wrapping short
  binary key material; the browser never receives account or passkey keys.

### Fixed

* Master password reprompt now also protects passkey keys, notes and password
  history. Malformed agent requests are no longer echoed into logs.
* Browser item edits preserve existing passkeys and require the viewed revision.
* Browser passkey assertions preserve synced zero counters and only claim user
  verification after checking the master password. Existing CLI counter policy
  remains unchanged.

## [2.20.1] - 2026-10-15

### Added

* `rbw edit --field FIELD ENTRY` edits one field (name, username, password,
  notes, totp, uris one per line, or a custom field, created as hidden when
  missing): the value is read from piped stdin, e.g. `rbw edit --field
  token ENTRY <<< value`, or from `$EDITOR` prefilled with the current value,
  then saved through the same path as `rbw set`. Ported from doy/rbw#367.
* `rbw set --field NAME ENTRY` without `=VALUE` reads the value from stdin
  (a single trailing newline is stripped), e.g. `rbw set --field token ENTRY
  <<< value`.
* `rbw passkey assert --origin ORIGIN --challenge CHALLENGE [--rp-id RP]
  [--allow ID]... [ENTRY]` signs one WebAuthn assertion (ES256) and prints it
  as JSON for a caller that answers the page's `navigator.credentials.get()`
  itself, in any browser. The origin must belong to the passkey's relying
  party; the key never leaves rbw; the counter is reserved in the vault first.
* `rbw passkey find [--rp-id RP] [ENTRY]` prints, as a JSON array without any
  secret, the entries whose passkey would be used (id, name, username,
  relying party): every candidate for `--rp-id` when no entry is named, so a
  caller can pick one by id. It fails instead of prompting when the vault is
  locked.
* `rbw passkey inject --rp-id RP` without an entry name picks the one live
  login holding a passkey for that relying party (only entries carrying
  passkeys are decrypted). Several matches are an error that asks for a name.

### Changed

* `rbw passkey inject`, `assert` and `counter --set` sync the vault again
  after writing the counter, check that the server holds at least the written
  value, and remind you to sync other Bitwarden clients before using the
  passkey there (a client on an older counter is rejected as a clone).
* Dependency updates: tokio 1.53.3, zip 9.0.3, arboard 3.7.0.

### Fixed

* rustls 0.23.46 (RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348).
* `rbw set` asks for confirmation on the terminal when stdin already carried
  the value (`--password-stdin`, `--field NAME`) instead of reading EOF as
  "no" and aborting; without a terminal it fails asking for `--yes`.
* The agent seeds its fallback pinentry environment from its own process, so
  an ssh-agent unlock that arrives before any rbw command no longer runs
  pinentry without DISPLAY/WAYLAND_DISPLAY/TERM. Ported from doy/rbw#388.

## [2.20.0] - 2026-10-13

### Added

* `rbw passkey counter` reads or advances a credential counter;
  `rbw passkey inject` sends a passkey directly to a Chromium page over CDP,
  reserves its next counter before use, and synchronizes the browser assertion
  counter back to the vault. Prevents fresh automated browser sessions from
  resetting counters and triggering relying-party clone detection.

### Fixed

* Preserve reprompt, favorite and the original archive timestamp on full
  cipher PUTs, including passkey counter updates and imported-item edits.
* Persist a synced vault before replacing the agent's reprompt ciphertext set.
* Refresh CLI edit/set selectors before use and report stale cipher revisions
  clearly instead of a generic API error.
* Exit 2 after confirmed writes with failed local follow-up, and after partially
  successful bulk updates, so callers can avoid repeating a write.
* Retain failed interactive create/edit buffers with private permissions;
  piped input and edits already confirmed by the server are not retained.
* Passkey injection reads Chromium's final counter after disabling presence,
  including assertions that raced with the disable command, before vault
  writeback. It removes the authenticator before starting that writeback.
* Warn when injection or `passkey counter --set` enables tracking on a
  zero-counter credential: other Bitwarden clients must sync before use.

### Changed

* The Rust `actions::edit` and `api::Client::edit` methods require
  `CipherWriteMeta`; `db::Entry` also stores favorite and archive timestamp.
  Older serialized caches remain readable, but downstream Rust struct literals
  and edit callers need updating.
* Dependency updates: zip 9.0 (attachment filenames are now decoded
  fallibly; legacy CP437 names remain supported), sha2 0.11.1,
  uuid 1.28.0, serde_json 1.0.154.

## [2.19.0] - 2026-10-07

### Added

* WebAuthn / FIDO2 security key 2FA for `rbw login` (behind the new
  optional `fido2` cargo feature, enabled in the Nix package; needs libudev
  on Linux). The agent streams progress ("touch your security key")
  back to the client and asks for the key's PIN via pinentry when needed.
  Ported from doy/rbw#383 by Frederik Schwan.

### Changed

* Dependency updates: region 4.0.1, thiserror 2.0.21, libc 0.2.190,
  uuid 1.27.0, tokio 1.53.2, zeroize 1.9.1; Docker build image
  rust:1.99-bookworm.

## [2.18.0] - 2026-10-06

### Fixed

* Vaultwarden 1.37.4 compatibility: cipher writes (`add`, `generate`,
  `set`, `edit`, `import`, ...) now send `encryptedFor` (the account's
  user id, taken from the access token's `sub` claim), which Vaultwarden
  1.37.4 requires on every cipher create/update -- without it all of them
  failed with `422 Unprocessable Entity`.
* e2e: register the test account through the `send-verification-email`
  -> `finish` flow (Vaultwarden 1.37.4 dropped the legacy
  `/identity/accounts/register`), falling back to the legacy endpoint on
  older servers.
* Cipher edits (`rbw set`, `rbw edit`, and friends) now send Bitwarden's
  `lastKnownRevisionDate`, so the server rejects an update built from an
  outdated local copy instead of letting the full-object replace silently
  revert a newer change made elsewhere.
* `rbw set` now syncs after updating (it previously only did after
  uploading attachments), so a follow-up `rbw set` no longer builds its
  update from the pre-edit copy -- e.g. `rbw set --password-file ...`
  followed by `rbw set --field ...` reverted the password.

### Added

* `rbw set --password-stdin`/`--password-file FILE`/`--password-env VAR`
  (and `--totp-file`/`--totp-env`): pass a new secret without it showing
  up in the process list or shell history, as `--password`/`--totp` do.
  A single trailing newline is stripped from stdin/file input; empty
  values are refused. `--password-stdin` requires `-y`, since stdin can't
  also answer the confirmation prompt.
* `rbw set --generate` (`-g`, with the usual pwgen flags and configured
  policy): generate and store a new password in one step; the old one
  moves to the password history as usual. Nothing is printed unless
  `--output-file FILE` (mode 0600, `-` for stdout) is given, which writes
  the password only after it was saved -- e.g. to pipe it into `sops
  set`. `--output-file` requires `-y`; `--generate` conflicts with
  `--bulk`.
* `rbw set --field NAME=VALUE`/`--field-file NAME=FILE`/`--field-env
  NAME=VAR` (repeatable): set custom fields. An existing field of that
  name keeps its type; otherwise a new hidden field is added. Linked
  fields are refused. Works with `--bulk` and `--from-file` too.
* Entries now keep the server's `revisionDate` (stored in the local
  database from the next `rbw sync` on) and expose it as `revision_date`
  in `rbw get`/`rbw list --output json`.
* `rbw list --older-than AGE` (e.g. `90d`, `1year`): only list entries
  last modified more than AGE ago -- e.g. to find credentials due for
  rotation. Entries without a stored revision date are skipped with a note
  to run `rbw sync`. `rbw list --fields ...,modified` shows the date.
* `rbw set --if-revision REVISION_DATE`: syncs, then refuses to update an
  entry whose revision date no longer matches, so a change made elsewhere
  between looking at an entry and updating it isn't silently overwritten.
* `rbw history ENTRY --restore[=N]` (`-y` to skip the prompt): make the
  N-th previous password (default: the most recent one) current again,
  e.g. to roll back a rotation that failed verification. Goes through the
  regular `rbw set` path, so the replaced password lands in the history.
* `rbw audit`: report weak (rough character-class estimate below
  `--min-bits`, default 60) and reused passwords across the active
  account's live Login entries; `--hibp` also checks Have I Been Pwned via
  its k-anonymity range API (only the first 5 hex characters of each
  password's SHA-1 are sent). Reports entries only, never passwords;
  `--output json/yaml` for scripts, `--fail` to exit non-zero on findings.

## [2.17.12] - 2026-09-25

### Added

* `rbw add --secure-note`: create a secure note instead of a login (the
  counterpart of upstream doy/rbw#381). The editor template switches to
  `data: {type: secure_note}` with an empty `notes` field; piped stdin is
  stored verbatim as the note (`NAME` is then required). Conflicts with
  `USER`, `--uri`, and `--generate`/pwgen flags. Works with `--from-file`
  too.

## [2.17.11] - 2026-09-22

### Changed

* `rbw account list`: rendered as a proper aligned, colored table (same
  renderer `rbw list` uses) instead of plain tab-separated `println!`.
* `rbw account list`: added a `status` column showing each configured
  account's current locked/unlocked state (green "unlocked" / red
  "locked"), queried from `rbw-agent` the same way `rbw unlocked` and the
  TUI's lock poll already do.
* `rbw account list`: the primary-account marker is now a bold yellow `*`
  suffixed directly to the name with no space (`name*`), instead of a
  plain trailing `" *"`.

## [2.17.10] - 2026-09-22

### Changed

* Merged the outstanding Renovate dependency PRs: `textwrap` 0.16.2 ->
  0.16.4, `uuid` 1.26.0 -> 1.26.1, `open` 5.4.3 -> 5.4.4, `clap`/
  `clap_builder`/`clap_derive` 4.6.6/4.6.6/4.6.4 -> 4.6.7, `clap_complete`
  4.6.9 -> 4.6.11, `rustix` 1.1.4 -> 1.1.5, `rand` 0.10.2 -> 0.10.3, and
  `DeterminateSystems/nix-installer-action` v22 -> v23 in CI. Applied
  fresh against the current lockfile rather than merging the PRs' own
  diffs, which were based on a stale `Cargo.lock` and would have
  regressed several `windows-sys` transitive versions as a side effect.

## [2.17.9] - 2026-09-22

### Changed

* Bumped `rustls` 0.23.43 -> 0.23.45, fixing
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285)
  (TLS 1.3 handshake messages incorrectly accepted across encryption level
  boundaries).

## [2.17.8] - 2026-09-22

### Fixed

* Editing a login item holding a FIDO2/passkey credential failed against
  the official Bitwarden server with `Cannot edit item. Update to the
  latest version of Bitwarden and try again.` The server rejects such
  edits when the request's `Bitwarden-Client-Version` sorts below its
  `Fido2KeyCipherMinimumVersion` gate (`2023.10.0`), and a missing header
  counts as no version at all. rbw's shared async HTTP client sent its own
  crate version there (which will always sort below that), and
  `Client::edit()`'s separate blocking HTTP client sent no client-version
  header whatsoever. Both now send a fixed, modern version string, kept
  below `MinimumClientVersionForV2Encryption` (`2025.11.0`) since rbw
  doesn't support V2 encryption yet.
* When syncing/unlocking multiple accounts, a secondary (non-primary,
  non-target) account failing to auto-unlock aborted the whole operation.
  It's now logged as a warning and skipped, so the other accounts' entries
  are still available.

## [2.17.7] - 2026-09-14

### Fixed

* rbw only deserialized `access_token` from the OAuth token-refresh
  response, so a `refresh_token` rotated by an SSO-backed Vaultwarden (via
  an external identity provider consuming the previous one on exchange)
  was silently dropped, and rbw kept replaying the stale token -- breaking
  every refresh after the first rotation. Now persisted at every call site
  that already persists a rotated access token, across this fork's larger
  surface of token-refreshing actions (org/collection management, bulk
  import, mirror, TUI) than upstream. Adapted from
  [doy/rbw#378](https://github.com/doy/rbw/pull/378).

## [2.17.6] - 2026-09-05

### Fixed

* TUI: the detail pane's "collection" rows showed the collection's raw
  encrypted name (e.g. `2.tiYZYAaSuZRJLMJHOpqStw==|...`) instead of its
  actual name -- unlike organization names, collection names are org-key
  -encrypted in the sync response, and this one display path never
  decrypted them.
* TUI: fixed a visible flash of that same still-encrypted collection name
  before the real one replaced it, introduced by the fix above -- the
  detail pane now decrypts the org/collection scope once per entry
  (alongside the rest of the entry's detail) instead of redoing it on
  every redraw.

## [2.17.5] - 2026-09-05

### Changed

* Updated dependencies across the board via Renovate, including a
  coordinated major-version bump of the `aes`/`aes-gcm`/`argon2`/`cbc`/
  `hkdf`/`hmac`/`pbkdf2`/`rand`/`region`/`sha1`/`sha2`/`signature`/
  `ssh-agent-lib`/`tokio-tungstenite`/`totp-rs` crate group (real API
  breaks throughout, fixed and fully re-tested; `cbc` dropping its `std`
  feature was the main one) plus dozens of smaller lockfile-only bumps
  (anyhow, arrayvec, axum, base64, flate2, libc, log, rsa, rustix,
  serde_json, terminal_size, tokio-stream, env_logger, open, regex,
  tempfile, uuid, zeroize, and several GitHub Actions).

### Fixed

* Reverted `reqwest` to 0.12.28 (kept off the crypto bump above): 0.13
  pulls in `aws-lc-rs` via rustls's feature-unification default, which
  fails to link against musl (`undefined reference to
  __isoc23_sscanf`/`__isoc23_strtol`). Renovate is now told to leave
  that specific major bump alone.
* `rbw config set`/`config edit`/`stop-agent`/`kill-agent` could hang
  forever waiting for a just-stopped agent to disappear: the check used
  (`kill(pid, 0)`) keeps reporting a zombie as present until something
  reaps it, which containerized CI runners (GitHub Actions' own runner
  included) don't always do promptly. Now gives up after a few seconds
  instead.

### Added

* e2e coverage for `restore`, `archive`/`unarchive`, `history`, `code`
  (TOTP), `attachment create/list/get/rm`, `add --yaml`, `export` ->
  `purge-vault` -> `import`, and `lock`/`unlock` (the last driven through
  a scripted fake pinentry, exercising the real agent-unlock code path
  non-interactively on CI).
* Converted the e2e suite from a hand-rolled bash script to
  [bats](https://github.com/bats-core/bats-core), for per-test isolation
  and granular pass/fail reporting.

## [2.17.4] - 2026-08-27

### Added

* Home Manager module (`programs.rbw.declarative`): `email`/`ssoId`/
  `baseUrl`/`identityUrl`/`uiUrl`/`notificationsUrl` on an account can
  now be given as `{ file = /path/to/secret; }` (e.g. a sops-nix
  secret's `.path`) instead of a literal string. Resolved by `rbw`
  itself the moment it actually needs the value (login, sync, TUI,
  ...), with a clear error if the file isn't readable; round-trips
  through `config.yaml` unchanged either way, so `config
  set`/`config edit`/`account add` never bake the resolved value in.
  The module now renders `config.yaml` as a plain declarative file
  again instead of materializing it at activation time, so nothing
  about home-manager rendering it can race a secrets manager's own
  decrypt step.

### Fixed

* CI: fixed a clippy regression only newer toolchains flag
  (`manual_is_variant_and`), and the e2e job's own build step, which
  never actually built the `rbw`/`rbw-agent` binaries the script
  needs -- every e2e run had been failing since it was added.

## [2.17.3] - 2026-08-17

### Fixed

* Don't let one corrupt entry break vault-wide `list`/`search`/`get`/
  `remove`/`set --bulk`/etc. -- `find_entry`, `find_entry_multi`,
  `find_entries_all`/`find_deleted_entries_all`, `find_deleted_entry`,
  `list`, `search`, and the TUI's search-index rebuild now skip a bad
  entry and log a warning instead of failing the whole scan.

### Added

* Real-server end-to-end tests in CI: a throwaway Vaultwarden service
  container is exercised over the actual wire protocol (not mocked
  HTTP), covering single-field-edit preservation, `--bulk` edits, and
  one-corrupt-entry resilience.

## [2.17.2] - 2026-08-17

### Fixed

* Thread an entry's individual encryption key through `set`/`edit`, and
  round-trip it on every PUT, so editing one field of such an entry no
  longer risks leaving its other fields encrypted under the wrong key.
* Don't let one corrupt password-history entry hide an otherwise-fine
  entry's current data -- `decrypt_cipher` now degrades a bad history
  entry individually instead of failing the whole entry.

## [2.17.1] - 2026-08-14

### Added

* Add declarative mirror configuration with `rbw mirror --config FILE`.

## [2.17.0] - 2026-08-08

### Changed

* **Breaking:** `aliases` in `config.yaml` is now a list of entries instead
  of a map keyed by alias name, so multiple shortcut names can share one
  entry: `aliases: [{alias: [gpg, gnupg], item: "GPG key"}]`. `alias`
  accepts either a single string or a list of strings. Update any existing
  `aliases: {name: {...}}` config to the new list form.

## [2.16.3] - 2026-08-07

### Added

* Add config-driven item `aliases` for `rbw get`: a shortcut name (e.g.
  `gpg`) can resolve to a specific item, optionally pinned to an account,
  collection, org, and/or field. Only applies to a bare `rbw get NAME`;
  `--no-alias` disables resolution for a single invocation, and
  `--verbose` logs which alias was resolved.

## [2.16.2] - 2026-08-02

### Added

* Include archived and trashed entries in exports by default, with
  `--skip-archived` and `--skip-trash` opt-outs.
* Preserve archived and trash status through rbw imports and Bitwarden JSON-
  based export formats.

## [2.16.1] - 2026-07-31

### Added

* Add `org:` and `col:` filters to the TUI, `rbw search`, and `rbw list
  <term>`, and show organization/collection metadata in the TUI preview.

## [2.16.0] - 2026-07-31

### Changed

* Reorganize `config.yaml` into grouped `agent`, `pinentry`, `tui`, and
  `hide` sections, and use camelCase for configuration keys.
* Rename TUI keybinding action names to camelCase, including `forceQuit`.
* Add `rbw agent stop`, with `--kill` for an unresponsive agent; retain
  `rbw stop-agent` as a compatibility alias.

## [2.15.0] - 2026-07-31

### Added

* Use YAML for the rbw configuration by default while continuing to support
  legacy JSON configuration files. When both exist, `config.yaml` takes
  precedence over `config.json`.

### Fixed

* `rbw import` and `rbw export-info` now resolve a missing passphrase for a
  gpg-encrypted export from `RBW_EXPORT_PASSPHRASE` or a `/dev/tty` prompt,
  matching `--from-file`'s existing behavior, instead of erroring and asking
  for `--decrypt`/`--decrypt-passphrase` up front. Non-interactive runs
  (no passphrase, no tty) keep the original fail-fast error.

## [2.14.3] - 2026-07-31

### Fixed

* Verify the master password actually unlocks the account before enrolling
  a Termux Keystore key against it (`rbw termux enroll`). Previously a
  mistyped password was encrypted into the unlock bundle unchecked, so it
  would only surface as a failure on the next real unlock.

## [2.14.2] - 2026-07-31

### Fixed

* Restore the `termux-fingerprint` prompt before Termux Keystore signing --
  `termux-keystore sign` never authenticates on its own, so removing it in
  2.13.11 left every sign failing with `UserNotAuthenticatedException` and no
  prompt at all.
* Fail loudly instead of silently accepting stderr as signature data when
  `termux-keystore sign` returns no output.
* Skip redundant re-authentication (pinentry, Termux fingerprint, ...) when
  resolving a `credential_source` whose source account is already unlocked,
  which could otherwise prompt twice in a single command.

## [2.14.1] - 2026-07-31

### Changed

* Add configurable Android Keystore alias selection via `termux_key_alias`
  and `RBW_TERMUX_KEY_ALIAS`, including reuse of an existing key.
* Publish this changelog section directly as the GitHub release description.

### Fixed

* Make CI and release builds robust when `SOURCE_DATE_EPOCH` is unset.
* Keep the Home Manager configuration smoke test synchronized with current
  default settings.

## [2.14.0] - 2026-07-31

### Added

* Add a blocking TUI screen lock that requires the master password to unlock.
* Add `rbw export-info` for inspecting counts across rbw and Bitwarden export
  formats.
* Add reproducible release archives, checksum verification, and artifact
  attestations.

### Changed

* Extend `--from-file` workflows to upstream Bitwarden JSON, encrypted JSON,
  ZIP, and CSV formats.
* Use `--passphrase` consistently for encrypted `--from-file` inputs while
  retaining `--from-file-passphrase` as a compatibility alias.
* Preserve the input export format when writing `--from-file` changes.
* Improve Termux Keystore enrollment, status, and cleanup workflows.
* Add configurable TUI inactivity locking via `tui_lock_timeout` and
  `--screen-lock-timeout`.

## [2.13.12] - 2026-07-31

### Changed

* Improve `rbw termux status` with readable security indicators and colors.
* Add `rbw termux remove` for deleting the Keystore key and unlock bundle.
* Add `rbw panic` as an alias for purge; it also removes the active account's
  configured Termux unlock.

## [2.13.11] - 2026-07-31

### Added

* Native Termux Android Keystore unlock enrollment for Android builds.
* Configurable Keystore authentication validity during enrollment.

### Fixed

* Keystore unlock no longer performs a redundant separate fingerprint prompt.

## [1.15.0] - 2025-12-31

## Added

* Added `rbw inject` and `rbw run` for rendering templates and launching
  commands with `bw://` secret references (#246).
* Added support for `rbw get --field=private_key` for ssh key entries (#291).
* Added support for `rbw list --field=type` (Antoine Carnec, #283).
* `rbw list --raw` and `rbw search --raw` now also include entry uris (#279).

## Changed

* `rbw search` no longer searches hidden fields (#303).
* `ptrace` and core dumps are now also disabled on macos (Antoine Carnec,
  #300).
* Adjusted metadata to allow installation via `cargo binstall` (GideonBear, #275).
* More accurate shell completion for the `--field` option (Tin Lai, #287).

## Fixed

* `rbw list` and `rbw search` no longer trigger master password reprompt on
  entries with hidden fields (#303).
* `rbw unlocked` now ensures that the agent it is talking to is the correct
  version, even though it doesn't launch a new one (#276).
* A few improvements around pinentry protocol error parsing, to make logs
  more readable.

## [1.14.1] - 2025-09-01

## Added

* Basic shell completion for powershell, elvish, nushell, and fig (#271,
  jasonxue)

## Fixed

* TOTP entries with weak keys are supported again (#272, Maksim Karelov)
* Master password reprompt is no longer triggered for unrelated entries.
  (#268)
* Master password reprompt is always triggered even if no sync has happened.
* `rbw get` with a URL query can now return entries with multiple different
  URLs configured.

## [1.14.0] - 2025-08-24

## Added

* Steam Guard TOTP secrets are now supported. (#250, nikp123)
* SSH Key vault entries are now supported. (#252, Peter Kaplan)
* Master Password Reprompt is now supported.
* `rbw list` and `rbw search` now have a `--raw` option similar to `rbw get`.
* Shell completion now allows autocompleting of entry names, usernames, and
  folders. (#245, Patrick Lenihan)
* Added functionality to allow `rbw` to also act as an SSH agent by setting
  `SSH_AUTH_SOCK` appropriately. (#262, Peter Kaplan)

## Changed

* The `--clipboard` option now has a short alias of `-c`. (#258, Kedap)
* Sped up `rbw list` and `rbw search` by only decrypting fields that will
  actually be displayed.
* `rbw search` now displays results in the same format as `rbw list`, for
  consistency and easier parsing.

## Fixed

* We now automatically remove spaces from TOTP secrets, to handle different
  formatting or copy/pasting issues. (#247, foudil)
* If we create a new directory (for cache, sockets, etc), we now always
  ensure that its permissions are set correctly.
* `git-credential-rbw` now supports git's `credential.useHttpPath`. (#244,
   FoxAmes)
* `identity_url`, `ui_url`, and `notifications_url` are now set properly when
  configuring the `base_url` to be `https://api.bitwarden.eu`.
* `rbw search` now also searches configured URIs in entries.
* All subcommands which select a single entry are now consistent in how they
  allow the entry to be specified.
* Fixed some inconsistencies in how entries are selected when they have the
  same name but some entries have no username specified.
* Always write a pidfile for the agent even if it is not being daemonized, to
  allow running the agent manually during debugging.
* `rbw get` and `rbw search` now correctly return entries whose names are
  UUIDs.
* Email 2FA on the official Bitwarden server should now work again.

## [1.13.2] - 2025-01-06

## Fixed

* Try another clipboard backend to try to fix cross platform issues. (Mag
  Mell, #226)
* `rbw unlocked` no longer starts the agent if it isn't running. (#223)
* The cardholder_name field is now correctly populated for card entries.
  (#204)
* Fix ip address url matching when using the domain match type. (#211)
* Make the behavior of matching urls with no paths when using the exact match
  type more consistent. (#211)

## [1.13.1] - 2024-12-27

### Fixed

* Moved clipboard support to a (default-enabled) feature, since not all
  platforms support it (disabling this feature should allow Android builds to
  work again).

## [1.13.0] - 2024-12-26

### Fixed

* Fix preventing the password type selectors in `rbw generate` from being
  used together. (antecrescent, #198)
* Fix `--clipboard` on Wayland (Maksim Karelov, #192)
* Fix parsing vaults with entries that have non-null field types (Tin Lai, #212)
* Fix lock timeout being reset when checking version (aeber, #216)
* Update API request headers to pass new stricter validation on the official bitwarden.com server (Davide Laezza, #219)
* Make it possible to start the rbw agent process from a graphical session and then access it over SSH (Wim de With, #221)

## [1.12.1] - 2024-07-28

### Fixed

* Fix decrypting folder names of entries with individual item encryption keys.

## [1.12.0] - 2024-07-28

*NOTE: If you were affected by issue #163 (getting messages like `failed to
decrypt encrypted secret: invalid mac` when doing any operations on your
vault), you will need to `rbw sync` after upgrading in order to update your
local vault with the necessary new data.*

### Fixed

* Support decrypting entries encrypted with invididual item encryption keys,
  which are now generated by default from the official Bitwarden clients.
  (#163)
* Correctly handle lowercased and padded base32 TOTP secrets. (owl, #189)
* Make locking agent memory to RAM optional, since it appears to not always
  be available. (#143)

## [1.11.1] - 2024-06-26

### Fixed

* Updated the prelogin API endpoint to use the identity API instead of the
  base API, to correspond with upcoming changes to the official Bitwarden
  server (see https://github.com/bitwarden/server/pull/4206)

## [1.11.0] - 2024-06-20

### Added

* Support SSO login. (dezeroku, #174)
* Added `rbw search`, which finds and displays the name of entries matching a
  given search term.
* Added `--ignorecase` as an option to several subcommands. (Maximilian
  Götsch, #164)
* The JSON output given by `--raw` now also includes the field type.

### Fixed

* Fixed the client id used when logging in, which was causing problems with
  the official Bitwarden server. (Merlin Marek, #186)
* Reworked `rbw-pinentry-keyring` to support passwords with spaces and 2fa
  codes. (Henk van Maanen, #178)
* Try less hard to parse input as a url (so that using `rbw get` on an entry
  name containing a `:` works as expected).

## [1.10.2] - 2024-05-20

### Fixed

* Fix logging into the official Bitwarden server due to changes on their end
  (Gabriel Górski, #175)

## [1.10.1] - 2024-05-08

### Added

* `rbw code` supports TOTP codes which use a SHA256 or SHA512 hash (Jonas, #172)

### Fixed

* Fix `rbw code` searching by UUID (Robert Günzler, #169)

## [1.10.0] - 2024-04-20

### Added

* `rbw get` now supports searching by URL as well (proxict, #132)
* `rbw code` now supports `--clipboard`, and has an alias of `rbw totp` (#127)

### Changed

* Set a user agent for all API calls, not just logging in (#165)

### Fixed

* Also create runtime directories when running with `--no-daemonize` (Wim de With, #155)
* Fix builds on NetBSD (#105)
* Fix logging in when the configured email address differs in case from the email address used when registering (#158)
* Fix editing passwords inadvertently clearing custom field values (#142)

## [1.9.0] - 2024-01-01

### Added

* Secure notes can now be edited (Tin Lai, #137)
* Piping passwords to `rbw edit` is now possible (Tin Lai, #138)

### Fixed

* More consistent behavior from `rbw get --field`, and fix some panics (Jörg Thalheim, #131)
* Fix handling of pinentry EOF (Jörg Thalheim, #140)
* Pass a user agent header to fix logging into the official bitwarden server (Maksim Karelov, #151)
* Support the official bitwarden.eu server (Edvin Åkerfeldt, #152)

## [1.8.3] - 2023-07-20

### Fixed

* Fixed running on linux without an X11 context available. (Benjamin Jacobs,
  #126)

## [1.8.2] - 2023-07-19

### Fixed

* Fixed several issues with notification-based background syncing, it should
  be much more reliable now.

## [1.8.1] - 2023-07-18

### Fixed

* `rbw config set notifications_url` now actually works

## [1.8.0] - 2023-07-18

### Added

* `rbw get --clipboard` to copy the result to the clipboard instead of
  displaying it on stdout. (eatradish, #120)
* Background syncing now additionally happens when the server notifies the
  agent of password updates, instead of needing to wait for the 
  `sync_interval` timer. (Bernd Schoolman, #115)
* New helper script `rbw-pinentry-keyring` which can be used as an alternate
  pinentry program (via `rbw config set pinentry rbw-pinentry-keyring`) to
  automatically read the master password from the system keyring. Currently
  only supports the Gnome keyring via `secret-tool`. (Kai Frische, #122)
* Yubikeys in OTP mode are now supported for logging into a Bitwarden server.
  (troyready, #123)

### Fixed

* Better error reporting when `rbw login` or `rbw register` fail.

## [1.7.1] - 2023-03-27

### Fixed

* argon2 actually works now (#113, Bernd Schoolmann)

## [1.7.0] - 2023-03-25

### Added

* `rbw` now automatically syncs the database from the server at a specified
  interval while it is running. This defaults to once an hour, but is
  configurable via the `sync_interval` option
* Email 2FA is now supported (#111, René 'Necoro' Neumann)
* argon2 KDF is now supported (#109, Bernd Schoolmann)

### Fixed

* `rbw --version` now works again

## [1.6.0] - 2023-03-09

### Added

* `rbw get` now supports a `--raw` option to display the entire contents of
  the entry in JSON format (#97, classabbyamp)

## [1.5.0] - 2023-02-18

### Added

* Support for authenticating to self-hosted Bitwarden servers using client
  certificates (#92, Filipe Pina)
* Support multiple independent profiles via the `RBW_PROFILE` environment
  variable (#93, Skia)
* Add `rbw get --field` (#95, Jericho Keyne)

### Fixed

* Don't panic when not all stdout is read (#82, witcher)
* Fixed duplicated alias names in help output (#46)

## [1.4.3] - 2022-02-10

### Fixed

* Restored packaged scripts to the crate bundle, since they are used by some
  downstream packages (no functional changes) (#81)

## [1.4.2] - 2022-02-10

### Changed

* Device id is now stored in a separate file in the local data directory
  instead of as part of the config (#74)

### Fixed

* Fix api renaming in official bitwarden server (#80)

## [1.4.1] - 2021-10-28

### Added

* `bin/git-credential-rbw` to be used as a
  [git credential helper](https://git-scm.com/docs/gitcredentials#_custom_helpers)
  (#41, xPMo)

### Changed

* Also disable swap and viminfo files when using `EDITOR=nvim` (#70, Dophin2009)

### Fixed

* Properly handle a couple folder name edge cases in `bin/rbw-fzf` (#66,
  mattalexx)
* Support passing command line arguments via `EDITOR`/`VISUAL` (#61, xPMo)

## [1.4.0] - 2021-10-27

### Fixed

* Add `rbw register` to allow `rbw` to work with the official Bitwarden server
  again - see the README for details (#71)

## [1.3.0] - 2021-07-05

### Changed

* Use the system's native TLS certificate store when making HTTP requests.

### Fixed

* Correctly handle TOTP secret strings that copy with spaces (#56, TamasBarta, niki-on-github)

## [1.2.0] - 2021-04-18

### Added

* Shell completion for bash, zsh, and fish (#18)

### Changed

* Prebuilt binaries are now statically linked using musl, to prevent glibc
  version issues once and for all (#47)
* Standardize on RustCrypto in preference to ring or openssl

### Fixed

* `rbw generate` can now choose the same character more than once (#54, rjc)
* Improved handling of password history for entries with no password (#51/#53,
  simias)
* Fix configuring base_url with a trailing slash when using a self-hosted
  version of the official bitwarden server (#49, phylor)

## [1.1.2] - 2021-03-06

### Fixed

* Send warnings about failure to disable PTRACE_ATTACH to the agent logs rather
  than stderr

## [1.1.1] - 2021-03-05

### Fixed

* Fix non-Linux platforms (#44, rjc)

## [1.1.0] - 2021-03-02

### Added

* You can now `rbw config set pinentry pinentry-curses` to change the pinentry
  program used by `rbw` (#39, djmattyg007)

### Changed

* On Linux, the `rbw-agent` process can no longer be attached to by debuggers,
  and no longer produces core dumps (#42, oranenj)
* Suggest rotating the user's encryption key if we see an old cipherstring type
  (#40, rjc)
* Prefer the value of `$VISUAL` when trying to find an editor to run, before
  falling back to `$EDITOR` (#43, rjc)

## [1.0.0] - 2021-02-21

### Added

* Clarified the maintenance policy for this project in the README

### Fixed

* Stop hardcoding /tmp when using the fallback runtime directory (#37, pschmitt)
* Fix `rbw edit` clearing the match detection setting for websites associated
  with the edited password (#34, AdmiralNemo)
  * Note that you will need to `rbw sync` after upgrading and before running
    `rbw edit` in order to correctly update the local database.

## [0.5.2] - 2020-12-02

### Fixed

* `rbw` should once again be usable on systems with glibc-2.28 (such as Debian
  stable).

## [0.5.1] - 2020-12-02

### Fixed

* `rbw code` now always displays the correct number of digits. (#25, Tyilo)
* TOTP secrets can now also be supplied as `otpauth` urls.
* Logging into bitwarden.com with 2fa enabled now works again.

## [0.5.0] - 2020-10-12

### Added

* Add support for cipherstring type 6 (fixes some vaults using an older format
  for organizations data). (Jake Swenson)
* `rbw get --full` now displays URIs, TOTP secrets, and custom fields.
* Add `rbw code` for generating TOTP codes based on secrets stored in
  Bitwarden.
* Add `rbw unlocked` which will exit with success if the agent is unlocked and
  failure if the agent is locked.

### Fixed

* Don't display deleted items (#22, GnunuX)

## [0.4.6] - 2020-07-11

### Fixed

* Login passwords containing a `%` now work properly (albakham).

## [0.4.5] - 2020-07-11

### Fixed

* The pinentry window now no longer times out.

## [0.4.4] - 2020-06-23

### Fixed

* Fix regression in `rbw get` when not specifying a folder.

## [0.4.3] - 2020-06-23

### Added

* `rbw get` now accepts a `--folder` option to pick the folder to search in.

### Changed

* `rbw get --full` now also includes the username. (Jarkko Oranen)

### Fixed

* `rbw` should now be usable on systems with glibc-2.28 (such as Debian
  stable). (incredible-machine)

## [0.4.2] - 2020-05-30

### Fixed

* `rbw` now no longer requires the `XDG_RUNTIME_DIR` environment variable to be
  set.

## [0.4.1] - 2020-05-28

### Fixed

* More improved error messages.

## [0.4.0] - 2020-05-28

### Added

* Authenticator-based two-step login is now supported.

### Fixed

* Correctly handle password retries when entering an invalid password on the
  official Bitwarden server.
* Fix hang when giving an empty string to pinentry.
* The error message from the server is now shown when logging in fails.

## [0.3.5] - 2020-05-25

### Fixed

* Terminal-based pinentry methods should now work correctly (Glandos).
* Further error message improvements.

## [0.3.4] - 2020-05-24

### Fixed

* Handle edge case where a URI entry is set for a cipher but that entry has a
  null URI string (Adrien CLERC).

## [0.3.3] - 2020-05-23

### Fixed

* Set the correct default lock timeout when first creating the config file.
* Add a more useful error when `rbw` is run without being configured first.
* Don't throw an error when attempting to configure the base url before
  configuring the email.
* More improvements to error output.

## [0.3.2] - 2020-05-23

### Fixed

* Improve warning and error output a bit.

## [0.3.1] - 2020-05-23

### Fixed

* Fix option parsing for `rbw list --fields` and `rbw <add|generate> --uri`
  which was inadvertently broken in the previous release.

## [0.3.0] - 2020-05-22

### Fixed

* Better error message if the agent fails to start after daemonizing.
* Always automatically upgrade rbw-agent on new releases.
* Changing configuration now automatically drops in-memory keys (this should
  avoid errors when switching between different servers or accounts).
* Disallow setting `lock_timeout` to `0`, since this will cause the agent to
  immediately drop the decrypted keys before they can be used for decryption,
  even within a single run of the `rbw` client.

## [0.2.3] - 2020-05-17

### Fixed

* Fix syncing from the official Bitwarden server (thanks the_fdw).

### Added

* Added a couple example scripts to the repository for searching using fzf and
  rofi. Contributions and improvements welcome!

## [0.2.1] - 2020-05-03

### Fixed

* Properly maintain folder and URIs when editing an entry.

## [0.2.0] - 2020-05-03

### Added

* Multi-server support - you can now switch between multiple different
  bitwarden servers with `rbw config set base_url` without needing to
  redownload the password database each time.
* `rbw config unset` to reset configuration items back to the default
* `rbw list` and `rbw get` now support card, identity, and secure note entry
  types

### Fixed

* `rbw` is now able to decrypt secrets from organizations you are a member of.
* `rbw stop-agent` now waits for the agent to exit before returning.

### Changed

* Move to the `ring` crate for a bunch of the cryptographic functionality.
* The agent protocol is now versioned, to allow for seamless updates.

## [0.1.1] - 2020-05-01

### Fixed

* Some packaging changes.

## [0.1.0] - 2020-04-20

### Added

* Initial release
