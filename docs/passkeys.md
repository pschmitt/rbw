# Passkeys

## Cross-device sign-in (QR code)

On Linux, `rbw passkey remote [ENTRY]` answers a "use a passkey on another
device" request, the QR code flow of phones and browsers (the CTAP hybrid
transport), with a passkey from the vault. The transport library is vendored
and upstream calls its hybrid support incomplete; it has not had a
cryptographic security review. It is part of normal builds; containers built
without default features leave it out.

On the other device choose to sign in with a passkey on another device; it
shows a QR code. Give rbw the code in one of three ways, and rbw then handles
the rest:

- `rbw passkey remote --image screenshot.png [ENTRY]` reads the code from a
  PNG or JPEG picture of the screen. The dotted style Chrome draws on Android
  is recognized.
- `rbw passkey remote --camera [/dev/video0] [ENTRY]` watches a V4L2 camera
  until the code is in view; hold the other device's screen up to it. Without
  a device, `--camera` uses the `hybridCamera` setting (Home Manager:
  `programs.rbw.settings.hybridCamera`), else `/dev/video0`.
  With the GTK unlock interface a small window shows the camera picture
  while rbw looks for the code.
- The `FIDO:/` payload on standard input, then end input. When started from a
  terminal, rbw asks for it in a hidden pinentry prompt instead.

The payload is a session secret: avoid putting it in command arguments, shell
history, or logs (a picture file holds it too; delete it afterwards). The
devices must be nearby; the rbw device needs a powered Bluetooth LE adapter
available through BlueZ, permission to advertise, and internet access. Before
signing, rbw asks for the master password in the same dialog as `rbw unlock`
(`unlockUi`: GTK, terminal or pinentry), showing the relying party and the
account. When the vault was locked and rbw unlocked it for this run, that
prompt is skipped: the password was just entered. `passkeyRemoteSkipPassword`
(`rbw config set passkeyRemoteSkipPassword true`; Home Manager:
`programs.rbw.settings.passkeyRemoteSkipPassword`) skips it always; it is off
by default. The `rbw-gtk` package installs a launcher entry, "Passkey sign-in
from another device", that runs `rbw passkey remote --camera --ui gtk` (the
camera comes from `hybridCamera`). Desktop notifications follow the sign-in
and update in place. On an account with an enrolled fingerprint unlock (`unlock.secretService.fingerprint`), a scan of
the finger counts as the master password in that dialog, as when unlocking
(not in SSH sessions or with `--no-fingerprint`, as for unlocking). The browser
extension's popup offers the same Fingerprint button when a site requires user
verification. Only one sign-in is handled per invocation; registration and
remembering a device are not supported. When several entries hold a
passkey for the site and the site does not name one, rbw asks which one to use
(a list in GTK, numbers in a terminal; with pinentry, name an entry). A request rbw cannot answer ends with an error and a non-zero exit
code.

Passkeys (WebAuthn/FIDO2 credentials) synced onto a login item are fully
supported: `rbw sync`/decrypt, `rbw show`/the TUI detail pane (a `Passkey`
row showing the relying party and account, never the raw key material),
`rbw export`/`rbw import`, and `rbw mirror` all carry them through
end-to-end, the same way a password or TOTP secret does. Ordinary password
edits and `rbw set` preserve existing passkeys. To remove an individual
passkey from the CLI, run `rbw edit --yaml ENTRY` and delete its record from
`data.fido2_credentials`. The structured editor contains private key material.
To clear every passkey on the item without opening an editor, run:

```sh
printf '%s\n' '{"data":{"fido2_credentials":[]}}' | rbw edit --patch ENTRY
```

`rbw passkey counter ENTRY --rp-id example.com` reads a credential's counter;
add `--set N` to advance it without exposing or changing key material.
Decreasing a counter is rejected.

`rbw passkey inject ENTRY --rp-id example.com --cdp-url http://localhost:9222
--page-id TARGET_ID` installs a virtual authenticator in exactly that Chromium
page. It reserves the next counter in the vault before enabling assertions,
waits for an assertion, disables presence, and reads the browser's final counter
to include any assertions that raced with disabling it. It removes the
authenticator before synchronizing that final counter back to the vault.
The private key travels directly over the CDP connection;
it is never printed or served over HTTP. Use a trusted debugging endpoint and
keep the command running while driving the browser. `--timeout SECONDS` defaults
to 120. A timeout retains the reserved counter, so an interrupted login cannot
cause counter reuse. Synchronize your ordinary Bitwarden client after first
enabling a counter on a credential previously stored with counter zero;
rbw prints a warning when injection or `counter --set` enables tracking.
Clients still holding zero can skip syncing before using the credential.

`rbw passkey create ENTRY --origin https://example.com < options.json` registers
a new passkey for a page that called `navigator.credentials.create()`, for a
caller that answers the request itself (browser-daemon's `browser_passkey`
does). `options.json` is the page's `PublicKeyCredentialCreationOptions` with
binary fields as base64url. rbw generates an ES256 key, stores it in the named
login as a Bitwarden FIDO2 credential (counter 0, discoverable, Bitwarden's
AAGUID: the same record the browser extension writes, so every Bitwarden client
and `passkey assert` can use it), synchronizes the vault, and prints the
registration response as JSON (`id`, `rawId`, `response.clientDataJSON`,
`attestationObject`, `authenticatorData`, `publicKey`; attestation `none`). The
private key is never printed. The entry must be named: rbw never picks one. An
entry that already holds a passkey for the site is refused; `--replace`
swaps it. `--new` (instead of an entry) saves it to a new login: the site's name,
the request's user name and the origin as its address, no password. Pass the page's origin as the browser reports it, never one from
page script: rbw refuses an origin outside the relying party. The unlocked
vault counts as user verification. The site must accept ES256 and a platform
authenticator.

## Signature counter and authenticator ID

`passkeyCounter` (top level of the configuration, default `false`) decides
whether rbw may start a signature counter on a passkey stored with counter 0.
Bitwarden's own clients keep such a counter at 0, and a site cannot tell a
fixed 0 from a clone. A counter that advances in rbw only looks like a clone to
the site when another client signs in without incrementing it (Keyguard,
Bitwarden mobile). With the default, counter 0 stays 0 and every client keeps
working; set `rbw config set passkeyCounter true` (Home Manager:
`programs.rbw.settings.passkeyCounter`) only when a site insists on a counter.
Passkeys that already carry a counter advance it in either case.

`browser.passkeyAaguid` is the AAGUID the browser extension reports when it
registers a new passkey. Sites use it to label the passkey and may use it to
allow or refuse authenticators. Unset, rbw reports Bitwarden's
(`d548826e-79b4-db40-a3d8-11116f7e8349`); all zeros
(`00000000-0000-0000-0000-000000000000`) reports an anonymous authenticator.
The value must be a UUID, otherwise rbw refuses to register passkeys:

```sh
rbw config set browser.passkeyAaguid 00000000-0000-0000-0000-000000000000
```

Passkeys registered earlier keep the AAGUID they were created with.

Local item locks prevent simultaneous injections; revision checks reject
competing vault updates. Avoid concurrent logins with the same passkey across
clients: vault synchronization does not serialize assertion delivery. Existing
relying-party clone flags may need separate recovery even after fixing the
vault counter. In Authelia, a persisted clone warning remains set even when
later assertions advance the counter. A synchronized vault does not prove
that the site accepted the login; check the browser result too.
