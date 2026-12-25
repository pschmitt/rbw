# Special custom fields

Some things rbw knows about an item are kept on the item itself, as custom
fields with special names. That way they sync with the item, survive every
Bitwarden client, and can be set wherever a custom field can be set.

rbw honours four kinds:

- [**Settings**](#settings) for one item, such as "no master password for
  this item's passkeys".
- [**Relations**](#relations) between items: links, and a password that
  follows another item's.
- [**Item data**](#item-data) Bitwarden has no place for: tags, an icon, an
  SSH key's certificate and bookmarks, the PRF secrets of passkeys, a GPG
  key, an environment.
- [**Keyguard's fields**](#keyguards-fields), so items edited in
  [Keyguard](https://keyguard.dev) keep working.

Each of them can be switched off in the config, see
[Switching them off](#switching-them-off).

## Naming

rbw's own fields are named `dev.pschmitt.rbw.<area>.<name>`, with the name
in camelCase like rbw's configuration keys (`passkey.skipPassword`). rbw
leaves any other name under `dev.pschmitt.rbw.` alone, so an older rbw keeps
what a newer one wrote.

## Settings

A setting is on when the field's value is exactly `true` (a checked boolean
field, or a text or hidden field holding `true`). Nothing else counts: `True`,
`yes`, `1` or `on` mean off. A tri-state setting also has an explicit `false`,
which means something else than no field; any other value counts as no
field.

| Field | Switch | What it does |
| --- | --- | --- |
| `dev.pschmitt.rbw.sshAgent.present` (tri-state) | `features.sshAgentPresentField` | On an SSH key: `true` makes rbw's SSH agent always offer it, `false` never. Without the field, once any key of the account says `true`, only those are offered; else `sshAgent` in the config decides. See [SSH agent](ssh-agent.md#choosing-which-keys-are-served). |
| `dev.pschmitt.rbw.passkey.skipPassword` | `features.passkeySkipPasswordField` | Use the item's passkeys, and create new ones in it, without the master password, also when the site requires user verification. Covers the browser extension and `rbw passkey remote`. It is `browser.passkeyAssumeVerified` and `passkeyRemoteSkipPassword` for this item alone. See [Passkeys](passkeys.md#per-item-settings). |

## Relations

A relation points at another item. Its value is the item's id, or
`keyguard://cipher/<id>` like Keyguard's links, and it must be a text field.
`rbw show`, the TUI and the extension show relations as the items they point
at, not as raw fields.

| Field | Switch | What it does |
| --- | --- | --- |
| `dev.pschmitt.rbw.follows` | `features.follows` | This login's password follows that item's: rbw copies the leader's new password into it whenever rbw changes it. Set it with `rbw follows set`, `F` in the TUI or the extension's *Related items*. See [Entries that share a password](usage.md#entries-that-share-a-password). |
| `dev.pschmitt.rbw.follower.N` | `features.follows` | On the leader, numbered from 1: that item may follow this one although more people can see it. Set it with `rbw follows set --allow-wider`. |
| `dev.pschmitt.rbw.link.N` | `features.links` | Linked items, numbered from 1. `rbw follows set` adds one to the leader. |

rbw also reads the name it used before. When an item has both, the new name
takes precedence:

| Old field | Read as | Notes |
| --- | --- | --- |
| `rbw.follows` | `dev.pschmitt.rbw.follows` | rbw replaces it with the new name the next time it changes what the item follows. |

## Item data

Data that Bitwarden has no field for. Each kind has rbw's own field and
Keyguard's (see [Keyguard's fields](#keyguards-fields)); rbw reads its own
first and Keyguard's when the item has none of its own. Each kind is read
only on the item types listed, so a field of the same name on another item
stays an ordinary field.

| Field | On | Switch | What it holds |
| --- | --- | --- | --- |
| `dev.pschmitt.rbw.tag` (text, one per tag) | any item | `features.tags` | A tag. |
| `dev.pschmitt.rbw.icon` (text) | any item | `features.icon` | The item's icon, by its KeePass icon name (`World`, `NetworkServer`, ...). |
| `dev.pschmitt.rbw.ssh.certificate` (text) | SSH key | `features.sshCertificate` | The key's OpenSSH certificate (`ssh-ed25519-cert-v01@openssh.com AAAA...`). |
| `dev.pschmitt.rbw.ssh.bookmark.<label>` (text) | SSH key | `features.sshBookmarks` | A host to use the key with, as an `ssh://` URL. |
| `dev.pschmitt.rbw.passkey.prf` (hidden) | login | `features.passkeyPrf` | The PRF secrets of the item's passkeys, as JSON (below). |
| `dev.pschmitt.rbw.gpg.privateKey` (hidden), `.publicKey` (text), `.fingerprint` (text) | secure note | `features.gpgKey` | A GPG key, ASCII-armored; rbw-agent offers it as a [virtual smartcard](gpg.md). |
| `dev.pschmitt.rbw.gpg.passphrase` (hidden) | secure note | `features.gpgKey` | The passphrase of that key, if it has one: the virtual card unlocks it with this. Keyguard has no such field (its agent only takes keys without a passphrase), so rbw never writes one for it. |
| `dev.pschmitt.rbw.environment` (hidden, always split) | secure note | `features.environment` | An environment: named variables, as JSON (below). |

`rbw show`, the TUI and the browser extension show this data in sections of
their own (*Tags*, *SSH*, *GPG key*, *Environment*) instead of listing the
fields. The PRF secrets are never shown; the item only says it has some.

### Long values

Bitwarden refuses a field value that encrypts to more than 5,000
characters. A longer value (a GPG key, a large environment) is split the way
Keyguard does it: `<name>.v1.part.1`, `<name>.v1.part.2`, ... of at most
3,500 bytes each, plus `<name>.v1.sha256` with the SHA-256 (lowercase hex)
of the whole value. All of them have the field type of the value. An
environment is always split, even when it is short. A group that does not
add up (a part missing, a wrong hash) is not data: rbw leaves its fields
as ordinary custom fields.

### Formats

The PRF secrets, one entry per passkey (`credentialId` as in the passkey,
the secrets base64url without padding):

```json
{"version":1,"credentials":[{"credentialId":"...","prfSecret":"...","prfSecretWithoutUv":"..."}]}
```

An environment; a variable's `source` is `{"kind":"literal","value":"..."}`,
`{"kind":"unset"}`, or `{"kind":"cipherField","cipherId":"<item id>","field":"password"}`
(or `"field":"custom","name":"<field name>"`) for a value read from another
item of the same account:

```json
{"version":1,"variables":[{"name":"API_TOKEN","source":{"kind":"literal","value":"..."}}]}
```

rbw keeps a variable of a kind it does not know as it is.

## References

Some of rbw's fields can take their value from another field instead of
holding it: a text field named `<field>.ref` gives the value of `<field>`.
For example, a GPG key whose passphrase already lives in a custom field
`passphrase` of the same note:

| Field | Value |
| --- | --- |
| `dev.pschmitt.rbw.gpg.passphrase.ref` (text) | `#passphrase` |

A reference is written the way an environment's references are:

| Reference | Reads |
| --- | --- |
| `#FIELD` | The custom field `FIELD` of the same item. |
| `ITEM_ID#FIELD` | The custom field `FIELD` of another item. |
| `ITEM_ID` | The password of another item. |

- **Fields that take one:** `dev.pschmitt.rbw.icon`, `.ssh.certificate`,
  `.gpg.privateKey`, `.gpg.publicKey`, `.gpg.fingerprint` and
  `.gpg.passphrase`. Not Keyguard's fields, which Keyguard writes itself.
- **A value of its own wins:** when the item also has `<field>` itself, rbw
  uses that and reports the reference as unused.
- **One step only:** the field a reference names is read as it is, so a
  reference to another `.ref` field does not follow that one too.
- **Other items** are read where rbw uses the value: rbw-agent follows them
  for the [GPG card](gpg.md) and the SSH agent's certificates. `rbw show`,
  the TUI and the extension show such a reference, not the value.
- **Errors:** a field that is missing or there twice, or an item that is
  gone, gives no value. `rbw show`, the TUI and the extension show why, next
  to the reference.
- **Writing:** a value rbw writes for the field (`rbw edit --gpg-passphrase`
  and the like) replaces the reference, unless it is the value the reference
  already gives.
- **Switch:** `features.fieldRefs`; off, `.ref` fields are plain custom
  fields again.

## Keyguard's fields

[Keyguard](https://keyguard.dev) keeps data that Bitwarden has no field for
in custom fields of its own. rbw honours these, each with its own switch in
`features.keyguardCompat`, and where rbw has its own field for the same
thing, rbw's takes precedence when an item has both:

| Field | Switch | What rbw does with it |
| --- | --- | --- |
| `keyguard.link.N` = `keyguard://cipher/<id>` | `features.keyguardCompat.links` (and `features.links`) | Keyguard's "Linked items". Read as `dev.pschmitt.rbw.link.N`, but only when the item has none of those. rbw writes them next to its own links, so Keyguard shows the items as linked, and "Referenced by" on the other one. |
| `Tag` (text, one per tag) | `features.keyguardCompat.tags` | Tags, read as `dev.pschmitt.rbw.tag`. |
| `Custom Icon Name` (text) | `features.keyguardCompat.icon` | The icon, read as `dev.pschmitt.rbw.icon`. Keyguard renames a field of yours with that name to `Custom Icon Name #1`, ... |
| `keyguard.ssh.certificate` (text) | `features.keyguardCompat.sshCertificate` | On an SSH key: its certificate, read as `dev.pschmitt.rbw.ssh.certificate`. |
| any text field with an `ssh://` value, named by its label | `features.keyguardCompat.sshBookmarks` | On an SSH key: a bookmark, read as `dev.pschmitt.rbw.ssh.bookmark.<label>`. |
| `keyguard.passkeys` (hidden) | `features.keyguardCompat.passkeyPrf` | On a login: the PRF secrets, read as `dev.pschmitt.rbw.passkey.prf`. |
| `keyguard.gpg.private_key.armored` (hidden), `keyguard.gpg.public_key.armored` (text), `keyguard.gpg.fingerprint` (text) | `features.keyguardCompat.gpgKey` | On a secure note: a GPG key, read as `dev.pschmitt.rbw.gpg.*`. Keyguard then shows the note as a GPG key. |
| `keyguard.environment` (hidden, always split) | `features.keyguardCompat.environment` | On a secure note: an environment, read as `dev.pschmitt.rbw.environment`. Keyguard then shows the note as an environment. |

Every Keyguard switch also needs rbw's switch of the same kind in
`features`. When an item has both names, rbw's wins, and the UIs show
neither set of fields. When rbw writes a kind, it writes its own field, and
Keyguard's too if the item already has Keyguard's, so Keyguard keeps
seeing the change.

## Setting a field

- **Browser extension:** settings are switches in the item's *Advanced*
  section of the editor, relations are in its *Related items* section,
  [references](#references) in its *References* section.
  Neither shows up in the list of custom fields.
- **TUI:** `O` on an item opens its settings, with a checkbox each; space
  toggles (a tri-state setting cycles on, off, default). Below them, one row
  for each field of the item that can take a [reference](#references):
  space edits it, an empty reference removes it.
- **Command line:** `rbw edit --setting` takes the short name, without the
  `dev.pschmitt.rbw.` prefix, and `on`, `off` or `default` (which removes the
  field; `off` does too for a setting that is only on or off). It saves
  without an editor, can be repeated, and completes in bash, zsh and fish:

  ```shell
  rbw edit Kanidm --setting passkey.skipPassword=on
  rbw edit github --setting sshAgent.present=on
  rbw follows set 'SSO portal' --leader 'Example (work)'
  ```

  `rbw show` lists an item's settings in a section of their own.

  Item data has flags of its own on `rbw edit` (`--tag`, `--icon`,
  `--ssh-certificate`, `--ssh-bookmark`, `--gpg-*`, `--env*`), see
  [Usage](usage.md#tags-certificates-gpg-keys-and-environments).
  `--ref FIELD=REFERENCE` sets a [reference](#references) (`FIELD=` removes
  it):

  ```shell
  rbw edit 'GPG key' --ref gpg.passphrase='#passphrase'
  ```

- **Bitwarden's web vault or another client:** add a custom field with that
  name (a boolean field for a setting, a text field for a relation).

To remove a setting, delete the field or set it to `false`.

## Switching them off

rbw honours each field only while its switch in the `features` block of the
config is on, which it is by default. A switched-off field is an ordinary
custom field again: rbw neither acts on it nor writes it, the UIs list it
with the other custom fields, and the extension's editor drops its switch.
With `features.follows` off, `rbw follows set` refuses and passwords are no
longer copied to followers.

`features.keyguardCompat.enabled` switches off all of Keyguard's fields at
once; each other key in that group switches off one of them. Every field rbw
honours in the future gets a switch: rbw's own in `features`, Keyguard's in
`features.keyguardCompat`.

The keys, `rbw config` commands and the Home Manager form are in
[Configuration](configuration.md#features).
