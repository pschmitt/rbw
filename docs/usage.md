# Usage

Commands can generally be used directly, and will handle logging in or
unlocking as necessary. For instance, running `rbw ls` will run `rbw unlock` to
unlock the password database before generating the list of entries (but will
not attempt to log in to the server), `rbw sync` will automatically run `rbw
login` to log in to the server before downloading the password database (but
will not unlock the database), and `rbw add` will do both.

Logging into the server and unlocking the database will only be done as
necessary, so running `rbw login` when you are already logged in will do
nothing, and similarly for `rbw unlock`. If necessary, you can explicitly log
out by running `rbw purge`, and you can explicitly lock the database by running
`rbw lock` or `rbw agent stop` (`rbw stop-agent` remains as a compatibility
alias). If the agent is unresponsive, use `rbw agent stop --kill`. To start a new
agent, use `rbw agent restart`: it replaces the agent with this rbw's
`rbw-agent`, which takes over the unlocked keys in memory (same process, same
socket), so every account stays unlocked. An agent older than 2.45 (or one not
on Linux) can't hand over and is stopped instead, which locks every account;
so does `rbw agent restart --lock`. `rbw agent restart --unlock` unlocks right
away afterwards. The agent only runs a binary that root protects (the file and
all its directories are owned by root and can't be written by others, as in the
Nix store or `/usr/bin`) or one that sits in the same directory as the running
agent (so a rebuilt `target/debug/rbw-agent` works), and only on the request of
an `rbw` binary that passes the same test; anything else is refused with a
reason and the old agent keeps running. Any local user can add packages to the
Nix store, so one from there must also be the rbw of a profile: the system's or
Home Manager's, or `nix profile`'s where the system has none. A copy somewhere else (for example in
`~/Downloads`) has to be started by hand after `rbw agent stop`. With
`upgrade.autoRestart` set, the first `rbw` command after
an upgrade does this by itself (see [Configuration](configuration.md)).

On Linux and Android, interactive `rbw login` opens the terminal setup and sign-in dialog
by default when run from a terminal. Use `--ui gtk` for the compact GTK
dialog on builds with `gtk-ui`, `--tui` to select the terminal explicitly,
or `--pinentry` for the existing pinentry flow. For a new account, the
setup dialog shows the server URL, email address, master password, and an
optional authenticator code together. In the terminal, click a field or use
Tab and Shift+Tab to move between fields.
Use `https://bitwarden.com` for the US cloud, `https://bitwarden.eu` for the
EU cloud, or the base URL of your self-hosted server. Leave the authenticator
code blank if you use another two-factor method or want to enter the code
when the server asks for it.

An account that is already configured can also sign in on its first
`rbw unlock`. The first sign-in uses the selected unlock interface, including
`--ui terminal`, `--ui gtk` when available, or `--pinentry`.

`rbw status` shows the rbw version, whether the agent is running, and one
line per configured account: lock state, email, item count and last sync
time. While the agent runs, it also shows its SSH agent (whether the socket
listens and whether `SSH_AUTH_SOCK` points at it) and, with `gpgCard.enable`,
its virtual GPG cards (how many, and whether pcscd is connected to them;
`docs/gpg.md`). `rbw status --full` adds the SSH socket path, each card's
port, holder and fingerprints, the agent's lock timeout and sync interval and,
for every account, its server, unlock policy and the contents of the local
database (item count by type, folders, collections, organizations). It never
prompts, never starts the agent and never unlocks anything. `--json` prints
the full data as JSON.

With several accounts, an account can take its master password from a login
item in another account's vault (`unlock.credentials`). Unlocking the source
account then also unlocks the accounts that follow it, and so on down the
chain: the agent starts a background `rbw unlock --credentials-only` for each
one, which never prompts, does nothing if the account is already unlocked or
has no credential source, and fails quietly (the account just stays locked)
if the source can't supply the password. Accounts with `unlock.policy: never`
are skipped. The same happens when you unlock the source account from the
browser extension.

Locking is account-aware: with multiple accounts configured, `rbw lock` with
no account selected locks every account, while `rbw -a <name> lock` (or
`RBW_ACCOUNT=<name> rbw lock`) locks only that account. `rbw lock --all`
always locks every configured account, even when an account is selected.

The TUI can also lock manually with `l`, or automatically after an inactivity
timeout configured by `tui.lockTimeout` or overridden with
`--screen-lock-timeout`. Press Enter or `y` on the lock screen to re-enter the
master password; press `q` to quit.

TUI keys for items (all rebindable under `tui.keys`, see
[configuration.md](configuration.md); `?` shows the full list):

* `a` adds an item: pick its type (login, card, identity, secure note, SSH
  key, bank account, driver's license or passport), then fill the form. In a form, Tab/Shift-Tab move between fields, Ctrl-G
  generates a password with the configured policy, and Alt-Enter or Ctrl-J
  inserts a line break in the multi-line notes field (a bracketed paste works
  too). Esc or Ctrl-C on a changed form asks before discarding it; an agent
  or screen lock keeps your non-secret edits and restores the form after
  unlock (secret fields are cleared). Ctrl-O in a new item's form picks the
  organization collections to create it in (none: the personal vault).
* `c` opens a picker with every field of the item (card number, CVV, SSH
  keys, fingerprint, custom fields, notes, each URL) to copy; `o` opens a URL
  (a picker when there are several); `H` shows the password history and
  copies an old password.
* `m` moves the item to another or a new folder.
* `C` sets the collections of an organization item: a multi-select picker
  with its current collections ticked (Tab ticks or unticks the highlighted
  one, Enter saves; an item needs at least one). It sends what `rbw
  collection-assign` does.
* `P` lists the selected login's passkeys (site, user, creation date,
  counter; never key material). `d` deletes the highlighted one after an
  explicit `y`; anything else cancels. Passkeys cannot be created here.
* `W` opens the Sends view: name, type, deletion date and access count of
  every Send of the account. `a` creates a text Send (name, text, optional
  expiry in days and password, hide text), `f` a file Send (path prompt), `e`
  edits the name, text and expiry (a Send's password is left alone), `y`
  copies the link and `d` deletes after an explicit `y`. It uses the same code
  as `rbw send`.
* `d` deletes after an explicit `y` (anything else cancels). `T` cycles the
  list between hiding, showing only and including trashed items, and `R`
  restores the selected trashed item.
* Long text in the search bar, forms and prompts scrolls horizontally; forms
  taller than the terminal and the help overlay scroll vertically.
* Downloading an attachment never overwrites an existing file.

Destructive commands (`rbw remove`, `rbw attachment rm`, `rbw collection
delete`, and `rbw purge`/`rbw panic`) ask for confirmation before making changes when
stdin is a terminal; pass `-y`/`--yes` to skip the prompt. When stdin is not a
tty (scripts and pipelines), no prompt is shown and the historical no-prompt
behavior is kept.

The more destructive, unrecoverable operations -- `rbw purge-vault` and `rbw
org delete` -- go further: they always ask for confirmation (`-y`/`--yes` to
skip) *and* re-prompt for the master password to prove intent, the same way
`rbw login`/`rbw unlock` do. Pass `--stdin` to supply that password
non-interactively instead of via pinentry; `--yes --stdin` together makes
either command fully scriptable.

`rbw security` changes the master key of the current account on the server:

```sh
rbw security change-password            # prompts for current + new password
rbw security change-password --rotate-key
rbw security rotate-key                 # new account key, same password
rbw security upgrade-encryption         # switch to V2 encryption
rbw security kdf                        # show the KDF settings
rbw security kdf --kdf argon2id         # Bitwarden's argon2id defaults
rbw security kdf --iterations 800000    # tune the current algorithm
rbw security unlock enroll              # keyring, or Termux Keystore in Termux
rbw security unlock enroll --fingerprint
rbw security unlock status
rbw security unlock remove
```

`rbw security unlock` sets up native unlock: the desktop keyring (optionally
fingerprint-gated, see [desktop-unlock.md](desktop-unlock.md)) or, inside
Termux, the Android Keystore (see [termux.md](termux.md)). `--keyring` and
`--termux` override the detection. The old top-level `rbw secret-service` and
`rbw termux` commands still work.

Each asks for confirmation (`-y`/`--yes` to skip) and prompts for the
current master password via pinentry; `--stdin` reads it from stdin instead
(for `change-password`: the current password on the first line, the new one
on the second). Other sessions of the account may be logged out; rbw logs
itself back in with the new password.

`change-password` and `kdf` only re-wrap the account key, so the vault itself
is not re-encrypted. The server replaces the password hint on a password
change: `--hint` sets a new one, leaving it out clears it. A Secret Service
unlock credential is updated with the new password; Termux Keystore and
`credential_source` unlocks still hold the old one and need updating by hand.

`rotate-key` (or `change-password --rotate-key`) replaces the account key and
re-encrypts everything in the personal vault that used it -- items, folders,
attachment and send keys and the account's private key -- in one request
the server rejects unless it covers the whole vault. Organization items are
not affected. It is refused while emergency access is granted, while the
account is enrolled in an organization's account recovery, and for items
whose attachments have no key of their own. It has been tested against
Vaultwarden; bitwarden.com may require additional data for accounts that use
trusted devices or passkey login.

`upgrade-encryption` switches your own account, with its whole personal
vault, to Bitwarden's V2 encryption: a new account key (XAES-256-GCM), a
signing key (ML-DSA-44) that vouches for the account's public key and
settings, and items encrypted as a whole instead of field by field, so the
server can no longer tell which fields an item has or swap them. The master
password stays the same, and sessions of clients that support V2 stay logged
in and unlocked. Things to know before using it:

- It can't be undone, and clients without V2 support (Bitwarden's before
  2026.10, rbw before 2.58) can't use the account afterwards. Update them
  first, and make a backup (`rbw backup` or `rbw export`).
- The server has to support it (Vaultwarden 1.38 or newer).
- It is refused in the same cases as `rotate-key`.
- Organization items stay as they are.

rbw also works with accounts that another client created with, or upgraded
to, V2 encryption; there is nothing to configure. Accounts with a
post-quantum (ML-KEM) key pair work too, except for their organizations'
items.

`rbw purge` also removes the active account's configured Termux Keystore key
and encrypted unlock bundle. Use `rbw security unlock remove` when you want to remove
only that native unlock. Both destructive paths are irreversible for the key
and bundle.

`rbw remove` moves an entry to the trash rather than deleting it outright;
pass `--force` for an actual permanent delete (this also catches an
already-trashed entry with no live match, letting `--force` double as a
trash-purge for a single item). `rbw restore` undoes a trash move. Deleted
and archived entries (see below) are hidden from `list`/`search` by default;
pass `--trashed`/`--include-trashed` or `--archived`/`--include-archived` (or
set `hide.trashed`/`hide.archived` to `false` in the config) to show them.

`rbw help` can be used to get more information about the available
functionality.

Run `rbw get <name>` to get your passwords. If you also want to get the username
or the note associated, you can use the flag `--full`. You can also use the flag
`--field={field}` to get whatever default or custom field you want. The `--raw`
flag (or `--json`) will show the output as JSON. On a terminal, JSON output is
colorized automatically; when piped, plain JSON is emitted. In addition to
matching against the name, you can pass a UUID as the name to search for the
entry with that id, or a URL to search for an entry with a matching website
entry.

Every entry-lookup command (`get`, `show`, `code`, `edit`, `set`, `rm`,
`archive`, `unarchive`, `restore`, `history`, `list`, `search`, and
`attachment list`/`get`/`rm`) also accepts `--collection <name-or-id>` and
`--org <name-or-id>` to narrow matches to entries in a specific collection or
organization -- handy when the same entry name exists in more than one place.
Combine both to disambiguate a collection name that exists in more than one
org. With `--all` (searching across multiple accounts), an account that
doesn't have a matching collection/org just contributes nothing rather than
failing the whole lookup.

When a lookup matches several entries, these commands fail with the list of
candidates. Pass `--fzf` to pick one with [fzf](https://github.com/junegunn/fzf)
instead: the matches are listed by name, user and folder, with a colored
`rbw show --mask` preview of the highlighted entry (secret values shown as
dots).

```sh
rbw get --fzf github
rbw code --fzf aws
```

rbw starts fzf with `--select-1` and a header. Extra options come from
`RBW_FZF_OPTS`, or the `fzf.options` config setting when that variable is
unset; they are applied after rbw's defaults and your own
`FZF_DEFAULT_OPTS`, so they can override both. `rbw config set fzf.enabled
true` uses the picker without `--fzf`, but only when rbw runs on a terminal,
so scripts still get the error. The preview runs
`CLICOLOR_FORCE=1 rbw show --mask <id>`: `--mask` is the global
[`--redact`](#hiding-secrets) flag, which prints `••••••••` in place of every
secret value. `CLICOLOR_FORCE` forces colors in any rbw
command whose output isn't a terminal, and `NO_COLOR` still disables them.

`rbw search --url URL [TERM]` answers what the browser extension offers for a
page: the logins saved for `URL` by rbw's URI matching (`defaultUriMatch`, the
entries' match types, never an HTTPS login for an HTTP page), or with a term
every login whose name, user, folder or URIs contain each word, those for the
page first. It decrypts in one batch, never looks at notes, custom fields or
secrets, and `--json` prints metadata only (`id`, `name`, `user`, `folder`,
`uris`, `site`, `has_password`, `has_totp`), so a program can show it in a
search box (browser-daemon's live view does).

`rbw list` also accepts an optional search term (`rbw list google`) to show only
matching entries, and `rbw list --with-attachments` restricts the results to
items that have attachments. Interactive table-style output uses uppercase
headers, smart coloring, and default `UID`, `NAME`, `USER`, and
`ATTACHMENTS` columns. `--fields` picks the columns instead, as a comma-separated
list of `id`, `name`, `user`, `password`, `folder`, `type`, `collections`,
`modified`, `account` and `attachments`; with it, exactly those columns are
printed (`rbw list --fields name` is one name per line), while without it the
`account` column (several accounts) and the `attachments` column (any entry has
attachments) are added on their own. To inspect attachments directly, run
`rbw attachment list <entry>` (or `rbw attachment list <entry> --json`). To
download one, run
`rbw attachment get <entry> --attachment <attachment-id-or-filename>`, and to
delete one, `rbw attachment rm <entry> --attachment <attachment-id-or-filename>`
(aliases: `remove`, `delete`). When an entry has exactly one attachment,
`--attachment` can be omitted. If you omit or mistype the attachment name,
`rbw` will print the available attachments. Use
`rbw attachment get <entry> --attachment <attachment-id-or-filename> --output -`
to write the attachment to stdout instead of a file. Using the entry UUID is
the most precise option and avoids shell quoting issues for names with spaces.

Search terms support field scopes such as `u:alice`, `uri:github`, `n:git`,
`f:work`, `org:acme`, and `col:production`; the same syntax works in the TUI
and in `rbw list <term>`.

For commands that support formatted output, use `-o name`, `-o json`, or
`-o yaml`. `-o json` is equivalent to `--json`, and `-o yaml` emits YAML.

`rbw create --generate` (`-g`) generates the password instead of prompting
for one, using the same flags as `rbw gen`; any of those flags implies
`--generate`. The flags follow Bitwarden's generator:

* password: `--length`/`-l`, `--uppercase`/`--no-uppercase`,
  `--lowercase`/`--no-lowercase`, `--numbers`/`--no-numbers`,
  `--special`/`--no-special`, `--min-numbers N`, `--min-special N` and
  `--avoid-ambiguous` (leaves out `I l 1 O 0`);
* passphrase: `--diceware`, `--words N` (or `-l`),
  `--separator SEP` (default a space), `--capitalize` and
  `--include-number`;
* the original shortcuts `--no-symbols`, `--only-numbers` and
  `--nonconfusables`.

Omitted flags fall back to the `passwordGen` config policy, then to a
20-character password from all four character sets (a 6-word passphrase).
The minimums are guaranteed, not retried; impossible settings (every set
off, minimums above the length) fail with an explanation.
`--generate` is mutually exclusive with piping a fully-formed entry into
`rbw create` via stdin.

`rbw create --secure-note NAME` creates a secure note instead of a login:
the editor opens with an empty `notes` field and a `secure_note` data type.
Piped stdin is stored verbatim as the note (`echo foo | rbw create
--secure-note NAME`) rather than parsed as a YAML/JSON entry. It conflicts
with the `USER` argument, `--uri`, and password generation.

## Hiding secrets

`--redact` (aliases `--mask` and `--no-secrets`; also `RBW_REDACT=1`, or `rbw
config set redact true` / `programs.rbw.settings.redact`) keeps secret
material off the screen, for a shared terminal, a recording or an AI agent
driving rbw:

* `get`, `show`, `history`, `list`, `search` (and their `--from-file`
  forms), the `set` confirmation diff and the TUI show `••••••••` in place of
  passwords, TOTP seeds, card numbers and security codes, SSH private keys,
  passkey keys, hidden custom fields, the identity SSN, license and passport
  numbers, a bank account's numbers and PIN, the numbers of a driver's license
  or passport, previous passwords and notes (notes often hold secrets too).
  Structured output (`--json`, `--yaml`) is masked the same way.
* `get` without `--field`, or with a secret field (`password`, `totp`,
  `notes`, ...), refuses; `get --field username` still works, as does
  `--list-fields`.
* `code`, `inject`, `run`, `copy`, `export`, `edit`, `secret-service`,
  `passkey assert|inject`, `attachment get`, `send view`, `generate NAME`,
  `add --generate` and `--insecure` refuse, since their job is to hand out
  a secret.
* In the TUI, reveal, copying the password or TOTP code, editing (form and
  `$EDITOR`) and attachment downloads are disabled.

The browser extension's host is not covered yet.

## Archiving and trash

Entries can be archived (hidden from `list`/`search` without deleting them)
independently of the trash:

* `rbw archive <entry>`: archive an entry. Pass `--bulk` to treat every
  needle as matching every entry it finds and archive all of them at once
  (asks for confirmation unless `-y`/`--yes`).
* `rbw unarchive <entry>`: undo it (same `--bulk`/`-y` support).

Archived entries are hidden by default, same as trashed ones -- see
`--archived`/`--include-archived` and `hide.archived` above.

## Moving and copying between accounts

* `rbw move <entry> --to ACCOUNT` (alias `mv`): recreate an entry in another
  configured account, attachments included (`--no-attachments` skips them),
  then dispose of the original. `--trash` (the default) moves it to its
  account's trash, where `rbw restore` can bring it back; `--delete` deletes
  it permanently; `--keep` leaves it alone. The source is the account the
  entry is found in (`--account`, or every account `rbw get` would search).
  Nothing is trashed or deleted unless the copy was verifiably created: an
  entry with the same name and username already in the destination stops
  the move. Both accounts are unlocked as needed; `-y` skips the
  confirmation.
* `rbw move <entry> --to-collection COLLECTION`: move an entry into one or
  more collections of its own account instead (repeat the flag), the same as
  `rbw collection assign`. A personal entry moves into the collections'
  organization, re-encrypted for it, and keeps its id, history, passkeys
  and attachments.
* `rbw copy <entry> --to ACCOUNT` (alias `cp`): the same as `move --keep`.

`rbw add --collection COLLECTION` (repeat it for several; `rbw generate NAME
--collection COLLECTION` takes it too) creates a new entry
straight in an organization's collections instead of the personal vault,
encrypted with the organization's key; `--org` narrows the collection names
to one organization. The browser extension's editor and the TUI's new-item
form (Ctrl-O) offer the same choice.

## Entries that share a password

Some logins are one account under two names: the same password, but another
username on another site (an SSO portal that wants `jdoe` where the identity
provider wants `jdoe@example.com`). Keep them as two entries, so every client
fills the right username, and let the second one follow the first one's
password:

```sh
rbw follows set 'SSO portal' --leader 'Example (work)'
rbw follows              # every follower, and whether it's in sync
rbw follows sync         # copy the leader's password to drifted followers
rbw follows unset 'SSO portal'
```

`follows set` gives the follower the leader's password right away (its old
one goes to its history). From then on, whenever rbw changes the leader's
password (`rbw set`, `rbw edit`, the TUI, the browser extension), it copies
the new one into every follower, and on to theirs. A password changed in
another client (the web vault, a phone app) is not copied: `rbw follows`,
`rbw audit`, `rbw show`, the TUI and the extension's item view and vault
health page say which followers are out of sync, and `rbw follows sync` (or
the extension's *Sync passwords*) fixes them. Followers don't count as reused
passwords in `rbw audit` or the vault health page.

A password is never copied to where more people can see it. An entry in your
personal vault can follow any login, but one in an organization can only
follow an entry of the same organization that is in all of its collections.
`follows set` refuses anything else. A relation that exists anyway (anyone who
can edit a shared entry can add the field, and entries get moved) is not
followed: `rbw follows` lists it as *refused*, and `rbw audit` reports it.

If you do want it, `rbw follows set --allow-wider` allows it for that one
follower: everyone who can see the follower then gets the leader's password,
also after the follower moves to other collections. The permission is a field
of the leader, `dev.pschmitt.rbw.follower.N = <follower id>`, so nobody can
grant it by editing the shared entry. `rbw follows unset` removes it.

If a follower can't be updated, the others still are, and the command fails
and names the ones that weren't. Entries that follow each other in a circle
are listed as a *loop* and left out of `rbw follows sync`, as nothing tells
which password is the current one.

The relation is stored in the follower as a plain text custom field,
`dev.pschmitt.rbw.follows = <leader id>`, so it survives every Bitwarden
client. `follows set` also links the two entries: a
`dev.pschmitt.rbw.link.N` field, and a `keyguard.link.N` field with
`keyguard://cipher/<leader id>`, which is how [Keyguard](https://keyguard.dev)
stores its "Linked items", so Keyguard shows them as linked (and "Referenced
by" on the leader). rbw still reads the old `rbw.follows` name and Keyguard's
links on their own; its own fields win when both are there. `rbw show`, the
TUI and the extension list an entry's linked items and the entries linking
to it, in place of the raw fields. All fields rbw uses are listed in
[Special custom fields](special-custom-fields.md).

In the TUI, `F` picks the login whose password the selected one follows, or
stops following. In the extension, an item's *Related items* section has the
same controls.

## Tags, certificates, GPG keys and environments

Bitwarden has no place for some things, so rbw keeps them in custom fields
of the item, under names of its own, and reads [Keyguard](https://keyguard.dev)'s
fields for the same things too. The fields and their format are in
[Special custom fields](special-custom-fields.md#item-data). `rbw show`, the
TUI and the browser extension show the data in sections of their own.

Set them with flags of `rbw edit`, which save without opening an editor:

```sh
rbw edit github --tag work --tag dev         # replaces the tags
rbw edit github --no-tags
rbw edit github --icon World
rbw edit 'deploy key' --ssh-certificate ~/.ssh/id_ed25519-cert.pub
rbw edit 'deploy key' --ssh-bookmark prod=ssh://deploy@prod.example.org
rbw edit 'signing key' --gpg-private-key key.asc --gpg-passphrase passphrase.txt
```

A certificate or key file of `-` is read from stdin. The certificate and
bookmarks go on an SSH key, the GPG key on a secure note.
`--gpg-private-key` takes an ASCII-armored or a binary key (as `gpg
--export-secret-keys` writes it), stores it armored and fills in the public
key and the fingerprint (`--gpg-public-key` and `--gpg-fingerprint` set them
yourself). `--gpg-passphrase` reads the key's passphrase from a file, without
its trailing newline; an empty file removes it. With the key in the vault,
rbw-agent offers it to gpg as a [virtual smartcard](gpg.md).

### Environments

A secure note can hold an environment: named variables, each with a value
of its own or read from another item (its password, or one of its custom
fields) whenever it is used:

```sh
rbw edit 'api env' --env API_URL=https://api.example.org
printf %s "$token" | rbw edit 'api env' --env API_TOKEN=-   # value from stdin
rbw edit 'api env' --env-ref DB_PASSWORD=<item id>          # that item's password
rbw edit 'api env' --env-ref DB_USER=<item id>#username     # its custom field "username"
rbw edit 'api env' --env-remove API_URL

eval "$(rbw env 'api env')"                 # export the variables into this shell
rbw env 'api env' --format dotenv > .env
rbw env 'api env' -- ./deploy.sh            # run a command with them set
```

`rbw get --field id ITEM` prints an item's id for `--env-ref`. An
environment Keyguard made is used the same way; rbw refuses to change one
that has variables of a kind it does not know.

## Using the official Bitwarden server

*Note to users of the official Bitwarden server (at bitwarden.com)*: The
official server has a tendency to detect command line traffic as bot traffic
(see [this issue](https://github.com/bitwarden/cli/issues/383) for details). In
order to use `rbw` with the official Bitwarden server, you will need to first
run `rbw register` to register each device using `rbw` with the Bitwarden
server. This will prompt you for your personal API key which you can find using
the instructions [here](https://bitwarden.com/help/article/personal-api-key/).
Pass `--stdin` to supply the client ID and client secret non-interactively
instead (one per line, client ID first) -- useful for a scripted first-run
registration on a freshly provisioned host:

```sh
printf '%s\n%s\n' "$API_CLIENT_ID" "$API_CLIENT_SECRET" | rbw register --stdin
```

## 2FA support

`rbw` supports the following 2FA mechanisms :

* Email
* Authenticator App
* Yubico OTP security key (https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)
* WebAuthn / Passkey (FIDO2 security key; requires building with
  `--features fido2`, which needs libudev on Linux)

Duo security is an unsupported 2FA mechanism.

If you use only unsupported 2FA mechanism, you need to add a supported 2FA
mechanism on your bitwarden account to use rbw. It allows you to use rbw
with a supported mechanism, and use other clients with you preferred
2FA mechanism.

## Folders

* `rbw folder list [--json|--yaml|-o name]`: the folders with their IDs and
  the number of items in each.
* `rbw folder create NAME`: prints the new folder's ID.
* `rbw folder rename OLD NEW`: `OLD` is a name or an ID.
* `rbw folder delete NAME [-y]`: the items in the folder are not deleted;
  Bitwarden moves them to "No folder". Asks first unless `-y`.

Folder names are encrypted with the account key, so they are decrypted
and encrypted by rbw; the server sees only ciphertext. A name is unique
within an account: `create` and `rename` refuse a duplicate. The commands act
on the account chosen with `--account`.

## Item templates

`rbw template TYPE` prints the skeleton of an item in rbw's own editable
format, the one `rbw add --json` and `rbw edit --json` (or `--yaml`) take. It
is not the Bitwarden CLI's format: keys are snake_case, the folder is given by
name and the item type is `data.type`. `TYPE` is `item` (a login),
`item.login`, `item.card`, `item.identity`, `item.securenote`, `item.sshkey`,
`item.bankaccount`, `item.driverslicense`, `item.passport`,
`item.field`, `item.uri` or `folder`; `--yaml` prints YAML.

```sh
rbw template item.login | jq '.name = "example"' | rbw add --json
```

## Bank accounts, driver's licenses and passports

These newer Bitwarden item types work like the others. Create one from its
template (or in the TUI or the browser extension), and read a field by the
name the template has for it:

```sh
rbw template item.bankaccount |
  jq '.name = "Savings" | .data.iban = "DE00 ..."' | rbw add --json
rbw get Savings                       # the IBAN, else the account number
rbw get --field swift_code Savings
```

`rbw get` prints the license or passport number of the other two. Dates are
written `YYYY-MM-DD`, as the Bitwarden apps do. The server has to know these
types (Vaultwarden 1.38 does), and Bitwarden's own apps may not show them yet.

## Opening a Send

`rbw send receive URL` opens a Send somebody shared with you. It needs no
account, login or unlocked vault: the Send is fetched anonymously from the
server in the URL and decrypted with the key after the `#`, which never leaves
your machine. Text is printed; a file is saved under its own name in the
current directory (it will not overwrite an existing file without `--force`),
or to `--output FILE` (`-` for standard output). A password-protected Send
takes `--password-file FILE` or `$RBW_SEND_PASSWORD` (`--password` also works
but shows in the process list). `--json` prints a description instead.
`--redact` refuses the command.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | any other error |
| 2 | a server write succeeded but the follow-up failed (see below) |
| 3 | not found: no entry, folder, Send, ... matched |
| 4 | the vault is locked, or unlocking failed or was cancelled |
| 5 | ambiguous: several entries matched where one was needed |
| 6 | network or server error |

`rbw run` and `rbw inject` exit with their child's status. Code 2 takes
precedence: a committed write is never reported as a plain failure. The agent
reports its errors as text, so codes 4 and 6 for errors that happen inside the
agent come from recognising its messages; treat 1 as "something else" and
do not rely on a 1 staying a 1.

## Cipher write failures and editor recovery

Full cipher edits preserve the item's master-password reprompt policy,
favorite flag, archive timestamp, item key, and server revision. CLI `edit`
and `set` synchronize before resolving selectors; revision checks still reject
changes made while an editor or confirmation prompt is open.

For `create`, `generate`, `edit`, `set`, and passkey counter writes, a failure
exits with status 2 when a server write has succeeded but local follow-up work
failed. Run `rbw sync` and inspect the affected entries
before retrying. Bulk updates can also return 2 after partial success; do not
repeat the entire batch blindly. Other failures return status 1, or one of the
more specific codes under "Exit codes".

When an interactive `create` or `edit` fails before a confirmed write, rbw
keeps the entered plaintext in its profile's data directory under
`unsaved-edits` and reports the path. The directory has mode 0700 and files
have mode 0600. Delete the recovery file after recovering the edit. Piped input
is never saved as a recovery file, and confirmed writes do not leave one.
