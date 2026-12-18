# SSH agent

`rbw-agent` includes a built-in SSH agent for signing SSH authentication
challenges directly. To use it, ensure that rbw is running (in order to make
it start handling ssh agent requests), and then point your SSH client to the
SSH agent socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

With Home Manager, `programs.rbw.sshAgent.enable = true` sets it for the
session (as a default, so an `SSH_AUTH_SOCK` of yours wins).

If you're using a profile, the socket will be located at
`"XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket"`.

`ssh-add -l` lists the keys the agent offers, each with its vault item's
name as the comment.

It signs with Ed25519, RSA and ECDSA keys, and with the post-quantum ML-DSA
composites `ssh-mldsa44-ed25519` (`ssh-keygen -t mldsa44-ed25519`, OpenSSH
10.6 and later) and `ssh-mldsa87-p384`. Store such a key like any other SSH
key item, with the private and public key as OpenSSH wrote them (`rbw
template item.sshkey` shows the fields for `rbw add --json`). A key of a type
the agent cannot read is left out, with a warning in its log, and does not
keep the other keys from being offered.

A key whose item holds an SSH certificate (`rbw edit KEY --ssh-certificate
FILE`, or one [Keyguard](https://keyguard.dev) added) is offered twice, the
certificate first, as `ssh-add` does for a key with a `-cert.pub` file. A
certificate for another key is skipped. `features.sshCertificate: false`
turns this off; see [Special custom fields](special-custom-fields.md#item-data).

## Choosing which keys are served

By default the agent offers every SSH key item of the primary account. Every
key it offers is a separate authentication attempt, and `sshd` stops after
`MaxAuthTries` (6 by default) with `Too many authentication failures`, so a
vault with many keys may never get to the right one.

### Per key, in the vault

Mark keys with the [special custom field](special-custom-fields.md)
`dev.pschmitt.rbw.sshAgent.present`. It needs no config, syncs with the item
and applies on every machine:

- `true`: the agent always offers the key.
- `false`: it never offers the key, whatever the config below selects.
- no field: once any SSH key of the account says `true`, only those are
  offered; with none, the config below decides (or every key is offered).

```sh
rbw edit github --setting sshAgent.present=on      # offer it (and so only the marked keys)
rbw edit old-key --setting sshAgent.present=off    # never offer it
rbw edit github --setting sshAgent.present=default # remove the field
```

In Bitwarden's web vault, add a boolean custom field with that name. The TUI's
item settings (`O`) toggle it too. `features.sshAgentPresentField: false` in
the config makes rbw ignore the field.

### Per machine, in the config

The `sshAgent` section of the config picks the keys this machine serves,
for the keys whose `dev.pschmitt.rbw.sshAgent.present` does not decide:

```yaml
sshAgent:
  keys: ["github", "work-*", "<item id>"]  # item names, wildcards or ids
  folders: ["SSH/active"]                  # every key in these folders
  field: present-ssh-agent                 # keys whose field is true
```

* `keys`: item names, with `*` (any run of characters) and `?` (any one
  character), or item ids. Matching ignores case.
* `folders`: folder names, with the same wildcards; `SSH/*` covers every
  folder below `SSH`.
* `field` (deprecated; use `dev.pschmitt.rbw.sshAgent.present`): a custom
  field name. A key whose first field of that name is exactly `true` (a
  Bitwarden boolean field that is checked) is served; any other value, no such field or a field that fails to decrypt
  leaves the key out. It still works, and `rbw config set sshAgent.field`
  says it is deprecated.

A key is served when any of them selects it; with none set, every key is
served. The same rules apply to signing, so a key the agent doesn't list
can't be used to sign either. The config is read on every request, so a
change takes effect without restarting the agent.

Set them with `rbw config set` (a list takes a JSON array, or a single entry):

```sh
rbw config set sshAgent.keys '["github", "work-*"]'
rbw config set sshAgent.field present-ssh-agent
rbw config unset sshAgent.keys
```

With Home Manager, use `programs.rbw.settings.sshAgent.keys`, `.folders` and
`.field`.

If a host still needs a key the agent doesn't try early enough, point ssh at
it: put the key's public half in a file and set `IdentityFile` to it together
with `IdentitiesOnly yes` for that host; ssh then asks the agent for that key
only.
