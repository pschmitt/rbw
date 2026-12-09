# SSH agent

`rbw-agent` includes a built-in SSH agent for signing SSH authentication
challenges directly. To use it, ensure that rbw is running (in order to make
it start handling ssh agent requests), and then point your SSH client to the
SSH agent socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

If you're using a profile, the socket will be located at
`"XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket"`.

`ssh-add -l` lists the keys the agent offers, each with its vault item's
name as the comment.

## Choosing which keys are served

By default the agent offers every SSH key item of the primary account. Every
key it offers is a separate authentication attempt, and `sshd` stops after
`MaxAuthTries` (6 by default) with `Too many authentication failures`, so a
vault with many keys may never get to the right one. The `sshAgent` section of
the config picks the keys this machine serves:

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
* `field`: a custom field name. A key whose first field of that name is
  explicitly true (`true`, `yes`, `1` or `on`; a Bitwarden boolean field
  that is checked) is served; any other value, no such field or a field
  that fails to decrypt leaves the key out. This lets you toggle keys from
  the web vault, for every machine that sets the same `field`.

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
