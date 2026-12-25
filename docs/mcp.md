# MCP server

`rbw mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io)
server on stdin and stdout, so an AI agent (Claude Code, Codex, ...) can work
with the vault without a shell. It uses the same agent, accounts and
configuration as the CLI.

```sh
claude mcp add rbw -- rbw mcp
```

With Home Manager, `programs.rbw.mcp.enable = true;` registers it
as `programs.mcp.servers.rbw` (see [Nix](nix.md)).

## Policy-only remote API mode

To let an MCP client read fields through an rbw-managed remote API, start a
separate policy-only server with its HTTPS endpoint and mTLS files:

```sh
rbw mcp --policy-only \
  --remote-api-url https://vault.example:24871 \
  --remote-api-ca /path/to/ca.pem \
  --remote-api-client-cert /path/to/client.pem \
  --remote-api-client-key /path/to/client-key.pem
```

This mode exposes only `read_granted_field`, which takes an `item_id` and a
field token such as `password`, `totp`, `uri/0`, or
`custom/Recovery code`. The server checks the client certificate and the
item/field grant on every request. This MCP process does not expose local vault
tools or a local-command fallback. Give it the CA certificate and client
keypair exported by `rbw api client create`; keep the private key protected on
the MCP host.

Sensitive fields are masked unless the call passes `reveal: true` and this
process starts with `--allow-secrets`. The API grant still limits which fields
the client can read. This is a distinct mode from the local `rbw mcp` server.

## Tools

| Tool | Does |
|---|---|
| `status` | Accounts: logged in, unlocked, server, counts, last sync |
| `list`, `search` | Entry summaries (id, name, type, user, folder, URIs); `search` also finds the logins for a page `url` |
| `get` | One entry as JSON, or one `field` |
| `history`, `history_restore` | Password history, and making an old password current again |
| `create` | A login, secure note, card, identity, SSH key, bank account, driver's license or passport; `generate` makes its password |
| `update` | `rbw set`: name, username, password, notes (or `notes_file`), URIs, TOTP, custom fields (set, `remove_fields`, `field_types`), attachments, `if_revision` |
| `edit` | A JSON merge patch against the `rbw edit --json` form (`rbw edit --patch`), for any field of any type; the patch is `patch` or a JSON file `patch_file` |
| `delete`, `restore` | To the trash and back; `permanent` deletes for good |
| `archive`, `unarchive` | |
| `move` | To another configured account (or a copy) |
| `attachment_list`, `attachment_upload`, `attachment_download`, `attachment_delete` | |
| `collections`, `collection_assign` | Organization collections |
| `folders`, `folder_create`, `folder_rename`, `folder_delete` | Folders (delete moves the items to "No folder") |
| `secret_to_file` | Write one secret (or the current TOTP code) to a 0600 file |
| `generate` | A password, written to a file |
| `audit` | Weak, reused and breached passwords |
| `sync`, `unlock`, `lock` | |
| `rbw` | Any other rbw command line, redacted (sends, orgs, config, export-info, ...) |

Entries are matched like `rbw get`: `entry` is a name, URI or UUID (or a list of
terms), narrowed by `user`, `folder`, `collection`, `org`, `exact`. Every tool
takes `account`.

## Secrets

The agent's context is a transcript, so secrets stay out of it by default:

- Every command runs with `--redact`: passwords, TOTP seeds, notes, hidden
  fields, card numbers and keys show as `••••••••`, also in the `update` diff.
- Values the agent sets reach rbw through its environment or stdin, never its
  command line, and the mask itself is refused, so a redacted entry can't be
  written back.
- Anything long or sensitive that would otherwise be a tool argument can come
  from a file instead, so it stays out of the transcript: `update` takes
  `password_file`, `totp_file`, `field_files` and `notes_file` (one trailing
  newline is stripped from each, internal newlines are kept; an empty
  `notes_file` clears the notes; `notes_file` excludes `notes`), and `edit`
  takes `patch_file`, a JSON file with the merge patch (excludes `patch`; the
  same checks apply, so the redaction mask is refused). File contents are
  never echoed in results or errors.
- `update` can delete custom fields (`remove_fields`, a list of names) and
  change their type (`field_types`, name -> `text`, `hidden` or `boolean`,
  value kept) without the agent ever seeing the other fields' values: the
  MCP server reads the fields unredacted itself and writes them back with
  `rbw edit --patch`. An unknown name is an error, as is naming a field in
  both `remove_fields` and `fields`/`field_files`/`field_types`. Not with
  `bulk`, and not on an entry with linked fields (an edit can't keep them).
  Names only appear in results and errors, never values.
- `secret_to_file`, `generate` and `attachment_download` write the secret to a
  file and only report its size; the agent then uses it as `"$(cat FILE)"`.

Options:

- `--allow-secrets` lets `get`, `history` and `code` return plain text when a
  call passes `reveal: true`, and `generate` return the password.
- `--read-only` only offers the tools that don't change the vault.
- `--timeout SECONDS` limits each rbw command a tool runs (default 120; `unlock`
  waits up to 330 s for a prompt to be answered).
- `--cli PATH` is the rbw binary the tools run (default: the one serving MCP).
  An MCP server lives as long as the agent session that started it, so give it
  a path an upgrade updates, such as `~/.nix-profile/bin/rbw` or
  `/etc/profiles/per-user/$USER/bin/rbw`; otherwise it keeps running the rbw
  it started with. An rbw older than the running agent never stops it; it
  reports that it is out of date instead.

The interactive commands (`tui`, `run`, `login`, ...) aren't available through
the `rbw` tool, and neither are `--insecure`, `--clipboard` and `--fzf`.
