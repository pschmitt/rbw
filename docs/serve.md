# Local REST API

`rbw serve` runs a small HTTP API over your vault for scripts that cannot
call the `rbw` command, in the spirit of `bw serve`. It holds no keys: each
request is one call to the rbw agent, exactly as the matching command would
make, so the vault must be unlocked (`rbw unlock`) and a locked vault answers
423.

```sh
rbw unlock
rbw serve &                                   # unix socket in the runtime dir
T=$(cat "$XDG_RUNTIME_DIR/rbw/serve-token")   # path is printed at start
curl --unix-socket "$XDG_RUNTIME_DIR/rbw/serve.sock" \
  -H "Authorization: Bearer $T" http://localhost/list/object/folders
```

## Listening

- Default: a unix socket (`serve.sock` in rbw's runtime directory, created
  with mode 0600). `--socket PATH` picks another. A socket that another
  process is serving is never taken over; a stale one is replaced.
- `--port PORT` listens on TCP instead, on `--hostname` (default
  `127.0.0.1`). The address must be a loopback IP (or `localhost`);
  anything else is refused unless you pass `--insecure-bind`, which exposes
  the API to the network in plain HTTP. On loopback, requests whose `Host`
  header is not the bound address get 403 (DNS rebinding).

## Token

Every request needs `Authorization: Bearer TOKEN`; a missing or wrong token
gets 401. The token is 256 random bits, generated at start and written with
mode 0600 to `serve-token` in the runtime directory (the path is printed,
the token never is). The file is removed when the server stops. With
`--token-file FILE` the server reads the token from that file instead (mode
0600, at least 16 characters).

## Limits

Request bodies are limited to 1 MiB, at most 8 requests are in flight (503
beyond that), requests run one at a time against the vault, and each has a
time limit (`--timeout`, default 60 seconds; 504 when exceeded). Only the
method, path and status of a request are logged (at debug level), never the
query or the body.

## Endpoints

Responses are `{"success": true, "data": ...}` (lists: `data` is
`{"object": "list", "data": [...]}`) or `{"success": false, "message":
"..."}` with a status of 400 invalid input, 401, 403, 404 not found, 409
ambiguous, 423 locked, 502 server error, 504 timeout, 500 other.

| Method and path | Does |
|---|---|
| `GET /status` | lock state, account, version, redact |
| `POST /sync` | sync with the server |
| `POST /lock` | lock the vault |
| `GET /list/object/items?search=&folderid=&trash=` | items (name, username and URI match `search`; `folderid=null` is no folder; `trash=true` lists the trash) |
| `GET /object/item/{id}` | one item; `?format=editable` gives the editable form below |
| `POST /object/item` | create an item |
| `PUT /object/item/{id}` | replace an item |
| `DELETE /object/item/{id}` | to the trash; `?permanent=true` deletes for good |
| `POST /restore/item/{id}` | out of the trash |
| `GET /list/object/folders` | folders with their item counts |
| `POST /object/folder` | create a folder, body `{"name": "..."}` |
| `PUT /object/folder/{id}` | rename it, same body |
| `DELETE /object/folder/{id}` | delete it (its items move to "No folder") |
| `GET /object/totp/{id}` | the current TOTP code |
| `GET /generate?length=&uppercase=&lowercase=&number=&special=&minNumber=&minSpecial=&avoidAmbiguous=` | a password; `passphrase=true` with `words=`, `separator=`, `capitalize=`, `includeNumber=` makes a passphrase |
| `GET /object/template/{type}` | what `rbw template` prints |

Item bodies for `POST` and `PUT` are rbw's editable format, the one `rbw add
--json` takes; `GET /object/template/item.login` shows it. A `PUT` replaces
the whole item and cannot change its type; the passkeys of a login are kept
when the body leaves them out. It differs from `bw serve` in the item shape
(rbw's, not Bitwarden's), in `/status` and in what is not served: there is no
unlock endpoint (unlock through the agent), and no attachments, Sends,
organizations or collections.

## Redaction

With `--redact` (also `RBW_REDACT` and the `redact` config option) responses
mask every secret as `rbw get --redact` does, and the endpoints whose product
is a secret (`/object/totp`, `/generate`, `?format=editable`) answer 403. Item
bodies that contain the mask are refused with 400, so a masked item cannot be
written back over the real one.
