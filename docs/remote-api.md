# Remote field API

The optional remote API lets an explicitly provisioned client read non-secret
vault status or specifically granted fields from vault items. The API is
disabled by default and binds to `127.0.0.1:24871` when enabled without options.
The agent keeps serving its normal local and SSH-agent clients when the API is
enabled or disabled.

## Enable and configure

```sh
rbw api enable
rbw api status
```

For remote access, set the bind endpoints and the DNS name or IP clients use to
connect. Repeat `--listen` for multiple endpoints. An `if:NAME:PORT` endpoint
follows the IPv4 and IPv6 addresses assigned to that interface as they change.
If an interface is down or absent, its endpoint contributes no addresses.

```sh
rbw api enable \
  --listen '192.0.2.10:24871' \
  --listen 'if:tailscale0:24871' \
  --hostname 'rbw.example.net' \
  --hostname-alias '192.0.2.10'
```

In configuration, `api.listen` accepts a single endpoint or a list.
`api.hostname` is the primary TLS certificate name and the name used in the
advertised URL. Add any other DNS names or IP addresses clients use to
`api.hostnameAliases` or pass repeated `--hostname-alias` flags. Every
listener uses the same CA, server certificate, and client grants. Updating
the names rotates the server certificate with the existing CA.

The CA is created with ten years of validity, the server certificate with
one year; the listener replaces the server certificate (same CA, same clients)
once less than 30 days of it are left, checked when it starts and then every
hour. `rbw api status` shows when the CA and the server certificate expire.
An existing CA is never replaced, so installations created before expiry
dates were introduced keep working unchanged; their old certificates have no
practical expiry and are reported as `never`.

Allow inbound TCP only from the intended client network in the host firewall.
The default loopback address is suitable for clients running on the same
machine. Do not expose the listener to an untrusted network.

## Browser integration

* `GET /v1/items?url=PAGE&q=WORDS` searches granted login items with Bitwarden
  URI match rules and the configured `defaultUriMatch`. It returns at most 50
  items, with site matches first. Username, folder, favicon host and the
  password and TOTP availability flags respect the client's field grants.
  An ordinary `GET /v1/items` keeps its existing response shape.
* `GET /v1/passkeys?rp_id=RP` lists passkeys for that relying party.
  Each item's `credentials` holds the credential IDs (base64url) and users of
  its passkeys there, to match against a site's `allowCredentials`. To sign,
  post `rpId`, `origin`, `challenge`, and optionally `itemId`,
  `allowCredentials` and `userVerified` to `/v1/passkeys/assert`.
  Grant `passkey` on the item to authorize signing. This grants use of the
  passkey for its relying party, and the private key stays in rbw. Set
  `userVerified` only after the client has verified the user. Tracked
  counters are reserved on the server before rbw returns a signature; the
  vault is synced afterwards, and first only when the local copy is stale.
  Assertions accept up to 64 credential IDs, with up to 16 KiB per
  base64url challenge or credential ID.
* A `custom_all` field read returns the usual field response, with `value`
  containing a JSON array of text and linked custom fields. Linked fields
  identify their target with `linkedId`. Read the target through its own
  field grant.

## Provision a client

Create a client identity. It has no access grants initially:

```sh
rbw api client create home-assistant
```

The command prints paths to a public CA certificate, client certificate, and
client private key. Transfer the CA certificate and client certificate/key to
the client over a trusted channel. Keep the private key confidential, install
it with owner-only permissions, and remove any temporary transfer copy. Do not
paste private key contents into chat, logs, shell arguments, or source control.
The server keeps its own copy of the client key so rbw can revoke and remove it.

Client certificates are valid for 365 days. Change that with
`api.clientCertificateDays` (Home Manager: `programs.rbw.settings.api.clientCertificateDays`)
or per client with `rbw api client create --valid-days N`. `rbw api client list`
shows each client's expiry. Before a certificate expires, issue a new one:

```sh
rbw api client reissue '<client-id>' [--valid-days N]
```

The client keeps its id and every grant, the old certificate and key stop
working at once (the policy now names the new fingerprint), and the new files
replace the old ones at the paths `client create` printed. Copy them to the
client as above; the CA certificate does not change, so clients need no new
trust anchor. Certificates issued before this setting existed do not expire;
reissue them whenever convenient.

The client must connect using a DNS name or IP in the server certificate,
trust the CA, and present its client certificate and key for every request. Client
identity comes from the verified TLS certificate; a request parameter cannot
choose or impersonate a client.

## Shared policies and client source restrictions

Reuse one certificate across several accounts by giving it a named policy. The
policy file maps configured account names to grants. Each account can have
account-wide field grants, item-specific grants, status access, and permission
to attempt password-based unlock.

```yaml
default:
  allItems: [name, username, password, totp, uri_all, custom_all]
  status: true
wiit:
  items:
    "<item-uuid>": [username, password]
  unlock: true
```

```sh
rbw api policy import browser-daemon policy.yaml
rbw api policy assign '<client-id>' browser-daemon
rbw api policy list
rbw policy show browser-daemon
```

Remote API management commands accept `-o yaml` (or `--yaml`) and
`-o json` (or `--json`). Policy details default to YAML. Both formats use
color on a terminal, honor `NO_COLOR`, and stay plain when redirected or piped.

Importing changes takes effect on the next request by any assigned client.
An assigned policy provides the client's effective access. An existing client
without an assignment continues to use its direct grants.
`rbw api policy show '<client-id>'` also works for direct grants.

Clients can discover their item scopes with `GET /v1/accounts`. For item
listing, search, field reads, and passkey operations, send the desired account
in `X-Rbw-Account`. If exactly one account has item grants, the header may
be omitted. Requests with several eligible accounts must select one explicitly.

Restrict a certificate client to addresses or CIDRs with repeatable
`--source` arguments. This replaces the client's allowlist. Match the
source ranges actually used by the client. For example:

```sh
rbw api client allow-source '<client-id>' --source 100.64.0.0/10
rbw api client allow-source '<client-id>' --clear
```

The server checks the actual TCP peer and ignores forwarded headers. The
source allowlist is for certificate clients. Restrict network access to the
signed browser listener at its HTTPS reverse proxy.

## Grant status without item access

Grant a client non-secret lock status for one or more configured accounts
without granting any item fields:

```sh
rbw api status-grant '<client-id>' --account '<account-name>'
rbw api status-grant '<client-id>' --account '<first>' --account '<second>'
rbw api status-grant '<client-id>' --all-configured
```

Status reports each explicitly granted account name and its `locked`,
`unlocked`, or `unconfigured` state. `--all-configured` adds grants for every
account configured when the command runs; later accounts are not added
automatically, and existing grants remain until revoked. The API never returns
account names outside this grant set and does not inspect vault items. State
comes from the agent's current per-account key
state; requests do not unlock, prompt, or change timeouts. Revoke one status
grant with `--account`, or revoke all status grants separately from item
permissions:

```sh
rbw api status-revoke '<client-id>'
rbw api status-revoke '<client-id>' --account '<account-name>'
```

## Unlock permission is separate and denied by default

Status and item-field grants never authorize unlocking. Existing clients without
an explicit `unlockAccounts` grant also cannot unlock after upgrading. To opt in
for a single configured account:

```sh
rbw api unlock-grant '<client-id>' --account '<account-name>'
rbw api unlock-revoke '<client-id>' --account '<account-name>'
# Omit --account to revoke all unlock grants.
rbw api unlock-revoke '<client-id>'
```

`POST /v1/unlock` accepts `{"account":"<account-name>","password":"<master-password>"}`.
It requires both an explicit unlock grant for that account and its master password.
Unlock grants do not grant status or item access. Changes apply on the next
request, including for connected clients. `rbw api client list` shows unlock grants.
For a least-privilege Home Assistant client, grant only the needed status accounts
and item fields; do not grant unlock. Reads never unlock or prompt: secret reads
against a locked vault fail with `vault_locked` (HTTP 423). There is no remote
lock endpoint. These rules apply to the HTTPS API, not the local agent socket.

Wrong passwords are limited: a client (certificate or paired browser) may fail
three times, after that it must wait 30 seconds, doubling with every further
failure up to 15 minutes, and ten failures across all clients together start the
same backoff for everyone. Locked-out requests fail with HTTP 429, `code`
`too_many_requests`, `retryAfterSecs` and a `Retry-After` header, without
testing the password. A correct password clears the counters; attempts that do
not reach the password check (agent unavailable) are not counted. The counters
are in memory only and survive listener restarts, but not an agent restart.
Requests are also limited in size (16 KiB for unlock, 64 KiB for the browser
API, 2 MiB for passkey assertions) and in time (150 seconds each, body
included).

Older agents cannot load policies containing `unlockAccounts`; remove all unlock
grants before downgrading. Downgrading restores the older implicit-unlock behavior.

## Grant the minimum fields

Grant a client exact fields on an item, scoped to a configured account:

```sh
rbw api grant '<client-id>' --account '<account-name>' --item-id '<item-uuid>' --field username --field password
```

Field tokens include `name`, `username`, `password`, `totp`, `notes`,
`uri/0` (zero-based URI index), `custom/<field-name>`, card field names,
`identity/<field-name>`, `bank_account/<field-name>`,
`drivers_license/<field-name>`, `passport/<field-name>`, and SSH key fields.
The names are listed below. Agents before 2.62.1 cannot read a policy that grants
fields of these three types: revoke those grants before downgrading. Grant `totp` only when the client
needs current one-time codes. The API returns a current code, never the stored
TOTP seed or its provisioning URI. Custom field names and identity field names
are case-sensitive.

| Prefix | Field names |
| --- | --- |
| `bank_account/` | `bank_name`, `name_on_account`, `account_type`, `account_number`, `routing_number`, `branch_number`, `pin`, `swift_code`, `iban`, `bank_contact_phone` |
| `drivers_license/` | `first_name`, `middle_name`, `last_name`, `date_of_birth`, `license_number`, `issuing_country`, `issuing_state`, `issue_date`, `expiration_date`, `issuing_authority`, `license_class` |
| `passport/` | `surname`, `given_name`, `date_of_birth`, `sex`, `birth_place`, `nationality`, `issuing_country`, `passport_number`, `passport_type`, `national_identification_number`, `issuing_authority`, `issue_date`, `expiration_date` |

A `uri/N` grant also permits reading `uri_match/N`, the saved Bitwarden match
type as a JSON integer encoded in the field value, or `null` for the default.
This lets a browser client enforce the entry's existing URI policy without
granting access to other URIs or fields.

An administrator can grant fields for every current and future item in the
client's single scoped account with `--item-id @all`. The special fields
`uri_all` and `custom_all` grant all saved URIs and named custom fields,
respectively. These account-wide grants are broad and must be granted
explicitly; ordinary per-item grants remain the default. Revoke them with
`rbw api revoke CLIENT --item-id @all` or individual `--field` options.
Older RBW agents cannot read a policy containing account-wide grants: revoke
those grants before rolling back to an agent without this feature.

Review client identities, status permission, and field grant counts with
`rbw api client list`.
Remove a field grant with `rbw api revoke '<client-id>' --item-id
'<item-uuid>' --field password`, or remove every grant for an item by omitting
`--field`. Revoke a client identity to invalidate its certificate:

```sh
rbw api client revoke '<client-id>'
```

Policy changes are loaded for each request, so revocation applies to a client
that is already connected. Disable the listener with `rbw api disable`.

## HTTP contract

The API supports non-secret status and one field read per request:

```text
GET /v1/status
```

This endpoint requires a registered mTLS client with the explicit status grant.
Its response has `apiVersion`, `agentVersion`, and an `accounts` array. Each
element has the explicitly granted `account` name and its `state`. A granted
account that is no longer configured appears as `unconfigured`; no other
configured account is enumerated. A client with no remaining status grants
receives HTTP 403.

```text
GET /v1/items
```

Lists the items this client has field grants for, and nothing else of the vault:
`items`, each with `id`, `name` and the granted `fields` as tokens. No field value is
read. `name` is `null` while the vault is locked or if the item is gone.

```text
GET /v1/items/{item-id}/fields/{field-token}
```

A successful JSON response has `field`, `value`, and `sensitive` properties.
Errors have stable `code`, `message`, and `retryable` properties. Retryable
errors include `Retry-After: 5`. Responses use `Cache-Control: no-store`.
Unauthenticated, disabled, or ungranted requests fail closed before item data
is decrypted or returned.
