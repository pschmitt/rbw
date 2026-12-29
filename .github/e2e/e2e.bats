#!/usr/bin/env bats
# End-to-end tests against a real Vaultwarden server (started as a CI
# service container by .github/workflows/test.yaml's `e2e` job). Unlike
# the unit tests, these exercise the actual wire protocol -- catching the
# class of bug fixed in commit "Thread individual cipher keys through
# edits, soften history decrypt failures" and the follow-up "Don't let
# one corrupt entry break vault-wide list/search/find", where a real
# server round trip silently dropped/hid data that mocked-HTTP unit tests
# can't see at all.
#
# Assumes `cargo build --workspace` has already produced
# target/debug/{rbw,rbw-agent}, and that VAULTWARDEN_URL points at a
# reachable, freshly-started (empty) Vaultwarden instance with
# SIGNUPS_ALLOWED=true.
#
# Tests run in file order (bats' default) and share one login session and
# vault: logging in/registering an account fresh per test would be
# needlessly slow, and several tests specifically check that an action on
# one entry doesn't disturb another. Bats forks a fresh process per
# @test/setup_file, so nothing one of them assigns carries into another
# automatically -- state that must survive across tests (the once-only
# login, and the couple of entry IDs later tests need) is passed through
# files in $BATS_FILE_TMPDIR via setup()/save(), not shell variables.
bats_require_minimum_version 1.5.0

BASE_URL="${VAULTWARDEN_URL:-http://localhost:8000}"
EMAIL="e2e@example.com"
PASSWORD="E2eTestPassword123!"
REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/../.." && pwd)"
RBW="$REPO_ROOT/target/debug/rbw"

save() { echo "$1=$2" >>"$BATS_FILE_TMPDIR/state.sh"; }

setup() {
    source "$BATS_FILE_TMPDIR/env.sh"
    [ -f "$BATS_FILE_TMPDIR/state.sh" ] && source "$BATS_FILE_TMPDIR/state.sh"
    true
}

assert_fields_preserved() {
    # $1 = entry JSON before, $2 = entry JSON after, $3 = new password
    python3 - "$1" "$2" "$3" <<'PYEOF'
import json, sys
before, after, new_password = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
assert after["data"]["password"] == new_password, "password wasn't updated"
for field in ("username", "totp", "uris"):
    assert after["data"][field] == before["data"][field], f"{field} was lost"
assert after["notes"] == before["notes"], "notes were lost"
PYEOF
}

setup_file() {
    export HOME="${E2E_HOME:-$(mktemp -d)}"
    export RBW_AGENT="$REPO_ROOT/target/debug/rbw-agent"

    for _ in $(seq 1 30); do
        curl -4 -fsS "$BASE_URL/alive" >/dev/null 2>&1 && break
        sleep 1
    done
    curl -4 -fsS "$BASE_URL/alive" >/dev/null

    "$REPO_ROOT/target/debug/examples/e2e_register_account" \
        --base-url "$BASE_URL" --email "$EMAIL" --password "$PASSWORD" \
        --name "rbw e2e"

    "$RBW" account add e2e --email "$EMAIL" --base-url "$BASE_URL" --primary
    echo "$PASSWORD" | "$RBW" login --stdin
    echo "$PASSWORD" | "$RBW" unlock --stdin
    "$RBW" unlocked
    # The whole suite also runs with an account that uses V2 encryption.
    if [ -n "${E2E_V2:-}" ]; then
        "$RBW" security upgrade-encryption -y --stdin <<<"$PASSWORD"
    fi

    {
        echo "export HOME=$HOME"
        echo "export RBW_AGENT=$RBW_AGENT"
    } >"$BATS_FILE_TMPDIR/env.sh"
}

teardown_file() {
    source "$BATS_FILE_TMPDIR/env.sh"
    # Without this, bats itself never exits after the last test: the
    # rbw-agent daemon spawned in setup_file outlives every test (that's
    # the point of it), but bats' own process-tree bookkeeping apparently
    # waits on it too. Confirmed empirically -- all 12 tests pass either
    # way, but `bats` only returns once the agent is gone.
    "$RBW" stop-agent --kill >/dev/null 2>&1 || true
}

@test "editing one field must not disturb any other field" {
    "$RBW" generate e2e-entry-1 e2e-user-1 --length 20 >/dev/null
    "$RBW" sync
    ID1="$("$RBW" list e2e-entry-1 --fields id | head -1)"
    "$RBW" set -y \
        --uri "https://example.com/login" \
        --totp "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP&issuer=Example" \
        --notes "some notes to preserve" \
        "$ID1"
    "$RBW" sync
    BEFORE="$("$RBW" get --json "$ID1")"
    "$RBW" set -y --password "aBrandNewPassword456!" "$ID1"
    "$RBW" sync
    AFTER="$("$RBW" get --json "$ID1")"
    assert_fields_preserved "$BEFORE" "$AFTER" "aBrandNewPassword456!"
    save ID1 "$ID1"
}

@test "bulk editing across several entries must preserve all of them" {
    "$RBW" generate e2e-entry-2 e2e-user-2 --length 20 >/dev/null
    "$RBW" generate e2e-entry-3 e2e-user-3 --length 20 >/dev/null
    "$RBW" sync
    ID2="$("$RBW" list e2e-entry-2 --fields id | head -1)"
    ID3="$("$RBW" list e2e-entry-3 --fields id | head -1)"
    "$RBW" set -y --uri "https://example.com/2" --notes "notes 2" "$ID2"
    "$RBW" set -y --uri "https://example.com/3" --notes "notes 3" "$ID3"
    "$RBW" sync
    "$RBW" set --bulk -y --password "bulkTestPassword789!" "$ID1" "$ID2" "$ID3"
    "$RBW" sync
    for id in "$ID1" "$ID2" "$ID3"; do
        "$RBW" get --json "$id" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['data']['password'] == 'bulkTestPassword789!', f'password wrong for {d[\"id\"]}'
assert d['data']['uris'], f'uris lost for {d[\"id\"]}'
assert d['notes'], f'notes lost for {d[\"id\"]}'
"
    done
    save ID2 "$ID2"
}

@test "remove must trash, --force must permanently delete, and neither may disturb other entries" {
    "$RBW" generate e2e-entry-4 e2e-user-4 --length 20 >/dev/null
    "$RBW" sync
    ID4="$("$RBW" list e2e-entry-4 --fields id | head -1)"
    "$RBW" remove -y "$ID4"
    "$RBW" sync
    ! "$RBW" list --fields name | grep -qx 'e2e-entry-4' # a trashed entry must not show up in the default list
    "$RBW" list --trashed --fields name | grep -qx 'e2e-entry-4' # but recoverable from the trash
    "$RBW" list e2e-entry-3 --fields id,name | grep -q e2e-entry-3 # an unrelated entry is unaffected
    "$RBW" remove --force -y "$ID4"
    "$RBW" sync
    ! "$RBW" list --trashed --fields name | grep -qx 'e2e-entry-4' # must not survive a --force removal
    ! "$RBW" get --json "$ID4" >/dev/null 2>&1 # a permanently-removed entry must not be gettable
}

@test "corrupting one entry's history must not break list/get for other entries" {
    if ! command -v docker >/dev/null 2>&1; then
        skip "docker not available to corrupt the service container's database"
    fi
    CONTAINER="$(docker ps --filter ancestor=vaultwarden/server:latest -q | head -1)"
    [ -n "$CONTAINER" ] || skip "no running vaultwarden/server container found to corrupt"

    CORRUPT="$ID2"
    if [ -n "${E2E_V2:-}" ]; then
        # The history is sealed together with everything else in the item
        # there, so all of it becomes unreadable; use one of its own.
        "$RBW" generate e2e-corrupt e2e-user --length 20 >/dev/null
        "$RBW" sync
        CORRUPT="$("$RBW" list e2e-corrupt --fields id | head -1)"
    fi

    WORKDIR="$(mktemp -d)"
    docker stop "$CONTAINER" >/dev/null
    docker cp "$CONTAINER:/data/db.sqlite3" "$WORKDIR/db.sqlite3"
    docker cp "$CONTAINER:/data/db.sqlite3-wal" "$WORKDIR/db.sqlite3-wal" 2>/dev/null || true
    docker cp "$CONTAINER:/data/db.sqlite3-shm" "$WORKDIR/db.sqlite3-shm" 2>/dev/null || true
    # Its status is checked only after the restart: without a server, every
    # later test would fail as well.
    CORRUPTED=0
    python3 - "$WORKDIR/db.sqlite3" "$CORRUPT" "${E2E_V2:-}" <<'PYEOF' || CORRUPTED=$?
import json, sqlite3, sys
db_path, uuid, v2 = sys.argv[1:4]
conn = sqlite3.connect(db_path)
conn.execute("PRAGMA wal_checkpoint(FULL)")
cur = conn.cursor()
column = "data" if v2 else "password_history"
cur.execute(f"SELECT {column} FROM ciphers WHERE uuid = ?", (uuid,))
value = cur.fetchone()[0]
if v2:
    # near the end of the longest string in the blob, its ciphertext
    sealed = max(
        (v for v in json.loads(value).values() if isinstance(v, str)), key=len
    )
    idx = value.index(sealed) + len(sealed) - 10
else:
    idx = value.index('"Password":"') + len('"Password":"') + 10
chars = list(value)
chars[idx] = "Z" if chars[idx] != "Z" else "Q"
cur.execute(
    f"UPDATE ciphers SET {column} = ? WHERE uuid = ?",
    ("".join(chars), uuid),
)
conn.commit()
conn.close()
PYEOF
    docker cp "$WORKDIR/db.sqlite3" "$CONTAINER:/data/db.sqlite3"
    # `docker exec` needs a running container, which this isn't right now
    # -- overwrite the old WAL/SHM with empty files instead of removing
    # them, so Vaultwarden doesn't replay stale pre-corruption writes from
    # them over the file we just replaced.
    : >"$WORKDIR/empty"
    docker cp "$WORKDIR/empty" "$CONTAINER:/data/db.sqlite3-wal"
    docker cp "$WORKDIR/empty" "$CONTAINER:/data/db.sqlite3-shm"
    docker start "$CONTAINER" >/dev/null
    for _ in $(seq 1 30); do
        curl -4 -fsS "$BASE_URL/alive" >/dev/null 2>&1 && break
        sleep 1
    done
    [ "$CORRUPTED" -eq 0 ]

    "$RBW" sync
    if [ -n "${E2E_V2:-}" ]; then
        # Still there, but it can't be changed, which would destroy what
        # may be left of it.
        "$RBW" list --fields id,name | grep "$CORRUPT" | grep -q "can't be decrypted"
        run "$RBW" set -y --password overwritten "$CORRUPT"
        [ "$status" -ne 0 ]
        # A backup says what it is missing, and doesn't count as a success.
        run "$RBW" backup "$WORKDIR/backups"
        [ "$status" -ne 0 ]
        [[ "$output" == *"$CORRUPT"* ]]
        ls "$WORKDIR/backups"/bw-export-*.json
        [ ! -e "$WORKDIR/backups/LAST_BACKUP" ]
        [ ! -e "$WORKDIR/backups/bw-export-latest" ]
        # A backup made now must stay usable: importing it leaves this one out.
        "$RBW" export --output "$WORKDIR/export.json"
        python3 - "$WORKDIR/export.json" "$CORRUPT" <<'PYEOF'
import json, sys
path, uuid = sys.argv[1:3]
vault = json.load(open(path))
vault["entries"] = [e for e in vault["entries"] if e["id"] == uuid]
assert len(vault["entries"]) == 1, "the export must list the item"
json.dump(vault, open(path, "w"))
PYEOF
        "$RBW" remove --force -y "$CORRUPT"
        COUNT="$("$RBW" list --fields id | wc -l)"
        run "$RBW" import "$WORKDIR/export.json"
        [ "$status" -eq 0 ]
        [[ "$output" == *"skipping 1 item"* ]]
        "$RBW" sync
        [ "$("$RBW" list --fields id | wc -l)" -eq "$COUNT" ]
    fi
    "$RBW" backup "$WORKDIR/backups"
    [ -e "$WORKDIR/backups/LAST_BACKUP" ]
    "$RBW" get --json "$ID2" >/dev/null # must not error even though its history is now unreadable
    "$RBW" get --json "$ID1" >/dev/null # a totally unrelated entry must still work
    "$RBW" list e2e-entry-3 --fields id,name | grep -q e2e-entry-3
}

@test "restore must undo remove, without disturbing other entries" {
    "$RBW" generate e2e-entry-5 e2e-user-5 --length 20 >/dev/null
    "$RBW" sync
    ID5="$("$RBW" list e2e-entry-5 --fields id | head -1)"
    "$RBW" remove -y "$ID5"
    "$RBW" sync
    "$RBW" restore -y "$ID5"
    "$RBW" sync
    "$RBW" list --fields name | grep -qx 'e2e-entry-5' # restored entries are visible again by default
    ! "$RBW" list --trashed --fields name | grep -qx 'e2e-entry-5'
    "$RBW" list e2e-entry-1 --fields id,name | grep -q e2e-entry-1 # an unrelated entry is unaffected
}

@test "archive/unarchive must hide/show without disturbing other entries" {
  "$RBW" generate e2e-entry-6 e2e-user-6 --length 20 >/dev/null
  "$RBW" sync
  ID6="$("$RBW" list e2e-entry-6 --fields id | head -1)"
  "$RBW" archive -y "$ID6"
  "$RBW" sync
  run "$RBW" list --fields name
  [[ "$status" -eq 0 ]]
  [[ "$output" != *e2e-entry-6* ]] # an archived entry must not show up in the default list
  "$RBW" list --archived --fields name | grep -qx 'e2e-entry-6' # but visible with --archived
  "$RBW" set -y --notes "edited while archived" "$ID6"
  "$RBW" list --archived --fields name | grep -qx 'e2e-entry-6'
  run "$RBW" list --fields name
  [[ "$status" -eq 0 ]]
  [[ "$output" != *e2e-entry-6* ]]
  "$RBW" unarchive -y "$ID6"
  "$RBW" sync
  "$RBW" list --fields name | grep -qx 'e2e-entry-6' # visible again after unarchiving
  "$RBW" list e2e-entry-1 --fields id,name | grep -q e2e-entry-1 # an unrelated entry is unaffected
}

@test "history must record superseded passwords" {
    "$RBW" history --json "$ID1" | python3 -c "
import json, sys
history = json.load(sys.stdin)
assert history, 'history is empty'
passwords = [h['password'] for h in history]
assert 'aBrandNewPassword456!' in passwords, f'expected superseded password missing from history: {passwords}'
"
}

@test "code must generate a valid-looking TOTP code from a stored secret" {
    CODE="$("$RBW" code "$ID1")"
    [[ "$CODE" =~ ^[0-9]{6}$ ]]
}

@test "attachments must round-trip byte-for-byte and be removable" {
    "$RBW" generate e2e-entry-7 e2e-user-7 --length 20 >/dev/null
    "$RBW" sync
    ID7="$("$RBW" list e2e-entry-7 --fields id | head -1)"
    ATTACH_SRC="$(mktemp)"
    head -c 4096 /dev/urandom >"$ATTACH_SRC"
    "$RBW" attachment create "$ID7" "$ATTACH_SRC"
    "$RBW" sync
    "$RBW" attachment list "$ID7" --json | python3 -c "
import json, sys
attachments = json.load(sys.stdin)
assert len(attachments) == 1, f'expected exactly 1 attachment, got {len(attachments)}'
"
    ATTACH_DST="$(mktemp)"
    "$RBW" attachment get "$ID7" --raw >"$ATTACH_DST"
    cmp -s "$ATTACH_SRC" "$ATTACH_DST"
    "$RBW" attachment rm -y "$ID7"
    "$RBW" sync
    REMAINING_ATTACHMENTS="$("$RBW" attachment list "$ID7" --json | python3 -c "import json, sys; print(len(json.load(sys.stdin)))")"
    [ "$REMAINING_ATTACHMENTS" -eq 0 ]
}

@test "add must create an entry non-interactively from piped YAML" {
    "$RBW" add --yaml e2e-entry-8 e2e-user-8 <<'YAML'
name: e2e-entry-8
notes: added via rbw add --yaml
data:
  type: login
  username: e2e-user-8
  password: manualAddPassword321!
YAML
    "$RBW" sync
    ID8="$("$RBW" list e2e-entry-8 --fields id | head -1)"
    "$RBW" get --json "$ID8" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['data']['username'] == 'e2e-user-8', d
assert d['data']['password'] == 'manualAddPassword321!', d
assert d['notes'] == 'added via rbw add --yaml', d
"
}

@test "set must take secrets from stdin/file/env/--generate and set custom fields" {
    "$RBW" generate e2e-entry-9 e2e-user-9 --length 20 >/dev/null
    "$RBW" sync
    ID9="$("$RBW" list e2e-entry-9 --fields id | head -1)"
    pw() { "$RBW" get --json "$ID9" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["password"])'; }

    echo "stdin-Zk8vQ2mXr9Lp!" | "$RBW" set -y --password-stdin "$ID9"
    "$RBW" sync
    [ "$(pw)" = "stdin-Zk8vQ2mXr9Lp!" ]

    printf 'file-Wt4nB7cYd3Hq!\n' >"$BATS_TEST_TMPDIR/pw"
    "$RBW" set -y --password-file "$BATS_TEST_TMPDIR/pw" "$ID9"
    "$RBW" sync
    [ "$(pw)" = "file-Wt4nB7cYd3Hq!" ]

    E2E_PW="env-Pj6sF9gKe2Vx!" "$RBW" set -y --password-env E2E_PW "$ID9"
    "$RBW" sync
    [ "$(pw)" = "env-Pj6sF9gKe2Vx!" ]

    # nothing printed; the password only goes to --output-file (0600)
    OUT="$BATS_TEST_TMPDIR/generated"
    run --separate-stderr "$RBW" set -y -g -l 32 --output-file "$OUT" "$ID9"
    [ "$status" -eq 0 ]
    [[ "$output" != *"$(cat "$OUT")"* ]]
    [ "$(stat -c %a "$OUT")" = 600 ]
    "$RBW" sync
    [ "$(pw)" = "$(cat "$OUT")" ]
    [ "$(wc -m <"$OUT")" -eq 33 ] # 32 chars + newline
    "$RBW" history --json "$ID9" | python3 -c "
import json, sys
h = [e['password'] for e in json.load(sys.stdin)]
assert h[:3] == ['env-Pj6sF9gKe2Vx!', 'file-Wt4nB7cYd3Hq!', 'stdin-Zk8vQ2mXr9Lp!'], h
"

    E2E_FIELD="from-env" "$RBW" set -y --field api-token=tok1 \
        --field-env other=E2E_FIELD "$ID9"
    "$RBW" set -y --field api-token=tok2 "$ID9"
    "$RBW" sync
    "$RBW" get --json "$ID9" | python3 -c "
import json, sys
fields = {f['name']: f for f in json.load(sys.stdin)['fields']}
assert set(fields) == {'api-token', 'other'}, fields
assert fields['api-token']['value'] == 'tok2', fields
assert fields['api-token']['type'] == 'hidden', fields
assert fields['other']['value'] == 'from-env', fields
"
    save ID9 "$ID9"
}

@test "revision dates must guard set --if-revision, filter list --older-than, and history --restore must roll back" {
    rev() { "$RBW" get --json "$ID9" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision_date"])'; }
    REV="$(rev)"
    [ -n "$REV" ]

    "$RBW" set -y --if-revision "$REV" --notes "guarded 1" "$ID9"
    "$RBW" sync
    [ "$(rev)" != "$REV" ]
    # stale revision: must refuse and leave the entry alone
    run ! "$RBW" set -y --if-revision "$REV" --notes "guarded 2" "$ID9"
    "$RBW" sync
    "$RBW" get --json "$ID9" | python3 -c "
import json, sys
assert json.load(sys.stdin)['notes'] == 'guarded 1'
"

    ! "$RBW" list --older-than 1h --fields name | grep -qx e2e-entry-9
    sleep 2
    "$RBW" list --older-than 1s --fields name | grep -qx e2e-entry-9
    "$RBW" list --fields name,modified | grep -q "^e2e-entry-9[[:space:]]*20[0-9][0-9]-"

    "$RBW" history -y --restore "$ID9"
    "$RBW" sync
    "$RBW" get --json "$ID9" | python3 -c "
import json, sys
assert json.load(sys.stdin)['data']['password'] == 'env-Pj6sF9gKe2Vx!'
"
}

@test "set rejects an explicit stale revision and otherwise preserves fresh server fields" {
  OLD_REVISION="$("$RBW" get --json "$ID9" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision_date"])')"
  # a second client (own HOME/agent) changes the entry server-side ...
  H2="$(mktemp -d)"
  sleep 2 # Vaultwarden tolerates <=1s of revision date skew
  (
    # own config/cache/agent socket, not just HOME: the agent socket
    # lives in $XDG_RUNTIME_DIR, which both clients would share
    export HOME="$H2" RBW_PROFILE=e2e-second-client
    "$RBW" account add e2e --email "$EMAIL" --base-url "$BASE_URL" --primary
    echo "$PASSWORD" | "$RBW" login --stdin
    echo "$PASSWORD" | "$RBW" unlock --stdin
    "$RBW" set -y --notes "from the other client" "$ID9"
    "$RBW" stop-agent --kill >/dev/null 2>&1 || true
  )
  # A caller's explicit revision guard must reject changes since planning.
  run "$RBW" set -y --if-revision "$OLD_REVISION" --notes "from a stale copy" "$ID9"
  [[ "$status" -ne 0 ]]
  # Without a guard, sync before resolving the selector preserves unrelated
  # changes made by the other client.
  "$RBW" set -y --username "fresh-user" "$ID9"
  "$RBW" sync
  "$RBW" get --json "$ID9" | python3 -c "
import json, sys
assert json.load(sys.stdin)['notes'] == 'from the other client'
"
}

@test "audit must report weak and reused passwords without printing them" {
    "$RBW" generate e2e-entry-10 e2e-user-10 --length 20 >/dev/null
    "$RBW" generate e2e-entry-11 e2e-user-11 --length 20 >/dev/null
    "$RBW" sync
    for n in 10 11; do
        "$RBW" set -y --password "aaaaaaaa" "$("$RBW" list "e2e-entry-$n" --fields id | head -1)"
    done
    "$RBW" sync
    run --separate-stderr "$RBW" audit --json
    [ "$status" -eq 0 ]
    [[ "$output" != *aaaaaaaa* ]]
    python3 -c "
import json, sys
findings = {f['name']: {i['kind'] for i in f['issues']} for f in json.loads(sys.argv[1])}
for name in ('e2e-entry-10', 'e2e-entry-11'):
    assert findings.get(name) == {'weak', 'reused'}, findings
assert 'e2e-entry-9' not in findings, findings
" "$output"
    run ! "$RBW" audit --fail
}

@test "audit --hibp must flag a known-breached password" {
    # opt-in: talks to the real Have I Been Pwned range API
    [ "${RBW_E2E_HIBP:-}" = 1 ] || skip "set RBW_E2E_HIBP=1 to query api.pwnedpasswords.com"
    run --separate-stderr "$RBW" audit --hibp --json
    [ "$status" -eq 0 ]
    python3 -c "
import json, sys
findings = {f['name']: f['issues'] for f in json.loads(sys.argv[1])}
breached = [i for i in findings['e2e-entry-10'] if i['kind'] == 'breached']
assert breached and breached[0]['count'] > 0, findings
" "$output"
}

@test "bank accounts, driver's licenses and passports must keep every field" {
    # Every field gets a value of its own.
    for TYPE in bankaccount driverslicense passport; do
        "$RBW" template "item.$TYPE" | python3 -c "
import json, sys
item = json.load(sys.stdin)
item['name'] = 'e2e-$TYPE'
item['fields'] = []
for name in item['data']:
    if name != 'type':
        item['data'][name] = 'value of ' + name
json.dump(item, sys.stdout)
" >"$BATS_TEST_TMPDIR/$TYPE.json"
        "$RBW" add --json <"$BATS_TEST_TMPDIR/$TYPE.json"
    done
    "$RBW" sync

    check() {
        python3 - "$BATS_TEST_TMPDIR/$1.json" "$("$RBW" get --json "e2e-$1")" <<'PYEOF'
import json, sys
wanted = json.load(open(sys.argv[1]))["data"]
found = json.loads(sys.argv[2])["data"]
wanted.pop("type"), found.pop("type")
assert found == wanted, (found, wanted)
PYEOF
    }
    for TYPE in bankaccount driverslicense passport; do check "$TYPE"; done
    [ "$("$RBW" get --field iban e2e-bankaccount)" = "value of iban" ]
    [ "$("$RBW" get e2e-passport)" = "value of passport_number" ]

    # Changing one field leaves the others alone.
    echo '{"data": {"surname": "changed"}}' | "$RBW" edit --patch e2e-passport
    "$RBW" sync
    [ "$("$RBW" get --field surname e2e-passport)" = "changed" ]
    [ "$("$RBW" get --field given_name e2e-passport)" = "value of given_name" ]
    echo '{"data": {"surname": "value of surname"}}' | "$RBW" edit --patch e2e-passport

    # A backup holds them completely, in both formats.
    "$RBW" backup "$BATS_TEST_TMPDIR/backups"
    [ -e "$BATS_TEST_TMPDIR/backups/LAST_BACKUP" ]
    for FORMAT in rbw bitwarden-json; do
        "$RBW" export --format "$FORMAT" --output "$BATS_TEST_TMPDIR/$FORMAT"
        python3 - "$BATS_TEST_TMPDIR/$FORMAT" <<'PYEOF'
import json, sys
path = sys.argv[1]
vault = json.load(open(path))
names = {"e2e-bankaccount", "e2e-driverslicense", "e2e-passport"}
key = "items" if "items" in vault else "entries"
vault[key] = [item for item in vault[key] if item["name"] in names]
assert len(vault[key]) == 3, vault[key]
json.dump(vault, open(path, "w"))
PYEOF
        for TYPE in bankaccount driverslicense passport; do
            "$RBW" remove --force -y "e2e-$TYPE"
        done
        "$RBW" import --format "$FORMAT" "$BATS_TEST_TMPDIR/$FORMAT"
        "$RBW" sync
        for TYPE in bankaccount driverslicense passport; do check "$TYPE"; done
    done
}

@test "export -> purge-vault -> import must restore an equivalent vault" {
    "$RBW" sync
    EXPORT_FILE="$(mktemp)"
    "$RBW" export --output "$EXPORT_FILE"
    NAMES_BEFORE="$(python3 -c "
import json
d = json.load(open('$EXPORT_FILE'))
print('\n'.join(sorted(e['name'] for e in d['entries'])))
")"
    echo "$PASSWORD" | "$RBW" purge-vault -y --stdin
    "$RBW" sync
    REMAINING="$("$RBW" list --include-trashed --include-archived --fields name | grep -c . || true)"
    [ "$REMAINING" -eq 0 ]
    "$RBW" import "$EXPORT_FILE"
    "$RBW" sync
    NAMES_AFTER="$("$RBW" list --include-trashed --include-archived --fields name | sort)"
    [ "$NAMES_AFTER" = "$NAMES_BEFORE" ]
}

@test "lock must actually block access, and a locked vault must auto-unlock via pinentry" {
    # Real pinentry needs a tty/DISPLAY, neither of which exist on a CI
    # runner -- so rather than skipping lock/unlock entirely, point rbw at
    # a fake pinentry that speaks just enough of the real Assuan-ish
    # protocol (see `src/pinentry.rs::getpin` and its own
    # `test_getpin_cancelled_when_client_disconnects` fake pinentry, which
    # this mirrors) to answer GETPIN with the real password
    # non-interactively. This exercises the real agent unlock-via-pinentry
    # code path instead of only the --stdin shortcut every other test in
    # this suite uses.
    FAKE_PINENTRY="$(mktemp)"
    cat >"$FAKE_PINENTRY" <<'SCRIPT'
#!/bin/sh
# Minimal pinentry stand-in: ack the startup greeting and every SET* command
# with OK, then answer GETPIN with the (baked-in at test setup) password.
printf 'OK\n'
while IFS= read -r line; do
    case "$line" in
        GETPIN)
            printf 'D %s\n' "__RBW_E2E_PINENTRY_PASSWORD__"
            printf 'OK\n'
            break
            ;;
        *)
            printf 'OK\n'
            ;;
    esac
done
SCRIPT
    sed -i "s/__RBW_E2E_PINENTRY_PASSWORD__/$PASSWORD/" "$FAKE_PINENTRY"
    chmod +x "$FAKE_PINENTRY"
    "$RBW" config set pinentry.command "$FAKE_PINENTRY"

    "$RBW" lock
    ! "$RBW" unlocked >/dev/null 2>&1

    ID1_AFTER_REIMPORT="$("$RBW" list e2e-entry-1 --fields id | head -1)"
    "$RBW" get --json "$ID1_AFTER_REIMPORT" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['data']['password'], 'no password after auto-unlock via fake pinentry'
"
    "$RBW" unlocked # must succeed now -- the fake pinentry unlock above should have left the vault unlocked
}

@test "get must pick fields and disambiguate entries by user, uri and exact name" {
    echo '{"name":"e2e-get","notes":"get notes","data":{"type":"login","username":"get-user","password":"get-pass","totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","uris":[{"uri":"https://login.e2e-get-domain.org/","match_type":null}]},"fields":[{"name":"get-field","value":"get-field-value","type":"text"}]}' | "$RBW" add --json
    echo '{"name":"e2e-get-dup","data":{"type":"login","username":"dup-1","password":"dup-pass-1"}}' | "$RBW" add --json
    echo '{"name":"e2e-get-dup","data":{"type":"login","username":"dup-2","password":"dup-pass-2"}}' | "$RBW" add --json
    echo '{"name":"e2e-get-dup-longer","data":{"type":"login","username":"dup-3","password":"dup-pass-3"}}' | "$RBW" add --json
    "$RBW" sync

    [ "$("$RBW" get e2e-get)" = "get-pass" ]
    [ "$("$RBW" get --field username e2e-get)" = "get-user" ]
    [ "$("$RBW" get --field notes e2e-get)" = "get notes" ]
    [ "$("$RBW" get --field get-field e2e-get)" = "get-field-value" ]
    "$RBW" get --list-fields e2e-get | grep -q get-field
    [[ "$("$RBW" code e2e-get)" =~ ^[0-9]{6}$ ]]

    [ "$("$RBW" get https://login.e2e-get-domain.org/)" = "get-pass" ]
    [ "$("$RBW" get e2e-get-dup --user dup-2)" = "dup-pass-2" ]
    run "$RBW" get e2e-get-dup
    [ "$status" -ne 0 ]
    [ "$("$RBW" get -e e2e-get-dup-longer)" = "dup-pass-3" ]
    [ "$("$RBW" get -i E2E-GET-DUP-LONGER)" = "dup-pass-3" ]
}

@test "search must find entries by name, username and uri" {
    "$RBW" search e2e-get-dup --fields name | grep -qx e2e-get-dup-longer
    "$RBW" search dup-3 --fields name | grep -qx e2e-get-dup-longer
    "$RBW" search e2e-get-domain.org --fields name | grep -qx e2e-get
    [ "$("$RBW" search e2e-get-dup --fields name | sort -u | wc -l)" -eq 2 ]
    [ -z "$("$RBW" search no-such-entry-anywhere)" ]
}

@test "edit must save a piped entry and keep the rest" {
    echo '{"name":"e2e-edit","notes":"edit notes","data":{"type":"login","username":"edit-user","password":"edit-pass"}}' | "$RBW" add --json
    "$RBW" sync
    # With stdin not a terminal, edit reads the new entry from it instead
    # of opening $EDITOR.
    echo '{"name":"e2e-edit","notes":"edit notes","data":{"type":"login","username":"edit-user","password":"edited-pass"}}' |
        "$RBW" edit --json e2e-edit
    "$RBW" sync
    [ "$("$RBW" get e2e-edit)" = "edited-pass" ]
    [ "$("$RBW" get --field username e2e-edit)" = "edit-user" ]
    [ "$("$RBW" get --field notes e2e-edit)" = "edit notes" ]
}

@test "inject and run must substitute bw:// references" {
    echo '{"name":"e2e-inject","data":{"type":"login","username":"inject-user","password":"inject-pass"}}' | "$RBW" add --json
    "$RBW" sync
    [ "$(echo 'u={{ bw://e2e-inject?field=username }} p=bw://e2e-inject' | "$RBW" inject)" = "u=inject-user p=inject-pass" ]

    TEMPLATE="$(mktemp)"
    RENDERED="$(mktemp)"
    echo 'pw={{ bw://e2e-inject }}' >"$TEMPLATE"
    "$RBW" inject --in-file "$TEMPLATE" --out-file "$RENDERED"
    [ "$(cat "$RENDERED")" = "pw=inject-pass" ]

    ENV_FILE="$(mktemp)"
    printf 'E2E_USER=bw://e2e-inject?field=username\nE2E_URL=https://u:bw://e2e-inject@host/\n' >"$ENV_FILE"
    [ "$("$RBW" run --env-file "$ENV_FILE" -- sh -c 'printf "%s %s" "$E2E_USER" "$E2E_URL"')" = "inject-user https://u:inject-pass@host/" ]
}

@test "send must support the full text and file lifecycle" {
    # The "Created Send" line goes to stderr, the link to stdout.
    OUT="$("$RBW" send create e2e-send-text --text 'send text one' --password send-pw --max-access-count 3 2>&1)"
    ID="$(echo "$OUT" | sed -n "s/^Created Send 'e2e-send-text' (\(.*\))$/\1/p")"
    [ -n "$ID" ]
    "$RBW" send list | grep -q "$ID"
    "$RBW" send view "$ID" | grep -q 'send text one'

    "$RBW" send edit "$ID" --name e2e-send-renamed --text 'send text two' --remove-password
    "$RBW" send view "$ID" | grep -q 'send text two'
    "$RBW" send list | grep "$ID" | grep -q e2e-send-renamed
    "$RBW" send link "$ID" | grep -q "^$BASE_URL/#/send/"

    SEND_FILE="$(mktemp)"
    head -c 1024 /dev/urandom >"$SEND_FILE"
    OUT="$("$RBW" send create --file "$SEND_FILE" 2>&1)"
    FILE_ID="$(echo "$OUT" | sed -n "s/^Created Send '.*' (\(.*\))$/\1/p")"
    [ -n "$FILE_ID" ]
    "$RBW" send list | grep -q "$FILE_ID"
    "$RBW" send view "$FILE_ID" >/dev/null

    "$RBW" send remove "$ID"
    "$RBW" send remove "$FILE_ID"
    ! "$RBW" send list | grep -q "$ID"
    ! "$RBW" send list | grep -q "$FILE_ID"
}

@test "org and collection lifecycle must work end to end" {
    "$RBW" org create e2e-org
    "$RBW" sync
    ORG_ID="$("$RBW" org list --json | python3 -c "import json,sys; print(next(o['id'] for o in json.load(sys.stdin) if o['name'] == 'e2e-org'))")"

    "$RBW" collection create e2e-collection --org-id "$ORG_ID"
    "$RBW" collection create e2e-collection-2 --org-id "$ORG_ID"
    "$RBW" sync
    "$RBW" collection list | grep -q e2e-collection-2

    # Entries enter an organization through import (add has no org option).
    echo '{"name":"e2e-org-entry","data":{"type":"login","username":"org-user","password":"org-pass"}}' | "$RBW" add --json
    "$RBW" sync
    ORG_IMPORT="$(mktemp)"
    "$RBW" export | python3 -c "
import json, sys
d = json.load(sys.stdin)
d['entries'] = [dict(e, name='e2e-org-imported') for e in d['entries'] if e['name'] == 'e2e-org-entry']
d['collections'] = []
print(json.dumps(d))
" >"$ORG_IMPORT"
    "$RBW" import "$ORG_IMPORT" --collection e2e-collection
    "$RBW" sync
    [ "$("$RBW" get --collection e2e-collection e2e-org-imported)" = "org-pass" ]
    [ "$("$RBW" get --org "$ORG_ID" e2e-org-imported)" = "org-pass" ]

    "$RBW" collection assign e2e-org-imported --collection e2e-collection-2 -y
    "$RBW" sync
    [ "$("$RBW" get --collection e2e-collection-2 e2e-org-imported)" = "org-pass" ]
    run "$RBW" get --collection e2e-collection e2e-org-imported
    [ "$status" -ne 0 ]

    "$RBW" collection assign e2e-org-imported --personal -y
    "$RBW" sync
    run "$RBW" get --org "$ORG_ID" e2e-org-imported
    [ "$status" -ne 0 ]
    [ "$("$RBW" get e2e-org-imported)" = "org-pass" ]

    # A personal entry moves into the organization of its collections,
    # keeping its notes, fields, TOTP and attachments.
    echo '{"name":"e2e-share","notes":"share notes","data":{"type":"login","username":"share-user","password":"share-pass","totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","uris":[{"uri":"https://share.e2e.example/","match_type":null}]},"fields":[{"name":"share-field","value":"share-value","type":"hidden"}]}' | "$RBW" add --json
    "$RBW" sync
    SHARE_ATTACH="$(mktemp)"
    head -c 4096 /dev/urandom >"$SHARE_ATTACH"
    "$RBW" attachment create e2e-share "$SHARE_ATTACH"
    "$RBW" sync
    SHARE_ID="$("$RBW" list e2e-share --fields id | head -1)"
    "$RBW" move e2e-share --to-collection e2e-collection -y
    "$RBW" sync
    [ "$("$RBW" get --org "$ORG_ID" e2e-share)" = "share-pass" ]
    [ "$("$RBW" get --collection e2e-collection e2e-share)" = "share-pass" ]
    [ "$("$RBW" get --org "$ORG_ID" --collection e2e-collection e2e-share)" = "share-pass" ]
    [ "$("$RBW" list e2e-share --fields id | head -1)" = "$SHARE_ID" ]
    "$RBW" get e2e-share --raw | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['notes'] == 'share notes', d
assert d['data']['username'] == 'share-user', d
assert d['data']['totp'], d
assert [(f['name'], f['value']) for f in d['fields']] == [('share-field', 'share-value')], d
assert [u['uri'] for u in d['data']['uris']] == ['https://share.e2e.example/'], d
"
    "$RBW" code e2e-share | grep -Eq '^[0-9]{6}$'
    # An edit must send the item's own key back (it has one if the account
    # uses V2 encryption), or everything in it becomes undecryptable.
    "$RBW" set -y --notes 'edited share notes' e2e-share
    "$RBW" sync
    [ "$("$RBW" get e2e-share)" = "share-pass" ]
    [ "$("$RBW" get --field notes e2e-share)" = "edited share notes" ]
    SHARE_DST="$(mktemp)"
    "$RBW" attachment get e2e-share --raw >"$SHARE_DST"
    cmp -s "$SHARE_ATTACH" "$SHARE_DST"

    # An organization item can be trashed, restored and deleted for good.
    # (Vaultwarden lets the owner do it on the user endpoints; where the
    # server refuses, rbw retries the admin ones, see the api unit tests.)
    "$RBW" remove -y "$SHARE_ID"
    "$RBW" sync
    "$RBW" list --trashed --fields id | grep -qx "$SHARE_ID"
    "$RBW" restore -y "$SHARE_ID"
    "$RBW" sync
    [ "$("$RBW" get --org "$ORG_ID" e2e-share)" = "share-pass" ]
    "$RBW" remove --force -y "$SHARE_ID"
    "$RBW" sync
    ! "$RBW" list --trashed --fields id | grep -qx "$SHARE_ID"
    ! "$RBW" get "$SHARE_ID" >/dev/null 2>&1

    # The browser extension does the same through its native host: the
    # item detail offers every organization's collections for a personal
    # item, and set_collections moves it. The host only answers a parent
    # enrolled in browser.clients, here python3.
    echo '{"name":"e2e-share-browser","data":{"type":"login","username":"b-user","password":"b-pass","uris":[{"uri":"https://browser.e2e.example/","match_type":null}]}}' | "$RBW" add --json
    "$RBW" sync
    BROWSER_ID="$("$RBW" list e2e-share-browser --fields id | head -1)"
    COLLECTION_ID="$("$RBW" collection list | awk -F '\t' '$2 == "e2e-collection" { print $1 }')"
    # Changing the configuration restarts (and so locks) the agent.
    "$RBW" config set browser.clients "{\"e2e\":{\"browser\":\"chromium\",\"extensions\":[\"e2e\"],\"executableRoots\":[\"$(dirname "$(python3 -c 'import os, sys; print(os.path.realpath(sys.executable))')")\"]}}"
    echo "$PASSWORD" | "$RBW" unlock --stdin
    python3 - "$RBW" "$BROWSER_ID" "$COLLECTION_ID" <<'PYEOF'
import json, struct, subprocess, sys
rbw, item, collection = sys.argv[1:]
host = subprocess.Popen([rbw, "native-messaging", "chrome-extension://e2e/"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def call(message):
    data = json.dumps(message).encode()
    host.stdin.write(struct.pack("@I", len(data)) + data)
    host.stdin.flush()
    length = struct.unpack("@I", host.stdout.read(4))[0]
    reply = json.loads(host.stdout.read(length))
    assert "error" not in reply, reply
    return reply["result"]
detail = call({"id": 1, "action": "detail", "item": item})
assert detail["org_id"] is None, detail["org_id"]
options = {o["id"]: o for o in detail["collection_options"]}
assert options[collection]["organization"] == "e2e-org", options
assert call({"id": 2, "action": "set_collections", "item": item, "collections": [collection]}) is True
detail = call({"id": 3, "action": "detail", "item": item})
assert detail["org_id"], detail
assert detail["collection_ids"] == [collection], detail["collection_ids"]
host.stdin.close()
host.wait()
PYEOF

    # A passkey the extension takes back, or whose browser goes away while it
    # is being saved, does not stay in the vault; one it replaced comes back.
    python3 - "$RBW" "$PASSWORD" <<'PYEOF'
import base64, json, struct, subprocess, sys
rbw, password = sys.argv[1:]
b64 = lambda data: base64.urlsafe_b64encode(data).rstrip(b"=").decode()
class Host:
    def __init__(self):
        self.process = subprocess.Popen([rbw, "native-messaging", "chrome-extension://e2e/"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    def send(self, message):
        data = json.dumps({"id": 1, **message}).encode()
        self.process.stdin.write(struct.pack("@I", len(data)) + data)
        self.process.stdin.flush()
    def read(self):
        return json.loads(self.process.stdout.read(struct.unpack("@I", self.process.stdout.read(4))[0]))
    def call(self, message):
        self.send(message)
        reply = self.read()
        assert "error" not in reply, reply
        return reply["result"]
    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=60)
def create(**more):
    return {"action": "passkey_create", "progress": True, "password": password, "origin": "https://passkey.e2e.example", "options": {
        "rp": {"name": "e2e passkey", "id": "passkey.e2e.example"},
        "user": {"id": b64(b"u" * 16), "name": "e2e-user", "displayName": "e2e"},
        "challenge": b64(b"c" * 32),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"userVerification": "preferred"}}, **more}
def stored():
    subprocess.run([rbw, "sync"], check=True)
    host = Host()
    found = host.call({"action": "passkey_candidates", "origin": "https://passkey.e2e.example", "options": {"rpId": "passkey.e2e.example", "challenge": b64(b"c" * 32)}})
    host.close()
    return sorted(entry["credential_id"] for entry in found["items"])
def saved(host, message):
    host.send(message)
    assert host.read() == {"id": 1, "progress": "saving"}
    reply = host.read()
    assert "error" not in reply, reply
    return reply["result"]["id"]
assert stored() == []
# Taken back.
host = Host()
new = saved(host, create())
assert len(stored()) == 1
assert host.call({"action": "passkey_discard", "credential": new}) is True
host.send({"action": "passkey_discard", "credential": new})
assert "error" in host.read()
host.close()
assert stored() == []
# The browser goes away while it is saved.
host = Host()
host.send(create())
assert host.read() == {"id": 1, "progress": "saving"}
host.close()
assert stored() == []
# Kept, then replaced by one that is taken back.
host = Host()
saved(host, create())
first = stored()
assert len(first) == 1
found = host.call({"action": "passkey_candidates", "origin": "https://passkey.e2e.example", "options": {"rpId": "passkey.e2e.example", "challenge": b64(b"c" * 32)}})["items"][0]
second = saved(host, create(item=found["id"], replace_credential=found["credential_id"]))
assert len(stored()) == 1 and stored() != first
assert host.call({"action": "passkey_discard", "credential": second}) is True
host.close()
assert stored() == first
PYEOF
    "$RBW" config unset browser.clients
    echo "$PASSWORD" | "$RBW" unlock --stdin
    "$RBW" sync
    [ "$("$RBW" get --collection e2e-collection e2e-share-browser)" = "b-pass" ]

    # An entry more people can see only follows one that allows it.
    echo '{"name":"e2e-leader","data":{"type":"login","username":"lead","password":"lead-1"}}' | "$RBW" add --json
    "$RBW" sync
    run "$RBW" follows set e2e-share-browser --leader e2e-leader
    [ "$status" -ne 0 ]
    [[ "$output" == *--allow-wider* ]]
    [ "$("$RBW" get e2e-share-browser)" = "b-pass" ]
    "$RBW" follows set e2e-share-browser --leader e2e-leader --allow-wider
    "$RBW" sync
    [ "$("$RBW" get e2e-share-browser)" = "lead-1" ]
    echo '{"data":{"password":"lead-2"}}' | "$RBW" edit --patch e2e-leader
    "$RBW" sync
    [ "$("$RBW" get e2e-share-browser)" = "lead-2" ]
    "$RBW" get --raw e2e-leader | grep -q dev.pschmitt.rbw.follower.1
    "$RBW" follows unset e2e-share-browser
    "$RBW" sync
    ! "$RBW" get --raw e2e-leader | grep -q dev.pschmitt.rbw.follower
    run "$RBW" follows set e2e-share-browser --leader e2e-leader
    [ "$status" -ne 0 ]

    "$RBW" collection delete e2e-collection --org-id "$ORG_ID" -y
    "$RBW" sync
    ! "$RBW" collection list | grep -qx e2e-collection

    echo "$PASSWORD" | "$RBW" org delete --org-id "$ORG_ID" -y --stdin
    "$RBW" sync
    ! "$RBW" org list | grep -q e2e-org
}

@test "mirror must copy one account's vault into another" {
    "$REPO_ROOT/target/debug/examples/e2e_register_account" \
        --base-url "$BASE_URL" --email e2e-mirror@example.com \
        --password "$PASSWORD" --name "rbw e2e mirror"
    "$RBW" account add e2e-mirror --email e2e-mirror@example.com --base-url "$BASE_URL"
    echo "$PASSWORD" | "$RBW" -a e2e-mirror login --stdin
    echo "$PASSWORD" | "$RBW" -a e2e-mirror unlock --stdin

    "$RBW" mirror --from e2e --to e2e-mirror --dry-run
    [ -z "$("$RBW" -a e2e-mirror list)" ]

    "$RBW" mirror --from e2e --to e2e-mirror -y
    "$RBW" -a e2e-mirror sync
    [ "$("$RBW" -a e2e-mirror get e2e-inject)" = "inject-pass" ]
    [ "$("$RBW" -a e2e-mirror get --field username e2e-get)" = "get-user" ]
    # mirror skips trashed entries by design.
    diff <("$RBW" -a e2e list --include-archived --fields name | cut -f1 | sort) \
        <("$RBW" -a e2e-mirror list --include-archived --fields name | cut -f1 | sort)
}

@test "move and copy must transfer an entry between accounts" {
    echo '{"name":"e2e-move","data":{"type":"login","username":"mv-user","password":"mv-pass"}}' | "$RBW" -a e2e add --json
    echo '{"name":"e2e-move-keep","data":{"type":"login","username":"kp-user","password":"kp-pass"}}' | "$RBW" -a e2e add --json
    "$RBW" -a e2e sync

    # copy keeps the original.
    "$RBW" -a e2e copy -y --to e2e-mirror e2e-move-keep
    "$RBW" -a e2e-mirror sync
    [ "$("$RBW" -a e2e-mirror get e2e-move-keep)" = "kp-pass" ]
    [ "$("$RBW" -a e2e get e2e-move-keep)" = "kp-pass" ]
    # An entry already there stops the move/copy and leaves the original.
    ! "$RBW" -a e2e move -y --to e2e-mirror e2e-move-keep
    [ "$("$RBW" -a e2e get e2e-move-keep)" = "kp-pass" ]

    # move trashes the original by default.
    "$RBW" -a e2e mv -y --to e2e-mirror e2e-move
    "$RBW" -a e2e-mirror sync
    [ "$("$RBW" -a e2e-mirror get e2e-move)" = "mv-pass" ]
    ! "$RBW" -a e2e get e2e-move
    "$RBW" -a e2e list --trashed --fields name | grep -q '^e2e-move'

    # --delete removes it for good.
    echo '{"name":"e2e-move-del","data":{"type":"login","username":"dl-user","password":"dl-pass"}}' | "$RBW" -a e2e add --json
    "$RBW" -a e2e move -y --delete --to e2e-mirror e2e-move-del
    "$RBW" -a e2e sync
    [ "$("$RBW" -a e2e-mirror get e2e-move-del)" = "dl-pass" ]
    ! "$RBW" -a e2e list --trashed --fields name | grep -q '^e2e-move-del'
}

@test "config and account commands must read and write settings" {
    [ "$("$RBW" config get baseUrl)" = "$BASE_URL" ]
    [ "$("$RBW" config get email)" = "$EMAIL" ]
    "$RBW" account list | grep -q '^e2e\*'
    "$RBW" account list | grep -q '^e2e-mirror'

    "$RBW" -a e2e-mirror config set uiUrl https://ui.example.com
    [ "$("$RBW" -a e2e-mirror config get uiUrl)" = "https://ui.example.com" ]
    "$RBW" -a e2e-mirror config unset uiUrl
    run "$RBW" -a e2e-mirror config get uiUrl
    [[ "$output" == *"not set"* ]]

    "$RBW" account remove e2e-mirror
    ! "$RBW" account list | grep -q '^e2e-mirror'
}

@test "export-info, version and completions must work" {
    EXPORT_FILE="$(mktemp)"
    "$RBW" export --output "$EXPORT_FILE"
    COUNT="$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))['entries']))" "$EXPORT_FILE")"
    "$RBW" export-info --json "$EXPORT_FILE" | python3 -c "
import json, sys
info = json.load(sys.stdin)
assert $COUNT in [v for v in info.values() if isinstance(v, int)], info
"
    "$RBW" version | grep -q "rbw"
    for shell in bash zsh fish; do
        [ -n "$("$RBW" completions "$shell")" ]
    done
}

@test "security unlock must report and validate native unlock setup" {
    # Neither a keyring nor Termux exists on CI, so only what doesn't need
    # one is covered here.
    "$RBW" security unlock status | grep -q "No native unlock is configured"
    run "$RBW" security unlock enroll --termux --fingerprint
    [ "$status" -ne 0 ]
    run "$RBW" security unlock enroll --keyring --validity 60
    [ "$status" -ne 0 ]
    run "$RBW" security unlock enroll --termux --keyring
    [ "$status" -ne 0 ]
    # Store/broker combinations are rejected before any password prompt.
    run "$RBW" security unlock enroll --secure-boot
    [ "$status" -ne 0 ]
    [[ "$output" == *"--secure-boot needs --store tpm2"* ]]
    run "$RBW" security unlock enroll --broker --store keyring
    [ "$status" -ne 0 ]
    [[ "$output" == *"not the keyring"* ]]
    run "$RBW" security unlock enroll --termux --broker
    [ "$status" -ne 0 ]
    run env RBW_UNLOCKD_SOCKET=/nonexistent/rbw-unlockd.sock "$RBW" security unlock enroll --broker
    [ "$status" -ne 0 ]
    [[ "$output" == *"needs the rbw-unlockd service"* ]]
    "$RBW" security unlock remove -y | grep -q "No native unlock is configured"
}

@test "--fzf must pick among ambiguous matches with fzf" {
    echo '{"name":"e2e-fzf","data":{"type":"login","username":"fzf-1","password":"fzf-pass-1"}}' | "$RBW" add --json
    echo '{"name":"e2e-fzf","data":{"type":"login","username":"fzf-2","password":"fzf-pass-2"}}' | "$RBW" add --json
    "$RBW" sync
    run "$RBW" get e2e-fzf
    [ "$status" -ne 0 ]
    [[ "$output" == *"multiple entries found"* ]]

    # `show --mask` hides the password (and its length) but not the user.
    output="$("$RBW" show --mask --user fzf-1 e2e-fzf)"
    [[ "$output" == *"fzf-1"* ]]
    [[ "$output" == *"••••••••"* ]]
    [[ "$output" != *"fzf-pass-1"* ]]
    # Structured output is masked the same way, and commands that exist to
    # output a secret refuse.
    output="$("$RBW" show --mask --json --user fzf-1 e2e-fzf)"
    [[ "$output" == *"fzf-1"* ]]
    [[ "$output" != *"fzf-pass-1"* ]]
    run "$RBW" --no-secrets get --user fzf-1 e2e-fzf
    [ "$status" -ne 0 ]
    [[ "$output" == *"--redact"* ]]
    [ "$("$RBW" --redact get --field username --user fzf-1 e2e-fzf)" = "fzf-1" ]

    # Stand-in fzf: records how it was called, picks the candidate whose
    # username (fourth column) is $FAKE_FZF_USER, or exits like a cancel,
    # and runs the preview for the pick like fzf would.
    FAKE_BIN="$(mktemp -d)"
    cat >"$FAKE_BIN/fzf" <<'SCRIPT'
#!/bin/sh
printf '%s\n' "$*" "$FZF_DEFAULT_OPTS" >"$FAKE_FZF_LOG"
[ -n "$FAKE_FZF_USER" ] || exit 130
line="$(awk -F '\t' -v user="$FAKE_FZF_USER" '$4 == user')"
id="$(printf '%s' "$line" | cut -f1)"
account="$(printf '%s' "$line" | cut -f2)"
preview="$(printf '%s' "$4" | sed "s/{1}/'$id'/; s/{2}/'$account'/")"
sh -c "$preview" >"$FAKE_FZF_PREVIEW" 2>&1
printf '%s\n' "$line"
SCRIPT
    chmod +x "$FAKE_BIN/fzf"
    export FAKE_FZF_LOG="$(mktemp)" FAKE_FZF_PREVIEW="$(mktemp)"

    [ "$(PATH="$FAKE_BIN:$PATH" FAKE_FZF_USER=fzf-2 RBW_FZF_OPTS='--height=40%' "$RBW" get --fzf e2e-fzf)" = "fzf-pass-2" ]
    grep -q -- '--select-1' "$FAKE_FZF_LOG"
    grep -q -- '--height=40%' "$FAKE_FZF_LOG"
    grep -q -- '--with-nth=3..' "$FAKE_FZF_LOG"
    grep -q 'CLICOLOR_FORCE=1 .* show --mask {1}' "$FAKE_FZF_LOG"
    grep -q 'fzf-2' "$FAKE_FZF_PREVIEW"
    grep -q '••••••••' "$FAKE_FZF_PREVIEW"
    ! grep -q 'fzf-pass-2' "$FAKE_FZF_PREVIEW"

    # `config set`/`unset` stop the agent, hence the unlocks.
    "$RBW" config set fzf.options -- '--layout=reverse'
    [ "$("$RBW" config get fzf.options)" = "--layout=reverse" ]
    echo "$PASSWORD" | "$RBW" unlock --stdin
    [ "$(PATH="$FAKE_BIN:$PATH" FAKE_FZF_USER=fzf-1 "$RBW" get --fzf --field username e2e-fzf)" = "fzf-1" ]
    grep -q -- '--layout=reverse' "$FAKE_FZF_LOG"
    "$RBW" config unset fzf.options
    echo "$PASSWORD" | "$RBW" unlock --stdin

    run env PATH="$FAKE_BIN:$PATH" FAKE_FZF_USER= "$RBW" get --fzf e2e-fzf
    [ "$status" -ne 0 ]
    [[ "$output" == *"cancelled"* ]]

    EMPTY_BIN="$(mktemp -d)"
    run env PATH="$EMPTY_BIN" "$RBW" get --fzf e2e-fzf
    [ "$status" -ne 0 ]
    [[ "$output" == *"isn't in PATH"* ]]

    # fzf.enabled only applies on a terminal; scripts keep the error.
    "$RBW" config set fzf.enabled true
    echo "$PASSWORD" | "$RBW" unlock --stdin
    run env PATH="$FAKE_BIN:$PATH" FAKE_FZF_USER=fzf-1 "$RBW" get e2e-fzf
    "$RBW" config unset fzf.enabled
    echo "$PASSWORD" | "$RBW" unlock --stdin
    [ "$status" -ne 0 ]
    [[ "$output" == *"multiple entries found"* ]]
}

# `rbw security` changes the account's master password, so these tests run
# last and pass the current password on to each other via save().
NEW_PASSWORD_1="E2eNewPassword456!"
NEW_PASSWORD_2="E2eRotatedPassword789!"

# Hash of the whole decrypted vault (entries incl. archived/trashed ones,
# attachment contents and send contents), minus the dates that a
# re-encryption legitimately bumps.
vault_digest() {
    "$RBW" sync >/dev/null
    {
        "$RBW" export | python3 -c "
import json, sys
def strip(v):
    if isinstance(v, dict):
        return {k: strip(x) for k, x in v.items() if k not in ('revision_date', 'exported_at')}
    if isinstance(v, list):
        return [strip(x) for x in v]
    return v
print(json.dumps(strip(json.load(sys.stdin)), sort_keys=True))
"
        "$RBW" attachment get e2e-security-note -o - | sha256sum
        "$RBW" send list | awk '{print $1}' | while read -r id; do
            "$RBW" send view "$id"
        done
    } | sha256sum | cut -d' ' -f1
}

# Logs in from scratch, with no local state left over.
fresh_login() {
    "$RBW" stop-agent --kill >/dev/null 2>&1 || true
    "$RBW" purge -y >/dev/null 2>&1
    echo "$1" | "$RBW" login --stdin && echo "$1" | "$RBW" unlock --stdin
}

@test "security change-password must keep the vault and only accept the new password" {
    echo '{"name":"e2e-security-login","folder":"e2e-security-folder","notes":"n","data":{"type":"login","username":"u","password":"p1","totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","uris":[{"uri":"https://security.example.com","match_type":null}]},"fields":[{"name":"f","value":"v","type":"hidden"}]}' | "$RBW" add --json
    echo p2 | "$RBW" set e2e-security-login --password-stdin -y
    printf 'note body\n' | "$RBW" add --secure-note e2e-security-note
    ATTACH_SRC="$(mktemp)"
    head -c 2048 /dev/urandom >"$ATTACH_SRC"
    "$RBW" attachment create e2e-security-note "$ATTACH_SRC"
    echo '{"name":"e2e-security-archived","data":{"type":"login","username":"a","password":"a"}}' | "$RBW" add --json
    "$RBW" archive -y e2e-security-archived
    echo 'send body' | "$RBW" send create e2e-security-send --stdin
    BEFORE="$(vault_digest)"
    save DIGEST "$BEFORE"

    run "$RBW" security change-password -y --stdin <<<"wrong-password
$NEW_PASSWORD_1"
    [ "$status" -ne 0 ]
    [[ "$output" == *"incorrect"* ]]

    printf '%s\n%s\n' "$PASSWORD" "$NEW_PASSWORD_1" |
        "$RBW" security change-password -y --stdin --hint "e2e hint"
    save PASSWORD "$NEW_PASSWORD_1"
    "$RBW" unlocked
    [ "$(vault_digest)" = "$BEFORE" ]

    # Not `! fresh_login`: bats still fails the test on an error inside a
    # negated function call.
    run fresh_login "$PASSWORD"
    [ "$status" -ne 0 ]
    fresh_login "$NEW_PASSWORD_1"
    [ "$(vault_digest)" = "$BEFORE" ]
}

@test "security kdf must switch to argon2id and keep the vault" {
    "$RBW" security kdf | grep -q '^kdf: pbkdf2$'
    run "$RBW" security kdf --kdf argon2id --memory 8
    [ "$status" -ne 0 ]

    "$RBW" security kdf --kdf argon2id -y --stdin <<<"$PASSWORD"
    "$RBW" security kdf | grep -q '^kdf: argon2id$'
    [ "$(vault_digest)" = "$DIGEST" ]

    fresh_login "$PASSWORD"
    "$RBW" security kdf | grep -q '^memory: 64 MiB$'
    [ "$(vault_digest)" = "$DIGEST" ]
}

@test "security rotate-key must re-encrypt the vault without changing its contents" {
    # Other accounts (e.g. the mirror test's) have their own db file.
    DB="$(ls "$HOME"/.cache/rbw/*"$EMAIL".json)"
    ENCRYPTED_BEFORE="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['protected_private_key'])" "$DB")"

    "$RBW" security rotate-key -y --stdin <<<"$PASSWORD"
    "$RBW" unlocked
    [ "$(vault_digest)" = "$DIGEST" ]
    ENCRYPTED_AFTER="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['protected_private_key'])" "$DB")"
    [ "$ENCRYPTED_AFTER" != "$ENCRYPTED_BEFORE" ]

    fresh_login "$PASSWORD"
    [ "$(vault_digest)" = "$DIGEST" ]
}

@test "security change-password --rotate-key must do both in one go" {
    run "$RBW" security change-password --rotate-key --hint x -y --stdin </dev/null
    [ "$status" -ne 0 ]

    printf '%s\n%s\n' "$PASSWORD" "$NEW_PASSWORD_2" |
        "$RBW" security change-password --rotate-key -y --stdin
    [ "$(vault_digest)" = "$DIGEST" ]

    # Not `! fresh_login`: bats still fails the test on an error inside a
    # negated function call.
    run fresh_login "$PASSWORD"
    [ "$status" -ne 0 ]
    fresh_login "$NEW_PASSWORD_2"
    save PASSWORD "$NEW_PASSWORD_2"
    [ "$(vault_digest)" = "$DIGEST" ]
}

@test "security upgrade-encryption must switch to V2 encryption and keep the vault and the session" {
    is_v2() {
        python3 -c "
import json, sys
db = json.load(open(sys.argv[1]))
assert db['protected_private_key'].startswith('7.'), 'private key is not V2'
assert db['protected_signing_key'].startswith('7.'), 'no signing key'
assert db['security_state'], 'no security state'
own = [e for e in db['entries'] if not e['org_id']]
assert own and all(e['blob'] for e in own), 'items are not sealed'
" "$(ls "$HOME"/.cache/rbw/*"$EMAIL".json)"
    }
    if [ -z "${E2E_V2:-}" ]; then
        run "$RBW" security upgrade-encryption -y --stdin <<<"wrong-password"
        [ "$status" -ne 0 ]

        # A second client that is unlocked during the upgrade must be able
        # to go on, without its password.
        H2="$(mktemp -d)"
        second() { HOME="$H2" RBW_PROFILE=e2e-upgrade-second "$RBW" "$@"; }
        second account add e2e --email "$EMAIL" --base-url "$BASE_URL" --primary
        second login --stdin <<<"$PASSWORD"
        second unlock --stdin <<<"$PASSWORD"

        "$RBW" security upgrade-encryption -y --stdin <<<"$PASSWORD"
        "$RBW" unlocked # not logged out, unlike by a key rotation

        second sync
        second unlocked
        [ "$(second get --field username e2e-security-archived)" = "a" ]
        second set -y --username a2 e2e-security-archived
        "$RBW" sync
        [ "$("$RBW" get --field username e2e-security-archived)" = "a2" ]
        "$RBW" set -y --username a e2e-security-archived
        "$RBW" sync
        second lock
        second sync
        second unlock --stdin <<<"$PASSWORD"
        [ "$(second get --field username e2e-security-archived)" = "a" ]
        second stop-agent --kill >/dev/null 2>&1 || true
    fi
    is_v2
    [ "$(vault_digest)" = "$DIGEST" ]
    run "$RBW" security upgrade-encryption -y --stdin <<<"$PASSWORD"
    [ "$status" -eq 0 ]
    [[ "$output" == *"already"* ]]

    fresh_login "$PASSWORD"
    [ "$(vault_digest)" = "$DIGEST" ]

    # Changing an item, and adding one, keeps them sealed and readable.
    "$RBW" set -y --notes "sealed notes" e2e-security-archived
    echo '{"name":"e2e-sealed","notes":"n","data":{"type":"login","username":"u","password":"p","uris":[{"uri":"https://sealed-item.example.net"}]}}' |
        "$RBW" add --json
    "$RBW" sync
    is_v2
    [ "$("$RBW" get --field notes e2e-security-archived)" = "sealed notes" ]
    [ "$("$RBW" get e2e-sealed)" = "p" ]
    [ "$("$RBW" get --field username https://sealed-item.example.net)" = "u" ]

    # And so does another key rotation.
    BEFORE="$(vault_digest)"
    "$RBW" security rotate-key -y --stdin <<<"$PASSWORD"
    is_v2
    [ "$(vault_digest)" = "$BEFORE" ]
}

# Unlocking an account must also unlock the accounts whose master password is
# stored in its vault (`unlock.credentials`): the agent starts a background
# `rbw unlock --credentials-only` for each, so this goes through the real
# agent -> CLI -> agent round trip rather than a mock.
wait_for_unlocked() {
    local account="$1" attempt
    for attempt in $(seq 1 30); do
        "$RBW" --account "$account" unlocked >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

@test "unlocking an account must unlock the accounts that follow it, unless they opt out" {
    FOLLOWER_EMAIL="follower@example.com"
    FOLLOWER_PASSWORD="FollowerPassword123!"
    "$REPO_ROOT/target/debug/examples/e2e_register_account" \
        --base-url "$BASE_URL" --email "$FOLLOWER_EMAIL" \
        --password "$FOLLOWER_PASSWORD" --name "rbw e2e follower"
    "$RBW" account add follower --email "$FOLLOWER_EMAIL" --base-url "$BASE_URL"
    echo "$FOLLOWER_PASSWORD" | "$RBW" --account follower login --stdin

    # The follower's master password lives in the primary account's vault.
    "$RBW" --account e2e generate e2e-follower-login follower --length 12 >/dev/null
    "$RBW" --account e2e sync
    ID="$("$RBW" --account e2e list e2e-follower-login --fields id | head -1)"
    "$RBW" --account e2e set -y --password "$FOLLOWER_PASSWORD" "$ID"
    "$RBW" --account e2e sync
    "$RBW" account set follower \
        --credential-source-account e2e \
        --credential-source-item e2e-follower-login

    "$RBW" lock
    run "$RBW" --account follower unlocked
    [ "$status" -ne 0 ]

    echo "$PASSWORD" | "$RBW" unlock --stdin
    wait_for_unlocked follower

    # An account that opted out of being unlocked on its own stays locked.
    "$RBW" lock
    "$RBW" account set follower --unlock never
    echo "$PASSWORD" | "$RBW" unlock --stdin
    sleep 8
    run "$RBW" --account follower unlocked
    [ "$status" -ne 0 ]
    "$RBW" account set follower --unlock on-demand
}

# The unlock the agent runs in the background for a follower can outlive it.
# It must not start a new agent then: `rbw stop-agent` has to be final.
@test "a background unlock must not bring a stopped agent back" {
    "$RBW" stop-agent --kill
    run env RBW_NO_AGENT_START=1 "$RBW" --account follower unlock --credentials-only
    [ "$status" -ne 0 ]
    [[ "$output" == *"rbw-agent is not running"* ]]
    run "$RBW" unlocked
    [[ "$output" == *"agent not running"* ]]

    for _ in $(seq 1 5); do
        echo "$PASSWORD" | "$RBW" unlock --stdin
        "$RBW" stop-agent --kill
        sleep 1
        run "$RBW" unlocked
        [[ "$output" == *"agent not running"* ]]
    done
    echo "$PASSWORD" | "$RBW" unlock --stdin
}

@test "agent restart keeps the vault unlocked; --lock locks it" {
    agent_pid() {
        "$RBW" status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["agent"]["pid"])'
    }
    echo "$PASSWORD" | "$RBW" unlock --stdin
    "$RBW" generate e2e-reexec-entry e2e-user --length 20 >/dev/null
    "$RBW" sync
    BEFORE_PID="$(agent_pid)"
    BEFORE="$("$RBW" get e2e-reexec-entry | sha256sum)"

    # Replaced in place: same process, keys handed over, no unlock needed.
    "$RBW" agent restart
    [ "$(agent_pid)" = "$BEFORE_PID" ]
    "$RBW" unlocked
    [ "$("$RBW" get e2e-reexec-entry | sha256sum)" = "$BEFORE" ]
    "$RBW" agent restart --if-outdated
    "$RBW" unlocked

    "$RBW" agent restart --lock
    [ "$(agent_pid)" != "$BEFORE_PID" ]
    run "$RBW" unlocked
    [ "$status" -ne 0 ]
    echo "$PASSWORD" | "$RBW" unlock --stdin
}

@test "the API must sign with a tracked passkey counter without reusing one" {
    b64() { basenc --base64url -w0 | tr -d =; }
    ORIGIN="https://signing.e2e.example"
    PORT=24871  # The default listener.
    "$RBW" api enable
    echo "$PASSWORD" | "$RBW" unlock --stdin
    CHALLENGE="$(printf 'c%.0s' {1..32} | b64)"
    python3 -c '
import json, sys
print(json.dumps({"rp": {"name": "e2e", "id": "signing.e2e.example"},
    "user": {"id": "dXNlcg", "name": "sign-user", "displayName": "e2e"},
    "challenge": sys.argv[1], "pubKeyCredParams": [{"type": "public-key", "alg": -7}]}))' "$CHALLENGE" |
        "$RBW" passkey create --origin "$ORIGIN" --new >/dev/null
    "$RBW" sync
    "$RBW" passkey counter --rp-id signing.e2e.example --set 5
    "$RBW" sync

    CLIENT="$("$RBW" api client create signing | grep -Eo '\([a-f0-9]+\)' | head -1 | tr -d '()')"
    "$RBW" api grant "$CLIENT" --account e2e --item-id @all --field passkey
    PKI="$(dirname "$(find "$HOME" -name "client-$CLIENT.pem" | head -1)")"
    DB="$(find "$HOME/.cache" -name '*e2e%40example.com.json' -o -name '*e2e@example.com.json' | head -1)"
    [ -f "$DB" ]

    python3 - "$PORT" "$PKI" "$CLIENT" "$ORIGIN" "$CHALLENGE" "$DB" <<'PYEOF'
import base64, json, shutil, ssl, sys, time, urllib.request
port, pki, client, origin, challenge, db = sys.argv[1:]
context = ssl.create_default_context(cafile=f"{pki}/ca.pem")
context.load_cert_chain(f"{pki}/client-{client}.pem", f"{pki}/client-{client}-key.pem")
def call(path, body=None):
    request = urllib.request.Request(f"https://localhost:{port}{path}", headers={"Content-Type": "application/json", "X-Rbw-Account": "e2e"},
        data=None if body is None else json.dumps(body).encode())
    with urllib.request.urlopen(request, context=context, timeout=60) as answer:
        return json.load(answer)
item, = call("/v1/passkeys?rp_id=signing.e2e.example")["items"]
credential, = item["credentials"]
assert credential["user"] == item["passkey_user"] == "sign-user", item
def sign():
    start = time.monotonic()
    signed = call("/v1/passkeys/assert", {"rpId": "signing.e2e.example", "origin": origin, "challenge": challenge,
        "itemId": item["id"], "allowCredentials": [credential["id"]], "userVerified": True})
    assert signed["id"] == credential["id"], signed
    data = signed["response"]["authenticatorData"]
    count = int.from_bytes(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))[33:37], "big")
    assert count == signed["counter"], (count, signed["counter"])
    print(f"counter {count} in {time.monotonic() - start:.2f}s", file=sys.stderr)
    return count
# Right after each other: the second waits for the first one's sync.
assert [sign() for _ in range(4)] == [6, 7, 8, 9]
time.sleep(3)
# A local vault the server is ahead of: refused, synced, signed.
shutil.copy(db, db + ".old")
assert sign() == 10
time.sleep(3)
shutil.move(db + ".old", db)
assert sign() == 11
time.sleep(3)
PYEOF
    "$RBW" sync
    "$RBW" passkey counter --rp-id signing.e2e.example | grep -q 11
    "$RBW" api disable
    echo "$PASSWORD" | "$RBW" unlock --stdin
}
