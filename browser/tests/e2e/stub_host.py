#!/usr/bin/env python3
"""Fake org.rbw.browser native host with canned test data (no real vault)."""
import json, os, struct, sys, time

LOGIN = {"id": "login-1", "name": "Test Login", "username": "alice", "iconOrigin": None, "matched": True, "type": "login", "passkeys": 0, "favorite": False, "folder": None, "archived": False, "deleted": False, "protected": False}
CARD = {"id": "card-1", "name": "Test Visa", "username": "Visa, •1111", "iconOrigin": None, "matched": False, "type": "card", "passkeys": 0, "favorite": False, "folder": None, "archived": False, "deleted": False, "protected": False}
# What the item editor must hand back unchanged, and two follow candidates that look the same.
EDITED = {"cipher": {"name": "Other Login 7", "notes": "one\r\ntwo", "data": {"type": "login", "username": "user7", "password": "pw", "uris": []}, "fields": [
        {"name": "pem", "value": "a\r\nb\r\n", "type": "text"}, {"name": "hidden lines", "value": "s1\ns2", "type": "hidden"},
        {"name": "dev.pschmitt.rbw.tags", "value": "x\ny", "type": "text"}]},
    "revision": "r1", "passkeys": [], "history": [], "account": "test", "org_id": None, "collection_ids": [], "collection_options": [],
    "item_data": {"fields": [2]},
    "relations": {"follows": {"leader": {"id": "lead-1", "name": "Leader"}, "status": "drifted"}},
    "follow_candidates": [{"id": "aaaaaaaa-1", "name": "Twin", "user": "me"}, {"id": "bbbbbbbb-2", "name": "Twin", "user": "me"}]}
generated = set()  # Logins saved with a generated password.
saved_logins = {}
log_path = os.environ.get("RBW_E2E_LOG", sys.argv[0] + ".log")
log = open(log_path, "a")
# The first host the browser starts is an old one left over from before an
# upgrade; the extension should replace it with a fresh (current) one.
first = not os.path.exists(log_path + ".spawned")
open(log_path + ".spawned", "a").close()
host_version = "0.0.1" if first else "999.0.0"
log.write(f"spawn:{host_version}\n"); log.flush()

def reply(message):
    data = json.dumps(message).encode()
    sys.stdout.buffer.write(struct.pack("@I", len(data)) + data); sys.stdout.buffer.flush()

while True:
    header = sys.stdin.buffer.read(4)
    if len(header) < 4: break
    request = json.loads(sys.stdin.buffer.read(struct.unpack("@I", header)[0]))
    action = request.get("action"); log.write(f"{action}:{request.get('item') or ''}\n"); log.flush()
    if action in ("save", "save_in_collections", "sync_follows", "follow", "passkey_discard"):
        with open(log_path + ".requests", "a") as requests: requests.write(json.dumps(request) + "\n")
    if action == "set_collections": log.write(f"collections:{','.join(request.get('collections') or [])}\n"); log.flush()
    if action == "copy": log.write(f"copy-field:{request.get('field')}\n"); log.flush()
    if action == "mutate":
        log.write(f"mutation:{request.get('mutation')}:{request.get('item')}\n"); log.flush()
        time.sleep(0.5)
        if request.get("mutation") == "delete" and request.get("item") == os.environ.get("RBW_E2E_FAIL_ITEM"):
            reply({"id": request["id"], "error": "Test failure"}); continue
    if action == "status": result = {"unlocked": True, "accounts": ["test"], "primary": "test", "hostVersion": host_version, "staleAgent": None}
    elif action == "search":
        logins = [LOGIN] + [{**LOGIN, "id": f"login-{n}", "name": f"Other Login {n}", "username": f"user{n}"} for n in range(2, 8)] + [{**LOGIN, "id": item, "name": cipher["name"], "username": cipher["data"]["username"]} for item, cipher in saved_logins.items()] + ([{**LOGIN, "id": "login-share", "name": "Share Login", "username": "bob"}] if "share" in (request.get("query") or "").lower() else [])
        items = [CARD] if request.get("kind") == "card" else logins if request.get("kind") in (None, "login") else []
        query = (request.get("query") or "").lower()
        log.write(f"query:{query.replace(' ', '_')}\n"); log.flush()
        items = [item for item in items if query in f"{item['name']} {item['username']}".lower()]
        result = {"items": items, "limit": 200, "total": len(items), "folders": [], "collections": []}
    elif action == "credential": result = {"name": "Test Login", "custom": [], "username": saved_logins[request["item"]]["data"]["username"] if request.get("item") in saved_logins else "alice", "hasTotp": True, "password": saved_logins[request["item"]]["data"]["password"] if request.get("item") in saved_logins else "generated-pw" if request.get("item") in generated else "pw-from-rbw"}
    elif action == "detail" and request.get("item") == "login-7": result = EDITED
    elif action == "collections": result = [{"id": "col-a1", "name": "Alpha One", "org_id": "org-a", "organization": "Org A"}, {"id": "col-b1", "name": "Beta One", "org_id": "org-b", "organization": "Org B"}]
    elif action == "save_in_collections": result = True
    elif action == "passkey_create":
        if request.get("progress"): reply({"id": request["id"], "progress": "saving"})
        time.sleep(1)
        result = {"id": "new-credential"}
    elif action == "sync_follows": result = {"updated": 1}
    elif action == "detail" and request.get("item") in saved_logins: result = {"cipher": saved_logins[request["item"]], "revision": "r1", "passkeys": [], "history": []}
    elif action == "detail" and request.get("item") == "login-share": result = {"cipher": {"name": "Share Login", "data": {"type": "login", "username": "bob", "password": "pw-share", "uris": []}, "fields": []}, "revision": "r1", "passkeys": [], "history": [], "account": "test", "org_id": None, "collection_ids": [], "collection_options": [{"id": "col-a1", "name": "Alpha One", "org_id": "org-a", "organization": "Org A"}, {"id": "col-a2", "name": "Alpha Two", "org_id": "org-a", "organization": "Org A"}, {"id": "col-b1", "name": "Beta One", "org_id": "org-b", "organization": "Org B"}]}
    elif action == "detail" and str(request.get("item")).startswith("login-"): result = {"cipher": {"name": "Test Login", "data": {"type": "login", "username": "alice", "password": "pw-from-rbw", "uris": []}, "fields": []}, "revision": "r1", "passkeys": [], "history": []}
    elif action == "detail": result = {"cipher": {"name": "Test Visa", "data": {"type": "card", "cardholder_name": "Alice Test", "number": "4111111111111111", "brand": "Visa", "exp_month": "12", "exp_year": "2030", "code": "123"}, "fields": []}, "revision": "r1"}
    elif action == "totp": result = {"code": "123456"}
    elif action == "generate": result = "generated-pw"
    elif action == "save":
        if request.get("item") is None:
            time.sleep(3)
            saved_logins["login-new"] = request["cipher"]
        if ((request.get("cipher") or {}).get("data") or {}).get("password") == "generated-pw": generated.add(request.get("item"))
        result = True
    else: result = True
    reply({"id": request["id"], "result": result})
