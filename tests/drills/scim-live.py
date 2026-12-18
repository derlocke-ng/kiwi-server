#!/usr/bin/env python3
"""SCIM against a network's real accounts app (backlog 190): what Entra ID's and Okta's provisioning agents send, one
call after another, on a control node that runs the accounts app (Kanidm) somewhere in its network.

Runs INSIDE the control node's container (kn-control), as one of its controllers, because the page listens on
127.0.0.1 there; the SCIM token it makes is never printed and is withdrawn at the end. It makes one test account
(scimtest), changes it the ways the clients do, puts it into a group and out again, and deletes it.

    python3 tools/k2run.py damson "sudo podman exec -i kn-control python3 - control /fleet/control/auto.key" \\
        core@192.168.2.71 < tests/drills/scim-live.py

Each check prints PASS or FAIL; the exit status is the number of failures. Only on a test network: it changes accounts.
"""
import json
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, "/opt/kiwi-server/lib")
from kiwiserver import controlsync, util  # noqa: E402

BASE = "http://127.0.0.1:8740"
WHO, KEY = (sys.argv[1:3] + ["control", "/fleet/control/auto.key"][len(sys.argv[1:3]):])[:2]
NAME, GROUP = "scimtest", "tech"
USER = "urn:ietf:params:scim:schemas:core:2.0:User"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
failed = 0


def check(what, ok, said=""):
    global failed
    failed += 0 if ok else 1
    print("%s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok or not said else ": " + str(said)[:300]), flush=True)
    return ok


def scim(token, method, path, body=None):
    req = urllib.request.Request(BASE + "/scim/v2" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/scim+json",
                                          "Host": "control.drill"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")


def user(token):
    return scim(token, "GET", "/Users/" + NAME)


def main():
    api = controlsync.Api(BASE)
    api.timeout = 300
    api.login(WHO, util.read_text(KEY).strip(), "/run/kiwi-drill")
    code, made = api.call("POST", "/api/scim/token", {})
    if not check("a SCIM token is made", code == 200 and (made or {}).get("token"), code):
        return
    token = made["token"]
    try:
        code, got = scim(token, "GET", "/ServiceProviderConfig")
        check("ServiceProviderConfig", code == 200 and (got or {}).get("patch", {}).get("supported") is True, (code, got))
        code, got = scim(token, "GET", '/Users?filter=userName%20eq%20%22' + NAME + '%22')
        check("no %s before" % NAME, code == 200 and got.get("totalResults") == 0, (code, got))
        if code == 200 and got.get("totalResults"):
            scim(token, "DELETE", "/Users/" + NAME)            # a run cut off before: its account away first
        # Entra ID's create
        code, got = scim(token, "POST", "/Users", {
            "schemas": [USER], "userName": NAME, "active": True, "displayName": "SCIM Test",
            "name": {"givenName": "SCIM", "familyName": "Test"},
            "emails": [{"primary": True, "type": "work", "value": "scimtest@example.org"}],
            "externalId": "00000000-0000-0000-0000-000000000001"})
        check("POST /Users makes the account", code == 201 and got.get("id") == NAME and got.get("active") is True, (code, got))
        code, got = user(token)
        check("GET /Users/%s" % NAME, code == 200 and got.get("displayName") == "SCIM Test"
              and any(e.get("value") == "scimtest@example.org" for e in got.get("emails") or []), (code, got))
        # Entra's older PATCH: "Replace" in another case, a value object without a path
        code, got = scim(token, "PATCH", "/Users/" + NAME, {"schemas": [PATCH], "Operations": [
            {"op": "Replace", "value": {"displayName": "SCIM Test Two"}}]})
        check("PATCH displayName (Entra's form)", code in (200, 204), (code, got))
        code, got = user(token)
        check("the new displayName is read back", code == 200 and got.get("displayName") == "SCIM Test Two", (code, got))
        # disable as Entra sends it ("False" as a string), then enable as Okta does
        code, got = scim(token, "PATCH", "/Users/" + NAME, {"schemas": [PATCH], "Operations": [
            {"op": "Replace", "path": "active", "value": "False"}]})
        check("PATCH active False", code in (200, 204), (code, got))
        code, got = user(token)
        check("read back as not active", code == 200 and got.get("active") is False, (code, got))
        code, got = scim(token, "PATCH", "/Users/" + NAME, {"schemas": [PATCH], "Operations": [
            {"op": "replace", "value": {"active": True}}]})
        check("PATCH active true (Okta's form)", code in (200, 204), (code, got))
        code, got = user(token)
        check("read back as active", code == 200 and got.get("active") is True, (code, got))
        # a group's members
        code, got = scim(token, "GET", '/Groups?filter=displayName%20eq%20%22' + GROUP + '%22&excludedAttributes=members')
        check("the group %s is found" % GROUP, code == 200 and got.get("totalResults") == 1, (code, got))
        gid = ((got or {}).get("Resources") or [{}])[0].get("id", GROUP)
        code, got = scim(token, "PATCH", "/Groups/" + gid, {"schemas": [PATCH], "Operations": [
            {"op": "add", "path": "members", "value": [{"value": NAME}]}]})
        check("PATCH members add", code in (200, 204), (code, got))
        code, got = scim(token, "GET", "/Groups/" + gid)
        check("%s is a member of %s" % (NAME, GROUP), code == 200 and any(m.get("value") == NAME for m in got.get("members") or []),
              (code, got))
        code, got = scim(token, "PATCH", "/Groups/" + gid, {"schemas": [PATCH], "Operations": [
            {"op": "Remove", "path": "members", "value": [{"value": NAME}]}]})        # Entra's: a value list
        check("PATCH members remove", code in (200, 204), (code, got))
        code, got = scim(token, "GET", "/Groups/" + gid)
        check("%s is no member any more" % NAME, code == 200 and not any(m.get("value") == NAME for m in got.get("members") or []),
              (code, got))
        # delete
        code, got = scim(token, "DELETE", "/Users/" + NAME)
        check("DELETE /Users/%s" % NAME, code == 204, (code, got))
        time.sleep(1)
        code, got = user(token)
        check("gone", code == 404, (code, got))
        # a wrong token is refused
        code, got = scim("not-the-token", "GET", "/Users")
        check("a wrong token gets 401", code == 401, code)
    finally:
        code, got = api.call("DELETE", "/api/scim/token")
        check("the SCIM token is withdrawn", code == 200 and (got or {}).get("dropped") is True, (code, got))


main()
print("%d failed" % failed)
sys.exit(min(failed, 100))
