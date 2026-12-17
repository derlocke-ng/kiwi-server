#!/usr/bin/env python3
"""Admins (backlog 184, step 1) on the control page with the made-up network, saved as HTML for pictures
(tests/drills/add-shots.sh): Controllers with its Admins group, Add admin, the login page with the account first and
the network password for emergencies, and the audit log naming people.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/admins-files.py /out
    tests/drills/add-shots.sh OUT OUT
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402
import importlib                                             # noqa: E402

pagefiles = importlib.import_module("page-files")

PEOPLE = [{"name": "anna", "display": "Anna Berg", "admin": True, "last": "17 Dec 14:02"},
          {"name": "bert", "display": "Bert", "admin": True},
          {"name": "carla", "display": "Carla Weiss", "admin": False},
          {"name": "emil", "display": "Emil Berg", "admin": False}]


def main():
    os.environ.setdefault("KIWI_UI", "shared")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    listed, status = madeup.answers()
    stand_in = os.path.join(case.tmp, "stand-in.py")
    with open(stand_in, "w") as fh:
        fh.write(pagefiles.STAND_IN % {"here": HERE, "listed": json.dumps(listed), "status": json.dumps(status),
                                       "lib": os.path.join(HERE, "..", "..", "lib")})
    case.c.kiwi = [sys.executable, stand_in]
    case.ask("/login", {"password": case.PW})
    case.c.refresh_status()
    with open(case.c.health_file, "w") as fh:
        json.dump(madeup.health(time.time()), fh)
    case.c.admins = lambda: {"state": "on", "people": [p for p in PEOPLE if p["admin"]], "all": PEOPLE, "emergency_only": True}
    case.c.audit("account:anna", "login", address="10.9.2.14")
    case.c.audit("account:anna", "reboot", hosts=["quince"])
    case.c.audit("admin", "login", address="192.168.2.20")
    shots = [("controllers", "/controllers"), ("admins-add", "/controllers/admins"), ("activity", "/activity")]
    for n, (name, path) in enumerate(shots, 1):
        code, body = case.ask(path)
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-%s.html (%d)" % (n, name, code), flush=True)
    # the login page as someone who is not logged in sees it: account login on, the password for emergencies
    case.c.admin_client = lambda: {"client": "control-page", "secret": "x", "issuer": "https://id.papaya.example/oauth2/openid/control-page"}
    case.c.admin_back = lambda: "https://control.papaya.example/login/back"
    case.c.password_emergency = lambda: True
    for n, (name, locked) in enumerate((("login", False), ("login-store-closed", True)), len(shots) + 1):
        case.c.locked = (lambda v: (lambda: v))(locked)
        body = case.ask("/login")[1]
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-%s.html" % (n, name), flush=True)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
