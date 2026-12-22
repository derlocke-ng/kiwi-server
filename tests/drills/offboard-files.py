#!/usr/bin/env python3
"""Offboarding (backlog 184) on the control page with the made-up network, saved as HTML for pictures (tests/drills/add-shots.sh):
what ends and what is rotated, the same half way through, and Accounts meanwhile.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/offboard-files.py /out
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

PEOPLE = [{"name": ["anna"], "displayname": ["Anna Berg"], "memberof": ["admins@id"]},
          {"name": ["bert"], "displayname": ["Bert"], "memberof": ["computers@id"]},
          {"name": ["carla"], "displayname": ["Carla Weiss"], "memberof": ["admins@id"]}]
ROT = {"rings": [{"name": "home"}], "ca": {"kind": "rsa4096"}, "wireguard": [{"name": "papaya"}], "pending": [], "seed_pending": []}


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
    c = case.c
    c.kiwi = [sys.executable, stand_in]
    case.ask("/login", {"password": case.PW})
    c.refresh_status()
    with open(c.health_file, "w") as fh:
        json.dump(madeup.health(time.time()), fh)
    from kiwiserver import offboard, store as storemod
    c.has_accounts, c.accounts_read, c.accounts = (lambda: True), (lambda *a: PEOPLE if a == ("list",) else []), (lambda *a, **k: None)
    c.rotation, c.set_unlock_key = (lambda: ROT), (lambda *a, **k: None)
    offboard.Offboarding._disks = lambda self: (["fig", "olive"], ["quince"])
    for name, kind, person in (("carlas-pixel", "phone", "carla"), ("carlas-laptop", "computer", "carla"), ("office-pc", "computer", "*")):
        c.store.add(name, storemod.keygen(c.store.pq())[1])
        c.note_kind(name, kind)
        c.set_person(name, person)
    c.audit("account:carla", "logins shown", hosts=["fig"])
    jobs = {}

    def start(action, hosts=(), user="admin", module="", **kw):
        jid = "20261222-1000%02d-abcdef" % len(jobs)
        jobs[jid] = {"id": jid, "action": action, "state": "running"}
        return jid
    c.start, c.job = start, jobs.get

    def save(n, name, path):
        code, body = case.ask(path)
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-%s.html (%d)" % (n, name, code), flush=True)
    c.store.add("thinkpad", storemod.keygen(c.store.pq())[1])           # (nobody was asked whose it is: listed)
    c.audit("account:carla", "added the device carlas-ipad")
    os.makedirs(os.path.join(c.fleet_dir, "secrets", "devices"), exist_ok=True)
    with open(os.path.join(c.fleet_dir, "secrets", "devices", "carlas-ipad.conf"), "w") as fh:
        fh.write("[Interface]\n")
    save(1, "offboard", "/accounts/offboard/carla")
    o = offboard.Offboarding(c)
    o.begin("carla", ["ssh", "seed", "ring:home", "luks", "ca", "wireguard:papaya"], "account:anna")
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    jobs[o.tick()[0]]["state"] = "ok"
    with open(os.path.join(c.fleet_dir, "secrets", "rotation.json"), "w") as fh:
        # what the jobs leave (rotate.py): the SSH keys rotated from the beginning to the end, a CA under way since before
        json.dump({"last": {"ssh": now}, "began": {"ssh": now}, "ca": {"begun": "2026-12-01T10:00:00"}}, fh)
    jobs[o.tick()[0]]["state"] = "failed"
    o.tick()
    save(2, "offboarding", "/accounts/offboard/carla")
    save(3, "accounts", "/accounts")
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
