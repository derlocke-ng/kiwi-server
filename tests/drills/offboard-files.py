#!/usr/bin/env python3
"""Offboarding (backlog 184) on the control page with the made-up network, saved as HTML for pictures (tests/drills/add-shots.sh):
what ends and what is rotated before the click; a run under way with a step that failed and a phone that is off the VPN
while its removal waits; its last line; Accounts when it is over. Beside each, what `kiwi-server control offboard NETWORK
carla --porcelain` answers then (NN-NAME.json): Kiwi Server's pictures draw the same (offboard-app-shots.py).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/offboard-files.py /out
    tests/drills/add-shots.sh OUT OUT
    KIWI_SHOTS=OUT tests/drills/app-preview.sh tests/drills/offboard-app-shots.py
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
    def accounts(*a, **k):              # (the Accounts app, as far as an offboarding asks it: out of the admins' group)
        if a[:1] == ("member",) and a[3:] == ("off",):
            for p in PEOPLE:
                if p["name"] == [a[2]]:
                    p["memberof"] = [g for g in p["memberof"] if not g.startswith(a[1] + "@")]
    c.has_accounts, c.accounts_read, c.accounts = (lambda: True), (lambda *a: PEOPLE if a == ("list",) else []), accounts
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
    o = offboard.Offboarding(c)

    def save(n, name, path):
        code, body = case.ask(path)
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        if path != "/accounts":         # what Kiwi Server is answered then
            with open(os.path.join(out, "%02d-%s.json" % (n, name)), "w") as fh:
                json.dump(o.view("carla"), fh)
        print("wrote %02d-%s.html (%d)" % (n, name, code), flush=True)
    c.store.add("thinkpad", storemod.keygen(c.store.pq())[1])           # (nobody was asked whose it is: listed)
    c.audit("account:carla", "added the device carlas-ipad")
    devices = os.path.join(c.fleet_dir, "secrets", "devices")
    os.makedirs(devices, exist_ok=True)
    for name in ("carlas-ipad", "carlas-pixel"):                        # (her phone is a controller and a VPN device)
        with open(os.path.join(devices, name + ".conf"), "w") as fh:
            fh.write("[Interface]\n")
    save(1, "offboard", "/accounts/offboard/carla")

    # under way. Her phone's removal failed at first (a master did not answer); the SSH keys are rotated, the service
    # secrets' job failed, the Tang keys' job runs. Then Retry at the phone: it is off the masters' VPN servers with
    # the next look, and its removal waits for the job that runs
    answers = {"removal": False}

    def remove_device(name, user="admin"):
        if not answers["removal"]:
            raise t.KiwiError("sorbet did not answer")
        os.remove(os.path.join(devices, name + ".conf"))
    c.remove_device, c.device_cut, c.desks_behind = remove_device, (lambda name: {"sorbet": True}), (lambda names: [])
    rotated = os.path.join(c.fleet_dir, "secrets", "rotation.json")

    def ends_well(jid, key):
        """A rotation's job that ends well, and what it leaves (rotate.py): begun and finished after they left."""
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        state = json.load(open(rotated)) if os.path.isfile(rotated) else {}
        state.setdefault("last", {})[key], state.setdefault("began", {})[key] = now, now
        with open(rotated, "w") as fh:
            json.dump(state, fh)
        jobs[jid]["state"] = "ok"
    o.begin("carla", ["ssh", "seed", "ring:home", "luks", "ca", "wireguard:papaya"], "account:anna")
    ends_well(o.tick()[0], "ssh")
    jobs[o.tick()[0]]["state"] = "failed"
    running = o.tick()[0]               # (the Tang keys' job)
    o.mark("carla", "device:carlas-pixel", "retry", "account:anna")
    o.cut()
    save(2, "under-way", "/accounts/offboard/carla")

    # its last line: the phone is removed, every rotation is done, By hand is ticked off but for one
    answers["removal"] = True
    ends_well(running, "ring:home")
    o.mark("carla", "seed", "retry", "account:anna")
    for _ in range(12):
        for jid in o.tick():
            step = next(x for x in o.under_way("carla")["steps"] if x.get("job") == jid)
            ends_well(jid, step["key"])
    left = [h["key"] for h in o.under_way("carla")["hand"] if not h["done"]]
    for key in left[:-1]:
        o.mark("carla", key, "done", "account:anna")
    save(3, "last-line", "/accounts/offboard/carla")
    o.mark("carla", left[-1], "done", "account:anna")
    o.tick()
    print("ended: %s" % (o.under_way("carla") is None), flush=True)
    save(4, "finished", "/accounts")
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
