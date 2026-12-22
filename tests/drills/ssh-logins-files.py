#!/usr/bin/env python3
"""The Audit log with SSH logins (docs/security-reference.md) on the control page with the made-up network, saved as HTML
for pictures (tests/drills/add-shots.sh): people by name, a login from a second address, and logins nobody's name is known
for, by a key and by a password.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/ssh-logins-files.py /out
    tests/drills/add-shots.sh OUT OUT 1280x1320
"""
import importlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402

pagefiles = importlib.import_module("page-files")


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
    hour = time.time() // 3600 * 3600 - 3600             # (the hour before this one: all of it in one)

    def said(minute, what, user, address, person="", key="", **more):
        at = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(hour + minute * 60))
        case.c.audit(user, what, when=at, hosts=["quince"], address=address, person=person, key=key, **{"as": "core"}, **more)
    said(5, "ssh login", "carlas-pc", "10.9.2.14", "carla", how="certificate")
    for n, program in enumerate(("systemctl", "vi", "podman", "journalctl")):
        said(6 + n, "ssh sudo", "carlas-pc", "10.9.2.14", "carla", how="certificate", part=program)
    said(21, "ssh login", "SSH key", "192.168.2.9", key="SHA256:" + "k3" * 21 + "A", how="SSH key")
    said(24, "ssh login", "SSH key", "203.0.113.50", key="SHA256:" + "Zq" * 21 + "B", how="SSH key")
    said(30, "ssh login", "password", "203.0.113.50", how="password")
    said(33, "ssh login", "password", "192.168.2.9", how="password")
    said(40, "ssh login", "carlas-pc", "10.9.2.14", "carla", how="certificate")
    said(48, "ssh login", "carlas-pc", "198.51.100.7", "carla", how="certificate")
    for n, (name, path) in enumerate([("audit-log", "/activity")], 1):
        code, body = case.ask(path)
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-%s.html (%d)" % (n, name, code), flush=True)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
