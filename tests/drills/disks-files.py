#!/usr/bin/env python3
"""Use for data… (kiwiserver.datadisk) on the control page with the made-up network, saved as HTML for pictures
(tests/drills/add-shots.sh): a machine's Overview with its Disks, its disks as they are now, and the page of an empty disk,
of one whose files can be kept, and of one that can only be erased. The disks are madeup.disks'; nothing is asked or erased.
Each page also in the dark style (NN-NAME-dark.html).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/disks-files.py /out
    tests/drills/add-shots.sh OUT OUT
    KIWI_SHOTS=OUT tests/drills/app-preview.sh tests/drills/disks-app-shots.py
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
    c = case.c
    c.kiwi = [sys.executable, stand_in]
    case.ask("/login", {"password": case.PW})
    c.refresh_status()
    with open(c.health_file, "w") as fh:
        json.dump(madeup.health(time.time()), fh)
    got = madeup.disks()
    c.disks = lambda _name: got
    name = {d["name"]: d["type_name"] for d in got["drives"]}
    for n, (what, path) in enumerate((("overview", "/hosts/papaya"), ("disks", "/hosts/papaya/disks"),
                                      ("empty", "/hosts/papaya/disks/use?disk=" + name["sdb"]), ("keep", "/hosts/papaya/disks/use?disk=" + name["sdd"]),
                                      ("erase", "/hosts/papaya/disks/use?disk=" + name["sde"])), 1):
        code, body = case.ask(path)
        for tag, text in (("", body), ("-dark", body.replace("<html", '<html data-theme="dark"', 1))):
            with open(os.path.join(out, "%02d-page-%s%s.html" % (n, what, tag)), "w") as fh:
                fh.write(text)
        print("wrote %02d-page-%s (%d)" % (n, what, code), flush=True)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
