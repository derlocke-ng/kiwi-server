#!/usr/bin/env python3
"""Remove… of a machine, with Remove and erase (kiwiserver.wipe), on the control page with the made-up network, saved as
HTML for pictures (tests/drills/add-shots.sh): while the machines are asked, a machine with nothing that is only on it, one
with data to give up and others that count on it, one that does not answer, one whose system disk is not encrypted, one that does not
answer with a data disk its record names (NAME.data). The
words are the ones of wipe.question; what the machines would say is made up here. Beside each, what `kiwi-server remove
NETWORK NAME --erase --dry-run --porcelain` answers then (NN-NAME.json): Kiwi Server's pictures draw the same
(erase-app-shots.py).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/erase-files.py /out
    tests/drills/add-shots.sh OUT OUT
    KIWI_SHOTS=OUT tests/drills/app-preview.sh tests/drills/erase-app-shots.py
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
SYSTEM = {"dev": "/dev/nvme0n1p4", "uuid": "00000000-0000", "slots": 3, "at": ""}
FOUND = {"tool": True, "ram": False, "system": [SYSTEM], "open": [], "data": [], "plain": [], "missing": [], "twice": [], "also": [], "other": [],
         "boot": ["/dev/nvme0n1p3"]}
SEEN = {"tgt": None, "found": None, "why": "", "snaps": None, "stores": {}, "offsite": set(), "copies": {}, "server": None, "why_not": "", "theirs": {},
        "moved": False}


def network():
    """The made-up network's file, with what the states are about: a backup server, and a Tang server that opens two disks."""
    import yaml
    from kiwiserver.setup import AT_HOME
    raw = yaml.safe_load(madeup.fleet_yaml())
    for name in ("quince", "lime"):
        raw["hosts"][name]["node"]["backup"] = {"servers": ["https://backup.lychee.example"]}
    raw["hosts"]["medlar"]["node"]["tang"] = {"rings": {"house": AT_HOME["house"]}}
    raw["hosts"]["lychee"]["unlock"] = {"rings": ["house"], "ssh": True}
    raw["clients"]["office-pc"]["unlock"] = {"rings": ["house"]}
    return yaml.safe_dump(raw, sort_keys=False)


def states(path):
    """[(name of the picture, what a person is asked before)], from the made-up network's file."""
    from kiwiserver import cli, wipe
    fleet, roles, ms = cli.load(cli.build_parser().parse_args(["script", path, "quince"]))

    def asked(name, found=None, **more):
        up = {"tgt": "core@" + name, "found": dict(FOUND, **found)} if found is not None else {}
        return wipe.question(fleet, roles, ms, name, dict(SEEN, **up, **more))
    fresh = {"stores": {n: {"quince.example": 3600} for n in fleet.hosts}, "snaps": {(n, "vault"): 3600 for n in fleet.hosts}}
    usb = {"dev": "/dev/sdb1", "uuid": "00000000-0001", "size": "931.5G", "at": ""}
    return [("asking", {"host": "quince", "asking": True}),
            ("normal", asked("quince", {}, **fresh)),
            ("only-here", asked("medlar", {"other": [usb], "plain": [{"dev": "/dev/sdc1", "size": "58.2G", "at": "/mnt/usb"}]})),
            ("silent", asked("quince")),
            ("not-possible", asked("quince", {"system": [], "open": [{"dev": "/dev/nvme0n1p4", "at": "/"}]}, **fresh)),
            ("silent-record", recorded(asked))]


def recorded(asked):
    """quince does not answer, and its record names a data disk its LUKS password opened (NAME.data, made up here)."""
    from unittest import mock
    from kiwiserver import wipe
    with mock.patch.object(wipe.luks, "data_ids", lambda h: ["4f3a9c2e-7b1d-4e6a-9c8b-2d5e0f1a3b7c"] if h.name == "quince" else []):
        return asked("quince")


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
    net = os.path.join(case.tmp, "madeup")
    os.makedirs(net)
    with open(os.path.join(net, "fleet.yaml"), "w") as fh:
        fh.write(network())
    for n, (name, q) in enumerate(states(os.path.join(net, "fleet.yaml")), 1):
        c.erase_asked = lambda _name, q=q: None if q.get("asking") else q
        code, body = case.ask("/hosts/%s/remove" % q["host"])
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        with open(os.path.join(out, "%02d-%s.json" % (n, name)), "w") as fh:
            json.dump(q, fh)
        print("wrote %02d-%s.html (%d)" % (n, name, code), flush=True)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
