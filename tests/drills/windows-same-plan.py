#!/usr/bin/env python3
"""Maintenance windows without warm standbys: the plan of this checkout's windows.py and of another version's are the same
(backlog 481: apps with a warm standby move windows, nothing else does). Fleets of Tang servers, control nodes, own times and
days, made up at random from a fixed seed, in shuffled orders; every entry's window, why, warnings, rings, ways and kept compared.

    python3 tests/drills/windows-same-plan.py [REF] [COUNT]       REF: a git ref (origin/main), COUNT: fleets (400)

Without a container engine and without a network: it reads windows.py of REF with `git show`."""
import importlib.util
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib"))
os.environ.setdefault("KIWI_SERVER_HOME", ROOT)

from kiwiserver import config, windows  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+windows+test+key+0000000000000000000000000000 test@kiwi"


def other(ref):
    """windows.py of `ref`, as a module of the package (its relative imports are this checkout's)."""
    text = subprocess.run(["git", "-C", ROOT, "show", "%s:lib/kiwiserver/windows.py" % ref], capture_output=True, text=True, check=True).stdout
    path = os.path.join(tempfile.mkdtemp(prefix="kiwi-windows-ref-"), "windows_ref.py")
    with open(path, "w") as fh:
        fh.write(text)
    spec = importlib.util.spec_from_file_location("kiwiserver.windows_ref", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fleet(rnd, tmp):
    names = ["m%d" % i for i in range(8)]
    n, hosts, rings = rnd.randint(2, 7), {}, {}
    for i in range(n):
        h = {}
        if rnd.random() < 0.5:
            r = "r%d" % i
            rings[r] = names[i]
            h["node"] = {"modules": ["tang"] + (["control"] if i == 1 else []), "tang": {"rings": {r: str(7500 + i)}}}
        elif i == 1:
            h["node"] = {"modules": ["control"]}
        hosts[names[i]] = h
    for i in range(n):
        h = hosts[names[i]]
        if rings and rnd.random() < 0.6:
            rs = rnd.sample(sorted(rings), rnd.randint(1, len(rings)))
            h["unlock"] = {"rings": rs, "threshold": rnd.randint(1, len(rs))}
        if rnd.random() < 0.3:
            h["updates"] = {"time": rnd.choice(["03:30", "04:00", "05:00", "23:30", "01:00"])}
        if rnd.random() < 0.15:
            h["updates"] = dict(h.get("updates") or {}, days=rnd.sample(["Sat", "Sun", "Mon"], rnd.randint(1, 2)))
    keys = list(hosts)
    rnd.shuffle(keys)
    d = {"target": "debian", "role": "node", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
         "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [KEY]}}
    return config.Fleet(os.path.join(tmp, "fleet.yaml"), {"defaults": d, "hosts": {k: hosts[k] for k in keys}})


def main():
    ref = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 400
    theirs, rnd, tmp = other(ref), random.Random(481), tempfile.mkdtemp(prefix="kiwi-windows-same-")
    # (what the other version may lack: the warning's title and line, the app reasons)
    keep = ("updates", "after", "warnings", "rings", "ways", "kept")
    moved = differ = 0
    for _ in range(count):
        f = fleet(rnd, tmp)
        a, b = theirs.plan(f.hosts), windows.plan(f.hosts)
        moved += sum(1 for e in b.values() if e["after"])
        if {n: {k: e[k] for k in keep} for n, e in a.items()} != {n: {k: e[k] for k in keep} for n, e in b.items()} \
                or any(e["roles"] for e in b.values()):
            differ += 1
            print("differs:", {n: h.overrides for n, h in f.hosts.items()})
    print("%d fleets, %d windows moved, %d plans differ from %s" % (count, moved, differ, ref))
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
