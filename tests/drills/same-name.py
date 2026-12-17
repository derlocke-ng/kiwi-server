"""A machine removed while it still runs, and a new one added under its name at once (17 Dec 2026, 2.384.0).

    tests/drills/same-name.py FLEET [--name nashi] [--ssh core@CONTROL] [--wait 180]

Needs a test network with a control node this computer is joined to, and a machine NAME in it that is set up, running and
reporting (tests/drills/machine-over-vpn.py up). The machine is removed (its VM keeps running), and a machine of the same name is
added again at once. Until 2.384.0 the old one's key was the new one's: its next report was taken, counted the new one as set up,
and it could fetch the new one's secrets.

    PASS lines: the old one reports before; removed; added again; no report of the old one is taken for WAIT seconds; the new one
    is not counted as set up, and its install media are made.

A machine at another site loses its way to the control node with its place on the VPN, so there "no report taken" is weak. The
run of 17 Dec 2026 gave the old machine the control node's LAN address for its name and sent one report: the web server's log had
POST /api/report 403 with 47 bytes, the size of "the signature is not this machine's" (an unknown name gets 27).

Afterwards: tests/drills/machine-over-vpn.py FLEET down takes the new entry and the old VM away."""
import argparse
import os
import sys
import time

sys.path.insert(0, os.environ.get("KIWI_SERVER_LIB", "/var/home/user/kiwi-dev/wt-join/lib"))
from kiwiserver import cli, config, controlsync, remote  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("fleet")
ap.add_argument("--name", default="nashi")
ap.add_argument("--ssh", default="core@192.168.2.71", help="the control node's machine, for a look at its reports folder")
ap.add_argument("--wait", type=int, default=180)
ap.add_argument("--target", default="debian", choices=["debian", "coreos", "ucore"], help="the new one's system")
ap.add_argument("--removed", action="store_true", help="NAME is removed already and its machine still runs: from the add on")
a = ap.parse_args()
fleet_dir = os.path.dirname(os.path.abspath(os.path.expanduser(a.fleet)))
fails = 0
_f = config.Fleet.load(os.path.expanduser(a.fleet))
remote.configure(_f.resolve_path("secrets/known_hosts"), cli.fleet_identities(_f))      # the network's own keys


def check(ok, what):
    global fails
    print("%s %s %s" % (time.strftime("%H:%M:%S"), "PASS" if ok else "FAIL", what), flush=True)
    fails += not ok
    return ok


def api(method, path, body=None):
    got, _key = controlsync.api_for(fleet_dir, None)
    return got.call(method, path, body, timeout=300) if body is not None else got.call(method, path, timeout=300)


def job(body, minutes=20):
    s, got = api("POST", "/api/jobs", body)
    if s != 200:
        return "refused", str(got.get("error"))
    jid, end = got.get("id") or got.get("job"), time.time() + minutes * 60
    while time.time() < end:
        time.sleep(8)
        try:
            state = api("GET", "/api/jobs/%s" % jid)[1].get("state")
        except Exception:           # noqa: BLE001 -- the control node answers again in a moment
            continue
        if state not in ("running", "waiting"):
            return state, str(api("GET", "/api/jobs/%s/log" % jid)[1].get("text"))
    return "still running", ""


def report_age():
    """Seconds since the control node took a report of NAME, or None when it has none (its reports folder, over SSH)."""
    cmd = ("sudo podman exec kn-control sh -c 'f=$(ls -d /run/kiwi/kiwi-control-*/reports 2>/dev/null | head -1)/%s.txt; "
           "[ -f $f ] && echo $(( $(date +%%s) - $(stat -c %%Y $f) )) || echo none'" % a.name)
    out = remote.run(a.ssh, cmd).decode().strip()
    return None if out in ("none", "") else int(out)


def machine():
    return next((h for h in api("GET", "/api/machines")[1].get("hosts") or [] if h["name"] == a.name), {})


if not a.removed:
    before = machine()
    age = report_age()
    if not check(before.get("phase") == "applied" and age is not None and age < 120,
                 "%s is set up and reports (last report %ss ago)" % (a.name, age)):
        sys.exit(1)
    state, said = job({"action": "remove", "hosts": [a.name]})
    check(state == "ok", "removed; its machine keeps running")
s, got = api("POST", "/api/machines/add", {"kind": "home", "way": "media", "preset": "minimal", "modules": ["reverse-proxy", "paste"],
                                           "name": a.name, "target": "debian" if a.target == "debian" else "ucore", "address": ""})
if not check(s == 200, "a new %s added at once: %s" % (a.name, got.get("error") or "ok")):
    sys.exit(1)
s, _got = api("POST", "/api/settings", {"host": a.name, "apply": False, "values": {"install.over_vpn": "yes", "disk": "/dev/vda",
                                                                                   "target": a.target}})
end, taken = time.time() + a.wait, None
while time.time() < end:
    age = report_age()
    if age is not None:
        taken = age
        break
    time.sleep(15)
check(taken is None, "no report of the old one taken in %d s%s" % (a.wait, "" if taken is None else " (one came %ss ago)" % taken))
new = machine()
check(new.get("phase") != "applied", "the new one is not counted as set up (%s)" % new.get("phase"))
for _ in range(3):
    state, said = job({"action": "setup", "hosts": [a.name]})
    if state != "ok" or api("GET", "/api/machines/%s/media?info=1" % a.name)[1].get("state") == "ready":
        break
check(api("GET", "/api/machines/%s/media?info=1" % a.name)[1].get("state") == "ready", "its install media are made (%s)" % state)
print("all passed" if not fails else "%d wrong" % fails)
sys.exit(fails > 0)
