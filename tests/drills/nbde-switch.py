"""The NBDE switch of a machine whose disk its own Tang server opens (unlock.switch), driven as the page drives it.

    tests/drills/nbde-switch.py FLEET MACHINE [--ssh core@ADDRESS] [--steps window,on,password]

Needs a test network with a control node this computer is joined to, and MACHINE with a switch Tang server (unlock.switch) and,
for the password step, SSH in the initramfs (unlock.ssh). MACHINE may be the control node itself: then the control node is away
while it restarts, and the password step opens it from this computer (`kiwi-server unlock`, its secret store open here).

    window:   Automated unlocking off, Unlock window, restart: it unlocks by itself; the Tang server is stopped again after
              unlock.window minutes, also when the machine that opened the window restarted in between.
    on:       Automated unlocking on, restart: it unlocks by itself.
    password: Automated unlocking off, restart: it waits at boot (no SSH); its LUKS password over SSH opens it.

The switch is on again at the end. 17 Dec 2026 (kiwi2, damson: Debian control node, its Tang server away on crumble through
the master's port forward): window 21 s, Tang stopped again after 5 min; on 21 s; password: waited, opened 3 s after the
command, SSH 6 s later. CoreOS (16 Dec 2026, 2.370.0, a lab VM): 79 s, 78 s, waits."""
import argparse
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.environ.get("KIWI_SERVER_LIB", "/var/home/user/kiwi-dev/wt-join/lib"))
from kiwiserver import cli, config, controlsync, remote  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("fleet")
ap.add_argument("machine")
ap.add_argument("--ssh", default="", help="user@address of MACHINE (default: as the network reaches it)")
ap.add_argument("--steps", default="window,on,password")
ap.add_argument("--kiwi", default="kiwi-server", help="the command for the password step")
a = ap.parse_args()
fleet_path = os.path.abspath(os.path.expanduser(a.fleet))
fleet_dir = os.path.dirname(fleet_path)
_f = config.Fleet.load(fleet_path)
remote.configure(_f.resolve_path("secrets/known_hosts"), cli.fleet_identities(_f))      # the network's own keys
target = a.ssh or remote.reach(_f.hosts[a.machine])
fails = 0


def check(ok, what):
    global fails
    print("%s %s %s" % (time.strftime("%H:%M:%S"), "PASS" if ok else "FAIL", what), flush=True)
    fails += not ok
    return ok


def api(method, path, body=None, wait=300):
    """The control node's answer; it may be restarting (MACHINE is the control node): asked again until WAIT."""
    end = time.time() + wait
    while True:
        try:
            got, _key = controlsync.api_for(fleet_dir, None)
            return got.call(method, path, body, timeout=60) if body is not None else got.call(method, path, timeout=60)
        except Exception:           # noqa: BLE001 -- the control node answers again in a moment
            if time.time() > end:
                raise
            time.sleep(5)


def row():
    return next(m for m in api("GET", "/api/unlock")[1]["machines"] if m["name"] == a.machine)


def job(body):
    s, got = api("POST", "/api/jobs", body)
    return s == 200 and (got.get("job") or got.get("id"))


def on_machine(cmd):
    try:
        return remote.run(target, cmd).decode().strip()
    except Exception:               # noqa: BLE001 -- not up (yet)
        return None


def tang_answers():
    out = on_machine("for d in $(sudo blkid -t TYPE=crypto_LUKS -o device); do sudo clevis luks list -d $d; done | "
                     "grep -o 'http://[^\"]*' | head -1 | xargs -I{} curl -s -m 5 -o /dev/null -w '%{http_code}' {}/adv")
    return out == "200"


def switch(state):
    job({"action": "ring-" + state, "module": sw})
    end = time.time() + 120
    while time.time() < end and row()["switch_on"] != (state == "on"):
        time.sleep(4)
    time.sleep(5)


def restart():
    """Restarted by the control node's Restart; seconds until MACHINE answers over SSH, or None."""
    old = on_machine("cat /proc/sys/kernel/random/boot_id")
    start = time.time()
    job({"action": "reboot", "hosts": [a.machine]})
    end = start + 300
    while time.time() < end:
        time.sleep(3)
        now = on_machine("cat /proc/sys/kernel/random/boot_id")
        if now and now != old:
            return round(time.time() - start)
    return None


sw = row().get("switch")
if not check(bool(sw), "%s has a switch Tang server (%s)" % (a.machine, sw)):
    sys.exit(1)
steps = [s for s in a.steps.split(",") if s]

if "window" in steps:
    switch("off")
    check(not tang_answers(), "automated unlocking off: the Tang server %s does not answer" % sw)
    opened = time.time()
    job({"action": "ring-window", "module": sw})
    time.sleep(8)
    check(tang_answers(), "unlock window: it answers")
    took = restart()
    check(took is not None, "restarted in the window: unlocked by itself in %ss" % took)
    window = int(row().get("window") or 5)
    time.sleep(max(0, opened + window * 60 + 30 - time.time()))
    check(not tang_answers(), "after %d minutes the Tang server is stopped again" % window)

if "on" in steps:
    switch("on")
    check(tang_answers(), "automated unlocking on: the Tang server answers")
    took = restart()
    check(took is not None, "restarted: unlocked by itself in %ss" % took)

if "password" in steps:
    switch("off")
    old = on_machine("cat /proc/sys/kernel/random/boot_id")
    job({"action": "reboot", "hosts": [a.machine]})
    time.sleep(90)
    check(on_machine("cat /proc/sys/kernel/random/boot_id") is None, "restarted with automated unlocking off: it waits at boot")
    start = time.time()
    r = subprocess.run([a.kiwi, "unlock", fleet_path, a.machine], capture_output=True, text=True, timeout=300)
    print(re.sub(r"(?m)^", "    ", (r.stdout + r.stderr).strip()), flush=True)
    end = time.time() + 180
    now = None
    while time.time() < end and not (now and now != old):
        time.sleep(3)
        now = on_machine("cat /proc/sys/kernel/random/boot_id")
    check(r.returncode == 0 and now and now != old,
          "its LUKS password over SSH opened it: up %ds after the command" % round(time.time() - start))

if row()["switch_on"] is False:
    switch("on")
check(row()["switch_on"] is True, "automated unlocking is on again")
print("%d failed" % fails)
sys.exit(1 if fails else 0)
