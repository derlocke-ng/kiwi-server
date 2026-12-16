#!/usr/bin/env python3
"""The runbook's update-failed on a real Fedora CoreOS or uCore machine (runbook.py, docs/control-reference.md "The runbook"): an OS
image in which an app does not run. The machine goes back to the image before by itself, and OS updates wait.

    tests/drills/runbook-update-failed.py CONTAINER PACKAGE -- ssh … core@MACHINE

The machine gets the runbook as an apply installs it, with this one line (2 minutes instead of 15). The new image is the
present one with PACKAGE layered (small, from Fedora: an image with another checksum), and a kernel argument that masks
CONTAINER's unit. Two reboots. Afterwards the image with both is the machine's other one; `rpm-ostree cleanup -r`
removes it. One PASS or FAIL line per check.
"""
import os, subprocess, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
from kiwiserver import runbook  # noqa: E402

if "--" not in sys.argv or sys.argv.index("--") != 3:
    sys.exit(__doc__)
container, package, ssh = sys.argv[1], sys.argv[2], sys.argv[4:]
began, failed = time.time(), []


def on(cmd, timeout=900):
    r = subprocess.run(ssh + ["sudo bash -s"], input=cmd, capture_output=True, text=True, timeout=timeout)
    return (r.stdout + (r.stderr if r.returncode else "")).strip()


def check(ok, what):
    print("%5d s  %s  %s" % (time.time() - began, "PASS" if ok else "FAIL", what), flush=True)
    if not ok:
        failed.append(what)


def until(cmd, good, limit, every=10):
    got = ""
    while limit > 0:
        try:
            got = on(cmd, 40)
        except subprocess.TimeoutExpired:
            got = ""
        if good(got):
            return got
        time.sleep(every)
        limit -= every
    return got


BOOTED = "ostree admin status | awk '$1 == \"*\" {sub(/\\.[0-9]+$/, \"\", $3); print $3}'"
KEEP = "/var/lib/kiwi-server/runbook"
before = on(BOOTED)
check(len(before) == 64, "it runs %s" % before[:8])
on("rm -f %s/os.* %s/log" % (KEEP, KEEP))
out = on(runbook.INSTALL % {"dir": runbook.DIR, "conf": runbook.conf([("-", "update-failed", "roll-back", 2, 1)]), "path": runbook.SCRIPT_PATH,
                            "script": runbook.SCRIPT, "unit": runbook.UNIT, "service": runbook.SERVICE, "timer": runbook.TIMER,
                            "hold": runbook.HOLD})
on("systemctl start %s.service" % runbook.UNIT)
known = on("cat %s/os.known" % KEEP).split("\n")
check(known[0].startswith(before) and container in known, "it knows its image and what runs in it (%d containers)" % (len(known) - 1))
print(on("rpm-ostree install -y %s 2>&1 | tail -1; rpm-ostree kargs --append-if-missing=systemd.mask=%s.service 2>&1 | tail -1" % (package, container)))
on("systemd-run --on-active=2 systemctl reboot")
time.sleep(20)
new = until(BOOTED, lambda g: len(g) == 64 and g != before, 600)
check(len(new) == 64 and new != before, "it runs the new image %s" % new[:8])
check(on("systemctl is-active %s.service" % container) != "active", "%s does not run in it" % container)
back = until(BOOTED, lambda g: g == before, 900)
check(back == before, "it went back to %s by itself" % before[:8])
up = until("systemctl is-active %s.service" % container, lambda g: g == "active", 300)
check(up == "active", "%s runs again" % container)
print(on("cut -d' ' -f2- %s/log" % KEEP))
check(bool(on("cat %s/os.hold" % KEEP)), "OS updates wait")
for unit in ("zincati", "rpm-ostreed-automatic"):
    if on("systemctl cat %s.service >/dev/null 2>&1 && echo there" % unit):
        got = on("systemctl start %s.service; systemctl show -p ConditionResult,ActiveState --value %s.service | tr '\\n' ' '" % (unit, unit))
        check("no" in got.split(), "%s does not start while they wait (%s)" % (unit, got))
sys.exit("%d of the checks failed" % len(failed) if failed else 0)
