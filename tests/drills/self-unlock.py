"""Self-unlock (selfunlock.py, docs/design/self-unlock.md) on one real boot after the other: its TPM unlocks the disk once, with no
Tang server there, and nothing of it is left after that, also when the power goes in the middle.

    tests/drills/self-unlock.py --box root@ADDRESS --kind debian|coreos --password FILE --lab COMMAND [--ssh "OPTIONS"] [--steps ...]

A machine of no network, a VM: its disk in LUKS2, bound to one Tang server, with a TPM 2.0 (swtpm: virt-install --tpm
model=tpm-crb,type=emulator,version=2.0). FILE: its LUKS password, a test value (mode 0600; it goes over SSH on an input). COMMAND
does what the machine cannot, by its word: `tang-on`, `tang-off`; `cut`: when "KIWI-CUT" comes on its serial console it takes the
power (virsh destroy) and gives it back, within two minutes, else it fails.

    restart: the Tang server off, Self-unlock on, restart: it comes up by itself and the header is as before.
    off:     on and taken back; and once with 40 seconds, without a restart: its timer.
    apply:   on, then what an apply lists and drops: it is not among them and stays.
    window:  its maintenance window with Self-unlock for updates: it asks, is turned on, restarts with the Tang server off.
    cuts:    the power goes while it is turned on, removed at the start, and taken back: the next start leaves a clean header.

The machine keeps the script and its unit; everything else is as it was at the end."""
import argparse
import os
import shlex
import subprocess
import sys
import time
import types
from unittest import mock

import drill
from kiwiserver import facts, selfunlock, targets, unlock
from kiwiserver.util import KiwiError

STEPS = ("restart", "off", "apply", "window", "cuts")
CUTS = (("on", "before luksAddKey"), ("on", "after luksAddKey"), ("on", "after token import"),
        ("start", "before luksKillSlot"), ("start", "after luksKillSlot"), ("off", "before luksKillSlot"), ("off", "after luksKillSlot"))
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--box", required=True)
ap.add_argument("--kind", required=True, choices=("debian", "coreos"))
ap.add_argument("--password", required=True)
ap.add_argument("--lab", required=True)
ap.add_argument("--ssh", default="")
ap.add_argument("--steps", default=",".join(STEPS))
opts = ap.parse_args()
steps = opts.steps.split(",")
if set(steps) - set(STEPS):
    sys.exit("drill: --steps: %s" % ", ".join(STEPS))
with open(opts.password) as fh:
    PASSWORD = fh.read().strip()
host = types.SimpleNamespace(name="box", target=opts.kind, cfg={"unlock": {"self": "updates"}},
                             updates=lambda: {"time": window_at, "length_minutes": 120, "days": [], "enabled": True})
window_at, fails = "03:00", 0

# a cryptsetup that says KIWI-CUT on the console at one step and waits there for the power to go: "before|after WORDS" in /root/cut/at
WRAPPER = r'''#!/bin/bash
c=$(cat /root/cut/at 2>/dev/null); when=${c%% *} what=${c#* }
hit() { rm -f /root/cut/at; sync; echo "KIWI-CUT $when $what" > /dev/ttyS0; sleep 600; }
if [ -n "$c" ] && [[ " $* " == *" $what"* ]]; then here=$when; else here=; fi
[ "$here" != before ] || hit
PATH=/usr/sbin:/usr/bin:/sbin:/bin cryptsetup "$@"; r=$?
[ "$here" != after ] || hit
exit $r
'''


def ssh(script, stdin=b"", limit=600):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6"] + shlex.split(opts.ssh) + [opts.box, "bash -c " + shlex.quote(script)],
                          input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=limit)


def box(script, stdin=b""):
    return ssh(script, stdin).stdout.decode(errors="replace").strip()


def run(tgt, script, data=b""):             # (as remote.run gives it)
    r = ssh(script, data)
    if r.returncode:
        raise KiwiError(r.stderr.decode(errors="replace").strip()[-200:] or "exit %d" % r.returncode)
    return r.stdout


def lab(word, must=True):
    ok = subprocess.run(shlex.split(opts.lab) + [word], stdin=subprocess.DEVNULL).returncode == 0
    if must and not ok:
        sys.exit("drill: %s %s failed" % (opts.lab, word))
    return ok


def check(ok, what):
    global fails
    drill.say("PASS" if ok else "FAIL", what)
    fails += not ok
    return ok


def on(why=selfunlock.RESTART):
    with mock.patch.object(selfunlock.luks, "current_key", return_value=PASSWORD):
        return selfunlock.turn_on(host, opts.box, 1, why, run=run)


def header():
    """The LUKS header as far as it counts here: its slots, its Clevis bindings, how many bytes it uses; and the note."""
    return box(r'''d=$(blkid -c /dev/null -t TYPE=crypto_LUKS -o device | head -n 1)
cryptsetup luksDump "$d" | sed -n '/^Keyslots:/,/^Digests:/s/^  \([0-9]*: [a-z0-9]*\).*/\1/p' | tr '\n' ' '
dd if="$d" bs=4096 skip=1 count=3 status=none | tr -d '\0' | wc -c; clevis luks list -d "$d" | cut -c1-90; cat %s 2>/dev/null''' % selfunlock.NOTE)


def boot_id():
    try:
        return box("cat /proc/sys/kernel/random/boot_id")
    except subprocess.TimeoutExpired:
        return ""


def back(before, what):
    took = drill.wait(lambda: boot_id() not in ("", before), 300, 3)
    return check(took is not None, "%s: it is up by itself (after %s s)" % (what, took))


def clean(before, what, used=None):
    drill.wait(lambda: box("systemctl is-active sysinit.target") == "active", 60, 2)
    now = header()
    check(now == before, "%s: the header is as it was%s" % (what, "" if now == before else ":\n%s\nand was\n%s" % (now, before)))
    if used is not None:
        got = box("cat %s 2>/dev/null" % selfunlock.STARTED)
        check(bool(got) == used, "%s: that its TPM may have unlocked it is %s" % (what, "kept: %s" % got if got else "not said"))


def cut(where, at):
    what = "cut %s, %s" % (where, at)
    was = boot_id()
    if where != "on":
        on()
    box("cat > /root/cut/at", at.encode())
    script = {"on": "PATH=/root/cut:$PATH %s on 3600 restart >/dev/null 2>&1" % selfunlock.PATH, "start": "systemctl reboot",
              "off": "PATH=/root/cut:$PATH %s off >/dev/null 2>&1" % selfunlock.PATH}[where]
    doing = subprocess.Popen(["ssh", "-o", "BatchMode=yes"] + shlex.split(opts.ssh) + [opts.box, script], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if where == "on":
            doing.stdin.write((PASSWORD + "\n").encode())
        doing.stdin.close()
        if not check(lab("cut", must=False), "%s: the power went there" % what):
            return
    finally:
        doing.kill()
    back(was, what)
    clean(HEADER, what)
    box("rm -f /root/cut/at; tpm2_dictionarylockout --clear-lockout")          # (its TPM counts the power cuts: three lock it)


box("systemctl is-active kiwi-self-unlock-over.timer && %s off" % selfunlock.PATH)
lab("tang-on")
HEADER = header()
drill.say("its LUKS header:", HEADER.replace("\n", " | "))
if "restart" in steps:
    lab("tang-off")
    began = time.time()
    on()
    check("tpm2" in header(), "it is on (after %d s)" % (time.time() - began))
    was = boot_id()
    box("systemctl reboot")
    back(was, "the Tang server off")
    clean(HEADER, "restart", used=True)
    lab("tang-on")
if "off" in steps:
    on()
    selfunlock.turn_off(host, opts.box, run=run)
    clean(HEADER, "taken back")
    with mock.patch.object(selfunlock, "UPDATE_SECONDS", 40):
        on(selfunlock.UPDATE)
    drill.wait(lambda: not box("cat %s 2>/dev/null" % selfunlock.NOTE), 180, 5)
    clean(HEADER, "its time over")
if "apply" in steps:
    on()
    listed = box(unlock.LIST_SCRIPT, (PASSWORD + "\n\n").encode())
    check("device " in listed and "tpm2" not in listed and "tang" in listed, "an apply does not count it as a binding")
    box(unlock.DROP_TPM_SCRIPT)
    check(box("%s state" % selfunlock.PATH).startswith("on ") and "tpm2" in header(), "an apply leaves it")
    selfunlock.turn_off(host, opts.box, run=run)
if "window" in steps:
    run(opts.box, unlock.INSTALL_RINGS_ANSWER, unlock.RINGS_ANSWER.encode())
    window_at = box("date +%H:%M")
    path = targets.WINDOW_SCRIPT if opts.kind == "debian" else targets.coreos.STAGED_REBOOT_SCRIPT
    unit = "kiwi-reboot-if-required" if opts.kind == "debian" else "kiwi-staged-reboot"
    was = box("cat %s 2>/dev/null; systemctl cat %s 2>/dev/null" % (path, unit))
    if was:
        sys.exit("drill: the machine has a maintenance window already: not a machine of no network")
    box("cat > %s" % path, targets.window_restart_sh(host).encode())
    box("printf '[Service]\\nType=oneshot\\nExecStart=/usr/bin/bash %s %s\\n' > /etc/systemd/system/%s.service; systemctl daemon-reload; : > /run/reboot-required"
        % (path, unit, unit))
    lab("tang-off")
    was = boot_id()
    box("systemctl start --no-block %s.service" % unit)
    asks = drill.wait(lambda: "\nself_ask=" in box(facts.PROBE), 60, 3)
    check(asks is not None, "its window asks for it in its report (after %s s)" % asks)
    on(selfunlock.UPDATE)
    back(was, "the window, the Tang server off")
    clean(HEADER, "window", used=True)
    lab("tang-on")
    box("rm -rf /etc/systemd/system/%(u)s.service /etc/systemd/system/kiwi-staged-reboot.service.d /etc/systemd/system/kiwi-reboot-if-required.service.d %(p)s %(r)s; "
        "systemctl daemon-reload" % {"u": unit, "p": path, "r": unlock.RINGS_ANSWER_PATH})
if "cuts" in steps:
    drop = "/etc/systemd/system/%s.d" % selfunlock.UNIT
    on()                                    # (the script and its unit are there)
    selfunlock.turn_off(host, opts.box, run=run)
    box("mkdir -p /root/cut %(d)s; cat > /root/cut/cryptsetup; chmod 755 /root/cut/cryptsetup; [ ! -d /sys/fs/selinux ] || chcon -R -t bin_t /root/cut; "
        "printf '[Service]\\nEnvironment=PATH=/root/cut:/usr/sbin:/usr/bin:/sbin:/bin\\n' > %(d)s/cut.conf; systemctl daemon-reload" % {"d": drop}, WRAPPER.encode())
    for where, at in CUTS:
        cut(where, at)
    box("rm -rf /root/cut %s; systemctl daemon-reload" % drop)
drill.say("%d failed" % fails)
sys.exit(1 if fails else 0)
