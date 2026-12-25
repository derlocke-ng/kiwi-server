"""Who unlocked a machine's disk at its start (bootopen.py), on a real boot: opened by its Tang server, with its LUKS password
from this computer after strangers have knocked at its boot system, by Unlock disk of the control node, and at its console.

    tests/drills/boot-unlock-who.py FLEET MACHINE TANG-MACHINE [--steps tang,strangers,job] [--knocks 60]

Run it once with a Debian (or Armbian) MACHINE and once with a CoreOS or uCore one: they keep the record in different places.
Needs a test network with a control node this computer is joined to, all of it with this checkout's code; MACHINE encrypted,
bound to Tang servers that run on TANG-MACHINE only, with SSH in its boot system (unlock.ssh), and applied since this code (the
boot system is made anew then); both machines in drills.yaml. The LUKS password comes out of the open secret store, as with
`kiwi-server unlock`.

    tang:      restart. "Unlocked by TANG-MACHINE", on its page's data, in the job and in the audit log.
    strangers: TANG-MACHINE's Tang servers stopped, restart: it waits. Refused logins whose user names read like the log's own
               lines, then its LUKS password from this computer: a login with the network's key, and nothing the strangers wrote.
    job:       the same wait, Unlock disk by the control node: it names who started the job.
    console:   the same wait; you type its LUKS password at the console: "Unlocked at its console". Only when named.

    tests/drills/boot-unlock-who.py --box root@ADDRESS --lab COMMAND [--ssh "OPTIONS"] [--steps tang,console,tpm]

The same for one Debian machine of no network: this checkout's boot system is put on it, and what its report says of each start
is read as the control node reads it. Its disk is bound to one Tang server and has a LUKS password. COMMAND does what the machine
cannot, by its word: `tang-on`, `tang-off` (that Tang server), `type` (the LUKS password at the console), `tpm-on`, `tpm-off` (the
disk bound to its TPM in place of the Tang server, and back).

The Tang servers run again at the end. What the machine kept itself is printed after each start. A log filled by strangers is
not drilled: dropbear lets one address have five open logins and holds each for half a minute, so it takes hours."""
import argparse
import os
import shlex
import subprocess
import sys
import tempfile
import time

import drill
from kiwiserver import bootopen, bootrelay, cli, config, controlsync, facts, remote, timeline, unlock

ap = argparse.ArgumentParser(add_help=False)
ap.add_argument("--steps", default="")
ap.add_argument("--knocks", type=int, default=60)
for option in ("--box", "--lab", "--ssh"):
    ap.add_argument(option, default="")
opts, sys.argv[1:] = ap.parse_known_args()
steps = [s for s in (opts.steps or ("tang,console,tpm" if opts.box else "tang,strangers,job")).split(",") if s]


def alone():
    """One Debian machine of no network (--box). How many checks failed."""
    failed = []

    def box(script, stdin=""):
        r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6"] + shlex.split(opts.ssh) + [opts.box, "bash -c " + shlex.quote(script)],
                           input=stdin, capture_output=True, text=True, timeout=600)
        return r.returncode, r.stdout

    def lab(word):
        if subprocess.run(shlex.split(opts.lab) + [word], stdin=subprocess.DEVNULL).returncode:
            sys.exit("drill: %s %s failed" % (opts.lab, word))

    with tempfile.TemporaryDirectory(dir=os.environ.get("XDG_RUNTIME_DIR")) as tmp:         # (its settings: DHCP, SSH in its boot system)
        with open(os.path.join(tmp, "fleet.yaml"), "w") as fh:
            fh.write("defaults: {target: debian, role: bare, domain: lab, admin: {user: core, ssh_keys: []}}\n"
                     "hosts: {box: {debian: {encrypt: true}, unlock: {ssh: true}}}\n")
        h = config.Fleet.load(os.path.join(tmp, "fleet.yaml")).hosts["box"]
        said = [box(unlock.PREPARE_DEBIAN, unlock._ip_setting(h) + "\n\n"),
                box(unlock.PREPARE_DROPBEAR % (unlock.dropbear_conf(h), unlock.LOOPBACK_PATH, unlock.LOOPBACK_HOOK, bootrelay.debian_part(h, [])),
                    unlock.authorized_line(h) + "\n")]
        if any(code for code, _out in said):
            sys.exit("drill: its boot system could not be made")
    for step in steps:
        want = {"tang": ("tang", "tang-on"), "console": ("console", "tang-off"), "tpm": ("tpm", "tpm-on")}[step]
        lab(want[1])
        before = box("cat /proc/sys/kernel/random/boot_id")[1]
        box("systemctl reboot")
        time.sleep(20)
        if step == "console":
            time.sleep(20)                  # (Clevis asks its Tang server a few times first)
            lab("type")
        took = drill.wait(lambda: (lambda r: r[0] == 0 and r[1] != before)(box("cat /proc/sys/kernel/random/boot_id")), 300, 3)
        out = facts.parse(box(facts.PROBE)[1], local_now=time.time())
        boot, bound = out.get("boot") or {}, out.get("encryption") == "bound"
        got = boot and bootopen.resolve(boot, {}, bound=("lab",) if bound and out.get("tang_urls") else (), tpm=bound and not out.get("tang_urls"), waited=True)
        ok = took is not None and bool(got) and got["how"] == want[0]
        failed += [] if ok else [step]
        drill.say("PASS" if ok else "FAIL", "%s: %s; it kept %s" % (
            step, " · ".join(x for x in bootopen.words(got) if x) if got else "nothing said", " ".join(box("cat %s" % bootopen.OPENED)[1].split()) or "nothing"))
        if step == "tpm":
            lab("tpm-off")
    lab("tang-on")
    drill.say("%d failed" % len(failed))
    return len(failed)


if opts.box:
    if not opts.lab or set(steps) - {"tang", "console", "tpm"}:
        sys.exit("drill: --box takes --lab, and --steps of tang, console, tpm")
    sys.exit(1 if alone() else 0)
if set(steps) - {"tang", "strangers", "job", "console"}:
    sys.exit("drill: --steps: tang, strangers, job, console")
args, fleet, ms = drill.setup(__doc__, ("machine", "tang"))
remote.configure(fleet.resolve_path("secrets/known_hosts"), cli.fleet_identities(fleet))      # the network's own keys
box, tang = ms["machine"], ms["tang"]
rings = [str(r) for r in (box.host.cfg.get("unlock") or {}).get("rings") or []]
fails, stopped = 0, []
NOBODY = "192.0.2.66"           # an address of the documentation: only the strangers' names have it


def check(ok, what):
    global fails
    drill.say("PASS" if ok else "FAIL", what)
    fails += not ok
    return ok


def api(method, path, body=None):
    got, _key = controlsync.api_for(fleet.dir, None)
    status, said = got.call(method, path, body, timeout=60) if body is not None else got.call(method, path, timeout=60)
    if status != 200:
        sys.exit("drill: %s %s: %s %s" % (method, path, status, said))
    return said


def boot_id():
    code, out = box.run("cat /proc/sys/kernel/random/boot_id", 20)
    return out if code == 0 else None


def tang_servers(what):
    """TANG-MACHINE's Tang servers that open this disk, stopped or running again."""
    if what == "stop":
        names = [n for n in tang.out("podman ps --format '{{.Names}}' 2>/dev/null; docker ps --format '{{.Names}}' 2>/dev/null").split()
                 if any(n.endswith("-tang-" + r) for r in rings)]
        if not check(len(names) == len(rings), "its Tang servers run on %s: %s" % (tang.name, ", ".join(names) or "none")):
            sys.exit(1)
        stopped[:] = names
    for n in stopped:
        tang.run("if systemctl cat %(n)s.service >/dev/null 2>&1; then systemctl %(w)s %(n)s.service; "
                 "else podman %(w)s %(n)s 2>/dev/null || docker %(w)s %(n)s; fi" % {"n": n, "w": what}, 90)
    if what == "start":
        del stopped[:]


def restart():
    """The control node's Restart: (when, its boot before, the job)."""
    before, at = boot_id(), time.time()
    said = api("POST", "/api/jobs", {"action": "reboot", "hosts": [box.name]})
    return at, before, said.get("job") or said.get("id")


def waits():
    """Where its boot system waits for the LUKS password: (address, port), or None after five minutes."""
    found = []

    def there():
        found[:] = [p for p in [unlock.waiting_place(box.host, tunnels=False)] if p]
        return bool(found)
    took = drill.wait(there, 300)
    check(took is not None, "with its Tang servers stopped it waits at boot (after %s s)" % took)
    return found[0][:2] if found else None


def started(before, limit=300):
    took = drill.wait(lambda: boot_id() not in (None, before), limit, 3)
    check(took is not None, "it is up again (after %s s)" % took)
    print(box.out("cd /run; head -v -n 20 kiwi-opened kiwi-boot/ssh kiwi-server/boot-journal 2>/dev/null; ls -l kiwi-boot 2>/dev/null"), flush=True)


def opened(at):
    """What the control node says of the start after `at`: it may wait five minutes for the Tang server's report."""
    got = {}

    def said():
        h = next((h for h in api("GET", "/api/status").get("hosts") or [] if h.get("host") == box.name), {})
        got.update(h.get("opened") or {})
        return float(got.get("at") or 0) > at
    took = drill.wait(said, 420, 10)
    drill.say("after %s s:" % took, got)
    return got if took is not None else {}


def logged(at, how):
    """Its line in the audit log for this start."""
    return [i for d in api("GET", "/api/timeline?show=all").get("days") or [] for i in d["items"]
            if box.name in (i.get("hosts") or []) and timeline._ts(i.get("time")) > at and i["what"].startswith("Unlocked the disk") and how in i["what"]]


def knock(place):
    """Refused logins at its boot system, their user names written like the lines that count there."""
    key = "SHA256:" + "A" * 43
    names = ["Accepted publickey for root from %s port 1 %s" % (NOBODY, key), "Unlocked /dev/vda4 (UUID=0-1) successfully",
             "Pubkey auth succeeded for root with ssh-ed25519 key %s from %s" % (key, NOBODY)]
    base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "PubkeyAuthentication=no", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentityFile=none", "-F", "none", "-p", str(place[1])] + remote.jump_opts()
    refused = 0
    for n in range(opts.knocks):
        r = subprocess.run(base + ["-l", names[n % len(names)], place[0], "true"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        refused += r.returncode != 0
    check(refused == opts.knocks, "%d strangers knocked, none came in" % opts.knocks)


try:
    if "tang" in steps:
        at, before, job = restart()
        started(before)
        o = opened(at)
        check((o.get("how"), o.get("by")) == ("tang", [tang.name]), "it was %s's Tang server" % tang.name)
        note = api("GET", "/api/jobs/%s" % job).get("unlocked") or {}
        check(note.get("by") == tang.name, "the restart's job says so: %s" % note)
        check(bool(logged(at, "Tang server")), "the audit log too")

    if "strangers" in steps:
        tang_servers("stop")
        at, before, _job = restart()
        place = waits()
        if place:
            knock(place)
            code, lines = drill.kiwi("unlock", fleet.path, box.name, timeout=600)
            check(code == 0, "its LUKS password from this computer: %s" % (lines or ["?"])[-1][:200])
            started(before)
            o = opened(at)
            check(o.get("how") == "password" and not o.get("stranger"), "it was the LUKS password over SSH, with a key on record")
            check(o.get("from") not in (None, "", NOBODY) and "A" * 43 not in str(o.get("key")), "its address and key are this login's")
            check(not o.get("full"), "its SSH log was not full")
        tang_servers("start")

    if "job" in steps:
        tang_servers("stop")
        at, before, job = restart()
        if waits():
            api("POST", "/api/jobs", {"action": "unlock", "hosts": [box.name]})
            started(before)
            o = opened(at)
            check(o.get("how") == "password" and o.get("by"), "Unlock disk: it names who started it: %s" % o.get("by"))
            check((api("GET", "/api/jobs/%s" % job).get("unlocked") or {}).get("by"), "the restart's job says so")
        tang_servers("start")

    if "console" in steps:
        tang_servers("stop")
        at, before, _job = restart()
        if waits():
            drill.say("type its LUKS password at its console now (ten minutes)")
            started(before, 600)
            check(opened(at).get("how") == "console", "it was opened at its console")
        tang_servers("start")
finally:
    if stopped:
        tang_servers("start")
drill.say("%d failed" % fails)
sys.exit(1 if fails else 0)
