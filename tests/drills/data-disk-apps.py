#!/usr/bin/env python3
"""Apps whose data disk is away (docs/design/disks.md, "Apps while the disk is away"): a virtual machine with apps on two data disks.

    tests/drills/data-disk-apps.py up debian13|ubuntu2604|coreos
    tests/drills/data-disk-apps.py apps | store | stack | empty | hand | locked | look
    tests/drills/data-disk-apps.py all          every step above, in that order
    tests/drills/data-disk-apps.py down         the VM, its disks and the drill's network are gone (the images stay)

What each step proves, a PASS or FAIL line per check:
  apps     a machine with its stack on one data disk and the backup server's store on another, applied over SSH: the apps run
  store    the store's disk is taken out while the machine is off: the problem names its model, size, place and the app that waits;
           the other apps run; nothing is written into the empty folder, not by an apply either; the clean-up of the backups does
           nothing there; the disk plugged in again: the app starts without anybody
  stack    the same for the disk the stack itself is on: nothing starts, and the problem names every app
  empty    another disk, an empty one, under the store disk's name: not formatted, by the start or by an apply; the disk of before: as above
  hand     the store on a disk that a person's own line in /etc/fstab mounts: away, the app waits and the clean-up does nothing
  locked   the store on an encrypted disk whose key file is away: locked, the app waits; the key there again: it starts
  look     how long the look at an empty disk takes that `Use empty disk` does before the first apply, at full speed and as a slow hard disk

The VM and everything else as tests/drills/data-disk-vm.py has it, whose functions these are (KIWI_DATADISK_DIR, VMHOST).
"""
import argparse
import importlib.util
import os
import subprocess
import sys
import time
import zlib

spec = importlib.util.spec_from_file_location("datadiskvm", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data-disk-vm.py"))
dd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dd)
dd.VM = os.environ.get("KIWI_DATADISK_VM", "hdisk-apps")           # (another name: a second one beside it)
dd.MAC, dd.MEMORY, dd.SYSTEM = "52:54:00:d1:5d:%02x" % (zlib.crc32(dd.VM.encode()) % 256), 4096, "20G"
D, V, VM, HOST, check, say, on, vm, wait = dd.D, dd.V, dd.VM, dd.HOST, dd.check, dd.say, dd.on, dd.vm, dd.wait
sys.path.insert(0, os.path.join(dd.ROOT, "lib"))

STACK, STORE = "/mnt/data/docker", "/mnt/data2/store"
APPS = ("kn-nginx", "kn-paste", "kn-backup-server")
SDA = "--targetbus scsi --serial KIWISCSI1 --wwn 5000c500a1b2c3d4"
VDB = "--targetbus virtio --serial KIWIDATA1"
REPO_PW = "a-test-value"
RT = os.environ.get("RUNTIME", "podman")        # (or docker, which starts what ran before kiwi-stack is asked)
STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


# ---- the machine -------------------------------------------------------------------------------------------------
def network(data_dir, *more):
    """The network's file: a machine with a few small apps, its stack on the first data disk, the store at `data_dir`."""
    ids = {k.rsplit("-", 1)[-1]: k for k in dd.drives()}
    first = next(k for k in ids.values() if "KIWIDATA1" in k)
    store = next(k for k, d in dd.drives().items() if d.get("serial") == "KIWISCSI1")

    def change(h, d):
        h.update(role="node", network={"dhcp": False, "address": dd.T["address"] + "/24", "gateway": "192.168.122.1"},
                 node={"vpn": False, "runtime": RT, "modules": ["reverse-proxy", "paste", "backup-server"], "docker_dir": STACK,
                       "backup-server": {"clients": [HOST + ".home"], "data_dir": data_dir}})
        h["mounts"] = ["/dev/disk/by-id/%s /mnt/data xfs" % first] + ([] if more else ["/dev/disk/by-id/%s /mnt/data2 xfs" % store]) + list(more)
    dd.fleet_edit(change)


def running():
    return sorted(n for n in vm(RT + " ps --format '{{.Names}}'")[1].split() if n in APPS)


def power_off():
    on("%s shutdown %s >/dev/null" % (V, VM))
    if wait(lambda: "shut off" in on("%s domstate %s" % (V, VM))[1], 150, 3) is None:
        on("%s destroy %s >/dev/null" % (V, VM))


def power_on():
    on("%s start %s >/dev/null" % (V, VM))
    dd.record_console()
    return wait(lambda: vm("true", 15)[0] == 0, 300, 3)


def take_out(target, link):
    """The disk gone at a start: the machine off, the disk out, the machine on."""
    power_off()
    rc, out = on("%s detach-disk %s %s --config" % (V, VM, target))
    took = power_on()
    check(rc == 0 and took is not None and not vm("ls /dev/disk/by-id/%s 2>/dev/null" % link)[1], "the disk %s is out, the machine started without it" % target, out)


def put_in(target, how, file=None):
    """The disk plugged into the running machine; when it went in."""
    rc, out = on("%s attach-disk %s %s/%s.qcow2 %s %s --driver qemu --subdriver qcow2 --live --config" % (V, VM, D, file or target, target, how))
    if rc != 0:
        raise SystemExit("attach: " + out[-400:])
    return time.time()


def problems():
    """What the machine reports now: (the data disks, its problems), as the control node makes them of the report."""
    from kiwiserver import facts
    for _ in range(4):
        rc, out = vm(facts.PROBE, 120)
        f = facts.parse(out)
        if f.get("uptime"):
            break
        say("      no report (%s): %s" % (rc, out[-300:]))
        time.sleep(5)
    f["uptime"] = max(f.get("uptime") or 0, 3600)       # (in its first minutes nothing is said of an app that is down)
    return f.get("data_disks") or [], facts.assess(f)[1]


def says(at, state, size, model, apps, waits):
    """The problem of the missing disk: its words; and no second problem for an app that waits for it."""
    disks, found = problems()
    mine = [p for p in found if p["key"] == "data-disk"]
    words = " | ".join("%s: %s %s" % (p["title"], p["text"], p["hint"]) for p in mine)
    check(len(mine) == 1 and all(w in mine[0]["text"] for w in (size, model, at)) and state in mine[0]["text"] and all(a in mine[0]["text"] + mine[0]["hint"] for a in apps),
          "the problem names the disk's model, size and place, and the apps that wait: " + words, (disks, mine))
    extra = [p["text"] for p in found if p.get("target") in waits or any(w in p["text"] for w in waits) or p["key"] == "failed-units"]
    check(not extra, "no second problem for what waits for it", extra)


def untouched(at, what):
    rc, out = vm("findmnt -rn %s; find %s -mindepth 1 | head; lsattr -d %s" % (at, at, at))
    check(out.split("-")[0].strip() == "" and "i" in out.split()[0], "%s: nothing is in the empty folder %s, and nothing can be written there" % (what, at), out)


def reach():
    from kiwiserver import cli, remote
    os.environ.update(KIWI_SSH_JUMP=dd.VMHOST, KIWI_SSH_REUSE="0")
    os.environ.pop("SSH_AUTH_SOCK", None)
    fleet, _roles, _ms = cli.load(argparse.Namespace(fleet=dd.FLEET))
    remote.configure(fleet.resolve_path("secrets/known_hosts"), cli.fleet_identities(fleet))
    return fleet.hosts[HOST]


def image():
    return vm("%s image ls --format '{{.Repository}}:{{.Tag}}' | grep -m 1 'restic/restic:' || { %s pull -q docker.io/restic/restic:latest >/dev/null; echo docker.io/restic/restic:latest; }" % (RT, RT), 300)[1].splitlines()[-1]


def make_repo(store):
    """A machine's repository in the store, with five backups of five days."""
    run = "%s run --rm -i --network none --security-opt label=disable -e RESTIC_PASSWORD=%s -v %s/drill:/repo -v /etc/hostname:/x:ro %s -r /repo --no-cache" % (RT, REPO_PW, store, image())
    rc, out = vm("set -e; rm -rf %s/drill; mkdir -p %s/drill; %s init -q; for i in 1 2 3 4 5; do %s backup -q --host drill --time \"2026-12-0$i 10:00:00\" /x; done" % (store, store, run, run), 300)
    check(rc == 0, "a repository with five backups in the store", out[-400:])


def clean_up(store, dry=False):
    """The control node's clean-up of that repository (backup.prune_repository): (its result or None, what it said)."""
    from kiwiserver import backup, util
    reach()
    try:
        return backup.prune_repository(dd.ssh_target(), RT, store + "/drill", image(), REPO_PW, keep={"last": 2}, dry_run=dry), ""
    except util.KiwiError as e:
        return None, str(e)


def no_clean_up(at, store):
    """With the disk away the clean-up refuses before it runs anything there."""
    began = vm("date +%s")[1]
    got = [clean_up(store, dry) for dry in (False, True)]
    ran = vm("%s events --since %s --until $(date +%%s) --filter event=create | grep -i restic" % (RT, began))[1]
    check(all(r is None and "not mounted" in why for r, why in got) and not ran, "the clean-up of the backups does nothing there: " + got[0][1][-90:], (got, ran))
    untouched(at, "after the clean-up")


def comes_back(began, want, proof):
    took = wait(lambda: running() == sorted(want), 300, 3)
    check(took is not None, "the disk is back: everything runs again, started by nobody (%d s after it was plugged in)" % (time.time() - began),
          vm(RT + " ps -a --format '{{.Names}} {{.Status}}'; journalctl -b -u kiwi-stack-disks -u kiwi-data-disks -u kiwi-stack --no-pager | tail -n 15")[1])
    check(vm("cat " + proof)[1] == "kept", "with the data that was on it", vm("ls -la $(dirname %s)" % proof)[1])
    check(not [p["text"] for p in problems()[1] if p["key"] in ("data-disk", "service")], "and no problem is left of it", problems()[1])


@step
def apps():
    """The apps on their data disks."""
    network(STORE)
    began = time.time()
    rc, out = dd.apply()
    check(rc == 0, "the first apply goes through (%d s)" % (time.time() - began), out[-1500:])
    check(wait(lambda: running() == sorted(APPS), 240) is not None, "its apps run: " + " ".join(running()), vm(RT + " ps -a")[1])
    rc, out = vm("findmnt -rno TARGET --target %s; findmnt -rno TARGET --target %s; cat /etc/kiwi-server/disks/details; df -h / | tail -n 1" % (STACK, STORE))
    check(rc == 0 and [x.removeprefix("/var") for x in out.split()[:2]] == ["/mnt/data", "/mnt/data2"], "the stack is on the first data disk, the store on the second", out)
    say("     " + out.replace("\n", "\n            "))
    vm("echo kept > %s/proof; echo kept > %s/proof; sync" % (STACK, STORE))
    make_repo(STORE)


def away(target, how, at, store, state, size, model, names, waits, runs, proof, file=None):
    """What holds while a disk is away, whatever the reason; then the disk is plugged in."""
    time.sleep(75)          # (the units that wait have asked several times by then)
    says(at, state, size, model, names, waits)
    check(running() == sorted(runs), "the apps without data on it run, the others do not: %s" % (" ".join(running()) or "none"), vm(RT + " ps -a")[1])
    untouched(at, "a minute after the start")
    vm("kiwi-stack start; kiwi-stack up; %s" % ("docker restart " + " ".join(waits) if RT == "docker" else "systemctl start " + " ".join(waits)), 300)
    check(not set(running()) & set(waits), "a start by hand starts none of them", running())
    untouched(at, "after a start by hand")
    if store:
        no_clean_up(at, store)
    rc, out = dd.apply()
    said = [ln for ln in out.splitlines() if "data disk" in ln]
    check(rc != 0 and said, "an apply stops: " + (said or [""])[-1][-200:], out[-600:])
    untouched(at, "after the apply")
    began = put_in(target, how, file)
    comes_back(began, APPS, proof)


@step
def store():
    """The store's disk is taken out."""
    take_out("sda", "scsi-35000c500a1b2c3d4")
    away("sda", SDA, "/mnt/data2", STORE, "missing", "2 GB", "QEMU HARDDISK", ["restic"], ["kn-backup-server"], ["kn-nginx", "kn-paste"], STORE + "/proof")
    got, why = clean_up(STORE)
    check(got and got["kept"] == 2 and got["removed"] == 3, "with the disk there the clean-up keeps two backups and removes three", (got, why))


@step
def stack():
    """The disk of the stack itself is taken out."""
    take_out("vdb", "virtio-KIWIDATA1")
    away("vdb", VDB, "/mnt/data", "", "missing", "2 GB", "", ["restic", "PrivateBin"], list(APPS), [], STACK + "/proof")


@step
def empty():
    """An empty disk under the name of the store's disk."""
    power_off()
    on("cd %s; qemu-img create -q -f qcow2 swap-sda.qcow2 2G; %s detach-disk %s sda --config; %s attach-disk %s %s/swap-sda.qcow2 sda %s --driver qemu --subdriver qcow2 --config"
       % (D, V, VM, V, VM, D, SDA))
    took = power_on()
    zero = vm("dd if=/dev/sda bs=4M 2>/dev/null | tr -d '\\0' | wc -c")[1]
    check(took is not None and zero == "0", "the machine started with an empty disk under the name of its data disk", zero)
    time.sleep(75)
    disks, found = problems()
    mine = [p for p in found if p["key"] == "data-disk"]
    check(len(mine) == 1 and "/mnt/data2" in mine[0]["text"] and "restic" in mine[0]["text"] + mine[0]["hint"], "the problem: " + " ".join(p["text"] for p in mine), (disks, found))
    check(running() == ["kn-nginx", "kn-paste"], "the backup server waits, the others run", running())
    untouched("/mnt/data2", "a minute after the start")
    no_clean_up("/mnt/data2", STORE)
    rc, out = dd.apply()
    zero = vm("dd if=/dev/sda bs=4M 2>/dev/null | tr -d '\\0' | wc -c")[1]
    check(rc != 0 and "did not format this disk" in out and zero == "0", "an apply does not format it: " + next((ln for ln in out.splitlines() if "did not format" in ln), "")[-220:], out[-600:])
    on("%s detach-disk %s sda --live --config" % (V, VM))
    time.sleep(5)
    comes_back(put_in("sda", SDA), APPS, STORE + "/proof")
    on("rm -f %s/swap-sda.qcow2" % D)
    rc, out = dd.apply()
    check(rc == 0, "an apply goes through again", out[-600:])


@step
def hand():
    """A mount of a person's own, not in the machine's Data disks."""
    line = "LABEL=archive /srv/archive ext4 defaults,nofail 0 2"
    rc, out = vm("set -e; mkfs.ext4 -q -L archive /dev/disk/by-id/virtio-KIWIDATA2; mkdir -p /srv/archive; echo '%s' >> /etc/fstab; systemctl daemon-reload; mount /srv/archive; "
                 "mkdir /srv/archive/store; echo kept > /srv/archive/store/proof" % line)
    check(rc == 0, "a disk in /etc/fstab by a line of a person's own", out)
    had = dd.mounts()
    dd.fleet_edit(lambda h, _d: h["node"]["backup-server"].__setitem__("data_dir", "/srv/archive/store"))
    rc, out = dd.apply()
    check(rc == 0 and line in vm("cat /etc/fstab")[1] and running() == sorted(APPS), "the backup server's store is on it; the apply keeps the line", out[-600:])
    make_repo("/srv/archive/store")
    take_out("vdc", "virtio-KIWIDATA2")
    time.sleep(75)
    check(running() == ["kn-nginx", "kn-paste"], "the disk away: the backup server waits, the others run", vm(RT + " ps -a")[1])
    check(not vm("find /srv/archive -mindepth 1")[1], "nothing is written into its empty folder", vm("find /srv/archive -mindepth 1")[1])
    got = [clean_up("/srv/archive/store", dry) for dry in (False, True)]
    check(all(r is None and "not mounted" in why for r, why in got) and not vm("find /srv/archive -mindepth 1")[1], "the clean-up does nothing there: " + got[0][1][-90:], got)
    say("      its problems: " + (" | ".join(p["text"] for p in problems()[1]) or "none"))
    comes_back(put_in("vdc", "--targetbus virtio --serial KIWIDATA2"), APPS, "/srv/archive/store/proof")
    dd.fleet_edit(lambda h, _d: h["node"]["backup-server"].__setitem__("data_dir", STORE))
    vm("sed -i '/LABEL=archive/d' /etc/fstab; systemctl daemon-reload")
    rc, out = dd.apply()
    vm("umount /srv/archive")
    check(rc == 0 and dd.mounts() == had, "back to the store of before", out[-600:])


@step
def locked():
    """An encrypted data disk whose key is not there at the start."""
    if not dd.T.get("encrypted"):
        vm("export DEBIAN_FRONTEND=noninteractive; command -v cryptsetup >/dev/null || { apt-get update -q; apt-get install -y -q cryptsetup; } >/dev/null 2>&1", 900)
        rc, out = vm("umask 077; printf %%s %s > /run/pw; cryptsetup luksFormat --batch-mode --type luks2 --key-file /run/pw /dev/disk/by-id/virtio-KIWISYSTEM; rc=$?; rm -f /run/pw; exit $rc" % dd.PW)
        check(rc == 0, "the stand-in for an encrypted system disk", out)
        if dd.T["system"] == "coreos":
            os.makedirs(os.path.join(dd.S, "fleet", "secrets", "luks"), mode=0o700, exist_ok=True)
            with open(os.open(os.path.join(dd.S, "fleet", "secrets", "luks", HOST + ".key"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(dd.PW)
        else:
            dd.fleet_edit(lambda h, _d: h.__setitem__("debian", {"encrypt": True, "passphrase": dd.PW}))
        dd.keep(encrypted=True)
    name = dd.by_id("KIWIDATA3")
    dd.fleet_edit(lambda h, _d: (h["mounts"].__setitem__(slice(None), [m + " plain" if "plain" not in m else m for m in h["mounts"] if "/mnt/data3" not in m] + ["/dev/disk/by-id/%s /mnt/data3 xfs" % name]),
                                 h["node"]["backup-server"].__setitem__("data_dir", "/mnt/data3/store")))
    rc, out = dd.apply()
    rc2, said = vm("cat /etc/kiwi-server/disks/table; lsblk -rno FSTYPE /dev/disk/by-id/%s | head -n 1" % name)
    check(rc == 0 and "crypto_LUKS" in said and "mnt/data3 file" in said and running() == sorted(APPS), "the store on an encrypted disk, its key in a file on the system disk", out[-800:] + said)
    key = vm("ls /etc/kiwi-server/disks/kiwi-data-*mnt-data3.key")[1]          # (CoreOS: var-mnt-data3)
    check(vm("echo kept > /mnt/data3/store/proof; sync; mv %s /root/away.key" % key)[0] == 0, "its key is taken away", key)
    power_off()
    check(power_on() is not None, "started without that key")
    time.sleep(75)
    says("/mnt/data3", "locked", "2 GB", "", ["restic"], ["kn-backup-server"])
    check(running() == ["kn-nginx", "kn-paste"], "the backup server waits, the others run", running())
    untouched("/mnt/data3", "a minute after the start")
    no_clean_up("/mnt/data3", "/mnt/data3/store")
    vm("mv /root/away.key %s" % key)
    comes_back(time.time(), APPS, "/mnt/data3/store/proof")


@step
def look():
    """How long cli.first_data_disk reads an empty disk before it is taken: datadisk.sample_script, as it runs there."""
    from kiwiserver import cli, datadisk, remote
    h = reach()
    size = os.environ.get("LOOK_SIZE", "4T")
    for name, tune in (("as fast as the host's disk", ""), ("as a slow hard disk: 100 operations and 100 MB a second", "--total-iops-sec 100 --total-bytes-sec 100000000")):
        on("cd %s; rm -f look.qcow2; qemu-img create -q -f qcow2 look.qcow2 %s; %s attach-disk %s %s/look.qcow2 vdk --targetbus virtio --serial KIWILOOK --driver qemu --subdriver qcow2 --cache none --live"
           % (D, size, V, VM, D))
        wait(lambda: vm("test -e /dev/disk/by-id/virtio-KIWILOOK")[0] == 0, 60, 1)
        if tune:
            on("%s blkdeviotune %s vdk %s --live" % (V, VM, tune))
        try:
            drive = next(d for d in cli.disk_rows(dd.ssh_target(), new=h)[1] or [dd.drives()[dd.by_id("KIWILOOK")]] if d.get("serial") == "KIWILOOK")
            for part in range(int(os.environ.get("LOOK_RUNS", "3"))):
                began = time.time()
                try:
                    out = remote.run(dd.ssh_target(), datadisk.sample_script(drive, 600), timeout=620).decode().split("\n")
                except Exception as e:      # noqa: BLE001
                    out = [repr(e)]
                took = time.time() - began
                check(out[:2] == ["0 -", "uniform"] and took < 30, "%s, %s: read in %.1f s (its limit is 30 s)" % (size, name, took), out)
        finally:
            on("%s detach-disk %s vdk --live; rm -f %s/look.qcow2" % (V, VM, D))
            time.sleep(3)


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "up":
        dd.up(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "down":
        dd.down()
    elif what == "all":
        for name, f in STEPS.items():
            say("---- %s" % name)
            try:
                f()
            except Exception as e:      # noqa: BLE001     (one step that broke off: the ones after it still run)
                check(False, "%s broke off" % name, repr(e))
    elif what in STEPS:
        STEPS[what]()
    else:
        raise SystemExit(__doc__)
    if dd.fails:
        raise SystemExit("%d FAILED: %s" % (len(dd.fails), "; ".join(dd.fails)))
