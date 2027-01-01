#!/usr/bin/env python3
"""Use empty disk (docs/design/disks.md, "New machines"): a new machine with seven more disks, two of them empty, and an empty USB disk, on a virtual machine.

    tests/drills/first-disk-vm.py up debian13|ubuntu2604|coreos
    tests/drills/first-disk-vm.py never | used | restart | cut
    tests/drills/first-disk-vm.py all debian13|ubuntu2604|coreos        every step above on VMs made anew
    tests/drills/first-disk-vm.py down

What each step proves, a PASS or FAIL line per check:
  never    which disk the first apply takes, decided on the machine and then stopped: the largest empty one that is not on USB (Debian's
           cloud kernel does not see that one). None when there are only disks with a filesystem, in LUKS, with a partition table
           alone, of LVM and with a few bytes in the middle; none with the switch off; none for a machine that was adopted, restored,
           moved or applied before, with Data disks or an app folder of a person's own, or with files in an app folder. Every disk
           holds what it held
  used     the real first apply: one filesystem on the largest empty disk, its line in the network's file, the apps' data there; the
           other six disks byte for byte as before; a second apply changes nothing
  restart  the same after a restart
  cut      the power cut while the first apply formats it, and the next apply finishes it

The VM and everything else as tests/drills/data-disk-vm.py has it, whose functions these are (KIWI_DATADISK_DIR, VMHOST).
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import time
import zlib

spec = importlib.util.spec_from_file_location("datadiskvm", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data-disk-vm.py"))
dd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dd)
dd.VM = os.environ.get("KIWI_DATADISK_VM", "hdisk-new")           # (another name: a second one beside it)
dd.MAC, dd.MEMORY, dd.SYSTEM = "52:54:00:d1:5d:%02x" % (zlib.crc32(dd.VM.encode()) % 256), 4096, "20G"
WITH = {"KIWIFS": "a filesystem", "KIWILUKS": "LUKS", "KIWITABLE": "a partition table alone", "KIWILVM": "LVM", "KIWIBYTES": "16 bytes in the middle"}
EMPTY = ("KIWIEMPTY1", "KIWIEMPTY2")
dd.DISKS = [("vd" + "bcdefgh"[i], "virtio", serial, "") for i, serial in enumerate([*WITH, *EMPTY])] + [("sdu", "usb", "KIWIUSB", "")]
dd.SIZES = dict({k: "3G" for k in WITH}, KIWIEMPTY1="2G", KIWIEMPTY2="1G", KIWIUSB="4G")
D, V, VM, HOST, FLEET, check, say, on, vm, wait = dd.D, dd.V, dd.VM, dd.HOST, dd.FLEET, dd.check, dd.say, dd.on, dd.vm, dd.wait
sys.path.insert(0, os.path.join(dd.ROOT, "lib"))
APPS = ("kn-nginx", "kn-paste", "kn-backup-server")
LINE = "/dev/disk/by-id/virtio-KIWIEMPTY1 /mnt/data xfs"
NOTE = "behind the printer"
STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


def make_fleet(system):
    """A network of one machine at home, and the new one as `add` writes it."""
    old(system)
    dd.fleet_edit(lambda _h, d: d["hosts"].pop(HOST))


old, dd.make_fleet = dd.make_fleet, make_fleet


def add(*more, fleet=FLEET):
    rc, out = dd.kiwi("add", fleet, "node", HOST, "--home", "--target", "coreos" if dd.T["system"] == "coreos" else "debian", "--address", dd.T["address"],
                      "--modules", "reverse-proxy,paste,backup-server", "--accept-plain-disk", *more)
    if rc != 0:
        raise SystemExit("add: " + out[-600:])


def plain(h, _d):
    """The cloud image's system disk is not encrypted; no updates and no Tang server while the drill runs."""
    h["updates"] = {"enabled": False}
    h.pop("unlock", None)
    h["node"]["modules"] = [m for m in h["node"]["modules"] if m != "tang"]
    h["node"].pop("tang", None)
    h["node"]["backup-server"] = {"clients": [HOST + ".home"]}
    if "debian" in h:
        h["debian"] = {"encrypt": False}
    else:
        h["encryption"] = False


def sums(*serials):
    """What each disk holds, read past the cache (Ubuntu 26.04's own dd cannot do that on every disk; GNU's is gnudd there)."""
    out = {}
    for s in [*serials, *(["KIWIUSB"] if usb() else [])]:
        got = vm("bash -c %s 3>&1" % dd.shlex.quote("$(command -v gnudd || echo dd) if=$(ls /dev/disk/by-id/*%s* | head -n 1) bs=4M iflag=direct 2>/dev/null | tee >(wc -c >&3) | sha256sum" % s), 300)[1].split()
        if str(int(dd.SIZES[s][:-1]) * 1024 ** 3) not in got:
            raise SystemExit("the disk %s was not read whole: %s" % (s, got))
        out[s] = next(x for x in got if len(x) == 64)
    return out


def usb():
    return vm("ls /dev/disk/by-id/usb-*KIWIUSB*")[0] == 0


def fill():
    """What the disks that are not empty hold."""
    rc, out = vm(r"""export DEBIAN_FRONTEND=noninteractive; command -v cryptsetup >/dev/null && command -v pvcreate >/dev/null || { apt-get update -q; apt-get install -y -q cryptsetup lvm2; } >/dev/null 2>&1
set -e; d=/dev/disk/by-id/virtio-KIWI
mkfs.ext4 -q -F -L letters ${d}FS; mount ${d}FS /mnt; echo old > /mnt/old; umount /mnt
printf x | cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file - ${d}LUKS
echo 'label: gpt' | sfdisk -q ${d}TABLE
pvcreate -q ${d}LVM >/dev/null
printf 'sixteen letters.' | $(command -v gnudd || echo dd) of=${d}BYTES bs=1 seek=$((3 * 512 * 1024 * 1024)) conv=notrunc 2>/dev/null
sync; udevadm settle""", 900)
    check(rc == 0, "five disks that are not empty: " + ", ".join(WITH.values()), out)


def up(system):
    dd.up(system)
    add()
    dd.fleet_edit(plain)
    fill()


def decide(what, file=None, state=None, before="true", after="true"):
    """The first apply as far as its choice: the real command on a copy of the network, stopped before it renders anything."""
    work = os.path.join(dd.S, "try")
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(os.path.dirname(FLEET), work)
    fleet = os.path.join(work, "fleet.yaml")
    if file:
        import yaml
        with open(fleet) as f:
            d = yaml.safe_load(f)
        file(d["hosts"][HOST], d)
        with open(fleet, "w") as f:
            f.write(yaml.safe_dump(d, sort_keys=False))
    with open(fleet) as f:
        text = f.read()
    with open(fleet, "w") as f:
        f.write(text.replace("  %s:\n" % HOST, "  # bought in autumn\n  %s:     # %s\n" % (HOST, NOTE)))
    if state:
        from kiwiserver import fleetstate
        fleetstate.change(work, state)
    tool = os.path.join(dd.S, "kiwi-decide")
    with open(tool, "w") as f:
        f.write("#!/usr/bin/env python3\nimport sys\nsys.path.insert(0, %r)\nfrom kiwiserver import cli\n\n\ndef stop(*a, **k):\n    sys.exit('decided')\n\n\n"
                "cli.check = stop\nsys.exit(cli.main(sys.argv[1:]))\n" % os.path.join(dd.ROOT, "lib"))
    os.chmod(tool, 0o700)
    vm(before)
    began = time.time()
    r = subprocess.run([tool, "apply", fleet, HOST, "--ssh", dd.ssh_target()], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300,
                       env=dict({k: v for k, v in os.environ.items() if k != "SSH_AUTH_SOCK"}, KIWI_SSH_JUMP=dd.VMHOST, KIWI_SSH_REUSE="0"))
    vm(after)
    import yaml
    with open(fleet) as f:
        text = f.read()
    block = yaml.safe_load(text)["hosts"][HOST]
    if NOTE not in text or "# bought in autumn" not in text:
        check(False, what + ": the comments in the network's file stay", text[-800:])
    said = (r.stdout + r.stderr).strip()
    if "decided" not in said:
        check(False, what + ": the apply got as far as its choice", said[-500:])
    return block, said, time.time() - began


def disks(live, *targets):
    """The empty disks out of the machine, or back in."""
    for t in targets:
        serial = next(s for x, _b, s, _w in dd.DISKS if x == t)
        on("%s attach-disk %s %s/%s.qcow2 %s --targetbus virtio --serial %s --driver qemu --subdriver qcow2 --live --config" % (V, VM, D, t, t, serial) if live
           else "%s detach-disk %s %s --live --config" % (V, VM, t))
    time.sleep(4)


@step
def never():
    """Which disk, and when none."""
    was = sums(*WITH, *EMPTY)
    none = lambda b: "auto_data_disk" not in b and "docker_dir" not in b["node"] and not b.get("mounts")
    b, said, took = decide("the switch on")
    check(b.get("mounts") == [LINE] and b["node"].get("docker_dir") == "/mnt/data/docker" and "auto_data_disk" not in b,
          "a new machine: the largest empty disk, its line and the apps' folder in the network's file, the switch gone (%.0f s)" % took, (b, said[-400:]))
    if usb():
        check(b.get("mounts") == [LINE], "and not the USB disk, which is empty and larger")
    else:
        say("      the system does not see the USB disk")
    disks(False, "vdg", "vdh")
    b, said, took = decide("no empty disk")
    check(none(b), "only disks with data (%s): none is taken (%.0f s)" % (", ".join(WITH.values()), took), (b, said[-400:]))
    disks(True, "vdg", "vdh")
    b, said, _ = decide("the switch off", file=lambda h, d: h.pop("auto_data_disk"))
    check(none(b), "the switch off: none", (b, said[-400:]))
    for word, state in (("adopted", lambda s: s.setdefault("adopted", {}).__setitem__(HOST, 1)), ("restored, its machine lost", lambda s: s.setdefault("lost", {}).__setitem__(HOST, 1)),
                        ("with a backup", lambda s: s.setdefault("backed_up", {}).__setitem__(HOST, 1)), ("applied before", lambda s: s.setdefault("applied", {}).__setitem__(HOST, 1)),
                        ("with an app moved to it", lambda s: s.setdefault("moved", {}).setdefault("paste", {}).__setitem__("x", {"from": "feijoa", "to": HOST}))):
        b, said, _ = decide(word, state=state)
        check(none(b), "a machine %s: none, and the switch is gone" % word, (b, said[-400:]))
    own = ["LABEL=old /mnt/old"]
    b, said, _ = decide("own mounts", file=lambda h, d: h.__setitem__("mounts", own))
    check(b.get("mounts") == own and "docker_dir" not in b["node"] and "auto_data_disk" not in b, "a machine with Data disks of a person's own: they stay, no other", (b, said[-400:]))
    b, said, _ = decide("mounts for all", file=lambda h, d: d["defaults"].__setitem__("mounts", own))
    check(none(b), "Data disks set for every machine: none", (b, said[-400:]))
    b, said, _ = decide("its own app folder", file=lambda h, d: h["node"].__setitem__("docker_dir", "/srv/apps"))
    check(b["node"].get("docker_dir") == "/srv/apps" and not b.get("mounts") and "because you set docker_dir" in said, "a machine with an app folder of a person's own: it stays, no disk, and it says why", (b, said[-400:]))
    b, said, _ = decide("a downloads folder", file=lambda h, d: (h["node"]["modules"].append("downloader"), h["node"].__setitem__("downloader", {"download_dir": "/srv/films", "transmission_password": "x"})))
    check(b.get("mounts") == [LINE] and b["node"]["downloader"].get("download_dir") == "/srv/films", "a downloads folder of a person's own stays, the disk is taken", (b, said[-400:]))
    b, said, _ = decide("files there", before="mkdir -p /home/user/docker/old && echo mine > /home/user/docker/old/file", after="rm -rf /home/user/docker/old")
    check(none(b), "files in the app folder: none", (b, said[-400:]))
    now = sums(*WITH, *EMPTY)
    check(now == was, "after all these looks every disk holds what it held", [k for k in was if was[k] != now.get(k)])


def running():
    return sorted(n for n in vm("podman ps --format '{{.Names}}'")[1].split() if n in APPS)


def whole(words):
    check(wait(lambda: running() == sorted(APPS), 300) is not None, "%s: its apps run" % words, vm("podman ps -a")[1])
    rc, out = vm("findmnt -rno TARGET,SOURCE,FSTYPE /mnt/data; ls /mnt/data/docker | tr '\\n' ' '; echo; ls -A /home/user/docker 2>/dev/null | wc -l; lsblk -rno NAME,FSTYPE /dev/disk/by-id/virtio-KIWIEMPTY1; "
                 "podman inspect -f '{{range .Mounts}}{{.Source}} {{end}}' %s" % " ".join(APPS))
    check(rc == 0 and out.split()[0] in ("/mnt/data", "/var/mnt/data") and " xfs" in out.splitlines()[0] and out.splitlines()[2] == "0" and "/mnt/data/docker/kn-backup-server/data" in out,
          "%s: one filesystem on the largest empty disk, the apps' folders there, none in /home/user/docker" % words, out)
    say("      " + out.replace("\n", "\n             "))


@step
def used():
    """The first apply."""
    was = sums(*WITH, "KIWIEMPTY2")
    began = time.time()
    rc, out = dd.apply()
    check(rc == 0, "the first apply goes through (%d s)" % (time.time() - began), out[-1500:])
    check(dd.mounts() == [LINE], "the disk's line is in the network's file", dd.mounts())
    whole("after the first apply")
    vm("echo kept > /mnt/data/docker/proof; sync")
    now = sums(*WITH, "KIWIEMPTY2")
    check(now == was, "the other six disks are byte for byte as before", [k for k in was if was[k] != now.get(k)])
    uuid = vm("blkid -c /dev/null -o value -s UUID /dev/disk/by-id/virtio-KIWIEMPTY1")[1]
    with open(FLEET) as f:
        text = f.read()
    rc, out = dd.apply()
    with open(FLEET) as f:
        same = f.read() == text
    check(rc == 0 and same and vm("blkid -c /dev/null -o value -s UUID /dev/disk/by-id/virtio-KIWIEMPTY1; cat /mnt/data/docker/proof")[1].split() == [uuid, "kept"],
          "a second apply: the same filesystem, the same file", out[-600:])


@step
def restart():
    """The machine started anew."""
    took = dd.restart()
    check(took is not None, "the machine is back (%s s)" % took)
    whole("after a restart")
    check(vm("cat /mnt/data/docker/proof")[1] == "kept", "with the data that was there", "")


@step
def cut():
    """The power cut while the first apply formats the disk. Each time on a machine made anew."""
    moments = [("its filesystem noted, hardly begun", "ls /etc/kiwi-server/disks/*.making", 15), ("its filesystem begun", dd.FS_THERE, 40)]
    for words, test, iops in moments:
        up(dd.T["system"])
        was = sums(*WITH, "KIWIEMPTY2")
        dd.slow("vdg", 2000)
        p = subprocess.Popen([dd.tool(), "apply", FLEET, HOST, "--ssh", dd.ssh_target()], env=dict({k: v for k, v in os.environ.items() if k != "SSH_AUTH_SOCK"}, KIWI_SSH_JUMP=dd.VMHOST, KIWI_SSH_REUSE="0"),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        wait(dd.mounts, 120, 1)
        dd.slow("vdg", iops)
        seen = vm("dev=/dev/disk/by-id/virtio-KIWIEMPTY1; n=0; until %s >/dev/null; do n=$((n + 1)); [ $n -lt 9000 ] || exit 9; sleep 0.05; done 2>/dev/null" % test, 600)[0]
        on("%s destroy %s >/dev/null" % (V, VM))
        try:
            out = p.communicate(timeout=60)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
        on("%s start %s >/dev/null" % (V, VM))
        back = wait(lambda: vm("true", 15)[0] == 0, 300, 3)
        left = vm("ls /etc/kiwi-server/disks/; blkid -p -o export /dev/disk/by-id/virtio-KIWIEMPTY1")[1]
        check(seen == 0 and back is not None and p.returncode != 0 and ".making" in left and dd.mounts() == [LINE],
              "the power cut in the first apply (%s); left: %s" % (words, " ".join(left.split())), (seen, out[-500:]))
        rc, out = dd.apply()
        check(rc == 0 and ".making" not in vm("ls /etc/kiwi-server/disks/")[1], "the next apply finishes it", out[-1000:])
        whole("after the cut")
        now = sums(*WITH, "KIWIEMPTY2")
        check(now == was, "the other six disks are byte for byte as before", [k for k in was if was[k] != now.get(k)])


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "up":
        up(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "down":
        dd.down()
    elif what == "all":
        up(sys.argv[2] if len(sys.argv) > 2 else "")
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
