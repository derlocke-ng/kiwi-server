"""Remove and erase a machine (wipe.py, `remove --erase`): the scripts run for real with `sh` against stand-ins of
cryptsetup, lsblk, findmnt and blkid, which keep what a disk holds in a file; the command against a machine and a hosting
provider that are both made up. No disk is ever touched."""
import contextlib
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import yaml  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import backup, cli, control, controlsync, luks, masking, netcup, remote, ui, util, wipe  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_kiwiserver import Base, FakeNetcup, WebBase, _have_web, have, write  # noqa: E402

SYS, DATA, USB = "11111111-aaaa", "22222222-bbbb", "33333333-cccc"

# one program under every name: the disks are a JSON file. A LUKS device: its UUID and its key slots ("?": a header that does
# not read). What a device stands on is a made-up /sys beside it
TOOL = r'''#!@PY@
import json, os, sys
me, a, path = os.path.basename(sys.argv[0]), sys.argv[1:], os.environ["FAKE_DISKS"]
s = json.load(open(path))
with open(path + ".log", "a") as f:
    f.write(json.dumps([me] + a) + "\n")
for word, code in s.get("fails", {}).get(me, []):        # (a tool that fails for these arguments, with nothing on stdout)
    if word in " ".join(a):
        sys.exit(code)
def real(d):
    return s["links"].get(d, d)
def under(d):
    return [d] + [x for u in s["slaves"].get(real(d)[5:], []) for x in under("/dev/" + u)]
if me == "cryptsetup":
    x = s["luks"].get(a[-1])
    if x is None:
        sys.exit(1)
    if a[0] == "luksUUID":
        print(x["uuid"])
    elif a[0] == "luksDump":
        if x["slots"] == "?":
            sys.exit(1)
        print("LUKS header information\nVersion:       \t2\nKeyslots:")
        for n in x["slots"]:
            print("  %d: luks2\n\tKey: 512 bits" % n)
        print("Tokens:\n  0: clevis\nDigests:\n  0: pbkdf2")
    elif a[0] == "luksErase":
        with open(path + ".log", "a") as f:         # (whether its network backup is still on the boot partition then)
            f.write(json.dumps(["copy-there", os.path.exists(os.environ["FAKE_COPY"])]) + "\n")
        if s.get("hangup"):
            os.kill(os.getppid(), 1)
        if a[-1] in s.get("refuse", []):
            sys.exit(5)
        x["slots"] = s.get("after", [])
        s["luks"].update(s.get("swap", {}).get(a[-1], {}))
        json.dump(s, open(path, "w"))
elif me == "lvs":
    for on, group, name, on_what in s.get("lvs", []):
        print("  %s|%s|%s|%s" % (on, group, name, on_what))
elif me == "pvs":
    print("\n".join("  " + d for d in s.get("pvs", {}).get(a[-1].split("=")[1], [])))
elif me == "readlink":
    print(real(a[-1]))
elif me == "lsblk":
    if "SIZE" in a:
        print("  20G")
    elif "-P" in a:             # (the disk a partition is on: its serial number and WWN)
        # (`hardware_until`: so many questions are answered, the ones after them fail)
        if sum('"-P"' in x and x.startswith('["lsblk"') for x in open(path + ".log")) > s.get("hardware_until", 99):
            sys.exit(1)
        for part, serial, wwn in s.get("hardware", {}).get(a[-1], [["p", "", ""]]):
            print('NAME="x1" TYPE="part" SERIAL="" WWN="" PARTUUID="%s"' % part)
            print('NAME="x" TYPE="disk" SERIAL="%s" WWN="%s" PARTUUID=""' % (serial, wwn))
    else:
        for d in under(a[-1]):
            kind = "crypt" if d.startswith("/dev/mapper/luks") else "part"
            print({"NAME": d, "TYPE": kind, "NAME,TYPE": d + " " + kind}[a[a.index("-o") + 1]])
elif me == "unshare":          # (a mount namespace of its own: here the command alone)
    rest = a[a.index("private") + 1:]
    os.execvp(rest[0], rest)
elif me == "mount":
    if a[:2] == ["-o", "remount,rw"] and not os.path.exists(os.environ["FAKE_COPY"] + "-lifted"):
        sys.exit(9)         # (lifted without the mark that a killed run leaves)
    sys.exit(32 if s.get("mount_fails") else 0)
elif me == "mountpoint":        # (the boot partition, and what is mounted at its folder: "bootcopy")
    sys.exit(0 if a[-1] in s.get("mountpoints", ["/boot"]) or a[-1].endswith("/bootcopy") and "bootcopy" in s.get("mountpoints", []) else 32)
elif me == "sync":
    sys.exit(1 if s.get("sync_fails") else 0)
elif me == "findmnt":
    if any("VFS-OPTIONS" in x for x in a):
        opts = s.get("bootopts", "rw,relatime rw,seclabel")
        if "--mountpoint" in a:
            print("%s %s %s 254:3" % (s.get("bootfs", "ext4"), opts, s.get("bootroot", "/")))
        else:
            print("\n".join(["254:3 " + opts.split()[0]] + s.get("bootmounts", [])))
    elif "FSTYPE" in a:
        print("tmpfs" if s.get("ram") else "xfs")
    elif "SOURCE,TARGET" in a:
        for at, src in s["mounts"].items():
            print(src, at)
    elif "--mountpoint" in a:
        if a[-1] not in s["mounts"]:
            sys.exit(1)
        print(s["mounts"][a[-1]])
    else:
        print(s["mounts"][max((m for m in s["mounts"] if (a[-1] + "/").startswith(m.rstrip("/") + "/")), key=len)])
elif me == "blkid":
    if "-t" in a:
        for d, x in s["luks"].items():
            if a[a.index("-t") + 1] == "UUID=" + x["uuid"]:
                print(d)
    elif "TYPE" in a:
        print("crypto_LUKS" if a[-1] in s["luks"] else s["types"][a[-1]])
    else:
        print("\n".join(list(s["luks"]) + list(s["types"])))
'''
MARK = "quince 0123456789abcdef"


def disks(**more):
    '''A machine with an encrypted system disk and data disk, and somebody's own LUKS disk at its USB port.'''
    return dict({"mounts": {"/": "/dev/mapper/luks-root[/root]", "/boot": "/dev/vda3", "/mnt/data": "/dev/mapper/luks-data"},
                 "links": {"/dev/mapper/luks-root": "/dev/dm-0", "/dev/mapper/luks-data": "/dev/dm-1"},
                 "slaves": {"dm-0": ["vda4"], "dm-1": ["sdb1"]}, "btrfs": [], "types": {"/dev/vda2": "vfat", "/dev/vda3": "ext4"},
                 "crypttab": "kiwi-data-mnt-data UUID=%s /etc/kiwi-server/disks/kiwi-data-mnt-data.key luks,nofail\n" % DATA,
                 "luks": {"/dev/vda4": {"uuid": SYS, "slots": [0, 1]}, "/dev/sdb1": {"uuid": DATA, "slots": [0]},
                          "/dev/sdc1": {"uuid": USB, "slots": [0]}}}, **more)


class Machine:
    '''What answers in place of SSH: the script it gets, run here against its made-up disks.'''

    def __init__(self, tmp, state, whose=MARK):
        self.tmp, self.path, self.whose = tmp, os.path.join(tmp, "disks.json"), whose
        self.set(state)
        os.makedirs(os.path.join(tmp, "bin"), exist_ok=True)
        for name in ("cryptsetup", "lsblk", "findmnt", "blkid", "readlink", "systemd-run", "systemctl", "lvs", "pvs", "unshare", "mount", "mountpoint", "sync"):
            p = os.path.join(tmp, "bin", name)
            write(p, TOOL.replace("@PY@", sys.executable))
            os.chmod(p, 0o755)
        write(os.path.join(tmp, "swaps"), "Filename Type Size Used Priority\n")
        self.cut = ""           # the connection ends before this script's answer came
        self.unreached = ""     # no connection opens for this one ("true": the login before the erase, "erase")
        self.asked = []         # (which script, over a strict connection of its own?)
        self.between = None     # what happens between the look and the erase
        self.ostree = False     # a CoreOS machine
        self.boot = "0b0b0b0b-1111"     # the start it is in
        self.lock_wait = 60             # (seconds for backup.py's lock on the boot partition)

    def set(self, state):
        write(self.path, json.dumps(state))
        shutil.rmtree(os.path.join(self.tmp, "sys"), ignore_errors=True)
        for d, on in state["slaves"].items():
            for x in on:
                os.makedirs(os.path.join(self.tmp, "sys/class/block", d, "slaves", x))
        for i, group in enumerate(state["btrfs"]):
            for d in group:
                os.makedirs(os.path.join(self.tmp, "sys/fs/btrfs", str(i), "devices", d))
        write(os.path.join(self.tmp, "crypttab"), state["crypttab"])

    def run(self, tgt, script, data=None, strict=False, **_k):
        kind = "erase" if script == wipe.ERASE else "look" if script == wipe.LOOK else script
        if self.unreached == kind:
            e = KiwiError("core@x: ssh: connect to host 10.84.0.20 port 22: Connection timed out")
            e.unopened = True
            raise e
        if script not in (wipe.LOOK, wipe.ERASE):
            return b""
        self.asked.append((kind, strict))
        if kind == "erase" and self.between:
            self.between()
        write(os.path.join(self.tmp, "whose"), self.whose + "\n" if self.whose else "")
        write(os.path.join(self.tmp, "table"), self.state.get("table", ""))
        write(os.path.join(self.tmp, "devices"), self.state.get("devices", ""))
        if self.ostree:
            write(os.path.join(self.tmp, "ostree"), "")
        write(os.path.join(self.tmp, "boot_id"), self.boot + "\n")
        write(os.path.join(self.tmp, "cmdline"), "root=UUID=0a ro\n")      # (never this computer's: one of ours runs a live system)
        script = script.replace("exec sleep 300", "exec true").replace("flock -w 60 ", "flock -w %d " % self.lock_wait)
        for a, b in (("/boot/kiwi-network-backup", "bootcopy"), ("/run/kiwi-boot-copy.lock", "bootcopy.lock"), ("/run/kiwi-boot-copy-lifted", "bootcopy-lifted"), ("/proc/sys/kernel/random/boot_id", "boot_id"), ("/proc/swaps", "swaps"), ("/run/kiwi-server", "run"), ("/run/ostree-booted", "ostree"), ("/sys/", "sys/"), ("/etc/crypttab", "crypttab"),
                     ("/etc/kiwi-server/stack.env", "stack.env"), ("/var/lib/kiwi-server/whose", "whose"), ("/proc/cmdline", "cmdline"),
                     ("/etc/kiwi-server/disks/table", "table"), ("/etc/kiwi-server/disks/devices", "devices")):
            script = script.replace(a, os.path.join(self.tmp, b))
        r = subprocess.run(["sh", "-c", script], input=data, capture_output=True,
                           env={"PATH": os.path.join(self.tmp, "bin") + ":" + os.environ["PATH"], "FAKE_DISKS": self.path,
                                "FAKE_COPY": os.path.join(self.tmp, "bootcopy")})
        if r.returncode:
            raise KiwiError(r.stderr.decode())
        if self.cut == kind:
            raise KiwiError("ssh: exit 255: connection closed")
        return r.stdout

    @property
    def state(self):
        with open(self.path) as f:
            return json.load(f)

    def slots(self):
        return {x["uuid"]: len(x["slots"]) for x in self.state["luks"].values()}

    def ran(self, name):
        try:
            with open(self.path + ".log") as f:
                return [w for w in map(json.loads, f) if w[0] == name]
        except FileNotFoundError:
            return []


def which(rows):
    """The sum (luks.DISK_ID) of a disk that says this of itself: [[partition id, serial number, WWN]]."""
    return ",".join(hashlib.sha256(("wwn %s|%s|" % (w, p)).encode()).hexdigest()[:24] for w, p in sorted((w, p) for p, _s, w in rows))


class OnMachine(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = d.name
        self.host = mock.Mock(cfg={"mounts": ["LABEL=data /mnt/data"]})
        self.host.name = "quince"
        self.host.provider.return_value = ""

    def machine(self, whose=MARK, **more):
        m = Machine(self.tmp, disks(**more), whose)
        p = mock.patch.object(remote, "run", m.run)
        p.start()
        self.addCleanup(p.stop)
        return m

    def look(self, was=None):
        return wipe.look(self.host, "x", MARK, was)

    def erase(self, found=None):
        return wipe.erase(self.host, "x", found or self.look(), MARK)

    def fates(self, **more):
        self.machine(**more)
        return {d["dev"] or d["at"]: (d["fate"], d["what"]) for d in wipe.fates(self.look())}

    def test_the_look_names_every_disk_and_changes_none(self):
        m = self.machine()
        found = self.look()
        self.assertEqual([(d["dev"], d["uuid"], d["slots"]) for d in found["system"]], [("/dev/vda4", SYS, 2)])
        self.assertEqual([(d["dev"], d["at"]) for d in found["data"]], [("/dev/sdb1", "/mnt/data")])
        self.assertEqual(([d["dev"] for d in found["other"]], found["plain"], found["missing"], found["open"], found["boot"]),
                         (["/dev/sdc1"], [], [], [], ["/dev/vda3"]))
        self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})

    def test_the_erase_takes_kiwis_disks_the_system_last_and_no_other(self):
        """The system last: 25 Dec 2026, a machine in the lab lost its power between the two disks. It did not start any more, which is what an
        erased one does, and its data disk still had its key."""
        m = self.machine()
        self.assertEqual(self.erase(), {"gone": [DATA, SYS], "left": [], "unsure": [], "copy": "none"})
        self.assertEqual(m.slots(), {SYS: 0, DATA: 0, USB: 1})
        self.assertEqual([w[-1] for w in m.ran("cryptsetup") if w[1] == "luksErase"], ["/dev/sdb1", "/dev/vda4"])
        self.assertIn("poweroff", m.ran("systemd-run")[0])

    def test_after_a_cut_between_its_disks_it_goes_on(self):
        m = self.machine()
        now = m.state
        now["luks"]["/dev/sdb1"]["slots"] = []          # (the data disk is erased, and the machine started again: it is not open)
        now["mounts"].pop("/mnt/data")
        now["crypttab"] = ""                            # (the machine's own apply could not open it, and took its line out)
        m.set(now)
        self.assertEqual(self.look()["missing"], ["/mnt/data"])
        found = self.look({"data": {"/mnt/data": DATA}})
        self.assertEqual([(d["dev"], d["slots"]) for d in found["data"]], [("/dev/sdb1", 0)])
        self.assertEqual(self.erase(found), {"gone": [DATA, SYS], "left": [], "unsure": [], "copy": "none"})
        self.assertEqual(m.slots(), {SYS: 0, DATA: 0, USB: 1})

    # ---- which machine it is ----
    def test_the_last_login_also_requires_a_known_host_key(self):
        with mock.patch.object(remote, "run") as run:
            wipe.reached(self.host, "core@quince", ["-p", "2222"])
        run.assert_called_once_with("core@quince", "true", options=["-p", "2222"], timeout=mock.ANY, strict=True)

    def test_both_go_over_a_strict_connection_of_their_own(self):
        m = self.machine()
        self.erase()
        self.assertEqual(m.asked, [("look", True), ("erase", True)])

    @unittest.skipUnless(have("ssh"), "no ssh here")
    def test_what_ssh_makes_of_a_strict_connection(self):
        ran = []

        def ssh(argv, **_k):
            ran.append(argv)
            return mock.Mock(returncode=0, stdout=b"")
        with mock.patch.object(tempfile, "tempdir", self.tmp), mock.patch.object(remote, "KNOWN_HOSTS", os.path.join(self.tmp, "known_hosts")):
            for strict in (False, True):
                remote.run("core@quince.home", "true", runner=ssh, strict=strict)
        says = [dict(x.split(" ", 1) for x in subprocess.run(["ssh", "-G"] + argv[1:-1], capture_output=True, text=True).stdout.splitlines() if " " in x)
                for argv in ran]
        self.assertEqual([x["stricthostkeychecking"] for x in says], ["accept-new", "true"])
        self.assertIn("kiwi-ssh-", says[0]["controlpath"])
        self.assertEqual((says[1].get("controlpath", "none"), says[1]["controlmaster"]), ("none", "false"))

    def test_another_networks_machine_answers_and_loses_nothing(self):
        for whose, word in (("quince fedcba9876543210", "another one"), ("", "Apply it once")):
            m = self.machine(whose=whose)
            with self.assertRaisesRegex(wipe.Nothing, word):
                self.look()
            self.assertEqual(m.ran("cryptsetup"), [])

    def test_the_script_that_erases_asks_itself_who_the_machine_is(self):
        m = self.machine()
        found = self.look()
        m.whose = "quince fedcba9876543210"         # the name leads to another one since
        with self.assertRaisesRegex(wipe.Nothing, "another one"):
            self.erase(found)
        self.assertEqual((m.slots()[SYS], m.ran("systemd-run")), (2, []))

    def test_a_data_disk_that_opens_with_tang_servers_goes_too(self):
        """It has no line in crypttab: the role's table has its LUKS UUID (data disks bound to Tang servers, #1003)."""
        got = self.fates(crypttab="", table="kiwi-data-mnt-data %s /mnt/data tang\n" % DATA)
        self.assertEqual([got[d] for d in ("/dev/vda4", "/dev/sdb1", "/dev/sdc1")], [("goes", "system"), ("goes", "data"), ("stays", "other")])
        luks = {k: v for k, v in disks()["luks"].items() if k != "/dev/sdb1"}
        got = self.fates(crypttab="", table="kiwi-data-mnt-data %s /mnt/data tang\n" % DATA, luks=luks, mounts={"/": "/dev/mapper/luks-root"})
        self.assertEqual(got["/mnt/data"], ("stays", "missing"))
        plain = self.fates(crypttab="", table="kiwi-data-mnt-data - /mnt/data plain\n", types={"/dev/sdb1": "xfs"}, slaves={"dm-0": ["vda4"]},
                           mounts={"/": "/dev/mapper/luks-root", "/mnt/data": "/dev/sdb1"}, luks={k: v for k, v in luks.items()})
        self.assertEqual(plain["/dev/sdb1"], ("readable", "plain"))

    # ---- what the system is, and what is not ----
    def test_a_persons_luks_disk_at_home_is_named_and_stays(self):
        at_home = disks()["luks"]
        got = self.fates(mounts={"/": "/dev/vda4", "/home": "/dev/mapper/luks-home"}, links={"/dev/mapper/luks-home": "/dev/dm-0"},
                         slaves={"dm-0": ["sdc1"]}, crypttab="", types={"/dev/vda4": "ext4"}, luks={"/dev/sdc1": at_home["/dev/sdc1"]})
        self.assertEqual(got, {"/dev/vda4": ("readable", "system"), "/dev/sdc1": ("stays", "other"), "/mnt/data": ("stays", "missing")})

    def test_a_machine_without_a_system_disk_is_refused_unless_it_runs_in_ram(self):
        found = {"ram": False, "open": [], "system": [], "tool": True}
        self.assertIn("did not say what its system is on", wipe.cannot(self.host, found))
        self.assertEqual(wipe.cannot(self.host, dict(found, ram=True)), "")

    def test_an_encrypted_system_still_needs_cryptsetup_to_erase_it(self):
        found = {"ram": False, "open": [], "system": [{"uuid": SYS}], "tool": False}
        self.assertIn("has no cryptsetup", wipe.cannot(self.host, found))

    def test_a_system_disk_in_the_clear_is_never_erased(self):
        self.machine(mounts={"/": "/dev/vda4", "/home": "/dev/mapper/luks-root"}, types={"/dev/vda4": "ext4"},
                     luks={"/dev/sdc1": {"uuid": USB, "slots": [0]}}, slaves={"dm-0": ["sdc1"]}, crypttab="")
        self.assertIn("not encrypted (/dev/vda4)", wipe.cannot(self.host, self.look()))

    def test_the_system_is_followed_to_the_bottom_and_one_member_in_the_clear_counts(self):
        two = {"/dev/vda4": {"uuid": SYS, "slots": [0]}, "/dev/vdb4": {"uuid": DATA, "slots": [0]}}
        lvm = {"mounts": {"/": "/dev/mapper/vg-root"}, "links": {"/dev/mapper/vg-root": "/dev/dm-2"}, "crypttab": "", "types": {}}
        got = self.fates(**dict(lvm, luks=two, slaves={"dm-2": ["md0"], "md0": ["dm-0", "dm-1"], "dm-0": ["vda4"], "dm-1": ["vdb4"]}))
        self.assertEqual({k: v for k, v in got.items() if k != "/mnt/data"}, {"/dev/vda4": ("goes", "system"), "/dev/vdb4": ("goes", "system")})
        self.machine(**dict(lvm, luks={"/dev/vda4": two["/dev/vda4"]}, slaves={"dm-2": ["dm-0", "vdb4"], "dm-0": ["vda4"]}))
        self.assertIn("/dev/vdb4", wipe.cannot(self.host, self.look()))

    def test_a_btrfs_on_two_disks_is_both(self):
        self.machine(mounts={"/": "/dev/mapper/luks-root"}, btrfs=[["dm-0", "vdb1"]], types={"/dev/vdb1": "btrfs"}, crypttab="")
        self.assertIn("/dev/vdb1", wipe.cannot(self.host, self.look()))

    def test_coreos_keeps_its_system_at_sysroot(self):
        self.machine(mounts={"/": "composefs", "/sysroot": "/dev/mapper/luks-root", "/boot": "/dev/vda3"}).ostree = True
        got = {d["dev"] or d["at"]: (d["fate"], d["what"]) for d in wipe.fates(self.look())}
        self.assertEqual(got["/dev/vda4"], ("goes", "system"))
        self.assertEqual(wipe.cannot(self.host, self.look()), "")

    def test_var_on_a_disk_in_the_clear_is_no_erased_machine(self):
        self.machine(mounts={"/": "/dev/mapper/luks-root", "/var": "/dev/vdb1"}, types={"/dev/vdb1": "xfs"}, crypttab="")
        self.assertIn("(/dev/vdb1)", wipe.cannot(self.host, self.look()))

    def test_plain_disks_are_named_mounted_or_not(self):
        got = self.fates(mounts={"/": "/dev/mapper/luks-root", "/srv": "/dev/sdd1"}, types={"/dev/sdd1": "xfs", "/dev/sde1": "ext4"}, crypttab="")
        self.assertEqual((got["/dev/sdd1"], got["/dev/sde1"]), (("readable", "plain"), ("readable", "plain")))

    # ---- a data disk is known by its LUKS id ----
    def test_a_data_disk_is_found_by_the_id_kiwi_wrote_not_by_its_name(self):
        self.host.cfg = {"mounts": ["/dev/sdb1 /mnt/data"]}
        luks = disks()["luks"]
        got = self.fates(mounts={"/": "/dev/mapper/luks-root"}, luks={"/dev/vda4": luks["/dev/vda4"], "/dev/sdb1": luks["/dev/sdc1"]})
        self.assertEqual((got["/dev/sdb1"], got["/mnt/data"]), (("stays", "other"), ("stays", "missing")))
        got = self.fates(mounts={"/": "/dev/mapper/luks-root"}, luks={"/dev/vda4": luks["/dev/vda4"], "/dev/sdb1": luks["/dev/sdc1"], "/dev/sdf1": luks["/dev/sdb1"]})
        self.assertEqual((got["/dev/sdb1"], got["/dev/sdf1"]), (("stays", "other"), ("goes", "data")))

    # ---- the erase, when something does not go as it should ----
    def test_a_system_disk_that_does_not_go_is_said_with_what_went_before_it(self):
        m = self.machine(refuse=["/dev/vda4"])
        with self.assertRaisesRegex(KiwiError, "its system disk still has its LUKS keys, its data disks were erased") as e:
            self.erase()
        self.assertNotIsInstance(e.exception, wipe.Nothing)
        self.assertEqual((m.slots(), m.ran("systemd-run")), ({SYS: 2, DATA: 0, USB: 1}, []))
        m = self.machine(refuse=["/dev/vda4", "/dev/sdb1"])         # and where nothing went, that is said
        with self.assertRaisesRegex(wipe.Nothing, "works as before"):
            self.erase()
        self.assertEqual((m.slots(), m.ran("systemd-run")), ({SYS: 2, DATA: 1, USB: 1}, []))

    def test_a_folder_with_a_space_on_a_disk_in_the_clear_is_not_missed(self):
        """A review, 25 Dec 2026: "open /dev/vdc1 /srv/my stack" has four words, and such a line was left out in silence."""
        state = disks()
        state["mounts"]["/srv/my stack"] = "/dev/vdc1"
        state["types"]["/dev/vdc1"] = "ext4"
        self.machine(**state)
        write(os.path.join(self.tmp, "stack.env"), "STACK_DIR='/srv/my stack'\n")
        found = self.look()
        self.assertEqual(found["open"], [{"dev": "/dev/vdc1", "at": "/srv/my stack"}])
        self.assertIn("is on a disk that is not encrypted", wipe.cannot(self.host, found))

    def test_a_line_of_a_disk_that_does_not_read_stops_the_look(self):
        with mock.patch.object(remote, "run", lambda *a, **k: b"whose ours\nopen /dev/vdc1\nlooked\n"), self.assertRaisesRegex(KiwiError, "does not read"):
            self.look()
        with mock.patch.object(remote, "run", lambda *a, **k: b"whose ours\nboot /dev/vda2\nboot /dev/vda2\nlooked\n"):
            self.assertEqual(self.look()["boot"], ["/dev/vda2"])          # (named twice: once)

    def test_the_erase_has_an_end(self):
        seen = []
        m = self.machine()
        found = self.look()
        with mock.patch.object(remote, "run", lambda *a, **k: seen.append(k.get("timeout")) or m.run(*a, **k)):
            self.erase(found)
        self.assertEqual(seen, [wipe.ERASE_SECONDS])

    def test_a_disk_that_went_away_since_the_look_stops_it_before_the_first(self):
        m = self.machine()
        found, now = self.look(), m.state
        now["luks"]["/dev/sdb1"]["uuid"] = "99999999-dddd"           # another disk under its name
        m.set(now)
        with self.assertRaises(wipe.Nothing):
            self.erase(found)
        self.assertEqual(m.slots()[SYS], 2)

    def test_a_list_that_could_not_be_read_stops_the_look(self):
        """An outside review, 26 Dec 2026: a failed list of the mounts or of the block devices looked like a short one."""
        for tool, word in (("findmnt", "SOURCE,TARGET"), ("blkid", "-o device")):
            m = self.machine(fails={tool: [[word, 1]]})
            with self.assertRaisesRegex(KiwiError, r"its disks could not all be listed \(%s failed\)" % tool):
                self.look()
            self.assertEqual(m.slots()[SYS], 2)
        self.machine(fails={"blkid": [["-o device", 2]]}, luks={}, types={})       # (2 and nothing: there is no device)
        self.assertEqual(self.look()["other"], [])

    def test_only_a_luks_id_can_be_sent_back_for_a_missing_data_disk(self):
        for before, want in ((DATA, DATA), ("wrong-id", ""), (DATA + "\n/mnt/other", "")):
            with self.subTest(before), mock.patch.object(remote, "run", return_value=b"whose ours\nlooked\n") as run:
                self.look({"data": {"/mnt/data": before}})
                self.assertEqual(run.call_args.args[2].decode(), "%s\n/mnt/data\tLABEL=data\t%s\n" % (MARK, want))

    def test_a_disk_list_cut_after_a_complete_row_still_stops_the_look(self):
        said = "whose ours\ntool\nsystem /dev/vda4 %s 2\n" % SYS
        with mock.patch.object(remote, "run", return_value=said.encode()):
            with self.assertRaisesRegex(KiwiError, "did not say which disks"):
                self.look()

    def test_a_disk_with_an_invalid_luks_id_stops_the_look(self):
        for uid in ("1234567", "1234567g", "a" * 65):
            answer = "whose ours\nsystem /dev/vda4 %s 2\nlooked\n" % uid
            with self.subTest(uid), mock.patch.object(remote, "run", return_value=answer.encode()):
                with self.assertRaisesRegex(KiwiError, "does not say its LUKS id"):
                    self.look()

    def test_a_line_of_a_luks_disk_reads_whole_or_not_at_all(self):
        """The same review: the place of a data disk is its last field, all of it; a line without it does not read."""
        for line, got in (("data /dev/sdb1 %s 1 /mnt/my data" % DATA, "/mnt/my data"), ("data /dev/sdb1 %s 1" % DATA, None),
                          ("system /dev/vda4 %s 2" % SYS, ""), ("system /dev/vda4 %s 2 /" % SYS, None)):
            with mock.patch.object(remote, "run", lambda *a, line=line, **k: ("whose ours\n%s\nlooked\n" % line).encode()):
                if got is None:
                    with self.assertRaisesRegex(KiwiError, "does not say"):
                        self.look()
                else:
                    self.assertEqual([d["at"] for d in self.look()[line.split()[0]]], [got])

    def test_an_answer_cut_in_its_line_is_no_answer(self):
        self.machine()
        found = self.look()
        for answer in ("whose ours\ngone\noff\n", "whose ours\ngone %s\nleft\noff\n" % DATA):
            with mock.patch.object(remote, "run", lambda *a, answer=answer, **k: answer.encode()), \
                    self.assertRaisesRegex(KiwiError, "did not say whether the LUKS keys of"):
                self.erase(found)

    def test_a_cut_after_a_data_disk_kept_its_keys_says_nothing_of_the_system(self):
        """An outside review, 26 Dec 2026: the data disks go first, so a data disk's "left" and then silence was taken for "nothing was
        erased", while the system disk's keys could be gone."""
        self.machine()
        found = self.look()
        for answer in ("left %s\n" % DATA, "left 1111\n", "left %s\ngone 1111\n" % DATA):
            with self.subTest(answer), mock.patch.object(remote, "run", lambda *a, answer=answer, **k: ("whose ours\n" + answer).encode()):
                with self.assertRaises(KiwiError) as e:
                    self.erase(found)
                self.assertNotIsInstance(e.exception, wipe.Nothing)
        for answer in ("left %s\n" % SYS, "left %s\nleft %s\n" % (DATA, SYS)):     # (it said so of its system disk, and stopped)
            with self.subTest(answer), mock.patch.object(remote, "run", lambda *a, answer=answer, **k: ("whose ours\n" + answer).encode()):
                with self.assertRaises(wipe.Nothing):
                    self.erase(found)

    def test_a_line_with_a_luks_id_reads_whole(self):
        """The same review: a cut "sought" line was left out in silence, and an "other" disk without its LUKS id at a place with a
        space read its size as the id."""
        for line in ("sought", "sought %s %s" % (DATA, USB)):
            with mock.patch.object(remote, "run", lambda *a, line=line, **k: ("whose ours\n%s\nlooked\n" % line).encode()), \
                    self.assertRaisesRegex(KiwiError, "does not read"):
                self.look()
        with mock.patch.object(remote, "run", lambda *a, **k: b"whose ours\nother /dev/sdc1 - 10G /mnt/my data\nlooked\n"):
            self.assertEqual(self.look()["other"], [{"dev": "/dev/sdc1", "uuid": "", "size": "10G", "at": "/mnt/my data"}])
        self.machine(luks=dict(disks()["luks"], **{"/dev/sdc1": {"uuid": "", "slots": [0]}}))
        self.assertEqual(self.look()["other"], [{"dev": "/dev/sdc1", "uuid": "", "size": "20G", "at": ""}])

    def test_a_former_data_disk_that_is_attached_is_named_as_it_is(self):
        """The same review: one that only the record of its LUKS password names, attached as a disk Kiwi did not set up, was "not
        attached"; on a rented server its provider formats it, and it was called not erased."""
        found = dict(self.look_of(), other=[{"dev": "/dev/sdb1", "uuid": DATA, "size": "20G", "at": ""}], data=[])
        self.assertEqual(wipe.kept(found, rented=True, had=[DATA]), [])
        self.assertEqual([x for x in wipe.remains(found, rented=True, had=[DATA]) if DATA in x], [])
        self.assertEqual(wipe.kept(found, had=[DATA]), [{"disk": "/dev/sdb1", "why": "not in its settings any more, so not erased"}])
        q = {"rows": [{"host": "quince", "erased": False, "disks": wipe.fates(found), "rented": False, "kept": []}]}
        rows = [r["title"] for r in ui._stays_rows(q, kept={"quince": wipe.kept(found, had=[DATA])})]
        self.assertEqual([t for t in rows if "/dev/sdb1" in t], ["quince: /dev/sdb1"])

    def look_of(self):
        self.machine()
        return self.look()

    def test_a_data_disk_that_does_not_go_is_said(self):
        m = self.machine(refuse=["/dev/sdb1"])
        self.assertEqual(self.erase(), {"gone": [SYS], "left": [DATA], "unsure": [], "copy": "none"})
        self.assertEqual(len(m.ran("systemd-run")), 1)

    def test_a_header_that_does_not_read_is_never_taken_for_an_erased_one(self):
        m = self.machine()
        found, now = self.look(), m.state
        now["luks"]["/dev/vda4"]["slots"] = "?"
        m.set(now)
        with self.assertRaises(wipe.Nothing):
            self.erase(found)
        with self.assertRaisesRegex(KiwiError, "key slots"):
            self.look()
        m.set(disks(after="?"))             # and one that stops reading while it is erased: its keys may be gone
        with self.assertRaisesRegex(KiwiError, "is not known") as e:
            self.erase()
        self.assertNotIsInstance(e.exception, wipe.Nothing)
        self.assertEqual(m.ran("systemd-run"), [])

    def test_a_connection_that_ends_does_not_stop_it_halfway(self):
        m = self.machine(hangup=True)
        self.assertEqual(self.erase(), {"gone": [DATA, SYS], "left": [], "unsure": [], "copy": "none"})
        self.assertEqual(len(m.ran("systemd-run")), 1)

    def test_a_machine_in_ram_whose_data_disk_does_not_go_powers_off_all_the_same(self):
        m = self.machine(ram=True, mounts={"/": "tmpfs", "/mnt/data": "/dev/mapper/luks-data"}, refuse=["/dev/sdb1"])
        self.assertEqual(self.erase(), {"gone": [], "left": [DATA], "unsure": [], "copy": "none"})
        self.assertEqual(len(m.ran("systemd-run")), 1)

    def test_a_copy_of_the_data_disk_is_not_taken_for_it(self):
        luks = disks()["luks"]
        m = self.machine(luks=dict({"/dev/sda1": {"uuid": DATA, "slots": [0]}}, **luks))       # (the copy is named first)
        got = self.look()
        self.assertEqual([d["dev"] for d in got["data"]], ["/dev/sdb1"])
        self.assertIn("/dev/sda1", [d["dev"] for d in got["other"]])
        self.erase(got)
        self.assertEqual((m.state["luks"]["/dev/sda1"]["slots"], m.state["luks"]["/dev/sdb1"]["slots"]), ([0], []))

    def test_a_second_device_with_the_data_disks_id_is_no_former_data_disk(self):
        """Review of #1268: the data disk is in NAME.data too, so the copy beside it (or its second path) read "Former data disk"."""
        luks = disks()["luks"]
        self.machine(luks=dict({"/dev/sda1": {"uuid": DATA, "slots": [0]}}, **luks))
        rows = dict(ui.disk_rows({"disks": wipe.fates(self.look(), had=[DATA]), "rented": False}))
        self.assertEqual(rows["/dev/sda1, 20G"], "LUKS, not set up by Kiwi: stays as it is")

    def test_two_with_its_id_and_none_open_are_both_left(self):
        s = disks()
        luks = dict({"/dev/sda1": {"uuid": DATA, "slots": [0]}}, **s["luks"])
        slaves, mounts = {"dm-0": ["vda4"]}, {k: v for k, v in s["mounts"].items() if k != "/mnt/data"}
        m = self.machine(luks=luks, slaves=slaves, mounts=mounts)
        got = self.look()
        self.assertEqual((got["data"], got["twice"]), ([], ["/mnt/data"]))
        self.erase(got)
        self.assertEqual((m.state["luks"]["/dev/sda1"]["slots"], m.state["luks"]["/dev/sdb1"]["slots"]), ([0], [0]))

    def test_a_copy_beside_no_original_is_named_and_never_erased(self):
        """Backlog 516: the data disk is in a drawer and a copy of it is attached, with its LUKS id. The machine opens it at its start."""
        s = disks()
        own, copy = [["p1", "S1", "wwn-1"]], [["p1", "S2", "wwn-2"]]
        known = "kiwi-data-mnt-data %s %s\n" % (DATA, which(own))
        away = {"slaves": {"dm-0": ["vda4"]}, "mounts": {k: v for k, v in s["mounts"].items() if k != "/mnt/data"}}
        for name, more in (("mounted", {}), ("not opened", away)):
            for hardware in (copy, [["p1", "S2", ""]], [["p1", "", ""]], [["p2", "S1", "wwn-1"]]):      # (the last: on another partition of that disk)
                with self.subTest(name, hardware=hardware):
                    m = self.machine(devices=known, hardware={"/dev/sdb1": hardware}, **more)
                    got = self.look()
                    self.assertEqual((got["data"], got["copy"], got.get("sought")), ([], ["/mnt/data"], None))
                    self.assertEqual([(d["fate"], d["what"]) for d in wipe.fates(got, had=[DATA]) if d["at"] == "/mnt/data" and d["what"] == "copy"],
                                     [("stays", "copy")])
                    self.assertEqual([x for x in wipe.fates(got, had=[DATA]) if x.get("former")], [])
                    self.assertIn({"disk": "/mnt/data", "why": "a copy of the data disk, so not erased"}, wipe.kept(got, had=[DATA]))
                    self.assertIn("Not erased: the disk at /mnt/data. " + wipe.COPY + ".", wipe.remains(got, had=[DATA]))
                    self.assertTrue(wipe.luks_stays(["Not erased: the disk at /mnt/data. " + wipe.COPY + "."]))      # (its LUKS passwords are kept)
                    self.erase(got)
                    self.assertEqual(m.slots(), {SYS: 0, DATA: 1, USB: 1})
        for name, more in (("the disk itself", {"devices": known, "hardware": {"/dev/sdb1": own}}), ("no apply noted it", {"hardware": {"/dev/sdb1": copy}}),
                           ("another disk's line", {"devices": "kiwi-data-srv 77777777-eeee %s\n" % which(own), "hardware": {"/dev/sdb1": copy}}),
                           ("one of two disks (RAID) was replaced", {"devices": known, "hardware": {"/dev/sdb1": own + [["p1", "S9", "wwn-9"]]}})):
            with self.subTest(name):
                m = self.machine(**more)
                got = self.look()
                self.assertEqual(([d["dev"] for d in got["data"]], got["copy"]), (["/dev/sdb1"], []))
                self.erase(got)
                self.assertEqual(m.slots(), {SYS: 0, DATA: 0, USB: 1})

    def test_a_copy_that_took_its_name_since_the_look_is_not_erased(self):
        """The disk was shown at /dev/sdb1; a copy of it stands there when the erase begins, or when its turn comes."""
        own, copy = [["p1", "S1", "wwn-1"]], [["p1", "S2", "wwn-2"]]
        m = self.machine(hardware={"/dev/sdb1": own})
        got = self.look()
        self.assertEqual(got["data"][0]["id"], which(own))
        m.set(dict(m.state, hardware={"/dev/sdb1": copy}))
        with self.assertRaises(wipe.Nothing):
            self.erase(got)
        self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})

    def test_what_was_shown_says_which_disk(self):
        """Two disks with one LUKS id are two answers: the name typed for the one does not stand for the other."""
        marks = []
        for hardware in ([["p1", "S1", "wwn-1"]], [["p1", "S2", "wwn-2"]], [["p1", "", ""]]):
            self.machine(hardware={"/dev/sdb1": hardware})
            seen = {"found": self.look(), "server": None, "tgt": "x", "key": ""}
            marks.append(wipe.shown_as(mock.Mock(machine_mark=lambda h: "m"), self.host, seen))
        self.assertEqual(len(set(marks)), 3)

    def test_a_note_that_does_not_read_erases_nothing(self):
        for line in ("", " no sum"):
            m = self.machine(devices="kiwi-data-mnt-data %s%s\n" % (DATA, line), hardware={"/dev/sdb1": [["p1", "S2", "wwn-2"]]})
            with self.subTest(line), self.assertRaisesRegex(KiwiError, "devices failed"):
                self.look()
            self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})
        self.machine(devices="kiwi-data-mnt-data %s x\n" % DATA)
        with mock.patch.object(wipe, "LOOK", wipe.LOOK.replace("was=$(awk", "was=$(false")):
            with self.assertRaisesRegex(KiwiError, "devices failed"):
                self.look()

    def test_a_disk_that_cannot_be_asked_is_no_copy(self):
        """lsblk fails: in the look, as the erase begins, or when that disk's turn comes. The system stays each time."""
        own = [["p1", "S1", "wwn-1"]]
        known = "kiwi-data-mnt-data %s %s\n" % (DATA, which(own))
        for devices in ({}, {"devices": known}):
            self.machine(hardware={"/dev/sdb1": own}, hardware_until=0, **devices)
            with self.assertRaisesRegex(KiwiError, "lsblk failed"):
                self.look()
        for until in (1, 2):
            with self.subTest(until):
                m = self.machine(hardware={"/dev/sdb1": own}, hardware_until=until, devices=known)
                write(m.path + ".log", "")
                with self.assertRaises(wipe.Nothing):
                    self.erase()
                self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})
                self.assertEqual(m.ran("systemd-run"), [])

    def test_the_original_in_a_drawer_is_named_beside_its_copy(self):
        """A rented server's provider formats the copy; the original is elsewhere, and its LUKS password is kept."""
        self.machine(devices="kiwi-data-mnt-data %s %s\n" % (DATA, which([["p1", "S1", "wwn-1"]])), hardware={"/dev/sdb1": [["p1", "S2", "wwn-2"]]})
        got = self.look()
        self.assertEqual([d["dev"] for d in got["other"]], ["/dev/sdc1"])       # (the copy is listed once)
        self.assertEqual([(d["dev"], d["at"], d["fate"], d["what"]) for d in wipe.fates(got, provider=True, had=[DATA]) if d["what"] in ("copy", "missing")],
                         [("", "/mnt/data", wipe.GOES, "copy"), ("LUKS UUID " + DATA, "", wipe.STAYS, "missing")])
        self.assertIn({"disk": "LUKS UUID " + DATA, "why": wipe.AWAY}, wipe.kept(got, had=[DATA]))

    def test_two_disks_with_one_luks_id_keep_their_own_numbers(self):
        self.host.cfg["mounts"] = ["/dev/sdb1 /mnt/data", "/dev/sdd1 /mnt/two"]
        one, two = [["p1", "S1", "wwn-1"]], [["p1", "S2", "wwn-2"]]
        s = disks()
        self.machine(luks=dict(s["luks"], **{"/dev/sdd1": {"uuid": DATA, "slots": [0]}}), hardware={"/dev/sdb1": one, "/dev/sdd1": two},
                     mounts=dict(s["mounts"], **{"/mnt/two": "/dev/mapper/two"}), links=dict(s["links"], **{"/dev/mapper/two": "/dev/dm-2"}),
                     slaves=dict(s["slaves"], **{"dm-2": ["sdd1"]}), crypttab=s["crypttab"] + "kiwi-data-mnt-two UUID=%s none luks,nofail\n" % DATA)
        self.assertEqual({d["dev"]: d["id"] for d in self.look()["data"]}, {"/dev/sdb1": which(one), "/dev/sdd1": which(two)})

    def test_a_disk_that_is_another_one_by_its_turn_is_left(self):
        m = self.machine(swap={"/dev/sdb1": {"/dev/vda4": {"uuid": "77777777-eeee", "slots": [0]}}})       # as soon as the data disk's went
        with self.assertRaisesRegex(KiwiError, "its system disk still has its LUKS keys"):
            self.erase()
        self.assertEqual((m.state["luks"]["/dev/vda4"]["slots"], m.ran("systemd-run")), ([0], []))

    def test_sysroot_counts_only_where_the_system_lives_there(self):
        s = disks()
        other = {"/dev/mapper/luks-old": "/dev/dm-5"}
        more = {"mounts": dict(s["mounts"], **{"/sysroot": "/dev/mapper/luks-old"}), "links": dict(s["links"], **other),
                "slaves": dict(s["slaves"], **{"dm-5": ["sdd1"]}),
                "luks": dict(s["luks"], **{"/dev/sdd1": {"uuid": "55555555-ffff", "slots": [0]}})}
        m = self.machine(**more)
        self.assertEqual([d["dev"] for d in self.look()["system"]], ["/dev/vda4"])
        m.ostree = True
        self.assertEqual([d["dev"] for d in self.look()["system"]], ["/dev/sdd1"])

    def test_a_volume_that_is_not_active_is_named_too(self):
        """LVM on the system's LUKS disk: no device says it, only lvs."""
        lvm = [("active", "vg", "root", "/dev/mapper/luks-root(0)"), ("", "vg", "archive", "/dev/mapper/luks-root(2560)"),
               ("", "usb", "films", "/dev/sdc1(0)"), ("", "vg", "thin", "")]
        self.machine(lvs=lvm, pvs={"vg": ["/dev/mapper/luks-root"], "usb": ["/dev/sdc1"]})
        found = self.look()
        self.assertEqual(found["also"], ["/dev/vg/archive", "/dev/vg/thin"])
        q = {"tgt": "x", "found": found, "server": None}
        fleet = mock.Mock(machine_mark=lambda h: "m")
        self.assertNotEqual(wipe.shown_as(fleet, None, q), wipe.shown_as(fleet, None, dict(q, found=dict(found, also=["/dev/vg/thin"]))))

    def test_a_volume_list_that_could_not_be_read_stops_the_look(self):
        """Backlog 516: lvs and pvs exit 0 with no volume group, with one whose volume is missing and with a copy of one (Debian 13 and
        Fedora CoreOS 45 on lab VMs, 26 Dec 2026). Another exit is a list that was not read: a volume that is not active would go unnamed."""
        for tool, lvm, word in (("lvs", [("", "vg", "archive", "/dev/mapper/luks-root(2560)")], "lv_active"), ("pvs", [("", "vg", "thin", "")], "pv_name")):
            m = self.machine(lvs=lvm, pvs={"vg": ["/dev/mapper/luks-root"]}, fails={tool: [[word, 5]]})
            with self.assertRaisesRegex(KiwiError, r"its disks could not all be listed \(%s failed\)" % tool):
                self.look()
            self.assertEqual(m.slots()[SYS], 2)
        self.machine(lvs=[])            # (no volume group: nothing, and exit 0)
        self.assertEqual(self.look()["also"], [])

    def copy_on_boot(self):
        """Its network backup on the boot partition (backup.store_boot)."""
        d = os.path.join(self.tmp, "bootcopy")
        os.makedirs(d, exist_ok=True)
        write(os.path.join(d, "20261226T030000Z.age"), "age-encryption.org/v1\n")
        return d

    def test_the_network_backup_on_its_boot_partition_goes_before_the_first_key_slot(self):
        """Backlog 516: an erase left it there, readable, beside the boot files."""
        m = self.machine()
        copy = self.copy_on_boot()
        self.assertEqual(self.erase(), {"gone": [DATA, SYS], "left": [], "unsure": [], "copy": "gone"})
        self.assertFalse(os.path.exists(copy))
        self.assertEqual(m.ran("copy-there"), [["copy-there", False]] * 2)
        self.assertEqual(m.ran("mount"), [])
        self.assertEqual(self.erase()["copy"], "none")      # (none there now)

    def test_a_read_only_boot_partition_is_written_only_where_that_mount_alone_is_read_only(self):
        # (VFS-OPTIONS, FS-OPTIONS: Fedora CoreOS 45 has "ro,nosuid,nodev,relatime rw,seclabel", the lab VM, 26 Dec 2026)
        for opts, mounted, said in (("ro,nosuid,nodev,relatime rw,seclabel", True, "gone"), ("rw ro", False, "stays")):
            m = self.machine(bootopts=opts)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(m.path + ".log")          # (what the one before ran)
            copy = self.copy_on_boot()
            self.assertEqual(self.erase()["copy"], said, opts)
            self.assertEqual((os.path.exists(copy), bool(m.ran("mount"))), (said == "stays", mounted), opts)
            if mounted:
                self.assertEqual(m.ran("mount")[0][1:], ["-o", "remount,bind,rw", "/boot"])      # (that mount's own flag alone)
        m = self.machine(bootopts="ro rw", mount_fails=True)
        self.copy_on_boot()
        self.assertEqual(self.erase()["copy"], "stays")
        self.assertEqual(m.slots()[SYS], 0)                 # (it is said, and the erase goes on)

    def test_a_boot_partition_mounted_read_only_is_lifted_for_the_deletion_and_put_back(self):
        """Backlog 646, 2.3: the network backup is written on a /boot with fstab's `ro` (backup._BOOT_SCRIPT), and an erase left it there."""
        m, copy = self.machine(bootopts="ro,relatime ro"), self.copy_on_boot()
        mark = os.path.join(self.tmp, "bootcopy-lifted")
        self.assertEqual(self.erase()["copy"], "gone")
        self.assertEqual([x[1:] for x in m.ran("mount")], [["-o", "remount,rw", "/boot"], ["-o", "remount,ro", "/boot"]])
        self.assertEqual((os.path.exists(copy), os.path.exists(mark)), (False, False))
        # mounted once more, writable: it would be written through that one too, so nothing is lifted (as for the backup)
        m, copy = self.machine(bootopts="ro ro", bootmounts=["254:3 rw,relatime"]), self.copy_on_boot()
        os.unlink(m.path + ".log")
        self.assertEqual((self.erase()["copy"], m.ran("mount"), os.path.exists(copy), os.path.exists(mark)), ("stays", [], True, False))
        # it cannot be lifted, nor put back: it stays, and so does the mark that the next network backup there reads
        m = self.machine(bootopts="ro ro", mount_fails=True)
        self.assertEqual((self.erase()["copy"], os.path.exists(copy), util.read_text(mark)), ("stays", True, "254:3\n"))
        self.assertEqual(m.slots()[SYS], 0)

    def test_only_its_own_files_go_from_the_boot_partition(self):
        """Review of #1268: the folder went with everything in it (rm -rf). Only backup.py's files go, by their names; what else is in
        that folder is somebody's, and a link is not followed."""
        m = self.machine()
        copy, elsewhere = self.copy_on_boot(), os.path.join(self.tmp, "elsewhere")
        write(os.path.join(copy, ".incoming.Ab12Cd"), "age-encr")             # (one that was cut off while it was written)
        write(os.path.join(copy, "notes.txt"), "mine")
        write(os.path.join(copy, "20261226T040000Z.age", "inside"), "mine")    # (a folder with such a name)
        write(os.path.join(elsewhere, "20261226T030000Z.age"), "age-encryption.org/v1\n")
        os.symlink(os.path.join(elsewhere, "20261226T030000Z.age"), os.path.join(copy, "20261226T050000Z.age"))
        self.assertEqual(self.erase()["copy"], "gone")
        self.assertEqual(sorted(os.listdir(copy)), ["20261226T040000Z.age", "20261226T050000Z.age", "notes.txt"])
        self.assertTrue(os.path.exists(os.path.join(copy, "20261226T040000Z.age", "inside")))
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "20261226T030000Z.age")))
        self.assertEqual(m.slots()[SYS], 0)

    def test_a_subdirectory_mounted_at_boot_keeps_its_files(self):
        self.machine(bootroot="/somebody-else")
        copy = self.copy_on_boot()
        got = self.erase({"system": [], "data": []})
        self.assertEqual(got["copy"], "unseen")
        self.assertTrue(os.path.isfile(os.path.join(copy, "20261226T030000Z.age")))

    def test_what_is_not_its_folder_on_its_boot_partition_is_not_touched(self):
        """Review of #1268: a file system mounted at that folder, a link in its place, a boot partition that is not mounted, or a
        findmnt that says nothing: nothing is deleted, and the answer says that it was not looked at ("unseen")."""
        elsewhere = os.path.join(self.tmp, "elsewhere")
        for case, more in (("mounted there", {"mountpoints": ["/boot", "bootcopy"]}), ("a link", {}), ("no boot partition", {"mountpoints": []}),
                           ("findmnt says nothing", {"fails": {"findmnt": [["VFS-OPTIONS", 1]]}}), ("a kind it is not written to", {"bootfs": "tmpfs"})):
            m = self.machine(**more)
            shutil.rmtree(os.path.join(self.tmp, "bootcopy"), ignore_errors=True)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self.tmp, "bootcopy"))
            if case == "a link":
                write(os.path.join(elsewhere, "20261226T030000Z.age"), "age-encryption.org/v1\n")
                os.symlink(elsewhere, os.path.join(self.tmp, "bootcopy"))
                there = os.path.join(elsewhere, "20261226T030000Z.age")
            else:
                there = os.path.join(self.copy_on_boot(), "20261226T030000Z.age")
            self.assertEqual(self.erase()["copy"], "unseen", case)
            self.assertTrue(os.path.exists(there), case)
            self.assertEqual(m.slots()[SYS], 0, case)               # (the erase goes on)

    def test_a_deletion_that_did_not_reach_the_disk_is_not_called_done(self):
        """Review of #1268: a failed sync read as "gone"; now it is "unsure", and a copy that a lock held back too."""
        self.machine(sync_fails=True)
        copy = self.copy_on_boot()
        self.assertEqual(self.erase()["copy"], "unsure")
        self.assertFalse(os.path.exists(copy))
        if not shutil.which("flock"):
            self.skipTest("no flock here")
        m = self.machine()
        m.lock_wait = 1
        copy = self.copy_on_boot()
        import fcntl
        with open(os.path.join(self.tmp, "bootcopy.lock"), "w") as held:      # (a network backup being put there now)
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.erase()["copy"], "unsure")
        self.assertTrue(os.path.exists(copy))

    def test_a_first_copy_being_written_is_waited_for_before_its_folder_is_looked_at(self):
        """Review of #1275: no folder yet was "copy none" before the lock: a writer that held it could put the first copy there after."""
        if not shutil.which("flock"):
            self.skipTest("no flock here")
        m = self.machine()
        m.lock_wait = 1
        import fcntl
        with open(os.path.join(self.tmp, "bootcopy.lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.erase()["copy"], "unsure")

    def test_what_stays_of_it_on_record_is_said(self):
        """copy_left: a word of the erase against the network's record of one there."""
        self.assertEqual([wipe.copy_left(w, "20261226T030000Z.age") for w in ("gone", "none", "stays", "unsure", "unseen", "")],
                         ["", "", "stays", "unknown", "unknown", "unknown"])
        self.assertEqual([wipe.copy_left(w, "") for w in ("gone", "none", "stays", "unsure", "unseen", "")], ["", "", "stays", "unknown", "", ""])

    def test_a_disk_that_went_away_leaves_the_network_backup_on_its_boot_partition(self):
        m = self.machine()
        copy, found = self.copy_on_boot(), self.look()
        m.set(dict(m.state, luks={k: v for k, v in m.state["luks"].items() if k != "/dev/sdb1"}))
        with self.assertRaisesRegex(wipe.Nothing, "Nothing was erased, it works as before$"):
            self.erase(found)
        self.assertTrue(os.path.exists(copy))

    def test_a_system_disk_that_keeps_its_keys_says_that_the_network_backup_went(self):
        m = self.machine(refuse=["/dev/vda4", "/dev/sdb1"])
        self.copy_on_boot()
        with self.assertRaisesRegex(wipe.Nothing, "Nothing was erased, it works as before. " + wipe.COPY_GONE):
            self.erase()
        self.assertEqual(m.slots()[SYS], 2)

    def test_where_the_network_backup_stays_on_its_boot_partition_it_is_named(self):
        found = self.look_of()
        rest = wipe.remains(found, copy="stays")
        self.assertIn(wipe.COPY_STAYS, rest)
        self.assertIn(wipe.BOOT_STAYS.replace(wipe.BOOT_NO_DATA, "") % "/dev/vda3", rest)
        self.assertNotIn(wipe.BOOT_STAYS % "/dev/vda3", rest)
        self.assertEqual([x for x in wipe.remains(found, copy="") if "network backup" in x], [])
        # (one that stays is named also where the look saw no boot partition: it said so itself)
        self.assertIn(wipe.COPY_STAYS, wipe.remains(dict(found, boot=[]), copy="stays"))
        self.assertIn(wipe.COPY_UNKNOWN, wipe.remains(dict(found, boot=[]), copy="unknown"))

    def test_a_disk_seen_twice_is_not_called_a_copy(self):
        """Backlog 516: with multipath one disk shows on two paths, and "one is a copy" was untrue."""
        found = dict(self.look_of(), data=[], twice=["/mnt/data"], sought=[DATA])
        said = " ".join(wipe.remains(found)) + str(wipe.kept(found)) + str(ui.disk_rows({"disks": wipe.fates(found), "rented": False}))
        self.assertNotIn("is a copy", said)
        self.assertNotIn("both stay", said)
        self.assertIn("Not erased: the data disk at /mnt/data. Two devices have its LUKS id: a copy of it, or one disk on two paths.", said)

    def test_a_machine_that_answers_but_whose_disks_were_not_listed_is_not_called_silent(self):
        """Review of #1275: its look failed (an error of lsblk, a machine not marked as this network's) and the row said it does not answer."""
        disks = wipe.fates(None, had=["4f3a9c2e-1111-2222-3333-444455556666"])
        said = {a: dict(ui.disk_rows({"disks": disks, "rented": False, "host": "fig", "answers": x}))["LUKS UUID 4f3a9c2e-1111-2222-3333-444455556666"]
                for a, x in (("silent", False), ("answers", True))}
        self.assertEqual(said, {"silent": "Not known: fig does not answer", "answers": "Not known: fig's disks could not be listed"})

    def test_a_disk_by_its_whole_luks_uuid_is_shortened_also_after_the_erase(self):
        """Review of #1275: the rows of what an erase left (kept_rows) had the whole UUID in the title, past its length; upper case hex too."""
        for uuid in ("4f3a9c2e-1111-2222-3333-444455556666", "4F3A9C2E-1111-2222-3333-444455556666"):
            r = ui.kept_rows([{"disk": "LUKS UUID " + uuid, "why": wipe.UNKNOWN}], "quince")[0]
            self.assertEqual((r["title"], r.get("info")), ("quince: LUKS UUID " + uuid[:8], "quince: LUKS UUID " + uuid), uuid)
            self.assertLessEqual(len(r["title"]), ui.TEXT_LIMITS["title"])

    def test_a_data_disk_known_only_from_its_luks_password_is_shown_before(self):
        """Backlog 516: one that only the record of its LUKS password names (NAME.data) was named after the erase, never before it."""
        found, drawer = self.look_of(), "44444444-dddd"
        rows = dict(ui.disk_rows({"disks": wipe.fates(found, had=[DATA, USB, drawer]), "rented": False}))
        self.assertEqual((rows["/dev/sdc1, 20G"], rows["LUKS UUID " + drawer]), ("Former data disk: stays as it is", "Not attached: stays as it is"))
        self.assertNotIn("LUKS UUID " + DATA, rows)         # (attached and in its settings: it goes)
        rented = {d["dev"]: d["fate"] for d in wipe.fates(found, provider=True, had=[USB, drawer])}
        self.assertEqual((rented["/dev/sdc1"], rented["LUKS UUID " + drawer]), (wipe.GOES, wipe.STAYS))      # (as kept and formatted say)
        self.assertEqual([d["disk"] for d in wipe.kept(found, had=[USB, drawer])], ["LUKS UUID " + drawer, "/dev/sdc1"])

    def test_what_else_is_on_the_systems_disk_is_named(self):
        s = disks()
        vg = {"dm-0": ["dm-9"], "dm-3": ["dm-9"], "dm-4": ["dm-9"], "dm-9": ["vda4"], "dm-1": ["sdb1"]}        # LVM in LUKS
        links = dict(s["links"], **{"/dev/mapper/vg-films": "/dev/dm-3", "/dev/mapper/vg-home": "/dev/dm-4"})
        self.machine(slaves=vg, links=links, mounts=dict(s["mounts"], **{"/srv/films": "/dev/mapper/vg-films", "/home": "/dev/mapper/vg-home"}))
        self.assertEqual(self.look()["also"], ["/srv/films"])

    def test_a_folder_of_the_system_mounted_again_is_no_volume_of_its_own(self):
        """25 Dec 2026, the first real machines: podman mounts its own folder onto itself, and each of them asked for a tick to lose it."""
        overlay = "/srv/containers/overlay"         # (not below /var/lib: that is left out here for another reason, without a stack.env)
        self.machine(mounts=dict(disks()["mounts"], **{overlay: "/dev/mapper/luks-root[/root%s]" % overlay}))
        self.assertEqual(self.look()["also"], [])


class TestRemoveAndErase(Base):
    def setUp(self):
        super().setUp()
        self.up = True
        self.m = Machine(self.tmp, disks())
        for target, name, new in ((remote, "run", self.m.run), (remote, "answering", lambda h: "core@x" if self.up else None),
                                  (cli, "forward_to_control", lambda *a, **k: False), (cli, "_master_of", self.no_master)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def no_master(*_a):
        raise KiwiError("no master here")

    def net(self, **quince):
        """A network with quince. A test makes several, all in one folder: what the one before set aside goes first. It lay in the same
        file as the next one's, so nobody saw it, until midnight came between them (CI, 28 Dec 2026: the password counted twice)."""
        shutil.rmtree(os.path.join(self.tmp, "secrets", "luks"), ignore_errors=True)
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}, "quince": dict({"mounts": ["LABEL=data /mnt/data"]}, **quince)}})
        write(f.resolve_path("secrets/luks/quince.key"), "its-password")
        self.m.whose = f.machine_mark(f.hosts["quince"])
        return f

    LOSE = ("--lose", "disk-mnt-data")

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO("")):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    def there(self, f):
        return "quince" in util.read_text(f.path)

    def rec(self, f):
        return wipe.record(cli.fleet_state(f), f.hosts["quince"])

    def first_problem(self, f):
        """What `status` says of it first, on every surface, while it does not answer."""
        with mock.patch.object(cli.unlock, "waiting_place", lambda h: None), mock.patch.object(cli.unlock, "boot_key_unknown", lambda h: None), \
                mock.patch.object(remote, "answering", lambda h: None):
            rc, said = self.cli("status", f.path, "quince", "--porcelain")
        self.assertEqual(rc, 0, said)
        return json.loads(said)["hosts"][0]["problems"][0]["title"]

    def test_only_with_its_name_typed(self):
        f = self.net()
        for words in (["--erase"], ["--erase", "--yes"], ["--erase", "quinc", "--yes"], ["--erase", "a"]):
            rc, said = self.cli("remove", f.path, "quince", *words, *self.LOSE)
            self.assertEqual(rc, 1, said)
            self.assertIn("not confirmed", said)
        self.assertEqual(self.m.slots()[SYS], 2)
        self.assertTrue(self.there(f))

    def test_erased_then_out_of_the_network(self):
        f = self.net()
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.m.slots(), {SYS: 0, DATA: 0, USB: 1})
        self.assertIn("quince is erased and out of", said)
        self.assertIn("/dev/sdc1", said)
        self.assertFalse(self.there(f))
        self.assertEqual(self.rec(f), {})
        self.assertEqual(self.passwords(f), {"aside": ["its-password"]})        # (/dev/sdc1 stays: test_the_password_goes_only_with_…)

    def test_its_tunnel_key_is_taken_back_and_a_silent_master_is_said(self):
        for words in (["--yes"], ["--erase", "quince", *self.LOSE]):
            f = self.net()
            with mock.patch("kiwiserver.bootrelay.take_back", return_value=["crumble"]) as back:
                rc, said = self.cli("remove", f.path, "quince", *words)
            self.assertEqual((rc, back.call_args[0][-1], self.there(f)), (0, "quince", False), said)
            self.assertIn("crumble does not answer: it takes the key of quince's unlock tunnel until its next Apply", said)

    def test_remove_alone_touches_no_disk(self):
        f = self.net()
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.m.slots()[SYS], 2)
        self.assertIn("still has what it had", said)

    def test_the_next_machine_of_its_name_has_another_onion_address(self):
        """The one removed can still run with the address and its people's keys: both came from the seed and the name alone."""
        from kiwiserver import onion
        def of(fleet, name):
            return onion.service_key(fleet, name, "cloud")[1], onion.client_key(fleet, name, "cloud", "anna")[0]
        f = self.net()
        was, other = of(f, "quince"), of(f, "a")
        sso = f.resolve_path("secrets/accounts/quince-git.json")
        util.make_folder(os.path.dirname(sso))
        util.write_text(sso, json.dumps({"client": "git-quince", "secret": "s3cret-of-it"}), 0o600)
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertNotIn("git-quince", said)     # no accounts app remains
        self.assertFalse(cli.fleet_state(f).get("oauth_left"))
        self.assertNotIn("s3cret", said)
        self.assertFalse(os.path.exists(sso))
        f = cli.config.Fleet.load(f.path)
        now = of(f, "quince")
        self.assertFalse(set(was) & set(now))
        self.assertEqual((of(f, "quince"), of(f, "a")), (now, other))
        # what a new seed keeps of them is what they are made from now, each round of an address too
        h = types.SimpleNamespace(name="quince", role_settings_raw={"onion": {"services": {"cloud": {"clients": ["anna"], "round": 3}}}})
        pins = onion.kept(f, h)
        self.assertEqual((len(pins), [k for k in pins if not k.startswith("onion/quince/cloud/")]), (2, []))
        later = types.SimpleNamespace(seed=lambda: b"another", pins=lambda: pins, name_mark=f.name_mark)
        self.assertEqual((onion.service_key(later, "quince", "cloud", 3), onion.client_key(later, "quince", "cloud", "anna")),
                         (onion.service_key(f, "quince", "cloud", 3), onion.client_key(f, "quince", "cloud", "anna")))

    def test_a_removal_that_was_cut_off_changes_no_key_of_the_machine(self):
        """Still in the fleet file, with the mark of the next one of its name: its next apply gave it another onion address, and its
        reports were refused until then."""
        from kiwiserver import machineagent, onion
        f = self.net()
        keys = lambda f: (onion.service_key(f, "quince", "cloud")[1], machineagent.key(f, f.hosts["quince"]))     # noqa: E731
        # (after a new seed its onion keys are pins: they were set aside before the file was written)
        f.change_pins(lambda pins: pins.update(onion.kept(f, types.SimpleNamespace(name="quince", role_settings_raw={"onion": {"services": {"cloud": {}}}}))))
        self.assertTrue([k for k in f.pins() if k.startswith("onion/quince/")])
        was, write = keys(f), util.write_text

        def full(path, *args, **kw):
            if path == f.path:
                raise OSError(28, "No space left on device")
            return write(path, *args, **kw)
        with mock.patch.object(util, "write_text", full), contextlib.suppress(OSError):
            self.cli("remove", f.path, "quince", "--yes")
        f = cli.config.Fleet.load(f.path)
        self.assertIn("quince", f.hosts)
        self.assertEqual(keys(f), was)
        self.assertTrue([k for k in f.pins() if k.startswith("onion/quince/")])
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual([k for k in f.pins() if k.startswith("onion/quince/")], [])
        self.assertEqual(rc, 0, said)
        self.assertTrue(f.name_mark("onion", "quince") and f.name_mark("machine", f.hosts["quince"].hostname))

    def test_a_silent_machine_stays_and_what_is_on_its_disk_is_said(self):
        f, self.up = self.net(), False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        for words in ("quince does not answer. Nothing was erased, it is still in the network", "On its disk stay", "LUKS password",
                      "Power it on and erase it then"):
            self.assertIn(words, said)
        self.assertTrue(self.there(f))
        self.assertEqual(self.rec(f), {})

    def test_a_data_disk_known_only_from_its_record_is_shown_while_the_machine_does_not_answer(self):
        """Backlog 516: one that NAME.data names had no row before the erase when the machine did not answer (fates(None) was [])."""
        f, self.up = self.net(), False
        wipe.luks.note_data(f.hosts["quince"], [DATA])
        rc, said = self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")
        self.assertEqual(rc, 0, said)
        q = json.loads(said)
        self.assertEqual(ui.disk_rows(q), [("LUKS UUID " + DATA, "Not known: quince does not answer")])
        disks_ = next(p for p in ui.remove_place(q)["parts"] if p.get("title") == "Disks")
        self.assertEqual([(r["title"], r["sub"]) for r in disks_["rows"]], [("LUKS UUID " + DATA, "Not known: quince does not answer")])
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1, said)
        self.assertIn("LUKS UUID %s: Not known: quince does not answer" % DATA, said)
        self.assertTrue(self.there(f))
        self.assertEqual(self.m.slots()[DATA], 1)              # (it changes nothing about what is erased)
        # erased already: its record says what its erase left, no row of its own beside it
        wipe.note(f, f.hosts["quince"], wipe.ERASED, kept=[{"disk": "LUKS UUID " + DATA, "why": wipe.AWAY}])
        q = json.loads(self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")[1])
        self.assertEqual((q["disks"], [d["disk"] for d in q["kept"]]), ([], ["LUKS UUID " + DATA]))

    def test_a_disk_named_by_its_whole_luks_uuid_fits_its_row(self):
        got = ui.disk_row("LUKS UUID 9b2c4e1a-5d3f-4a8e-b6c7-0e1f2a3b4c5d", "Not known: quince does not answer")
        self.assertEqual((got["title"], got["info"]), ("LUKS UUID 9b2c4e1a", "LUKS UUID 9b2c4e1a-5d3f-4a8e-b6c7-0e1f2a3b4c5d"))
        self.assertEqual(ui.disk_row("/dev/sdb1", "x"), ui.row("/dev/sdb1", "x"))

    def test_a_silent_rented_server_s_disk_from_its_record_is_not_called_formatted(self):
        got = wipe.fates(None, provider=True, had=[DATA])
        self.assertEqual([(d["dev"], d["fate"], d["what"]) for d in got], [("LUKS UUID " + DATA, wipe.STAYS, "unknown")])
        self.assertEqual(ui.disk_rows({"host": "quince", "disks": got, "rented": True}), [("LUKS UUID " + DATA, "Not known: quince does not answer")])

    def test_cut_off_before_its_answer_it_is_shown_and_the_same_command_ends_it(self):
        f = self.net()
        self.m.cut = "erase"
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("did not confirm", said)
        self.assertTrue(self.there(f))
        self.assertEqual(self.first_problem(f), "Erase not confirmed")
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("has not answered since: not confirmed", said)
        self.assertIn("Its data disks go before it: that each one did is not confirmed", said)
        self.up, self.m.cut = True, ""
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertFalse(self.there(f))

    def test_a_connection_that_never_opens_sends_nothing_and_the_same_command_tries_again(self):
        """The lab, 25 Dec 2026: the control node's LAN address timed out right before its erase. It was noted as told, and the run
        said "erase not confirmed" for a disk that was as before."""
        for where in ("true", "erase"):
            f = self.net()
            cli.mark_off(f, "quince", False)
            self.m.unreached = where
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
            self.assertEqual(rc, 1, said)
            self.assertIn("quince was not reached (core@x: ssh: connect to host 10.84.0.20 port 22: Connection timed out). Nothing was sent to it", said)
            self.assertNotIn("did not confirm", said)
            self.assertEqual((self.rec(f), (cli.fleet_state(f).get("off") or {}).get("quince"), self.m.slots()[SYS]), ({}, None, 2))
            self.assertTrue(self.there(f))
            self.m.unreached = ""
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
            self.assertEqual((rc, self.m.slots()[SYS]), (0, 0), said)
            self.m.set(disks())

    def test_a_connection_that_never_opens_leaves_an_earlier_record_as_it_was(self):
        f = self.net()
        self.m.cut = "erase"
        self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        was, off = cli.fleet_state(f)["erase"]["quince"], cli.fleet_state(f)["off"]["quince"]
        self.m.cut, self.m.unreached = "", "erase"
        self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual((cli.fleet_state(f)["erase"]["quince"], cli.fleet_state(f)["off"]["quince"]), (was, off))

    def test_a_cut_once_the_connection_is_open_is_told_still(self):
        f = self.net()
        self.m.cut = "erase"
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertIn("was told to erase its disks and did not confirm it", said)
        self.assertEqual(self.rec(f)["step"], wipe.SENT)

    def test_a_data_disk_that_an_earlier_try_erased_is_known_by_its_record(self):
        """25 Dec 2026, the lab: after the restart the machine's own apply could not open the disk and took its line out of the crypttab. The
        second try called it "Not attached", and the same disk one that Kiwi did not set up."""
        f = self.net()
        self.m.cut = "erase"
        self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual(self.rec(f)["data"], {"/mnt/data": DATA})
        self.m.cut, now = "", disks(crypttab="")
        now["luks"]["/dev/sdb1"]["slots"] = []
        now["mounts"].pop("/mnt/data")
        self.m.set(now)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertIn("/dev/sdb1, /mnt/data: Data disk", said)
        self.assertNotIn("Not attached", said)
        self.assertIn("the LUKS keys of 2 disks are gone", said)

    def test_cut_off_after_its_answer_it_is_shown_as_erased_and_not_asked_again(self):
        f = self.net()
        cut = KiwiError("cut off")
        with mock.patch.object(cli.luks, "drop", side_effect=cut), mock.patch.object(cli.luks, "set_aside", side_effect=cut):
            self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertTrue(self.there(f))
        self.assertEqual(self.first_problem(f), "Erased")
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertFalse(self.there(f))

    def cut_after_its_answer(self, f):
        cut = KiwiError("cut off")
        with mock.patch.object(cli.luks, "drop", side_effect=cut), mock.patch.object(cli.luks, "set_aside", side_effect=cut):
            self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual(self.rec(f)["step"], wipe.ERASED)

    def installed_anew(self):
        self.m.set(disks())

    def test_a_machine_that_answers_is_erased_whatever_the_record_says(self):
        f = self.net()
        self.cut_after_its_answer(f)
        self.installed_anew()
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.m.slots()[SYS], 0)

    def test_a_record_from_before_its_last_apply_counts_no_longer(self):
        f = self.net()
        self.cut_after_its_answer(f)
        self.installed_anew()
        self.assertEqual(self.rec(f)["boot"], "0b0b0b0b-1111")         # (the start that was erased: its reports are no apply, Control)
        cli.change_state(f, lambda s: s.setdefault("applied", {}).__setitem__("quince", time.time() + 1))
        self.assertEqual(self.rec(f), {})
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("Nothing was erased", said)
        self.assertTrue(os.path.exists(f.resolve_path("secrets/luks/quince.key")))

    def test_an_apply_soon_after_the_record_drops_it_and_one_of_its_erased_start_never_comes(self):
        """A review, 25 Dec 2026: with five minutes of grace a machine installed anew within them looked erased, and remove
        dropped its LUKS password; one erased in part lost its record after them."""
        f = self.net()
        self.cut_after_its_answer(f)
        at = self.rec(f)["at"]
        cli.change_state(f, lambda s: s.setdefault("applied", {}).__setitem__("quince", at + 60))
        self.assertEqual(self.rec(f), {})
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertTrue(os.listdir(f.resolve_path("secrets/luks/removed")))     # set aside, not dropped

    def test_the_password_of_a_data_disk_that_was_not_there_is_set_aside(self):
        """It opens with the machine's LUKS password (#1003), and nothing else is left that opens it."""
        f = self.net()
        self.m.set(disks(crypttab="", table="kiwi-data-mnt-data %s /mnt/data tang\n" % DATA, mounts={"/": "/dev/mapper/luks-root"},
                         luks={k: v for k, v in disks()["luks"].items() if k != "/dev/sdb1"}))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertIn("Not attached, so not erased: the data disk at /mnt/data", said)
        self.assertFalse(os.path.exists(f.resolve_path("secrets/luks/quince.key")))
        kept = [os.path.join(d, x) for d, _s, files in os.walk(f.resolve_path("secrets/luks/removed")) for x in files]
        self.assertEqual([open(x).read() for x in kept if x.endswith("quince.key")], ["its-password"], kept)

    def passwords(self, f):
        """The LUKS passwords of quince that are still on record, under its name or set aside: {where: [password]}."""
        top, out = f.resolve_path("secrets/luks"), {}
        for d, _s, files in os.walk(top):
            for x in files:
                if x.endswith("quince.key"):
                    out.setdefault("aside" if os.sep + "removed" in d else "its own", []).append(util.read_text(os.path.join(d, x)).strip())
        return out

    def test_the_password_goes_only_with_every_disk_it_opens(self):
        """Each way a LUKS disk stays: its password is set aside, not deleted. (#1003 with #1190: a data disk opens with it)"""
        own = "/dev/sdc1"                                                       # (a LUKS disk that no settings name)
        def of(luks, **more):
            return disks(**dict({"luks": luks, "table": "kiwi-data-mnt-data %s /mnt/data tang\n" % DATA, "crypttab": ""}, **more))
        luks = {k: v for k, v in disks()["luks"].items() if k != own}
        root, two = {"/": "/dev/mapper/luks-root"}, dict(luks, **{"/dev/sda1": {"uuid": DATA, "slots": [0]}})
        for words, now, stays in (("every disk of it went", of(luks), ""),
                                  ("not attached", of({k: v for k, v in luks.items() if k != "/dev/sdb1"}, mounts=root), "Not attached, so not erased: the data disk at /mnt/data"),
                                  ("a copy of it beside it", of(two, mounts=root, slaves={"dm-0": ["vda4"]}), "Two devices have its LUKS id"),
                                  ("a data disk taken out of the settings", of(dict(luks, **{own: {"uuid": USB, "slots": [0]}})), "the LUKS disk /dev/sdc1")):
            for cut in (False, True):
                with self.subTest(words, cut=cut):
                    f = self.net()
                    self.up = True
                    self.m.set(now)
                    if cut:             # (this computer stopped after the machine's answer: the next try goes by the record)
                        self.cut_after_its_answer(f)
                        self.up = False
                    rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                    self.assertEqual(rc, 0, said)
                    self.assertFalse(self.there(f))
                    if stays:
                        self.assertIn(stays, said)
                        self.assertIn("a LUKS disk that was not erased may still unlock with them", said)
                    self.assertEqual(self.passwords(f), {"aside": ["its-password"]} if stays else {}, said)

    def test_a_data_disk_in_a_drawer_keeps_the_password(self):
        """Taken out of the machine and out of its settings: no disk there says that it exists, and the password that opens it went."""
        gone = "0b5fd1f2-1111-4222-8333-444455556666"
        there, table = {k: v for k, v in disks()["luks"].items() if k != "/dev/sdc1"}, "kiwi-data-mnt-data %s /mnt/data tang\n" % DATA
        for ids, stays in (([DATA], False), ([DATA, gone], True)):
            for cut in (False, True):
                with self.subTest(ids=ids, cut=cut):
                    f = self.net()
                    luks.note_data(f.hosts["quince"], ids)
                    self.up = True
                    self.m.set(disks(luks=there, table=table, crypttab=""))
                    if cut:
                        self.cut_after_its_answer(f)
                        self.up = False
                    rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                    self.assertEqual(rc, 0, said)
                    self.assertEqual("Not erased: the data disk with LUKS UUID %s, which was this machine's." % gone in said, stays, said)
                    self.assertEqual(self.passwords(f), {"aside": ["its-password"]} if stays else {}, said)
        self.assertEqual([wipe.luks_stays([x]) for x in wipe.remains(None, rented=True, had=[gone])], [True])      # (its provider erased it, and it did not answer)

    def test_midnight_between_the_cut_and_the_next_try_keeps_one_password(self):
        """Even across midnight the password ends up once in the machine's folder."""
        real, day = time.strftime, [""]
        with mock.patch.object(time, "strftime", lambda fmt, *a: day[0] if (fmt, a) == ("%Y-%m-%d", ()) else real(fmt, *a)):
            for first, then in (("2026-12-26", "2026-12-26"), ("2026-12-27", "2026-12-28")):
                with self.subTest(first=first, then=then):
                    f, self.up, day[0] = self.net(), True, first
                    self.m.set(disks())                     # (/dev/sdc1 stays)
                    self.cut_after_its_answer(f)
                    self.assertEqual(self.passwords(f), {"its own": ["its-password"]})
                    self.up, day[0] = False, then
                    rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                    self.assertEqual(rc, 0, said)
                    self.assertEqual(self.passwords(f), {"aside": ["its-password"]}, said)
                    self.assertEqual(os.listdir(f.resolve_path("secrets/luks/removed")), ["quince"])

    def test_every_word_for_a_luks_disk_that_stays_is_known(self):
        found = {"missing": ["/mnt/a"], "twice": ["/mnt/b"], "other": [{"dev": "/dev/sdc1", "at": ""}, {"dev": "/dev/sdd1", "at": "/srv"}],
                 "plain": [{"dev": "/dev/sde1", "at": ""}], "boot": ["/dev/vda3"]}
        said = wipe.remains(found, why_not="its token is missing")
        self.assertEqual([wipe.luks_stays([x]) for x in said], [False, True, True, True, True, False, False], said)
        src = util.read_text(wipe.__file__)
        for x in ("Still opens with its LUKS key: the data disk at %s.", "Not known whether its LUKS keys are gone: the data disk at %s."):      # (run's own)
            self.assertIn(x, src)
            self.assertTrue(wipe.luks_stays([x % "/mnt/data"]))
        self.assertFalse(wipe.luks_stays([]))

    def test_remove_alone_keeps_the_password_of_one_that_was_installed_anew(self):
        f = self.net()
        self.cut_after_its_answer(f)
        self.installed_anew()
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("still has what it had", said)
        self.assertTrue(os.path.isdir(f.resolve_path("secrets/luks/removed")))

    def test_a_data_disk_that_keeps_its_keys_is_never_called_erased(self):
        """The owner's rule, after an outside review of 26 Dec 2026: what Kiwi says of an erase is true. The machine goes out of the
        network all the same (nothing more can be erased there), and the words name what stayed."""
        for words, now in (("its keys stayed", disks(refuse=["/dev/sdb1"])),
                           ("its header did not read after it", disks(swap={"/dev/sdb1": {"/dev/sdb1": {"uuid": DATA, "slots": "?"}}}))):
            for cut in (False, True):
                with self.subTest(words, cut=cut):
                    f, self.up = self.net(), True
                    self.m.set(now)
                    if cut:                 # (this computer stopped after its answer: its status, and the same command again)
                        self.cut_after_its_answer(f)
                        self.assertEqual(self.first_problem(f), "Disk not erased")
                        self.up = False
                        q = json.loads(self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")[1])
                        self.assertEqual([d["disk"] for d in q["kept"]], ["/mnt/data"])
                        self.assertIn(ui.ERASE_KEPT, [p.get("text") for p in ui.remove_place(q)["parts"]])
                    rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                    self.assertEqual((rc, self.there(f)), (0, False), said)
                    self.assertNotIn("is erased and out of", said)
                    self.assertIn("quince is out of", said)
                    self.assertIn("Not erased: data disk /mnt/data (%s)" % ("still opens with its LUKS key" if "refuse" in now else
                                                                          "not known whether its LUKS keys are gone"), said)
                    self.assertEqual(self.passwords(f), {"aside": ["its-password"]})
                    self.assertEqual([d["disk"] for d in cli.fleet_state(f)[wipe.KEPT]["quince"]["disks"]], ["/mnt/data"])
        f, self.up = self.net(), True               # and one whose disks all went leaves no such note
        self.m.set(disks())
        self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 0)
        self.assertNotIn(wipe.KEPT, cli.fleet_state(f))

    def failing_state(self, when):
        """cli.change_state that fails as a full disk does for the changes `when` picks (a probe of the state, changed)."""
        real = cli.change_state

        def change(fleet, fn):
            probe = {"applied": {"quince": 1}}
            with contextlib.suppress(Exception):
                fn(probe)
            if when(probe):
                raise OSError(28, "No space left on device")
            return real(fleet, fn)
        return mock.patch.object(cli, "change_state", change)

    def test_a_kept_disk_that_cannot_be_noted_keeps_the_machine_in_the_network(self):
        """Backlog 516: a failed write of the network's state was passed over, and the note of a data disk that kept its keys was lost: a
        Delete network that went on called the machine erased."""
        f = self.net()
        self.m.set(disks(refuse=["/dev/sdb1"]))
        with self.failing_state(lambda s: wipe.KEPT in s):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.there(f)), (1, True), said)
        self.assertIn("quince: what its erase did not take could not be noted ([Errno 28] No space left on device). Not erased: data disk "
                      "/mnt/data (still opens with its LUKS key). It is still in the network: the same command goes on", said)
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)     # (it went on: the machine is off by now)
        self.assertEqual((rc, self.there(f)), (0, False), said)
        self.assertEqual([d["disk"] for d in cli.fleet_state(f)[wipe.KEPT]["quince"]["disks"]], ["/mnt/data"])

    def test_what_the_state_forgets_of_it_failing_is_said_and_the_kept_note_stays(self):
        f = self.net()
        self.m.set(disks(refuse=["/dev/sdb1"]))
        with self.failing_state(lambda s: "quince" not in s.get("applied", {})):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.there(f)), (0, False), said)
        self.assertIn("what the network remembers of quince could not be cleared ([Errno 28] No space left on device)", said)
        self.assertEqual([d["disk"] for d in cli.fleet_state(f)[wipe.KEPT]["quince"]["disks"]], ["/mnt/data"])

    def on_boot(self, f, name="20261226T030000Z.age"):
        """The network's record of the network backup on quince's boot partition (cli.BootCopies), and the file there."""
        cli.change_state(f, lambda s: s.setdefault("copy", {}).setdefault("boot", {}).__setitem__("quince", {"at": 1, "name": name}))
        d = os.path.join(self.tmp, "bootcopy")
        os.makedirs(d, exist_ok=True)
        write(os.path.join(d, name), "age-encryption.org/v1\n")
        return d

    def test_remove_alone_names_the_network_backup_on_its_boot_partition(self):
        """Backlog 516 (from 365, piece 3): it stays there with Remove alone, encrypted, as old as that day."""
        f = self.net()
        d = self.on_boot(f)
        q = json.loads(self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")[1])
        self.assertIn(ui.REMOVE_BOOT_COPY % "20261226T030000Z.age", [p.get("text") for p in ui.remove_place(q)["parts"]])
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("quince keeps a network backup on its boot partition (/boot/kiwi-network-backup/20261226T030000Z.age), encrypted for "
                      "the secret store's keys: it stays there", said)
        self.assertTrue(os.path.exists(d))

    def test_remove_and_erase_deletes_it_there_and_names_one_that_stays(self):
        f = self.net()
        d = self.on_boot(f)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertFalse(os.path.exists(d))
        self.assertNotIn("network backup on its boot partition", said)
        self.assertEqual(cli.boot_copy_of(cli.fleet_state(f), "quince"), "")
        f = self.net()
        d = self.on_boot(f)
        self.m.set(disks(bootopts="rw ro"))         # (a file system that is read-only after an error: not written)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertTrue(os.path.exists(d))
        self.assertIn(wipe.COPY_STAYS, said)
        self.assertIn(wipe.BOOT_STAYS.replace(wipe.BOOT_NO_DATA, "") % "/dev/vda3", said)
        self.assertEqual(cli.boot_copy_of(cli.fleet_state(f), "quince"), "20261226T030000Z.age")
        f = self.net()
        d = self.on_boot(f)
        self.m.set(disks(refuse=["/dev/vda4", "/dev/sdb1"]))        # (no key went: it stays in the network, without that file)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.there(f), os.path.exists(d)), (1, True, False), said)
        self.assertIn("Nothing was erased, it works as before. " + wipe.COPY_GONE, said)
        self.assertEqual(cli.boot_copy_of(cli.fleet_state(f), "quince"), "")

    def test_a_copy_on_record_that_was_not_seen_is_named_and_stays_on_record(self):
        """Review of #1268: with its boot partition not mounted (or a sync that failed) nothing was said, and the record went with the next
        clean-up: the copy stayed on the boot partition, unnamed."""
        for case, more in (("not mounted", {"mountpoints": []}), ("its sync failed", {"sync_fails": True})):
            f = self.net()
            self.on_boot(f)
            self.m.set(disks(**more))
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
            self.assertEqual(rc, 0, said)
            self.assertIn(wipe.COPY_UNKNOWN, said, case)
            self.assertEqual(cli.boot_copy_of(cli.fleet_state(f), "quince"), "20261226T030000Z.age", case)
            self.assertEqual(ui.job_ended("Removing quince…", True, said), "Removing quince: " + wipe.COPY_UNKNOWN, case)
        f = self.net()                  # (none on record, and no boot partition of its own: nothing to say)
        cli.change_state(f, lambda s: s.pop("copy", None))
        self.m.set(disks(mountpoints=[]))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertNotIn("network backup", said)
        self.assertEqual(ui.job_ended("Removing quince…", True, said), "Removing quince: done")

    def test_a_copy_deleted_before_an_erase_that_stopped_is_off_the_record(self):
        """Review of #1268: its data disk went, then its system disk kept its keys: the copy was gone, its record and the words said nothing."""
        f = self.net()
        d = self.on_boot(f)
        self.m.set(disks(refuse=["/dev/vda4"]))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.there(f), os.path.exists(d)), (1, True, False), said)
        self.assertIn("Remove and erase it again. " + wipe.COPY_GONE, said)
        self.assertEqual(cli.boot_copy_of(cli.fleet_state(f), "quince"), "")

    def test_a_record_of_the_copy_that_cannot_be_cleared_does_not_leave_the_machine_told_to_erase(self):
        """Review of #1268: a full disk here, then: the untouched machine stayed "Erase not confirmed" and off."""
        f = self.net()
        self.on_boot(f)
        self.m.set(disks(refuse=["/dev/vda4", "/dev/sdb1"]))
        real = cli.change_state

        def change(fleet, fn):          # (that one write fails, as on a full disk)
            if "_copy_gone" in getattr(fn, "__qualname__", ""):
                raise OSError(28, "No space left on device")
            return real(fleet, fn)
        with mock.patch.object(cli, "change_state", change):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.there(f)), (1, True), said)
        self.assertIn("that quince has no network backup on its boot partition any more could not be noted", said)
        self.assertEqual(self.rec(f), {})
        self.assertNotIn("quince", cli.fleet_state(f).get("off") or {})

    def test_a_data_disk_that_is_not_attached_is_named_once(self):
        f = self.net()
        luks.note_data(f.hosts["quince"], [DATA])
        self.m.set(disks(mounts={"/": "/dev/mapper/luks-root"}, luks={k: v for k, v in disks()["luks"].items() if k != "/dev/sdb1"}))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertIn("Not erased: data disk /mnt/data (not attached, so not erased)", said)
        self.assertNotIn("LUKS UUID " + DATA, said)

    def test_what_stays_is_said_again_when_it_goes_on(self):
        f = self.net()
        self.cut_after_its_answer(f)
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertIn("/dev/sdc1", said)

    def test_a_disk_that_is_not_encrypted_is_refused(self):
        f = self.net()
        self.m.set(disks(mounts={"/": "/dev/vda4"}, luks={}, types={"/dev/vda4": "ext4"}))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("not encrypted (/dev/vda4)", said)
        self.assertIn("Nothing was erased, it is still in the network. Remove it without erasing", said)
        self.assertTrue(self.there(f))
        self.assertEqual(self.rec(f), {})

    def test_every_disk_is_named_before_the_name_is_asked(self):
        f = self.net()
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quinc", *self.LOSE)
        self.assertEqual(rc, 1)
        for words in ("/dev/vda4: System: its LUKS keys go", "/dev/sdb1, /mnt/data: Data disk: its LUKS keys go",
                      "/dev/sdc1, 20G: LUKS, not set up by Kiwi: stays", "/dev/vda3: Boot partition: stays readable"):
            self.assertIn(words, said[:said.index("not confirmed")])
        rc, said = self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")
        self.assertEqual([(d["dev"], d["fate"]) for d in json.loads(said)["disks"]],
                         [("/dev/vda4", "goes"), ("/dev/sdb1", "goes"), ("/dev/sdc1", "stays"), ("/dev/vda3", "readable")])

    def test_another_networks_machine_under_its_name_is_left_alone(self):
        f = self.net()
        self.m.whose = "quince fedcba9876543210"
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("another one", said)
        self.assertEqual((self.m.slots(), self.rec(f), self.there(f)), ({SYS: 2, DATA: 1, USB: 1}, {}, True))

    def test_a_machine_that_got_a_removed_ones_name_has_a_mark_of_its_own(self):
        f = self.net()
        was = f.machine_mark(f.hosts["quince"])
        self.assertRegex(was, "^quince [0-9a-f]{16}$")
        self.assertEqual(masking.key_material("printf '%s' '" + was + "'"), [])       # an id, not a key: the media's page shows it
        self.assertNotEqual(was, f.machine_mark(f.hosts["a"]))
        f.name_is_free("machine", f.hosts["quince"].hostname)
        self.assertNotEqual(was, f.machine_mark(f.hosts["quince"]))

    def test_every_apply_writes_the_mark(self):
        f = self.net()
        h = f.hosts["quince"]
        lines = wipe.rolesmod.whose_lines(h)
        r = subprocess.run(["bash", "-c", 'ks_write() { cat > "$1"; }; KS_STATE_DIR=%s\n%s\nks_whose' % (self.tmp, "\n".join(lines))])
        self.assertEqual((r.returncode, util.read_text(os.path.join(self.tmp, "whose"))), (0, f.machine_mark(h) + "\n"))
        roles = wipe.rolesmod.discover()
        script = wipe.rolesmod.render_script(h, roles[h.role], "3.0.0", wipe.rolesmod.common_lib())
        self.assertIn(f.machine_mark(h), script)
        steps = script[script.index("\nks_role_apply() {"):]
        self.assertLess(steps.index("ks_whose"), steps.index("ks_data_mounts"))
        self.assertTrue(wipe.rolesmod.WHOSE.startswith("/var/lib/kiwi-server/") and "\nKS_STATE_DIR=/var/lib/kiwi-server\n" in script)

    def test_its_silence_is_asked_for_from_before_the_erase(self):
        f, seen = self.net(), []
        self.m.between = lambda: seen.append("quince" in (cli.fleet_state(f).get("off") or {}))
        self.m.cut = "erase"
        self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual(seen, [True])
        self.assertIn("quince", cli.fleet_state(f)["off"])
        self.m.cut = ""
        self.m.set(disks(refuse=["/dev/vda4", "/dev/sdb1"]))        # it says that nothing was erased: it is a machine as any other
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertIn("works as before", said)
        self.assertEqual((cli.fleet_state(f).get("off") or {}, self.rec(f)), ({}, {}))

    def test_with_a_control_node_the_question_is_its_answer(self):
        f, asked = self.net(), []

        def question(folder, name):
            asked.append(name)
            return dict(TestThePlace.Q, can="quince does not answer", answers=False)
        with mock.patch.object(cli, "to_control_node", lambda d: True), mock.patch.object(controlsync, "erase_question", question), \
                mock.patch.object(controlsync, "run_api", side_effect=AssertionError("no job")):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, asked), (1, ["quince"]))
        self.assertIn("quince does not answer. Nothing was erased", said)
        self.assertEqual(self.m.asked, [])

    def test_the_erase_question_already_refuses_the_control_node(self):
        f = self.net()
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}):
            self.assertIn("control node", self.question(f)["can"])
        self.assertEqual(self.m.slots()[SYS], 2)

    def test_a_control_node_is_protected_before_its_settings_are_resolved(self):
        host = self.net().hosts["quince"]
        host.modules = []
        host.role_settings_raw["modules"] = ["control"]
        self.assertIn("control node", wipe.never(host))

    def test_never_the_control_node(self):
        f = self.net()
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("control node", said)
        self.assertEqual(self.m.slots()[SYS], 2)

    def test_what_is_only_there_is_named_or_nothing_is_erased(self):
        f, lost = self.net(), [{"what": "cloud", "why": "No backup"}, {"what": "photos", "why": "No backup"}]
        with mock.patch.object(wipe, "only_here", return_value=lost):
            for words in ([], ["--lose", "cloud"]):
                rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *words)
                self.assertEqual(rc, 1)
                self.assertIn("photos (No backup)", said)
                self.assertEqual(self.m.slots()[SYS], 2)
            rc, said = self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")
            self.assertEqual((rc, json.loads(said)["lost"]), (0, lost))
            self.assertTrue(self.there(f))
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--lose", "cloud,photos")
        self.assertEqual(rc, 0, said)

    # ---- a rented server ----
    def rented(self, **vps):
        api = FakeNetcup()
        self.addCleanup(api.close)
        api.snaps = [{"name": "before", "creationTime": "2026-12-01"}]
        for p in (mock.patch.dict(os.environ, {"KIWI_NETCUP_API": api.url}), mock.patch.object(wipe, "OFF_SECONDS", 0)):
            p.start()
            self.addCleanup(p.stop)
        f = self.net(vps=dict({"provider": "netcup", "server": 7}, **vps), network={"dhcp": False, "address": "203.0.113.9/24"})
        write(f.resolve_path("secrets/netcup.token"), json.dumps({"refresh_token": "refresh-1"}))
        return f, api

    def test_a_rented_server_that_is_silent_is_erased_by_its_provider(self):
        (f, api), self.up = self.rented(), False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, len(api.snaps), api.formatted), (1, 1, 0), said)
        self.assertIn("content not known", said)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--lose", "disk-mnt-data,server")
        self.assertEqual(rc, 0, said)
        self.assertEqual((api.state, api.snaps, api.formatted), ("SHUTOFF", [], 1))
        self.assertFalse(self.there(f))

    def test_a_rented_server_that_answers_loses_its_keys_and_its_snapshots(self):
        f, api = self.rented()
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual((self.m.slots()[SYS], api.snaps, api.formatted), (0, [], 1))
        self.assertIn("quince is erased and out of", said)

    def started_from(self, f, key="kiwi-quince-1-aa.iso", **more):
        """quince starts from an ISO that Kiwi put at its provider (netcup.boot_live), as the network's state has it."""
        image = {"name": "quince", "target": "coreos-ram", "disk": "", "scratch": "", "key": key, "media": "0123456789abcdef", "ref": "7",
                 "pending": False}
        cli.change_state(f, lambda s: s.setdefault("server_installs", {}).__setitem__("netcup:7", dict(image, **more)))

    def test_the_iso_that_a_server_starts_from_goes_with_it_and_no_other(self):
        """Backlog 646, 2.2: a RAM master's ISO stayed attached and stored at netcup, and the erased server started from it again."""
        f, api = self.rented()
        self.started_from(f, updated={"key": "kiwi-quince-2-bb.iso"})
        api.attached, api.stored = "kiwi-quince-2-bb.iso", ["kiwi-quince-1-aa.iso", "kiwi-quince-2-bb.iso", "kiwi-quince-3-cc.iso", "my-rescue.iso"]
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual((api.attached, api.stored, api.formatted), (None, ["kiwi-quince-3-cc.iso", "my-rescue.iso"], 1))    # (on no record: a person's)
        self.assertNotIn("Not deleted", said)
        self.assertNotIn("quince", cli.fleet_state(f).get(wipe.KEPT) or {})

    def test_an_iso_on_another_machines_record_is_not_its_own(self):
        f, _api = self.rented()
        h = f.hosts["quince"]
        self.started_from(f)
        self.assertEqual(wipe.isos(cli.fleet_state(f), h, {"id": 7}), ["kiwi-quince-1-aa.iso"])
        self.started_from(f, name="fig")            # (installed anew as another machine since)
        self.assertEqual(wipe.isos(cli.fleet_state(f), h, {"id": 7}), [])

    def test_a_persons_iso_in_its_drive_stays_there(self):
        f, api = self.rented()
        self.started_from(f)
        api.attached, api.stored = "my-rescue.iso", ["kiwi-quince-1-aa.iso", "my-rescue.iso"]
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, api.attached, api.stored), (0, "my-rescue.iso", ["my-rescue.iso"]), said)

    def test_an_iso_that_its_provider_keeps_is_named_and_stops_nothing(self):
        f, api = self.rented()
        self.started_from(f)
        api.attached, api.stored, api.keeps = "kiwi-quince-1-aa.iso", ["kiwi-quince-1-aa.iso"], ["kiwi-quince-1-aa.iso"]
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, api.attached, self.there(f)), (0, None, False), said)
        self.assertIn("quince: " + wipe.ISO_STAYS % "kiwi-quince-1-aa.iso", said)
        self.assertEqual(cli.fleet_state(f)[wipe.KEPT]["quince"]["isos"], ["kiwi-quince-1-aa.iso"])
        self.assertIn("Not deleted: its ISO", ui.job_ended("Erasing and removing quince…", True, said))

    def test_an_iso_is_named_where_nobody_can_ask_the_provider(self):
        f, api = self.rented()
        self.started_from(f)
        os.remove(f.resolve_path("secrets/netcup.token"))
        api.attached, api.stored = "kiwi-quince-1-aa.iso", ["kiwi-quince-1-aa.iso"]
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, api.stored), (0, ["kiwi-quince-1-aa.iso"]), said)
        self.assertIn(wipe.ISO_STAYS % "kiwi-quince-1-aa.iso", said)

    def test_only_an_install_that_broke_off_left_the_iso_of_a_disk_install(self):
        f, _api = self.rented()
        self.started_from(f, target="debian")
        self.assertEqual(wipe.isos(cli.fleet_state(f), f.hosts["quince"], {"id": 7}), [])
        self.started_from(f, target="debian", pending=True, replaces="kiwi-quince-0-99.iso")
        self.assertEqual(wipe.isos(cli.fleet_state(f), f.hosts["quince"], {"id": 7}), ["kiwi-quince-1-aa.iso", "kiwi-quince-0-99.iso"])
        self.assertEqual(wipe.isos(cli.fleet_state(f), f.hosts["quince"], {"id": 8}), [])

    def test_a_rented_servers_data_disk_that_keeps_its_keys_is_formatted_by_its_provider(self):
        f, api = self.rented()
        self.m.set(disks(refuse=["/dev/sdb1"]))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, api.formatted), (0, 1), said)
        self.assertIn("quince is erased and out of", said)
        self.assertNotIn("Still opens with its LUKS key", said)

    def test_a_rented_servers_data_disk_that_kept_its_keys_is_named_until_its_provider_formatted_it(self):
        """An outside review, 26 Dec 2026: its provider's part failed after the machine's own, and every surface said its disks were
        erased; removed then without erasing, the disk was not named at all."""
        for then in ("remove", "again"):
            with self.subTest(then):
                (f, api), self.up = self.rented(), True
                self.m.set(disks(refuse=["/dev/sdb1"]))
                api.fail_task = True
                rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                self.assertEqual(rc, 1, said)
                words = "Not erased: data disk /mnt/data (still opens with its LUKS key)"
                self.assertIn(words, said)
                self.assertNotIn("itself is erased", said)
                self.up = False
                with mock.patch.object(cli.unlock, "waiting_place", lambda h: None), mock.patch.object(cli.unlock, "boot_key_unknown", lambda h: None):
                    out = json.loads(self.cli("status", f.path, "quince", "--porcelain")[1])["hosts"][0]["problems"][0]
                self.assertIn(words, json.dumps(out))
                q = json.loads(self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")[1])
                self.assertEqual([d["disk"] for d in q["kept"]], ["/mnt/data"])
                self.assertNotIn(ui.ERASE_PART, [p.get("text") for p in ui.remove_place(q)["parts"]])
                if then == "remove":            # (given up: out of the network, its server at the provider as it is)
                    rc, said = self.cli("remove", f.path, "quince", "--yes")
                    self.assertEqual(rc, 0, said)
                    self.assertIn(words, said)
                    self.assertEqual([d["disk"] for d in cli.fleet_state(f)[wipe.KEPT]["quince"]["disks"]], ["/mnt/data"])
                else:                           # (its provider formats it now: nothing of it stays)
                    api.fail_task = False
                    rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                    self.assertEqual((rc, api.formatted), (0, 1), said)
                    self.assertIn("quince is erased and out of", said)
                    self.assertNotIn(wipe.KEPT, cli.fleet_state(f))

    def test_a_rented_server_whose_connection_never_opens_is_not_touched_at_its_provider(self):
        f, api = self.rented()
        for where in ("true", "erase"):
            self.m.unreached = where
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
            self.assertEqual(rc, 1, said)
            self.assertIn("Nothing was sent to it", said)
            self.assertNotIn("its provider formats them", said)
            self.assertEqual((api.state, len(api.snaps), api.formatted, self.rec(f)), ("RUNNING", 1, 0, {}))

    def test_on_a_rented_server_what_else_is_on_its_disks_is_in_the_mark(self):
        """A review, 25 Dec 2026: its provider formats every disk, so a partition in the clear made after the look goes too."""
        f = self.net()
        server = {"id": 7, "disks": [{"name": "sda", "size": 1024}], "snapshots": []}
        found = {"ram": False, "system": [{"uuid": SYS}], "data": [], "also": [], "other": [], "plain": [], "open": []}
        more = dict(found, plain=[{"dev": "/dev/sda5", "size": "1G", "at": ""}])
        mark = lambda f_, server: wipe.shown_as(f, f.hosts["quince"], {"tgt": "x", "found": f_, "server": server})      # noqa: E731
        self.assertNotEqual(mark(found, server), mark(more, server))
        self.assertNotEqual(mark(found, server), mark(dict(found, other=[{"dev": "/dev/sda6", "uuid": USB, "size": "1G", "at": ""}]), server))
        self.assertEqual(mark(found, None), mark(more, None))         # (at home such a disk stays as it is, and is named)

    def test_a_provider_that_fails_leaves_it_in_the_network_and_goes_on(self):
        f, api = self.rented()
        api.fail_task = True
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("its server at the provider is not", said)
        self.assertTrue(self.there(f))
        api.fail_task, self.up = False, False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual(api.formatted, 1)

    def refused(self, f, api, words):
        """The provider's server is not touched, and the reason is said."""
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1, said)
        self.assertIn(words, said)
        self.assertEqual((api.state, len(api.snaps), getattr(api, "formatted", 0)), ("RUNNING", 1, 0))
        self.assertTrue(self.there(f))

    def change(self, f, a, b):
        text = util.read_text(f.path)
        self.assertIn(a, text)
        util.write_text(f.path, text.replace(a, b, 1))

    def test_another_machine_on_the_same_server(self):
        f, api = self.rented()
        for more in ({"vps": {"provider": "netcup", "server": "v2202"}}, {"network": {"dhcp": False, "address": "203.0.113.9/24"}}):
            text = util.read_text(f.path)
            raw = yaml.safe_load(text)
            raw["hosts"]["a"].update(more)
            util.write_text(f.path, yaml.safe_dump(raw))
            self.refused(f, api, "is a's too")
            util.write_text(f.path, text)

    def test_without_the_servers_id_or_without_an_address_the_provider_is_not_asked(self):
        f, api = self.rented(server=None)
        self.refused(f, api, "vps.server")
        f, api = self.rented(server="crumble")          # its nickname: another server can have it by now
        self.refused(f, api, "nickname")
        f, api = self.rented()
        raw = yaml.safe_load(util.read_text(f.path))
        raw["hosts"]["quince"]["network"] = {"dhcp": True}
        util.write_text(f.path, yaml.safe_dump(raw))
        self.refused(f, api, "no public address")

    def test_a_name_is_resolved_and_compared(self):
        f, api = self.rented()
        self.change(f, "203.0.113.9/24", "192.168.2.9/24")
        for at, words in (([], "does not resolve"), (["203.0.113.77"], "does not have the address 203.0.113.77")):
            with mock.patch.object(wipe, "_written", lambda h, at=at: ["vpn.example.org"] if h.name == "quince" else []), \
                    mock.patch.object(wipe, "_resolved", lambda name, at=at: at):
                self.refused(f, api, words)

    def test_what_its_settings_say_of_its_address(self):
        h = mock.Mock(cfg={"network": {"address": "192.168.2.9/24"}}, admin={}, standby_of="", role_settings_raw={"vpn-server": {"wg_host": "vpn.example.org"}})
        self.assertIn("vpn.example.org", wipe._written(h))
        h.standby_of, h.standby_endpoint = "crumble", "203.0.113.8"             # (it carries its master's name)
        self.assertEqual([a for a in wipe._written(h) if a], ["192.168.2.9/24", "203.0.113.8"])

    def test_protection_ends_the_whole_erase_even_over_ssh(self):
        f, api = self.rented()
        slots = self.m.slots()
        for protected in ("7", "203.0.113.9"):
            with self.subTest(protected=protected), mock.patch.dict(os.environ, KIWI_NEVER=protected):
                self.assertIn("KIWI_NEVER", self.question(f)["can"])
                rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                self.assertEqual(rc, 1, said)
                self.assertIn("KIWI_NEVER", said)
                self.assertEqual((self.m.slots(), api.state, api.formatted), (slots, "RUNNING", 0))
                self.assertTrue(self.there(f))

    def test_a_moved_nickname_stops_both_ways_of_erasing(self):
        f, api = self.rented(server="west")
        self.started_from(f, ref="west")
        slots = self.m.slots()
        with mock.patch.object(netcup.Netcup, "find", return_value={"id": 8, "name": "west", "ipv4Addresses": [{"ip": "203.0.113.9"}]}):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1, said)
        self.assertIn("server 7", said)
        self.assertIn("server 8", said)
        self.assertEqual((self.m.slots(), api.state, api.formatted), (slots, "RUNNING", 0))

    def test_a_nickname_without_a_login_still_allows_ssh_erase(self):
        f, api = self.rented(server="west")
        os.remove(f.resolve_path("secrets/netcup.token"))
        with mock.patch.dict(os.environ, KIWI_NEVER="7"):
            self.assertIn("KIWI_NEVER", self.question(f)["can"])
        with mock.patch.dict(os.environ, KIWI_NEVER=""), mock.patch.object(netcup.Netcup, "find", side_effect=AssertionError):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual((self.m.slots()[SYS], api.state, api.formatted), (0, "RUNNING", 0))

    def test_an_answer_for_another_server_also_rules_out_erasing_over_ssh(self):
        f, api = self.rented()
        slots = self.m.slots()
        with mock.patch.object(netcup.Netcup, "api", return_value={"id": 8}):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1, said)
        self.assertIn("server 8 for 7", said)
        self.assertEqual((self.m.slots(), api.state, api.formatted), (slots, "RUNNING", 0))
        self.assertTrue(self.there(f))

    def test_the_server_is_checked_again_after_the_ssh_login(self):
        f, api = self.rented()
        original, slots = util.read_text(f.path), self.m.slots()
        for change in ("settings", "protection"):
            def reached(*a):
                if change == "settings":
                    self.change(f, "server: 7", "server: 8")
                else:
                    os.environ["KIWI_NEVER"] = "203.0.113.9"
            with self.subTest(change=change), mock.patch.dict(os.environ, KIWI_NEVER=""), mock.patch.object(wipe, "reached", reached):
                util.write_text(f.path, original)
                rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
                self.assertEqual(rc, 1, said)
                self.assertIn("KIWI_NEVER" if change == "protection" else "8", said)
                self.assertEqual((self.m.slots(), api.state, api.formatted), (slots, "RUNNING", 0))

    def test_a_server_protected_by_address_is_refused_before_formatting(self):
        f, api = self.rented()
        with mock.patch.dict(os.environ, {"KIWI_NEVER": "203.0.113.9"}):
            self.refused(f, api, "KIWI_NEVER")

    def test_a_server_that_is_not_surely_this_machine_is_never_touched(self):
        (f, api), self.up = self.rented(), False
        text = util.read_text(f.path)
        util.write_text(f.path, text.replace("203.0.113.9/24", "203.0.113.77/24"))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertEqual((api.state, len(api.snaps), getattr(api, "formatted", 0)), ("RUNNING", 1, 0))
        with mock.patch.dict(os.environ, {"KIWI_NEVER": "7"}):
            util.write_text(f.path, text)
            self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual((api.state, len(api.snaps)), ("RUNNING", 1))

    # ---- what an erase could do without saying it ----
    def question(self, f):
        rc, said = self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")
        self.assertEqual(rc, 0, said)
        return json.loads(said)

    # ---- a provider that has not done its part ----
    def half(self):
        f, api = self.rented()
        api.fail_task = True
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1, said)
        self.up = False
        return f, api

    def test_a_server_whose_provider_has_not_done_its_part_is_not_erased(self):
        f, api = self.half()
        q = self.question(f)
        self.assertEqual((q["erased"], q["can"], q["rented"]), (False, "", True))
        self.assertIn("Remove and erase", [p.get("title") for p in ui.remove_place(q)["parts"]])
        self.assertNotIn(ui.ERASE_DONE, [p.get("text") for p in ui.remove_place(q)["parts"]])
        self.assertEqual(self.first_problem(f), "Erase not finished")
        api.fail_task = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, api.formatted, self.there(f)), (0, 1, False), said)

    def test_remove_alone_keeps_the_password_while_the_providers_part_is_open(self):
        f, _api = self.half()
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertNotIn("quince is erased", said)
        self.assertIn(wipe.PART_STAYS, said)
        self.assertNotIn("Not deleted: its ISO", said)
        kept = f.resolve_path("secrets/luks/removed")
        self.assertTrue(os.path.isdir(kept) and any("quince.key" in n for _d, _s, names in os.walk(kept) for n in names))

    def test_remove_alone_after_a_half_erase_names_its_iso_and_keeps_its_console_passwords(self):
        """Its provider's part is not done, so nobody asked for its ISOs there; and it may have been installed anew since."""
        f, _api = self.half()
        self.started_from(f)
        console = [f.resolve_path("secrets/%s" % p) for p in ("admin.quince.password", "rescue/quince.password")]
        for p in console:
            write(p, "x")
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn(wipe.ISO_STAYS % "kiwi-quince-1-aa.iso", said)
        self.assertEqual(cli.fleet_state(f)[wipe.KEPT]["quince"]["isos"], ["kiwi-quince-1-aa.iso"])
        self.assertEqual([os.path.exists(p) for p in console], [True, True])

    def test_a_provider_that_is_away_then_is_said_and_nothing_counts_as_erased(self):
        f, _api = self.half()
        with mock.patch.object(wipe, "rented", side_effect=KiwiError("netcup does not answer")):
            q = self.question(f)
        self.assertFalse(q["erased"])
        self.assertIn("its server at the provider is not", q["can"])

    # ---- a header that does not read after the keys went ----
    def test_a_header_that_does_not_read_after_the_erase_is_not_nothing(self):
        f = self.net()
        self.m.set(dict(self.m.state, after="?"))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertNotIn("Nothing was erased", said)
        self.assertNotIn("works as before", said)
        self.assertIn("did not confirm", said)
        self.assertEqual(self.rec(f).get("step"), wipe.SENT)
        # again: its disk still does not read. The machine itself did nothing this time, and the earlier one stays on record
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.rec(f).get("step")), (1, wipe.SENT), said)
        self.assertNotIn("works as before", said)

    def test_a_disk_that_lost_only_some_of_its_keys_is_not_nothing(self):
        f = self.net()
        self.m.set(dict(self.m.state, after=[1]))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.rec(f).get("step")), (1, wipe.SENT), said)
        self.assertNotIn("works as before", said)
        # again, and nothing goes this time: what the first one took stays on record, and is said
        self.m.set(dict(self.m.state, refuse=["/dev/vda4"]))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.rec(f).get("step"), self.m.slots()[SYS]), (1, wipe.SENT, 1), said)
        self.assertIn("An earlier erase of it was not confirmed", said)
        self.assertNotIn("works as before", said)

    # ---- the last master in use ----
    def test_a_standby_is_no_other_master(self):
        d = self.base_defaults()
        master = {"role": "master", "mounts": ["LABEL=data /mnt/data"], "standby": {"fig": {"network": {"address": "203.0.113.8/24"}}}}
        f = self.fleet({"defaults": d, "hosts": {"a": {}, "quince": master}})
        self.m.whose = f.machine_mark(f.hosts["quince"])
        for args in (("--yes",), ("--erase", "quince", *self.LOSE)):
            rc, said = self.cli("remove", f.path, "quince", *args)
            self.assertEqual(rc, 1, said)
            self.assertIn("is the master", said)
            self.assertIn("fig", said)
        self.assertEqual((self.m.slots()[SYS], self.there(f)), (2, True))

    def test_a_standby_leaves_and_its_master_keeps_what_is_its_own(self):
        """It has its master's host name: the secrets kept under that are the master's."""
        master = {"role": "master", "disk": "/dev/vda", "standby": {"fig": {"network": {"address": "203.0.113.8/24"}, "disk": "/dev/vda"}}}
        for args in (("--yes",), ("--erase", "fig")):
            f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}, "quince": master}})
            host, mark = f.hosts["quince"], f.machine_mark(f.hosts["quince"])
            f.change_pins(lambda pins: pins.update({host.hostname + "/cloud/db": "the-masters"}))
            self.m.whose = f.machine_mark(f.hosts["fig"])
            self.m.set(dict(disks(), crypttab="", mounts={"/": "/dev/mapper/luks-root", "/boot": "/dev/vda3"}))
            rc, said = self.cli("remove", f.path, "fig", *args)
            self.assertEqual(rc, 0, said)
            self.assertEqual(self.m.slots()[SYS], 2 if args == ("--yes",) else 0)
            now = cli.config.Fleet.load(f.path)
            self.assertEqual(sorted(now.hosts), ["a", "quince"])
            self.assertEqual((now.pins().get(host.hostname + "/cloud/db"), now.machine_mark(now.hosts["quince"])), ("the-masters", mark))

    # ---- a record is of one machine, and of one server ----
    def test_a_record_of_another_server_at_the_provider_counts_for_nothing(self):
        """Cut off after the disks, before the provider: then its settings name another server, which nobody was shown."""
        f, api = self.rented()
        with mock.patch.object(wipe, "at_provider", side_effect=KiwiError("the provider is down")):
            self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual(self.rec(f)["step"], wipe.PART)
        self.up = False
        util.write_text(f.path, util.read_text(f.path).replace("server: 7", "server: 8"))
        f = cli.config.Fleet.load(f.path)
        self.assertEqual(self.rec(f), {})
        with mock.patch.object(wipe, "rented", lambda fleet, host, client: dict(client.server(7), id=7, nickname="another")):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, api.snaps != [], api.formatted), (1, True, 0), said)
        self.assertIn("content not known", said)                # its own yes, as for any server that nobody could look at
        # the same id in its settings, another server there: its record says which one it was
        state = cli.fleet_state(f)
        rec = dict(state["erase"]["quince"], vps="8")
        self.assertEqual(wipe.record({"erase": {"quince": rec}}, f.hosts["quince"], {"id": 9}), {})
        self.assertEqual(wipe.record({"erase": {"quince": rec}}, f.hosts["quince"], {"id": 7}), rec)

    def test_a_record_of_a_machine_that_had_the_name_before_counts_for_nothing(self):
        f = self.net()
        self.up = True
        with mock.patch.object(cli, "off_every_vpn", side_effect=SystemExit):
            self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(self.rec(f)["step"], wipe.ERASED)
        f.name_is_free("machine", f.hosts["quince"].hostname)   # it left; the next one has its name
        self.up = False
        self.assertEqual(self.rec(f), {})
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("the disk still unlocks with them", said)     # its LUKS password is set aside, not dropped

    def test_the_record_goes_when_the_name_is_given_again(self):
        f = self.net()
        cli.change_state(f, lambda state: state.update(erase={"fig": {"step": wipe.ERASED, "at": 1}, "quince": {"step": wipe.SENT, "at": 1}}))
        cli.setupmod.add_host(f.path, "fig", "node")
        self.assertEqual(list(cli.fleet_state(f)["erase"]), ["quince"])

    # ---- what the provider has of it is shown first, and nothing else goes there ----
    def test_what_goes_at_the_provider_is_shown_first(self):
        f, api = self.rented()
        api.disks = ["sda", "sdb"]
        for self.up in (True, False):           # one that is silent too
            q = json.loads(self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")[1])
            self.assertEqual(q["provider"], [{"what": "disk", "name": "sda", "size": "40 GB"}, {"what": "disk", "name": "sdb", "size": "40 GB"},
                                             {"what": "snapshot", "name": "before", "at": "2026-12-01"}])
            rows = ui.disk_rows(q)
            self.assertIn(("Server", "netcup:7"), rows)
            self.assertIn(("Disk sdb, 40 GB", "At its hosting provider: formatted"), rows)
            self.assertIn(("Server snapshot before", "At its hosting provider: deleted, of 2026-12-01"), rows)

    def test_a_disk_with_the_same_name_can_change(self):
        f = self.net()
        client = mock.Mock()
        client.state.return_value = "SHUTOFF"
        client.snapshots.return_value = [{"name": "before"}]
        disk = {"name": "disk1", "capacityInMiB": 1024, "id": 1, "uuid": "first"}
        for change in ({"capacityInMiB": 4096}, {"id": 2}, {"uuid": "second"}):
            with self.subTest(change=change):
                client.disks.side_effect = [[disk], [dict(disk, **change)]]
                shown = wipe.at_provider_now(client, {"id": 7})
                with self.assertRaises(KiwiError):
                    wipe.at_provider(f.hosts["quince"], client, shown)
                client.delete_snapshot.assert_not_called()
                client.format_disk.assert_not_called()

    def test_a_disk_changed_while_the_snapshots_go_is_not_formatted(self):
        """Deleting a snapshot and formatting a disk take minutes at the provider: each disk is looked at again right before it goes."""
        f = self.net(vps={"server": 7})
        one, two = ({"name": n, "capacityInMiB": 1024, "id": i, "uuid": n} for i, n in enumerate(("disk1", "disk2")))
        for before, gone in ((2, []), (3, ["disk1"])):
            with self.subTest(gone=gone):
                client = mock.Mock()
                client.find.return_value = {"id": 7}
                client.state.return_value, client.snapshots.return_value = "SHUTOFF", [{"name": "before"}]
                client.disks.side_effect = [[one, two]] * before + [[dict(one, id=8), dict(two, id=9)]]
                shown = wipe.at_provider_now(client, {"id": 7})
                with self.assertRaises(KiwiError) as e:
                    wipe.at_provider(f.hosts["quince"], client, shown)
                self.assertIn("another one now than was shown", str(e.exception))
                self.assertEqual([c.args[1] for c in client.format_disk.call_args_list], gone)
        # one more disk attached meanwhile, after the last look too: never said to be erased
        for before, gone in ((2, []), (3, ["disk1"]), (4, ["disk1", "disk2"])):
            with self.subTest(came_after=gone):
                client = mock.Mock()
                client.find.return_value = {"id": 7}
                client.state.return_value, client.snapshots.return_value = "SHUTOFF", [{"name": "before"}]
                client.disks.side_effect = [[one, two]] * before + [[one, two, dict(one, name="disk3", id=5)]]
                shown = wipe.at_provider_now(client, {"id": 7})
                with self.assertRaisesRegex(KiwiError, r"was not shown \(disk3\)"):
                    wipe.at_provider(f.hosts["quince"], client, shown)
                self.assertEqual([c.args[1] for c in client.format_disk.call_args_list], gone)

    def test_a_disk_or_a_snapshot_that_came_since_keeps_all_of_it(self):
        for more in ("disk", "snapshot"):
            f, api = self.rented()

            def comes(api=api, more=more):
                if more == "disk":
                    api.disks.append("sdb")
                else:
                    api.snaps.append({"name": "mine", "creationTime": "2026-12-20"})
            # between the question and the command
            self.up = False
            q = json.loads(self.cli("remove", f.path, "quince", "--erase", "--dry-run", "--porcelain")[1])
            comes()
            snaps = list(api.snaps)
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--seen", q["seen"], "--lose", "disk-mnt-data,server")
            self.assertEqual((rc, api.snaps, api.formatted), (1, snaps, 0), said)
            self.assertIn("not as it was shown", said)
            # and while the server powers off
            f, api = self.rented()
            real = api.disks, api.snaps
            with mock.patch.object(netcup.Netcup, "power", lambda c, sid, on, api=api: (setattr(api, "state", "SHUTOFF"), comes(api))):
                rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--lose", "disk-mnt-data,server")
            self.assertEqual((rc, len(api.snaps), api.formatted), (1, 1 if more == "disk" else 2, 0), said)
            self.assertIn("other disks or server snapshots at the provider than were shown", said)
            self.assertTrue(real)
            self.m.set(disks())

    def test_no_snapshot_goes_where_the_provider_names_no_disk(self):
        f, api = self.rented()
        api.disks, self.up = [], False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--lose", "disk-mnt-data,server")
        self.assertEqual((rc, len(api.snaps)), (1, 1), said)
        self.assertIn("names no disk", said)

    # ---- a disk without an answer ----
    def test_a_disk_that_has_no_answer_is_not_erased(self):
        """The script ended well and says nothing of one of the disks it was given."""
        f, run = self.net(), self.m.run

        def cut(tgt, script, *a, **k):
            out = run(tgt, script, *a, **k)
            return b"\n".join(x for x in out.split(b"\n") if x != b"gone " + DATA.encode()) if script == wipe.ERASE else out
        with mock.patch.object(remote, "run", cut):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.rec(f)["step"], self.there(f)), (1, wipe.SENT, True), said)
        self.assertIn("did not say whether the LUKS keys of /dev/sdb1 are gone", said)

    # ---- another machine than the one that was shown ----
    def test_another_machine_than_the_one_that_was_shown_is_not_erased(self):
        f = self.net()
        seen = self.question(f)["seen"]
        s = self.m.state
        s["luks"]["/dev/vda4"]["uuid"] = "99999999-dddd"            # installed anew since, under the same name
        self.m.set(s)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--seen", seen, *self.LOSE)
        self.assertEqual(rc, 1, said)
        self.assertIn("Nothing was erased", said)
        self.assertEqual(self.m.slots()["99999999-dddd"], 2)
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--seen", self.question(f)["seen"], *self.LOSE)
        self.assertEqual((rc, self.m.slots()["99999999-dddd"]), (0, 0), said)

    def test_one_that_changes_between_its_question_and_the_erase_is_not_erased(self):
        f = self.net()
        look, n = wipe.look, []

        def later(*a, **k):
            n.append(1)
            if len(n) == 2:
                s = self.m.state
                s["luks"]["/dev/vda4"]["uuid"] = "99999999-dddd"
                self.m.set(s)
            return look(*a, **k)
        with mock.patch.object(wipe, "look", later):
            rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual((rc, self.m.slots()["99999999-dddd"]), (1, 2), said)

    def test_a_silent_server_that_answers_by_now_is_asked_again(self):
        f, api = self.rented()
        self.up = False
        seen = self.question(f)["seen"]
        self.up = True
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", "--seen", seen, *self.LOSE)
        self.assertEqual((rc, self.m.slots()[SYS], len(api.snaps)), (1, 2, 1), said)

    def test_the_page_and_the_app_send_what_they_showed(self):
        q = self.question(self.net())
        form = next(p for p in ui.remove_place(q)["parts"] if p.get("key") == "erase")
        self.assertEqual((form["do"], form["submit"]["do"]), ("remove-erase:quince:" + q["seen"],) * 2)


class TestOnlyHere(Base):
    HOUR = 3600

    def setUp(self):
        super().setUp()
        p = mock.patch.object(backup, "_check_recipients", lambda blob: None)       # (made-up keys)
        p.start()
        self.addCleanup(p.stop)

    def lost(self, h, others=(), state=None, **seen):
        """What is only on `h`, by what the places said a moment ago."""
        hosts = {x.name: x for x in (h,) + tuple(others)}
        fleet = mock.Mock(path="/n/fleet.yaml", hosts=hosts)
        said = dict({"tgt": "core@x", "found": None, "why": "", "snaps": {}, "offsite": set(), "stores": {}, "copies": {}, "server": None, "why_not": "",
                     "theirs": {}, "moved": False}, **seen)
        with mock.patch.object(wipe.recovery, "_resolved", return_value=hosts), \
                mock.patch.object(wipe.recovery, "keeps_data", lambda mod: mod in ("cloud", "photos")):
            ms = mock.Mock()
            ms.get = lambda m: m
            return {x["what"]: x["why"] for x in wipe.only_here(fleet, {}, ms, h.name, said, state=state or {})}

    @staticmethod
    def host(name, modules, servers=(), **settings):
        h = mock.Mock(modules=list(modules), hostname=name + ".home", standby_of="", cfg={}, role_settings_raw={},
                      module_settings=dict({"backup": {"servers": ["https://backup.%s.home" % s for s in servers]}}, **settings))
        h.name = name
        return h

    def test_an_app_without_a_backup_is_named(self):
        self.assertEqual(self.lost(self.host("quince", ["cloud", "photos"])), {"cloud": "Not backed up", "photos": "Not backed up"})

    def test_a_copy_counts_only_when_its_place_says_so_now(self):
        h, s = self.host("quince", ["cloud", "photos", "backup"], ["store"]), self.host("store", ["backup-server"])
        has = {"stores": {"store": {"quince.home": self.HOUR}}, "snaps": {("store", "cloud"): self.HOUR, ("store", "photos"): self.HOUR}}
        self.assertEqual(self.lost(h, [s], **has), {})
        for more, why in (({"stores": {"store": None}}, "store does not answer"), ({"stores": {"store": {}}}, "store has no copy"),
                          ({"stores": {"store": {"quince.home": None}}}, "store has no copy"),
                          ({"stores": {"store": {"quince.home": 9 * 86400}}}, "store: its last copy is 9 days old"),
                          ({"snaps": None}, "Which apps store has is not known")):
            self.assertEqual(self.lost(h, [s], **dict(has, **more)), {"cloud": why, "photos": why})
        self.assertEqual(self.lost(h, [s], **dict(has, snaps={("store", "cloud"): self.HOUR})), {"photos": "store has no copy"})

    def test_a_silent_machine_is_judged_by_its_backup_server(self):
        h, s = self.host("quince", ["cloud", "backup"], ["store"]), self.host("store", ["backup-server"])
        self.assertEqual(self.lost(h, [s], tgt=None, snaps=None, stores={"store": {"quince.home": self.HOUR}}),
                         {"cloud": "Which apps store has is not known"})
        self.assertEqual(self.lost(h, [s], tgt=None, snaps=None, stores={"store": None}), {"cloud": "store does not answer"})

    def test_one_place_that_has_it_is_enough(self):
        h = self.host("quince", ["cloud", "backup"], ["store", "fig"])
        self.assertEqual(self.lost(h, [self.host("store", ["backup-server"]), self.host("fig", ["backup-server"])],
                                   stores={"store": None, "fig": {"quince.home": 60}}, snaps={("fig", "cloud"): 60}), {})

    def test_a_backup_server_outside_the_network(self):
        h = self.host("quince", ["cloud", "backup"], ["elsewhere"])
        at = "elsewhere.home"
        self.assertEqual(self.lost(h, snaps={(at, "cloud"): 60}), {})              # (the machine lists it from there, now)
        self.assertEqual(self.lost(h, snaps={}), {"cloud": "elsewhere.home has no copy"})
        self.assertEqual(self.lost(h, tgt=None, snaps=None), {"cloud": "elsewhere.home is outside the network: not asked"})

    def test_a_data_disk_is_named_whatever_its_apps_back_up(self):
        h = self.host("quince", [])
        h.cfg = {"mounts": ["LABEL=data /mnt/data"]}
        self.assertEqual(list(self.lost(h)), ["disk-mnt-data"])

    def test_a_backup_only_on_itself_does_not_count(self):
        h = self.host("quince", ["cloud", "backup", "backup-server"], ["quince"])
        self.assertEqual(self.lost(h, snaps={("quince", "cloud"): 60}), {"cloud": "Its backups are only on quince itself"})

    def test_the_backups_of_others_that_no_other_place_has_now(self):
        h, fig = self.host("store", ["backup-server"]), self.host("fig", ["backup-server"])
        one, two = self.host("lime", ["cloud", "backup"], ["store"]), self.host("plum", ["cloud", "backup"], ["store", "fig"])
        fresh, theirs = {"lime.home": 60, "plum.home": 60}, {"plum": {("fig", "cloud"): 60}}
        self.assertEqual(self.lost(h, [fig, one, two], stores={"fig": fresh}, theirs=theirs), {"backups-of-lime": "Kept only here"})
        for has, why in ((None, "fig does not answer"), ({}, "fig has no copy"), ({"plum.home": 9 * 86400}, "fig: its last copy is 9 days old")):
            self.assertEqual(self.lost(h, [fig, one, two], stores={"fig": has}, theirs=theirs), {"backups-of-lime": "Kept only here", "backups-of-plum": why})
        self.assertEqual(self.lost(h, [fig, one, two], stores={"fig": fresh}, theirs=theirs, offsite={"lime.home"}),
                         {"backups-of-lime": "Its offsite copy has them too"})

    def test_a_fresh_copy_of_one_app_is_none_of_another(self):
        """The age of a client's repository is that of its newest snapshot, whichever app's it is."""
        h, fig = self.host("store", ["backup-server"]), self.host("fig", ["backup-server"])
        two = self.host("plum", ["cloud", "photos", "backup"], ["store", "fig"])
        has = {"stores": {"fig": {"plum.home": 60}}}
        for theirs, why in (({("fig", "cloud"): 60}, "photos: fig has no copy"), (None, "Which apps fig has is not known"),
                            ({("fig", "cloud"): 60, ("fig", "photos"): None}, "photos: fig has only a part of it"),
                            ({("fig", "cloud"): 60, ("fig", "photos"): 9 * 86400}, "photos: fig: its last copy is 9 days old")):
            self.assertEqual(self.lost(h, [fig, two], theirs={"plum": theirs}, **has), {"backups-of-plum": why})
        self.assertEqual(self.lost(h, [fig, two], theirs={"plum": {("fig", "cloud"): 60, ("fig", "photos"): 60}}, **has), {})
        q = self.host("quince", ["cloud", "backup"], ["fig"])
        self.assertEqual(self.lost(q, [fig], stores={"fig": {"quince.home": 60}}, snaps={("fig", "cloud"): None}), {"cloud": "fig has only a part of it"})

    def test_what_a_backup_server_kept_before_it_moved_is_named(self):
        h, fig = self.host("quince", []), self.host("fig", ["backup-server"])
        state = {"moved": {"backup-server": {"1000": {"from": "quince", "to": "fig"}}}}
        self.assertEqual(self.lost(h, [fig], state=state, moved=True), {"backups-before-move": "From before backup-server moved to fig"})
        self.assertIn("not known", self.lost(h, [fig], state=state, moved=None)["backups-before-move"])
        self.assertEqual(self.lost(h, [fig], state=state, moved=False), {})                 # (its old data was removed since)
        self.assertEqual(self.lost(fig, [h], state=state), {})
        self.assertEqual(ui.lost_label("backups-before-move"), "Old backups")

    def test_a_server_that_nobody_looked_at_is_named(self):
        h, server = self.host("quince", []), {"id": 7, "name": "v2202"}
        self.assertEqual(self.lost(h, tgt=None, server=server), {"server": "Does not answer, content not known"})
        self.assertIn("no mark of this network", self.lost(h, server=server)["server"])
        found = {"ram": False, "also": []}
        self.assertEqual(self.lost(h, server=server, found=found), {})
        self.assertEqual(self.lost(h, tgt=None, server=server, state={"erase": {"quince": {
            "step": wipe.PART, "at": 1, "mark": h.fleet.machine_mark(h), "vps": "", "server": "7"}}}), {})      # (it was looked at)
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": d}):
            write(os.path.join(d, "quince.txt"), "x")
            os.utime(os.path.join(d, "quince.txt"), (time.time() - 3 * 86400,) * 2)
            self.assertIn("Last report 3 days ago", self.lost(h, tgt=None, server=server)["server"])
        self.assertEqual(ui.lost_label("server", {"host": "quince", "server": "v2202"}), "quince (v2202)")

    def test_another_volume_on_the_systems_disk_is_named(self):
        self.assertEqual(self.lost(self.host("quince", []), found={"ram": False, "also": ["/srv/films"]}),
                         {"disk-srv-films": "/srv/films goes with the system's LUKS disk"})

    def test_the_network_backup_that_is_only_there(self):
        h, fig = self.host("quince", []), self.host("fig", [])
        for copies, lost in (({"fig": ""}, False), ({"fig": "fig has none"}, True), ({"fig": None}, True), ({}, True)):
            got = self.lost(h, [fig], state={"copy": {"hosts": {"quince": 1, "fig": 1}}}, copies=copies)
            self.assertEqual("network-backup" in got, lost, copies)
        self.assertEqual(self.lost(h, [fig], state={"copy": {"hosts": {"fig": 1}}}), {})
        with tempfile.TemporaryDirectory() as d:
            state = {"copy": {"hosts": {"quince": 1}, "local": {"time": 1, "dir": d}}}
            self.assertIn("network-backup", self.lost(h, [fig], state=state))           # a folder that has none any more
            write(os.path.join(d, "fleet-other-20261224T010203Z.tar"), "x")
            self.assertIn("network-backup", self.lost(h, [fig], state=state))
            name = os.path.join(d, "fleet-fleet-%sT010203Z.tar")
            for days, data, why in ((0, b"x", "damaged"), (0, self.archive(0)[:-3000], "damaged"), (40, self.archive(40), "40 days old")):
                for old in os.listdir(d):
                    os.remove(os.path.join(d, old))
                with open(name % "20261224", "wb") as fh:
                    fh.write(data)
                self.assertIn(why, self.lost(h, [fig], state=state)["network-backup"])
            with open(name % "20261223", "wb") as fh:           # (the one before it is whole)
                fh.write(self.archive(1))
            with open(name % "20261224", "wb") as fh:
                fh.write(b"x")
            self.assertEqual(self.lost(h, [fig], state=state), {})
            self.assertIn("fig: its newest one is damaged", self.lost(h, [fig], state={"copy": {"hosts": {"quince": 1}}},
                                                                      copies={"fig": "fig: its newest one is damaged"})["network-backup"])

    @staticmethod
    def archive(days):
        """A network backup, that many days old: whole, as far as its list says."""
        keys = b"# store: 0123456789abcdef\nage1" + b"q" * 58 + b"\n"
        with mock.patch.object(backup, "_check_recipients", lambda blob: None):
            return backup.pack("fleet.yaml", {"secrets.age": os.urandom(4000), "secrets.recipients": keys, "fleet.yaml.age": b"y"},
                               when=time.time() - days * 86400)


class TestAsked(Base):
    """What the places are asked, with the script that asks run for real in a made-up store."""

    def test_a_store_says_what_it_holds(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        store, now = os.path.join(d, "store"), time.time()
        for name, ages in (("quince.home", (90000, 600)), ("fig.home", ())):
            write(os.path.join(store, name, "config"), "x")
            os.makedirs(os.path.join(store, name, "snapshots"), exist_ok=True)
            for i, age in enumerate(ages):
                p = os.path.join(store, name, "snapshots", "s%d" % i)
                write(p, "x")
                os.utime(p, (now - age, now - age))
        os.makedirs(os.path.join(store, "half"))                # (a folder without a repository in it)
        write(os.path.join(d, "bin", "podman"), "#!/bin/sh\necho %s\n" % store)
        os.chmod(os.path.join(d, "bin", "podman"), 0o755)

        def run(_tgt, script, *_a, **_k):
            return subprocess.run(["sh", "-c", script.replace("/etc/kiwi-server/stack.env", d + "/none")], capture_output=True,
                                  env={"PATH": os.path.join(d, "bin") + ":" + os.environ["PATH"]}).stdout
        got = self.ask(run)["stores"]["store"]
        self.assertEqual(set(got), {"quince.home", "fig.home"})
        self.assertIsNone(got["fig.home"])
        self.assertLess(abs(got["quince.home"] - 600), 60)

    def ask(self, run, answering=lambda h: "core@" + h.name):
        hosts = {"quince": TestOnlyHere.host("quince", ["cloud", "backup"], ["store"]), "store": TestOnlyHere.host("store", ["backup-server"])}
        for h in hosts.values():
            h.provider.return_value = ""
        fleet = mock.Mock(path="/n/fleet.yaml", hosts=hosts)
        fleet.machine_mark.return_value = MARK
        fleet.resolve_path = lambda rel: "/n/" + rel
        with mock.patch.object(wipe.recovery, "_resolved", return_value=hosts), mock.patch.object(remote, "run", run), \
                mock.patch.object(remote, "answering", answering):
            return wipe.ask(fleet, {}, mock.Mock(), "quince", state={"copy": {"hosts": {"store": 1}}})

    def test_the_machine_lists_its_apps_copies_from_there(self):
        def ago(s):
            return time.strftime("%Y-%m-%dT%H:%M:%S.123456789+00:00", time.gmtime(time.time() - s))
        snaps = [{"time": ago(600), "tags": ["cloud", "frozen"], "short_id": "a"}, {"time": ago(90000), "tags": ["cloud", "bulk"], "short_id": "b"},
                 {"time": ago(200000), "tags": ["cloud", "frozen"], "short_id": "c"}]

        def run(_tgt, script, *_a, **_k):
            return ("backup.store.home\t%s\n" % json.dumps(snaps)).encode() if "snapshots --json" in script else b""
        got = self.ask(run)
        self.assertLess(abs(got["snaps"]["store", "cloud"] - 90000), 60)        # (its files are older than its database: the older one counts)
        self.assertEqual((got["stores"], got["copies"]), ({"store": None}, {"store": None}))        # an answer without its end is none

    def test_a_silent_one_and_one_that_fails_hold_nothing(self):
        def run(*_a, **_k):
            raise KiwiError("no way there")
        got = self.ask(run)
        self.assertEqual((got["stores"], got["snaps"], got["copies"], got["found"]), ({"store": None}, None, {"store": None}, None))
        self.assertIn("no way there", got["why"])
        got = self.ask(run, answering=lambda h: None)
        self.assertEqual((got["tgt"], got["stores"]), (None, {"store": None}))

    def test_with_its_backup_server_silent_its_list_of_copies_is_not_asked(self):
        """The lab, 25 Dec 2026: restic on the machine tries a silent backup server for many minutes. A look at the network took 200 s for
        that, and the listing stayed behind on the machine. Nothing is known then: its apps count as having no copy there."""
        asked = []

        def run(_tgt, script, *_a, **k):
            asked.append((script, k.get("timeout")))
            return b"asked\n"
        got = self.ask(run, answering=lambda h: None if h.name == "store" else "core@" + h.name)
        self.assertIsNone(got["snaps"])
        self.assertFalse([x for x, _t in asked if "kiwi-stack snapshots" in x])
        asked.clear()
        self.ask(run)
        self.assertEqual([t for x, t in asked if "kiwi-stack snapshots" in x], [180])
        self.assertTrue([x for x, _t in asked if x.startswith("timeout 170 kiwi-stack snapshots")])     # (it ends itself before it is cut off)
        for nowhere, times in ((True, 0), (False, 1)):          # a server outside the network: a name that leads nowhere from here is not asked
            asked.clear()
            with mock.patch.object(wipe, "_places", lambda f, x: ["backup.gone.home"] if x.name == "quince" else []), \
                    mock.patch.object(remote, "leads_nowhere", lambda a: nowhere):
                self.ask(run)
            self.assertEqual(len([x for x, _t in asked if "kiwi-stack snapshots" in x]), times)


class TestThePlace(unittest.TestCase):
    Q = {"host": "quince", "can": "", "lost": [{"what": "cloud", "why": "No backup"}, {"what": "backups-of-fig", "why": "Kept only here"}],
         "rented": False, "answers": True, "apps": ["cloud"], "opens": "by itself", "instead": [], "stays": [], "unsure": False, "erased": False, "seen": "0123456789abcdef",
         "disks": [{"dev": "/dev/vda4", "at": "/", "size": "", "fate": "goes", "what": "system"},
                   {"dev": "/dev/sdc1", "at": "", "size": "931.5G", "fate": "stays", "what": "other"}],
         "others": [{"who": "papaya", "what": "Its disk needs its LUKS password at boot"}]}

    def part(self, key, **more):
        return next((p for p in ui.remove_place(dict(self.Q, **more))["parts"] if p.get("key") == key), None)

    def test_two_choices_and_the_second_wants_every_loss_ticked_and_the_name(self):
        self.assertEqual(self.part("remove")["fields"], [])
        fields = self.part("erase")["fields"]
        self.assertEqual([(f["name"], f["label"]) for f in fields],
                         [("lose:cloud", "Lose cloud"), ("lose:backups-of-fig", "Lose Backups of fig"), ("typed", "Type quince")])
        self.assertEqual([bool(f.get("value")) for f in fields], [False, False, False])         # nothing is ticked beforehand
        self.assertIn("LUKS keys", self.part("erase")["info"])
        self.assertIn("hosting provider", self.part("erase", rented=True)["info"])

    def test_the_button_waits_for_every_tick_and_the_exact_name(self):
        """In the browser by the fields' own `required` and `pattern`, in Kiwi Server by `complete` (its drill: erase-app-shots.py)."""
        form = self.part("erase")
        self.assertTrue(form["complete"])
        self.assertEqual([f.get("required") for f in form["fields"]], [True, True, True])
        from kiwiserver import uihtml
        ctx = mock.Mock(tok="")
        ctx.act = lambda *a, **k: {"post": "/hosts/quince/remove"}
        with mock.patch.object(uihtml, "asks", lambda *a, **k: ""):
            drawn, plain = uihtml.form(form, ctx), uihtml.form(self.part("remove"), ctx)
        for name in ("lose:cloud", "lose:backups-of-fig"):
            self.assertRegex(drawn, '<input class="adw-sw" type="checkbox"[^>]* name="%s"[^>]* required' % name)
        self.assertRegex(drawn, 'name="typed"[^>]* pattern="quince"[^>]* required')
        self.assertNotIn("boxed-list", plain)                   # (Remove has nothing to fill in: no empty list)

    def test_where_it_cannot_be_erased_only_remove_is_there_with_the_reason(self):
        self.assertIsNone(self.part("erase", can="quince is the control node: it is not erased this way"))
        said = [p["text"] for p in ui.remove_place(dict(self.Q, can="quince is the control node"))["parts"] if p["kind"] == "note"]
        self.assertIn("control node", said[0])

    def test_the_disks_and_who_counts_on_it_stand_before_the_name(self):
        parts = ui.remove_place(self.Q)["parts"]
        where = [p.get("title") for p in parts]
        self.assertLess(where.index("Disks"), where.index("Remove and erase"))
        self.assertLess(where.index("Counts on it"), where.index("Remove and erase"))
        disks_ = next(p for p in parts if p.get("title") == "Disks")
        self.assertEqual([(r["title"], r["sub"]) for r in disks_["rows"]], [
            ("/dev/vda4", "System: its LUKS keys go, nothing opens it"), ("/dev/sdc1, 931.5G", "LUKS, not set up by Kiwi: stays as it is")])

    def test_a_silent_machine_is_said_with_what_stays(self):
        parts = ui.remove_place(dict(self.Q, answers=False, disks=[], can="quince does not answer", instead=["Power it on."]))["parts"]
        self.assertIn("Cannot be erased: quince does not answer. Power it on.", " ".join(p["text"] for p in parts if p["kind"] == "note"))
        disk = next(p for p in parts if p.get("title") == "On its disk")
        self.assertEqual([r["title"] for r in disk["rows"]], ["Data", "Secrets", "Encryption"])
        self.assertIsNone(next((p for p in parts if p.get("key") == "erase"), None))

    def test_while_it_is_asked_and_when_it_is_erased_there_is_remove_alone(self):
        for q, words in (({"host": "quince", "asking": True}, ui.ERASE_ASKING), (dict(self.Q, erased=True, answers=False), ui.ERASE_DONE)):
            parts = ui.remove_place(q)["parts"]
            self.assertEqual([p["key"] for p in parts if p["kind"] == "form"], ["remove"])
            self.assertIn(words, [p.get("text") for p in parts])

    def test_the_texts_are_short(self):
        for t in (ui.REMOVE_INFO, ui.ERASE_INFO, ui.ERASE_RENTED_INFO, ui.ERASE_ASKING, ui.ERASE_DONE, ui.ERASE_LOST):
            self.assertLessEqual(len(t), 140, t)


@unittest.skipUnless(have("age") and _have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(WebBase):
    def test_remove_is_a_place_and_an_erase_wants_the_typed_name(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        answered, asked = threading.Event(), []

        def question(name):
            asked.append(name)
            answered.wait(20)
            return dict(TestThePlace.Q)
        info = {"hosts": [{"name": "quince", "hostname": "quince.home", "role": "bare", "modules": [], "phase": "applied", "applied": 1}]}
        with mock.patch.dict(os.environ, {"KIWI_UI": "shared"}), mock.patch.object(self.c, "fleet_info", lambda *a, **k: info), \
                mock.patch.object(self.c, "erase_question", question):
            status, body = self.ask("/hosts/quince/remove")         # at once, while the machines are asked
            self.assertEqual(status, 200, body[:200])
            self.assertIn(ui.ERASE_ASKING, body)
            self.assertNotIn("Type quince", body)
            answered.set()
            for _i in range(200):
                if self.c._erase_asks["quince"].get("at"):
                    break
                time.sleep(0.05)
            status, body = self.ask("/hosts/quince/remove")
            self.assertEqual(asked, ["quince"])                     # (once)
            for words in ("Remove and erase", "Type quince", 'name="typed"', 'name="lose:cloud"', 'action="/hosts/quince/remove"'):
                self.assertIn(words, body)
            form = {"csrf": re.search(r'name="csrf" value="([^"]+)"', body).group(1), "lose:cloud": "1"}
            self.assertFalse(self.ask("/hosts/quince/remove", dict(form, typed="quince"))[1].startswith("/jobs/"))       # not what was shown
            self.assertIn('name="seen" value="0123456789abcdef"', body)
            form["seen"] = "0123456789abcdef"
            for typed in ("", "quinc"):
                status, where = self.ask("/hosts/quince/remove", dict(form, typed=typed))
                self.assertFalse(where.startswith("/jobs/"), where)
            self.assertEqual([j for j in self.c.jobs() if j["action"] == "remove-erase"], [])
            self.assertFalse(self.ask("/hosts/quince/remove", {"typed": "quince"})[1].startswith("/jobs/"))    # no form of this page's
            self.assertEqual([j for j in self.c.jobs() if j["action"] == "remove-erase"], [])
            status, where = self.ask("/hosts/quince/remove", dict(form, typed="quince"))
            self.assertTrue(where.startswith("/jobs/"), where)
        job = where.split("/")[-1]
        for _i in range(200):
            if self.c.job(job)["state"] not in ("waiting", "running"):
                break
            time.sleep(0.05)
        self.assertIn("--erase quince --seen 0123456789abcdef --lose cloud", str(self.c.log(job)))


    def test_the_api_gives_it_to_who_is_logged_in(self):
        with mock.patch.object(self.c, "erase_question", lambda name: dict(TestThePlace.Q)):
            self.assertEqual(self.ask("/api/hosts/quince/erase")[0], 401)
            self.ask("/login", {"password": self.PW})
            status, body = self.ask("/api/hosts/quince/erase")
        self.assertEqual((status, json.loads(body)["disks"]), (200, TestThePlace.Q["disks"]))


class TestTheJobsEnd(WebBase):
    def test_a_data_disk_that_was_not_erased_is_named_where_the_job_is_read(self):
        """An outside review, 26 Dec 2026: the control node's job of it ended "Done.", Activity said "Erased and removed", the app "done"."""
        kept = [{"disk": "/mnt/data", "why": "still opens with its LUKS key"}]
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        cli.change_state(self.f, lambda s: s.__setitem__(wipe.KEPT, {"quince": {"at": 1, "disks": kept}}))
        jid = self.c.start("remove-erase", ["quince"], user="test", at="quince", module="seen-0123456789abcdef")
        for _i in range(200):
            if self.c.job(jid)["state"] not in ("waiting", "running"):
                break
            time.sleep(0.05)
        self.assertEqual((self.c.job(jid)["state"], self.c.job(jid).get("kept")), ("ok", kept))
        body = self.ask("/jobs/" + jid)[1]
        self.assertIn("quince is out of the network. Not erased: data disk /mnt/data (still opens with its LUKS key)", body)
        self.assertNotIn(">Done.<", body)
        entry = next(e for e in self.c.audit_tail(20) if e.get("what") == "remove-erase" and e.get("result"))
        from kiwiserver import timeline
        line = timeline._logged(entry)
        self.assertEqual(line["what"], "Removed · Disk not erased")
        self.assertIn("/mnt/data", line["detail"])
        said = ":: quince is out of fleet.yaml. Not erased: data disk /mnt/data (still opens with its LUKS key)\n"
        self.assertEqual(ui.job_ended("Erasing and removing quince…", True, said),
                         "Erasing and removing quince: Not erased: data disk /mnt/data (still opens with its LUKS key)")
        self.assertEqual(ui.job_ended("Erasing and removing quince…", True, ":: quince is erased and out of fleet.yaml\n"),
                         "Erasing and removing quince: done")

    def test_what_is_left_beside_the_disks_is_named_where_the_job_is_read(self):
        """Backlog 646: the job page said "Done." while its ISO stayed at the provider."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.left_is_named({"isos": ["kiwi-quince-1-aa.iso"]}, "Not deleted: its ISO kiwi-quince-1-aa.iso at its hosting provider. Delete it there.")
        self.left_is_named({"copy": "stays"}, wipe.COPY_STAYS)
        self.left_is_named({"copy": "unknown"}, wipe.COPY_UNKNOWN)

    def left_is_named(self, left, words):
        cli.change_state(self.f, lambda s: s.__setitem__(wipe.KEPT, {"quince": dict({"at": 1, "disks": []}, **left)}))
        jid = self.c.start("remove-erase", ["quince"], user="test", at="quince", module="seen-0123456789abcdef")
        for _i in range(200):
            if self.c.job(jid)["state"] not in ("waiting", "running"):
                break
            time.sleep(0.05)
        self.assertEqual(self.c.job(jid)["state"], "ok")
        body = html.unescape(self.ask("/jobs/" + jid)[1])
        self.assertIn("quince is erased and out of the network. " + words, body)
        self.assertNotIn(">Done.<", body)
        from kiwiserver import timeline
        entry = next(e for e in self.c.audit_tail(20) if e.get("what") == "remove-erase" and e.get("result"))
        self.assertIn(words, timeline._logged(entry)["info"])


class TestTheJob(unittest.TestCase):
    def argv(self, **k):
        c = mock.Mock(kiwi=["kiwi-server"], fleet_path="/n/fleet.yaml")
        return control.Control.argv(c, "remove-erase", k.get("hosts", ["quince"]), k.get("at", ""), k.get("module", ""), False)

    def test_the_name_is_typed_there_too(self):
        seen = "seen-0123456789abcdef"
        self.assertEqual(self.argv(at="quince", module="cloud,photos," + seen),
                         ["kiwi-server", "remove", "/n/fleet.yaml", "quince", "--erase", "quince", "--seen", seen[5:], "--lose", "cloud,photos"])
        self.assertNotIn("--lose", self.argv(at="quince", module=seen))
        for bad in ({}, {"at": "quinc", "module": seen}, {"at": "quince", "module": "--yes," + seen}, {"at": "quince", "module": "cloud"},
                    {"at": "quince", "module": "seen-"}):       # (the last two: nobody was shown anything)
            with self.assertRaises(KiwiError):
                self.argv(**bad)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}), self.assertRaises(KiwiError):
            self.argv(at="quince")

    def test_retry_never_erases(self):
        self.assertNotIn("remove-erase", control.AGAIN)


if __name__ == "__main__":
    unittest.main()
