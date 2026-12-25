"""Remove and erase a machine (wipe.py, `remove --erase`): the scripts run for real with `sh` against stand-ins of
cryptsetup, lsblk, findmnt and blkid, which keep what a disk holds in a file; the command against a machine and a hosting
provider that are both made up. No disk is ever touched."""
import contextlib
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
import unittest
from unittest import mock

import yaml  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, control, controlsync, masking, remote, ui, util, wipe  # noqa: E402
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
        if s.get("hangup"):
            os.kill(os.getppid(), 1)
        if a[-1] in s.get("refuse", []):
            sys.exit(5)
        x["slots"] = s.get("after", [])
        json.dump(s, open(path, "w"))
elif me == "readlink":
    print(real(a[-1]))
elif me == "lsblk":
    if "SIZE" in a:
        print("  20G")
    else:
        for d in under(a[-1]):
            kind = "crypt" if d.startswith("/dev/mapper/luks") else "part"
            print({"NAME": d, "TYPE": kind, "NAME,TYPE": d + " " + kind}[a[a.index("-o") + 1]])
elif me == "findmnt":
    if "FSTYPE" in a:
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
        for name in ("cryptsetup", "lsblk", "findmnt", "blkid", "readlink", "systemd-run", "systemctl"):
            p = os.path.join(tmp, "bin", name)
            write(p, TOOL.replace("@PY@", sys.executable))
            os.chmod(p, 0o755)
        write(os.path.join(tmp, "swaps"), "Filename Type Size Used Priority\n")
        self.cut = ""           # the connection ends before this script's answer came
        self.asked = []         # (which script, over a strict connection of its own?)
        self.between = None     # what happens between the look and the erase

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
        if script not in (wipe.LOOK, wipe.ERASE):
            return b""
        kind = "erase" if script == wipe.ERASE else "look"
        self.asked.append((kind, strict))
        if kind == "erase" and self.between:
            self.between()
        write(os.path.join(self.tmp, "whose"), self.whose + "\n" if self.whose else "")
        write(os.path.join(self.tmp, "table"), self.state.get("table", ""))
        for a, b in (("/proc/swaps", "swaps"), ("/run/kiwi-server", "run"), ("/sys/", "sys/"), ("/etc/crypttab", "crypttab"),
                     ("/etc/kiwi-server/stack.env", "stack.env"), ("/var/lib/kiwi-server/whose", "whose"),
                     ("/etc/kiwi-server/disks/table", "table")):
            script = script.replace(a, os.path.join(self.tmp, b))
        r = subprocess.run(["sh", "-c", script], input=data, capture_output=True,
                           env={"PATH": os.path.join(self.tmp, "bin") + ":" + os.environ["PATH"], "FAKE_DISKS": self.path})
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

    def look(self):
        return wipe.look(self.host, "x", MARK)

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

    def test_the_erase_takes_kiwis_disks_the_system_first_and_no_other(self):
        m = self.machine()
        self.assertEqual(self.erase(), {"gone": [SYS, DATA], "left": []})
        self.assertEqual(m.slots(), {SYS: 0, DATA: 0, USB: 1})
        self.assertEqual([w[-1] for w in m.ran("cryptsetup") if w[1] == "luksErase"], ["/dev/vda4", "/dev/sdb1"])
        self.assertIn("poweroff", m.ran("systemd-run")[0])

    # ---- which machine it is ----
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
        with mock.patch.object(remote, "KNOWN_HOSTS", os.path.join(self.tmp, "known_hosts")):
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
        got = self.fates(mounts={"/": "composefs", "/sysroot": "/dev/mapper/luks-root", "/boot": "/dev/vda3"})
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
    def test_a_system_disk_that_does_not_go_leaves_a_machine_that_works(self):
        m = self.machine(refuse=["/dev/vda4"])
        with self.assertRaisesRegex(wipe.Nothing, "works as before"):
            self.erase()
        self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})
        self.assertEqual(m.ran("systemd-run"), [])

    def test_a_disk_that_went_away_since_the_look_stops_it_before_the_first(self):
        m = self.machine()
        found, now = self.look(), m.state
        now["luks"]["/dev/sdb1"]["uuid"] = "99999999-dddd"           # another disk under its name
        m.set(now)
        with self.assertRaises(wipe.Nothing):
            self.erase(found)
        self.assertEqual(m.slots()[SYS], 2)

    def test_a_data_disk_that_does_not_go_is_said(self):
        m = self.machine(refuse=["/dev/sdb1"])
        self.assertEqual(self.erase(), {"gone": [SYS], "left": [DATA]})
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
        m.set(disks(after="?"))             # and one that stops reading while it is erased
        with self.assertRaises(wipe.Nothing):
            self.erase()
        self.assertEqual(m.ran("systemd-run"), [])

    def test_a_connection_that_ends_does_not_stop_it_halfway(self):
        m = self.machine(hangup=True)
        self.assertEqual(self.erase(), {"gone": [SYS, DATA], "left": []})
        self.assertEqual(len(m.ran("systemd-run")), 1)

    def test_a_machine_in_ram_whose_data_disk_does_not_go_powers_off_all_the_same(self):
        m = self.machine(ram=True, mounts={"/": "tmpfs", "/mnt/data": "/dev/mapper/luks-data"}, refuse=["/dev/sdb1"])
        self.assertEqual(self.erase(), {"gone": [], "left": [DATA]})
        self.assertEqual(len(m.ran("systemd-run")), 1)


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
        return wipe.record(cli.fleet_state(f), "quince")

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

    def test_erased_then_out_of_the_network_and_its_password_gone(self):
        f = self.net()
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.m.slots(), {SYS: 0, DATA: 0, USB: 1})
        self.assertIn("quince is erased and out of", said)
        self.assertIn("/dev/sdc1", said)
        self.assertFalse(self.there(f))
        self.assertEqual(self.rec(f), {})
        self.assertFalse(os.path.exists(f.resolve_path("secrets/luks/quince.key")))
        self.assertFalse(os.path.exists(f.resolve_path("secrets/luks/removed")))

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

    def test_a_silent_machine_stays_and_what_is_on_its_disk_is_said(self):
        f, self.up = self.net(), False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        for words in ("quince does not answer. Nothing was erased, it is still in the network", "On its disk stay", "LUKS password",
                      "Power it on and erase it then"):
            self.assertIn(words, said)
        self.assertTrue(self.there(f))
        self.assertEqual(self.rec(f), {})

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
        self.up, self.m.cut = True, ""
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertFalse(self.there(f))

    def test_cut_off_after_its_answer_it_is_shown_as_erased_and_not_asked_again(self):
        f = self.net()
        with mock.patch.object(cli.luks, "drop", side_effect=KiwiError("cut off")):
            self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertTrue(self.there(f))
        self.assertEqual(self.first_problem(f), "Erased")
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertFalse(self.there(f))

    def cut_after_its_answer(self, f):
        with mock.patch.object(cli.luks, "drop", side_effect=KiwiError("cut off")):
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
        cli.change_state(f, lambda s: s.setdefault("applied", {}).__setitem__("quince", time.time() + 5))
        self.assertEqual(self.rec(f), {})
        self.up = False
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("Nothing was erased", said)
        self.assertTrue(os.path.exists(f.resolve_path("secrets/luks/quince.key")))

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

    def test_which_words_say_that_a_data_disk_stays(self):
        f = self.net()
        for line, stays in (("Not attached, so not erased: the data disk at /mnt/data.", True), ("Not attached, so not erased: the data disk at /mnt/data2.", False),
                            ("Not set up by Kiwi, so not touched: the LUKS disk /dev/sdb1 at /var/mnt/data.", True),
                            ("Not set up by Kiwi, so not touched: the LUKS disk /dev/sdc1.", False)):
            self.assertEqual(wipe.data_stays(f.hosts["quince"], [line]), stays, line)

    def test_remove_alone_keeps_the_password_of_one_that_was_installed_anew(self):
        f = self.net()
        self.cut_after_its_answer(f)
        self.installed_anew()
        rc, said = self.cli("remove", f.path, "quince", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("still has what it had", said)
        self.assertTrue(os.path.isdir(f.resolve_path("secrets/luks/removed")))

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
        self.assertLess(steps.index("ks_whose"), steps.index("ks_mounts"))
        self.assertTrue(wipe.rolesmod.WHOSE.startswith("/var/lib/kiwi-server/") and "\nKS_STATE_DIR=/var/lib/kiwi-server\n" in script)

    def test_its_silence_is_asked_for_from_before_the_erase(self):
        f, seen = self.net(), []
        self.m.between = lambda: seen.append("quince" in (cli.fleet_state(f).get("off") or {}))
        self.m.cut = "erase"
        self.assertEqual(self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)[0], 1)
        self.assertEqual(seen, [True])
        self.assertIn("quince", cli.fleet_state(f)["off"])
        self.m.cut = ""
        self.m.set(disks(refuse=["/dev/vda4"]))         # it says that nothing was erased: it is a machine as any other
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
        self.assertEqual(rc, 0, said)
        self.assertEqual((api.state, api.snaps, api.formatted), ("SHUTOFF", [], 1))
        self.assertFalse(self.there(f))

    def test_a_rented_server_that_answers_loses_its_keys_and_its_snapshots(self):
        f, api = self.rented()
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 0, said)
        self.assertEqual((self.m.slots()[SYS], api.snaps, api.formatted), (0, [], 1))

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


class TestOnlyHere(Base):
    HOUR = 3600

    def lost(self, h, others=(), state=None, **seen):
        """What is only on `h`, by what the places said a moment ago."""
        hosts = {x.name: x for x in (h,) + tuple(others)}
        fleet = mock.Mock(path="/n/fleet.yaml", hosts=hosts)
        said = dict({"tgt": "core@x", "found": None, "why": "", "snaps": {}, "offsite": set(), "stores": {}, "copies": {}, "server": None, "why_not": ""}, **seen)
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
        self.assertEqual(self.lost(h, [s], tgt=None, snaps=None, stores={"store": {"quince.home": self.HOUR}}), {})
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
        fresh = {"lime.home": 60, "plum.home": 60}
        self.assertEqual(self.lost(h, [fig, one, two], stores={"fig": fresh}), {"backups-of-lime": "Kept only here"})
        for has, why in ((None, "fig does not answer"), ({}, "fig has no copy"), ({"plum.home": 9 * 86400}, "fig: its last copy is 9 days old")):
            self.assertEqual(self.lost(h, [fig, one, two], stores={"fig": has}), {"backups-of-lime": "Kept only here", "backups-of-plum": why})
        self.assertEqual(self.lost(h, [fig, one, two], stores={"fig": fresh}, offsite={"lime.home"}),
                         {"backups-of-lime": "Its offsite copy has them too"})

    def test_the_network_backup_that_is_only_there(self):
        h, fig = self.host("quince", []), self.host("fig", [])
        for copies, lost in (({"fig": True}, False), ({"fig": False}, True), ({"fig": None}, True), ({}, True)):
            got = self.lost(h, [fig], state={"copy": {"hosts": {"quince": 1, "fig": 1}}}, copies=copies)
            self.assertEqual("network-backup" in got, lost, copies)
        self.assertEqual(self.lost(h, [fig], state={"copy": {"hosts": {"fig": 1}}}), {})
        with tempfile.TemporaryDirectory() as d:
            state = {"copy": {"hosts": {"quince": 1}, "local": {"time": 1, "dir": d}}}
            self.assertIn("network-backup", self.lost(h, [fig], state=state))           # a folder that has none any more
            write(os.path.join(d, "fleet-other-20261224T010203Z.tar"), "x")
            self.assertIn("network-backup", self.lost(h, [fig], state=state))
            write(os.path.join(d, "fleet-fleet-20261224T010203Z.tar"), "x")
            self.assertEqual(self.lost(h, [fig], state=state), {})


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


class TestThePlace(unittest.TestCase):
    Q = {"host": "quince", "can": "", "lost": [{"what": "cloud", "why": "No backup"}, {"what": "backups-of-fig", "why": "Kept only here"}],
         "rented": False, "answers": True, "apps": ["cloud"], "opens": "by itself", "instead": [], "stays": [], "unsure": False, "erased": False,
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
        self.assertIn("--erase quince --lose cloud", str(self.c.log(job)))


    def test_the_api_gives_it_to_who_is_logged_in(self):
        with mock.patch.object(self.c, "erase_question", lambda name: dict(TestThePlace.Q)):
            self.assertEqual(self.ask("/api/hosts/quince/erase")[0], 401)
            self.ask("/login", {"password": self.PW})
            status, body = self.ask("/api/hosts/quince/erase")
        self.assertEqual((status, json.loads(body)["disks"]), (200, TestThePlace.Q["disks"]))


class TestTheJob(unittest.TestCase):
    def argv(self, **k):
        c = mock.Mock(kiwi=["kiwi-server"], fleet_path="/n/fleet.yaml")
        return control.Control.argv(c, "remove-erase", k.get("hosts", ["quince"]), k.get("at", ""), k.get("module", ""), False)

    def test_the_name_is_typed_there_too(self):
        self.assertEqual(self.argv(at="quince", module="cloud,photos"),
                         ["kiwi-server", "remove", "/n/fleet.yaml", "quince", "--erase", "quince", "--lose", "cloud,photos"])
        for bad in ({}, {"at": "quinc"}, {"at": "quince", "module": "--yes"}):
            with self.assertRaises(KiwiError):
                self.argv(**bad)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}), self.assertRaises(KiwiError):
            self.argv(at="quince")

    def test_retry_never_erases(self):
        self.assertNotIn("remove-erase", control.AGAIN)


if __name__ == "__main__":
    unittest.main()
