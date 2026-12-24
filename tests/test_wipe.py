"""Remove and erase a machine (wipe.py, `remove --erase`): the scripts run for real with `sh` against stand-ins of
cryptsetup, lsblk, findmnt and blkid, which keep what a disk holds in a file; the command against a machine and a hosting
provider that are both made up. No disk is ever touched."""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, control, facts, remote, ui, util, wipe  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_kiwiserver import Base, FakeNetcup, WebBase, _have_web, have, write  # noqa: E402

SYS, DATA, USB = "11111111-aaaa", "22222222-bbbb", "33333333-cccc"

# one program under every name: the disks are a JSON file. A LUKS device: its UUID and its key slots
TOOL = r'''#!@PY@
import json, os, sys
me, a, path = os.path.basename(sys.argv[0]), sys.argv[1:], os.environ["FAKE_DISKS"]
s = json.load(open(path))
with open(path + ".log", "a") as f:
    f.write(json.dumps([me] + a) + "\n")
def under(d):
    return [d] + [x for u in s["under"].get(d, []) for x in under(u)]
if me == "cryptsetup":
    x = s["luks"].get(a[-1])
    if x is None:
        sys.exit(1)
    if a[0] == "luksUUID":
        print(x["uuid"])
    elif a[0] == "luksDump":
        print("LUKS header information\nVersion: 2\nKeyslots:")
        for n in x["slots"]:
            print("  %d: luks2\n\tKey: 512 bits" % n)
        print("Tokens:\n  0: clevis\nDigests:\n  0: pbkdf2")
    elif a[0] == "luksErase":
        if a[-1] in s.get("refuse", []):
            sys.exit(5)
        x["slots"] = []
        json.dump(s, open(path, "w"))
elif me == "lsblk":
    for d in under(a[-1]):
        kind = "crypt" if d.startswith("/dev/mapper/luks") else "part"
        print({"NAME": d, "TYPE": kind, "NAME,TYPE": d + " " + kind}[a[a.index("-o") + 1]])
elif me == "findmnt":
    if "FSTYPE" in a:
        print("tmpfs" if s.get("ram") else "xfs")
    elif "--mountpoint" in a:
        if a[-1] not in s["mounts"]:
            sys.exit(1)
        print(s["mounts"][a[-1]])
    else:
        print(s["mounts"].get(a[-1]) or s["mounts"]["/"])
elif me == "findfs":
    if a[0] not in s.get("labels", {}):
        sys.exit(1)
    print(s["labels"][a[0]])
elif me == "blkid":
    want = a[a.index("-t") + 1]
    for d, x in s["luks"].items():
        if want == "TYPE=crypto_LUKS" or want == "UUID=" + x["uuid"]:
            print(d)
'''


def disks(**more):
    """A machine with an encrypted system disk and data disk, and somebody's own LUKS disk at its USB port."""
    return dict({"mounts": {"/": "/dev/mapper/luks-root[/root]", "/mnt/data": "/dev/mapper/luks-data"},
                 "under": {"/dev/mapper/luks-root": ["/dev/vda4"], "/dev/mapper/luks-data": ["/dev/sdb1"], "/dev/vda4": ["/dev/vda"]},
                 "luks": {"/dev/vda4": {"uuid": SYS, "slots": [0, 1]}, "/dev/sdb1": {"uuid": DATA, "slots": [0]},
                          "/dev/sdc1": {"uuid": USB, "slots": [0]}}}, **more)


class Machine:
    """What answers in place of SSH: the script it gets, run here against its made-up disks."""

    def __init__(self, tmp, state):
        self.tmp, self.path = tmp, os.path.join(tmp, "disks.json")
        write(self.path, json.dumps(state))
        os.makedirs(os.path.join(tmp, "bin"), exist_ok=True)
        for name in ("cryptsetup", "lsblk", "findmnt", "blkid", "findfs", "systemd-run", "systemctl"):
            p = os.path.join(tmp, "bin", name)
            write(p, TOOL.replace("@PY@", sys.executable))
            os.chmod(p, 0o755)
        write(os.path.join(tmp, "swaps"), "Filename Type Size Used Priority\n")
        self.cut = ""           # the connection ends before this script's answer came

    def run(self, tgt, script, data=None, **_k):
        if script == facts.SCRIPT:
            return b""
        kind = "erase" if "luksErase" in script else "look"
        for a, b in (("/proc/swaps", os.path.join(self.tmp, "swaps")), ("/run/kiwi-server", os.path.join(self.tmp, "run")),
                     ('[ -b "$src" ]', "true")):
            script = script.replace(a, b)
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

    def machine(self, **more):
        m = Machine(self.tmp, disks(**more))
        p = mock.patch.object(remote, "run", m.run)
        p.start()
        self.addCleanup(p.stop)
        return m

    def test_the_look_names_every_disk_and_changes_none(self):
        m = self.machine()
        found = wipe.look(self.host, "x")
        self.assertEqual([(d["dev"], d["uuid"], d["slots"]) for d in found["system"]], [("/dev/vda4", SYS, 2)])
        self.assertEqual([(d["dev"], d["at"]) for d in found["data"]], [("/dev/sdb1", "/mnt/data")])
        self.assertEqual((found["other"], found["plain"], found["missing"]), (["/dev/sdc1"], [], []))
        self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})

    def test_the_erase_takes_kiwis_disks_the_system_first_and_no_other(self):
        m = self.machine()
        got = wipe.erase(self.host, "x", wipe.look(self.host, "x"))
        self.assertEqual(got, {"gone": [SYS, DATA], "left": []})
        self.assertEqual(m.slots(), {SYS: 0, DATA: 0, USB: 1})
        self.assertEqual([w[-1] for w in m.ran("cryptsetup") if w[1] == "luksErase"], ["/dev/vda4", "/dev/sdb1"])
        self.assertIn("poweroff", m.ran("systemd-run")[0])

    def test_a_system_disk_that_does_not_go_leaves_a_machine_that_works(self):
        m = self.machine(refuse=["/dev/vda4"])
        with self.assertRaisesRegex(wipe.Nothing, "works as before"):
            wipe.erase(self.host, "x", wipe.look(self.host, "x"))
        self.assertEqual(m.slots(), {SYS: 2, DATA: 1, USB: 1})
        self.assertEqual(m.ran("systemd-run"), [])

    def test_a_disk_that_went_away_since_the_look_stops_it_before_the_first(self):
        m = self.machine()
        found = wipe.look(self.host, "x")
        m2 = m.state
        m2["luks"]["/dev/sdb1"]["uuid"] = "99999999-dddd"           # another disk under its name
        write(m.path, json.dumps(m2))
        with self.assertRaises(wipe.Nothing):
            wipe.erase(self.host, "x", found)
        self.assertEqual(m.slots()[SYS], 2)

    def test_a_data_disk_that_does_not_go_is_said(self):
        m = self.machine(refuse=["/dev/sdb1"])
        self.assertEqual(wipe.erase(self.host, "x", wipe.look(self.host, "x")), {"gone": [SYS], "left": [DATA]})
        self.assertEqual(len(m.ran("systemd-run")), 1)

    def test_plain_and_missing_disks_are_named(self):
        self.machine(mounts={"/": "/dev/vda4"}, under={}, luks={})
        found = wipe.look(self.host, "x")
        self.assertEqual((found["system"], found["plain"][0]["dev"], found["missing"]), ([], "/dev/vda4", ["/mnt/data"]))
        self.assertIn("not encrypted", wipe.cannot(self.host, found))
        self.assertEqual(wipe.cannot(self.host, found, provider=True), "")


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
        for words in ("quince does not answer: nothing was erased, it is still in the network", "On its disk stay", "LUKS password",
                      "Power it on and erase it again"):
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
        write(self.m.path, json.dumps(disks()))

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
        self.assertIn("nothing was erased", said)
        self.assertTrue(os.path.exists(f.resolve_path("secrets/luks/quince.key")))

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
        write(self.m.path, json.dumps(disks(mounts={"/": "/dev/vda4"}, under={}, luks={})))
        rc, said = self.cli("remove", f.path, "quince", "--erase", "quince", *self.LOSE)
        self.assertEqual(rc, 1)
        self.assertIn("not encrypted", said)
        self.assertTrue(self.there(f))
        self.assertEqual(self.rec(f), {})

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
    def seen(self, age=3600, copies=(), ok=True):
        return {"ok": ok, "facts": {"backup": {"last": 1, "age": age, "copies": list(copies)}}}

    def net(self, **more):
        return self.fleet({"defaults": self.base_defaults(role="node"), "hosts": {
            "store": {"role_settings": {}, "node": {}}, "quince": {"node": {}}}})

    def lost(self, h, said, others=()):
        hosts = {x.name: x for x in (h,) + tuple(others)}
        fleet = mock.Mock(path="/n/fleet.yaml", hosts=hosts)
        with mock.patch.object(wipe.recovery, "_resolved", return_value=hosts), \
                mock.patch.object(wipe.recovery, "keeps_data", lambda mod: mod in ("cloud", "photos")), \
                mock.patch.object(cli, "backup_clients_of", lambda s: [x.hostname for x in hosts.values()]):
            ms = mock.Mock()
            ms.get = lambda m: m
            return [(x["what"], x["why"]) for x in wipe.only_here(fleet, {}, ms, h.name, said, time.time(), state={})]

    @staticmethod
    def host(name, modules, servers=(), **settings):
        h = mock.Mock(modules=list(modules), hostname=name + ".home", standby_of="", cfg={}, role_settings_raw={},
                      module_settings=dict({"backup": {"servers": ["https://backup.%s.home" % s for s in servers]}}, **settings))
        h.name = name
        return h

    def test_an_app_without_a_backup_is_named(self):
        self.assertEqual([w for w, _y in self.lost(self.host("quince", ["cloud", "photos"]), {})], ["cloud", "photos"])

    def test_a_backup_seen_on_another_machine_is_enough_and_an_old_or_unseen_one_is_not(self):
        h, s = self.host("quince", ["cloud", "backup"], ["store"]), self.host("store", ["backup-server"])
        copy = {"server": "backup.store.home", "last": 1, "age": 3600}
        self.assertEqual(self.lost(h, {"quince": self.seen(copies=[copy])}, [s]), [])
        for said in ({}, {"quince": self.seen(ok=False)}, {"quince": self.seen(age=30 * 86400, copies=[dict(copy, age=30 * 86400)])},
                     {"quince": self.seen(copies=[])}):
            self.assertEqual([w for w, _y in self.lost(h, said, [s])], ["cloud"], said)

    def test_a_data_disk_is_named_whatever_its_apps_back_up(self):
        h, s = self.host("quince", ["cloud", "backup"], ["store"]), self.host("store", ["backup-server"])
        h.cfg = {"mounts": ["LABEL=data /mnt/data"]}
        copy = {"server": "backup.store.home", "last": 1, "age": 3600}
        self.assertEqual([w for w, _y in self.lost(h, {"quince": self.seen(copies=[copy])}, [s])], ["disk-mnt-data"])

    def test_a_backup_only_on_itself_does_not_count(self):
        h = self.host("quince", ["cloud", "backup", "backup-server"], ["quince"])
        self.assertEqual([w for w, _y in self.lost(h, {"quince": self.seen()})], ["cloud"])

    def test_the_backups_of_others_that_only_it_holds(self):
        h = self.host("store", ["backup-server"])
        one, two = self.host("fig", ["cloud", "backup"], ["store"]), self.host("plum", ["cloud", "backup"], ["store", "fig"])
        self.assertEqual([w for w, _y in self.lost(h, {}, [one, two])], ["backups-of-fig"])


class TestThePlace(unittest.TestCase):
    Q = {"host": "quince", "can": "", "lost": [{"what": "cloud", "why": "No backup"}, {"what": "backups-of-fig", "why": "Kept only here"}],
         "rented": False, "answers": True, "apps": ["cloud"], "opens": "by itself"}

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

    def test_where_it_cannot_be_erased_only_remove_is_there_with_the_reason(self):
        self.assertIsNone(self.part("erase", can="quince is the control node: it is not erased this way"))
        said = [p["text"] for p in ui.remove_place(dict(self.Q, can="quince is the control node"))["parts"] if p["kind"] == "note"]
        self.assertIn("control node", said[0])

    def test_a_silent_machine_is_said_with_what_stays(self):
        parts = ui.remove_place(dict(self.Q, answers=False))["parts"]
        self.assertIn("nothing is erased", " ".join(p["text"] for p in parts if p["kind"] == "note"))
        disk = next(p for p in parts if p.get("title") == "On its disk")
        self.assertEqual([r["title"] for r in disk["rows"]], ["Data", "Secrets", "Encryption"])

    def test_the_texts_are_short(self):
        for t in (ui.REMOVE_INFO, ui.ERASE_INFO, ui.ERASE_RENTED_INFO, ui.ERASE_SILENT):
            self.assertLessEqual(len(t), 140, t)


@unittest.skipUnless(have("age") and _have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(WebBase):
    def test_remove_is_a_place_and_an_erase_wants_the_typed_name(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        info = {"hosts": [{"name": "quince", "hostname": "quince.home", "role": "bare", "modules": [], "phase": "applied", "applied": 1}]}
        with mock.patch.dict(os.environ, {"KIWI_UI": "shared"}), mock.patch.object(self.c, "fleet_info", lambda *a, **k: info), \
                mock.patch.object(self.c, "erase_question", lambda name: dict(TestThePlace.Q)):
            status, body = self.ask("/hosts/quince/remove")
            self.assertEqual(status, 200, body[:200])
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
