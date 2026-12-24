"""Delete a network (netdelete.py): every machine of a made-up network erased in its order, against wipe.py's stand-ins.
No machine and no disk is touched."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import backup, cli, netdelete, remote, util, wipe  # noqa: E402
from test_kiwiserver import Base  # noqa: E402

FOUND = {"tool": True, "ram": False, "system": [{"dev": "/dev/vda4", "uuid": "1111-22", "slots": 1, "at": ""}], "data": [], "plain": [],
         "missing": [], "other": []}


class TestDeleteNetwork(Base):
    def setUp(self):
        super().setUp()
        self.gone, self.down, self.plain, self.stuck = [], set(), set(), None
        keep = os.path.join(self.tmp, "kept")
        os.makedirs(keep)
        self.keep, self.net_dir = keep, os.path.join(self.tmp, "orchard")

        def erase(host, tgt, found):
            if host.name == self.stuck:
                raise wipe.Nothing("%s: nothing" % host.name)
            self.gone.append(host.name)
            return {"gone": ["1111-22"], "left": []}
        for target, name, new in (
                (remote, "answering", lambda h: None if h.name in self.down | set(self.gone) else "core@" + h.name),
                (remote, "run", lambda *a, **k: b""), (cli, "forward_to_control", lambda *a, **k: False),
                (wipe, "look", lambda h, tgt: dict(FOUND, system=[] if h.name in self.plain else FOUND["system"])),
                (wipe, "erase", erase), (wipe, "asked", self.asked), (backup, "has_store", lambda f: True),
                (backup, "create_copy", lambda f: b"a network backup"), (backup, "shortfalls", lambda f, d: []),
                (backup, "read_copy", lambda d: ({}, {}))):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def asked(self, fleet, names, ssh=None):
        return {n: {"host": n, "ok": n not in self.down, "facts": {}} for n in names}

    def net(self):
        os.makedirs(self.net_dir, exist_ok=True)
        path = os.path.join(self.net_dir, "fleet.yaml")
        import yaml
        util.write_text(path, yaml.safe_dump({"defaults": self.base_defaults(), "hosts": {"fig": {}, "plum": {}, "quince": {}}}, sort_keys=False))
        return path

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO("")):
            try:
                rc = cli.main(["delete-network"] + list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    def test_only_with_its_name_and_a_word_on_the_backup(self):
        path = self.net()
        for words, said in ((["--name", "orchard"], "--no-backup"), (["--no-backup"], "not confirmed"), (["--no-backup", "--yes"], "not confirmed"),
                            (["--no-backup", "--name", "kiwi"], "not confirmed"),
                            (["--backup", self.net_dir, "--name", "orchard"], "own folder"), (["--backup", "/nowhere", "--name", "orchard"], "no folder")):
            rc, out = self.cli(path, *words)
            self.assertEqual(rc, 1, out)
            self.assertIn(said, out)
        self.assertEqual(self.gone, [])

    def test_all_of_them_after_the_backup_is_kept(self):
        path = self.net()
        rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(self.gone), ["fig", "plum", "quince"])
        self.assertEqual(len(os.listdir(self.keep)), 1)
        self.assertIn("the network orchard is deleted", out)
        self.assertTrue(os.path.isfile(path))               # the folder is the person's

    def test_a_backup_that_is_not_whole_erases_nothing(self):
        path = self.net()
        with mock.patch.object(backup, "shortfalls", lambda f, d: ["a file is missing"]):
            self.assertEqual(self.cli(path, "--backup", self.keep, "--name", "orchard")[0], 1)
        self.assertEqual(self.gone, [])

    def test_a_silent_or_plain_machine_stops_it_before_the_first(self):
        path = self.net()
        for where in (self.down, self.plain):
            where.add("quince")
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
            self.assertEqual(rc, 1)
            self.assertIn("--leave quince", out)
            self.assertEqual(self.gone, [])
            where.clear()
        self.down.add("plum")
        rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--leave", "plum")
        self.assertEqual((rc, sorted(self.gone)), (0, ["fig", "quince"]), out)
        self.assertIn("without plum", out)

    def test_cut_off_it_goes_on_with_the_ones_that_are_left(self):
        path = self.net()
        self.stuck = "plum"
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig"]), out)
        self.assertNotIn("fig", util.read_text(path))
        self.assertIn("plum", util.read_text(path))
        self.stuck = None
        rc, out = self.cli(path, "--name", "orchard")       # (its word on the backup was given)
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)

    def test_a_dry_run_and_the_apps_question_touch_nothing(self):
        path = self.net()
        self.assertEqual(self.cli(path, "--dry-run")[0], 0)
        rc, out = self.cli(path, "--porcelain")
        self.assertEqual([r["host"] for r in json.loads(out)["rows"]], ["fig", "plum", "quince"])
        self.assertEqual(self.gone, [])

    def test_never_from_the_control_node(self):
        path = self.net()
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}):
            self.assertIn("from a controller", self.cli(path, "--no-backup", "--name", "orchard")[1])

    def test_nodes_then_masters_then_the_last_master_and_the_control_node(self):
        def host(name, role, modules=()):
            h = mock.Mock(role=role, modules=list(modules), role_settings_raw={}, standby_of="")
            h.name = name
            return h
        hosts = [host("home", "node", ["control"]), host("gate-a", "master"), host("fig", "node"), host("gate-b", "master")]
        roles = {"master": mock.Mock(node_type="master"), "node": mock.Mock(node_type="node")}
        first, end = netdelete.order(mock.Mock(hosts={h.name: h for h in hosts}), roles)
        self.assertEqual(([h.name for h in first], [h.name for h in end]), (["fig", "gate-b"], ["gate-a", "home"]))

    def test_a_control_node_only_on_the_vpn_stops_it(self):
        path, look = self.net(), wipe.never
        with mock.patch.object(wipe, "never", lambda h: "control" if h.name == "quince" else look(h)), \
                mock.patch.object(netdelete, "order", lambda f, r: ([f.hosts["fig"]], [f.hosts["plum"], f.hosts["quince"]])), \
                mock.patch.object(remote, "speaks_ssh", lambda *a, **k: False):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("only over the VPN", out)


if __name__ == "__main__":
    unittest.main()
