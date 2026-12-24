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
from kiwiserver import backup, cli, controlsync, netdelete, remote, util, wipe  # noqa: E402
from test_kiwiserver import Base  # noqa: E402

FOUND = {"tool": True, "ram": False, "system": [{"dev": "/dev/vda4", "uuid": "1111-22", "slots": 1, "at": ""}], "open": [], "data": [],
         "plain": [], "missing": [], "other": [], "boot": []}


class TestDeleteNetwork(Base):
    def setUp(self):
        super().setUp()
        self.gone, self.down, self.plain, self.stuck, self.ways = [], set(), set(), None, []
        self.keep, self.net_dir = os.path.join(self.tmp, "kept"), os.path.join(self.tmp, "orchard")
        self.lost, self.server = {}, None
        os.makedirs(self.keep)

        def erase(host, tgt, found, mark, options=()):
            if host.name == self.stuck:
                raise wipe.Nothing("%s: nothing" % host.name)
            self.gone.append(host.name)
            self.ways.append((tgt, options))
            return {"gone": ["1111-22"], "left": []}
        for target, name, new in (
                (remote, "answering", lambda h: None if h.name in self.down | set(self.gone) else "core@" + h.name),
                (remote, "run", lambda *a, **k: b""), (cli, "forward_to_control", lambda *a, **k: False),
                (wipe, "look", lambda h, tgt, mark, options=(): self.disks(h.name)), (wipe, "erase", erase), (wipe, "ask", self.asked),
                (wipe, "only_here", lambda f, r, m, name, seen, state=None: self.lost.get(name, [])),
                (backup, "has_store", lambda f: True), (backup, "create_copy", lambda f: b"a network backup"),
                (backup, "shortfalls", lambda f, d: []), (backup, "read_copy", self.opened)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.read = []

    def opened(self, data):
        self.read.append(data)
        return {}, {}

    def disks(self, name):
        return dict(FOUND, system=[], open=[{"dev": "/dev/vda1", "at": "/"}]) if name in self.plain else FOUND

    def asked(self, fleet, roles, ms, name, ssh=None, say=None, state=None):
        up = name not in self.down | set(self.gone)
        return {"tgt": "core@" + name if up else None, "found": self.disks(name) if up else None, "why": "", "snaps": None, "stores": {},
                "offsite": set(), "copies": {}, "server": self.server, "why_not": ""}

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
        self.assertEqual(self.read, [b"a network backup"])          # (read again from the file, and opened)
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
        rc, out = self.cli(path, "--name", "orchard")       # what stays is asked anew on every run
        self.assertEqual((rc, self.gone), (1, ["fig"]), out)
        self.assertIn("--no-backup", out)
        rc, out = self.cli(path, "--name", "orchard", "--backup", self.keep)        # and done on that run
        self.assertEqual((rc, self.gone, len(os.listdir(self.keep))), (0, ["fig", "plum", "quince"], 1), out)

    def test_a_kept_file_that_went_away_counts_for_nothing(self):
        path = self.net()
        self.stuck = "plum"
        self.assertEqual(self.cli(path, "--backup", self.keep, "--name", "orchard")[0], 1)
        for n in os.listdir(self.keep):
            os.unlink(os.path.join(self.keep, n))
        self.stuck = None
        rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard")
        self.assertEqual((rc, len(os.listdir(self.keep))), (0, 1), out)

    def test_a_backup_that_reads_back_otherwise_erases_nothing(self):
        path, store = self.net(), backup.store_local

        def broken(data, folder, name):
            p = store(data, folder, name)
            with open(p, "wb") as fh:
                fh.write(data[:-3])
            return p
        with mock.patch.object(backup, "store_local", broken):
            rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("does not hold what was written", out)
        with mock.patch.object(backup, "read_copy", side_effect=util.KiwiError("does not open")):
            self.assertEqual((self.cli(path, "--backup", self.keep, "--name", "orchard")[0], self.gone), (1, []))

    # ---- the network as it is now ----
    def joined(self, there, pulled=0, pushed=None):
        """This copy belongs to a control node, which has these machines (a function: at each question)."""
        api = mock.Mock()
        api.call = lambda how, where: (200, {"hosts": [{"name": n} for n in (there() if callable(there) else there)]})
        for name, new in (("remote_of", lambda d: {"url": "https://control.x"}), ("pull_api", pulled if callable(pulled) else lambda d, n: pulled),
                          ("push_api", pushed or mock.Mock()), ("api_for", lambda d, *a, **k: (api, "key"))):
            p = mock.patch.object(controlsync, name, new)
            p.start()
            self.addCleanup(p.stop)
        for target, name, new in ((cli, "to_control_node", lambda d: False),):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_it_syncs_first_and_stops_where_it_cannot(self):
        def away(_d, _n):
            raise util.KiwiError("the control node does not answer")
        path = self.net()
        self.joined(["fig", "plum", "quince"], pulled=away)
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("could not be synced, so nothing was erased: the control node does not answer", out)

    def test_a_machine_added_elsewhere_comes_with_the_sync(self):
        path = self.net()

        def pull(_d, _n):
            raw = util.read_text(path)
            util.write_text(path, raw.rstrip() + "\n  sorbet: {}\n")
            return 1
        self.joined(["fig", "plum", "quince", "sorbet"], pulled=pull)
        rc, out = self.cli(path, "--porcelain")
        self.assertEqual([r["host"] for r in json.loads(out)["rows"]], ["fig", "plum", "quince", "sorbet"], out)

    def test_what_the_control_node_has_is_compared(self):
        path = self.net()
        self.joined(["fig", "plum", "quince", "sorbet"])
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("other machines than this copy (sorbet)", out)

    def test_one_added_while_it_runs_keeps_its_master(self):
        path, more = self.net(), []
        self.joined(lambda: [n for n in ("fig", "plum", "quince") if n not in self.gone] + (["sorbet"] if self.gone else more))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("(sorbet)", out)

    def test_one_added_through_a_synced_folder_while_it_runs_is_seen_too(self):
        """No control node is there to ask: the network as it is now is in the folder."""
        path = self.net()

        def pull(_d, _n, _f):
            if self.gone and "sorbet" not in util.read_text(path):
                util.write_text(path, util.read_text(path).rstrip() + "\n  sorbet: {}\n")
            return 1
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced"), mock.patch.object(controlsync, "pull_dir", pull):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("Added while this ran, so the rest of the network stays: sorbet", out)
        self.assertNotIn("is deleted", out)

    def test_where_it_cannot_sync_again_the_last_ones_stay(self):
        path = self.net()

        def pull(_d, _n, _f):
            if self.gone:
                raise util.KiwiError("the folder is not there")
            return 1
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced"), mock.patch.object(controlsync, "pull_dir", pull):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("so the rest of the network stays: the folder is not there", out)

    def test_a_newer_copy_here_is_sent_first(self):
        path, pushed = self.net(), mock.Mock()
        self.joined(["fig", "plum", "quince"], pulled=lambda d, n: None, pushed=pushed)
        self.assertEqual(self.cli(path, "--dry-run")[0], 0)
        self.assertEqual(pushed.call_count, 1)

    def test_a_synced_folder_too(self):
        path = self.net()
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced"), \
                mock.patch.object(controlsync, "pull_dir", side_effect=util.KiwiError("the folder is not there")):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("the folder is not there", out)

    # ---- what is said before, and what is given up ----
    def test_the_disks_and_the_desktops_are_named(self):
        path = self.net()
        util.write_text(path, util.read_text(path) + "clients:\n  desk: {unlock: {rings: [home]}}\n  lap: {}\n")
        rc, out = self.cli(path, "--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertIn("/dev/vda4: System: its LUKS keys go", out)
        self.assertIn("their LUKS password alone: desk. Note each one first", out)

    def test_a_backup_server_that_went_before_does_not_stop_the_next(self):
        path = self.net()
        late = [{"what": "backups-of-quince", "why": "fig is gone"}, {"what": "network-backup", "why": "x"}]
        with mock.patch.object(wipe, "only_here", lambda f, r, m, name, seen, state=None: late if name == "plum" and self.gone else []):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)

    def test_a_silent_rented_server_that_is_not_surely_it_stops_it_before_the_first(self):
        path = self.net()
        self.down.add("plum")
        with mock.patch.object(wipe, "ask", lambda *a, **k: dict(self.asked(*a, **k), why_not="the server v2202 at the provider does not have the address 203.0.113.9 of plum")):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertIn("plum does not answer", out)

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
        hosts = [host("home", "node", ["control"]), host("gate-a", "master"), host("store", "node", ["backup-server"]), host("fig", "node"), host("gate-b", "master")]
        roles = {"master": mock.Mock(node_type="master"), "node": mock.Mock(node_type="node")}
        first, end = netdelete.order(mock.Mock(hosts={h.name: h for h in hosts}), roles)
        self.assertEqual(([h.name for h in first], [h.name for h in end]), (["fig", "store", "gate-b"], ["gate-a", "home"]))

    def ending(self, way):
        """fig goes first, then plum as the last master, then quince as the control node, reached without the VPN by `way`."""
        never = wipe.never
        for target, name, new in ((wipe, "never", lambda h: "control" if h.name == "quince" else never(h)), (netdelete, "near", lambda h, tgt: way),
                                  (netdelete, "order", lambda f, r: ([f.hosts["fig"]] if "fig" in f.hosts else [], [f.hosts["plum"], f.hosts["quince"]]))):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_the_command_erases_in_that_order_the_control_node_by_its_lan(self):
        path = self.net()
        self.ending(("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home")))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)
        self.assertEqual(self.ways, [("core@fig", ()), ("core@plum", ()), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))])

    def test_a_control_node_only_on_the_vpn_stops_it(self):
        path = self.net()
        self.ending(None)
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("only over the VPN", out)

    # ---- where the control node is reached without the VPN ----
    def way(self, address="192.168.2.77", route="{a} dev enp3s0 src 192.168.2.10 uid 1000", tunnel=False, known=("quince.home",), port=22, dhcp=True):
        h = mock.Mock(cfg={"network": {"dhcp": dhcp}}, role_settings_raw={}, admin={"user": "core", "ssh_port": port}, standby_of="", hostname="quince.home")
        h.fleet.mesh_of, h.fleet.masters = lambda m: "10.8.0.0/16", lambda: [1]
        said = mock.Mock(stdout=route.format(a=address))
        with mock.patch.object(remote, "run", lambda *a, **k: ("10.8.0.2\n%s\n" % address).encode()), mock.patch.object(remote, "addresses", lambda x: ["quince.home", "10.8.0.2"]), \
                mock.patch.object(remote, "_on_record", lambda a, p=22: a in known), mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: True), \
                mock.patch.object(netdelete.subprocess, "run", lambda *a, **k: said), mock.patch.object(netdelete.os.path, "exists", lambda p: tunnel), \
                mock.patch.object(util, "read_text", lambda p: "INTERFACE=enp3s0\n"):
            return netdelete.near(h, "core@10.8.0.2")

    def test_a_dhcp_control_node_in_this_lan_is_found(self):
        self.assertEqual(self.way(), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home")))
        self.assertEqual(self.way(port=2222), ("ssh://core@192.168.2.77:2222", ("-o", "HostKeyAlias=[quince.home]:2222")))

    def test_a_way_that_goes_through_the_vpn_is_none(self):
        self.assertIsNone(self.way(tunnel=True))                                                       # its interface is a tunnel
        self.assertIsNone(self.way(route="{a} via 192.168.7.1 dev enp3s0 src 192.168.7.10 uid 1000"))   # another LAN: through a gateway
        self.assertIsNone(self.way(address="10.8.0.2"))
        self.assertIsNone(self.way(known=()))                                                           # no host key to check it by
        self.assertIsNotNone(self.way(address="203.0.113.9", route="{a} via 192.168.7.1 dev enp3s0 src 192.168.7.10 uid 1000"))


if __name__ == "__main__":
    unittest.main()
