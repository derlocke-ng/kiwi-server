"""Install at a hosting provider. Only the provider and what answers over SSH are stand-ins."""
import ast
import contextlib
import io
import multiprocessing
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, config, control, fleetstate, netcup, providers, recovery, remote, roles, ui, util  # noqa: E402
from test_names import FLEET  # noqa: E402


def provider():
    client = mock.Mock()
    client.find.side_effect = lambda server: {"id": int(server), "name": "server-%s" % server}
    client.disks.return_value = [{"storageDriver": "SATA"}]
    client.state.side_effect = ["RUNNING", "RUNNING", "SHUTOFF"]
    client.attached_iso.return_value = None
    return client


def run(client, *argv):
    said = io.StringIO()
    with mock.patch.object(netcup, "Netcup", return_value=client), mock.patch.object(netcup, "POLL_SECONDS", 0), \
            mock.patch.object(remote, "_answers", return_value=False), mock.patch.object(remote, "speaks_ssh", return_value=False), \
            contextlib.redirect_stderr(said), contextlib.redirect_stdout(said):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, said.getvalue()


def install(pipe, path, server, stop):
    """The first command waits inside the provider calls. No sleep to guess when the other one should run."""
    os.environ["XDG_RUNTIME_DIR"] = os.path.dirname(path)       # the control node and a terminal can have different ones
    client = provider()

    def step(what):
        if stop:
            pipe.send(what)
            pipe.recv()
    client.upload_iso.side_effect = lambda *_: step("upload")
    client.power.side_effect = lambda _, on: step("on" if on else "off")
    rc, said = run(client, "vps", "install", path, "gate", "--yes", "--server", str(server))
    pipe.send((rc, said, client.upload_iso.call_count, client.power.call_count))


class TestInstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(mock.patch.dict(os.environ, XDG_RUNTIME_DIR=tmp.name))
        self.path = self.network(tmp.name)
        self.f = config.Fleet.load(self.path)

    def network(self, folder):
        path = os.path.join(folder, "fleet.yaml")
        util.write_text(path, FLEET.replace("    role: master", "    role: master\n    vps: {provider: netcup, server: 7}"))
        util.write_text(os.path.join(folder, "secrets", "netcup.token"), "{}")
        for suffix, data in (("", "iso"), (".bare", "bare"), (".id", "new")):
            util.write_text(os.path.join(folder, "output", "gate", "gate.iso" + suffix), data)
        return path

    def start(self, path, server=7, stop=False):
        ctx = multiprocessing.get_context("spawn")
        here, there = ctx.Pipe()
        p = ctx.Process(target=install, args=(there, path, server, stop))
        p.start()
        there.close()
        self.addCleanup(here.close)
        self.addCleanup(p.join, 5)
        self.addCleanup(lambda: p.kill() if p.is_alive() else None)
        return p, here

    def heard(self, pipe):
        self.assertTrue(pipe.poll(10), "the second command waited for the first")
        return pipe.recv()

    def test_two_processes_from_upload_through_the_last_start(self):
        other = self.network(self.f.resolve_path("another"))
        first, pipe = self.start(self.path, stop=True)
        for step in ("upload", "off", "on", "on"):
            self.assertEqual(self.heard(pipe), step)
            self.assertEqual(cli.fleet_state(self.f).get("installed_media"), {"gate": "new"} if step == "on" else None)
            # Even another copy of the network here sees the same server. It must not get as far as an upload.
            rc, said, uploads, powers = self.heard(self.start(other)[1])
            self.assertEqual((rc, uploads, powers), (1, 0, 0), said)
            self.assertIn("netcup", said)
            self.assertIn("gate", said)
            self.assertIn(str(first.pid), said)
            if step == "upload":
                rc, said, uploads, powers = self.heard(self.start(self.network(self.f.resolve_path("third")), 8)[1])
                self.assertEqual((rc, uploads, powers), (0, 1, 3), said)
            pipe.send("go")
        rc, said, uploads, powers = self.heard(pipe)
        self.assertEqual((rc, uploads, powers), (0, 1, 3), said)

    def test_killed_during_upload(self):
        first, pipe = self.start(self.path, stop=True)
        self.assertEqual(self.heard(pipe), "upload")
        rc, said, uploads, powers = self.heard(self.start(self.path)[1])
        self.assertEqual((rc, uploads, powers), (1, 0, 0), said)
        first.kill()
        first.join(5)
        self.assertFalse(first.is_alive())
        self.assertNotIn("installed_media", cli.fleet_state(self.f))
        rc, said, uploads, powers = self.heard(self.start(self.path)[1])
        self.assertEqual((rc, uploads, powers), (0, 1, 3), said)

    def test_uploads_in_the_same_second(self):
        with mock.patch.object(cli.time, "time", return_value=1000):
            h = self.f.hosts["gate"]
            self.assertNotEqual(cli._iso_key(h), cli._iso_key(h))

    def test_recovery_with_only_a_server_number(self):
        gate = self.f.hosts["gate"]
        gate.cfg["vps"] = {"server": 7}
        self.assertEqual(recovery.rebuild_commands(gate, "fleet.yaml"), "kiwi-server next fleet.yaml gate --yes --install-again")
        known = roles.discover()
        checks = recovery.master_checks(self.f, known, {}, {}, "fleet.yaml")
        self.assertIn("netcup", next(c for c in checks if c["id"] == "master-install:gate")["line"])
        gate.target = "coreos-ram"
        cases = recovery.cases(self.f, known, None, {}, {}, "fleet.yaml")
        master = next(c for c in cases if c["id"] == "master")
        self.assertIn("netcup", master["how"][1]["line"])
        self.assertIn("RAM", master["how"][1]["info"])
        self.assertNotIn("Everything on that server", master["you"])
        gate.cfg["vps"]["provider"] = "elsewhere"
        self.assertIn("kiwi-server build", recovery.rebuild_commands(gate, "fleet.yaml"))

    def test_reusing_media_needs_no_new_join_group(self):
        c = control.Control(self.path)
        gate = {"name": "gate", "phase": "applied", "hostname": "gate.kiwi", "over_vpn": True, "provider": "netcup"}
        with mock.patch.object(c, "fleet_info", return_value={"hosts": [gate]}), mock.patch.object(c, "has_vpn", return_value=True), \
                mock.patch.object(c, "control_machine", return_value="sh3"), mock.patch.object(c, "join_group") as group:
            for phase in ("applied", "install"):
                gate["phase"] = phase
                self.assertIsNone(c.media_join_group("setup", ["gate"], again=True))
            group.assert_not_called()
            cli.change_state(self.f, lambda s: s.update(installed_media={"gate": "new"}))
            self.assertTrue(c.media_join_group("setup", ["gate"], again=True))
            os.remove(self.f.resolve_path("output/gate/gate.iso"))
            self.assertTrue(c.media_join_group("setup", ["gate"], again=True))
            self.assertEqual(group.call_count, 2)

    def test_no_record_before_the_installer_can_start(self):
        for old in ({}, {"gate": "older"}):
            for failure in ("state", "power", "attach_iso"):
                with self.subTest(old=old, failure=failure):
                    cli.change_state(self.f, lambda s: s.update(installed_media=old))
                    client = provider()
                    getattr(client, failure).side_effect = util.KiwiError("away")
                    rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                    self.assertEqual(rc, 1, said)
                    self.assertIn("away", said)
                    self.assertEqual(cli.fleet_state(self.f).get("installed_media", {}), old)
                    self.assertNotIn(mock.call(7, True), client.power.call_args_list)

    def test_a_lost_answer_to_start_keeps_the_record(self):
        client = provider()
        client.power.side_effect = [None, util.KiwiError("lost answer")]
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertEqual(cli.fleet_state(self.f)["installed_media"], {"gate": "new"})
        client.detach_iso.assert_not_called()
        client.delete_iso.assert_not_called()

    def test_unreadable_state_is_not_a_new_server(self):
        state = fleetstate.path(self.f.dir)
        util.write_text(state, '{"applied":')
        client = provider()
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        client.upload_iso.assert_not_called()
        self.assertEqual(util.read_text(state), '{"applied":')

    def test_failure_to_save_the_time_stops_the_install(self):
        cli.change_state(self.f, lambda s: s.update(installed_media={"gate": "older"}, applied={"gate": 1}))
        client = provider()
        with mock.patch.object(fleetstate, "_set_times", side_effect=OSError("full disk")):
            rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn("full disk", said)
        self.assertNotIn(mock.call(7, True), client.power.call_args_list)
        self.assertEqual(cli.fleet_state(self.f), {"installed_media": {"gate": "older"}, "applied": {"gate": 1}})

    def test_between_next_and_vps(self):
        real = cli.main
        for key in ("installed_media", "applied"):
            cli.change_state(self.f, lambda s: s.clear())
            client = provider()

            def meanwhile(argv):
                if argv[:2] == ["vps", "install"]:
                    cli.change_state(self.f, lambda s: s.update({key: {"gate": "other"}}))
                return real(argv)
            with mock.patch.object(cli, "main", meanwhile):
                rc, said = run(client, "next", self.path, "gate", "--yes")
            self.assertEqual(rc, 1, said)
            client.upload_iso.assert_not_called()
            self.assertIn("--set-up", said)
            self.assertEqual(cli.fleet_state(self.f)[key]["gate"], "other")
            rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again")
            self.assertEqual(rc, 0, said)
            client.upload_iso.assert_called_once()

    def test_another_change_right_before_boot(self):
        for key in ("installed_media", "applied"):
            cli.change_state(self.f, lambda s: s.clear())
            client = provider()

            def attached(_sid, iso):
                client.attached_iso.return_value = iso
                fleetstate.receive(self.f.dir, [["set", [key, "gate"], "another"]])
            client.attach_iso.side_effect = attached
            rc, said = run(client, "next", self.path, "gate", "--yes")
            self.assertEqual(rc, 1, said)
            self.assertEqual(client.power.call_args_list, [mock.call(7, False)])
            client.detach_iso.assert_called_once_with(7)
            self.assertEqual(cli.fleet_state(self.f), {key: {"gate": "another"}})

    def test_a_rebuild_also_checks_again_and_leaves_another_iso_alone(self):
        cli.change_state(self.f, lambda s: s.update(installed_media={"gate": "older"}))
        client = provider()
        client.attach_iso.side_effect = lambda *_: fleetstate.receive(self.f.dir, [["set", ["installed_media", "gate"], "another"]])
        client.attached_iso.return_value = "rescue.iso"
        rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again")
        self.assertEqual(rc, 1, said)
        self.assertEqual(client.power.call_args_list, [mock.call(7, False)])
        client.detach_iso.assert_not_called()
        client.delete_iso.assert_not_called()
        self.assertEqual(cli.fleet_state(self.f)["installed_media"], {"gate": "another"})


class TestRebuild(unittest.TestCase):
    def setUp(self):
        """Run the dialog and the window's actions with stand-ins for GTK, as in test_names."""
        class Dialog:
            def __init__(self, **kw):
                self.set_child, self.get_child, self.close = mock.Mock(), mock.Mock(), mock.Mock()
        self.adw, self.gtk, self.row = mock.Mock(Dialog=Dialog), mock.Mock(), mock.Mock()
        ns = dict(Adw=self.adw, Gtk=self.gtk, uimod=ui, providersmod=providers, long_row=self.row, said_label=mock.Mock())
        tree = ast.parse(util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui")))
        classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
        nodes = [classes["RebuildDialog"]] + [n for n in classes["Window"].body if isinstance(n, ast.FunctionDef)
                                               and n.name in ("guide_step", "install_at")]
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "kiwi-server-gui", "exec"), ns)
        self.ns = ns
        self.win = mock.Mock(status={"gate": {"provider": "netcup", "role": "master", "modules": ["backup"]}})
        self.win.phase_of.return_value = "build"

    def test_back_up_before_rebuild(self):
        actions = {}

        def button(label, **kw):
            b = mock.Mock()
            b.connect.side_effect = lambda signal, act: actions.update({label: act})
            return b
        self.gtk.Button.side_effect = button
        self.ns["RebuildDialog"](self.win, "gate")
        self.assertEqual(list(actions), ["Back up now", "Install…"])
        actions["Back up now"]()
        self.win.spawn.assert_called_once_with(["backups", self.win.doc.path, "gate", "--now"], "Backing up gate…")
        actions.clear()
        self.win.status["gate"]["modules"] = []
        self.ns["RebuildDialog"](self.win, "gate")
        self.assertEqual(list(actions), ["Install…"])

    def test_ram_in_the_guide_and_rebuild(self):
        for target, scratch, words in (("coreos-ram", "", "disk stays as it is"), ("coreos-ram", "/dev/vda", "/dev/vda"),
                                       ("coreos", "", "Everything on that server is erased")):
            self.win.status["gate"].update(target=target, scratch_disk=scratch)
            step, label, _act = self.ns["guide_step"](self.win, "gate")
            self.assertEqual(label, "Install at netcup…")
            self.ns["install_at"](self.win, "gate", "netcup")
            asked = self.adw.AlertDialog.call_args.kwargs["body"]
            dialog = self.ns["RebuildDialog"](self.win, "gate")
            dialog.install("netcup")
            for said in (step, asked, self.row.call_args.args[1], self.adw.AlertDialog.call_args.kwargs["body"]):
                self.assertIn(words, said)
                self.assertEqual("erased" in said, bool(scratch) or target == "coreos")
