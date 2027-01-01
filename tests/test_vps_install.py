"""Install at a hosting provider. Only the provider and what answers over SSH are stand-ins."""
import ast
import contextlib
import io
import json
import multiprocessing
import os
import shlex
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, config, control, controlsync, fleetstate, install as installmod, machtable, netcup, providers, recovery, remote, roles, targets, ui, util  # noqa: E402
import kiwi_test  # noqa: E402
from test_names import FLEET  # noqa: E402


def provider():
    client = mock.Mock()
    client.public.side_effect = lambda text: text
    client.find.side_effect = lambda server: {"id": 7 if server == "west" else int(server), "name": "server-%s" % server}
    client.disks.return_value = [{"storageDriver": "SATA"}]
    client.state.side_effect = ["RUNNING", "RUNNING", "SHUTOFF"]
    client.attached_iso.return_value = None
    client.attach_iso.side_effect = lambda sid, key: setattr(client.attached_iso, "return_value", key)
    client.detach_iso.side_effect = lambda sid: setattr(client.attached_iso, "return_value", None)
    return client


def run(client, *argv):
    said = io.StringIO()
    with mock.patch.object(netcup, "Netcup", return_value=client), mock.patch.object(installmod, "POLL_SECONDS", 0), \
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
    kiwi_test.own_server_locks()
    client = provider()

    def step(what):
        if stop:
            pipe.send(what)
            pipe.recv()
    client.upload_iso.side_effect = lambda *_, **kw: step("upload")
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
        installmod.made(config.Fleet.load(path).hosts["gate"], os.path.join(folder, "output", "gate", "gate.iso"))
        return path

    def fresh(self, name="gate"):
        path = self.f.resolve_path("output/%s/%s.iso" % (name, name))
        util.write_text(path + ".id", "fresh")
        installmod.made(config.Fleet.load(self.path).hosts[name], path)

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

    def test_dropping_media_removes_only_their_own_files(self):
        c = control.Control(self.path)
        iso = self.f.resolve_path("output/gate/gate.iso")
        for end in (".thin", ".renewal", ".mine"):
            util.write_text(iso + end, "here")
        c._drop_media("gate")
        for end in ("", ".thin", ".id", ".install", ".bare", ".renewal"):
            self.assertFalse(os.path.exists(iso + end), end)
        self.assertEqual(util.read_text(iso + ".mine"), "here")

    def test_a_snapshot_lookup_left_without_a_reader_expires(self):
        c = control.Control(self.path)
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(control.threading, "Thread") as thread, \
                mock.patch.object(c, "clock", return_value=100) as clock:
            self.assertTrue(c.vps_server("gate")["waiting"])
            clock.return_value += 91
            self.assertTrue(c.vps_server("sh3")["waiting"])
            self.assertEqual(list(c._vps_looks), ["sh3"])
            self.assertIn("error", c.vps_server("unknown"))
            self.assertEqual(thread.call_count, 2)


    def test_interruption_after_attachment_is_explained(self):
        client = provider()

        def attached(sid, key):
            client.attached_iso.return_value = key
            raise util.KiwiError("lost reply")
        client.attach_iso.side_effect = attached
        client.detach_iso.side_effect = util.KiwiError("away")
        self.assertEqual(run(client, "next", self.path, "gate", "--yes")[0], 1)
        key = client.attached_iso.return_value
        self.fresh()
        other = provider()
        rc, said = run(other, "next", self.path, "gate", "--yes")
        other.upload_iso.assert_not_called()
        self.assertEqual(rc, 1, said)
        self.assertIn(key, said)
        self.assertIn("--install-again", said)
        self.assertIn("--set-up", said)
        os.unlink(self.f.resolve_path("output/gate/gate.iso"))
        rc, said = run(other, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn(key, said)       # even after the control node has dropped its local copy
        self.assertIn("kiwi-server build", said)

    def test_an_expired_iso_stays_until_a_confirmed_install_finishes(self):
        client = provider()
        iso = self.f.resolve_path("output/gate/gate.iso")
        cli.mediaexpiry.record(self.f.resolve_path("output"), "gate", iso, made=1)
        with mock.patch.object(sys.stdin, "isatty", return_value=False):
            self.assertEqual(run(client, "vps", "install", self.path, "gate")[0], 1)
        self.assertTrue(os.path.isfile(iso))
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)
        client.upload_iso.assert_called_once()
        self.assertFalse(os.path.exists(iso))

    def test_only_the_image_is_locked_until_boot(self):
        for target in ("ucore", "coreos-ram"):
            with self.subTest(target=target):
                cli.change_state(self.f, lambda s: s.clear())
                util.write_text(self.path, util.read_text(self.path).replace("ucore", target))
                self.fresh()
                client = provider()
                iso = self.f.resolve_path("output/gate/gate.iso")
                client.upload_iso.side_effect = lambda *a, **kw: kiwi_test.check_media_lock(self, iso, True)
                client.power.side_effect = lambda sid, on: kiwi_test.check_media_lock(self, iso, not on)
                rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                self.assertEqual(rc, 0, said)
                client.upload_iso.assert_called_once()

    def test_disk_boot_no_longer_needs_the_local_image(self):
        client = provider()
        def poll(sid):
            if client.attach_iso.called:
                os.unlink(self.f.resolve_path("output/gate/gate.iso"))
                client.state.side_effect = ["SHUTOFF"]
            return "RUNNING"
        client.state.side_effect = poll
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True), mock.call(7, True)])
        self.assertFalse(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])

    def test_disk_boot_requires_the_installer_to_be_gone(self):
        client = provider()
        client.detach_iso.side_effect = None
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)])
        self.assertTrue(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])

    def test_an_unknown_attachment_is_not_an_empty_drive(self):
        client = netcup.Netcup("")
        for reply in ({}, {"isoAttached": True}, {"isoAttached": True, "iso": ""}):
            with self.subTest(reply=reply), mock.patch.object(client, "api", return_value=reply):
                with self.assertRaises(util.KiwiError):
                    client.attached_iso(7)

    def test_standalone_checks_every_address_before_upload_and_power(self):
        for late in (False, True):
            with self.subTest(late=late), mock.patch.dict(os.environ, KIWI_NEVER="" if late else "203.0.113.9"):
                client = provider()
                server = {"id": 7, "ipv4Addresses": [{"ip": "203.0.113.7"}, {"ip": "203.0.113.9"}]}
                client.upload_iso.side_effect = lambda *a, **kw: os.environ.update(KIWI_NEVER="203.0.113.9")
                with self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
                    netcup.install(client, server, self.path, "new", mock.Mock())
                self.assertEqual(client.upload_iso.called, late)
                client.power.assert_not_called()
                client.attach_iso.assert_not_called()

    def test_a_numeric_lookup_must_answer_with_the_same_number(self):
        for action in ("restart", "rescue", "revert", "install"):
            with self.subTest(action=action):
                client = provider()
                client.find.side_effect = lambda _: {"id": 8, "name": "east"}
                rc, said = run(client, "vps", action, self.path, "gate", "--yes", "--name", "on")
                self.assertEqual(rc, 1, said)
                self.assertIn("server 8 for 7", said)
                client.power.assert_not_called()
                client.revert.assert_not_called()
                client.upload_iso.assert_not_called()

    def test_padded_install_records_are_checked_and_conflicts_refused(self):
        old = dict(name="gate", key="installer", target="ucore", media="old", pending=True)
        records = {"netcup:007": old}
        util.write_text(fleetstate.path(self.f.dir), json.dumps({"server_installs": records}))
        client = provider()
        client.attached_iso.return_value = old["key"]
        rc, said = run(client, "vps", "restart", self.path, "gate")
        self.assertEqual(rc, 1, said)
        self.assertIn("still attached", said)
        client.power.assert_not_called()
        records["netcup:7"] = dict(old, pending=False)
        util.write_text(fleetstate.path(self.f.dir), json.dumps({"server_installs": records}))
        with self.assertRaises(util.KiwiError):
            fleetstate.read(self.f.dir, strict=True)

    def test_a_padded_number_cannot_hide_a_pending_installer(self):
        old = dict(name="gate", key="installer", target="ucore", media="old", pending=True)
        cli.change_state(self.f, lambda s: s.update(server_installs={"netcup:7": old}))
        client = provider()
        client.find.side_effect = lambda _: {"id": "007", "name": "gate"}
        client.attached_iso.return_value = old["key"]
        rc, said = run(client, "vps", "restart", self.path, "gate")
        self.assertEqual(rc, 1, said)
        self.assertIn("still attached", said)
        self.assertTrue(os.path.isfile(self.f.resolve_path(".install-netcup-7.lock")))
        client.power.assert_not_called()

    def test_rejected_installer_leaves_the_disk_as_it_was(self):
        for state, fails in (("RUNNING", False), ("SHUTOFF", False), ("RUNNING", True)):
            with self.subTest(state=state, fails=fails):
                client, messages = provider(), []
                client.state.side_effect = [state]
                client.attach_iso.side_effect = util.KiwiError("refused")
                if fails:
                    client.power.side_effect = [None, util.KiwiError("cannot start")]
                order = ["HDD", "NETWORK"]
                server = {"id": 7, "serverLiveInfo": {"bootorder": order}}
                with self.assertRaisesRegex(util.KiwiError, "refused"):
                    netcup.install(client, server, self.f.resolve_path("output/gate/gate.iso"), "new", messages.append)
                client.boot_order.assert_called_once_with(7, order)
                self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)] if state == "RUNNING" else [])
                if fails:
                    self.assertIn("server is off", " ".join(messages).lower())
                    self.assertIn("cannot start", " ".join(messages))

    def test_rollback_checks_what_is_attached_after_restoring_the_order(self):
        for attached in ("new", "another.iso", util.KiwiError("unknown")):
            with self.subTest(attached=attached):
                client, messages = provider(), []
                def changed(sid, order):
                    client.attached_iso.side_effect = [attached]
                client.boot_order.side_effect = changed
                check = mock.Mock(side_effect=[None, util.KiwiError("refused")])
                with self.assertRaisesRegex(util.KiwiError, "refused"):
                    netcup.install(client, {"id": 7}, self.f.resolve_path("output/gate/gate.iso"), "new", messages.append, check)
                client.power.assert_called_once_with(7, False)
                self.assertIn("server is off", " ".join(messages).lower())

    def test_a_lost_ram_power_reply_leaves_its_image_in_place(self):
        client = provider()
        client.attached_iso.return_value = "old"
        client.power.side_effect = [None, util.KiwiError("lost reply")]
        with self.assertRaisesRegex(util.KiwiError, "lost reply"):
            netcup.boot_live(client, {"id": 7}, self.f.resolve_path("output/gate/gate.iso"), "new", mock.Mock(), lambda: None, None, "old")
        self.assertEqual(client.attached_iso.return_value, "new")
        client.detach_iso.assert_not_called()
        client.delete_iso.assert_not_called()
        self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)])

    def test_a_running_installer_is_left_alone_after_a_lost_reply(self):
        client = provider()
        client.power.side_effect = [None, util.KiwiError("away")]
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        other = provider()
        other.attached_iso.return_value = client.attach_iso.call_args.args[1]
        self.fresh()
        rc, said = run(other, "next", self.path, "gate", "--yes", "--install-again")
        self.assertEqual(rc, 1, said)
        self.assertIn(other.attached_iso.return_value, said)
        other.upload_iso.assert_not_called()
        other.power.assert_not_called()

    def test_restart_cannot_boot_an_interrupted_installer(self):
        client = provider()
        client.power.side_effect = [None, util.KiwiError("away")]
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        other = provider()
        other.attached_iso.return_value = client.attach_iso.call_args.args[1]
        rc, said = run(other, "vps", "restart", self.path, "gate")
        self.assertEqual(rc, 1, said)
        self.assertIn(other.attached_iso.return_value, said)
        other.power.assert_not_called()
        other.attached_iso.return_value = None
        self.assertEqual(run(other, "vps", "restart", self.path, "gate")[0], 0)
        other.power.assert_called_with(7, True)

    def interrupted(self):
        client = provider()
        client.power.side_effect = [None, util.KiwiError("lost answer")]
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        other = provider()
        other.attached_iso.return_value = client.attach_iso.call_args.args[1]
        other.state.side_effect = None
        other.state.return_value = "SHUTOFF"
        return other

    def test_off_with_the_installer_still_attached(self):
        client = self.interrupted()
        key = client.attached_iso.return_value
        self.fresh()
        client.upload_iso.side_effect = util.KiwiError("upload failed")
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        client.upload_iso.assert_not_called()
        self.assertEqual(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["key"], key)
        self.assertIn(key, said)
        self.assertIn("wait", said.lower())
        command = shlex.split(said[said.index("kiwi-server vps detach"):].splitlines()[0])[1:]
        with mock.patch.dict(os.environ, KIWI_FROM_APP="1"):
            rc, said = run(client, "vps", "restart", self.path, "gate")
            self.assertEqual(rc, 1, said)
            self.assertIn("detach", said.lower())
            self.assertNotIn("kiwi-server", said)
        client.power.assert_not_called()
        client.attached_iso.return_value = "my-rescue.iso"
        self.assertEqual(run(client, *command)[0], 1)
        client.detach_iso.assert_not_called()
        client.attached_iso.return_value = key
        self.assertEqual(run(client, *command)[0], 0)
        client.detach_iso.assert_called_once_with(7)
        client.delete_iso.assert_not_called()
        self.assertEqual(run(client, "vps", "restart", self.path, "gate")[0], 0)

    def test_leaving_rescue_is_a_restart(self):
        client = self.interrupted()
        args = ("vps", "rescue", self.path, "gate", "--name", "off")
        rc, said = run(client, *args)
        self.assertEqual(rc, 1, said)
        self.assertIn(client.attached_iso.return_value, said)
        client.attached_iso.return_value = None
        with cli.one_install(self.f, {"id": 7}, "gate"):
            self.assertEqual(run(client, *args)[0], 1)
        client.power.assert_not_called()
        client.rescue_off.assert_not_called()
        self.assertEqual(run(client, *args)[0], 0)
        client.rescue_off.assert_called_once_with(7)
        client.power.assert_called_once_with(7, True)

    def test_finished_and_pending_media_are_both_used(self):
        self.assertEqual(run(provider(), "vps", "install", self.path, "gate", "--yes")[0], 0)
        iso = self.f.resolve_path("output/gate/gate.iso")
        self.fresh()
        client = provider()
        client.upload_iso.side_effect = util.KiwiError("upload failed")
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        for mid in ("fresh", "new"):
            util.write_text(iso + ".id", mid)
            installmod.made(self.f.hosts["gate"], iso)
            other = provider()
            rc, said = run(other, "vps", "install", self.path, "gate", "--yes")
            self.assertEqual(rc, 1, said)
            self.assertIn("already", said)
            other.upload_iso.assert_not_called()

    def test_every_interrupted_installer_stays_used(self):
        """The one before counted as new again once the next one's upload had failed: it may have erased the disk already."""
        iso, away = self.f.resolve_path("output/gate/gate.iso"), util.KiwiError("away")
        for mid in ("first", "second", "third"):
            util.write_text(iso + ".id", mid)
            installmod.made(self.f.hosts["gate"], iso)
            client = provider()
            client.upload_iso.side_effect = away
            self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        for mid in ("first", "second", "third"):
            util.write_text(iso + ".id", mid)
            installmod.made(self.f.hosts["gate"], iso)
            other = provider()
            rc, said = run(other, "vps", "install", self.path, "gate", "--yes")
            self.assertEqual(rc, 1, said)
            other.upload_iso.assert_not_called()
        self.fresh()
        self.assertEqual(run(provider(), "vps", "install", self.path, "gate", "--yes")[0], 0)
        self.assertNotIn("tried", cli.fleet_state(self.f)["server_installs"]["netcup:7"])

    def test_the_server_is_known_under_its_other_name(self):
        self.assertEqual(run(provider(), "vps", "install", self.path, "gate", "--yes")[0], 0)
        util.write_text(self.path, util.read_text(self.path).replace("gate:", "other:"))
        os.rename(self.f.resolve_path("output/gate"), self.f.resolve_path("output/other"))
        for end in ("", ".bare", ".id"):
            os.rename(self.f.resolve_path("output/other/gate.iso" + end), self.f.resolve_path("output/other/other.iso" + end))
        self.fresh("other")
        other = provider()
        rc, said = run(other, "next", self.path, "other", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn("gate", said)
        self.assertIn("--install-again", said)
        other.upload_iso.assert_not_called()

    def test_next_does_not_change_its_mind_on_the_way_to_vps(self):
        real, saved = cli.main, util.read_text(self.path)
        for what in ("server", "target", "disk", "media", "bytes"):
            with self.subTest(what=what):
                self.network(self.f.dir)
                cli.change_state(self.f, lambda s: s.clear())
                client = provider()

                def meanwhile(argv):
                    if argv[:2] == ["vps", "install"]:
                        if what in ("media", "bytes"):
                            util.write_text(self.f.resolve_path("output/gate/gate.iso" + (".id" if what == "media" else "")), "other")
                        else:
                            a, b = {"server": ("server: 7", "server: 8"), "target": ("ucore", "coreos-ram"),
                                    "disk": ("/dev/sda", "auto")}[what]
                            util.write_text(self.path, saved.replace(a, b))
                    return real(argv)
                with mock.patch.object(cli, "main", meanwhile):
                    rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again")
                self.assertEqual(rc, 1, said)
                client.upload_iso.assert_not_called()
                self.assertNotIn("installed_media", cli.fleet_state(self.f))

    def test_ignition_erases_more_than_the_system_disk(self):
        h = self.f.hosts["gate"]
        iso = self.f.resolve_path("output/gate/gate.iso")
        for setting in ({"luks": {"device": "/dev/sdb", "wipe_volume": True}},
                        {"luks": [{"device": "/dev/sdb", "wipe_volume": True}, {"device": "/dev/sdc"}]},
                        {"boot_device": {"mirror": {"devices": ["/dev/sda", "/dev/sdb"]}}}):
            with self.subTest(setting=setting):
                h.cfg["coreos"].update(luks=None, boot_device=None)
                installmod.made(h, iso)
                answer = installmod.confirmed(installmod.plan(h, self.f.resolve_path("output")))
                h.cfg["coreos"].update(setting)
                p = installmod.plan(h, self.f.resolve_path("output"))
                with self.assertRaises(util.KiwiError):
                    installmod.check(p, answer)
                self.assertTrue(p["build"])
                self.assertFalse(installmod.manual(h, iso))
                self.assertIn("/dev/sdb", installmod.question(p))
                self.assertNotIn("/dev/sdc", installmod.question(p))
                installmod.made(h, iso)
                self.assertIn("/dev/sdb", installmod.question(installmod.plan(h, self.f.resolve_path("output"))))

    def test_next_needs_yes_or_the_machine_name(self):
        for word in ("cancel", "", "y", "go", "yes", "gate"):
            with self.subTest(word=word), mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value=word):
                client = provider()
                self.fresh()
                cli.change_state(self.f, lambda s: s.clear())
                rc, said = run(client, "next", self.path, "gate", "--install-again")
                self.assertEqual(rc, 0, said)
                self.assertEqual(client.upload_iso.called, word in ("yes", "gate"))


    def test_a_nickname_must_still_mean_the_same_server(self):
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        client = provider()
        client.find.side_effect = [{"id": sid, "name": "west"} for sid in (7, 8)]
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn("8", said)
        client.upload_iso.assert_not_called()

    def test_next_with_a_nickname_keeps_the_number_and_the_record(self):
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        client = provider()
        client.find.side_effect = lambda _: {"id": 7, "name": "west"}
        client.upload_iso.side_effect = util.KiwiError("lost reply")
        rc, said = run(client, "next", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        key = client.upload_iso.call_args.args[0]
        other = provider()
        rc, said = run(other, "next", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn(key, said)
        self.assertIn("--set-up", said)
        other.find.assert_not_called()       # it can still be set up when the provider is away

    def test_a_confirmed_install_needs_only_the_servers_number(self):
        """`vps: {server: 7}` alone: the page asked, and the job then only said how to install it by hand."""
        util.write_text(self.path, util.read_text(self.path).replace("{provider: netcup, server: 7}", "{server: 7}"))
        self.fresh()
        answer = installmod.confirmed(installmod.saved(self.path, "gate"))
        client = provider()
        rc, said = run(client, "next", self.path, "gate", "--yes", "--confirmed", answer)
        self.assertEqual(rc, 0, said)
        client.upload_iso.assert_called_once()

    def test_a_moved_name_or_address_stops_even_an_unconfirmed_action(self):
        old = dict(name="gate", key="before.iso", target="ucore", media="old", pending=False)
        original = util.read_text(self.path)
        for ref in ("west", "server-west", "203.0.113.7"):
            util.write_text(self.path, original.replace("server: 7", "server: " + ref))
            for args in (("next", self.path, "gate", "--install-again"), ("vps", "install", self.path, "gate"),
                         ("vps", "restart", self.path, "gate"), ("vps", "rescue", self.path, "gate", "--name", "on")):
                with self.subTest(ref=ref, args=args):
                    fleetstate._write(self.f.dir, {"server_installs": {"netcup:7": old}})
                    client = provider()
                    client.find.side_effect = lambda _: {"id": 8, "name": "other"}
                    client.rescue.return_value = {}
                    rc, said = run(client, *args, "--yes")
                    self.assertEqual(rc, 1, said)
                    self.assertIn("server 7", said)
                    self.assertIn("server 8", said)
                    client.upload_iso.assert_not_called()
                    client.power.assert_not_called()
                    self.assertEqual(fleetstate.read(self.f.dir), {"server_installs": {"netcup:7": old}})

    def test_a_machine_that_moved_has_had_several_servers(self):
        """Its address names the one it is on now: both are on record, and a third one is none of them."""
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        old = dict(name="gate", key="before.iso", target="ucore", media="old", pending=False)
        fleetstate._write(self.f.dir, {"server_installs": {"netcup:7": old, "netcup:8": dict(old)}})
        for sid, right in ((7, True), (8, True), (9, False)):
            client = provider()
            client.find.side_effect = lambda _, sid=sid: {"id": sid, "name": "west"}
            rc, said = run(client, "vps", "restart", self.path, "gate", "--yes")
            self.assertEqual(rc == 0, right, said)
            self.assertEqual("server 7 and 8" in said, not right, said)

    def test_a_prefix_is_never_an_ssh_address(self):
        for action in ("install", "rescue"):
            with self.subTest(action=action):
                client = provider()
                client.find.side_effect = lambda _: {"id": 7, "ipv6Addresses": [{"networkPrefix": "2001:db8:1::"}]}
                client.rescue.return_value = {}
                rc, said = run(client, "vps", action, self.path, "gate", "--name", "on", "--yes")
                self.assertEqual(rc, 0, said)
                self.assertIn("@<", said)
                self.assertNotIn("2001:db8:1::", said)

    def test_rescue_failure_restores_power_or_reports_the_server_off(self):
        for protected in (False, True):
            with self.subTest(protected=protected), mock.patch.dict(os.environ, KIWI_NEVER=""):
                client = provider()

                def refused(sid):
                    if protected:
                        os.environ["KIWI_NEVER"] = "7"
                    raise util.KiwiError("rescue refused")
                client.rescue_on.side_effect = refused
                rc, said = run(client, "vps", "rescue", self.path, "gate", "--name", "on", "--yes")
                self.assertEqual(rc, 1, said)
                self.assertIn("rescue refused", said)
                if protected:
                    client.power.assert_called_once_with(7, False)
                    self.assertRegex(said, r"(?i)server 7 is off.*start.*provider")
                else:
                    self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)])

    def test_question_is_local_and_queue_resolves_a_nickname_before_installing(self):
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        c = control.Control(self.path)
        client = provider()
        with mock.patch.object(netcup, "Netcup", return_value=client), mock.patch.object(c, "locked", return_value=False), \
                mock.patch.object(c, "media_join_group", return_value=None), mock.patch.object(c, "_run") as worker:
            p = installmod.saved(self.path, "gate")
            self.assertIn("server west", installmod.question(p))
            client.find.assert_not_called()
            c.start("setup", ["gate"], again=True, wait=True, confirmed=installmod.confirmed(p))
            client.find.assert_called_with("west")
        argv = worker.call_args.args[1][len(c.kiwi):]
        client.find.side_effect = lambda _: {"id": 8, "name": "west"}
        rc, said = run(client, *argv)
        self.assertEqual(rc, 1, said)
        self.assertIn("server 8 (west)", said)
        client.upload_iso.assert_not_called()
        client.find.side_effect = lambda _: {"id": 7, "name": "west"}
        rc, said = run(client, *argv)
        self.assertEqual(rc, 0, said)

    def test_resolution_cannot_change_the_number_or_hide_another_install(self):
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        for name, sid in (("elsewhere", 7), ("gate", 8)):
            with self.subTest(name=name):
                cli.change_state(self.f, lambda s: s.clear())
                answer = installmod.confirmed(installmod.saved(self.path, "gate"))
                old = dict(name=name, key="before.iso", target="ucore", media="old", pending=False)
                cli.change_state(self.f, lambda s: s.update(server_installs={"netcup:7": old}))
                client = provider()
                client.find.side_effect = lambda _: {"id": sid, "name": "west"}
                rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again", "--confirmed", answer)
                self.assertEqual(rc, 1, said)
                self.assertIn(str(sid), said)
                self.assertIn(name, said)
                self.assertIn("again", said)
                client.upload_iso.assert_not_called()

    def test_a_nickname_of_a_machine_with_two_records_says_what_to_set(self):
        """The question could not name the server, so its answer was refused, and asking again gave the same question."""
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        old = dict(name="gate", key="before.iso", target="ucore", media="old", pending=False)
        cli.change_state(self.f, lambda s: s.update(server_installs={"netcup:7": old, "netcup:8": dict(old, key="other.iso", media="other")}))
        client = provider()
        client.find.side_effect = lambda _: {"id": 7, "name": "west"}
        asked = installmod.confirmed(installmod.saved(self.path, "gate"))
        rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again", "--confirmed", asked)
        self.assertEqual((rc, "Set vps.server to 7, then install again" in said), (1, True), said)
        util.write_text(self.path, util.read_text(self.path).replace("server: west", "server: 7"))
        asked = installmod.confirmed(installmod.saved(self.path, "gate"))
        rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again", "--confirmed", asked)
        self.assertEqual(rc, 0, said)

    def test_ssh_answers_before_any_provider_lookup(self):
        util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: west"))
        client = provider()
        client.find.side_effect = util.KiwiError("netcup is away")
        real = cli.main
        with mock.patch.object(netcup, "Netcup", return_value=client), mock.patch.object(remote, "_answers", return_value=True), \
                mock.patch.object(remote, "speaks_ssh", return_value=False), mock.patch.object(cli, "main", return_value=0) as call:
            for existing, explicit in ((True, True), (False, True), (False, False)):
                if not existing and explicit:
                    os.unlink(self.f.resolve_path("output/gate/gate.iso"))
                if not explicit:
                    util.write_text(self.path, util.read_text(self.path).replace("provider: netcup, server: west", "server: 7"))
                call.reset_mock()
                self.assertEqual(real(["next", self.path, "gate", "--yes"]), 0)
                self.assertEqual(call.call_count, 1)
                self.assertEqual(call.call_args.args[0][:3], ["apply", self.path, "gate"])
        client.find.assert_not_called()

    def test_failed_login_does_not_offer_an_old_iso(self):
        os.unlink(self.f.resolve_path("secrets/netcup.token"))
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        client = provider()
        client.login.side_effect = util.KiwiError("netcup is away")
        rc, said = run(client, "next", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn("Make them again", said)
        for unsafe in ("gate.iso", "upload the file", "disk stays"):
            self.assertNotIn(unsafe, said)

    def test_a_timeout_says_which_answer_is_missing(self):
        client = netcup.Netcup(self.f.resolve_path("secrets/netcup.token"))
        client.access, client.expires = "token", float("inf")
        with mock.patch.object(netcup.urllib.request, "urlopen", side_effect=TimeoutError()) as request:
            for ask, part in ((lambda: client.find("west"), "servers"), (lambda: client.attached_iso(7), "iso"),
                              (lambda: client._form("/token"), "login")):
                with self.subTest(part=part):
                    with self.assertRaises(util.KiwiError) as caught:
                        ask()
                    self.assertGreater(request.call_args.kwargs["timeout"], 0)
                    self.assertIn(part, str(caught.exception).lower())
                    self.assertIn("netcup", str(caught.exception))

    def test_next_uses_one_output_folder(self):
        folder = self.f.resolve_path("another")
        client = provider()
        def made(renderer, host, cache):
            out = cli.Outputs(renderer.out_dir, host, renderer.media_dir)
            util.write_text(out.iso, "custom")
            util.write_text(out.iso + ".bare", "bare")
            util.write_text(out.iso + ".id", "custom")
            return out
        with mock.patch.object(cli.Renderer, "_build", made):
            rc, said = run(client, "next", self.path, "gate", "--yes", "-o", folder)
        self.assertEqual(rc, 0, said)
        self.assertEqual(client.upload_iso.call_args.args[1], os.path.join(folder, "gate", "gate.iso"))
        self.assertEqual(util.read_text(self.f.resolve_path("output/gate/gate.iso")), "iso")

    def test_the_build_question_names_the_machine(self):
        os.unlink(self.f.resolve_path("output/gate/gate.iso"))
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value="n") as answer:
            rc, said = run(provider(), "next", self.path, "gate", "--install-again")
        self.assertEqual(rc, 0, said)
        self.assertIn("Make the install media for gate", answer.call_args.args[0])

    def test_listing_the_next_step_does_not_read_the_iso(self):
        h = self.f.hosts["gate"]
        out = cli.Outputs(self.f.resolve_path("output"), h)
        with mock.patch.object(installmod.thin, "open_media", wraps=installmod.thin.open_media) as opened:
            self.assertNotEqual(cli.next_step(self.f, {}, h, [], out)[1], installmod.MAKE_AGAIN)
            opened.assert_not_called()
            old = os.stat(out.iso)
            util.write_text(out.iso, "bad")
            os.utime(out.iso, ns=(old.st_atime_ns, old.st_mtime_ns))
            self.assertEqual(cli.next_step(self.f, {}, h, [], out)[1], installmod.MAKE_AGAIN)
            opened.assert_not_called()

    def test_a_superscript_is_a_name_and_a_decimal_is_a_number(self):
        self.assertIsNone(installmod.number({}, "gate", "²"))
        self.assertEqual(installmod.number({}, "gate", "７"), 7)
        plan = installmod.saved(self.path, "gate", override="²", sid=7)
        self.assertIn("7 (²)", installmod.question(plan))

    def test_two_plain_jobs_cannot_install_the_same_server(self):
        util.write_text(self.path, util.read_text(self.path).replace("    role: node", "    role: node\n    vps: {provider: netcup, server: 7}"))
        c = control.Control(self.path)
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "fleet_info", return_value={}), mock.patch.object(c, "_start_job") as start:
            first = c.start("setup", ["gate"])
            for name in ("gate", "sh3"):
                with self.subTest(name=name), self.assertRaisesRegex(util.KiwiError, first):
                    c.start("setup", [name])
            self.assertEqual(start.call_count, 1)
            c._release_job(start.call_args.args[0])
            c.start("setup", ["sh3"])
            self.assertEqual(start.call_count, 2)

    def test_the_address_and_disks_must_still_belong_to_the_server(self):
        saved = util.read_text(self.path).replace("vpn.example.org", "192.0.2.9").replace("server: 7", "server: rented")
        for stage in ("upload", "attachment"):
            for target in ("ucore", "coreos-ram"):
                with self.subTest(stage=stage, target=target):
                    cli.change_state(self.f, lambda s: s.clear())
                    util.write_text(self.path, saved.replace("ucore", target).replace("    role: master", "    role: master\n    ram: {scratch_disk: /dev/sda}"))
                    self.fresh()
                    client = provider()
                    server = {"id": 7, "ipv4Addresses": [{"ip": "192.0.2.9"}]}
                    client.find.side_effect = lambda _: server
                    client.disks.return_value = [{"name": "one", "storageDriver": "SATA"}]

                    def attach(sid, key):
                        client.attached_iso.return_value = key
                        server["ipv4Addresses"] = [{"ip": "192.0.2.7"}]

                    if stage == "upload":
                        client.upload_iso.side_effect = lambda *a, **kw: setattr(client.disks, "return_value", [{"name": "two", "storageDriver": "SATA"}])
                    if stage == "attachment":
                        client.attach_iso.side_effect = attach
                    rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                    self.assertEqual(rc, 1, said)
                    self.assertTrue(client.upload_iso.called)
                    # (switched off by this install: on again as it was, whatever its address is now)
                    self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)] if stage == "attachment" else [])
                    self.assertIsNone(client.attached_iso.return_value)

    def test_an_address_the_provider_does_not_list(self):
        """IPv6 (it names a prefix), an address of a network of one's own, and a server written by its number (a failover address)
        do not stop an install."""
        saved = util.read_text(self.path)
        for address, ref, warned in (("2001:db8::9", "rented", False), ("10.0.0.9", "rented", False), ("192.0.2.9", "7", True), ("192.0.2.9", "rented", True)):
            with self.subTest(address=address):
                cli.change_state(self.f, lambda s: s.clear())
                util.write_text(self.path, saved.replace("vpn.example.org", '"%s"' % address).replace("server: 7", "server: " + ref))
                self.fresh()
                client = provider()
                client.find.side_effect = lambda _: {"id": 7, "ipv4Addresses": [{"ip": "192.0.2.7"}], "ipv6Addresses": [{"networkPrefix": "2001:db8:1::"}]}
                _rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                self.assertEqual((_rc, client.upload_iso.called), (0, True), said)
                self.assertEqual(said.count("does not list %s" % address), 1 if warned else 0, said)

    def test_media_that_do_not_say_every_disk_they_wipe_are_made_again(self):
        """Made before their record named a second disk: the question would name one, and they wipe two."""
        iso = self.f.resolve_path("output/gate/gate.iso")
        rec = json.loads(util.read_text(iso + ".install"))
        for gone in ("erase", "mirror"):
            with self.subTest(gone=gone):
                util.write_text(iso + ".install", json.dumps({k: v for k, v in rec.items() if k != gone}))
                client = provider()
                rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                self.assertEqual(rc, 1, said)
                self.assertIn("Build it again", said)
                client.upload_iso.assert_not_called()
                client.power.assert_not_called()

    def test_the_provider_names_the_same_disks_in_another_order(self):
        client = provider()
        two = [{"name": "one", "storageDriver": "SATA"}, {"name": "two", "storageDriver": "SATA"}]
        client.disks.side_effect = [two] + [two[::-1]] * 9
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)

    def test_a_ram_master_comes_back_when_the_provider_answers_no_lookup(self):
        """Its new image could not be attached, and from then on the server cannot be looked up: on again with the one it ran."""
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        self.fresh()
        client = provider()
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 0)
        ran = client.attached_iso.return_value
        cli.change_state(self.f, lambda st: st["server_installs"]["netcup:7"].update(pending=False))
        self.fresh()
        client.state.side_effect = ["RUNNING"] * 9

        def attach(sid, key):
            client.find.side_effect = util.KiwiError("no answer")
            raise util.KiwiError("not attached")
        client.attach_iso.side_effect = attach
        client.power.reset_mock()
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertEqual(client.attached_iso.return_value, ran)
        self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)], said)

    def test_an_install_onto_the_disk_takes_the_iso_of_the_ram_system_before_it(self):
        """Backlog 649: its record went with the install's end, and the ISO stayed in the provider's storage on no record."""
        text = util.read_text(self.path)
        util.write_text(self.path, text.replace("ucore", "coreos-ram"))
        self.fresh()
        client = provider()
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 0)
        ran = client.attached_iso.return_value
        cli.change_state(self.f, lambda st: st["server_installs"]["netcup:7"].update(pending=False))
        util.write_text(self.path, text)
        self.fresh()
        client.stored_isos.return_value, asked = [ran, "my-rescue.iso"], []

        def state(_sid):            # (on until it is switched off; then the installer runs for two looks and powers it off)
            if not client.power.call_args or not client.power.call_args.args[1]:
                return "SHUTOFF" if client.power.call_args else "RUNNING"
            asked.append(1)
            return "RUNNING" if len(asked) < 3 else "SHUTOFF"
        client.power.reset_mock()
        client.state.side_effect = state
        client.delete_iso.reset_mock()
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)
        gone = [c.args[0] for c in client.delete_iso.call_args_list]
        self.assertIn(ran, gone)
        self.assertNotIn("my-rescue.iso", gone)
        self.assertNotIn("fallback", cli.fleet_state(self.f)["server_installs"]["netcup:7"])

    def test_a_restart_after_an_install_by_the_servers_number(self):
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram").replace("server: 7", "server: west"))
        self.fresh()
        client = provider()
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes", "--server", "7")[0], 0)
        self.assertEqual(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["ref"], "7")
        cli.change_state(self.f, lambda st: st["server_installs"]["netcup:7"].update(pending=False))
        client.state.side_effect = ["SHUTOFF"] * 4
        rc, said = run(client, "vps", "restart", self.path, "gate")
        self.assertEqual(rc, 0, said)

    def test_a_ram_restart_refuses_an_image_for_another_server_or_disk(self):
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        h = config.Fleet.load(self.path).hosts["gate"]
        image = dict(installmod.disks(h), ref="7", key="gate.iso", pending=False, media="old")
        client = provider()
        client.attached_iso.return_value = image["key"]
        for field, value in (("ref", "west"), ("disk", "/dev/vdz")):
            with self.subTest(field=field):
                old = dict(image, **{field: value})
                cli.change_state(self.f, lambda s: s.update(server_installs={"netcup:7": old}))
                with self.assertRaisesRegex(util.KiwiError, "gate.iso no longer matches"):
                    installmod.check_attached(h.fleet, client, 7, restart=True)

    def test_cleanup_waits_until_the_last_media_check(self):
        from kiwiserver import mediaexpiry
        client = provider()
        root = self.f.resolve_path("output")
        path = self.f.resolve_path("output/gate/gate.iso")
        mediaexpiry.record(root, "gate", path)
        later = mediaexpiry.created(path) + 8 * 86400

        def check(*args, **kw):
            mediaexpiry.sweep(root, now=later)
            mediaexpiry.sweep(root, now=later + 3600)
            self.assertEqual(os.path.isfile(path), not client.attach_iso.called)
        client.upload_iso.side_effect = check
        client.power.side_effect = check
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertFalse(os.path.exists(path))

    def test_a_change_during_upload_stops_before_power_off(self):
        client = provider()
        client.upload_iso.side_effect = lambda *a, **kw: util.write_text(self.path, util.read_text(self.path).replace("server: 7", "server: 8"))
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        client.power.assert_not_called()
        client.attach_iso.assert_not_called()
        self.assertTrue(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])

    def test_only_the_confirmed_iso_can_boot(self):
        client = provider()
        client.attach_iso.side_effect = lambda sid, key: setattr(client.attached_iso, "return_value", "rescue.iso")
        rc, said = run(client, "next", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertNotIn(mock.call(7, True), client.power.call_args_list)
        client.detach_iso.assert_not_called()
        client.delete_iso.assert_not_called()

    def test_a_changed_target_does_not_replace_media_with_secrets(self):
        os.unlink(self.f.resolve_path("output/gate/gate.iso.bare"))
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        real, built = cli.main, []

        def command(argv):
            if argv[0] == "build":
                built.append(argv)
                return 1
            return real(argv)
        client = provider()
        with mock.patch.object(cli, "main", command):
            rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again")
        self.assertEqual(rc, 1, said)
        self.assertEqual(built, [])
        self.assertIn("secrets", said)
        client.upload_iso.assert_not_called()

    def test_rebuild_after_an_interruption_is_possible(self):
        client = provider()
        client.upload_iso.side_effect = util.KiwiError("lost reply")
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        key = client.upload_iso.call_args.args[0]
        self.fresh()
        other = provider()
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value="server-7") as answer:
            rc, said = run(other, "vps", "install", self.path, "gate")
        self.assertEqual(rc, 0, said)
        for word in (key, "fresh", "7", "ucore", "/dev/sda", "erased"):
            self.assertIn(word, answer.call_args.args[0])
        self.assertFalse(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])

    def test_an_unanswered_question_does_not_lock_the_server(self):
        other, first, replies = provider(), provider(), []

        def answer(question):
            replies.append(run(other, "vps", "install", self.path, "gate", "--yes"))
            return "server-7"
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", answer):
            rc, said = run(first, "vps", "install", self.path, "gate")
        self.assertEqual(replies[0][0], 0, replies)
        self.assertEqual(rc, 1, said)
        first.upload_iso.assert_not_called()

    def test_the_media_go_while_the_question_is_open(self):
        client = provider()

        def answer(question):
            for at, _dirs, files in os.walk(os.path.join(os.path.dirname(self.path), "output")):
                for name in files:
                    if name.endswith((".iso", ".iso.thin")):
                        os.unlink(os.path.join(at, name))
            return "server-7"
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", answer):
            rc, said = run(client, "vps", "install", self.path, "gate")
        self.assertEqual(rc, 1, said)
        self.assertIn("its install media are gone", said)
        client.upload_iso.assert_not_called()

    def test_disk_changes_while_the_question_is_open(self):
        client = provider()
        def answer(question):
            self.assertIn("/dev/sda", question)
            util.write_text(self.path, util.read_text(self.path).replace("/dev/sda", "auto"))
            return "server-7"
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", answer):
            rc, said = run(client, "vps", "install", self.path, "gate")
        self.assertEqual(rc, 1, said)
        client.upload_iso.assert_not_called()

    def test_changed_bytes_in_the_upload_do_not_reach_the_server(self):
        # Leave the file and its times alone. Only the bytes read at one of the two checks are different.
        storage = netcup.Netcup(self.f.resolve_path("secrets/netcup.token"))

        def send(method, url, data, headers):
            self.assertEqual(data.read(), b"bad")
            return 200, b""

        for when in ("before", "during"):
            client = provider()
            client.upload_iso.side_effect = storage.upload_iso
            reads = [io.BytesIO(b"bad")] if when == "before" else [io.BytesIO(b"iso"), io.BytesIO(b"bad")]
            with self.subTest(when=when), mock.patch.object(storage, "user_id", return_value=7), \
                    mock.patch.object(storage, "api", return_value={"presignedUrl": "test"}), mock.patch.object(storage, "_http", send), \
                    mock.patch.object(netcup.thin, "open_media", side_effect=reads):
                rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                self.assertEqual(rc, 1, said)
                self.assertIn("changed", said)
                self.assertEqual(client.upload_iso.called, when == "during")
                client.attach_iso.assert_not_called()
                client.power.assert_not_called()

    def test_media_replaced_in_the_queue_need_a_new_question(self):
        util.write_text(self.path, util.read_text(self.path).replace("    role: master", "    role: master\n    install: {over_vpn: true}"))
        c = control.Control(self.path)
        self.enterContext(mock.patch.object(c, "locked", return_value=False))
        commands = []
        gate = {"name": "gate", "phase": "install", "hostname": "gate.kiwi", "over_vpn": True, "provider": "netcup"}
        with mock.patch.object(c, "fleet_info", return_value={"hosts": [gate]}), mock.patch.object(c, "has_vpn", return_value=True), \
                mock.patch.object(c, "control_machine", return_value="sh3"), mock.patch.object(c, "join_group") as group, \
                mock.patch.object(c, "_run", side_effect=lambda meta, argv, secret: commands.append(argv[len(c.kiwi):])):
            c.start("setup", ["gate"], again=True, wait=True)
            group.assert_not_called()
            os.remove(self.f.resolve_path("output/gate/gate.iso"))
            real, built = cli.main, []

            def command(argv):
                if argv[0] == "build":
                    built.append(argv)
                    return 1
                return real(argv)
            with mock.patch.object(cli, "main", command):
                rc, said = run(provider(), *commands[0])
            self.assertEqual(rc, 1, said)
            self.assertEqual(built, [])
            c.start("setup", ["gate"], again=True, wait=True)
            group.assert_called_once()

    def test_a_download_brings_its_own_id(self):
        api = mock.Mock()
        path = self.f.resolve_path("output/gate/gate.iso")
        data = "another image"
        import hashlib
        sha = hashlib.sha256(data.encode()).hexdigest()
        api.call.return_value = (200, {"state": "ready", "file": "gate.iso", "sha256": sha, "media_id": "fresh"})
        api.fetch.side_effect = lambda _, dest, progress: util.write_text(dest, data) or len(data)
        with mock.patch.object(controlsync, "run_api", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, None)):
            controlsync.media_api(self.f.dir, "fleet.yaml", "gate", self.f.resolve_path("output"))
            self.assertEqual(util.read_text(path), data)
            self.assertEqual(installmod.media_id(path), "fresh")
            api.call.return_value[1].pop("media_id")
            controlsync.media_api(self.f.dir, "fleet.yaml", "gate", self.f.resolve_path("output"))
            self.assertEqual(installmod.media_id(path), "")
            self.assertFalse(os.path.exists(path + ".bare"))

    def test_a_bad_download_record_leaves_the_old_media_alone(self):
        api = mock.Mock()
        path = self.f.resolve_path("output/gate/gate.iso")
        api.fetch.side_effect = lambda _, dest, progress: util.write_text(dest, "new image")
        import hashlib
        sha = hashlib.sha256(b"new image").hexdigest()
        for rec in (["broken"], [], "no", False, {"id": "new", "name": "gate", "sha256": "another"}):
            api.call.return_value = (200, {"state": "ready", "file": "gate.iso", "sha256": sha, "media_id": "new", "install": rec})
            with self.subTest(rec=rec), mock.patch.object(controlsync, "run_api", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, None)):
                with self.assertRaises(util.KiwiError):
                    controlsync.media_api(self.f.dir, "fleet.yaml", "gate", self.f.resolve_path("output"))
                self.assertEqual(util.read_text(path), "iso")
                self.assertTrue(installmod.built(path)["bare"])

    def test_ram_media_keep_the_disk_they_were_made_for(self):
        path = self.f.resolve_path("output/gate/gate.iso")
        saved = util.read_text(self.path).replace("ucore", "coreos-ram")
        util.write_text(self.path, saved.replace("    role: master", "    role: master\n    ram: {scratch_disk: /dev/vda}"))
        h = config.Fleet.load(self.path).hosts["gate"]
        out = cli.Outputs(self.f.resolve_path("output"), h)
        with mock.patch.object(cli.ram_t, "host_key", return_value=("private", "public")):
            util.write_text(out.ign, json.dumps(cli.ram_t.build_butane(h)))
        with mock.patch.object(cli.Renderer, "render", return_value=(out, [out.ign])), \
                mock.patch.object(cli.ram_t, "iso", side_effect=lambda tc, host, ign, iso, cache: util.write_text(iso, util.read_text(ign))):
            cli.Renderer(h.fleet, {}, self.f.resolve_path("output"), None, {}).build(h, self.f.dir)
        self.assertIn("/dev/vda", util.read_text(path))
        util.write_text(self.path, saved)
        client = provider()
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertNotIn("disk stays", said)
        client.upload_iso.assert_not_called()

    def test_two_media_folders_share_the_render_until_the_iso_is_made(self):
        import concurrent.futures
        h = self.f.hosts["gate"]
        h.target = "coreos-ram"
        out = self.f.resolve_path("render")
        first, other = [cli.Renderer(self.f, {}, out, None, {}, self.f.resolve_path(name)) for name in ("one", "two")]

        def render(renderer, host):
            o = cli.Outputs(out, host, renderer.media_dir)
            util.write_text(o.ign, "first" if renderer is first else "other")
            return o, [o.ign]

        def make(tc, host, ign, iso, cache):
            # Try a second render without waiting for the first build to let go.
            with concurrent.futures.ThreadPoolExecutor(1) as pool, contextlib.suppress(util.LockBusy):
                pool.submit(other.render, h).result()
            util.write_text(iso, util.read_text(ign))

        lock = util.dir_lock
        with mock.patch.object(util, "dir_lock", lambda d, name, **kw: lock(d, name, **dict(kw, timeout=0))), \
                mock.patch.object(cli.Renderer, "_render", render), mock.patch.object(cli.ram_t, "iso", make):
            o = first.build(h, self.f.dir)
            self.assertEqual(util.read_text(o.iso), "first")
            self.assertEqual(util.read_text(other.render(h)[0].ign), "other")


    def test_a_build_needs_this_renders_ignition(self):
        original = util.read_text(self.path)
        for target in ("coreos-ram", "ucore"):
            util.write_text(self.path, original.replace("ucore", target))
            h = config.Fleet.load(self.path).hosts["gate"]
            out = cli.Outputs(self.f.resolve_path("output"), h)
            util.write_text(out.ign, "erase /dev/vda")
            util.write_text(out.script, "KS_STACK=0")
            with self.subTest(target=target), mock.patch.object(cli.Renderer, "render", return_value=(out, [out.bu])), \
                    mock.patch.object(cli.ram_t, "iso") as ram, mock.patch.object(cli.isomod, "coreos_iso", side_effect=lambda *a: util.write_text(out.iso, "bad")) as disk, \
                    mock.patch.object(cli.isomod, "room_for"):
                with self.assertRaisesRegex(util.KiwiError, "Ignition"):
                    cli.Renderer(h.fleet, {}, self.f.resolve_path("output"), None, {}).build(h, self.f.dir)
                ram.assert_not_called()
                disk.assert_not_called()
                self.assertEqual(util.read_text(out.iso), "iso")

    def test_last_provider_answer_precedes_the_last_check(self):
        original = util.read_text(self.path)
        for target in ("ucore", "coreos-ram"):
            with self.subTest(target=target):
                cli.change_state(self.f, lambda s: s.clear())
                util.write_text(self.path, original.replace("ucore", target))
                self.fresh()
                client = provider()
                def attached(sid):
                    if client.attach_iso.called:
                        fleetstate.receive(self.f.dir, [["set", ["applied", "gate"], 42]])
                    return client.attached_iso.return_value
                client.attached_iso.side_effect = attached
                rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                self.assertEqual(rc, 1, said)
                self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)])
                client.detach_iso.assert_called_once_with(7)
                self.assertIsNone(client.attached_iso.return_value)

    def test_ram_rollback_uses_the_original_server_when_its_provider_changes(self):
        text = util.read_text(self.path).replace("ucore", "coreos-ram")
        util.write_text(self.path, text)
        self.fresh()
        client = provider()
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 0)
        old = client.attached_iso.return_value
        self.fresh()
        client.power.reset_mock()

        def change(sid, key):
            client.attached_iso.return_value = key
            util.write_text(self.path, text.replace("netcup, server: 7", "shed, server: east"))
        client.attach_iso.side_effect = change
        with mock.patch.dict(providers.PROVIDERS, shed=providers.Provider()):
            rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertEqual(client.attached_iso.return_value, old)
        self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)], said)

    def test_a_replacement_cannot_consume_the_original_servers_recovery(self):
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram").replace("server: 7", "server: 8"))
        self.fresh()
        rec = dict(server=7, phase="switch", off=True, new="kiwi-gate-100.iso", old="kiwi-gate-90.iso")
        cli.change_state(self.f, lambda s: s.update(os_image={"gate": rec.copy()}))
        client = provider()
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertEqual(client.power.call_args_list, [mock.call(8, False), mock.call(8, True)])
        self.assertEqual(cli.fleet_state(self.f)["os_image"]["gate"], rec)
        client.delete_iso.assert_not_called()

    def test_failed_ram_start_restores_only_kiwis_previous_image(self):
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        self.fresh()
        first = provider()
        self.assertEqual(run(first, "vps", "install", self.path, "gate", "--yes")[0], 0)
        old = first.attached_iso.return_value
        for at, previous in enumerate((old, "rescue.iso"), 1):
            with self.subTest(previous=previous):
                self.fresh()
                client = provider()
                client.attached_iso.return_value = previous
                def attach(sid, key):
                    client.attached_iso.return_value = key
                    fleetstate.receive(self.f.dir, [["set", ["applied", "gate"], at]])
                client.attach_iso.side_effect = attach
                rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                self.assertEqual(rc, 1, said)
                client.detach_iso.assert_called_once_with(7)
                self.assertEqual(client.attached_iso.return_value, old if previous == old else None)
                self.assertEqual(client.power.call_args_list, [mock.call(7, False)] + ([mock.call(7, True)] if previous == old else []))
                client.delete_iso.assert_not_called()

    def test_a_ram_master_whose_start_was_not_confirmed_gets_a_new_image(self):
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        self.fresh()
        client = provider()
        client.power.side_effect = lambda sid, on: (_ for _ in ()).throw(util.KiwiError("lost reply")) if on else None
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        first = client.attached_iso.return_value
        self.assertTrue(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])
        other = provider()
        other.attached_iso.return_value = first
        rc, said = run(other, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertNotEqual(other.attached_iso.return_value, first)
        other.delete_iso.assert_called_once_with(first)
        self.assertFalse(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])

    def test_a_finished_ram_image_and_its_fallback_keep_their_scratch_setting(self):
        saved = util.read_text(self.path).replace("ucore", "coreos-ram")
        util.write_text(self.path, saved.replace("    role: master", "    role: master\n    ram: {scratch_disk: /dev/vda}"))
        self.fresh()
        first = provider()
        self.assertEqual(run(first, "vps", "install", self.path, "gate", "--yes")[0], 0)
        old = first.attached_iso.return_value
        util.write_text(self.path, saved)
        client = provider()
        client.attached_iso.return_value = old
        rc, said = run(client, "vps", "restart", self.path, "gate")
        self.assertEqual(rc, 1, said)
        client.power.assert_not_called()
        self.fresh()
        client.attach_iso.side_effect = util.KiwiError("refused")
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        client.power.assert_called_once_with(7, False)
        self.assertEqual(client.attached_iso.return_value, old)
        self.assertEqual(run(client, "vps", "restart", self.path, "gate")[0], 1)
        client.power.assert_called_once_with(7, False)


    def test_a_record_from_before_the_erased_disks_were_noted(self):
        """A RAM master that an earlier version installed restarts as before; one with a disk to erase that nobody was told of does not match."""
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        h = cli.config.Fleet.load(self.path).hosts["gate"]
        self.assertLessEqual({"erase", "mirror"}, set(installmod.disks(h)))
        old = {k: v for k, v in installmod.disks(h).items() if k not in ("erase", "mirror")}
        self.assertTrue(installmod.matches(h, old))
        with mock.patch.object(installmod, "disks", return_value=dict(old, erase=["/dev/sdb"], mirror=[])):
            self.assertFalse(installmod.matches(h, old))

    def test_a_pending_ram_image_cannot_erase_a_removed_scratch_disk(self):
        saved = util.read_text(self.path).replace("ucore", "coreos-ram")
        scratch = saved.replace("    role: master", "    role: master\n    ram: {scratch_disk: /dev/vda}")
        util.write_text(self.path, scratch)
        self.fresh()
        client = provider()
        def attach(sid, key):
            client.attached_iso.return_value = key
            util.write_text(self.path, saved)
        client.attach_iso.side_effect = attach
        client.detach_iso.side_effect = util.KiwiError("away")
        self.assertEqual(run(client, "vps", "install", self.path, "gate", "--yes")[0], 1)
        rc, said = run(client, "vps", "restart", self.path, "gate")
        self.assertEqual(rc, 1, said)
        self.assertIn(client.attached_iso.return_value, said)
        self.assertEqual(client.power.call_args_list, [mock.call(7, False)])
        client.detach_iso.assert_called_once_with(7)
        # A change can arrive while the provider tells us whether the server is on.
        util.write_text(self.path, scratch)
        client.state.side_effect = lambda sid: util.write_text(self.path, saved) or "SHUTOFF"
        self.assertEqual(run(client, "vps", "restart", self.path, "gate")[0], 1)
        self.assertNotIn(mock.call(7, True), client.power.call_args_list)
        util.write_text(self.path, scratch)
        client.state.side_effect = ["SHUTOFF"]
        self.assertEqual(run(client, "vps", "restart", self.path, "gate")[0], 0)
        client.power.assert_called_with(7, True)

    def test_a_disk_installer_cannot_boot_as_a_ram_image(self):
        util.write_text(self.path, util.read_text(self.path).replace("ucore", "coreos-ram"))
        client = provider()
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        client.upload_iso.assert_not_called()

    def test_next_builds_the_ram_image_it_named_and_keeps_a_persons_iso(self):
        # The file here is a disk installer. The answer is for a new RAM image without scratch storage.
        original, real, sent = util.read_text(self.path), cli.main, []
        util.write_text(self.path, original.replace("ucore", "coreos-ram"))
        path = self.f.resolve_path("output/gate/gate.iso")

        def command(argv):
            if argv[0] == "build":
                h = config.Fleet.load(self.path).hosts["gate"]
                with mock.patch.object(cli.ram_t, "host_key", return_value=("private", "public")):
                    util.write_text(path, json.dumps(cli.ram_t.build_butane(h)))
                installmod.made(h, path)
                return 0
            return real(argv)
        client = provider()
        client.attached_iso.return_value = "my-rescue.iso"
        client.upload_iso.side_effect = lambda key, media, **kw: sent.append(util.read_text(media))
        with mock.patch.object(cli, "main", command):
            rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again")
        self.assertEqual(rc, 0, said)
        self.assertIn("new install media", said)
        self.assertIn("disk stays as it is", said)
        self.assertIn(cli.ram_t.HOST_KEY, sent[0])
        self.assertNotIn(cli.ram_t.SCRATCH_SCRIPT_PATH, sent[0])
        client.delete_iso.assert_not_called()

    def test_a_ram_server_needs_a_question_before_installing_to_disk(self):
        original = util.read_text(self.path)
        util.write_text(self.path, original.replace("ucore", "coreos-ram"))
        self.fresh()
        self.assertEqual(run(provider(), "vps", "install", self.path, "gate", "--yes")[0], 0)
        util.write_text(self.path, original)
        self.fresh()
        client = provider()
        rc, said = run(client, "next", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn("--install-again", said)
        client.upload_iso.assert_not_called()

    def test_two_processes_from_upload_through_the_last_start(self):
        other = self.network(self.f.resolve_path("another"))
        first, pipe = self.start(self.path, stop=True)
        for step in ("upload", "off", "on", "on"):
            self.assertEqual(self.heard(pipe), step)
            self.assertEqual(cli.fleet_state(self.f).get("installed_media"), {"gate": "new"})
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

    def test_the_host_and_container_share_the_lock(self):
        first, pipe = self.start(self.path, stop=True)
        self.assertEqual(self.heard(pipe), "upload")
        other = provider()
        # The container has its own abstract sockets, even though its /fleet is the host's network folder.
        with mock.patch.object(cli.socket, "socket"):
            rc, said = run(other, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertIn(str(first.pid), said)
        other.upload_iso.assert_not_called()

    def test_killed_during_upload(self):
        first, pipe = self.start(self.path, stop=True)
        self.assertEqual(self.heard(pipe), "upload")
        rc, said, uploads, powers = self.heard(self.start(self.path)[1])
        self.assertEqual((rc, uploads, powers), (1, 0, 0), said)
        first.kill()
        first.join(5)
        self.assertFalse(first.is_alive())
        self.assertIn("installed_media", cli.fleet_state(self.f))
        self.fresh()
        rc, said, uploads, powers = self.heard(self.start(self.path)[1])
        self.assertEqual((rc, uploads, powers), (0, 1, 3), said)

    def test_uploads_in_the_same_second(self):
        with mock.patch.object(cli.time, "time", return_value=1000):
            h = self.f.hosts["gate"]
            self.assertNotEqual(cli._iso_key(h), cli._iso_key(h))

    def test_recovery_with_only_a_server_number(self):
        gate = self.f.hosts["gate"]
        gate.cfg["vps"] = {"server": 7}
        self.assertEqual(recovery.rebuild_commands(gate, "fleet.yaml"), "kiwi-server next fleet.yaml gate --install-again")
        self.assertIn("server 7 (vpn.example.org)", installmod.question(installmod.saved(self.path, "gate")))
        known = roles.discover()
        checks = recovery.master_checks(self.f, known, {}, {}, "fleet.yaml")
        self.assertIn("netcup", next(c for c in checks if c["id"] == "master-install:gate")["line"])
        gate.target = "coreos-ram"
        cases = recovery.cases(self.f, known, None, {}, {}, "fleet.yaml")
        master = next(c for c in cases if c["id"] == "master")
        self.assertIn("vps.server", master["you"].split(". ")[0])
        self.assertIn("vps.server", master["how"][0]["line"])
        self.assertNotIn("--yes", json.dumps(cases))
        self.assertIn("netcup", master["how"][1]["line"])
        self.assertIn("RAM", master["how"][1]["info"])
        self.assertNotIn("Everything on that server", master["you"])
        gate.cfg["vps"]["provider"] = "elsewhere"
        self.assertIn("kiwi-server build", recovery.rebuild_commands(gate, "fleet.yaml"))
        # a network without a master has no VPN, so no device on it that could be lost (backlog 728)
        self.assertIn("device", [c["id"] for c in cases])
        del self.f.hosts["gate"]
        cases = recovery.cases(self.f, known, None, {}, {}, "fleet.yaml")
        self.assertNotIn("device", [c["id"] for c in cases])
        self.assertNotIn("your VPN", json.dumps(cases))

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

    def test_record_survives_an_early_failure(self):
        for old in ({}, {"gate": "older"}):
            for failure in ("upload_iso", "state", "power", "attach_iso"):
                with self.subTest(old=old, failure=failure):
                    cli.change_state(self.f, lambda s: (s.clear(), s.update(installed_media=old)))
                    client = provider()
                    getattr(client, failure).side_effect = util.KiwiError("away")
                    rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
                    self.assertEqual(rc, 1, said)
                    self.assertIn("away", said)
                    self.assertEqual(cli.fleet_state(self.f)["installed_media"], {"gate": "new"})
                    old_install = cli.fleet_state(self.f)["server_installs"]["netcup:7"]
                    self.assertTrue(old_install["pending"])
                    self.assertEqual(old_install["key"], client.upload_iso.call_args.args[0])
                    self.assertEqual(mock.call(7, True) in client.power.call_args_list, failure == "attach_iso")
                    self.assertIsNone(client.attached_iso.return_value)

    def test_a_lost_answer_to_start_keeps_the_record(self):
        client = provider()
        client.power.side_effect = [None, util.KiwiError("lost answer")]
        rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        self.assertEqual(cli.fleet_state(self.f)["installed_media"], {"gate": "new"})
        old = cli.fleet_state(self.f)["server_installs"]["netcup:7"]
        self.assertTrue(old["pending"])
        self.assertEqual(old["key"], client.attached_iso.return_value)
        client.power.reset_mock()
        self.assertEqual(run(client, "vps", "restart", self.path, "gate")[0], 1)
        client.power.assert_not_called()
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
        client.power.assert_not_called()
        client.upload_iso.assert_not_called()
        self.assertEqual(cli.fleet_state(self.f), {"installed_media": {"gate": "older"}, "applied": {"gate": 1}})

    def test_failure_to_save_the_outbox_stops_the_install(self):
        client = provider()
        with mock.patch.object(fleetstate, "kept_elsewhere", return_value=True), mock.patch.object(fleetstate, "_set_outbox", side_effect=OSError("full disk")):
            rc, said = run(client, "vps", "install", self.path, "gate", "--yes")
        self.assertEqual(rc, 1, said)
        client.power.assert_not_called()
        client.upload_iso.assert_not_called()

    def test_between_next_and_vps(self):
        real = cli.main
        for key in ("installed_media", "applied"):
            cli.change_state(self.f, lambda s: s.clear())
            client = provider()

            value = "other" if key == "installed_media" else 42

            def meanwhile(argv):
                if argv[:2] == ["vps", "install"]:
                    cli.change_state(self.f, lambda s: s.update({key: {"gate": value}}))
                return real(argv)
            with mock.patch.object(cli, "main", meanwhile):
                rc, said = run(client, "next", self.path, "gate", "--yes")
            self.assertEqual(rc, 1, said)
            client.upload_iso.assert_not_called()
            self.assertIn("--set-up", said)
            self.assertEqual(cli.fleet_state(self.f)[key]["gate"], value)
            rc, said = run(client, "next", self.path, "gate", "--yes", "--install-again")
            self.assertEqual(rc, 0, said)
            client.upload_iso.assert_called_once()

    def test_another_change_right_before_boot(self):
        for key in ("installed_media", "applied"):
            cli.change_state(self.f, lambda s: s.clear())
            client = provider()

            value = "another" if key == "installed_media" else 42

            def attached(_sid, iso):
                client.attached_iso.return_value = iso
                fleetstate.receive(self.f.dir, [["set", [key, "gate"], value]])
            client.attach_iso.side_effect = attached
            rc, said = run(client, "next", self.path, "gate", "--yes")
            self.assertEqual(rc, 1, said)
            self.assertEqual(client.power.call_args_list, [mock.call(7, False), mock.call(7, True)])
            self.assertIsNone(client.attached_iso.return_value)
            client.detach_iso.assert_called_once_with(7)
            self.assertEqual(cli.fleet_state(self.f)[key], {"gate": value})
            self.assertTrue(cli.fleet_state(self.f)["server_installs"]["netcup:7"]["pending"])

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
        ns = dict(os=os, Adw=self.adw, Gtk=self.gtk, GLib=mock.Mock(), uimod=ui, providersmod=providers, systems=targets, installmod=installmod, machtable=machtable, KiwiError=util.KiwiError, long_row=self.row, said_label=mock.Mock())
        tree = ast.parse(util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui")))
        classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
        nodes = [classes["RebuildDialog"]] + [n for n in classes["Window"].body if isinstance(n, ast.FunctionDef)
                                               and n.name in ("guide_step", "stick_button", "ask_stick", "install_at", "set_up_in_a_minute", "after_spawn")]
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "kiwi-server-gui", "exec"), ns)
        self.ns = ns
        self.win = mock.Mock(status={"gate": {"provider": "netcup", "role": "master", "modules": ["backup"]}})
        self.win.phase_of.return_value = "build"
        self.win.when_back.return_value = False         # (its window is not locked)
        self.win.install_at.side_effect = lambda *a: self.ns["install_at"](self.win, *a)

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

    def test_the_follow_up_never_carries_the_install_answer(self):
        self.win.doc.path = "network"
        self.win.doc.hosts.return_value = ["gate"]
        self.win.busy, self.win._setup_tries = False, {}
        self.ns["set_up_in_a_minute"](self.win, ["next", "network", "gate", "--yes", "--install-again", "--confirmed=old"])
        self.ns["GLib"].timeout_add_seconds.call_args.args[1]()
        self.assertEqual(self.win.spawn.call_args.args[0], ["next", "network", "gate", "--yes", "--set-up"])

    def test_the_install_dialog_needs_no_login_for_a_nickname(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = path = TestInstall.network(self, folder)
        util.write_text(path, util.read_text(path).replace("server: 7", "server: west"))
        os.unlink(os.path.join(folder, "secrets", "netcup.token"))
        with mock.patch.object(providers.Netcup, "find", side_effect=AssertionError("asked while drawing")):
            self.ns["install_at"](self.win, "gate")
        self.assertIn("server west", self.adw.AlertDialog.call_args.kwargs["body"])
        self.adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
        client = provider()
        client.login.return_value = iter([{"code": "choose", "show": "https://example.org"}, {"token": "saved"}])
        rc, said = run(client, *self.win.spawn.call_args.args[0])
        self.assertEqual(rc, 0, said)
        client.login.assert_called_once()
        client.upload_iso.assert_called_once()

    def test_a_yes_in_either_dialog_is_for_the_saved_server_only(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = path = os.path.join(folder, "fleet.yaml")
        self.win.status["gate"].update(target="coreos-ram", scratch_disk="")
        for rebuild in (False, True):
            with self.subTest(rebuild=rebuild):
                TestInstall.network(self, folder)
                if rebuild:
                    self.ns["RebuildDialog"](self.win, "gate").install("netcup")
                else:
                    self.ns["install_at"](self.win, "gate", "netcup")
                words = self.adw.AlertDialog.call_args.kwargs["body"]
                self.assertIn("erased", words)
                self.assertIn("/dev/sda", words)
                self.assertIn("7", words)
                util.write_text(path, util.read_text(path).replace("server: 7", "server: 8"))
                self.adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
                client = provider()
                argv = self.win.spawn.call_args.args[0]
                with mock.patch.dict(os.environ, KIWI_NAMES="1"):
                    rc, said = run(client, *argv)
                self.assertEqual(rc, 1, said)
                client.upload_iso.assert_not_called()
                self.win.areas_stale, self.win._after_spawn = set(), None
                self.ns["told"] = util.told
                self.ns["after_spawn"](self.win, rc, util.said(said), argv)
                self.assertIn("server 8", self.adw.AlertDialog.call_args.kwargs["body"])

    def test_ram_in_the_guide_and_rebuild(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = path = TestInstall.network(self, folder)
        saved = util.read_text(path)
        for target, scratch, words in (("coreos-ram", "", "disk stays as it is"), ("coreos-ram", "/dev/vda", "/dev/vda"),
                                       ("coreos", "", "Everything on that server is erased")):
            util.write_text(path, saved.replace("ucore", target).replace("    role: master", "    role: master\n    ram: {scratch_disk: '%s'}" % scratch))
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

    def test_the_guide_checks_the_iso_before_suggesting_a_stick(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = path = TestInstall.network(self, folder)
        self.win.phase_of.return_value = "install"
        self.win.status["gate"].pop("provider")
        self.win.media_file.return_value = os.path.join(folder, "output", "gate", "gate.iso")
        self.win.doc.get.return_value = "poweroff"
        for matches in (True, False):
            if not matches:
                util.write_text(path, util.read_text(path).replace("/dev/sda", "/dev/vda"))
            words, label, _act = self.ns["guide_step"](self.win, "gate")
            self.assertEqual(label, "Set up")
            self.assertEqual("Write stick" in str(words), matches)
            self.assertEqual("Make them again" in str(words), not matches)

    def test_the_guide_of_a_board_asks_for_no_new_media(self):
        """A board's disk image has no record of its build beside it: every board was told to make its media again."""
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = TestInstall.network(self, folder)
        self.win.phase_of.return_value = "install"
        self.win.status["gate"].pop("provider")
        self.win.media_file.return_value = image = os.path.join(folder, "output", "gate", "gate.img.xz")
        util.write_text(image, "image")
        self.win.doc.get.return_value = "poweroff"
        words, label, _act = self.ns["guide_step"](self.win, "gate")
        self.assertEqual(label, "Set up")
        self.assertNotIn("Make them again", str(words))
        self.assertIsNotNone(self.ns["stick_button"](self.win, "gate"))

    def test_the_stick_writer_cannot_lose_the_approved_sum(self):
        from test_flatpak import Drives
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = TestInstall.network(self, folder)
        iso = os.path.join(folder, "output", "gate", "gate.iso")
        self.gtk.DropDown.new_from_strings.return_value.get_selected.return_value = 0
        self.ns["ask_stick"](self.win, "gate", iso, [("/dev/sdb", "stick")], {})
        self.adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
        self.win.spawn.assert_not_called()              # (which drive it is was not known: nothing is written)
        about = cli.stickmod.about(["/dev/sdb"], bus=Drives(os.path.join(folder, "stick")))
        self.ns["ask_stick"](self.win, "gate", iso, [("/dev/sdb", "stick")], about)
        self.adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
        args = cli.build_parser().parse_args(self.win.spawn.call_args.args[0])
        self.assertEqual(args.drive, about["/dev/sdb"][2])
        util.write_text(iso, "bad")
        os.unlink(iso + ".install")
        bus = Drives(os.path.join(folder, "stick"))
        with mock.patch.object(cli.stickmod, "Bus", return_value=bus), mock.patch.object(cli.stickmod, "usb_sticks", return_value=[]):
            with self.assertRaises(util.KiwiError):
                cli.cmd_stick(args)
        self.assertEqual((bus.unmounted, bus.opened), ([], []))


    def test_a_stick_with_something_on_it_is_written_only_with_its_name_typed(self):
        class Entry:
            def __init__(self):
                self.text, self.visible = "", True
                self.set_text, self.get_text = lambda t: setattr(self, "text", t), lambda: self.text
                self.set_visible, self.get_visible = lambda v: setattr(self, "visible", v), lambda: self.visible
                self.set_placeholder_text = self.connect = mock.Mock()
        entry, dlg, pick = Entry(), self.adw.AlertDialog.return_value, self.gtk.DropDown.new_from_strings.return_value
        self.gtk.Entry.return_value = entry
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = TestInstall.network(self, folder)
        sticks = [("/dev/sdb", "full"), ("/dev/sdc", "new")]
        about = {"/dev/sdb": ("b", "", "1", ["STICK (vfat)"]), "/dev/sdc": ("c", "", "2", [])}
        pick.get_selected.return_value = 0
        self.ns["ask_stick"](self.win, "gate", os.path.join(folder, "output", "gate", "gate.iso"), sticks, about)
        enabled = lambda: dlg.set_response_enabled.call_args.args
        self.assertEqual((entry.visible, enabled()), (True, ("go", False)))
        self.assertIn("On it: STICK (vfat).", dlg.set_body.call_args.args[0])
        changed = next(c.args[1] for c in entry.connect.call_args_list if c.args[0] == "changed")
        for text, ok in (("sdc", False), ("sd", False), ("sdb", True)):
            entry.text = text
            changed()
            self.assertEqual(enabled(), ("go", ok), text)
        pick.get_selected.return_value = 1          # the empty one: no name; what was typed for the other is gone
        next(c.args[1] for c in pick.connect.call_args_list if c.args[0] == "notify::selected")()
        self.assertEqual((entry.visible, entry.text, enabled()), (False, "", ("go", True)))
        pick.get_selected.return_value = 0
        next(c.args[1] for c in pick.connect.call_args_list if c.args[0] == "notify::selected")()
        self.assertEqual((entry.visible, enabled()), (True, ("go", False)))

    def test_only_writing_the_stick_checks_the_bytes(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.win.doc.path = TestInstall.network(self, folder)
        self.win.phase_of.return_value = "install"
        self.win.status["gate"].pop("provider")
        self.win.media_file.return_value = iso = os.path.join(folder, "output", "gate", "gate.iso")
        self.gtk.DropDown.new_from_strings.return_value.get_selected.return_value = 0
        with mock.patch.object(installmod.thin, "open_media", return_value=io.BytesIO(b"bad")) as opened:
            self.assertIn("Write stick", str(self.ns["guide_step"](self.win, "gate")[0]))
            self.assertIsNotNone(self.ns["stick_button"](self.win, "gate"))
            self.ns["ask_stick"](self.win, "gate", iso, [("/dev/sdb", "stick")], {})
            opened.assert_not_called()
            self.adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
            opened.assert_called_once_with(iso)
            self.win.toast.assert_called_once_with(installmod.MAKE_AGAIN, "warning")
            self.win.spawn.assert_not_called()
