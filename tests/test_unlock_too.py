"""A person's restart of a machine reached at boot through a master."""
import contextlib
import io
import json
import os
import subprocess
import time
from unittest import mock

import test_kiwiserver as t
from kiwiserver import bootrelay, cli, control, tangkeys, unlock, util


class TestUnlockToo(t.Base):
    def setUp(self):
        super().setUp()
        self.node = dict(target="debian", debian={"encrypt": True}, unlock={"ssh": True},
                         network={"dhcp": False, "address": "192.168.3.4/24"})
        self.parser = cli.build_parser()
        self.f = self.network()
        self.c = self.control()
        self.waiting = set()
        self.sent = []
        self.enterContext(mock.patch.object(unlock, "ways_in", lambda h, address=None, port=None, tunnels=True:
                                            [(h.name + "-boot", 22, "master")] if tunnels else []))
        self.enterContext(mock.patch.object(unlock.remote, "_answers", lambda a, p: a[:-5] in self.waiting))
        self.proof = self.enterContext(mock.patch.object(unlock, "_proves_boot_key", return_value=True))
        self.enterContext(mock.patch.object(bootrelay, "tunnel_doubt", return_value=""))
        self.enterContext(mock.patch.object(unlock, "_send_password", self.send))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def network(self, mode="automatic", paused=False):
        for name in ("pear", "fig"):
            t.write(os.path.join(self.tmp, "secrets", "luks", name + ".key"), name + "-key\n")
        return self.fleet({"defaults": self.base_defaults(unlock={"paused": paused, "at_boot": mode}),
                           "hosts": {"lime": {"role": "node", "node": {"modules": ["control"]}},
                                     "pear": self.node, "fig": self.node}})

    def control(self):
        c = control.Control(self.f.path, run_dir=os.path.join(self.tmp, "ram"), kiwi_cmd=["kiwi"])

        def start(action, hosts, user, at):
            self.assertEqual((action, user, at), ("unlock", "control", "no-emergency"))
            cli.cmd_unlock(self.parser.parse_args(c.argv(action, hosts, at=at)[1:]))
            return "job"
        c.start = start
        return c

    def send(self, host, runner, argv, key):
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.sent.append((argv[-2], key))
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def reboot(self, *names):
        cli.unlock_disks(self.f, {}, names, restart=True)
        for name in names:
            t.write(os.path.join(self.c.reports_dir, name + ".last"), json.dumps({"reason": "reboot"}))

    def power(self, *args):
        out = io.StringIO()
        with mock.patch("kiwiserver.power.run"), contextlib.redirect_stdout(out):
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, *args]))
        return out.getvalue()

    def assert_still_locked(self):
        self.waiting.add("pear")
        self.assertEqual(self.c._open_beside_jobs(), [])
        self.assertFalse(self.sent)

    def test_one_password_when_the_boot_key_answers(self):
        for mode, paused in (("automatic", False), ("on-demand", False), ("planned", False), ("automatic", True)):
            with self.subTest(mode=mode, paused=paused):
                self.f = self.network(mode, paused)
                self.assertFalse(unlock.opened_unasked(self.f.hosts["pear"]))
                self.reboot("pear")
                self.assertEqual(self.c._open_beside_jobs(), [])
                self.waiting.add("pear")
                self.assertEqual(self.c._open_beside_jobs(), ["job"])
                self.assertEqual(self.c._open_beside_jobs(), [])
                self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])
                self.sent.clear()
                self.waiting.clear()

    def test_only_one_send_if_it_already_waits(self):
        self.waiting.add("pear")
        self.reboot("pear")
        self.c._open_beside_jobs()
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_power_off_takes_back_the_request(self):
        self.reboot("pear")
        cli.mark_off(self.f, "pear", True)
        self.assert_still_locked()

    def test_a_later_pause_takes_back_the_request(self):
        self.reboot("pear")
        with mock.patch.object(cli, "_settle"):
            cli.set_pause(self.f, {}, True)
        self.assert_still_locked()

    def test_the_control_node_sees_a_later_change_on_disk(self):
        self.reboot("pear", "fig")
        cli.change_state(self.f, lambda st: st.update(off={"pear": int(time.time())}))
        self.assert_still_locked()
        self.network(paused=True)
        self.waiting.add("fig")
        self.assert_still_locked()

    def test_a_job_without_a_status_file_yet(self):
        self.reboot("pear")
        self.waiting.add("pear")
        with mock.patch.object(self.c, "locked", return_value=False), self.c.lock.machines(["pear"]):
            self.c.recover()
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_the_job_has_ended_when_the_machine_waits(self):
        self.reboot("pear")
        t.write(os.path.join(self.c.run, "status.json"), json.dumps({"hosts": []}))
        self.waiting.add("pear")
        with mock.patch.object(self.c, "locked", return_value=False), mock.patch.object(self.c, "_env", return_value={}), \
                mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{"events": []}', "")):
            self.c.recover()
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_only_the_requested_restart(self):
        t.write(os.path.join(self.c.reports_dir, "pear.last"), json.dumps({"reason": "reboot"}))
        self.waiting.add("pear")
        self.assertEqual(self.c._open_beside_jobs(), [])
        cli.unlock_disks(self.f, {}, ["pear"], planned=True)
        self.assertEqual(self.c._open_beside_jobs(), [])
        self.waiting.clear()
        cli.unlock_disks(self.f, {}, ["pear"])
        self.assert_still_locked()
        self.waiting.clear()
        self.reboot("pear")
        until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
        self.waiting.add("pear")
        with mock.patch.object(time, "time", return_value=until):
            self.assertEqual(self.c._open_beside_jobs(), [])
        self.proof.return_value = False
        self.assertEqual(self.c._open_beside_jobs(), [])
        self.proof.return_value = True
        cli.change_state(self.f, lambda st: st["unlock_windows"].pop("pear"))
        self.assert_still_locked()
        cli.change_state(self.f, lambda st: cli._window_open(st, "pear", until + 60, planned=False))
        self.assert_still_locked()

    def test_a_changed_key_never_gets_the_install_password(self):
        self.reboot("pear")
        self.waiting.add("pear")
        refused = subprocess.CompletedProcess([], 255, b"", b"Host key verification failed")
        with mock.patch.object(unlock, "waiting_place", return_value=("pear-boot", 22, None)), \
                mock.patch.object(unlock, "_send_password", return_value=refused), \
                mock.patch.object(unlock.luks, "one_time_key", return_value="once"), \
                mock.patch.object(unlock, "_as_new_installation", side_effect=AssertionError), \
                mock.patch.object(util, "warn"), self.assertRaises(util.KiwiError):
            self.c._open_beside_jobs()

    def test_a_window_closed_while_the_tunnel_is_checked(self):
        self.reboot("pear")
        self.waiting.add("pear")

        def close(*args):
            cli.change_state(self.f, lambda st: st["unlock_windows"].pop("pear", None))
            return ""
        with mock.patch.object(bootrelay, "tunnel_doubt", close), self.assertRaisesRegex(util.KiwiError, "unlock request"):
            self.c._open_beside_jobs()
        with self.assertRaisesRegex(util.KiwiError, "unlock request"):
            self.c.start("unlock", ["pear"], user="control", at="no-emergency")
        self.assertFalse(self.sent)

    def test_reboot_without_the_tick_cancels_an_unused_request(self):
        self.reboot("pear")
        self.power("pear", "restart", "--yes", "--no-unlock")
        self.assert_still_locked()

    def test_a_boot_that_needed_no_password_ends_the_request(self):
        self.c._reported_boot("pear", 1, 1, "first", b"")
        self.reboot("pear")
        self.c._reported_boot("pear", 2, 2, "second", b"")
        self.assert_still_locked()

    def test_a_refused_reboot_cannot_open_an_unplanned_one(self):
        with mock.patch("kiwiserver.power.run", side_effect=cli.carefulmod.RestartHeld("Busy.")), self.assertRaises(util.KiwiError):
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "restart", "--yes"]))
        self.assert_still_locked()

    def test_only_the_original_request_opens_tang(self):
        data = self.f.raw
        data["hosts"]["fig"] = dict(self.node, unlock={"ssh": True, "rings": ["home"]})
        self.f = self.fleet(data)
        with mock.patch.object(tangkeys, "let", return_value={"fig": ["home"]}) as let:
            cli.unlock_disks(self.f, {}, ["pear", "fig"], restart=True)
            self.assertEqual(self.c.coming_back(), ["pear"])
            self.waiting.update(["pear", "fig"])
            self.c._open_beside_jobs()
        let.assert_called_once_with(self.f, {}, ["fig"], cli.PLANNED_MINUTES, person=True)
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_control_restarts_before_and_after_the_send(self):
        self.power("pear", "restart", "--yes")
        self.waiting.add("pear")
        self.assertEqual(self.control()._open_beside_jobs(), ["job"])
        self.assertEqual(self.control()._open_beside_jobs(), [])
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_job_log(self):
        waits = "Its disk waits for its LUKS password: Unlock disk on its page sends it."
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1", KIWI_CONTROL_HOST="lime"):
            said = self.power("pear", "restart", "--yes")
            self.assertRegex(said, r"pear unlocks at its next start, until \d\d:\d\d\.")
            self.assertNotIn(waits, said)
            self.assertIn(waits, self.power("pear", "restart", "--yes", "--no-unlock"))

    def test_several(self):
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1", KIWI_CONTROL_HOST="lime"), \
                mock.patch.object(cli, "check", return_value=[]), mock.patch.object(cli, "Renderer"), \
                mock.patch.object(cli.carefulmod, "reboot"):
            said = self.power("pear", "fig", "restart", "--yes")
        self.waiting.update(["pear", "fig"])
        self.assertEqual(self.c._open_beside_jobs(), ["job", "job"])
        self.assertCountEqual(self.sent, [("root@pear-boot", "pear-key"), ("root@fig-boot", "fig-key")])
        self.assertNotIn("LUKS password needed", said)

    def test_wake_has_no_reboot_report(self):
        cli.mark_off(self.f, "pear", True)

        def wake(fleet, host, before, **kw):
            before()
            self.waiting.add(host.name)
            self.assertIn(host.name, self.c.coming_back())
            self.c._open_beside_jobs()
            return "on"

        with mock.patch.object(cli.wakemod, "power_on", wake):
            cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, "pear"]))
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_several_and_wake_without_the_tick(self):
        for action in ("reboot", "wake"):
            with self.subTest(action=action), mock.patch.object(cli, "check", return_value=[]), \
                    mock.patch.object(cli, "Renderer"), mock.patch.object(cli.carefulmod, "reboot"), \
                    mock.patch.object(cli.wakemod, "power_on_all", return_value=[]):
                self.waiting.clear()
                self.reboot("pear", "fig")
                if action == "wake":
                    cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, "pear", "fig", "--no-unlock"]))
                else:
                    self.power("pear", "fig", "restart", "--yes", "--no-unlock")
                self.waiting.update(["pear", "fig"])
                self.assertEqual(self.c._open_beside_jobs(), [])
                self.assertFalse(self.sent)

    def test_without_a_control_node(self):
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"pear": self.node}})
        preview = self.power("pear", "restart", "--porcelain")
        self.assertIn("Unlock disk on its page sends it.", json.loads(preview)["what"][-1])
        self.assertIn("Unlock disk on its page sends it.", self.power("pear", "restart", "--yes"))
        self.assertGreater(cli.fleet_state(self.f)["unlock_windows"]["pear"], time.time())
        self.waiting.add("pear")
        self.assertEqual(self.c._open_beside_jobs(), [])
        cli.unlock_disks(self.f, {}, ["pear"])
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])
