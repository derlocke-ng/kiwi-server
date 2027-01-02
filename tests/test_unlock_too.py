"""A person's restart of a machine reached at boot through a master."""
import contextlib
import io
import json
import os
import subprocess
import threading
import time
from unittest import mock

import test_kiwiserver as t
from kiwiserver import bootrelay, cli, config, control, fleetstate, tangkeys, unlock, util


class TestUnlockToo(t.Base):
    def setUp(self):
        super().setUp()
        self.node = dict(target="debian", debian={"encrypt": True}, unlock={"ssh": True},
                         network={"dhcp": False, "address": "192.168.3.4/24"})
        self.parser = cli.build_parser()
        self.f = self.network()
        self.c = self.control()
        self.waiting = set()
        self.now = 0
        type_key = unlock.type_key

        def fast(*args, **kw):
            return type_key(*args, clock=lambda: self.now, sleep=self.sleep, **kw)
        self.enterContext(mock.patch.object(unlock, "type_key", fast))
        self.sent, self.failed = [], []
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1"))        # (the control node's own jobs, all but one)
        self.ways_in = unlock.ways_in
        self.enterContext(mock.patch.object(unlock, "ways_in", lambda h, address=None, port=None, tunnels=True:
                                            [(h.name + "-boot", 22, "master")] if tunnels else []))
        self.enterContext(mock.patch.object(unlock.remote, "_answers", lambda a, p: a[:-5] in self.waiting))
        self.proof = self.enterContext(mock.patch.object(unlock, "_proves_boot_key", return_value=True))
        self.enterContext(mock.patch.object(bootrelay, "tunnel_doubt", return_value=""))
        self.real_send = unlock._send_password
        self.enterContext(mock.patch.object(unlock, "_send_password", self.send))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def sleep(self, seconds):
        self.now += seconds

    def network(self, mode="automatic", paused=False):
        for name in ("pear", "fig"):
            t.write(os.path.join(self.tmp, "secrets", "luks", name + ".key"), name + "-key\n")
        return self.fleet({"defaults": self.base_defaults(unlock={"paused": paused, "at_boot": mode}),
                           "hosts": {"lime": {"role": "node", "node": {"modules": ["control"]}},
                                     "pear": self.node, "fig": self.node}})

    def control(self):
        c = control.Control(self.f.path, run_dir=os.path.join(self.tmp, "ram"), kiwi_cmd=["kiwi"])

        def start(action, hosts, user, at):
            self.assertEqual((action, user, at), ("unlock", "control", "restart-window"))
            with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1"):
                try:
                    cli.cmd_unlock(self.parser.parse_args(c.argv(action, hosts, at=at)[1:]))
                except util.KiwiError as e:         # (a job's own error ends the job, never the loop that started it)
                    self.failed.append(e)
            return "job"
        c.start = start
        return c

    @contextlib.contextmanager
    def job_fails(self, kind, words=""):
        before = len(self.failed)
        yield
        self.assertEqual([(isinstance(e, kind), words in str(e)) for e in self.failed[before:]], [(True, True)], self.failed[before:])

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

    def test_a_computer_promises_nothing_the_control_node_does_not_know_of(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ), contextlib.redirect_stdout(out):
            os.environ.pop("KIWI_CONTROL_JOB", None)
            cli.unlock_disks(self.f, {}, ["pear"], restart=True)
        self.assertIn("pear waits for its LUKS password after the restart. Use Unlock disk then.", out.getvalue())
        self.assertNotIn("unlocks at its next start", out.getvalue())
        self.assert_still_locked()

    def test_one_password_when_the_boot_key_answers(self):
        for mode, paused in (("automatic", False), ("on-demand", False), ("planned", False), ("automatic", True)):
            with self.subTest(mode=mode, paused=paused):
                self.f = self.network(mode, paused)
                self.assertFalse(unlock.opened_unasked(self.f.hosts["pear"]))
                self.reboot("pear")
                self.proof.side_effect = [False, True]
                self.waiting.add("pear")
                self.assertEqual(self.c._open_beside_jobs(), ["job"])
                self.assertEqual(self.c._open_beside_jobs(), [])
                self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])
                self.sent.clear()
                self.waiting.clear()

    def test_timer_starts_one_job_without_a_probe_and_retries_failures(self):
        self.reboot("pear")
        self.assertEqual(self.c.coming_back(), [])
        with mock.patch.object(unlock.remote, "_answers", side_effect=AssertionError), \
                mock.patch.object(self.c, "start", side_effect=[util.KiwiError("Busy."), "one", "two", "three"]) as start, \
                mock.patch.object(self.c, "job", return_value={"state": "running"}) as job:
            with mock.patch.object(util, "warn") as warn:
                self.assertEqual(self.c._open_beside_jobs(), [])        # (it could not start: with the next look)
            self.assertEqual([c.args[0] for c in warn.call_args_list], ["Kiwi could not start to unlock pear: Busy."])
            self.assertEqual(self.c._open_beside_jobs(), ["one"])
            self.assertEqual(self.c._open_beside_jobs(), [])
            job.return_value = {"state": "failed"}
            self.assertEqual(self.c._open_beside_jobs(), ["two"])
            self.assertEqual(self.c._open_beside_jobs(), ["three"])
            self.assertEqual(self.c._open_beside_jobs(), [])            # (what failed three times fails every minute)
            self.assertEqual(start.call_count, 4)

    def test_a_job_that_cannot_start_holds_up_no_other_machine(self):
        self.reboot("fig", "pear")
        with mock.patch.object(self.c, "start", side_effect=[util.KiwiError("Busy."), "job"]) as start, mock.patch.object(util, "warn"):
            self.assertEqual(self.c._open_beside_jobs(), ["job"])
        self.assertEqual(sorted(c.args[1][0] for c in start.call_args_list), ["fig", "pear"])

    def test_job_waits_beyond_five_minutes(self):
        for via in ("master", None):
            self.now = 0
            self.reboot("pear")
            with self.subTest(via=via), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime"), \
                    mock.patch.object(unlock, "_site", lambda h: h.name), \
                    mock.patch.object(unlock, "ways_in", return_value=[("pear-boot", 22, via)]), \
                    mock.patch.object(unlock.remote, "_answers", lambda *a: self.now >= 330):
                self.c._open_beside_jobs()
                self.assertEqual(self.sent.pop(), ("root@pear-boot", "pear-key"))

    def test_wake_starts_a_job_between_status_checks(self):
        cli.unlock_disks(self.f, {}, ["pear"], restart=True)
        node, stop = mock.MagicMock(), mock.Mock()
        node.locked.return_value = node.charge.holds.return_value = node.went_silent.return_value = False
        node.clock.return_value, node.status_minutes, node.watch_seconds = 60, 10, 0
        node.coming_back.side_effect = self.c.coming_back
        node._open_beside_jobs.side_effect = self.c._open_beside_jobs
        stop.is_set.side_effect = [False, True]
        with mock.patch.object(self.c, "start", return_value="job") as start:
            control.Control.loop(node, stop)
            start.assert_called_once_with("unlock", ["pear"], user="control", at="restart-window")
        node.refresh_status.assert_not_called()
        node.recover.assert_not_called()

    def test_a_late_job_waits_only_for_the_remaining_seconds(self):
        self.reboot("pear")
        until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
        with mock.patch.object(time, "time", return_value=until - 9), self.job_fails(util.KiwiError):
            self.c._open_beside_jobs()
        self.assertEqual(self.now, 9)
        self.assertFalse(self.sent)

    def test_automatic_job_still_starts_once_per_report(self):
        t.write(os.path.join(self.c.reports_dir, "pear.last"), json.dumps({"reason": "reboot"}))
        with mock.patch.object(unlock, "opened_unasked", return_value=True), mock.patch.object(self.c, "start") as start:
            self.c._open_beside_jobs(asked_only=True)
            start.assert_not_called()
            self.c._open_beside_jobs()
            self.c._open_beside_jobs()
            start.assert_called_once_with("unlock", ["pear"], user="control", at="no-emergency")

    def test_recovery_leaves_the_machine_to_its_job(self):
        self.reboot("pear")
        cli.change_state(self.f, lambda st: st.update(applied={"pear": 1}))
        path = os.path.join(self.c.run, "status.json")
        for through in ("master", None):
            with self.subTest(through=through), contextlib.redirect_stdout(io.StringIO()) as out, \
                    mock.patch.object(unlock, "type_key", side_effect=AssertionError):
                t.write(path, json.dumps({"hosts": [{"host": "pear", "locked": True, "through": through}]}))
                cli.cmd_recover(self.parser.parse_args(["gone", self.f.path, "--status", path, "--porcelain"]))
                self.assertEqual(json.loads(out.getvalue())["events"], [])

    def test_recovery_does_not_race_a_fast_job(self):
        self.f = self.network("on-demand")
        self.reboot("pear")
        cli.change_state(self.f, lambda st: st.update(applied={"pear": 1}))
        self.waiting.add("pear")
        path = os.path.join(self.c.run, "status.json")
        t.write(path, json.dumps({"hosts": [{"host": "pear", "locked": True, "through": "master"}]}))

        def gone(argv, env, **kw):
            with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.dict(os.environ, env):
                cli.cmd_recover(self.parser.parse_args(argv[1:]))
            return subprocess.CompletedProcess(argv, 0, out.getvalue(), "")

        with mock.patch.object(self.c, "locked", return_value=False), mock.patch.object(self.c, "_env", return_value={}), \
                mock.patch.object(subprocess, "run", gone), mock.patch.object(unlock, "_unlock_key", return_value="key"):
            self.assertEqual(self.c.recover(), [])
        self.assertEqual(len(self.sent), 1)

    def test_a_job_stops_polling_when_its_request_ends(self):
        self.reboot("pear")

        def no_answer(*args):
            cli._cancel_restarts(self.f)
            return False
        with mock.patch.object(unlock.remote, "_answers", no_answer), self.job_fails(util.KiwiError, "unlock request"):
            self.c._open_beside_jobs()
        self.assertLess(self.now, 10)

    def test_no_session_keeps_the_request_for_the_next_try(self):
        for error in (b"Connection reset", b"Host key verification failed"):
            self.waiting.clear()
            self.reboot("pear")
            self.waiting.add("pear")
            failed = subprocess.CompletedProcess([], 255, b"", error)
            ok = subprocess.CompletedProcess([], 0, b"", b"")
            with self.subTest(error=error), mock.patch.object(util, "warn"), \
                    mock.patch.object(unlock, "_send_password", side_effect=[failed, ok]) as send:
                self.c._open_beside_jobs()
                self.assertEqual(send.call_count, 2)
                self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])

    def test_timeout_before_and_after_delivery(self):
        for output in (b"", unlock.GIVEN.encode()):
            self.waiting.clear()
            self.reboot("pear")
            self.waiting.add("pear")
            until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
            runner = mock.Mock(side_effect=[subprocess.TimeoutExpired([], 150, output=output),
                                            subprocess.CompletedProcess([], 0, b"", b"")])
            with self.subTest(output=output), mock.patch.object(unlock, "_send_password", self.real_send), \
                    mock.patch.object(unlock, "_over", return_value=""):
                unlock.type_key(self.f.hosts["pear"], runner=runner, restart=until)
                self.assertEqual(runner.call_count, 1 if output else 2)
                self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])

    def test_a_tunnel_can_return_late(self):
        self.reboot("pear")
        self.waiting.add("pear")
        with mock.patch.object(bootrelay, "tunnel_doubt", lambda *a: "No tunnel." if self.now < 90 else ""), \
                mock.patch.object(util, "warn"):
            self.c._open_beside_jobs()
        self.assertEqual(len(self.sent), 1)

    def test_a_lost_reply_after_delivery_ends_the_request(self):
        self.reboot("pear")
        self.waiting.add("pear")
        lost = subprocess.CompletedProcess([], 255, unlock.GIVEN.encode(), b"")
        with mock.patch.object(unlock, "_send_password", return_value=lost) as send, \
                mock.patch.object(unlock, "_over", return_value="No answer."), self.job_fails(unlock.NotKnown):
            self.c._open_beside_jobs()
        send.assert_called_once()
        self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])
        self.assert_still_locked()

    def test_only_one_password_even_if_another_is_on_file(self):
        self.reboot("pear")
        self.waiting.add("pear")
        refused = subprocess.CompletedProcess([], 1, b"", b"Wrong password.")
        with mock.patch.object(unlock.luks, "pending_key", return_value="another"), \
                mock.patch.object(unlock, "_send_password", return_value=refused) as send, self.job_fails(util.KiwiError):
            self.c._open_beside_jobs()
        send.assert_called_once()
        self.assert_still_locked()

    def test_two_jobs_share_one_request(self):
        self.reboot("pear")
        self.waiting.add("pear")
        h = self.f.hosts["pear"]
        until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
        sending, release = threading.Event(), threading.Event()

        def send(*args):
            sending.set()
            self.assertTrue(release.wait(5))
            return self.send(*args)

        from concurrent.futures import ThreadPoolExecutor
        with mock.patch.object(unlock, "_send_password", send), ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(unlock.type_key, h, restart=until)
            try:
                self.assertTrue(sending.wait(5))
                self.assertIn("pear", cli.fleet_state(self.f)["unlock_restarts"])
                with util.dir_lock(self.f.resolve_path("output"), ".unlock-pear", timeout=0):
                    pass            # (a person's Unlock disk or Reboot needs this one, and a boot system can hang for minutes)
                second = pool.submit(unlock.type_key, h, restart=until)
                with self.assertRaises(TimeoutError):
                    second.result(timeout=0.2)
            finally:
                release.set()
            self.assertTrue(first.result())
            with self.assertRaisesRegex(util.KiwiError, "unlock request"):
                second.result()
        self.assertEqual(len(self.sent), 1)

    def test_only_one_send_if_it_already_waits(self):
        self.waiting.add("pear")
        self.reboot("pear")
        self.c._open_beside_jobs()
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def test_power_off_takes_back_the_request(self):
        self.reboot("pear")
        cli.mark_off(self.f, "pear", True)
        cli.mark_off(self.f, "pear", False)
        self.assert_still_locked()

    def test_a_later_pause_takes_back_the_request(self):
        self.reboot("pear")
        with mock.patch.object(cli, "_settle"):
            cli.set_pause(self.f, {}, True)
            cli.set_pause(self.f, {}, False)
        self.assert_still_locked()

    def test_the_control_node_sees_a_later_change_on_disk(self):
        self.reboot("pear")
        cli.change_state(self.f, lambda st: st.update(off={"pear": int(time.time())}))
        self.assert_still_locked()
        self.reboot("fig")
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
        self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])
        self.assertFalse(cli.fleet_state(self.f)["unlock_windows"])
        self.reboot("pear")
        self.proof.return_value = False
        with self.job_fails(util.KiwiError):
            self.c._open_beside_jobs()
        self.assertFalse(self.sent)
        self.proof.return_value = True
        cli.change_state(self.f, lambda st: st["unlock_windows"].pop("pear"))
        self.assert_still_locked()
        cli.change_state(self.f, lambda st: cli._window_open(st, "pear", until + 60, planned=False))
        self.assert_still_locked()

    def test_a_manual_window_with_the_same_end_replaces_the_request(self):
        self.reboot("pear")
        until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
        cli.change_state(self.f, lambda st: cli._window_open(st, "pear", until, planned=False))
        self.assert_still_locked()
        self.assertEqual(cli.fleet_state(self.f)["unlock_windows"]["pear"], until)

    def test_a_replacement_window_survives_cancellation(self):
        for cancel in (cli._cancel_restarts, lambda f: self.c._open_beside_jobs(asked_only=True)):
            self.reboot("pear")
            until = time.time() + 1800
            cli.change_state(self.f, lambda st: st["unlock_windows"].update(pear=until))
            cancel(self.f)
            self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])
            self.assertEqual(cli.fleet_state(self.f)["unlock_windows"]["pear"], until)

    def test_a_pause_on_disk_cannot_leave_a_request_for_later(self):
        self.reboot("pear")
        self.network(paused=True)
        self.assertEqual(self.c._open_beside_jobs(asked_only=True), [])
        self.network()
        self.assert_still_locked()

    def test_a_new_request_survives_cleanup_of_the_old_one(self):
        self.reboot("pear")
        until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
        change = fleetstate.change

        def renew(folder, mutate):
            change(folder, lambda st: cli._window_open(st, "pear", until + 600, False, restart=True))
            return change(folder, mutate)
        with mock.patch.object(time, "time", return_value=until), mock.patch.object(fleetstate, "change", renew):
            self.c._open_beside_jobs(asked_only=True)
        self.assertEqual(cli.fleet_state(self.f)["unlock_restarts"]["pear"]["until"], until + 600)

    def test_a_changed_key_never_gets_the_install_password(self):
        self.reboot("pear")
        self.waiting.add("pear")
        refused = subprocess.CompletedProcess([], 255, b"", b"Host key verification failed")
        with mock.patch.object(unlock, "ways_in", return_value=[("pear-boot", 22, None)]), \
                mock.patch.object(unlock, "opened_unasked", return_value=False), \
                mock.patch.object(unlock, "_send_password", return_value=refused), \
                mock.patch.object(unlock.luks, "one_time_key", return_value="once"), \
                mock.patch.object(unlock, "_as_new_installation", side_effect=AssertionError), \
                mock.patch.object(util, "warn"), self.job_fails(util.KiwiError):
            self.c._open_beside_jobs()
        self.assertIn("pear", cli.fleet_state(self.f)["unlock_restarts"])

    def test_changes_during_the_tunnel_check_win(self):
        for change in ("pause", "off", "expiry", "replacement", "Tang"):
            self.f = self.network()
            self.waiting.clear()
            self.reboot("pear")
            self.waiting.add("pear")
            until = cli.fleet_state(self.f)["unlock_windows"]["pear"]

            def change_it(*args):
                if change == "pause":
                    self.network(paused=True)
                elif change == "off":
                    cli.change_state(self.f, lambda st: st.update(off={"pear": 1}))
                elif change == "expiry":
                    now.return_value = until
                elif change == "replacement":
                    cli.change_state(self.f, lambda st: cli._window_open(st, "pear", until + 360, False, restart=True))
                else:
                    data = self.f.raw
                    data["hosts"]["pear"]["unlock"]["rings"] = ["home"]
                    self.fleet(data)
                return ""

            with self.subTest(change=change), mock.patch.object(time, "time", return_value=time.time()) as now, \
                    mock.patch.object(bootrelay, "tunnel_doubt", change_it), self.job_fails(util.KiwiError, "unlock request"):
                self.c._open_beside_jobs()
            if change == "replacement":
                self.assertEqual(cli.fleet_state(self.f)["unlock_restarts"]["pear"]["until"], until + 360)
            else:
                self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])
            cli.mark_off(self.f, "pear", False)
        self.assertFalse(self.sent)

    def test_a_first_or_repeated_boot_id_ends_the_request(self):
        for boot in ("same", "same", "new"):
            self.reboot("pear")
            self.c._reported_boot("pear", 10, time.time() + 10, boot, b"uptime=2")
            with self.subTest(boot=boot):
                self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])

    def test_reports_before_reboot_and_power_off(self):
        self.reboot("pear")
        now = time.time()
        self.c._reported_boot("pear", now, now, "old", b"uptime=600")
        self.c._reported_boot("pear", now, now, "old", b"", "reboot")
        self.assertIn("pear", cli.fleet_state(self.f)["unlock_restarts"])
        for reason in ("poweroff", "halt"):
            self.reboot("pear")
            self.c._reported_boot("pear", now, now, "old", b"", reason)
            self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])

    def test_the_signed_report_survives_a_failed_state_write(self):
        for name, error in (("pear", OSError("Full disk.")), ("fig", util.KiwiError("Bad state."))):
            self.reboot(name)
            when, body = int(time.time()), b"uptime=0\n"
            sign = cli.agentmod.signature("key", name, when, "boot", body)
            with self.subTest(error=error), mock.patch.object(self.c, "locked", return_value=False), \
                    mock.patch.object(self.c, "_agent_keys", return_value={name: "key"}), mock.patch.object(self.c, "_back"), \
                    mock.patch.object(fleetstate, "_write", side_effect=error) as write, mock.patch.object(util, "warn"):
                self.assertIsNone(self.c.report(name, when, "boot", sign, body))
                write.assert_called()
                self.assertEqual(self.c._boots[name], "boot")
                self.assertEqual(self.c._sent[name], when)

    def test_a_restart_belongs_only_to_the_live_control_node(self):
        self.reboot("pear")
        state = cli.fleet_state(self.f)
        state["unlock_windows"]["fig"] = time.time() + 60
        restored = json.loads(fleetstate.restored(json.dumps(state).encode()))
        self.assertNotIn("unlock_restarts", restored)
        self.assertEqual(list(restored["unlock_windows"]), ["fig"])
        cli._cancel_restarts(self.f)
        received = fleetstate.receive(self.f.dir, fleetstate.diff({}, state))
        self.assertFalse(received.get("unlock_restarts"))
        fleetstate.take(self.f.dir, state)
        copied = cli.fleet_state(self.f)
        self.assertFalse(copied.get("unlock_restarts"))
        self.assertEqual(list(copied["unlock_windows"]), ["fig"])

    def test_an_absent_window_cannot_authorize_a_send(self):
        self.waiting.add("pear")
        with self.assertRaisesRegex(util.KiwiError, "unlock request"):
            unlock.type_key(self.f.hosts["pear"], restart=0)
        self.assertFalse(self.sent)

    def test_first_boot_cannot_accept_a_new_key(self):
        self.reboot("pear")
        h = self.f.hosts["pear"]
        until = cli.fleet_state(self.f)["unlock_windows"]["pear"]
        self.waiting.add("pear")
        with mock.patch.object(unlock.luks, "at_first_boot", return_value=True), self.assertRaisesRegex(util.KiwiError, "unlock request"):
            unlock.type_key(h, ways=[("pear-boot", 22, None)], restart=until)
        self.assertFalse(self.sent)
        self.assertIn("pear", cli.fleet_state(self.f)["unlock_restarts"])

    def test_a_window_closed_while_the_tunnel_is_checked(self):
        self.reboot("pear")
        self.waiting.add("pear")

        def close(*args):
            cli.change_state(self.f, lambda st: st["unlock_windows"].pop("pear", None))
            return ""
        with mock.patch.object(bootrelay, "tunnel_doubt", close), self.job_fails(util.KiwiError, "unlock request"):
            self.c._open_beside_jobs()
        with self.job_fails(util.KiwiError, "unlock request"):
            self.c.start("unlock", ["pear"], user="control", at="restart-window")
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

    def test_no_request_before_the_reboot_checks_pass(self):
        with mock.patch.object(cli.remote, "reach", return_value="pear"), \
                mock.patch.object(cli.selfunlock, "turn_on", side_effect=util.KiwiError("No TPM.")), self.assertRaises(util.KiwiError):
            self.power("pear", "restart", "--yes", "--self-unlock")
        self.assert_still_locked()

    def test_failed_power_command_cancels_the_request(self):
        for error in (cli.remote.Unreachable("Offline."), OSError("No route."), util.KiwiError("No address.")):
            with self.subTest(error=error), mock.patch("kiwiserver.power.run", side_effect=error), self.assertRaises(type(error)):
                cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "restart", "--yes"]))
            self.assertFalse(cli.fleet_state(self.f).get("unlock_restarts"))

    def test_forwarded_reboot_keeps_the_choice(self):
        with mock.patch.object(type(self.f), "masters", return_value=[self.f.hosts[n] for n in ("pear", "fig")]), \
                mock.patch.object(cli, "forward_to_control", return_value=True) as forward:
            self.power("pear", "restart", "--yes", "--no-unlock")
            self.assertEqual(forward.call_args.kwargs["at"], "no-unlock")
            self.power("pear", "restart", "--yes")
            self.assertFalse(cli.fleet_state(self.f).get("unlock_restarts"))

    def test_older_callers_can_omit_no_unlock(self):
        for names in (["pear"], ["pear", "fig"]):
            args = self.parser.parse_args(["power", self.f.path, *names, "restart", "--yes"])
            del args.no_unlock
            with self.subTest(names=names), mock.patch("kiwiserver.power.run"), mock.patch.object(cli, "check", return_value=[]), \
                    mock.patch.object(cli, "Renderer"), mock.patch.object(cli.carefulmod, "reboot"):
                cli.cmd_power(args)

    def test_only_a_sent_wake_packet_starts_the_window(self):
        wake = cli.wakemod
        power_on = wake.power_on
        sent = []

        def post(fleet, host, **kw):
            def first():
                self.assertNotIn(host.name, cli.fleet_state(fleet).get("unlock_restarts", {}))
                if host.name == "fig":
                    raise util.KiwiError("No packet was sent.")
                sent.append(host.name)
            return mock.Mock(first=first)

        def one(fleet, host, **kw):
            return power_on(fleet, host, look=lambda h: None, limit=0, **kw)

        with mock.patch.object(wake, "Post", post), mock.patch.object(wake, "power_on", one), \
                mock.patch.object(wake, "able", return_value={"can": True}), mock.patch.object(wake, "tried"):
            for name in ("fig", "pear"):
                with self.assertRaises(util.KiwiError):
                    cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, name]))
        self.assertEqual(sent, ["pear"])
        self.assertEqual(list(cli.fleet_state(self.f)["unlock_restarts"]), ["pear"])

    def test_one_failed_wake_leaves_the_other_request(self):
        wake = cli.wakemod

        def post(fleet, host, **kw):
            return mock.Mock(first=mock.Mock(side_effect=util.KiwiError("No packet was sent.") if host.name == "fig" else None))

        all_hosts = wake.power_on_all

        def many(*args, **kw):
            return all_hosts(*args, **kw, one=lambda *a, **k: wake.power_on(*a, **k, look=lambda h: None))

        with mock.patch.object(wake, "Post", post), mock.patch.object(wake, "power_on_all", many), \
                mock.patch.object(wake, "able", return_value={"can": True}), mock.patch.object(wake, "tried"), \
                mock.patch.object(wake, "came_up", return_value="waits"), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(util.KiwiError):
            cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, "pear", "fig"]))
        self.assertEqual(list(cli.fleet_state(self.f)["unlock_restarts"]), ["pear"])

    def test_only_the_original_request_opens_tang(self):
        data = self.f.raw
        data["hosts"]["fig"] = dict(self.node, unlock={"ssh": True, "rings": ["home"]})
        self.f = self.fleet(data)
        with mock.patch.object(tangkeys, "let", return_value={"fig": ["home"]}) as let:
            cli.unlock_disks(self.f, {}, ["pear", "fig"], restart=True)
            self.assertEqual(list(cli.fleet_state(self.f)["unlock_restarts"]), ["pear"])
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

    def test_on_demand_on_the_same_lan_and_a_remote_site_with_dhcp(self):
        for dhcp, mode in ((False, "on-demand"), (True, "automatic")):
            data = self.network(mode).raw
            data["hosts"]["lime"]["network"] = {"dhcp": True} if dhcp else {"dhcp": False, "address": "192.168.3.2/24"}
            self.f = self.fleet(data)
            route = {"name": "pear-boot", "address": "10.8.240.9", "port": 22} if dhcp else None
            address = "10.8.240.9" if dhcp else "192.168.3.4"
            with self.subTest(dhcp=dhcp), mock.patch.object(unlock, "ways_in", self.ways_in), \
                    mock.patch.object(bootrelay, "boot", return_value=route):
                self.assertEqual(unlock.opened_unasked(self.f.hosts["pear"]), dhcp)
                self.reboot("pear")
                self.assertIn("pear", cli.fleet_state(self.f).get("unlock_restarts", {}))
                with mock.patch.object(unlock.remote, "_answers", lambda a, p: a == address):
                    self.assertEqual(self.c._open_beside_jobs(asked_only=True), ["job"])
                self.assertEqual(self.sent.pop(), ("root@" + address, "pear-key"))
                self.assertFalse(cli.fleet_state(self.f)["unlock_restarts"])
                self.assertEqual(self.c._open_beside_jobs(), [])

    def test_a_queued_job_cannot_switch_to_automatic_unlock(self):
        self.assertTrue(control.not_taken("unlock", ["pear"], at="restart-window"))
        self.reboot("pear")
        cli._cancel_restarts(self.f)
        self.waiting.add("pear")
        with mock.patch.object(unlock, "opened_unasked", return_value=True), self.job_fails(util.KiwiError):
            self.c.start("unlock", ["pear"], user="control", at="restart-window")
        self.assertFalse(self.sent)

    def test_the_power_job_warns_if_it_cannot_unlock(self):
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1", KIWI_CONTROL_HOST="lime"):
            for missing in ("boot key", "password", "route", "request"):
                key = "" if missing == "boot key" else "key"
                with self.subTest(missing=missing), mock.patch.object(unlock, "_boot_key_of", return_value=key), \
                        mock.patch.object(unlock, "password_over_ssh", return_value=missing != "password"), \
                        mock.patch.object(unlock, "ways_in", return_value=[] if missing == "route" else [("pear-boot", 22, "master")]), \
                        mock.patch.object(cli, "unlock_too", return_value=[] if missing == "request" else ["pear"]):
                    self.assertIn("Unlock disk", self.power("pear", "restart", "--yes"))

    def test_the_job_log_does_not_promise_unlock_without_a_boot_key(self):
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1", KIWI_CONTROL_HOST="lime"):
            said = self.power("pear", "restart", "--yes")
        self.assertIn("Unlock disk", said)
        self.assertNotIn("pear unlocks at its next start", said)

    def test_job_log(self):
        waits = "Its disk waits for its LUKS password: Unlock disk on its page sends it."
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1", KIWI_CONTROL_HOST="lime"), \
                mock.patch.object(unlock, "_boot_key_of", return_value="key"):
            said = self.power("pear", "restart", "--yes")
            self.assertRegex(said, r"pear unlocks at its next start, until \d\d:\d\d\.")
            self.assertNotIn(waits, said)
            self.assertIn(waits, self.power("pear", "restart", "--yes", "--no-unlock"))

    def test_the_pages_question_says_who_sends_the_password(self):
        """It said "Unlock disk on its page sends it", and the control node sent it by itself (the app session, 1 Jan 2027)."""
        from kiwiserver import power
        sent, waits = ("Its disk waits for its LUKS password: %s" % x for x in ("the control node sends it.", "Unlock disk on its page sends it."))
        self.assertEqual(power.words("restart", opens="by a person", ssh=True, sends=True)[-1], sent)
        self.assertEqual(power.words("restart", opens="by a person", ssh=True)[-1], waits)
        self.assertNotIn(sent, power.words("off", opens="by a person", ssh=True, sends=True))
        self.assertNotIn(sent, power.words("restart", control=True, opens="by a person", ssh=True, sends=True))
        for key in ("key", ""):
            with self.subTest(key=key), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime"), \
                    mock.patch.object(unlock, "_boot_key_of", return_value=key):
                self.assertEqual(cli._sends_password(self.f.hosts["pear"]), bool(key))
                self.assertFalse(cli._sends_password(self.f.hosts["lime"]))
                with mock.patch.object(unlock, "_boot_ssh_out", return_value=True):         # (on again in the settings, and no apply yet)
                    self.assertFalse(cli._sends_password(self.f.hosts["pear"]))

    def at_home(self, answers=True, job=True):
        """A computer that is joined to the control node (which answers or not), no job of the control node itself."""
        from kiwiserver import controlsync
        os.environ.pop("KIWI_CONTROL_JOB", None)
        silent = util.NamedError("control-node-silent", "the control node does not answer")
        self.enterContext(mock.patch.object(controlsync, "remote_of", return_value={"url": "https://control.home"}))
        self.enterContext(mock.patch.object(controlsync, "api_for", side_effect=None if answers else silent))
        self.enterContext(mock.patch.object(unlock, "_boot_key_of", return_value="key"))
        return self.enterContext(mock.patch.object(controlsync, "run_api", return_value=job))

    def test_a_computers_reboot_is_the_control_nodes_job(self):
        """Kiwi Server rebooted a single machine itself, so nobody sent its LUKS password afterwards (1 Jan 2027)."""
        ran = self.at_home()
        with mock.patch("kiwiserver.power.run") as here, contextlib.redirect_stdout(io.StringIO()) as out:
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "restart", "--yes"]))
            self.assertEqual((ran.call_args.args[2:4], ran.call_args.kwargs), (("reboot", ["pear"]), {"at": "", "bare": True, "away": ""}))
            self.assertIn("the control node sends it.", out.getvalue())
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "restart", "--yes", "--no-unlock"]))
            self.assertEqual(ran.call_args.kwargs["at"], "no-unlock")
            here.assert_not_called()
            # named by its address, switched off, or the control node's own machine: from here, as before
            ran.reset_mock()
            for words in (["pear", "restart", "--yes", "--ssh", "core@192.168.3.4"], ["pear", "off", "--yes"], ["lime", "restart", "--yes"]):
                cli.cmd_power(self.parser.parse_args(["power", self.f.path, *words]))
            self.assertEqual(here.call_count, 3)
            ran.assert_not_called()

    def test_a_computer_reboots_by_itself_while_the_control_node_is_silent(self):
        ran, err = self.at_home(answers=False), io.StringIO()
        with mock.patch("kiwiserver.power.run") as here, contextlib.redirect_stderr(err):
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "restart", "--yes"]))
        here.assert_called_once()
        ran.assert_not_called()
        self.assertIn("pear is rebooted from here: the control node does not answer. Use Unlock disk afterwards", err.getvalue())

    def test_a_master_that_goes_is_not_rebooted_again(self):
        """This computer's way to the control node goes with it: the job's end is not heard here, and "run this again" would reboot it twice."""
        ran = self.at_home()
        with mock.patch.object(type(self.f), "masters", return_value=[self.f.hosts["pear"]]), mock.patch.object(config.Fleet, "masters", lambda f: [f.hosts["pear"]]):
            self.power("pear", "restart", "--yes")
        self.assertEqual(ran.call_args.kwargs["away"], "pear was told to reboot: do not send it again.")

    def test_a_reboot_the_control_node_refuses_is_not_done_here(self):
        self.at_home(job=False)
        with mock.patch("kiwiserver.power.run") as here, self.assertRaises(SystemExit):
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "restart", "--yes"]))
        here.assert_not_called()

    def test_the_question_has_the_switch_where_it_changes_something(self):
        """Unlock it too stood in Power on's question for several machines alone, and a Reboot always unlocked (the app session, 1 Jan 2027)."""
        self.at_home()

        def asked(*words):
            return json.loads(self.power(*words, "--porcelain"))
        one = asked("pear", "restart")
        self.assertEqual(one["switch"], {"name": "no-unlock", "label": "Unlock it too", "off": True})
        self.assertEqual(one["what"][-1], "Its disk waits for its LUKS password: Unlock it too sends it.")       # (true with the switch off too)
        self.assertEqual(asked("pear", "fig", "restart")["switch"], one["switch"])
        for words in (("pear", "off"), ("pear", "restart", "--no-unlock"), ("pear", "fig", "restart", "--no-unlock"), ("lime", "restart")):
            self.assertNotIn("switch", asked(*words), words)
        with mock.patch.object(unlock, "_boot_key_of", return_value=""):         # (nobody can send it: the switch would change nothing)
            self.assertNotIn("switch", asked("pear", "restart"))
        for waits in (True, False):             # its Tang servers open it: by themselves, or after a person's word (At boot)
            with self.subTest(waits=waits), mock.patch.object(unlock, "_way", return_value="by itself"), \
                    mock.patch.object(cli, "_sends_password", return_value=False), mock.patch.object(unlock, "waits_for_a_person", return_value=waits):
                got = asked("pear", "restart")
                self.assertEqual("switch" in got, waits)
                self.assertEqual(got["what"][-1], "Its disk waits for Unlock disk: Unlock it too does that." if waits else
                                 "Its disk unlocks by its Tang servers, when enough of them answer.")
                self.assertEqual("switch" in asked("pear", "fig", "restart"), waits)
                # (never "back by itself" beside "waits", also in the log of the job with the switch off: the app session, 2 Jan 2027)
                self.assertEqual("back by itself" in " ".join(got["what"]), not waits)
                off = " ".join(asked("pear", "restart", "--no-unlock")["what"])
                self.assertEqual(off, "It is away for a few minutes. Its disk waits for Unlock disk." if waits else
                                 "It is away for a few minutes, then back by itself. Its disk unlocks by its Tang servers, when enough of them answer.")

    def test_no_switch_where_the_control_node_unlocks_every_start(self):
        """Turned off it changed nothing there: the control node sent the LUKS password all the same (Gemini's review, 2 Jan 2027)."""
        for mode, paused, there in (("automatic", False, False), ("on-demand", False, True), ("planned", False, True), ("automatic", True, True)):
            data = self.network(mode, paused).raw
            data["hosts"]["lime"]["network"] = {"dhcp": False, "address": "192.168.3.2/24"}
            self.f = self.fleet(data)
            pear = self.f.hosts["pear"]
            with self.subTest(mode=mode, paused=paused), mock.patch.object(unlock, "_boot_key_of", return_value="key"), \
                    mock.patch.object(unlock, "ways_in", self.ways_in):
                self.assertEqual((cli._sends_password(pear), unlock.opened_unasked(pear)), (True, not there))
                self.assertEqual("switch" in json.loads(self.power("pear", "restart", "--porcelain")), there)
                self.assertEqual(cli._unlocks_too(pear), there)

    def test_the_question_for_several_names_only_whom_nobody_unlocks(self):
        self.at_home()
        said = json.loads(self.power("pear", "fig", "restart", "--porcelain"))["what"][0]
        self.assertNotIn("LUKS password needed", said)
        with mock.patch.object(unlock, "_boot_key_of", lambda h: "key" if h.name == "fig" else ""):
            said = json.loads(self.power("pear", "fig", "restart", "--porcelain"))["what"][0]
        self.assertIn("LUKS password needed after the reboot: pear.", said)
        self.assertIn("pear, fig", json.loads(self.power("pear", "fig", "restart", "--porcelain", "--no-unlock"))["what"][0].split("reboot: ")[1])

    def several(self, send, run=None):
        careful = cli.carefulmod
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1", KIWI_CONTROL_HOST="lime"), \
                mock.patch.object(cli, "check", return_value=[]), mock.patch.object(cli, "Renderer"), \
                mock.patch.object(unlock, "_boot_key_of", return_value="key"), \
                mock.patch.object(careful, "order", lambda fleet, roles, hosts, *a, **k: hosts), \
                mock.patch.object(careful, "_not_waited", return_value=careful.PERSON), \
                mock.patch.object(careful, "needs_restart", return_value=(True, "old")), \
                mock.patch.object(cli.remote, "reach", lambda h: h.name), mock.patch.object(cli.remote, "run", side_effect=run), \
                mock.patch.object(careful, "send_restart", send):
            return self.power("pear", "fig", "restart", "--yes")

    def test_several_stop_before_the_second_reboot(self):
        with self.assertRaises(util.KiwiError):
            self.several(mock.Mock(side_effect=cli.carefulmod.RestartHeld("Busy.")))
        self.assertFalse(cli.fleet_state(self.f).get("unlock_restarts"))

    def test_several_from_a_computer_wait_for_nobody_to_unlock_them(self):
        del os.environ["KIWI_CONTROL_JOB"]
        with mock.patch.object(cli, "forward_to_control", return_value=False), mock.patch.object(cli.carefulmod, "reboot") as reboot, \
                mock.patch.object(cli, "unlock_too", return_value=[]):
            cli.cmd_power(self.parser.parse_args(["power", self.f.path, "pear", "fig", "restart", "--yes"]))
        self.assertEqual(reboot.call_args.kwargs["opened"], set())
        self.assertNotIn("before_restart", reboot.call_args.kwargs)

    def test_one_job_that_cannot_start_holds_nobody_else_up(self):
        for name in ("fig", "pear"):
            self.reboot(name)
        self.c.start = mock.Mock(side_effect=lambda what, hosts, **kw: "job" if hosts == ["pear"] else self.fail_busy())
        with mock.patch.object(util, "warn") as warn:
            self.assertEqual(self.c._open_beside_jobs(), ["job"])
        self.assertIn("fig", warn.call_args.args[0])

    @staticmethod
    def fail_busy():
        raise util.KiwiError("another process holds the lock")

    def test_a_skipped_machine_gets_no_request(self):
        def reach(name, script):
            if name == "pear":
                raise cli.remote.Unreachable("Offline.")
        with self.assertRaises(util.KiwiError), mock.patch.object(util, "warn"):
            self.several(mock.Mock(), reach)
        self.assertEqual(list(cli.fleet_state(self.f)["unlock_restarts"]), ["fig"])

    def test_several(self):
        def sent(run, name, script):
            windows = cli.fleet_state(self.f)["unlock_restarts"]
            self.assertEqual(list(windows), [name])
            self.assertGreater(windows[name]["until"], time.time())
            self.waiting.add(name)
            self.assertEqual(self.c._open_beside_jobs(), ["job"])
            now.return_value += 960
        with mock.patch.object(time, "time", return_value=time.time()) as now:
            said = self.several(sent)
        self.assertCountEqual(self.sent, [("root@pear-boot", "pear-key"), ("root@fig-boot", "fig-key")])
        self.assertNotIn("LUKS password needed", said)

    def test_wake_has_no_reboot_report(self):
        cli.mark_off(self.f, "pear", True)

        def wake(fleet, host, before, **kw):
            before()
            self.waiting.add(host.name)
            self.assertEqual(self.c.coming_back(), [])
            self.assertEqual(self.c._open_beside_jobs(asked_only=True), ["job"])
            return "on"

        with mock.patch.object(cli.wakemod, "power_on", wake):
            cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, "pear"]))
        self.assertEqual(self.sent, [("root@pear-boot", "pear-key")])

    def wake(self, *args):
        err = io.StringIO()
        with mock.patch.object(cli.wakemod, "power_on", return_value="on") as one, mock.patch.object(cli.wakemod, "power_on_all", return_value=[]) as many, \
                contextlib.redirect_stderr(err):
            cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, *args]))
        return one.call_count + many.call_count, err.getvalue()

    def test_a_computers_power_on_is_the_control_nodes_job(self):
        """Kiwi Server woke a machine itself: nobody sent its LUKS password afterwards, and the switch turned off left the control node's own
        request as it was (Gemini's review, 2 Jan 2027)."""
        ran = self.at_home()
        for words, hosts, at in ((["pear"], ["pear"], ""), (["pear", "--no-unlock"], ["pear"], "no-unlock"), (["pear", "fig"], ["pear", "fig"], "")):
            cli.mark_off(self.f, "pear", True)
            self.assertEqual(self.wake(*words), (0, ""))
            self.assertEqual((ran.call_args.args[2:4], ran.call_args.kwargs), (("wake", hosts), {"at": at, "bare": True}))
            self.assertFalse(cli.fleet_state(self.f).get("off"))
        # named by its card or by who sends the packet, and the control node's own machine: from here, as before
        ran.reset_mock()
        for words in (["pear", "--mac", "02:00:00:00:00:01"], ["pear", "--via", "fig"], ["lime"]):
            self.assertEqual(self.wake(*words)[0], 1, words)
        ran.assert_not_called()

    def test_a_computer_powers_on_by_itself_while_the_control_node_is_silent(self):
        ran = self.at_home(answers=False)
        done, err = self.wake("pear")
        ran.assert_not_called()
        self.assertEqual(done, 1)
        self.assertIn("pear: powered on from here: the control node does not answer. Use Unlock disk afterwards", err)
        self.assertNotIn("Use Unlock disk", self.wake("pear", "--no-unlock")[1])

    def test_a_power_on_the_control_node_refuses_is_not_done_here(self):
        self.at_home(job=False)
        cli.mark_off(self.f, "pear", True)
        with mock.patch.object(cli.wakemod, "power_on") as here, self.assertRaises(SystemExit):
            cli.cmd_wake(self.parser.parse_args(["wake", self.f.path, "pear"]))
        here.assert_not_called()
        self.assertIn("pear", cli.fleet_state(self.f)["off"])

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

    def test_manual_no_emergency_uses_the_normal_window(self):
        del os.environ["KIWI_CONTROL_JOB"]          # (a person's own command)
        for mode, paused in (("on-demand", False), ("automatic", True)):
            self.f = self.network(mode, paused)
            with self.subTest(mode=mode), mock.patch.object(tangkeys, "let", side_effect=AssertionError):
                self.waiting.add("pear")
                cli.cmd_unlock(self.parser.parse_args(["unlock", self.f.path, "pear", "--no-emergency"]))
                self.assertEqual(self.sent.pop(), ("root@pear-boot", "pear-key"))
                self.assertFalse(cli.fleet_state(self.f).get("unlock_restarts"))
                self.assertGreater(cli.fleet_state(self.f)["unlock_windows"]["pear"], time.time())

    def test_an_automatic_job_still_respects_a_new_pause(self):
        self.network(paused=True)
        self.waiting.add("pear")
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1"), self.assertRaises(util.KiwiError):
            cli.cmd_unlock(self.parser.parse_args(["unlock", self.f.path, "pear", "--no-emergency"]))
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
