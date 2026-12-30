"""Not this time, from a press through the control node to the machine's timers."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest import mock
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "lib")]
import test_kiwiserver as tk
import test_app_changes
import test_may
import test_orders
import test_renew
import test_windows_restart_asks as restart
from kiwiserver import auditwords, cli, control, controlsync, jobsummary, machineagent, pieces, roles, rotate, selfupdate, ui, updateskip, util

DAY = 86400
WEEK = 7 * DAY
SUNDAY = int(datetime.datetime(2026, 12, 27, 3, 30, tzinfo=datetime.timezone.utc).timestamp())
WINDOW = {"days": ["Sun"], "time": "03:30", "length_minutes": 90, "release": True}


class Skip(tk.Base):
    def setUp(self):
        super().setUp()
        self.now = SUNDAY - 60
        self.f = self.fleet({"defaults": self.base_defaults(updates=WINDOW, timezone="UTC"),
                             "hosts": {"quince": {}, "pear": {"updates": {"days": []}}, "off": {"updates": {"enabled": False}}}})
        self.info = {"hosts": [{"name": h.name, "phase": "applied", "updates": h.updates(), "timezone": "UTC"}
                               for h in self.f.hosts.values()]}
        self.c = c = control.Control(self.f.path, kiwi_cmd=["true"], clock=lambda: self.now, run_dir=self.tmp + "/ram")
        c.locked = lambda: False
        c.fleet_info = lambda **kw: self.info
        c._agent_keys = lambda: {"quince": test_orders.KEY}
        c._agent_was = lambda n: (n, [])
        c._back = mock.Mock()
        c.newest_release = lambda: ""
        c._pushed = lambda: False

    def press(self, name="quince", on=True):
        return self.c.skip_updates(name, on, "anna")["until"]

    def row(self, name="quince"):
        return self.c.update_windows(self.info)[name]

    def test_one_window_offline_then_the_next_starts_at_the_second(self):
        before = Path(self.f.path).read_bytes()
        self.assertEqual(self.row()["updates_next"], SUNDAY)
        until = self.press()
        self.assertEqual(until, SUNDAY + WEEK)
        self.assertEqual(Path(self.f.path).read_bytes(), before)
        self.assertEqual(updateskip.Skips(self.c.dir).current(self.now)["quince"]["until"], until)
        self.assertFalse(self.row()["updates_skipped"])
        self.assertTrue(self.row()["updates_pending"])
        self.assertTrue(self.row()["updates_skip_full"])
        self.assertNotIn("off", self.c.update_windows(self.info))
        self.assertEqual(updateskip.openings(None, "UTC", self.now), (None, None))
        for name in ("off", "missing", "quince"):
            with self.assertRaises(util.KiwiError):
                self.press(name)
        self.now = SUNDAY + 1
        self.assertIn("updates-skip %d " % until, self.c.answer("quince", b"")[0])
        self.now = until
        self.assertEqual(self.c.answer("quince", b""), [])
        self.assertEqual(self.c.skips.current(self.now), {})
        self.assertEqual(self.row()["updates_next"], until)
        self.assertFalse(self.row()["updates_pending"])

    def test_two_windows_and_the_first_press_sets_the_limit(self):
        self.now = SUNDAY
        self.assertEqual(self.press(), SUNDAY + WEEK)
        self.now += 3 * DAY
        self.assertEqual(self.press(), SUNDAY + 14 * DAY)
        self.now += WEEK
        self.assertTrue(self.row()["updates_skip_full"])
        with self.assertRaisesRegex(util.KiwiError, "14 days"):
            self.press()
        self.assertEqual(self.press(on=False), 0)
        self.assertEqual(self.row()["updates_next"], SUNDAY + 2 * WEEK)
        self.assertEqual(self.press(), SUNDAY + 3 * WEEK)

    def test_daily_extension_and_undo(self):
        for day in range(1, 14):
            self.assertEqual(self.press("pear"), SUNDAY + day * DAY)
        self.assertTrue(self.row("pear")["updates_skip_full"])
        self.assertFalse(self.row()["updates_skip_full"])
        self.press("pear", False)
        self.assertEqual(self.row("pear")["updates_next"], SUNDAY)
        entries = [e for e in self.c.audit_tail(30) if e["user"] == "anna"]
        self.assertEqual({n for e in entries for n in e["hosts"]}, {"pear"})
        self.assertTrue(all("pear" in auditwords.said(e)["line"] for e in entries))
        self.assertEqual({auditwords.said(e)["title"] for e in entries}, {"Update skipped", "Skip undone"})

    def test_summer_time_and_an_hour_that_never_opens(self):
        def at(day, hour=3):
            return int(datetime.datetime(2026, 3, day, hour, 30, tzinfo=ZoneInfo("Europe/Berlin")).timestamp())
        a, b = updateskip.openings(WINDOW, "Europe/Berlin", at(21))
        self.assertEqual((a, b, b - a), (at(22), at(29), WEEK - 3600))
        self.assertEqual(updateskip.openings(dict(WINDOW, time="02:30"), "Europe/Berlin", at(21)), (at(22, 2), None))
        self.assertIn("03:30", ui.day_clock(b, "Europe/Berlin"))
        # the week before that hour: the opening after it, and not "never" (a key switch waits for it)
        self.assertEqual(pieces.window_next("Sun@02:30+90", at(23), "Europe/Berlin"),
                         int(datetime.datetime(2026, 4, 5, 2, 30, tzinfo=ZoneInfo("Europe/Berlin")).timestamp()))

    def test_the_window_is_moved_while_one_is_left_out(self):
        now = self.now
        opening, until = updateskip.openings(dict(WINDOW, time="04:00", length_minutes=60), "UTC", now)
        # an hour earlier and longer: when the skip ends that window is open, and the machine takes the rest of it
        moved = dict(WINDOW, time="03:00", length_minutes=120)
        record = {"first": now, "until": until}
        self.assertEqual(updateskip.openings(moved, "UTC", now, record)[0], until)
        # an hour later: the next whole one
        self.assertEqual(updateskip.openings(dict(WINDOW, time="05:00", length_minutes=60), "UTC", now, record)[0], until + 3600)

    def test_machine_report_and_signed_undo(self):
        c = self.c
        until = self.press()
        def report(t):
            body = ("kiwi-engine agent 12\nkiwi-engine updates-skip %d\n" % t).encode()
            sign = machineagent.signature(test_orders.KEY, "quince", self.now, "", body)
            self.assertIsNone(c.report("quince", self.now, "", sign, body))
            self.now += 1
            return c.answer("quince", body)
        def model():
            return ui.machine("quince", self.info["hosts"][0], dict(self.row(), ok=True, state="ok"))
        def details():
            return [r for p in ui.machine_overview(model()) for r in p.get("rows", []) if r.get("title") == "Update skipped"]
        report(0)
        self.assertEqual(details(), [])
        row = ui.window_rows(model())[1]
        self.assertIn("next report", row["info"])
        self.assertEqual([b["label"] for b in row["buttons"]], ["Undo"])
        report(until)
        self.assertFalse(self.row()["updates_pending"])
        self.assertEqual(details()[0]["buttons"][0]["do"], "updates-skip:off:quince")
        self.press(on=False)
        answer = report(until)
        self.assertEqual(answer, ["updates-skip 0 %d %s" % (self.now, machineagent.skip_signature(test_orders.KEY, "quince", 0, self.now))])
        report(0)
        self.assertEqual(details(), [])
        # a control node that is not the one in charge says nothing: the other one may know of a skip
        with mock.patch.object(c.charge, "holds", return_value="plum is the control node now"):
            self.assertEqual(report(until), [])
        with mock.patch.object(c, "restored", return_value={"at": 1}):
            self.assertEqual(report(until), [])
        c.charge.over = (1, "plum")
        self.assertRaisesRegex(util.KiwiError, "plum is the control node now", self.press)

    def test_automatic_release_and_manual_update(self):
        c = self.c
        c.release_state = lambda: {"newer": True, "newest": "2.99.0"}
        c._start_job = mock.Mock()
        self.press()
        self.now = SUNDAY
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="quince"):
            self.assertIsNone(c.release_tick())
            c._start_job.assert_not_called()
            for hosts in (["quince"], []):
                c.start("update", hosts, user="anna")
                self.assertIn("quince", c._start_job.call_args.args[0]["hosts"])
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="pear"):
            self.assertIsNotNone(c.release_tick())
            meta, argv = c._start_job.call_args.args[:2]
            self.assertEqual(meta["hosts"], ["off", "pear"])
            self.assertNotIn("quince", argv)
            self.assertIn("--network-update", argv)

    def test_handed_update_and_automatic_retry(self):
        c = self.c
        c._start_job = mock.Mock()
        self.press()
        selfupdate.hand_over(c.dir, "control", "0.1.0", "0.2.0", self.now)
        self.assertIsNotNone(c.handed_tick(self.now))
        self.assertNotIn("quince", c._start_job.call_args.args[0]["hosts"])
        rows = {"quince": {"state": "ok"}}
        c._write_waiting({"quince": {"user": "control", "action": "update"}})
        self.assertIsNone(c._apply_who_is_back(rows))
        c._write_waiting({"quince": {"user": "anna", "action": "update"}})
        self.assertIsNotNone(c._apply_who_is_back(rows))
        self.assertEqual(c._start_job.call_args.args[0]["hosts"], ["quince"])
        self.assertNotIn("keep_skips", c._start_job.call_args.args[0])
        # its own retry of two machines looks at the skips again at each of them; a person's stays apart from it
        self.press(on=False)
        c._retrying.clear()
        c._start_job.reset_mock()
        c._write_waiting({"quince": {"user": "control", "action": "update"}, "pear": {"user": "control", "action": "update"},
                          "off": {"user": "anna", "action": "update"}})
        c._apply_who_is_back({n: {"state": "ok"} for n in ("quince", "pear", "off")})
        self.assertEqual([(sorted(x.args[0]["hosts"]), x.args[0].get("keep_skips")) for x in c._start_job.call_args_list],
                         [(["off"], None), (["pear", "quince"], True)])

    def test_too_late_once_its_update_has_begun(self):
        c = self.c
        os.makedirs(c.jobs_dir, exist_ok=True)
        meta = {"id": "j1", "action": "update", "hosts": ["pear", "quince"], "user": "control", "state": "running", "network_update": True}
        c._write(meta)
        c._working["j1"] = ["pear", "quince"]
        log = ":: pear: its update begins\n:: pear: sending the role script\n"
        util.write_text(c._log_path("j1"), log)
        until = self.press()                                    # pear's turn: quince can still be left out
        self.press(on=False)
        for say, late in (("", True), (":: quince skips this maintenance window.\n", False), (":: quince: update complete\n", False)):
            util.write_text(c._log_path("j1"), log + ":: pear: update complete\n:: quince: its update begins\n" + say)
            if not late:
                self.assertEqual(self.press(), until)
                self.press(on=False)
                continue
            with self.assertRaisesRegex(util.KiwiError, "quince is updating now"):
                self.press()
            self.assertEqual(c.skips.current(self.now), {})
        # a person's own update does not end what they ask for the window
        util.write_text(c._log_path("j1"), log + ":: quince: its update begins\n")
        c._write(dict(meta, user="anna"))
        self.assertEqual(self.press(), until)
        self.press(on=False)
        c._write(dict(meta, network_update=False))      # (hers, that waited for the machine: it runs as this node's)
        self.assertEqual(self.press(), until)
        self.press(on=False)
        # a new WireGuard key for this master, that waited for its window too; and for another one
        for master, late in (("quince", True), ("pear", False)):
            c._write(dict(meta, action="rotate-wireguard", hosts=[], ask={"at": "switch", "module": master}))
            if late:
                with self.assertRaisesRegex(util.KiwiError, "quince is updating now"):
                    self.press()
            else:
                self.assertEqual(self.press(), until)
                self.press(on=False)
        # the node's own update of itself: from the moment it has its turn, before there is a process
        c._write(dict(meta, action="self-update", hosts=["quince"]))
        with self.assertRaisesRegex(util.KiwiError, "quince is updating now"):
            self.press()

    def test_what_a_person_asks_for_does_not_wait_for_the_next_window(self):
        """quince is off and left out of its window. The node's own update of it waits; anna asks for something herself, in
        either order: her part goes when it is back, and only what nobody asked for waits for the window."""
        c = self.c
        c._start_job = mock.Mock()
        os.makedirs(c.jobs_dir, exist_ok=True)
        off = ":: quince is switched off: skipped, nothing changed there\n"

        def ended(action, user):
            util.write_text(c._log_path("j1"), off)
            c._retrying.clear()
            c._read_applied({"id": "j1", "action": action, "hosts": ["quince"], "user": user})
        rows, own = {"quince": {"state": "ok"}}, {"user": "control", "action": "update", "tries": 0, "since": 1}
        self.press()
        for before, asked, goes in (([], "apply", "apply"), ([], "update", "update"), (["apply"], "update", "update"), (["update"], "apply", "update")):
            with self.subTest(before=before, asked=asked):
                c._write_waiting({"quince": dict(own)})
                for action in before:
                    ended(action, "anna")
                ended(asked, "anna")
                c._start_job.reset_mock()
                self.assertIsNotNone(c._apply_who_is_back(rows))
                self.assertEqual(c._start_job.call_args.args[0]["action"], goes)
                self.assertNotIn("keep_skips", c._start_job.call_args.args[0])

    def test_what_a_person_asks_for_starts_with_all_its_tries(self):
        c = self.c
        os.makedirs(c.jobs_dir, exist_ok=True)
        for before in ("control", "anna", "omar"):      # (this node's own that waited, or a person's: theirs too was tried twice)
            for action in ("apply", "update"):
                c._write_waiting({"quince": {"user": before, "action": "update", "tries": 2, "since": 1, "after": self.now + 6 * 3600}})
                util.write_text(c._log_path("j1"), ":: quince is switched off: skipped, nothing changed there\n")
                c._read_applied({"id": "j1", "action": action, "hosts": ["quince"], "user": "anna"})
                got = c.waiting()["quince"]
                self.assertEqual((got["user"], got["tries"], got.get("after")), ("anna" if before == "control" else before, 0, None))

    def test_a_persons_settings_go_on_while_the_update_is_left_out(self):
        """Anna's Apply waits for a machine that is off. The control node's own network update finds it off too, then its window is
        left out: when it is back it gets her settings, and the update stays for the next window."""
        c = self.c
        c._start_job = mock.Mock()
        os.makedirs(c.jobs_dir, exist_ok=True)
        c._write_waiting({"quince": {"user": "anna", "action": "apply", "tries": 0, "since": 1}})
        def ended(action, said):
            util.write_text(c._log_path("j1"), said)
            c._retrying.clear()
            c._read_applied({"id": "j1", "action": action, "hosts": ["quince"], "user": "control"})
        # skipped at its turn: her apply stays as it was
        ended("update", ":: quince: its update begins\n:: quince skips this maintenance window.\n")
        self.assertEqual({k: c.waiting()["quince"][k] for k in ("user", "action")}, {"user": "anna", "action": "apply"})
        ended("update", ":: quince is switched off: skipped, nothing changed there\n")
        self.assertEqual({k: c.waiting()["quince"][k] for k in ("user", "action", "own_update")}, {"user": "anna", "action": "update", "own_update": True})
        self.press()
        rows = {"quince": {"state": "ok"}}
        self.assertIsNotNone(c._apply_who_is_back(rows))
        self.assertEqual(c._start_job.call_args.args[0]["action"], "apply")
        ended("apply", ":: quince: applied\n")
        self.assertEqual({k: v for k, v in c.waiting()["quince"].items() if k in ("user", "action", "own_update")}, {"user": "control", "action": "update"})
        self.assertIsNone(c._apply_who_is_back(rows))
        self.press(on=False)
        self.assertIsNotNone(c._apply_who_is_back(rows))
        self.assertEqual([c._start_job.call_args.args[0][k] for k in ("action", "keep_skips")], ["update", True])

    def test_a_skip_is_no_failed_try(self):
        c = self.c
        c._write_waiting({"quince": {"user": "control", "action": "update", "tries": 2, "since": 1}})
        meta = {"id": "j1", "action": "update", "hosts": ["quince"], "user": "control"}
        os.makedirs(c.jobs_dir, exist_ok=True)
        util.write_text(c._log_path("j1"), ":: quince skips this maintenance window.\n")
        c._read_applied(meta)
        self.assertEqual(c.waiting()["quince"]["tries"], 2)

    def test_a_machine_asleep_in_the_networks_update_gets_it_when_it_is_back(self):
        """quince sleeps by its window or runs on demand while the control node updates the network: "it gets its update when it
        is back". Nobody wakes it for that, asleep again is no failed try, and Not this time holds the update back."""
        c = self.c
        c._start_job = mock.Mock()
        os.makedirs(c.jobs_dir, exist_ok=True)

        def ended(said, user="control"):
            util.write_text(c._log_path("j1"), said)
            c._read_applied({"id": "j1", "action": "update", "hosts": ["pear", "quince"], "user": user})
            c._retrying.clear()
        asleep = ":: pear: update complete\n:: quince is asleep: skipped, nothing changed there (it gets its update when it is back)\n"
        for _again in range(c.RETRIES + 1):
            ended(asleep)
            self.assertEqual({n: (e["user"], e["action"], e["tries"]) for n, e in c.waiting().items()}, {"quince": ("control", "update", 0)})
        self.assertIsNone(c._apply_who_is_back({"quince": {"state": "asleep"}}))
        c._start_job.assert_not_called()
        rows = {"quince": {"state": "ok"}}
        self.press()
        self.assertIsNone(c._apply_who_is_back(rows))
        self.press(on=False)
        self.assertIsNotNone(c._apply_who_is_back(rows))
        self.assertEqual([c._start_job.call_args.args[0][k] for k in ("action", "hosts", "keep_skips")], ["update", ["quince"], True])
        # a retry that a person cancelled meanwhile stays cancelled
        c.forget_waiting("quince")
        self.assertIn("quince", c._retrying)
        ended(asleep)
        self.assertEqual(c.waiting(), {})
        # a person's own update of it is not held back
        ended(asleep, "anna")
        self.press()
        self.assertIsNotNone(c._apply_who_is_back(rows))
        self.assertNotIn("keep_skips", c._start_job.call_args.args[0])

    def test_its_own_update_left_out_while_it_waited_its_turn(self):
        """The control node's update of itself stands in the queue when its window is left out: nothing starts, nothing follows it
        twenty minutes later, and the next window starts it anew."""
        c = self.c
        os.makedirs(c.jobs_dir, exist_ok=True)
        c._release_started = "2.99.0"
        selfupdate.hand_over(c.dir, "control", "0.1.0", "2.99.0", self.now)
        got = selfupdate.read(c.dir)
        util.write_text(selfupdate._path(c.dir), json.dumps(dict(got, self_job="j9")), 0o600)
        self.press()
        meta = {"id": "j9", "action": "self-update", "hosts": ["quince"], "user": "control", "state": "waiting", "ask": {}, "asked": self.now}
        with mock.patch.object(control.subprocess, "Popen", side_effect=AssertionError("started")):
            c._run_job(meta, ["true"], None)
        self.assertIn("skips this window", util.read_text(c._log_path("j9")))
        self.assertEqual((c._release_started, selfupdate.read(c.dir), c.job("j9")["left_out"]), ("", None, True))

    def test_a_long_log_keeps_who_was_left_out(self):
        self.assertTrue(jobsummary.counts(":: quince: its update begins"))
        self.assertTrue(jobsummary.counts(":: quince skips this maintenance window."))

    def test_everyone_skips_after_the_control_nodes_own_update(self):
        c = self.c
        c._start_job = mock.Mock()
        self.info["hosts"] = self.info["hosts"][:1]
        self.press()
        selfupdate.hand_over(c.dir, "control", "0.1.0", "0.2.0", self.now)
        self.assertIsNone(c.handed_tick(self.now))
        c._start_job.assert_not_called()
        self.assertFalse(selfupdate.read(c.dir))

    def test_key_switch_in_the_window(self):
        state = {"wireguard": {"quince": {"switch": "window", "old": "A", "new": "B"}}}
        with mock.patch.object(rotate, "agent_reports", return_value=({}, {})), mock.patch.object(rotate, "switch_waits", return_value=[]):
            def when():
                return self.c.rotation_steps(state, self.now)["wireguard"]["quince"]["switches"]
            self.assertEqual(when(), SUNDAY)
            until = self.press()
            self.now = SUNDAY
            self.assertEqual(when(), until)
            # one that was cut off after the key was sent goes on: the master may have it already
            state["wireguard"]["quince"]["put"] = {"to": "new", "number": 2, "at": ""}
            self.assertEqual(when(), SUNDAY)
            del state["wireguard"]["quince"]["put"]
            self.now = until
            self.assertEqual(when(), self.now)

    def test_cli(self):
        api = mock.Mock()
        with mock.patch.object(controlsync, "api_for", return_value=(api, None)):
            for arg, on in (("--skip", True), ("--undo", False)):
                api.call.return_value = (200, {"machine": "quince", "until": SUNDAY if on else 0})
                args = cli.build_parser().parse_args(["updates", self.f.path, "quince", arg])
                args.fn(args)
                api.call.assert_called_with("POST", "/api/updates/skip", {"machine": "quince", "on": on})

    def test_desktop_actions(self):
        act = test_app_changes.window_part("ui_action", {"CLASSIC_UI": False})
        win = mock.Mock(ui_local={})
        win.doc.path = self.f.path
        for on, flag in (("on", "--skip"), ("off", "--undo")):
            act(win, "updates-skip:%s:quince" % on)()
            self.assertEqual(win.spawn.call_args.args[0], ["updates", self.f.path, "quince", flag])


class Shell(tk.Base):
    def test_services_installed_by_the_window_step(self):
        root = Path(self.tmp)
        clock = root / "date"
        clock.write_text('#!/bin/sh\necho "$NOW"\n')
        clock.chmod(0o755)
        env = dict(os.environ, NOW=str(SUNDAY), PATH=self.tmp + ":" + os.environ["PATH"], KIWI_AGENT_STATE=self.tmp)
        file = root / "updates-skip"
        for target, service in (("ucore", "rpm-ostreed-automatic"), ("coreos", "zincati"),
                                ("debian", "apt-daily-upgrade"), ("armbian", "apt-daily-upgrade"),
                                ("coreos", "kiwi-stack-update")):
            with self.subTest(target=target, service=service):
                path = Path("systemd/system", service + ".service")
                unit = root / ("etc" if service == "kiwi-stack-update" else "usr/lib") / path
                unit.parent.mkdir(parents=True, exist_ok=True)
                unit.touch()
                h = self.fleet({"defaults": self.base_defaults(target=target), "hosts": {"lime": {}}}).hosts["lime"]
                sh = ["set -eu", "ks_say() { :; }", "systemctl() { :; }"] + roles.window_file_lines(h) + roles.window_lines()
                subprocess.run(["bash", "-c", "\n".join(sh + ["ks_update_window"])], check=True, env=dict(env, KS_WINDOW_ROOT=self.tmp))
                drop = Path(str(root / "etc" / path) + ".d/05-kiwi-skip.conf")
                script = json.loads(drop.read_text().split("ExecCondition=+:/bin/sh -c ")[1]).replace("%%", "%")
                for contents, status in ((str(SUNDAY + 1), 1), (str(SUNDAY), 0), (str(SUNDAY - 1), 0), ("bad", 0),
                                         (str(SUNDAY + 1) + "\n2", 0), (str(SUNDAY + 15 * DAY) + "\n", 1),
                                         (str(SUNDAY + 15 * DAY + 1), 0), ("9" * 100, 0), ("", 0)):
                    file.write_text(contents)
                    self.assertEqual(subprocess.run(["sh", "-c", script], env=env).returncode, status, contents)

    def test_reboot_timer(self):
        r = restart.TestTheRestartAsksFirst()
        r.setUp()
        self.addCleanup(r.doCleanups)
        path = Path(r.tmp, "lib/agent/updates-skip")
        path.parent.mkdir()
        path.write_text(str(r.BEGIN + 121))
        self.assertFalse(r.window(0, at=120)[1])
        self.assertEqual(r.calls, [])
        self.assertTrue(r.window(0, at=121)[1])

    def test_agent_holds_services_stops_zincati_and_still_runs_a_persons_update(self):
        a = test_orders.TestAgentOrders()
        a.setUp()
        self.addCleanup(a.doCleanups)
        a.w("bin/date", '#!/bin/sh\ncase "$*" in *%a*) echo Sun;; *) echo %d;; esac\n'.replace("%d", str(SUNDAY)), 0o755)
        a.w("no-kiwi-stack", '#!/bin/sh\necho "stack $*" >> %s/said\n' % a.t, 0o755)
        a.script = a.script.replace("/etc/kiwi-server/restart-pending", a.t + "/pending")
        a.w("pending", "kn-app\n")
        # Zincati as systemd tells it: there and enabled, runs until it is stopped; `stuck`: a stop does nothing, `deaf`: no answer
        a.w("bin/systemctl", """#!/bin/sh
echo "systemctl $*" >> %(t)s/said
case "$*" in
    "is-active -q zincati.service") [ -e %(t)s/runs ] ;;
    "is-active zincati.service") if [ -e %(t)s/deaf ]; then exit 1; elif [ -e %(t)s/runs ]; then echo active; else echo inactive; exit 3; fi ;;
    "stop zincati.service") [ -e %(t)s/stuck ] || rm -f %(t)s/runs ;;
    "start zincati.service") : > %(t)s/runs ;;
    "is-enabled zincati.service") if [ -e %(t)s/deaf ]; then echo "Failed to connect to bus"; exit 1; fi; echo enabled ;;
esac
""" % {"t": a.t}, 0o755)
        a.w("runs", "")
        a.w("stuck", "")
        Path(a.t, "engine").mkdir()
        a.w("engine/window", "Sun@03:30+90\n")
        path = Path(a.t, "state/updates-skip")
        def order(until):
            return "updates-skip %d %d %s\n" % (until, SUNDAY, machineagent.skip_signature(test_orders.KEY, "quince", until, SUNDAY))
        a.w("answer", order(SUNDAY + WEEK) + a.order("one", "update", "-", SUNDAY))
        a.run_agent()
        # it could not be stopped: the machine does not say that this window is left out, and tries again
        a.w("answer", "")
        a.run_agent()
        self.assertEqual(pieces.said(a.sent(1)).get("updates_skip"), 0)
        os.unlink(a.t + "/stuck")
        a.w("deaf", "")                 # nobody can say whether it runs: not said to be left out either
        a.run_agent()
        self.assertEqual(pieces.said(a.sent(2)).get("updates_skip"), 0)
        os.unlink(a.t + "/deaf")
        a.run_agent()
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(int(path.read_text()), SUNDAY + WEEK)
        said = a.said()
        self.assertIn("systemctl stop zincati.service", said)
        self.assertNotIn("stack held", said)
        self.assertIn("stack update", said)
        a.w("answer", "updates-skip 0 %d forged\n" % SUNDAY)
        a.run_agent()
        self.assertTrue(path.exists())
        self.assertEqual(pieces.said(a.sent(4))["updates_skip"], SUNDAY + WEEK)
        a.w("answer", order(0))
        a.w("deaf", "")                 # systemd does not say whether it is enabled: nothing is forgotten
        a.run_agent()
        self.assertTrue(path.exists())
        os.unlink(a.t + "/deaf")
        a.run_agent()
        self.assertFalse(path.exists())
        said = a.said()
        self.assertIn("systemctl start zincati.service", said)
        self.assertIn("stack held", said)
        a.w("hold", "")
        for t in (SUNDAY, SUNDAY + 15 * DAY + 1):
            path.write_text(str(t))
            a.run_agent()
            self.assertFalse(path.exists())
            self.assertIn("systemctl start zincati.service", a.said())


class Ram(unittest.TestCase):
    def test_skip_while_a_network_job_waits_then_update_by_hand(self):
        n = test_renew.TestUpdateNetwork()
        n.setUp()
        self.addCleanup(n.doCleanups)
        skips = updateskip.Skips(os.path.join(n.f.dir, "control"))
        skips.skip(n.f.hosts["gate"], time.time())
        with mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1", KIWI_KEEP_SKIPS="1"):
            rc, out, err = n.update("gate")
        self.assertEqual((rc, n.log), (0, []), out + err)
        self.assertIn("gate skips this maintenance window.", out)
        with mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1"):
            rc, out, err = n.update("--network-update", "gate")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(n.log, [])
        self.assertIn("gate skips this maintenance window.", out)
        rc, out, err = n.update("gate")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(n.w["gate"].runs, test_renew.NEW)

    def test_skip_during_the_upload(self):
        n = test_renew.TestUpdateNetwork()
        n.setUp()
        self.addCleanup(n.doCleanups)
        w = n.w["gate"]
        upload = w.upload_iso
        def while_up(*args, **kw):
            upload(*args, **kw)
            updateskip.Skips(os.path.join(n.f.dir, "control")).skip(n.f.hosts["gate"], n.now[0])
        with mock.patch.object(w, "upload_iso", while_up), mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1", KIWI_UNTIL=str(2 ** 40)):
            rc, out, err = n.update("gate")
        self.assertIn("skips this maintenance window", err, out)
        self.assertEqual((rc, w.runs, w.power_on), (1, test_renew.OLD, True))
        self.assertNotIn("gate: reboot", " ".join(n.log))

    def test_images(self):
        n = test_renew.TestInItsWindow()
        n.setUp()
        self.addCleanup(n.doCleanups)
        n.c.skip_updates("gate", True, "anna")
        self.assertEqual(n.tick(1), "job")
        self.assertEqual(n.jobs[0][1], ["gate-b"])
        n.now[0] += WEEK
        self.assertEqual(n.tick(), "job")
        self.assertEqual(n.jobs[-1][1], ["gate"])


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen") and tk._have_web(), "age, fastapi or uvicorn not installed")
class Routes(tk.WebBase):
    call = test_may.RoutesTest.call

    def test_operator_and_admin(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.c.store.add("pixel", tk.store.keygen(self.c.store.pq())[1])
        csrf = self.c.csrf(self.cookie.split("=", 1)[1])
        data = {"machine": "a", "on": True}
        api = "/api/updates/skip"
        info = {"hosts": [{"name": "a", "hostname": "a.home", "role": "node", "phase": "applied", "modules": [],
                           "sites": [], "updates": self.f.hosts["a"].updates(), "timezone": self.f.hosts["a"].cfg.get("timezone")}]}
        self.c.fleet_info = lambda **kw: info
        self.c.status = lambda: {"hosts": [{"host": "a", "state": "off", "facts": {}}]}
        self.c.look = mock.Mock()
        page = "/hosts/a?look=shared"
        with mock.patch.object(self.c, "role_of", return_value="viewer"):
            self.assertNotIn('action="/updates/skip"', self.ask(page)[1])
            row = self.call("GET", "/api/status")[1]["hosts"][0]
            self.assertFalse(ui.window_rows(ui.machine("a", info["hosts"][0], row))[1]["buttons"])
            self.assertEqual(self.call("POST", api, data)[0], 403)
            self.assertEqual(self.ask("/updates/skip", dict(data, csrf=csrf, on="1"))[0], 403)
        with mock.patch.object(self.c, "role_of", return_value="operator"):
            code, html = self.ask(page)
            self.assertEqual(code, 200)
            self.assertIn('action="/updates/skip"', html)
            self.assertIn('name="machine" value="a"', html)
            self.assertEqual(self.call("POST", api, dict(data, on="false"))[0], 400)
            status, result = self.call("POST", api, data)
            self.assertEqual(status, 200, result)
            self.assertGreater(result["until"], self.c.clock())
            self.assertIn("next report", self.ask(page)[1])
            row = self.call("GET", "/api/status")[1]["hosts"][0]
            self.assertTrue(row["updates_pending"])
            self.assertEqual(row["updates_next"], result["until"])
        self.assertEqual(self.ask("/updates/skip", {"machine": "a", "on": "", "csrf": csrf})[0], 303)
        self.assertFalse(self.c.skips.current(self.c.clock()))
