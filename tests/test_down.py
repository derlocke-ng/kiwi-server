"""Machines that are down on purpose (control.down; the owner, 19 Dec 2026: Kiwi asked whether the VPN is on while the control node
restarted as planned: "I want that properly"): who, why and by whom, in the status, the watch and the stream, before they go."""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import config, unlock, util, watchdog  # noqa: E402


class DownBase(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.names = sorted(config.Fleet.load(self.c.fleet_path).hosts)
        self.ran = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ran")

    def runs(self, code=0):
        self.c.kiwi = [sys.executable, "-c", "import sys; open(%r, 'a').write(' '.join(sys.argv[1:])); sys.exit(%d)" % (self.ran, code)]

    def went(self):                 # (the stub runs for every command of the node, its looks too)
        return os.path.exists(self.ran) and "restart" in util.read_text(self.ran)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class DownTest(DownBase):
    def test_a_restart_is_known_until_the_machine_reports_with_another_boot(self):
        self.runs()
        n = self.names[0]
        self.c._boots[n] = "boot1"
        self.assertEqual(self.c.down(), [])
        with mock.patch.object(unlock, "_way", lambda h: "by a person"):
            self.c.start("reboot", [n], user="pixel-10a", wait=True)
            got = self.c.down()
        self.assertEqual([(x["name"], x["why"], x["by"], x["control"], x["unlock"]) for x in got], [(n, "reboot", "pixel-10a", False, True)])
        self.assertLess(abs(got[0]["at"] - time.time()), 30)
        self.assertIn(n, util.read_text(self.ran))
        self.c._goes_down(n, "reboot", boot="boot1")            # its own last word follows: who started it stays
        self.assertEqual(self.c.down()[0]["by"], "pixel-10a")
        self.c._came_up(n, "boot1")                             # a report that was under way: not back yet
        self.assertEqual(len(self.c.down()), 1)
        self.c._came_up(n, "boot2")
        self.assertEqual(self.c.down(), [])

    def test_one_that_did_not_go_is_not_listed_and_a_long_restart_is_a_fault(self):
        n = self.names[0]
        self.runs(code=1)
        self.c.start("reboot", [n], user="desk", wait=True)
        self.assertEqual(self.c.down(), [])
        now = [1_800_000_000]
        self.c.clock = lambda: now[0]
        self.c._goes_down(n, "reboot", boot="boot1")
        self.c._goes_down("other", "poweroff", boot="boot1")
        now[0] += watchdog.PLANNED_WAIT + 1
        self.assertEqual([x["name"] for x in self.c.down()], ["other"])       # switched off stays until it is back

    def test_every_open_app_hears_of_the_control_nodes_own_restart_before_it_goes(self):
        self.runs()
        n = self.names[0]
        req = urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": self.cookie})
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": n}), mock.patch.object(self.c, "TOLD_BEFORE", 4):
            with urllib.request.urlopen(req, timeout=15) as r:
                threading.Timer(1, lambda: self.c.start("reboot", [n], user="pixel-10a")).start()
                got = ""
                while "event: down" not in got or not got.endswith("\n\n"):
                    got += r.readline().decode()
                self.assertFalse(self.went())                   # told, and still there
                first = json.loads(got.split("event: down\ndata: ")[1].split("\n")[0])["down"]
                self.assertEqual([(x["name"], x["by"], x["control"]) for x in first], [(n, "pixel-10a", True)])
                end = time.time() + 10
                while not self.went() and time.time() < end:
                    time.sleep(0.1)
                self.assertTrue(self.went())
                self.c._boots[n] = "boot1"
                self.c._down[n]["boot"] = "boot1"
                self.c._came_up(n, "boot2")                     # the empty list too
                got = ""
                while "event: down" not in got or not got.endswith("\n\n"):
                    got += r.readline().decode()
                self.assertIn('data: {"down": [], "say": null}', got)

    def test_home_counts_no_fault_for_it(self):
        n = self.names[0]
        rows = [{"host": x, "target": "", "ok": x != n, "state": "down" if x == n else "ok", "output": "", "facts": {}, "notes": [],
                 "problems": [{"level": "bad", "text": "unreachable", "key": "down", "hint": "", "actions": []}] if x == n else []}
                for x in self.names]
        listed = {"hosts": [{"name": x, "hostname": x + ".home", "role": "node", "modules": [], "sites": [], "next": "", "phase": "applied"}
                            for x in self.names]}
        with mock.patch.object(self.c, "status", lambda *a, **k: {"time": time.time(), "hosts": rows}), \
                mock.patch.object(self.c, "fleet_info", lambda *a, **k: listed), mock.patch.object(self.c, "looking", False):
            self.assertIn("critical or unreachable", self.ask("/")[1])
            self.c._goes_down(n, "reboot", by="pixel-10a", boot="boot1")
            self.assertNotIn("critical or unreachable", self.ask("/")[1])
            self.assertNotIn("machines are OK", self.ask("/")[1])          # (it said "All 5", and "All 0" of a network of one)
            self.assertIn("Nothing is wrong. 1 restarting", self.ask("/")[1])
            page = self.ask("/hosts/" + n)[1]
            self.assertIn("Restarting", page)
            self.assertNotIn("kiwi:", page)             # (its details, extras and next step each came to their place)
            self.assertIn("Planned, by pixel-10a, ", page)
            said = json.loads(self.ask("/api/status")[1])
            self.assertEqual([x["name"] for x in said["down"]], [n])
            self.assertEqual(next(h for h in said["hosts"] if h["host"] == n)["state"], "down")     # what the look saw stays

    def test_kiwi_server_hears_what_waits_for_a_maintenance_window(self):
        """Backlog 234, 23 Dec 2026: the app had "Restart scheduled" with "Restart now" drawn, and never got the word it is drawn from."""
        from kiwiserver import ui
        n = self.names[0]
        rows = [{"host": n, "target": "", "ok": True, "state": "ok", "output": "", "facts": {}, "notes": [], "problems": []}]
        held = {"state": "held", "held": ["reverse-proxy"], "window": "Sunday from 03:30", "whole": True}

        def said(asking=()):
            with mock.patch.object(self.c, "status", lambda *a, **k: {"time": time.time(), "hosts": rows}), \
                    mock.patch.object(self.c, "engine", lambda: {n: held}), mock.patch.object(self.c, "asking", lambda: list(asking)):
                return json.loads(self.ask("/api/status")[1])["hosts"][0]
        self.assertEqual(said()["engine"], held)
        self.assertNotIn("engine", said([n]))               # (not known yet: a control node that just started)
        self.assertNotIn("engine", rows[0])                 # what it keeps stays as it is
        m = ui.machine(n, {"role": "node", "modules": [], "sites": [], "phase": "applied"}, said())
        self.assertEqual(ui.engine_row(m)["buttons"][0]["do"], "held-now:" + n)

    def test_the_first_line_of_home_says_who_is_away(self):
        from kiwiserver import ui

        def line(**by):
            words = {"ok": "OK", "restarting": "restarting", "off": "switched off"}
            c = {"by": by, "total": by.get("ok", 0), "list": [{"key": k, "words": words[k], "n": n, "level": ""} for k, n in by.items()]}
            net = {"machines": [{"name": "m%d" % i, "standby_of": "", "phase": "applied"} for i in range(sum(by.values()))],
                   "checked": 1, "silent": []}
            with mock.patch.object(ui, "counts", lambda net: c):
                return json.dumps(ui.summary(net, None))
        self.assertIn("All 3 machines are OK", line(ok=3))
        self.assertIn("The machine is OK", line(ok=1))
        self.assertIn("Nothing is wrong. 1 restarting.", line(restarting=1))
        self.assertIn("Nothing is wrong. 1 ok, 1 switched off.", line(ok=1, off=1))



@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class KiwiServerTest(DownBase):
    """Kiwi Server while the control node, or another machine, restarts as planned (backlog 233): the control page said
    "papaya restarts", the app "Unreachable" in red, with a message."""
    SAID = {"down": [{"name": "papaya", "why": "reboot", "by": "anna", "at": 1_800_000_000, "control": True, "unlock": False}], "say": None}

    def test_the_stream_reaches_the_app_as_lines(self):
        from kiwiserver import cli, controlsync
        n = self.names[0]
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": n}), mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
            self.c._goes_down(n, "reboot", by="anna", boot="b1")
            api = controlsync.Api(self.url)
            api.token = "tok"
            stream = api.events()
            got = [next(stream), next(stream)]
            stream.close()
        self.assertEqual([k for k, _w in got], ["down", "change"])
        self.assertEqual(([x["name"] for x in got[0][1]["down"]], got[0][1]["say"]["title"]), ([n], "%s restarts" % n))
        self.assertRegex(got[1][1], r"^\S+$")
        out = io.StringIO()
        with mock.patch.object(controlsync, "watch_api", lambda *a: iter(got)), contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["control", "watch", self.c.fleet_path])
        lines = [x.partition(" ") for x in out.getvalue().splitlines()]
        self.assertEqual([x[0] for x in lines], ["down", "change"])
        self.assertEqual(json.loads(lines[0][2])["down"][0]["by"], "anna")

    def test_a_job_there_reaches_the_app_as_its_bar(self):
        """A job on the control node somebody else started (the page, Kiwi): the stream says its bar (ui.applying), the app
        shows it under its header bar (521 A; build 1 showed only the app's own jobs)."""
        from kiwiserver import cli, controlsync
        gate = os.path.join(self.tmp, "gate")
        self.c.kiwi = [sys.executable, "-c", "import os, sys, time\nwhile sys.argv[1:2] == ['apply'] and not os.path.exists(%r): "
                                             "time.sleep(0.1)" % gate]
        n = self.names[0]
        try:
            with mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
                jid = self.c.start("apply", [n], user="anna")
                for _ in range(100):
                    if (self.c.job(jid) or {}).get("state") == "running":
                        break
                    time.sleep(0.1)
                waiting = self.c.start("plan", [n], user="anna")
                api = controlsync.Api(self.url)
                api.token = "tok"
                stream = api.events()
                got = []
                for kind, what in stream:
                    got.append((kind, what))
                    if kind == "applying" or len(got) > 4:
                        break
                stream.close()
        finally:
            open(gate, "w").close()
        bar = dict(got)["applying"]
        self.assertEqual([q["id"] for q in bar["queue"]], [waiting])
        self.assertEqual((bar["level"], bar["job"], bar["go"], bar["button"]), ("run", jid, "/jobs/" + jid, "Open job"))
        out = io.StringIO()
        with mock.patch.object(controlsync, "watch_api", lambda *a: iter([("applying", bar), ("applying", None)])), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["control", "watch", self.c.fleet_path])
        lines = [x.partition(" ") for x in out.getvalue().splitlines()]
        self.assertEqual([(x[0], json.loads(x[2]) and json.loads(x[2])["job"]) for x in lines], [("applying", jid), ("applying", None)])

    def test_the_look_of_the_control_node_brings_it_too(self):
        from kiwiserver import cli, controlsync
        fleet = config.Fleet.load(self.c.fleet_path)
        rows = [{"host": x, "ok": True, "state": "ok", "problems": [], "facts": {}} for x in fleet.hosts]
        args = types.SimpleNamespace(hosts=[], ssh=None, porcelain=True)
        with mock.patch.object(controlsync, "remote_of", lambda d: "https://control.example"), mock.patch.object(
                controlsync, "status_api", lambda d: {"hosts": rows, "time": time.time(), "down": self.SAID["down"]}):
            self.assertEqual(cli.status_from_control(fleet, args)["down"], self.SAID["down"])

    def test_what_the_app_keeps_while_the_control_node_is_away(self):
        from kiwiserver import ui
        at = util.at(1_800_000_000)
        say = {"title": "papaya restarts", "line": "Planned by anna, since %s." % at, "back": True, "quiet": False}
        self.assertEqual(ui.heard_down(self.SAID, 1000, 1000 + watchdog.PLANNED_WAIT), (self.SAID["down"], say))
        self.assertEqual(ui.heard_down(self.SAID, 1000, 1001 + watchdog.PLANNED_WAIT), ([], None))        # longer than one may: a fault
        off = {"down": [dict(self.SAID["down"][0], why="poweroff")]}
        self.assertEqual(ui.heard_down(off, 0, 1e6)[1]["title"], "papaya is switched off")
        # a job that ends with its restart: only while it does not answer
        job = {"down": [], "say": dict(say, quiet=True)}
        self.assertEqual([ui.heard_down(job, 0, 1, away)[1] for away in (False, True)], [None, dict(say, quiet=True)])
        self.assertIsNone(ui.heard_down(job, 0, 1 + watchdog.PLANNED_WAIT, True)[1])
        self.assertEqual(ui.heard_down({}, 0, 1, True), ([], None))                  # not planned: nothing of it
        self.assertIsNone(ui.heard_down({"down": [], "say": say}, 0, 1, True)[1])      # (it is back: the list is empty)

    def test_what_its_page_says_meanwhile(self):
        """Nothing it has not said is a warning: "no backup seen yet" stood there because it did not answer."""
        from kiwiserver import machtable, ui
        listed = {"role": "node", "modules": ["backup"], "sites": [], "phase": "applied", "applied": time.time() - 60}
        gone = {"host": "papaya", "ok": False, "state": "down", "facts": {}, "problems": [{"level": "bad", "text": "unreachable", "key": "unreachable"}]}
        for down, says in ((self.SAID["down"], "Restarting"), ([dict(self.SAID["down"][0], why="poweroff")], "Switched off"), ([], "Unreachable")):
            m = ui.machine("papaya", listed, machtable.as_planned({"hosts": [gone]}, down)["hosts"][0])
            self.assertEqual([x for x, _level in ui.chips(m) if "backup" in x], [])
            self.assertIn("%s; Preview needs it" % says, json.dumps(ui.machine_overview(m)))
        m = ui.machine("papaya", listed, dict(gone, ok=True, state="ok", problems=[], facts={"uptime": 60}))
        self.assertIn(("no backup seen yet", "warn"), ui.chips(m))

    def test_why_it_does_not_answer(self):
        from kiwiserver import controlsync, ui
        say = {"title": "papaya restarts", "line": "Planned by anna, since 15:02."}
        with self.assertRaises(util.NamedError) as e:
            controlsync.Api("http://127.0.0.1:9").call("GET", "/api/status")
        self.assertEqual(ui.node_silent("Out of sync: %s" % e.exception, say), "Out of sync: papaya restarts. Planned by anna, since 15:02.")
        self.assertEqual(ui.node_silent("Saved here: the control node did not answer", say), "Saved here: papaya restarts. Planned by anna, since 15:02.")
        self.assertEqual(ui.node_silent("Out of sync: %s" % e.exception, None), "Out of sync: %s" % e.exception)
        self.assertEqual(ui.node_silent("the spare control node does not answer at x", say), "the spare control node does not answer at x")

    def test_the_apps_window(self):
        """Its methods with a stand-in window: a machine that restarts as planned is not unreachable, and nothing is noted of it."""
        from test_app_changes import window_part
        from kiwiserver import machtable, ui
        ns = {"time": time, "uimod": ui, "machtable": machtable, "UnlockDialog": type("UnlockDialog", (), {})}
        for name in ("heard_down", "as_planned", "node_goes", "show_down", "answer_machines"):
            window_part(name, ns)
        shown, noted = [], []
        w = types.SimpleNamespace(generation=1, down=({}, 0), node_away=False, live={}, _last_live=None, checked=1, last_seen={}, _control_said=0,
                                  CONTROL_SAID=900, emergencies=[], silent=[], polling=True, locked=lambda: False,
                                  b_refresh=mock.Mock(), update_rows=mock.Mock(), update_jobbar=mock.Mock(), render_current=mock.Mock(), notify_waits=mock.Mock(), poll_soon=mock.Mock(),
                                  remember=lambda *a: noted.append(a[0]), area_bins={},       # (Disk unlock's area is not drawn here)
                                  down_banner=types.SimpleNamespace(set_title=shown.append, set_revealed=shown.append))
        for name in ("heard_down", "as_planned", "node_goes", "show_down", "answer_machines"):
            setattr(w, name, types.MethodType(ns[name], w))
        full = {"level": "warn", "text": "disk nearly full", "key": "disk"}
        good = {"host": "papaya", "ok": True, "state": "warn", "problems": [full], "facts": {}}
        gone = {"host": "papaya", "ok": False, "state": "down", "facts": {}, "problems": [{"level": "bad", "text": "unreachable", "key": "unreachable"}]}
        w.answer_machines(1, {"hosts": [good]})
        noted.clear()
        w.heard_down(1, self.SAID)
        self.assertEqual(shown[-2:], ["papaya restarts. Planned by anna, since %s." % util.at(1_800_000_000), True])
        self.assertEqual(w.live["papaya"], good)                            # (it answers until it goes)
        w.heard_down(1, None)                                               # it went: the same words
        w.answer_machines(1, {"hosts": [gone]})
        self.assertEqual((w.live["papaya"]["state"], w.live["papaya"]["problems"], noted), ("restarting", [], []))
        self.assertTrue(shown[-1])
        w.poll_soon.assert_not_called()
        w.heard_down(1, {})                                                 # it is back: asked again at once
        self.assertFalse(shown[-1])
        w.poll_soon.assert_called_once_with()
        w.answer_machines(1, {"hosts": [gone]})
        self.assertEqual((w.live["papaya"]["state"], len(noted)), ("down", 1))      # not planned: as before
        w.heard_down(2, self.SAID)                                          # (of a network that is no longer open)
        self.assertFalse(shown[-1])


if __name__ == "__main__":
    unittest.main()
