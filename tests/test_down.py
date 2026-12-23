"""Machines that are down on purpose (control.down; the owner, 19 Dec 2026: Kiwi asked whether the VPN is on while the control node
restarted as planned: "I want that properly"): who, why and by whom, in the status, the watch and the stream, before they go."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import config, unlock, util, watchdog  # noqa: E402


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class DownTest(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.names = sorted(config.Fleet.load(self.c.fleet_path).hosts)
        self.ran = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ran")

    def runs(self, code=0):
        self.c.kiwi = [sys.executable, "-c", "import sys; open(%r, 'a').write(' '.join(sys.argv[1:])); sys.exit(%d)" % (self.ran, code)]

    def went(self):                 # (the stub runs for every command of the node, its looks too)
        return os.path.exists(self.ran) and "restart" in util.read_text(self.ran)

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
            self.assertIn("Planned, by pixel-10a, ", page)
            said = json.loads(self.ask("/api/status")[1])
            self.assertEqual([x["name"] for x in said["down"]], [n])
            self.assertEqual(next(h for h in said["hosts"] if h["host"] == n)["state"], "down")     # what the look saw stays

    def test_kiwi_server_hears_what_waits_for_a_maintenance_window(self):
        """Backlog 234, 23 Dec 2026: the app had "Restart scheduled" with "Restart now" drawn, and never got the word it is drawn from."""
        from kiwiserver import ui
        a, b = self.names[:2]
        rows = [{"host": x, "target": "", "ok": True, "state": "ok", "output": "", "facts": {}, "notes": [], "problems": []} for x in self.names]
        held = {"state": "held", "held": ["reverse-proxy"], "window": "Sunday from 03:30", "whole": True}
        with mock.patch.object(self.c, "status", lambda *a, **k: {"time": time.time(), "hosts": rows}), \
                mock.patch.object(self.c, "engine", lambda: {a: held, b: dict(held)}), mock.patch.object(self.c, "asking", lambda: [b]):
            said = {h["host"]: h for h in json.loads(self.ask("/api/status")[1])["hosts"]}
        self.assertEqual(said[a]["engine"], held)
        self.assertNotIn("engine", said[b])                 # (not known yet: a control node that just started)
        self.assertNotIn("engine", rows[0])                 # what it keeps stays as it is
        m = ui.machine(a, {"role": "node", "modules": [], "sites": [], "phase": "applied"}, said[a])
        self.assertEqual(ui.engine_row(m)["buttons"][0]["do"], "held-now:" + a)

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


if __name__ == "__main__":
    unittest.main()
