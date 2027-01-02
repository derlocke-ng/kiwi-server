"""A machine whose disk was unlocked from this computer, or that was restarted from it, is starting until it answers. Without a control
node nobody else says so: a machine off on demand stood there as Suspended while it started (the owner, 2 Jan 2027)."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwi_test import own_network  # noqa: E402
from kiwiserver import bootrelay, cli, fleetstate, machtable, partstandby, ui, util, watchdog  # noqa: E402

NET = """defaults: {domain: example, admin: {ssh_keys: []}}
hosts:
  desk: {role: node, target: ucore, on_demand: true, network: {address: 192.0.2.5/24}}
  plum: {role: node, target: ucore, network: {address: 192.0.2.6/24}}
"""


class Starting(unittest.TestCase):
    def setUp(self):
        own_network(self)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "fleet.yaml")
        util.write_text(self.path, NET)
        self.fleet = cli.config.Fleet.load(self.path)
        self.place = {}
        for what, name, stand_in in ((cli.remote, "tried", lambda h: (None, "%s does not answer" % h.name)),
                                     (cli.unlock, "waiting_place", lambda h, **_k: self.place.get(h.name)),
                                     (cli, "tang_asking", lambda *_a, **_k: set()), (cli, "status_from_control", lambda *_a, **_k: None)):
            p = mock.patch.object(what, name, stand_in)
            p.start()
            self.addCleanup(p.stop)

    def rows(self, *more):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), contextlib.suppress(SystemExit):
            cli.main(["status", self.path, "--porcelain", *more])
        lines = [json.loads(x) for x in out.getvalue().splitlines()] if more else json.loads(out.getvalue())["hosts"]
        return {r["host"]: r for r in lines if r.get("host")}

    def test_as_before_without_an_unlock(self):
        rows = self.rows()
        self.assertEqual([(rows[n]["state"], rows[n].get("soon")) for n in ("desk", "plum")], [("asleep", None), ("down", None)])
        self.assertTrue(rows["plum"]["problems"])

    def test_unlocked_from_here_it_is_starting(self):
        for n in ("desk", "plum"):
            cli.mark_coming(self.fleet, n, "unlocked")
        for rows in (self.rows(), self.rows("--as-they-answer")):
            for n in ("desk", "plum"):
                self.assertEqual((rows[n]["state"], rows[n]["ok"], rows[n]["soon"], rows[n]["problems"]), ("starting", False, True, []))
                self.assertRegex(rows[n]["notes"][0], r"^unlocked \d\d:\d\d$")
                self.assertEqual(rows[n]["details"][0]["title"], "Starting")

    def test_restarted_from_here_it_is_restarting(self):
        cli.mark_coming(self.fleet, "desk", "restarted")
        self.assertEqual(self.rows()["desk"]["state"], "restarting")

    def test_one_that_waits_for_unlock_says_so(self):
        cli.mark_coming(self.fleet, "plum", "restarted")
        self.place["plum"] = ("192.0.2.6", 22, None)
        self.assertEqual(self.rows()["plum"]["locked"], True)

    def test_a_boot_key_or_an_address_nobody_knows_is_said_at_once(self):
        """These minutes hid that another machine answers there, or that its disk dials from elsewhere (Gemini's review, 2 Jan 2027)."""
        for n in ("desk", "plum"):          # (one that runs on demand too: it is not off)
            cli.mark_coming(self.fleet, n, "restarted")
        with mock.patch.object(cli.unlock, "boot_key_unknown", lambda h: "192.0.2.6"):
            rows = self.rows()
        for n in ("desk", "plum"):
            self.assertNotIn(rows[n]["state"], ("starting", "restarting", "asleep"))
            self.assertIn("with a boot key not on record", json.dumps(rows[n]["problems"]))
        asks = [{"machine": "plum", "site": "", "copied": False, "address": "198.51.100.7"}]
        with mock.patch.object(bootrelay, "participants", return_value=["plum"]), mock.patch.object(bootrelay, "carriers", return_value=[]), \
                mock.patch.object(bootrelay, "ask_dials", return_value={"asks": asks, "allowed": [], "silent": []}):
            row = self.rows()["plum"]
        self.assertNotIn(row["state"], ("starting", "restarting"))
        self.assertIn("waiting for unlock at a new address", json.dumps(row["problems"]))
        self.assertEqual(self.rows()["plum"]["state"], "restarting")

    def test_it_ends(self):
        """One that does not come back is what it was before: nothing stays starting for ever."""
        now = time.time()
        self.assertEqual(cli.COMING["restarted"], watchdog.PLANNED_WAIT)
        for why, most in cli.COMING.items():
            state = {"coming": {"desk": {"at": now - most + 5, "why": why}}}
            self.assertTrue(cli.coming(state, "desk", now))
            self.assertIsNone(cli.coming(state, "desk", now + 6))
            self.assertIsNone(cli.coming(state, "desk", now - most))        # (the clock went back)
        for odd in (None, 5, {}, {"at": "x", "why": "unlocked"}, {"at": now, "why": "odd"}):
            self.assertIsNone(cli.coming({"coming": {"desk": odd}}, "desk", now))
        cli.change_state(self.fleet, lambda st: st.update(coming={"desk": {"at": now - 301, "why": "unlocked"}}))
        self.assertEqual(self.rows()["desk"]["state"], "asleep")

    def test_it_answers_and_the_mark_goes(self):
        for n in ("desk", "plum"):
            cli.mark_coming(self.fleet, n, "unlocked" if n == "desk" else "restarted")
        st = cli.fleet_state(self.fleet)
        st["coming"]["plum"]["at"] -= 60
        cli.came_back(self.fleet, st, [{"host": "desk", "ok": True, "facts": {"uptime": 900}},       # (it waited at its prompt for long)
                                       {"host": "plum", "ok": True, "facts": {"uptime": 90000}}])      # (told to restart, it has not gone yet)
        self.assertEqual(list(cli.fleet_state(self.fleet)["coming"]), ["plum"])
        cli.came_back(self.fleet, st, [{"host": "plum", "ok": True, "facts": {"uptime": 40}}])
        self.assertEqual(cli.fleet_state(self.fleet)["coming"], {})

    def test_switched_off_or_removed_it_is_not_on_its_way(self):
        for ends in (lambda: cli.mark_off(self.fleet, "desk", True),
                     lambda: cli.change_state(self.fleet, lambda st: cli.forget_machine(st, "desk"))):
            cli.mark_coming(self.fleet, "desk", "unlocked")
            ends()
            self.assertFalse(cli.fleet_state(self.fleet).get("coming"))
        self.assertIn("coming", fleetstate.HERE_ONLY)       # (only this computer knows it: no other controller gets it)

    def test_a_state_that_cannot_be_written_fails_no_unlock(self):
        with mock.patch.object(cli, "change_state", side_effect=OSError("no space left on device")):
            cli.mark_coming(self.fleet, "desk", "unlocked")
        cli.mark_coming(self.fleet, "desk", "unlocked")
        with mock.patch.object(cli, "change_state", side_effect=OSError("no space left on device")):        # (nor a look)
            cli.came_back(self.fleet, cli.fleet_state(self.fleet), [{"host": "desk", "ok": True, "facts": {}}])

    def test_its_words(self):
        self.assertEqual((machtable.WORDS["starting"], ui.WORDS["starting"]), ("starting", "Starting"))
        self.assertIn("starting", machtable.RESTS)
        self.assertNotIn("starting", ui.AWAY)               # (it runs: no Power on)
        self.assertEqual(ui.checked_at("05:45:10"), "checked 05:45:10")
        self.assertEqual(ui.checked_at("05:45:10", True), "checked 05:45:10, control node does not answer")
        self.assertTrue(partstandby)

    def test_its_overview(self):
        from test_load_and_links import machine, made_up_net
        m = machine(made_up_net(), "guava")
        m.update(state="starting", ok=False, wol=True, details=[{"title": "Starting", "line": "Unlocked 05:42", "info": ""}])
        r = next(p for p in ui.machine_overview(m) if p.get("kind") == "group" and p["rows"] and p["rows"][0]["title"] == "Starting")["rows"]
        self.assertEqual([(x["title"], x["sub"], x["buttons"]) for x in r], [("Starting", "Unlocked 05:42", [])])


class TheApp(unittest.TestCase):
    def window(self, **more):
        from test_app_changes import window_part
        self.later = []
        ns = {"time": time, "uimod": ui, "os": os, "UnlockDialog": type("UnlockDialog", (), {}), "timed": lambda t, _f: "05:45:10",
              "GLib": types.SimpleNamespace(timeout_add_seconds=lambda s, f: self.later.append((s, f)))}
        w = types.SimpleNamespace(**dict(dict(generation=1, down=({}, 0), live={}, _last_live=None, checked=0, last_seen={}, _control_said=0, CONTROL_SAID=900,
                                              polling=True, locked=lambda: False, b_refresh=mock.Mock(), update_rows=mock.Mock(), update_jobbar=mock.Mock(),
                                              render_current=mock.Mock(), notify_waits=mock.Mock(), poll_soon=mock.Mock(), show_down=mock.Mock(),
                                              as_planned=lambda live: live, area_bins={}, fleet_info={}, node_away=False, node_goes=lambda: None,
                                              doc=types.SimpleNamespace(path="", dir="")), **more))
        for name in ("answer_machines", "checked_line", "asks_itself"):
            setattr(w, name, types.MethodType(window_part(name, ns), w))
        return w

    def test_it_looks_again_within_seconds_while_one_starts(self):
        w = self.window()
        row = {"host": "desk", "ok": False, "state": "starting", "problems": [], "facts": {}, "soon": True}
        w.answer_machines(1, {"hosts": [row]})
        self.assertEqual(self.later, [(5, w.poll_soon)])
        w.answer_machines(1, {"hosts": [dict(row, ok=True, state="ok", soon=False)]})
        w.answer_machines(1, {"hosts": [row], "from": "control"})       # (the control node says what is new by itself)
        w.answer_machines(1, None)
        self.assertEqual(len(self.later), 1)

    def test_it_says_that_the_control_node_does_not_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = types.SimpleNamespace(path=os.path.join(tmp, "fleet.yaml"), dir=tmp)
            w = self.window(doc=doc, node_away=True, checked=1, polling=False)
            self.assertEqual(w.checked_line(), "checked 05:45:10")      # (a network without a control node)
            util.write_text(os.path.join(tmp, "control", "remote"), "{}")
            self.assertEqual(w.checked_line(), "checked 05:45:10, control node does not answer")
            w.node_goes = lambda: {"title": "papaya restarts", "line": ""}
            self.assertEqual(w.checked_line(), "checked 05:45:10")      # (as planned: its own banner says it)
            w.node_goes, w.node_away = (lambda: None), False
            self.assertEqual(w.checked_line(), "checked 05:45:10")


if __name__ == "__main__":
    unittest.main()
