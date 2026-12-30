"""A job on the control node, followed from a computer (controlsync.run_api): what happens when
the control page goes away while the job runs. An apply to its own machine restarts the page,
and its jobs live in memory (the owner, 20 Nov 2026: "the control node lost job … (502)")."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import controlsync as cs  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Page:
    """A stand-in for the control node's API: `answers` are given one after the other to the
    job-log questions; a KiwiError in the list is raised (no answer at all)."""
    def __init__(self, answers):
        self.answers, self.jobs, self.asked = list(answers), 0, []

    def call(self, method, path, body=None):
        self.asked.append((method, path.split("?")[0]))
        if method == "POST" and path == "/api/jobs":
            self.jobs += 1
            return 200, {"job": "job%d" % self.jobs}
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a


class TestControlRun(unittest.TestCase):
    def setUp(self):
        self.said, self.keep = [], (cs.push_api, cs.pull_api, cs.api_for, cs.util.say, cs.time.sleep)
        cs.push_api = cs.pull_api = lambda *a, **k: None
        cs.util.say = self.said.append
        cs.time.sleep = lambda s: None

    def tearDown(self):
        cs.push_api, cs.pull_api, cs.api_for, cs.util.say, cs.time.sleep = self.keep

    def run_with(self, answers, action="apply", **more):
        page, out = Page(answers), []
        cs.api_for = lambda fleet_dir, key=None: (page, "key")
        ok = cs.run_api("/nowhere", "fleet.yaml", action, ["papaya"], write=out.append, **more)
        return ok, "".join(out), page

    def test_control_run_after(self):
        from kiwiserver import cli
        args = cli.build_parser().parse_args(["control", "run", "/nowhere/fleet.yaml", "plan", "a", "--after", "job1"])
        page = Page([(200, {"state": "ok"})])
        cs.api_for = lambda *a: (page, "key")
        with mock.patch.object(page, "call", wraps=page.call) as sent:
            cli.cmd_control(args)
        sent.assert_any_call("POST", "/api/jobs", {"action": "plan", "hosts": ["a"], "after": "job1"})

    def test_an_expired_apply_is_not_asked_for_twice(self):
        msg = "This job was requested more than an hour ago. Start this job again."
        ok, text, page = self.run_with([(200, {"state": "failed", "text": msg, "error": msg}),
                                        (200, {"state": "failed", "error": msg})])
        self.assertFalse(ok)
        self.assertEqual((text, page.jobs), (msg, 1))

    def test_an_apply_the_restart_cut_off_runs_once_more(self):
        ok, text, page = self.run_with([(200, {"state": "running", "text": "Began.\n"}),
                                        (502, {}), (200, {"state": "restarted"}), (200, {"state": "ok"})])
        self.assertEqual((ok, text, page.jobs), (True, "Began.\n", 2))

    def test_a_job_that_ends_well(self):
        ok, text, page = self.run_with([(200, {"text": "one\n", "offset": 4, "state": "running"}),
                                        (200, {"text": "", "offset": 4, "state": "ok"})])
        self.assertTrue(ok)
        self.assertEqual((text, page.jobs), ("one\n", 1))

    def test_an_unfinished_update_brings_changes_back_before_it_reports_the_wait(self):
        from kiwiserver import renew
        pulled = []
        cs.pull_api = lambda *a, **k: pulled.append(True)
        with self.assertRaises(renew.ImagesWaiting):
            self.run_with([(200, {"text": "", "state": "stopped", "rc": 75})], action="update")
        self.assertEqual(pulled, [True])
        self.assertFalse(self.run_with([(200, {"text": "", "state": "stopped"})], action="update")[0])

    def test_an_unknown_first_job_cannot_finish_the_update(self):
        page = Page([(502, {}), (200, {"action": "self-update"}), (200, {"state": "ok"}),
                     (200, {"jobs": [{"id": "j2", "action": "update", "self_job": "j1"}]})])
        self.assertEqual(cs.handed_over("/nowhere", "j1", page, wait=0)[0], "j2")

    def test_a_late_restart_replaces_the_fallback_of_this_update_only(self):
        old = {"id": "fallback", "action": "update", "self_job": "job1"}
        other = dict(old, id="other", self_job="job2")
        page = Page([(200, {"action": "self-update"}), (200, {"state": "ok"}), (200, {"jobs": [old]}),
                     (200, {"state": "restarted"}), (200, {"jobs": [old, other]}),
                     (200, {"jobs": [old, other, dict(old, id="back")]}), (200, {"state": "ok"})])
        cs.api_for = lambda fleet_dir, key=None: (page, "key")
        self.assertTrue(cs.run_api("/nowhere", "fleet.yaml", "update", wait=0))
        self.assertEqual(page.jobs, 1)
        self.assertEqual([path for method, path in page.asked if path.endswith("/log")],
                         ["/api/jobs/job1/log", "/api/jobs/fallback/log", "/api/jobs/back/log"])

    def test_a_login_that_never_works_stops_waiting_for_the_job(self):
        from unittest import mock
        with mock.patch.object(cs.time, "monotonic", side_effect=range(0, 100000, 100)), self.assertRaises(KiwiError):
            self.run_with([(401, {})] * 10)

    def test_install_needs_yes_or_the_machine_name(self):
        install = {"confirm": "Install papaya?", "job": {"action": "setup", "confirmed": "same"}}
        for word in ("cancel", "", "y", "papaya"):
            with self.subTest(word=word), mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value=word):
                ok, _, page = self.run_with([(200, {"steps": [{"actions": [install]}]}), (200, {"state": "ok", "text": "", "offset": 0})], "setup")
                self.assertEqual((ok, page.jobs), (word == "papaya", int(word == "papaya")))

    def test_no_is_no_also_for_a_machine_of_that_name(self):
        from kiwiserver import install
        for name, word, goes in (("no", "no", False), ("no", "yes", True), ("n", "n", False), ("papaya", "YES", True), ("papaya", "no", False)):
            with self.subTest(name=name, word=word), mock.patch("builtins.input", return_value=word):
                self.assertEqual(install.ask("Install?", name), goes)

    def test_setup_on_the_control_node_keeps_its_question(self):
        # A plain setup can be the first install. It must not turn into Install again.
        install = {"confirm": "Install papaya on server 7?", "job": {"action": "setup", "again": True, "confirmed": "same"}}
        page = Page([(200, {"steps": [{"actions": [install]}]}), (200, {"text": "", "offset": 0, "state": "ok"})])
        cs.api_for = lambda *a: (page, "key")
        with mock.patch.object(page, "call", wraps=page.call) as sent, mock.patch("sys.stdin.isatty", return_value=True), \
                mock.patch("builtins.input", return_value="yes") as answer:
            self.assertTrue(cs.run_api("/nowhere", "fleet.yaml", "setup", ["papaya"]))
        self.assertIn(install["confirm"], answer.call_args.args[0])
        sent.assert_any_call("POST", "/api/jobs", {"action": "setup", "hosts": ["papaya"], "confirmed": "same"})

    def test_connect_and_ordinary_setup_never_ask_for_a_rebuild(self):
        only = {"job": {"action": "setup", "only": True}}
        install = {"confirm": "Erase papaya?", "job": {"action": "setup", "again": True, "confirmed": "erase"}}
        for step in ({"actions": [only]}, {"actions": [only, install]}, {"rebuild": True, "actions": [install]}):
            with self.subTest(step=step):
                page = Page([(200, {"steps": [step]}), (200, {"text": "", "offset": 0, "state": "ok"})])
                cs.api_for = lambda *a: (page, "key")
                with mock.patch.object(page, "call", wraps=page.call) as sent, mock.patch("sys.stdin.isatty", return_value=True), \
                        mock.patch("builtins.input", return_value="yes") as answer:
                    self.assertTrue(cs.run_api("/nowhere", "fleet.yaml", "setup", ["papaya"]))
                answer.assert_not_called()
                sent.assert_any_call("POST", "/api/jobs", {"action": "setup", "hosts": ["papaya"], "only": True})

    def test_the_page_is_away_for_a_moment_and_the_job_is_still_there(self):
        ok, text, page = self.run_with([(200, {"text": "one\n", "offset": 4, "state": "running"}), (502, {}),
                                        KiwiError("does not answer"), (503, {}),
                                        (200, {"text": "two\n", "offset": 8, "state": "running"}),
                                        (200, {"text": "", "offset": 8, "state": "ok"})])
        self.assertTrue(ok)
        self.assertEqual((text, page.jobs), ("one\ntwo\n", 1))                      # nothing lost, nothing run twice
        self.assertEqual(sum("is away" in s for s in self.said), 1)                 # said once

    def test_an_apply_whose_page_restarted_runs_once_more(self):
        ok, text, page = self.run_with([(200, {"text": "sending the role script\n", "offset": 24, "state": "running"}),
                                        (502, {}), (401, {}), (404, {}),            # back, logged in again, the job is gone
                                        (200, {"text": "nothing to do\n", "offset": 14, "state": "running"}),
                                        (200, {"text": "", "offset": 14, "state": "ok"})])
        self.assertTrue(ok)
        self.assertEqual(page.jobs, 2)
        self.assertIn("nothing to do", text)
        self.assertTrue(any("Running it once more" in s for s in self.said))

    def test_it_runs_once_more_only_once(self):
        with self.assertRaises(KiwiError) as e:
            self.run_with([(502, {}), (404, {}), (502, {}), (404, {})])
        self.assertIn("Run it again", str(e.exception))

    def test_another_action_is_not_run_twice(self):
        with self.assertRaises(KiwiError) as e:
            self.run_with([(502, {}), (404, {})], action="remove")
        self.assertIn("restarted while job job1 ran", str(e.exception))

    def test_a_page_that_stays_away(self):
        clock = iter(range(0, 100000, 100))
        keep = cs.time.monotonic
        cs.time.monotonic = lambda: next(clock)
        try:
            with self.assertRaises(KiwiError) as e:
                self.run_with([(502, {})] * 10)
        finally:
            cs.time.monotonic = keep
        self.assertIn("did not come back within 5 minutes", str(e.exception))

    def test_a_job_that_took_this_computers_vpn_says_so(self):
        """29 Dec 2026, lab: a master's new WireGuard key cut the admin's own PC off (a plain WireGuard app); the command waited five
        minutes and blamed the control node, whose job had ended well."""
        from unittest import mock
        clock = iter(range(0, 100000, 100))
        with mock.patch.object(cs.time, "monotonic", lambda: next(clock)), self.assertRaises(KiwiError) as e:
            self.run_with([(502, {})] * 10, away="pc-anna has a plain WireGuard app: PublicKey = abc")
        self.assertIn("goes on there. pc-anna has a plain WireGuard app: PublicKey = abc", str(e.exception))
        self.assertNotIn("did not come back", str(e.exception))

    def test_kiwi_server_names_its_buttons_and_a_terminal_its_commands(self):
        """The research of 13 Dec 2026 (D8): what Kiwi Server says names what to press there; a terminal keeps the command."""
        from unittest import mock
        with mock.patch.dict(os.environ, {"KIWI_FROM_APP": "1"}):
            self.assertEqual(cs._update_it(), "Update network on its page")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("kiwi-server apply <network> <its machine> --update", cs._update_it())

    def test_a_job_the_page_never_had(self):
        with self.assertRaises(KiwiError) as e:                                     # 404 without a restart: as before
            self.run_with([(404, {})])
        self.assertIn("lost job", str(e.exception))


if __name__ == "__main__":
    unittest.main()
