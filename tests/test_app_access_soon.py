"""After Enable single sign-on and after a hand-over the control node says what is next at once, not with its next look (a walk with
real apps, 31 Dec 2026): the machine that waits for an apply, and the app that answers again."""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_kiwiserver as tk  # noqa: E402
from kiwiserver import control, util  # noqa: E402


class Soon(tk.Base):
    def setUp(self):
        super().setUp()
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = control.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                 kiwi_cmd=[sys.executable, "-c", "print('{}')"])
        self.c.locked = lambda: False
        os.makedirs(self.c.jobs_dir, exist_ok=True)

    def test_a_connected_app_has_its_machine_looked_at(self):
        for words, looks in ((("connect", "fig", "paperless"), True), (("join", "paperless@fig", "carla=carla"), True), (("invites",), False)):
            looked = threading.Event()
            self.c.fleet_info = lambda fresh=False, looked=looked: looked.set() if fresh else None
            self.c.accounts(*words)
            self.assertEqual(looked.wait(5 if looks else 0.3), looks, words)

    def ended(self, code, waiting):
        self.c.people_access, self.c.people_soon = lambda now=False: {"waiting": waiting}, mock.Mock()
        self.c.fleet_info = lambda fresh=False: {"hosts": []}
        meta = {"id": "20261231-000024-aaaaaa", "action": "handover", "hosts": ["mango"], "module": "git", "user": "admin", "state": "running",
                "at": "gina>ben", "ask": {}, "asked": time.time(), "started": time.time()}
        self.c._run_job(meta, ["true" if code == 0 else "false"], None)
        self.assertEqual(meta["state"], "failed" if code else "ok", util.read_text(self.c._log_path(meta["id"])))
        return self.c.people_soon.call_count

    def test_a_hand_over_that_went_through_settles_app_access(self):
        silent = {"machine": "mango", "app": "git", "title": "Git (Forgejo)", "why": "Forgejo does not run", "since": 0}
        self.assertEqual(self.ended(0, [silent]), 1)
        self.assertEqual(self.ended(1, [silent]), 0)                                    # (it did not answer: the next look, as before)
        self.assertEqual(self.ended(0, [dict(silent, app="cloud")]), 0)
        self.assertEqual(self.ended(0, []), 0)

    def reports(self, *said, waiting=("git",), looked=0.0):
        """mango's reports, one a minute, each with what its `ps` says of Forgejo's container; how many looks had begun after each."""
        now, looks = [100000.0], []
        self.c.clock = lambda: now[0]
        self.c._people_looked, self.c._app_starts = now[0] - looked, {}
        self.c.people_access = lambda fresh=False: {"waiting": [{"machine": "mango", "app": a, "title": a, "why": "It does not run", "since": 0} for a in waiting]}
        self.c.people_soon = mock.Mock()
        for i, line in enumerate(said):
            now[0] += 60
            body = "MACHINE mango\nKIWI-FACTS\nrole_applied=2027-01-02\n%s\n" % line
            with mock.patch.object(self.c, "_back"):
                self.assertIsNone(self.c._take_report("mango", int(now[0]), int(now[0]), "boot-1", body.encode()))
            looks.append(self.c.people_soon.call_count)
        return looks

    def test_an_app_that_is_back_is_looked_at_with_its_machines_next_report(self):
        """Somebody disabled while an app was off got in there for up to five and a half minutes after its start (a lab, 2 Jan 2027)."""
        up = "container=%s|running|Up %s|codeberg.org/forgejo/forgejo:17"
        git = lambda *said: [up % ("kn-git", x) for x in said]                 # noqa: E731
        self.assertEqual(self.reports("container=kn-git|exited|Exited (137) 50 seconds ago|x", *git(
            "5 seconds (starting)", "47 seconds (healthy)", "About a minute (healthy)", "2 minutes (healthy)", "3 minutes (healthy)")), [0, 0, 1, 1, 1, 1])
        self.assertEqual(self.reports(*git("3 seconds (health: starting)", "About a minute"), looked=30), [0, 1])       # (Docker; a container without a check)
        # the first report after it is ready says it to the minute: it started 2 s before its first report, 78 s after the last look
        self.assertEqual(self.reports(*git("2 seconds (starting)", "About a minute (healthy)", "2 minutes (healthy)", "3 minutes (healthy)", "3 minutes (healthy)"), looked=20), [0, 1, 1, 1, 1])
        self.assertEqual(self.reports(*git("20 seconds (healthy)", "About a minute (healthy)", "9 seconds (healthy)", "About a minute (healthy)")), [1, 1, 2, 2])   # started twice
        self.assertEqual(self.reports(up % ("nextcloud-aio-nextcloud", "9 seconds (healthy)"), waiting=["cloud"]), [1])
        self.assertEqual(self.reports(up % ("km-immich-db", "9 seconds (healthy)"), waiting=["immich"]), [1])

    def test_only_such_an_app_is_looked_at(self):
        up = "container=kn-%s|running|Up %s|x"
        for why, said, waiting in (
                ("it is off for days", ["container=kn-git|exited|Exited (0) 3 days ago|x"] * 3, ["git"]),
                ("the report has no start times", ["container=kn-git|running"] * 3, ["git"]),
                ("no containers in it", ["swap=0"] * 3, ["git"]),
                ("it runs for hours, and waits for something else", [up % ("git", "2 hours (healthy)")] * 3, ["git"]),
                ("unhealthy", [up % ("git", "40 seconds (unhealthy)")] * 3, ["git"]),
                ("nobody waits for it", [up % ("git", "9 seconds (healthy)")] * 3, []),
                ("another app is back", [up % ("git-runner", "9 seconds (healthy)"), up % ("paperless", "9 seconds (healthy)")], ["git"])):
            with self.subTest(why):
                self.assertEqual(self.reports(*said, waiting=waiting), [0] * len(said))
        # a look since its start may have met it before it was ready: it gets one of its own, and no second one
        self.assertEqual(self.reports(up % ("git", "9 seconds (healthy)"), up % ("git", "About a minute (healthy)"), waiting=["git"], looked=-60), [1, 1])


if __name__ == "__main__":
    unittest.main()
