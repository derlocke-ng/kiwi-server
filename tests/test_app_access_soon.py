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


if __name__ == "__main__":
    unittest.main()
