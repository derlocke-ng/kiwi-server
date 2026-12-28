"""Update results as reported by the control page."""
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import test_kiwiserver as tk


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen") and tk._have_web(), "requires age and the web stack")
class UpdateResult(tk.WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.job = {"id": "job1", "action": "update", "state": "restarted", "hosts": ["a"],
                    "user": "admin", "started": 10, "ended": 20, "ask": {},
                    "summary": {"steps": [{"name": "a", "state": "running"}]}}
        self.enterContext(mock.patch.object(self.c, "job", return_value=self.job))
        self.enterContext(mock.patch.object(self.c, "jobs", return_value=[]))

    def test_control_restart_is_not_a_completed_network_update(self):
        status, body = self.ask("/jobs/job1")
        self.assertEqual(status, 200)
        self.assertIn("restarted before this job was through", body)
        self.job["action"] = "self-update"
        status, body = self.ask("/jobs/job1")
        self.assertEqual(status, 200)
        self.assertIn("update starts by itself when it is back", body)
        self.assertNotIn("restarted before this job was through", body)

    def test_success_message_requires_successful_job_and_steps(self):
        for state, step, expected in (("failed", "ok", ""), ("ok", "failed", ""), ("ok", "ok", "Updated a")):
            with self.subTest(state=state, step=step):
                self.job["state"] = state
                self.job["summary"]["steps"][0]["state"] = step
                status, body = self.ask("/api/applying?job=job1")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["toast"], expected)
