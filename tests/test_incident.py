"""An incident report from the audit log (incident.py; NIS2 §32, DSGVO Art. 33)."""
import json
import unittest

from kiwiserver import incident

LOG = [json.dumps(x) for x in (
    {"time": "2026-12-12T19:00:00+0000", "user": "admin", "what": "login", "address": "10.10.3.3"},
    {"time": "2026-12-12T22:01:00+0000", "user": "admin", "what": "login failed", "address": "203.0.113.9"},
    {"time": "2026-12-12T22:56:12+0000", "user": "pixel-10a", "what": "update", "hosts": ["--careful", "crumble-b"], "job": "j1"},
    {"time": "2026-12-12T22:58:29+0000", "user": "pixel-10a", "what": "update", "hosts": ["--careful", "crumble-b"], "job": "j1",
     "result": "failed", "error": "crumble-b failed: stopped there"},
    {"time": "2026-12-12T23:30:00+0000", "user": "control", "what": "crumble is reachable again, after 4 minutes away.",
     "host": "crumble"})]


class IncidentTest(unittest.TestCase):
    def test_a_period_of_the_audit_log_as_a_report_with_its_deadlines_and_fields(self):
        since, until = incident.parse_time("2026-12-12T22:00:00+0000"), incident.parse_time("2026-12-12T23:59:00+0000")
        text = incident.report(LOG, since, until, "de", network="kiwi2")
        self.assertIn("# Sicherheitsvorfall: Bericht", text)
        self.assertIn("innerhalb von 24 Stunden", text)
        self.assertIn("Art. 33 DSGVO", text)
        self.assertIn("- Fehlgeschlagene Anmeldungen: 1", text)
        self.assertIn("- Fehlgeschlagene Aufträge: 1", text)
        self.assertIn("admin (203.0.113.9)", text)                        # (where a failed login came from)
        self.assertIn("| crumble-b | failed crumble-b failed: stopped there |", text)
        self.assertIn("crumble is reachable again", text)
        self.assertNotIn("10.10.3.3", text)                               # (before the period)
        en = incident.report(LOG, since, until, "en")
        self.assertIn("Notification to the data protection authority: within 72 hours (Art. 33 GDPR)", en)
        self.assertIn("Nothing recorded", incident.report(LOG, until + 1, until + 2, "en"))
        self.assertIsNone(incident.parse_time("yesterday"))
        self.assertIsNotNone(incident.parse_time("2026-12-12 20:00"))


if __name__ == "__main__":
    unittest.main()
