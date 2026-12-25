"""Who is in charge, and the control page, only with the network's own CA (review of the spare control node, 25 Dec 2026):
without the CA file the system's CAs took any certificate for the name, and an answer "acting, number 999" made the real
control node stand down."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from kiwiserver import charge, controlsync, util

FORGED = {"role": "acting", "number": 999, "name": "mallory", "acts": True, "unsent": []}


class TestNoCaNoAnswer(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        os.makedirs(os.path.join(self.dir, "control"))
        util.write_text(os.path.join(self.dir, controlsync.REMOTE), json.dumps(
            {"url": "https://control.kiwi", "name": "lime", "store": "s1", "next": "https://page.kiwi"}) + "\n")
        self.made = []

        def api(url, ca_file=None, address=None, verify=True):
            self.made.append((url, ca_file))
            return mock.Mock(call=lambda *a, **k: (200, dict(FORGED)), login=mock.Mock(), page="")
        self.enterContext(mock.patch.object(controlsync, "Api", api))
        self.ca = os.path.join(self.dir, controlsync.CA)

    def test_who_is_in_charge_is_not_asked_without_it(self):
        self.assertIsNone(charge.ask(["https://control-spare.kiwi"], ["192.168.1.40"], self.ca))
        self.assertIsNone(charge.ask(["https://control-spare.kiwi"], ["192.168.1.40"], None))
        self.assertEqual(self.made, [])
        util.write_text(self.ca, "-----BEGIN CERTIFICATE-----\n")
        self.assertEqual(charge.ask(["https://control-spare.kiwi"], ["192.168.1.40"], self.ca)["number"], 999)
        self.assertEqual(self.made, [("https://control-spare.kiwi", self.ca)])

    def test_a_controller_does_not_log_in_without_it(self):
        for call in (lambda: controlsync.api_for(self.dir, key="AGE-SECRET-KEY-1X"),
                     lambda: controlsync.spare_way(self.dir, "https://control-spare.kiwi", ["192.168.1.40"])):
            with self.assertRaises(util.KiwiError) as e:
                call()
            self.assertTrue(util.named(e.exception, "no-ca"))
        self.assertFalse(controlsync.answers_at("https://page.kiwi", self.ca))
        self.assertFalse(controlsync.answers_at("https://page.kiwi", ""))
        self.assertEqual(self.made, [])
        util.write_text(self.ca, "-----BEGIN CERTIFICATE-----\n")
        self.assertTrue(controlsync.answers_at("https://page.kiwi", self.ca))
        self.assertEqual(self.made, [("https://page.kiwi", self.ca)])


if __name__ == "__main__":
    unittest.main()
