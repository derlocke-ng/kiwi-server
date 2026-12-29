"""What the walk of three networks found (tests/drills/three-networks.sh): a private one without accounts, a company's and a mixed one."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_page_lock import LockBase  # noqa: E402
from kiwiserver import util  # noqa: E402


class NoMasterTest(LockBase):
    """A network of one machine at home: there is no VPN, and no sentence sends anybody onto one."""

    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared"))
        super().setUp()

    def of(self, *more):
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps({"admin_groups": ["devices"], "mesh": "10.8.0.0/16", "hosts": [
            {"name": "mango", "hostname": "mango.home", "role": "node", "phase": "install", "here": True, "modules": ["control", "dns"], "sites": [],
             "control_url": "https://control.home"}] + list(more)}))
        return self.get("/")[1]

    def test_the_first_machines_card(self):
        body = self.of()
        self.assertNotIn("on the VPN", body)
        self.assertNotIn("on your VPN", body)
        self.assertNotIn("VPN subnet", body)
        self.assertIn("It opens in your local network only.", body)
        self.assertIn("when they ask mango for names", body)
        self.assertEqual(self.c.page_reach(), {"ok": True, "waiting": []})

    def test_with_a_master_the_way_onto_the_vpn_comes_first(self):
        body = self.of({"name": "sorbet", "hostname": "sorbet.home", "role": "master", "phase": "applied", "modules": [], "sites": []})
        self.assertIn("First put the phone or PC you hold on the VPN.", body)
        self.assertIn("VPN subnet", body)
        self.assertNotIn("in your local network only", body)


if __name__ == "__main__":
    unittest.main()
