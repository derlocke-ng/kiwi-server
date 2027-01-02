"""What the walk of three networks found (tests/drills/three-networks.sh): a private one without accounts, a company's and a mixed one."""
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import yaml  # noqa: E402
from test_kiwiserver import _have_web, have  # noqa: E402
from test_page_lock import LockBase  # noqa: E402
from kiwiserver import adminlogin, setup, ui, util  # noqa: E402

ALONE = {"master_where": "none", "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1", "this_address": "192.168.1.57",
         "nodes": [{"name": "mango", "preset": "minimal", "address": "192.168.1.57"}]}


@unittest.skipUnless(have("ssh-keygen"), "ssh-keygen not installed")
class HomeNetworkTest(unittest.TestCase):
    """Without a master the home network is the page's only way in: it is no network for controllers alone (from 2.393.0 to 2.449.0 the
    page of such a network answered 403 to everybody once its machine was set up)."""

    def test_the_page_opens_from_the_home_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(setup.check(ALONE), {})
            node = setup.make(ALONE, tmp)[0]["hosts"]["mango"]["node"]
        self.assertIn("control", node["modules"])
        self.assertNotIn("controller_lans", node.get("control") or {})

    def test_with_a_master_it_is_for_controllers(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = setup.make(ALONE, tmp)[0]
            data["hosts"]["trifle"] = {"role": "master", "master": {"modules": ["vpn-server"]}}
            path = os.path.join(tmp, "fleet.yaml")
            util.write_text(path, yaml.safe_dump(data, sort_keys=False), 0o600)
            self.assertEqual(setup.onto_the_vpn(path), ["mango"])
            node = yaml.safe_load(util.read_text(path))["hosts"]["mango"]["node"]
        self.assertEqual((node["vpn"], node["control"]), (True, {"controller_lans": ["192.168.1.0/24"]}))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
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

    def test_a_controller_invite(self):
        for more, there in (((), "in your local network"), (({"name": "sorbet", "hostname": "sorbet.home", "role": "master", "modules": [], "sites": []},),
                                                         "on your VPN")):
            self.of(*more)
            body = self.ask("/controllers/invite", {"csrf": self.c.csrf(self.token)})[1]
            self.assertEqual(re.findall("The controller must be ([^.<]*)", body), [there], re.findall('class="banner[^<]*', body))

    def test_with_a_master_the_way_onto_the_vpn_comes_first(self):
        body = self.of({"name": "sorbet", "hostname": "sorbet.home", "role": "master", "phase": "applied", "modules": [], "sites": []})
        self.assertIn("First put the phone or PC you hold on the VPN.", body)
        self.assertIn("VPN subnet", body)
        self.assertNotIn("in your local network only", body)

    def test_sixteen_devices_are_asked_eight_at_a_time(self):
        """The card asks once: with two questions the first could say no and the second, for the other eight, yes, at every load."""
        master = {"name": "sorbet", "hostname": "sorbet.home", "role": "master", "phase": "applied", "modules": [], "sites": []}
        rows = [{"name": "pc-%02d" % i, "groups": ["devices"], "admin": True} for i in range(16)]
        for restored in (False, True):
            self.c._followed = None, None
            if restored:
                util.write_text(os.path.join(self.c.dir, self.c.WAS_RESTORED), "{}")
            asked = []

            def seen(n, asked=asked):
                asked.append(n)
                return {"name": n, "seen": 5 if n == "pc-12" else 0, "on": ["sorbet"] if n == "pc-12" else []}
            with mock.patch.object(self.c, "device_rows", lambda: rows), mock.patch.object(self.c, "device_seen", seen):
                first, *then = [self.of(master) for _ in range(4)]
            self.assertIn("First put the phone or PC you hold on the VPN.", first)
            self.assertIn("is not on the VPN now" if restored else "has not connected yet", first)
            for body in then:
                self.assertNotIn("First put the phone or PC you hold on the VPN.", body)
            self.assertEqual(asked, ["pc-%02d" % i for i in range(13)])


class SecondFactorRowTest(unittest.TestCase):
    def test_it_leads_to_the_setting(self):
        """*Use accounts for admins* said "Require a second factor for admins" and did not say where."""
        c = mock.Mock(**{"accounts.return_value": {"required": False, "enrolled": ["mira"], "people": [
            {"name": ["mira"], "memberof": ["admins@id.mango.home"]}]}, "fleet_info.return_value": {"hosts": [
                {"name": "sorbet", "modules": ["dns"]}, {"name": "mango", "modules": ["accounts", "control"]}]}, "dir": self.enterContext(tempfile.TemporaryDirectory())})
        row = adminlogin.Switch(c).second_factor(True)
        self.assertEqual((row["state"], row["line"]), ("missing", "Not required yet"))
        drawn = ui.login_checks([row])["rows"][0]
        self.assertEqual([(b["label"], b["do"]) for b in drawn["buttons"]], [("Require 2FA…", "/hosts/mango?tab=settings&section=mod:accounts")])


if __name__ == "__main__":
    unittest.main()
