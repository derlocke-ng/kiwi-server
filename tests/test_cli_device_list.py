"""`kiwi-server device list`: the devices on the VPN as the control page's Devices table reads them, from their
WireGuard configs in secrets/devices, without a key in what it prints."""
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, front, machtable, util, wgeasy, wgplain  # noqa: E402
import test_kiwiserver  # noqa: E402    (its TestManage by this name: a class imported here would run here too)


class TestDeviceList(test_kiwiserver.Base):
    manage_fleet = test_kiwiserver.TestManage.manage_fleet
    run_cli = test_kiwiserver.TestManage.run_cli

    def setUp(self):
        super().setUp()
        push = mock.patch.object(wgplain, "push_all", lambda fleet, m, ssh=None, loaded=None: None)     # (no master to send it to)
        push.start()
        self.addCleanup(push.stop)
        self.f = self.manage_fleet(**{"vpn-server": {"wg_host": "vpn.example.org", "wg_easy": False}})

    def test_none_yet_says_how_to_add_one(self):
        rc, out, err = self.run_cli("device", "list", self.f.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("no device yet: kiwi-server device add", out)
        rc, out, err = self.run_cli("device", "list", self.f.path, "--porcelain")
        self.assertEqual(json.loads(out), {"devices": []})

    def test_the_devices_with_address_and_tunnel_and_no_key(self):
        self.assertEqual(self.run_cli("device", "add", self.f.path, "annas-phone")[0], 0)
        self.assertEqual(self.run_cli("device", "add", self.f.path, "office-laptop", "--split")[0], 0)
        folder = os.path.join(self.tmp, "secrets", "devices")
        keys = [wgeasy.private_key(util.read_text(os.path.join(folder, n + ".conf"))) for n in ("annas-phone", "office-laptop")]
        rc, out, err = self.run_cli("device", "list", self.f.path)
        self.assertEqual(rc, 0, err)
        lines = [ln for ln in out.splitlines() if not ln.startswith("::")]
        self.assertEqual([ln.split()[0] for ln in lines], ["annas-phone", "office-laptop"])
        self.assertTrue(lines[0].endswith("full tunnel"), lines[0])
        self.assertTrue(lines[1].endswith("split tunnel"), lines[1])
        rc, out, err = self.run_cli("device", "list", self.f.path, "--porcelain")
        rows = json.loads(out)["devices"]
        self.assertEqual([(r["name"], r["split"]) for r in rows], [("annas-phone", False), ("office-laptop", True)])
        for r, line in zip(rows, lines):
            self.assertRegex(r["address"], r"^10\.8\.\d+\.\d+$")
            self.assertIn(r["address"], line)
        self.assertEqual(rows, machtable.device_rows(folder, machtable.device_names(folder),        # as the page reads them
                                                     json.loads(self.run_cli("list", self.f.path, "--porcelain")[1])))
        for text in (out, "\n".join(lines)):
            for key in keys:
                self.assertNotIn(key, text)
            self.assertNotIn("PrivateKey", text)

    def test_it_only_reads_and_has_its_help(self):
        self.assertTrue(front.reads("device", ["list"], set()))
        self.assertFalse(front.reads("device", ["remove", "phone"], set()))
        rc, out, err = self.run_cli("device", "--help")
        self.assertIn("kiwi-server device list <network>", out)
        rc, out, err = self.run_cli("device", "list", "--help")
        self.assertIn("usage: kiwi-server device list <network> [options]", out)
        self.assertIn("--porcelain", out)
        self.assertIn("\n  kiwi-server device list <network> ", cli.USAGE)


if __name__ == "__main__":
    unittest.main()
