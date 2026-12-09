"""Riseup as a VPN client's exit: the certificate fetched, kept and renewed, a gateway that answers."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import riseup  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

SERVICE = {"gateways": [
    {"host": "vpn02-par.riseup.net", "ip_address": "192.0.2.2", "location": "paris",
     "capabilities": {"transport": [{"type": "openvpn", "protocols": ["tcp", "udp"], "ports": ["53", "80", "1194"]}]}},
    {"host": "vpn04-ams.riseup.net", "ip_address": "192.0.2.4", "location": "amsterdam",
     "capabilities": {"transport": [{"type": "openvpn", "protocols": ["tcp"], "ports": ["80"]}]}},
]}


def cert_pem(days):
    """A key and a certificate valid for `days` (openssl)."""
    d = tempfile.mkdtemp()
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=test", "-days", str(days),
                        "-keyout", os.path.join(d, "k"), "-out", os.path.join(d, "c")], check=True, capture_output=True)
        return open(os.path.join(d, "k")).read(), open(os.path.join(d, "c")).read()
    finally:
        shutil.rmtree(d)


def util_read(path):
    with open(path) as f:
        return f.read()


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
class RiseupTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        riseup._done.clear()
        self.calls = []

    def api(self, days=35, down=False):
        key, cert = cert_pem(days)

        def get(url, accept):
            self.calls.append(url)
            if down:
                raise OSError("no route")
            if url.endswith("/cert"):
                return key + cert
            if url.endswith("ca.crt"):
                return cert
            return json.dumps(SERVICE)
        return get

    def test_a_gateway_that_does_not_answer_is_skipped(self):
        g = riseup.gateway(SERVICE, answers=lambda ip, port: ip != "192.0.2.2")
        self.assertEqual(g, ("192.0.2.4", "80", "vpn04-ams.riseup.net", "amsterdam"))
        self.assertEqual(riseup.gateway(SERVICE, "paris", answers=lambda ip, port: True)[:2], ("192.0.2.2", "1194"))
        self.assertIsNone(riseup.gateway(SERVICE, "paris", answers=lambda ip, port: False))

    def test_fetched_kept_and_renewed(self):
        full = os.path.join(self.d, "secrets", "riseup", "trifle.ovpn")
        riseup.ensure(full, get=self.api(35), answers=lambda ip, port: True)
        text = open(full).read()
        self.assertEqual(oct(os.stat(full).st_mode & 0o777), "0o600")
        for line in ("client", "proto tcp", "remote 192.0.2.2 1194", "<key>", "<cert>", "<ca>"):
            self.assertIn(line, text)
        self.assertGreater(riseup.days_left(text), 30)
        # good for long enough: kept, Riseup not asked
        riseup._done.clear(); self.calls.clear()
        riseup.ensure(full, get=self.api(35), answers=lambda ip, port: True)
        self.assertEqual(self.calls, [])
        # running out: renewed
        now = time.time()
        with mock.patch.object(riseup, "clock", lambda: now + 30 * 86400):      # five days left then
            riseup._done.clear(); self.calls.clear()
            riseup.ensure(full, get=self.api(65), answers=lambda ip, port: True)
            self.assertTrue(self.calls)
            self.assertGreater(riseup.days_left(open(full).read()), 30)

    def test_no_network_is_said_in_plain_words(self):
        import urllib.error

        def get(url, accept):
            raise urllib.error.URLError(OSError(101, "Network is unreachable"))
        with self.assertRaisesRegex(KiwiError, r"^riseup: its API does not answer \(Network is unreachable\)$"):
            riseup.fetch(get=get)

    def test_riseup_down_keeps_a_good_one_and_says_so_without(self):
        full = os.path.join(self.d, "r.ovpn")
        with self.assertRaisesRegex(KiwiError, "its API does not answer"):
            riseup.ensure(full, get=self.api(down=True))
        riseup.ensure(full, get=self.api(35), answers=lambda ip, port: True)
        riseup._done.clear()
        now = time.time()
        with mock.patch.object(riseup, "clock", lambda: now + 30 * 86400), \
                mock.patch.object(riseup.util, "warn") as warned:
            riseup.ensure(full, get=self.api(down=True))           # 5 days left: it stays, with a warning
            self.assertGreater(riseup.days_left(open(full).read()), 4)
        self.assertIn("stays, 4 days left", warned.call_args[0][0])

    def test_a_machine_gets_it_as_a_custom_openvpn_config(self):
        full = os.path.join(self.d, "secrets", "riseup", "trifle.ovpn")
        riseup.ensure(full, get=self.api(35), answers=lambda ip, port: True)
        host = types.SimpleNamespace(name="trifle", role_settings_raw={
            "vpn-client": {"vpn_provider": "riseup", "server_cities": "paris"}, "vpn-server": {"wg_host": "x"}},
            secrets=types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.d, p)))
        riseup.settle(host)
        self.assertEqual(host.role_settings_raw["vpn-client"],
                         {"vpn_provider": "custom", "vpn_type": "openvpn", "openvpn_config": "secrets/riseup/trifle.ovpn"})
        self.assertEqual(host.role_settings_raw["vpn-server"], {"wg_host": "x"})
        other = types.SimpleNamespace(name="x", role_settings_raw={"vpn-client": {"vpn_provider": "mullvad"}})
        riseup.settle(other)
        self.assertEqual(other.role_settings_raw["vpn-client"], {"vpn_provider": "mullvad"})

    def test_the_control_node_renews_what_runs_out(self):
        from kiwiserver import control
        os.makedirs(os.path.join(self.d, "secrets", "riseup"))
        with open(os.path.join(self.d, "fleet.yaml"), "w") as f:
            f.write("defaults: {}\nhosts:\n"
                    "  trifle: {role: master, master: {vpn-client: {vpn_provider: riseup}}}\n"
                    "  tart: {role: master, master: {vpn-client: {vpn_provider: riseup}}}\n"
                    "  kiwano: {role: master, master: {vpn-client: {vpn_provider: mullvad}}}\n"
                    "  papaya: {role: node}\n")
        for name, days in (("trifle", 70), ("tart", 35)):
            key, cert = cert_pem(days)
            open(os.path.join(self.d, "secrets", "riseup", name + ".ovpn"), "w").write(
                riseup.config_text(key, cert, cert, ("192.0.2.2", "1194")))
        c = types.SimpleNamespace(fleet_path=os.path.join(self.d, "fleet.yaml"), fleet_dir=self.d)
        self.assertEqual(control.Control.riseup_due(c), [])
        now = time.time()
        with mock.patch.object(riseup, "clock", lambda: now + 28 * 86400):     # tart's has 7 days left
            self.assertEqual(control.Control.riseup_due(c), ["tart"])
            os.remove(os.path.join(self.d, "secrets", "riseup", "trifle.ovpn"))
            self.assertEqual(control.Control.riseup_due(c), ["trifle", "tart"])

    def test_a_renewal_after_the_last_apply_is_applied_though_riseup_backdates_it(self):
        """Review of #572: Riseup dates a certificate from a day before it hands it out (its older API: a
        week). A renewal made less than that after the machine's last apply looked older than the apply,
        and the control node applied nothing: the machine kept its old certificate until it ran out. The
        renewal is noted when it is made, and compared with the apply."""
        from kiwiserver import control, fleetstate
        os.makedirs(os.path.join(self.d, "secrets", "riseup"))
        with open(os.path.join(self.d, "fleet.yaml"), "w") as f:
            f.write("defaults: {}\nhosts:\n  trifle: {role: master, master: {vpn-client: {vpn_provider: riseup}}}\n")
        key, cert = cert_pem(35)
        open(os.path.join(self.d, "secrets", "riseup", "trifle.ovpn"), "w").write(
            riseup.config_text(key, cert, cert, ("192.0.2.2", "1194")))
        now = time.time()
        fleetstate._write(self.d, {"applied": {"trifle": int(now)}})                # applied with that one
        c = types.SimpleNamespace(fleet_path=os.path.join(self.d, "fleet.yaml"), fleet_dir=self.d)
        host = types.SimpleNamespace(name="trifle", role_settings_raw={"vpn-client": {"vpn_provider": "riseup"}},
                                     fleet=types.SimpleNamespace(dir=self.d),
                                     secrets=types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.d, p)))
        real = riseup.lifetime

        def backdated(text):
            life = real(text)
            return life and (life[0] - 86400, life[1])
        with mock.patch.object(riseup, "_get", self.api(70)), mock.patch.object(riseup, "_answers", lambda ip, port: True), \
                mock.patch.object(riseup, "lifetime", backdated):
            with mock.patch.object(riseup, "clock", lambda: now + 30 * 86400):   # a look 30 days on: renewed
                riseup.settle(host)
            self.assertTrue(self.calls)
            self.assertFalse(riseup.due(util_read(os.path.join(self.d, "secrets", "riseup", "trifle.ovpn"))))
            self.assertEqual(control.Control.riseup_due(c), ["trifle"])
            fleetstate.change(self.d, lambda st: st["applied"].update(trifle=int(now + 31 * 86400)))
            self.assertEqual(control.Control.riseup_due(c), [])                 # applied since

    def test_a_short_lived_certificate_is_renewed_in_the_last_third_of_its_life(self):
        """Riseup's certificates live about five weeks, and one runs out within RENEW_DAYS at the end. One
        that lived fewer days than that was renewed by every render (every look at the network), and its
        machine was listed as having changes not applied yet, always."""
        full = os.path.join(self.d, "r.ovpn")
        riseup.ensure(full, get=self.api(7), answers=lambda ip, port: True)
        riseup._done.clear(); self.calls.clear()
        riseup.ensure(full, get=self.api(7), answers=lambda ip, port: True)      # the next look: kept
        self.assertEqual(self.calls, [])
        text, now = open(full).read(), time.time()
        with mock.patch.object(riseup, "clock", lambda: now + 4 * 86400):        # 3 of its 7 days left
            self.assertFalse(riseup.due(text))
        with mock.patch.object(riseup, "clock", lambda: now + 5 * 86400):        # 2 left: its last third
            self.assertTrue(riseup.due(text))
            riseup._done.clear()
            riseup.ensure(full, get=self.api(7), answers=lambda ip, port: True)
        self.assertTrue(self.calls)
        key, cert = cert_pem(35)                                                  # five weeks: the last ten days, as before
        text = riseup.config_text(key, cert, cert, ("192.0.2.2", "1194"))
        with mock.patch.object(riseup, "clock", lambda: now + 24 * 86400):
            self.assertFalse(riseup.due(text))
        with mock.patch.object(riseup, "clock", lambda: now + 26 * 86400):
            self.assertTrue(riseup.due(text))
        self.assertTrue(riseup.due("") and riseup.due("<cert>\nnone\n</cert>"))    # none there: fetched


if __name__ == "__main__":
    unittest.main()
