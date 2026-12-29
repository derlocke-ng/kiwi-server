"""Renewals without an edit to the fleet file, including renewals a render got to first."""
import argparse
import json
import os
import subprocess
import time
from unittest import mock

import test_kiwiserver as server
from test_certs import small_keys
from kiwiserver import certs, cli, control, facts, fleetstate, util


class Renew(server.Base):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(certs, "_openssl", small_keys(certs._openssl)))
        self.enterContext(mock.patch.object(util, "QUIET", True))
        self.c = control.Control.__new__(control.Control)
        self.c.fleet_dir = self.tmp
        self.row = {"name": "fig", "phase": "applied", "hostname": "fig.home"}
        self.c.fleet_info = lambda: {"hosts": [self.row]}
        self.c.runbook_line = lambda h, case: None
        self.ca = os.path.join(self.tmp, "secrets", "ca")

    def test_due_once_and_only_for_its_machine(self):
        certs.ensure_ca(self.ca, key_type="ecdsa-p256")

        def issue(label):
            certs.ensure_names_cert(self.ca, label, ["10.1.1.1"], days=9)
        issue("fig.home.more")
        with mock.patch.object(certs, "clock", return_value=time.time() + 7 * 86400):
            self.assertEqual(self.c.certificates_due(), [])
            issue("fig.home.onion-services")
            issue("fig.home.netboot")
            self.assertEqual(self.c.certificates_due(), ["fig"])
            self.row["phase"] = "install"
            self.assertEqual(self.c.certificates_due(), [])
            self.row["phase"] = "applied"
            self.c.runbook_line = lambda h, case: {"do": "tell"}
            self.assertEqual(self.c.certificates_due(), [])

    def check_render(self, onion, own=False, capitals=False):
        tls = {"ca_key": "ecdsa-p256", "name_constraints": ["home"] if own else ["home", "ONION"] if capitals else []}
        if own:
            tls["ca_dir"] = "secrets/other-ca"
            self.ca = os.path.join(self.tmp, tls["ca_dir"])
        if onion:
            node = self.node_cloud(modules=["vpn-client", "reverse-proxy", "cloud", "onion"], onion={"services": {"cloud": {}}, "tls": True})
        else:
            node = self.node_cloud(modules=["vpn-client", "netboot"])
        f = self.fleet({"defaults": self.base_defaults(domain="home", tls=tls), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master()},
            "fig": {"role": "node", "node": node, "network": {"dhcp": False, "address": "10.81.0.10/24", "gateway": "10.81.0.1"}}}})
        server.write(os.path.join(self.tmp, "secrets", "seed"), "T" * 32)

        def render():
            fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
            r = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms)
            h = fleet.hosts["fig"]
            r.bundle(h, r.prepare(h))
            return h.module_files["reverse-proxy/onion_fullchain" if onion else "netboot/tls_fullchain"]

        before = render()
        fleetstate.change(self.tmp, lambda s: s.update(applied={"fig": int(time.time()) - 10}))
        rc, out, err = server.TestManage.run_cli(self, "list", f.path, "--porcelain")
        self.assertEqual(rc, 0, err)
        self.row.update(next(row for row in json.loads(out)["hosts"] if row["name"] == "fig"), phase="applied")
        # A certificate of an app removed since must not keep this machine due forever.
        gone = "fig.home." + ("netboot" if onion else "onion-services")
        server.write(os.path.join(self.ca, "hosts", gone, "cert.pem"), "expired")
        self.assertEqual(self.c.certificates_due(), [])
        # Only the extra certificate is near its end. The machine's own stays as it was.
        label = "fig.home." + ("onion-services" if onion else "netboot")
        path = os.path.join(self.ca, "hosts", label, "fullchain.pem" if own else "cert.pem")
        kept = certs.kept
        near = certs.lifetime(path)[1] - 10 * 86400
        with mock.patch.object(certs, "kept", lambda p: kept(p, now=near if p == path else None)):
            self.assertEqual(self.c.certificates_due(), ["fig"])
            self.assertNotEqual(render(), before)
        self.assertTrue(kept(path))
        self.assertEqual(self.c.certificates_due(), ["fig"])
        fleetstate.change(self.tmp, lambda s: s["applied"].update(fig=int(time.time()) + 1))
        self.assertEqual(self.c.certificates_due(), [])

    def test_netboot_alone(self):
        self.check_render(False)

    def test_onion(self):
        self.check_render(True)

    def test_onion_in_capitals_is_the_cas(self):
        """`ONION` in tls.name_constraints was not taken for it: the certificate was the machine's own (backlog 660)."""
        self.check_render(True, capitals=True)

    def test_onion_own(self):
        self.check_render(True, own=True)

    def test_a_ca_of_ones_own_with_what_signed_it(self):
        """Two certificates in kiwiCA.pem and no exchange under way: the machines get the first one, as before."""
        _, pem = certs.ensure_ca(self.ca, key_type="ecdsa-p256")
        first = util.read_text(pem)
        _, other = certs.ensure_ca(self.ca + "-above", key_type="ecdsa-p256")
        util.write_text(pem, first + util.read_text(other), 0o644)
        _key, full = certs.ensure_host_cert(self.ca, "lime.home")
        self.assertEqual(certs.certificates(util.read_text(full))[1:], certs.certificates(first))

    def test_status_notes_the_cas_end_a_year_before_and_warns_ninety_days_before(self):
        _, pem = certs.ensure_ca(self.ca, key_type="ecdsa-p256", days=10)
        certs.begin_rotation(self.ca, "ecdsa-p256", days=400)
        end = certs.lifetime(pem)[1]
        script = 'kv() { echo "$1=$2"; }\n' + facts.CA_EXPIRY.replace("/etc/pki/ca-trust/source/anchors/kiwiCA.pem", pem)
        data = subprocess.run(["sh", "-c", script], check=True, capture_output=True, text=True).stdout

        def status(left):
            now = end - left
            return facts.assess(facts.parse("now=%d\napplied=x\nclock=yes\n" % now + data, local_now=now))
        noted = lambda left: [n for n in status(left)[2] if "CA certificate" in str(n)]  # noqa: E731
        self.assertEqual((status(365 * 86400 + 1)[:2], noted(365 * 86400 + 1)), (("ok", []), []))
        self.assertEqual((status(365 * 86400)[:2], len(noted(365 * 86400))), (("ok", []), 1))      # (every machine reports it: no warning for a year)
        state, problems = status(90 * 86400)[:2]
        self.assertEqual(state, "warn")
        self.assertIn("CA certificate", problems[0]["text"])
        self.assertNotIn("kiwi-server", problems[0]["text"])         # (it goes out by mail and to phones: no command in it)
        self.assertIn("Rotate keys", problems[0]["hint"])
        self.assertIn({"label": "Rotate keys", "do": "lost"}, problems[0]["actions"])
        self.assertEqual(status(-1)[0], "bad")
