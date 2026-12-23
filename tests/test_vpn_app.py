"""A node's way onto the VPN: the mesh app, or the VPN client in its place (docs/design/one-address.md). The settings form
and the page say what kiwi-modules decides, and what is open on the VPN is on the machine's page."""
import contextlib
import io
import itertools
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import Base, write  # noqa: E402
from kiwimodules import resolver  # noqa: E402
from kiwiserver import cli, form, machtable  # noqa: E402

CONF = "[Interface]\nPrivateKey = x\nAddress = 10.8.0.%d/24\n[Peer]\nPublicKey = P\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n"


class VpnApp(Base):
    def test_the_form_ticks_what_kiwi_modules_decides(self):
        """form.runs against kiwimodules.resolver.vpn_app: every mix of apps, settings and lists that decides it."""
        mods = {n: m.as_dict() if hasattr(m, "as_dict") else {} for n, m in self.ms.modules.items()}
        needs = {n: list(m.get("requires") or []) for n, m in mods.items()}
        clients = (None, {"vpn_ports": ["8080/tcp"]}, {"wireguard_config": "secrets/sh3.kiwi.conf"},
                   {"vpn_provider": "mullvad", "wireguard_private_key": "x"}, {"wireguard_config": "secrets/other.conf"})
        seen = set()
        for ways, apps, client, listed in itertools.product((["mesh"], ["mesh", "vpn-client"], ["vpn-client"]),
                                                            ([], ["onion"], ["downloader"], ["paste"], ["paste", "xmpp"]), clients, (True, False)):
            for extra in ({}, {"onion": {"without_vpn": True}}, {"paste": {"through_vpn": True}}):
                wanted = ways + ["reverse-proxy"] + apps
                raw = dict(extra, **({"vpn-client": client} if client else {}))
                if listed:
                    raw["modules"] = wanted
                got, _apps, _raw = resolver.vpn_app(self.ms, wanted, raw, "node", "sh3.kiwi")
                expected = set(self.ms.resolve(got, "node"))
                said = form.client_says(raw.get, "sh3.kiwi.conf", mods)
                shown = set(form.runs(wanted, needs, said, listed))
                self.assertEqual(shown, expected, (wanted, raw))
                seen.add(tuple(sorted(shown & {"mesh", "vpn-client"})))
        self.assertEqual(seen, {("mesh",), ("vpn-client",), ("mesh", "vpn-client")})

    def network(self, **nodes):
        os.makedirs(os.path.join(self.tmp, "secrets"), exist_ok=True)
        for i, name in enumerate(nodes):
            write(os.path.join(self.tmp, "secrets", name + ".kiwi.conf"), CONF % (i + 5))
        return self.fleet({"defaults": self.base_defaults(), "hosts": dict(
            {"gate": {"role": "master", "master": self.master()}}, **{n: {"role": "node", "node": x} for n, x in nodes.items()})})

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def rows(self, f):
        rc, out, err = self.run_cli("list", f.path, "--porcelain")
        self.assertEqual(rc, 0, err)
        return {h["name"]: h for h in json.loads(out)["hosts"]}

    def test_the_list_says_what_is_open_on_the_vpn_and_why_a_machine_has_the_client(self):
        rows = self.rows(self.network(sh3={"preset": "minimal", "mesh": {"vpn_ports": ["27015-27020/udp"]}},
                                      plum={"modules": ["mesh", "reverse-proxy", "control"]},
                                      fig={"modules": ["mesh", "reverse-proxy", "onion"], "mesh": {"mesh_ssh": False}}))
        self.assertEqual([rows[n]["vpn_client_for"] for n in ("gate", "sh3", "plum", "fig")], [[], [], [], ["onion"]])
        self.assertEqual(("mesh" in rows["sh3"]["modules"], "vpn-client" in rows["sh3"]["modules"]), (True, False))
        self.assertEqual(("mesh" in rows["fig"]["modules"], "vpn-client" in rows["fig"]["modules"]), (False, True))
        self.assertEqual(rows["gate"]["vpn_open"], [])                       # (a master: its groups say who reaches what)
        line = machtable.vpn_open_line(rows["sh3"]["vpn_open"])
        self.assertIn("ssh 22/tcp", line)
        self.assertIn("reverse-proxy 80, 443/tcp", line)                      # (the machine's own page, though it has no app with a site)
        self.assertIn("mesh 27015-27020/udp", line)
        fig = machtable.vpn_open_line(rows["fig"]["vpn_open"])
        self.assertNotIn("ssh", fig)                                          # (switched off, and it stays off on the client)
        self.assertIn("reverse-proxy ", fig)

    def test_a_machine_without_its_config_waits_for_its_master_whatever_else_is_missing(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master()},
            "sh3": {"role": "node", "node": {"modules": ["mesh", "reverse-proxy", "downloader"]}}}})
        rc, _out, err = self.run_cli("validate", f.path)
        self.assertEqual(rc, 0, err)
        write(os.path.join(self.tmp, "secrets", "sh3.kiwi.conf"), CONF % 5)
        rc, _out, err = self.run_cli("validate", f.path)
        self.assertNotEqual(rc, 0)                                            # its config is there: now the app's own setting
        self.assertIn("download_dir is required", err)


class Words(unittest.TestCase):
    def test_the_ports_app_by_app(self):
        ways = [{"app": "ssh", "proto": "tcp", "ports": [22], "source": ""},
                {"app": "reverse-proxy", "proto": "tcp", "ports": ["80", "443"], "source": ""},
                {"app": "turn", "proto": "udp", "ports": ["49160:49200"], "source": "10.8.0.0/24"},
                {"app": "turn", "proto": "tcp", "ports": ["3478"], "source": ""}]
        self.assertEqual(machtable.vpn_open_line(ways),
                         "ssh 22/tcp · reverse-proxy 80, 443/tcp · turn 49160-49200/udp from 10.8.0.0/24, 3478/tcp")
        self.assertEqual(machtable.vpn_open_line([]), "")
        self.assertLessEqual(len(machtable.VPN_OPEN_INFO), 140)

    def test_why_it_is_on_the_vpn_client(self):
        self.assertEqual(machtable.vpn_client_note([]), "")
        self.assertEqual(machtable.vpn_client_note(["onion"]),
                         "On the VPN client for onion: no direct connections to other machines, one master at a time.")


if __name__ == "__main__":
    unittest.main()
