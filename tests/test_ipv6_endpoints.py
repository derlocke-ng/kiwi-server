"""A master's address in WireGuard's two forms, 192.0.2.7:51820 and [2001:db8::1]:51820, where kiwi-server writes one or reads
one; an IPv6 address never goes where only IPv4 works (the master's Tang port forward)."""
import os
import sys
import unittest
from types import SimpleNamespace as Box
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from kiwiserver import cli, masters, near, rotate, router, unlock, util, wgplain  # noqa: E402


class TestTheTangForward(unittest.TestCase):
    def relays(self, ip):
        fleet = Box(hosts={n: Box(standby_of="", cfg={"unlock": {"rings": ["home"]}}) for n in ("lime", "fig")})
        with mock.patch.object(unlock, "one_lan", return_value=False), mock.patch.object(util, "warn") as warn:
            return unlock.relays(fleet, {"home": (Box(), 7500)}, lambda _: ip), warn

    def test_an_ipv4_address_is_forwarded_as_before(self):
        got, warn = self.relays("10.8.0.9")
        self.assertEqual(got["home"]["to"], "10.8.0.9:7500")
        self.assertEqual(len(got["home"]["clients"]), 2)
        warn.assert_not_called()

    def test_an_ipv6_address_gets_no_forward_and_one_warning(self):
        got, warn = self.relays("fd00:8::9")
        self.assertEqual(got, {})       # (an IPv4 DNAT rule cannot take it, and vpn-server.unlock_relay refuses it)
        warn.assert_called_once()
        self.assertIn("IPv6", warn.call_args.args[0])
        self.assertIn("home", warn.call_args.args[0])


class TestTheMastersAddress(unittest.TestCase):
    CONF = "[Interface]\nPrivateKey = x\nAddress = 10.8.0.2/24\n[Peer]\nPublicKey = p\nEndpoint = %s\n"

    def test_an_openwrt_router_gets_the_address_without_brackets(self):
        # (OpenWrt's wireguard.sh puts an IPv6 endpoint_host in brackets itself)
        for end, host in (("192.0.2.7:51820", "192.0.2.7"), ("[2001:db8::1]:51820", "2001:db8::1"), ("vpn.example.org:51820", "vpn.example.org")):
            script = router.openwrt_script("home", "10.8.0.1", "10.8.0.0/16", wg=router.parse_wireguard(self.CONF % end))
            self.assertIn("endpoint_host='%s'" % host, script)
            self.assertIn("endpoint_port='51820'", script)

    def test_an_ipv6_master_is_written_in_brackets(self):
        master = Box(role="master", name="gate", standby_of="", admin={}, module_settings={"vpn-server": {"wg_host": "2001:db8::1"}})
        spare = Box(standby_endpoint="192.0.2.7", admin={"ssh_port": 2222})
        renderer = Box(roles={"master": Box(node_type="master")}, fleet=Box(hosts={"gate": master}, standbys=lambda _: [spare]),
                       prepare=lambda _: None)
        self.assertEqual(cli.Renderer.standby_endpoints(renderer), ["[2001:db8::1]:51820:22", "192.0.2.7:51820:2222"])
        for host, end in (("2001:db8::1", "[2001:db8::1]:51820"), ("192.0.2.7", "192.0.2.7:51820"), ("vpn.example.org", "vpn.example.org:51820")):
            peers = Box(vs={"wg_host": host}, state={"clients": {"c": {"address": "10.8.0.2"}}, "server": {"publicKey": "p"}})
            self.assertIn("\nEndpoint = %s\n" % end, wgplain.Peers.configuration(peers, "c"))

    def test_the_link_to_the_other_master(self):
        for host, end in (("192.0.2.7", "192.0.2.7:51823"), ("2001:db8::1", "[2001:db8::1]:51823")):
            gate = Box(name="gate", role="master", standby_of="", overrides={}, module_settings={"vpn-server": {}})
            other = Box(name="other", module_settings={"vpn-server": {"masters_port": 51823}})
            fleet = Box(masters=lambda: [gate, other], going_back=lambda: None, resolve_path=lambda rel: rel)
            seen = [dict(name="other", wg_host=host, address="10.8.0.2")]
            with mock.patch.object(cli, "masters_seen", return_value=seen), mock.patch.object(near, "psk", return_value="psk"), \
                    mock.patch.object(rotate, "wireguard_under_way", return_value={}), \
                    mock.patch.object(util, "read_text", return_value='{"server":{"publicKey":"%s="}}' % ("A" * 43)):
                masters.link(fleet, gate)
            self.assertEqual(gate.module_settings["vpn-server"]["other_master"]["endpoint"], end)


if __name__ == "__main__":
    unittest.main()
