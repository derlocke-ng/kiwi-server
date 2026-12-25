"""An IPv6 address stands in brackets before a port (docs/design/ipv6.md's appendix; backlog 281): the address a machine or a
desktop asks a Tang server at, and the forward by which a waiting machine reaches one."""
import json
import unittest
from types import SimpleNamespace as Box
from unittest import mock

from kiwiserver import clientagent, remote, unlock, util


def host(name, address=None, modules=(), wg_host="", site="home"):
    return Box(name=name, hostname=name + ".home", modules=list(modules), module_settings={"vpn-server": {"wg_host": wg_host}} if wg_host else {},
               cfg={"network": {"dhcp": not address, "address": address, "site": site}, "unlock": {"rings": ["away"], "via": {}}})


class TestIpv6TangUrl(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(unlock, "_site", lambda h, written=False: h.cfg["network"]["site"])
        p.start()
        self.addCleanup(p.stop)

    def test_the_masters_ring_at_a_name_and_at_either_address(self):
        for at, url in (("vpn.example.org", "http://vpn.example.org:7501"), ("198.51.100.9", "http://198.51.100.9:7501"),
                        ("2001:db8::9", "http://[2001:db8::9]:7501")):
            gate = host("gate", modules=["vpn-server", "tang"], wg_host=at)
            self.assertEqual(unlock.url(host("lime"), "away", gate, 7501), url)
            tree = clientagent.unlock_tree("desk", {"unlock": {"rings": ["away"]}}, {"away": (gate, 7501)},
                                           lambda _s, _r: ("thp", json.dumps({"payload": "x"})))
            self.assertEqual(tree["pins"]["tang"][0]["url"], url)

    def test_a_ring_on_the_same_lan(self):
        for a, b, url in (("192.168.2.7/24", "192.168.2.8/24", "http://192.168.2.8:7500"), ("fd12:3456:789a::7/64", "fd12:3456:789a::8/64", "http://[fd12:3456:789a::8]:7500")):
            self.assertEqual(unlock.url(host("lime", a), "home", host("papaya", b), 7500), url)

    def test_the_forward_of_a_waiting_machine(self):
        """`ssh -R` counts the colons too."""
        for at, forward in (("192.168.2.8", "127.0.0.1:7500:192.168.2.8:7500"), ("fd12:3456:789a::8", "127.0.0.1:7500:[fd12:3456:789a::8]:7500")):
            with mock.patch.object(unlock, "forwarded_ring", lambda _h, _r: ("home", 7500)), \
                    mock.patch.object(remote, "addresses", lambda _s: [at]), mock.patch.object(remote, "_answers", lambda *_a: True):
                self.assertEqual(unlock._forward(host("lime"), {"home": (host("papaya"), 7500)}), ("home", forward))

    def test_a_name_and_brackets_stay(self):
        for given, wanted in (("vpn.example.org", "vpn.example.org"), ("[2001:db8::9]", "[2001:db8::9]"), ("", "")):
            self.assertEqual(util.bracketed(given), wanted)


if __name__ == "__main__":
    unittest.main()
