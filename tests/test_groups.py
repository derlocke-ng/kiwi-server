"""Who on the VPN may reach what, hardened (the reviews of 26 Dec 2026): what kiwi-server writes for the VPN groups, the
links to other networks and the plain WireGuard peers. The masters' and nodes' rules themselves are kiwi-modules' (its
test_render.TestGroupRepairs)."""
import argparse
import os
import re
import sys
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_kiwiserver as server  # noqa: E402
import test_wgplain as plain  # noqa: E402
from kiwiserver import access, cli, federation, join, wgplain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Groups(server.Base):
    def partner(self, **changes):
        return dict({"mesh": "10.37.0.0/16", "endpoint": "gate.example.org", "public_key": "A" * 43 + "=",
                     "domain": "there", "dns": "10.37.0.1", "share": [], "from": [], "exit": False,
                     "internet": False, "as": "10.8.255.1", "seen_as": {}}, **changes)

    def test_a_group_reaches_an_ipv4_address_or_range_only(self):
        self.assertEqual(access.canon("10.8.0.0/24", [], "kiwi"), "10.8.0.0/24")
        for v6 in ("fd00::/64", "::1"):
            with self.subTest(v6=v6), self.assertRaises(KiwiError):
                access.canon(v6, [], "kiwi")

    def test_an_admin_page_is_refused_however_a_group_reaches_the_node(self):
        """By a port, an address or a range too: not only by the node's name or apps."""
        for grant in ("sh3:80", "sh3:443", "10.8.0.25", "10.8.0.0/24"):
            groups = {"kids": {"subnet": "10.8.6.0/24", "reach": [grant]},
                      "named": {"subnet": "10.8.7.0/24", "reach": [grant, "control.sh3"]},
                      "ops": {"subnet": "10.8.8.0/24", "admin": True, "reach": [grant]}}
            rules = access.node_rules(groups, "sh3", "sh3.kiwi", ["control.kiwi"], {"control.kiwi": "control"})
            self.assertEqual(rules["names"]["control.kiwi"], ["10.8.6.0/24"], grant)    # named for one: not refused; admin: not
            self.assertEqual(rules["others"], ["10.8.7.0/24"], grant)                   # the named page gives no others

    def test_a_plain_peer_never_gets_a_masters_or_a_boot_names_address(self):
        fleet = plain.Fleet(self.tmp)
        p = wgplain.Peers(fleet, plain.master(fleet))
        plain.master(fleet, "second", server_ip="10.8.0.2")
        cid = p.create("phone")["id"]
        for ip in ("10.8.0.1", "10.8.0.2", "10.8.240.1", "10.8.254.53", "::1", "fd00::5"):
            with self.subTest(ip=ip), self.assertRaises(KiwiError):
                p.set_address(cid, ip)
        p.set_address(cid, "10.8.5.9")
        self.assertEqual(p.client("phone")["address"], "10.8.5.9")

    def test_two_masters_in_use_have_the_groups_of_the_defaults(self):
        """A master's own groups would override the defaults on that master alone: each master's own block loses them."""
        data = {"hosts": {name: {"role": "master", "master": {"vpn-server": {"groups": {}, "wg_host": name}}}
                          for name in ("gate", "second", "spare")}}
        data["hosts"]["spare"]["role"] = "node"
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": []}}
        access.put(data, "gate", "master", groups, everywhere=True)
        for name in ("gate", "second"):
            self.assertEqual(data["hosts"][name]["master"]["vpn-server"], {"wg_host": name})
        self.assertIn("groups", data["hosts"]["spare"]["master"]["vpn-server"])         # not a master: not touched
        self.assertEqual(data["defaults"]["master"]["vpn-server"]["groups"], groups)

    def test_two_masters_with_different_groups_are_not_made_alike_unasked(self):
        old = {"kids": {"subnet": "10.8.6.0/24", "reach": ["nodes"]}}
        other = {"kids": {"subnet": "10.8.6.0/24", "reach": []}}
        data = {"hosts": {"gate": {"role": "master", "master": {"vpn-server": {"groups": old}}},
                          "second": {"role": "master", "master": {"vpn-server": {"groups": other}}}}}
        with self.assertRaisesRegex(KiwiError, "gate and second have different VPN groups"):
            access.put(data, "gate", "master", old, everywhere=True)
        self.assertEqual(data["hosts"]["second"]["master"]["vpn-server"]["groups"], other)

    def test_a_new_group_never_gets_the_plain_or_the_isolated_subnet(self):
        vs = {"wg_host": "gate.example", "wg_password": "w", "wg_subnet": "10.8.6.0/24", "isolated_subnet": "10.8.7.0/24"}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master(**{"vpn-server": vs})}}})
        rc, out, err = server.TestManage.run_cli(self, "access", f.path, "new", "--new", "nothing")
        self.assertEqual(rc, 0, err)
        self.assertIn("10.8.8.0/24", out)
        for bad in (["bad"], [True]):           # (YAML's true is no address)
            with self.subTest(bad=bad), self.assertRaises(KiwiError):
                access.next_range({}, "10.8.0.0/16", bad)
        # a group's range that is no IPv4 one holds no /24 here, and stops nothing
        self.assertEqual(access.next_range({"v6": {"subnet": "fd00::/64"}, "kids": {"subnet": "10.8.1.0/24"}}, "10.8.0.0/16"), "10.8.2.0/24")

    def test_a_linked_networks_lists_and_mesh_are_read_as_such(self):
        for bad, said in (({"mesh": "fd00::/64"}, "mesh is its VPN subnet"), ({"mesh": "0.0.0.0/0"}, "mesh is its VPN subnet"),
                          ({"mesh": "10.37.0.1"}, "mesh is its VPN subnet"), ({"mesh": "8.8.0.0/16"}, "mesh is its VPN subnet"),
                          ({"share": "sh3"}, "share takes a list"), ({"from": "10.37.0.1"}, "from takes a list"),
                          ({"share": ["sh3 -j ACCEPT"]}, "is not a machine")):
            server.write(os.path.join(self.tmp, "federation.yaml"), yaml.safe_dump({"there": self.partner(**bad)}))
            with self.subTest(bad=bad), self.assertRaisesRegex(KiwiError, said):
                federation.partners(self.tmp)
        server.write(os.path.join(self.tmp, "federation.yaml"), yaml.safe_dump({"there": self.partner(share=["sh3"])}))
        self.assertEqual(federation.partners(self.tmp)["there"]["share"], ["sh3"])

    def test_a_one_time_key_without_a_group_skips_the_other_masters_peers(self):
        """With no group for it (no control node, or no closed group) the master chooses its address: never one that the other
        master has given a peer, nor a master's own."""
        plain = lambda **vs: self.master(**{"vpn-server": dict({"wg_host": "vpn.example.org", "wg_password": "w", "wg_easy": False}, **vs)})  # noqa: E731
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": plain()},
            "gate-b": {"role": "master", "target": "debian", "master": plain(wg_host="vpn-b.example.org")},
            "nashi": {"role": "node", "target": "debian", "install": {"over_vpn": True}, "node": {"vpn_ip": "10.8.0.31", "preset": "minimal"}}}})
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        for n in ("gate", "gate-b"):
            cli.rolesmod.resolve_settings(roles["master"], fleet.hosts[n], ms)
        gate = fleet.hosts["gate"]
        with mock.patch.object(wgplain, "push_all", lambda fl, m, ssh=None, **kw: []):
            nxt = wgplain.Peers(fleet, gate).free_address()             # what gate gives next: a phone of gate-b has it
            raw = join._peer(fleet, gate, "w", fleet.hosts["nashi"], "", None, None, taken=[nxt])
        got = re.search(r"(?m)^Address = ([0-9.]+)", raw).group(1)
        self.assertNotIn(got, [nxt] + [cli.master_address(fleet, m) for m in fleet.masters()])
        self.assertEqual(wgplain.Peers(fleet, gate).client(join.peer_name(fleet.hosts["nashi"]))["address"], got)
