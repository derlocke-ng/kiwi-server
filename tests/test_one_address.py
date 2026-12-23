"""One address per machine and device (docs/design/one-address.md), what kiwi-server works out for it: where each master is
reached, the free address a second master gets, the range the boot names have, and what GET /api/devices/NAME says."""
import argparse
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import access, bootrelay, cli, control, masters, remote, util, wgeasy, wgplain  # noqa: E402
from kiwiserver import modules  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

A_KEY, B_KEY = "A" * 43 + "=", "B" * 43 + "="


class OneAddress(Base):
    def network(self, two=True, groups=None, **defaults):
        """gate (10.8.0.1) and, with `two`, gate-b (its range for phones 10.9.0.0/16), and the machine fig."""
        vs = dict({"groups": groups} if groups else {}, **defaults)
        hosts = {"gate": {"role": "master", "target": "debian", "master": self.master()},
                 "fig": {"role": "node", "node": {"vpn-client": {"wireguard_config": "secrets/fig.conf"}, "vpn_ip": "10.8.0.5",
                                                  "preset": "minimal"}}}
        if two:
            hosts["gate-b"] = {"role": "master", "target": "debian", "master": self.master(**{
                "mesh_subnet": "10.9.0.0/16", "vpn-server": {"wg_host": "vpn-b.example.org", "wg_password": "w"}})}
        for m in ("gate", "gate-b")[:1 + two]:      # (wg-easy's API stands in for a master, unless the test asks for plain WireGuard)
            hosts[m]["master"]["vpn-server"]["wg_easy"] = vs.get("wg_easy", True)
        return self.fleet({"defaults": dict(self.base_defaults(), master=dict({"mesh_subnet": "10.8.0.0/16"},
                                                                              **({"vpn-server": vs} if vs else {}))), "hosts": hosts})


class TestTheMasters(OneAddress):
    def test_where_each_master_is_and_where_a_plain_config_asks_it(self):
        f = self.network()
        gate, b = f.hosts["gate"], f.hosts["gate-b"]
        self.assertEqual([cli.master_address(f, m) for m in (gate, b)], ["10.8.0.1", "10.8.0.2"])       # both in the VPN subnet
        self.assertEqual([cli.master_asked(f, m) for m in (gate, b)], ["10.8.0.1", "10.9.0.2"])         # the second in its own range
        b.overrides["master"]["vpn-server"]["server_ip"] = "10.8.0.77"                                  # what its block says wins
        self.assertEqual((cli.master_address(f, b), cli.master_asked(f, b)), ("10.8.0.77", "10.9.0.77"))
        one = self.network(two=False)
        self.assertEqual(cli.master_asked(one, one.hosts["gate"]), "10.8.0.1")

    def test_a_second_master_gets_the_first_address_nobody_has(self):
        f = self.network(two=False)
        gate = f.hosts["gate"]
        self.assertEqual(masters.free_address(f, gate), "10.8.0.2")
        write(f.resolve_path("secrets/fig.kiwi.conf"), "[Interface]\nPrivateKey = k\nAddress = 10.8.0.2/24\n")
        write(f.resolve_path("secrets/devices/annas-phone.conf"), "[Interface]\nPrivateKey =\nAddress = 10.8.0.3/32\n")
        self.assertEqual(masters.free_address(f, gate), "10.8.0.4")


class TestAMasterThatIsAway(OneAddress):
    def test_a_phone_is_added_while_no_master_is_reached(self):
        """Plain WireGuard keeps its peers in the network's data: a master that is away gets a new one with its next
        update, and the phone has its one key, its one address and both masters in its config meanwhile."""
        f = self.network(groups={"family": {"subnet": "10.8.5.0/24", "reach": ["all"]}}, wg_easy=False)
        self.assertEqual(f.errors, [])
        with mock.patch.object(remote, "reach", side_effect=KiwiError("no way there")), mock.patch.object(util, "warn") as warned:
            cli.main(["enroll", f.path, "annas-phone", "--group", "family", "--split"])
        self.assertEqual(len([c for c in warned.call_args_list if "with its next update" in c.args[0]]), 2)
        text = util.read_text(f.resolve_path("secrets/devices/annas-phone.conf"))
        self.assertEqual((text.count("[Peer]"), text.count("Address = 10.8.5.")), (2, 1))
        self.assertIn("DNS = 10.8.0.1, 10.9.0.2\n", text)       # (each master where this config reaches it)
        public = wgeasy.public_key(wgeasy.private_key(text))
        for m in ("gate", "gate-b"):
            peer = wgplain.Peers(f, f.hosts[m]).client("annas-phone")
            self.assertEqual(peer["publicKey"], public, m)
            self.assertIn("Address = %s/" % peer["address"], text, m)
            self.assertIn(public, util.read_text(wgplain.conf_path(f, m)), m)


class TestNobodyElseHasIt(OneAddress):
    """The review of 22 Dec 2026: four ways to one address for two, or to two for one machine."""
    FAMILY = {"family": {"subnet": "10.8.5.0/24", "reach": ["all"]}, "far": {"subnet": "10.8.6.0/24", "reach": ["all"], "exit": "gate-b"}}

    def enroll(self, f, *argv):
        err = io.StringIO()
        with mock.patch.object(remote, "reach", side_effect=KiwiError("no way there")), mock.patch.object(util, "warn"), \
                contextlib.redirect_stderr(err):
            rc = cli.main(["enroll", f.path] + list(argv))
        if rc:
            raise KiwiError(err.getvalue())

    def address(self, f, stem):
        return cli._conf_address(f, stem)

    def test_a_masters_address_is_no_machines(self):
        f = self.network()
        self.assertEqual(f._address_problems(), [])
        write(f.resolve_path("secrets/devices/tablet.conf"), "[Interface]\nPrivateKey = k\nAddress = 10.8.0.2/24\n")
        said = f._address_problems()
        self.assertEqual(len(said), 1)
        self.assertIn("gate-b and tablet have the same VPN address, 10.8.0.2: give gate-b another one "
                      "(hosts.gate-b.master.vpn-server.server_ip, for example 10.8.0.3)", said[0])
        self.assertIn(said[0], type(f).load(f.path).errors)              # so nothing is applied with it
        f.hosts["gate-b"].overrides["master"]["vpn-server"]["server_ip"] = "10.8.0.1"
        self.assertIn("gate-b and gate have the same VPN address, 10.8.0.1", f._address_problems()[0])

    def test_a_gateway_or_cloud_node_counts_as_any_machine(self):
        for role, counts in (("node-gw", True), ("node-cloud", True), ("bare", False)):
            f = self.network()
            fig = f.hosts["fig"]
            fig.role = role
            for conf in ("secrets/fig.kiwi.conf", "secrets/fig.kiwi@gate-b.conf"):
                write(f.resolve_path(conf), "[Interface]\nPrivateKey = k\nAddress = 10.8.0.2/24\n")
            fig.role_settings_raw = {}
            said = f._address_problems()
            self.assertEqual(len(said), 1 if counts else 0, role)
            if counts:
                self.assertIn("gate-b and fig have the same VPN address, 10.8.0.2", said[0])

    def test_an_address_given_by_hand(self):
        f = self.network(groups=self.FAMILY, wg_easy=False)
        self.enroll(f, "tablet", "--address", "10.8.5.9")
        for address, why in (("10.8.0.1", "is gate's"), ("10.8.0.2", "is gate-b's"), ("10.8.0.5", "is fig's"), ("10.8.5.9", "is tablet's"),
                             ("10.8.240.9", "machines that wait at boot"), ("10.9.0.7", "not in the VPN subnet"), ("10.8.0.0", "not in the VPN subnet"),
                             ("nonsense", "a VPN address like")):
            with self.assertRaisesRegex(KiwiError, why, msg=address):
                self.enroll(f, "phone", "--address", address)
        self.assertFalse(os.path.exists(f.resolve_path("secrets/devices/phone.conf")))
        self.enroll(f, "phone", "--address", "10.8.5.20")
        self.assertEqual([self.address(f, "devices/" + s) for s in ("phone", "phone@gate-b")], ["10.8.5.20"] * 2)

    def test_on_one_master_with_the_address_it_has_on_the_other(self):
        f = self.network(groups=self.FAMILY, wg_easy=False)
        self.enroll(f, "laptop", "--group", "family", "--master", "gate")
        self.enroll(f, "tablet", "--group", "family", "--master", "gate-b")     # gate-b knows nothing of the laptop
        self.assertEqual([self.address(f, "devices/" + s) for s in ("laptop", "tablet@gate-b")], ["10.8.5.2", "10.8.5.3"])
        with self.assertRaisesRegex(KiwiError, "laptop has the VPN address 10.8.5.2 on every master"):
            self.enroll(f, "laptop", "--group", "far", "--master", "gate-b")
        self.enroll(f, "laptop", "--master", "gate-b")
        self.assertEqual(self.address(f, "devices/laptop@gate-b"), "10.8.5.2")
        self.enroll(f, "phone", "--group", "family")                            # and nobody gets one of theirs
        self.assertEqual([self.address(f, "devices/" + s) for s in ("phone", "phone@gate-b")], ["10.8.5.4"] * 2)

    def test_one_that_a_master_still_has_is_not_given_again(self):
        """wg-easy: a device taken off while the second master was away is still there, and its config is still here."""
        f = self.network(groups=self.FAMILY, wg_easy=False)
        write(f.resolve_path("secrets/devices/gone@gate-b.conf"), "[Interface]\nPrivateKey = k\nAddress = 10.8.5.2/24\n")
        self.enroll(f, "phone", "--group", "family")
        self.assertEqual(self.address(f, "devices/phone"), "10.8.5.3")

    def test_a_split_tunnel_sends_each_master_its_own_range(self):
        f = self.network(groups=self.FAMILY, wg_easy=False)
        for group, first in (("family", ["10.8.0.0/16", "10.9.0.0/16"]), ("far", ["10.9.0.0/16", "10.8.0.0/16"])):
            self.enroll(f, "phone-" + group, "--group", group, "--split")
            text = util.read_text(f.resolve_path("secrets/devices/phone-%s.conf" % group))
            self.assertEqual([ln.split(" = ")[1] for ln in text.splitlines() if ln.startswith("AllowedIPs")], first, group)

    def test_a_range_for_phones_is_as_big_as_the_vpn_subnet(self):
        f = self.network()
        f.hosts["gate-b"].role_settings_raw["mesh_subnet"] = "10.9.0.0/24"
        self.assertIn("gate-b: its range for phones 10.9.0.0/24 is not as big as the VPN subnet 10.8.0.0/16", f._masters_problems()[0])
        f.hosts["gate-b"].role_settings_raw["mesh_subnet"] = "10.8.128.0/17"
        self.assertIn("(hosts.gate-b.master.mesh_subnet", f._masters_problems()[0])


class TestTheBootRange(OneAddress):
    """The last /20 of the VPN subnet is where machines that wait at boot answer: nothing else has a place there."""

    def test_no_group_and_no_range_of_devices_lies_in_it(self):
        f = self.network(two=False)
        self.assertEqual(str(bootrelay.boot_range(f)), "10.8.240.0/20")
        self.assertEqual(f._boot_range_problems(), [])
        f = self.network(groups={"family": {"subnet": "10.8.5.0/24", "reach": []}, "late": {"subnet": "10.8.241.0/24", "reach": []}})
        said = [e for e in f.errors if "NAME-boot" in e]
        self.assertEqual(len(said), 1, f.errors)                        # (said once, though both masters have the group)
        self.assertIn("vpn-server.groups.late: 10.8.241.0/24 overlaps 10.8.240.0/20", said[0])
        f = self.network(two=False, wg_subnet="10.8.250.0/24")
        self.assertTrue([e for e in f.errors if "vpn-server.wg_subnet: 10.8.250.0/24 overlaps" in e], f.errors)

    def test_a_small_vpn_subnet_has_none(self):
        f = self.network(two=False)
        f.defaults["master"]["mesh_subnet"] = "10.8.0.0/22"
        self.assertIsNone(bootrelay.boot_range(f))
        self.assertEqual((f._boot_range_problems(), bootrelay.boot_address(f.hosts["fig"])), ([], ""))

    def test_every_master_answers_names_at_one_address_in_it(self):
        f = self.network()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(["list", f.path, "--porcelain"])
        self.assertEqual(json.loads(out.getvalue())["vpn_dns"], "10.8.254.53")
        self.assertEqual(modules.names_address("10.8.0.0/16"), "10.8.254.53")               # (as kiwi-modules' vpn-server has it)
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        for h in fleet.hosts.values():
            cli.settings_errors(roles, ms, h)
        self.assertEqual(bootrelay.names_address(fleet), "10.8.254.53")
        fleet.hosts["gate-b"].module_settings["dns"]["network_mode"] = ""                   # one that does not: none
        self.assertEqual(bootrelay.names_address(fleet), "")

    def test_nobody_has_an_address_there(self):
        f = self.network(two=False)
        write(f.resolve_path("secrets/devices/phone.conf"), "[Interface]\nPrivateKey = k\nAddress = 10.8.254.53/24\n")
        self.assertEqual(len(f._address_problems()), 1)
        self.assertIn("phone has the VPN address 10.8.254.53, which lies in 10.8.240.0/20", f._address_problems()[0])

    def test_a_new_group_is_given_no_range_there(self):
        self.assertEqual(access.next_range({"a": {"subnet": "10.8.1.0/24"}}, "10.8.0.0/16"), "10.8.2.0/24")
        full = {"g%d" % i: {"subnet": "10.8.%d.0/24" % i} for i in range(1, 240)}
        self.assertEqual(access.next_range({k: v for k, v in full.items() if k != "g239"}, "10.8.0.0/16"), "10.8.239.0/24")
        with self.assertRaisesRegex(KiwiError, "no free VPN subnet"):       # (10.8.240.0/24 and on are free, and not given)
            access.next_range(full, "10.8.0.0/16")


class TestWhatADeviceIsTold(OneAddress):
    CONFIG = ("[Interface]\nPrivateKey =\nAddress = 10.8.5.4/16\nDNS = 10.8.0.1, 10.9.0.2\nMTU = 1280\n\n"
              "[Peer]\nPublicKey = %s\nPresharedKey = p\nAllowedIPs = %%s\nPersistentKeepalive = 25\nEndpoint = vpn.example.org:51820\n\n"
              "[Peer]\nPublicKey = %s\nPresharedKey = q\nAllowedIPs = 10.9.0.0/16\nPersistentKeepalive = 25\nEndpoint = vpn-b.example.org:51820\n"
              % (A_KEY, B_KEY))

    def info(self, f, config):
        """Control.device_info over this network's listing (`list --porcelain`), without a control node."""
        class C:
            device_vpn_next = lambda self, conf: []        # noqa: E731
            device_config = lambda self, name: config if name == "annas-phone" else None      # noqa: E731
            fleet_info = lambda self: {"mesh": "10.8.0.0/16", "vpn_dns": "10.8.254.53", "masters": json.loads(json.dumps(cli.masters_seen(f)))}     # noqa: E731
        return control.Control.device_info(C(), "annas-phone")

    def test_one_address_and_a_peer_per_master(self):
        got = self.info(self.network(), self.CONFIG % "10.8.0.0/16")
        self.assertEqual(sorted(got), ["address", "config", "masters", "name", "split", "sum", "vpn_dns", "vpn_next", "vpn_subnet"])
        self.assertEqual((got["address"], got["vpn_subnet"], got["split"], got["vpn_dns"]), ("10.8.5.4", "10.8.0.0/16", True, "10.8.254.53"))
        self.assertEqual(got["masters"], [
            {"name": "gate", "public_key": A_KEY, "endpoint": "vpn.example.org:51820", "address": "10.8.0.1", "dns": "10.8.0.1",
             "range": "10.8.0.0/16", "translated": False},
            {"name": "gate-b", "public_key": B_KEY, "endpoint": "vpn-b.example.org:51820", "address": "10.8.0.2", "dns": "10.9.0.2",
             "range": "10.9.0.0/16", "translated": True}])
        self.assertFalse(self.info(self.network(), self.CONFIG % "0.0.0.0/0, ::/0")["split"])

    def test_the_exits_master_comes_first_and_nothing_else_changes(self):
        """A group whose exit is the second master: its peer first, in the config and in `masters`."""
        got = self.info(self.network(), wgeasy.exit_first(self.CONFIG % "10.8.0.0/16", ["10.8.0.0/16", "10.9.0.0/16"], "10.9.0.0/16"))
        self.assertEqual([(m["name"], m["range"], m["translated"]) for m in got["masters"]],
                         [("gate-b", "10.9.0.0/16", True), ("gate", "10.8.0.0/16", False)])
        self.assertEqual(got["address"], "10.8.5.4")
        self.assertIn("DNS = 10.9.0.2, 10.8.0.1", got["config"])

    def test_a_master_whose_public_address_changed(self):
        """The config still names the old one: its peer is known by the range it carries."""
        got = self.info(self.network(), (self.CONFIG % "10.8.0.0/16").replace("vpn-b.example.org", "old.example.org"))
        self.assertEqual([(m["name"], m["range"], m["dns"]) for m in got["masters"]],
                         [("gate", "10.8.0.0/16", "10.8.0.1"), ("gate-b", "10.9.0.0/16", "10.9.0.2")])

    def test_with_one_master_the_same_shape(self):
        config = (self.CONFIG % "10.8.0.0/16").split("\n\n[Peer]\nPublicKey = " + B_KEY)[0] + "\n"
        f = self.network(two=False)
        got = self.info(f, config)
        self.assertEqual([(m["name"], m["address"], m["dns"], m["translated"]) for m in got["masters"]],
                         [("gate", "10.8.0.1", "10.8.0.1", False)])
        self.assertEqual((got["address"], got["vpn_subnet"]), ("10.8.5.4", "10.8.0.0/16"))


class TestADesktop(OneAddress):
    def test_a_connection_per_master_each_with_its_one_address_alone(self):
        """With the /24 its master writes on both connections, each would have a route to the desktop's own group's range, and
        what goes there could leave through the second master's, whose peer does not carry it."""
        import base64
        from kiwiserver import clientagent
        f = self.network()
        conf = "[Interface]\nPrivateKey = k\nAddress = 10.8.0.40/24\nDNS = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s:51820\n"
        write(f.resolve_path("secrets/devices/desk.conf"), conf % ("10.8.0.1", A_KEY, "10.8.0.0/16", "vpn.example.org"))
        write(f.resolve_path("secrets/devices/desk@gate-b.conf"), conf % ("10.9.0.2", B_KEY, "10.9.0.0/16", "vpn-b.example.org"))
        lines = dict(ln.split(" ", 1) for ln in clientagent.profile(f, "desk").decode().splitlines() if ln.startswith(("vpn ", "vpn_b ")))
        for key, allowed in (("vpn", "10.8.0.0/16"), ("vpn_b", "10.9.0.0/16")):
            text = base64.b64decode(lines[key]).decode()
            self.assertIn("Address = 10.8.0.40/32\n", text)
            self.assertIn("AllowedIPs = %s\n" % allowed, text)


if __name__ == "__main__":
    unittest.main()
