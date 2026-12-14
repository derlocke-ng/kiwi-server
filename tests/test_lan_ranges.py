"""A LAN group keeps out of every range the network uses (backlog 98). Until now a LAN group's subnet was checked
against the VPN subnet and the other LAN groups only: Docker's default bridge, a machine's Docker subnet, a VPN group
beside the VPN subnet, a master's range of the devices in no group, a second master's VPN subnet and the linked
networks' ranges were all taken. One list now names them (config.Fleet.ranges_in_use), and the sentence says what a
subnet collides with. `kiwi-server access` refuses such a LAN group; the control page and Kiwi run that command (POST
/access, POST /api/access: control.save_access), so they say the same. A LAN group that is a site's own LAN is what a
LAN group is, and is taken. One that was in the fleet file before is said (validate), and the network goes on."""
import base64
import os
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_api_link as link  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
from test_kiwiserver import Base, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import access as accessmod, config, util  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402

KEYS = [base64.b64encode(bytes([n]) * 32).decode() for n in (7, 9)]
# every kind of range a LAN group could collide with, and how the sentence names it
COLLIDES = (("10.112.4.0/24", "the VPN group family (10.112.4.0/24)"),          # a VPN group beside the VPN subnet
            ("10.8.3.0/25", "the VPN group devices (10.8.3.0/24)"),             # the most particular is said
            ("10.8.0.0/24", "the range of the VPN devices in no group (10.8.0.0/24)"),
            ("10.8.200.0/24", "the VPN subnet (10.8.0.0/16)"),
            ("10.77.3.0/24", "kiwi2's VPN group devices (10.77.3.0/24)"),
            ("10.77.9.0/24", "the linked network kiwi2 (10.77.0.0/16)"),
            ("10.94.6.0/24", "kiwi3's VPN group phones (10.94.6.0/24)"),       # a translated one: where it is seen here
            ("10.94.1.0/24", "the linked network kiwi3 (10.94.0.0/16)"),
            ("172.20.0.0/25", "the Docker subnet of papaya (172.20.0.0/24)"),
            ("172.17.3.0/24", "Docker's default bridge (172.17.0.0/16)"),
            ("10.88.4.0/24", "podman's default network (10.88.0.0/16)"))         # (a container run outside the stack)


class LanRangesTest(Base):
    def net(self, lan=None, more=None):
        """A master, a node at home with a Docker subnet of its own, a VPN group beside the VPN subnet, and two linked
        networks: kiwi2, and kiwi3 with this network's VPN subnet, seen here as 10.94.0.0/16."""
        groups = {"devices": {"subnet": "10.8.3.0/24", "reach": ["all"], "admin": True},
                  "family": {"subnet": "10.112.4.0/24", "reach": ["apps"]}}
        defaults = self.base_defaults(domain="home")
        if lan:
            defaults["lan"] = {"groups": lan}
        hosts = {"gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": {
                     "wg_host": "vpn.example.org", "wg_password": "w", "groups": groups}})},
                 "papaya": {"role": "node", "node": self.node_cloud(preset="cloud", docker_subnet="172.20.0.0/24"),
                            "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"}}}
        hosts.update(more or {})
        write(os.path.join(self.tmp, "federation.yaml"), yaml.safe_dump({
            "kiwi2": {"endpoint": "198.51.100.9", "public_key": KEYS[0], "mesh": "10.77.0.0/16", "domain": "kiwi2.lan",
                      "groups": {"devices": "10.77.3.0/24"}},
            "kiwi3": {"endpoint": "198.51.100.10", "public_key": KEYS[1], "mesh": "10.8.0.0/16", "domain": "three",
                      "groups": {"phones": "10.8.6.0/24"}, "seen_as": {"mesh": "10.94.0.0/16"}}}))
        return self.fleet({"defaults": defaults, "hosts": hosts})

    def test_every_range_the_network_uses_has_its_name(self):
        got = self.net().ranges_in_use()
        self.assertEqual([(w, str(n)) for w, n in got], [
            ("the VPN group devices", "10.8.3.0/24"), ("the VPN group family", "10.112.4.0/24"),
            ("the range of the VPN devices in no group", "10.8.0.0/24"),
            ("kiwi2's VPN group devices", "10.77.3.0/24"), ("kiwi3's VPN group phones", "10.94.6.0/24"),
            ("the VPN subnet", "10.8.0.0/16"), ("the linked network kiwi2", "10.77.0.0/16"),
            ("the linked network kiwi3", "10.94.0.0/16"),
            ("the Docker subnet of gate", "172.64.0.0/24"), ("the Docker subnet of papaya", "172.20.0.0/24"),
            ("Docker's default bridge", "172.17.0.0/16"), ("podman's default network", "10.88.0.0/16")])
        self.assertNotIn("192.168.1.0/24", [str(n) for _w, n in got])          # a site's LAN is none of them

    def test_two_masters_each_with_its_ranges(self):
        f = self.net(more={"sorbet": {"role": "master", "target": "debian", "master": self.master(**{
            "mesh_subnet": "10.9.0.0/16", "vpn-server": {"wg_host": "vpn2.example.org", "wg_password": "w",
                                                         "wg_subnet": "10.9.0.0/24"}})}})
        got = {w: str(n) for w, n in f.ranges_in_use()}
        self.assertEqual((got["gate's VPN subnet"], got["sorbet's VPN subnet"]), ("10.8.0.0/16", "10.9.0.0/16"))
        self.assertEqual((got["gate's range of the VPN devices in no group"], got["sorbet's range of the VPN devices in no group"]),
                         ("10.8.0.0/24", "10.9.0.0/24"))
        self.assertEqual(got["the Docker subnet of gate, sorbet"], "172.64.0.0/24")

    def test_lan_problems_names_what_it_collides_with(self):
        ranges = self.net().ranges_in_use()
        for subnet, what in COLLIDES:
            self.assertEqual(accessmod.lan_problems({"cam": {"subnet": subnet}}, "10.8.0.0/16", ["devices"], ranges),
                             ["lan.groups.cam: %s overlaps %s" % (subnet, what)], subnet)
        # a site's own LAN, and a subnet of it (a guest Wi-Fi): a LAN group
        self.assertEqual(accessmod.lan_problems({"home": {"subnet": "192.168.1.0/24"}, "guest": {"subnet": "192.168.40.0/24"}},
                                                "10.8.0.0/16", ["devices"], ranges), [])
        # without the list: the VPN subnet alone, as before
        self.assertEqual(accessmod.lan_problems({"cam": {"subnet": "10.8.9.0/24"}}, "10.8.0.0/16"),
                         ["lan.groups.cam: 10.8.9.0/24 overlaps the VPN subnet (10.8.0.0/16)"])
        self.assertEqual(accessmod.lan_problems({"cam": {"subnet": "172.17.3.0/24"}}, "10.8.0.0/16"), [])

    def test_access_refuses_a_lan_group_in_any_of_them(self):
        f = self.net()
        for subnet, what in COLLIDES:
            rc, out, err = tk.TestManage.run_cli(self, "access", f.path, "cam", "--new", "--lan", subnet)
            self.assertNotEqual(rc, 0, (subnet, out))
            self.assertIn("error: %s overlaps %s" % (subnet, what), err)
        self.assertFalse((config.Fleet.load(f.path).defaults.get("lan") or {}).get("groups"))      # nothing was written
        # the site's own LAN is what a LAN group is; a guest Wi-Fi beside it too
        for name, subnet in (("home", "192.168.1.0/24"), ("guest", "192.168.40.0/24")):
            rc, out, err = tk.TestManage.run_cli(self, "access", f.path, name, "--new", "--lan", subnet, "apps")
            self.assertEqual(rc, 0, err)
            self.assertIn("%s (%s, LAN group) may reach" % (name, subnet), out + err)
        # a LAN group's subnet changed into one of them: refused too
        rc, out, err = tk.TestManage.run_cli(self, "access", f.path, "guest", "--lan", "10.112.4.0/24", "apps")
        self.assertIn("error: 10.112.4.0/24 overlaps the VPN group family (10.112.4.0/24)", err)
        self.assertEqual(config.Fleet.load(f.path).defaults["lan"]["groups"]["guest"]["subnet"], "192.168.40.0/24")

    def test_one_that_was_there_before_is_said_and_the_network_goes_on(self):
        f = self.net(lan={"cam": {"subnet": "172.17.3.0/24", "reach": []}})
        self.assertEqual(f.errors, [])
        self.assertIn("lan.groups.cam: 172.17.3.0/24 overlaps Docker's default bridge (172.17.0.0/16)", f.warnings)
        rc, out, err = tk.TestManage.run_cli(self, "validate", f.path, "papaya")
        self.assertIn("overlaps Docker's default bridge", err)
        self.assertNotIn("error: lan.groups", err)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class LanRangesOnTheNodeTest(StoreBase):
    """The control node's way (POST /api/access, as Kiwi sends it; the page's New group the same): the access command
    for real on a network made by the page's first run."""
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        kiwi = link.KIWI.replace("['desktop']", "['desktop'], ['access']")
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", kiwi])
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.cookie = ""

    page = link.TestLinkApi.page
    call = link.TestLinkApi.call
    network = link.TestLinkApi.network

    def test_kiwi_and_the_page_get_the_same_refusal(self):
        self.network()                                  # (its LAN: 192.168.1.0/24, a node at 192.168.1.30)
        devices = next(w["range"] for w in self.c.access()["who"] if w["kind"] == "group" and w["name"] == "devices")
        st, out, _h = self.call("POST", "/api/access", {"new": "cam", "new_lan": devices})
        self.assertEqual(st, 400, out)
        self.assertEqual(out["error"], "cam: %s overlaps the VPN group devices (%s)" % (devices, devices))
        st, out, _h = self.call("POST", "/api/access", {"new": "dock", "new_lan": "172.17.0.0/24"})
        self.assertEqual((st, out["error"]), (400, "dock: 172.17.0.0/24 overlaps Docker's default bridge (172.17.0.0/16)"))
        self.assertNotIn("lan", yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))["defaults"])     # (as written)
        # the site's own LAN: a LAN group
        st, out, _h = self.call("POST", "/api/access", {"new": "home", "new_lan": "192.168.1.0/24", "new_as": "apps"})
        self.assertEqual((st, out), (200, {"saved": ["home"]}))
        self.assertEqual(yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))["defaults"]["lan"]["groups"]["home"],
                         {"subnet": "192.168.1.0/24", "reach": ["apps"]})


if __name__ == "__main__":
    unittest.main()
