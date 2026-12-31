"""A Tang server's own switch, At boot, Pause automatic unlock, and when the control node sends a waiting machine its LUKS
password by itself (docs/design/unlock.md; the owner, 20 Dec and 25 Dec 2026)."""
import os
import shutil
import tempfile
import time
import types
import unittest
from unittest import mock

from kiwiserver import cli, rings, unlock, watchdog


def host(name, role="node", u=None, tang=None, target="debian"):
    mods = ["tang"] if tang else []
    unlock_cfg = dict({"rings": [], "threshold": 1, "ssh": True}, **(u or {}))
    h = types.SimpleNamespace(name=name, role=role, modules=mods, cfg={"unlock": unlock_cfg, "debian": {"encrypt": True}},
                              module_settings={"tang": tang} if tang else {}, target=target, hostname=name,
                              role_settings_raw={"modules": mods, "tang": tang} if tang else {},
                              provider=lambda: "netcup" if role == "master" else "")
    return h


class TestOneSwitch(unittest.TestCase):
    def net(self, stopped=(), **more):
        hosts = [host("crumble", "master", tang={"rings": {"away": "7501"}, "stopped": list(stopped)}),
                 host("damson", u={"rings": ["away"]}), host("kumquat", u={"rings": ["away"]}),
                 host("nashi", u={"rings": ["away"], "at_boot": "on-demand"})] + [host(n, u=u) for n, u in more.items()]
        fleet = types.SimpleNamespace(hosts={h.name: h for h in hosts}, defaults={})
        for h in hosts:
            h.fleet = fleet
        return fleet, {"away": (fleet.hosts["crumble"], 7501)}

    def test_bound_whatever_at_boot_says(self):
        fleet, servers = self.net()
        self.assertEqual(rings.bound(fleet, "away"), ["damson", "kumquat", "nashi"])     # On demand is bound too: its key is silent
        self.assertFalse(rings.switched_off(fleet, fleet.hosts["damson"], servers))

    def test_off_holds_for_all_it_alone_unlocks(self):
        fleet, servers = self.net(["away"], mango={"rings": ["away", "home"], "threshold": 1},
                                  quince={"rings": ["away", "home"], "threshold": 2})
        servers["home"] = (host("lychee", tang={"rings": {"home": "7500"}}), 7500)
        self.assertEqual([n for n in sorted(fleet.hosts) if rings.switched_off(fleet, fleet.hosts[n], servers)],
                         ["damson", "kumquat", "nashi", "quince"])
        self.assertTrue(rings.held_off(fleet.hosts["damson"]))
        self.assertFalse(rings.held_off(fleet.hosts["mango"]))                         # another one still unlocks it
        self.assertTrue(watchdog._waits_for_a_person(fleet.hosts["damson"]))

    def test_the_switch_tells_the_tang_server_and_stops_nothing(self):
        d = tempfile.mkdtemp(prefix="tang-switch-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "fleet.yaml")
        with open(path, "w") as fh:
            fh.write("hosts:\n  crumble:\n    role: master\n    master:\n      tang:\n        rings:\n          away: '7501'\n")
        fleet, servers = self.net()
        fleet.path = path
        told = []
        with mock.patch("kiwiserver.config.Fleet.load", return_value=fleet), \
                mock.patch("kiwiserver.tangkeys.settle", lambda f, s, only=None, had=None: told.append(only) or {}):
            self.assertEqual(rings.switch(fleet, fleet.hosts["crumble"], "away", "off", servers), "")
        self.assertIn("away", open(path).read().split("stopped:")[1])
        self.assertEqual(told, [["away"]])
        self.assertEqual(rings.stopped(fleet.hosts["crumble"]), ["away"])


class TestAtBoot(unittest.TestCase):
    def test_who_waits_for_a_person(self):
        fleet = types.SimpleNamespace(hosts={}, defaults={})
        a, p, o = (host(n, u={"rings": ["home"], "at_boot": v}) for n, v in (("a", "automatic"), ("p", "planned"), ("o", "on-demand")))
        for h in (a, p, o):
            h.fleet = fleet
        self.assertEqual([unlock.waits_for_a_person(h) for h in (a, p, o)], [False, True, True])
        fleet.defaults = {"unlock": {"paused": True}}                          # Pause automatic unlock
        self.assertEqual([unlock.waits_for_a_person(h) for h in (a, p, o)], [True, True, True])
        self.assertEqual(a.cfg["unlock"]["at_boot"], "automatic")             # its setting stays


class TestTheControlNodeSendsThePassword(unittest.TestCase):
    """Automatic: Tang first; where they are silent, the control node sends the LUKS password over Boot SSH, with limits
    (docs/design/unlock.md, "Automatic without Tang")."""

    def machine(self, **u):
        h = host("quince", u=dict({"rings": ["home"]}, **u))
        h.fleet = types.SimpleNamespace(hosts={}, defaults={}, resolve_path=lambda rel: "/nowhere/" + rel)
        return h

    def refused(self, h, state=None, waited=120):
        now = time.time()
        state = state if state is not None else {}
        state.setdefault("waiting_since", {"quince": now - waited})
        with mock.patch.object(unlock, "takes_password", lambda x: bool(x.cfg["unlock"].get("ssh"))), \
                mock.patch.object(unlock, "on_control_lan", lambda x, c: getattr(x, "lan", True)):
            return cli.fallback_refused(h, state, now)

    def test_with_tang_servers_only_on_the_control_nodes_lan(self):
        """The outside review of 25 Dec 2026 (5.3): a master at a hosting provider with a forwarded Tang server was sent its
        LUKS password over the Internet when that Tang server did not open it, and the page said it was not sent."""
        h = self.machine()
        h.lan = False
        self.assertIn("not on the control node's LAN", self.refused(h))
        h = self.machine(via={"home": "http://127.0.0.1:7500"})
        self.assertIn("through a tunnel", self.refused(h))

    def test_the_lan_is_an_address_at_home_never_a_public_or_vpn_one(self):
        def at(name, addresses, net=None, vpn=None):
            h = host(name)
            h.hostname, h.cfg["network"], h.vpn_ip, h.known = name + ".internal", net or {"dhcp": True}, vpn, addresses
            return h
        damson = at("damson", [], {"dhcp": False, "address": "192.168.2.71/24"})
        ways = lambda h, tunnels=True, **kw: [(a, 2222, None) for a in h.known]     # noqa: E731
        with mock.patch.object(unlock, "ways_in", ways):
            for known, vpn, there in ((["192.168.2.70"], None, True), (["1.2.3.4"], None, False), (["server.example.org"], None, False),
                                      (["10.10.0.8"], "10.10.0.8", False), (["192.168.5.9"], None, False)):
                self.assertEqual(unlock.on_control_lan(at("x", known, vpn=vpn), damson), there, known)
            self.assertTrue(unlock.on_control_lan(at("x", ["192.168.5.9"]), None))       # its LAN not known: at home
            self.assertFalse(unlock.on_control_lan(at("x", ["1.2.3.4"]), None))
            # without Tang servers (a first network's master): sent over the Internet, and its row says so
            m = at("papaya", ["1.2.3.4"])
            with mock.patch.object(unlock, "control_sends", lambda x, c: True):
                self.assertTrue(unlock.over_the_internet(m, damson))
                self.assertFalse(unlock.over_the_internet(at("x", ["192.168.2.70"]), damson))
        row = {"way": "LUKS", "rings": [], "by_control": True, "internet": True, "refill": "damson", "at_boot": "automatic",
               "acts": "automatic"}
        self.assertEqual(unlock.by(row)[1], "via damson, over the Internet")
        self.assertLessEqual(len(unlock.by(dict(row, refill="a-long-machine-name"))[1]), 50)


    def test_on_demand_with_self_unlock_for_updates_says_both(self):
        """The outside review of 25 Dec 2026 (4.3): its TPM opens it for an update's restart, although On demand reads as
        "waits for Unlock disk". The owner, 25 Dec 2026: Self-unlock wins for an update's restart; every other one waits. Its
        line says both, once each, in 50 characters (the machines' names go first where they do not fit)."""
        row = {"way": "LUKS", "rings": [{"server": "lime"}], "threshold": 1, "acts": "on-demand",
               "at_boot": "on-demand", "self_unlock": {"updates": True}}
        self.assertEqual(unlock.by(row)[1], "On demand, updates by TPM · via lime")
        row["rings"] = [{"server": "lychee"}, {"server": "lime"}]
        self.assertEqual(unlock.by(row)[1], "On demand, updates by TPM · via lychee or lime")
        self.assertEqual(unlock.by(dict(row, self_unlock={"updates": False}))[1], "On demand · via lychee or lime")

    def test_automatic_after_a_minute(self):
        self.assertEqual(self.refused(self.machine()), "")
        self.assertTrue(self.refused(self.machine(), waited=10).endswith(cli.FIRST_MINUTE))

    def test_not_where_it_was_set_so(self):
        self.assertIn("At boot", self.refused(self.machine(at_boot="on-demand")))
        self.assertIn("At boot", self.refused(self.machine(at_boot="planned")))
        self.assertIn("more than one", self.refused(self.machine(rings=["home", "infra"], threshold=2)))
        self.assertIn("leash", self.refused(self.machine(leash=30)))
        self.assertIn("no Boot SSH", self.refused(self.machine(ssh=False)))

    def test_within_its_minutes_after_unlock_disk(self):
        state = {"unlock_windows": {"quince": time.time() + 120}}
        self.assertEqual(self.refused(self.machine(at_boot="on-demand"), state), "")
        state = {"unlock_windows": {"quince": time.time() - 1}}
        self.assertIn("At boot", self.refused(self.machine(at_boot="on-demand"), state))

    def test_a_switched_off_tang_server_holds_for_it_too(self):
        h = self.machine()
        with mock.patch.object(rings, "held_off", lambda x: True):
            self.assertIn("switched its Tang server off", self.refused(h))

    def test_only_where_it_can_reach_the_machine_at_boot(self):
        """nashi, behind another router, was counted on: the page said "Unlocked by damson", its maintenance window would have
        restarted it, and nobody would have opened it (tried on kiwi2, 20 Dec 2026)."""
        def at(name, addresses, net=None, vpn=None):
            h = host(name)
            h.hostname, h.cfg["network"], h.vpn_ip, h.known = name + ".internal", net or {"dhcp": True}, vpn, addresses
            return h
        damson = at("damson", [], {"dhcp": False, "address": "192.168.2.71/24"})
        ways = lambda h, tunnels=True, **kw: [(a, 2222, None) for a in h.known]     # noqa: E731
        with mock.patch.object(unlock, "ways_in", ways):
            for known, vpn, there in ((["192.168.2.70"], None, True), (["x.internal", "10.10.0.8"], "10.10.0.8", False),
                                      (["x.internal", "10.79.0.30"], None, False), (["x.internal", "1.2.3.4"], None, True),
                                      (["server.example.org"], None, True), ([], None, False)):
                self.assertEqual(unlock.reached_at_boot(at("x", known, vpn=vpn), damson), there, known)


class TestTheWatchdog(unittest.TestCase):
    def test_the_first_minute_is_quiet(self):
        fleet = types.SimpleNamespace(hosts={"quince": host("quince", u={"rings": ["home"]})}, defaults={})
        fleet.hosts["quince"].fleet = fleet

        def later(name):
            raise watchdog.Later("quince: " + cli.FIRST_MINUTE)
        state = {}
        events = watchdog.step(fleet, {"quince": "node"}, {"quince": True}, state, 1000.0, None, locked={"quince": True}, unlock=later)
        self.assertEqual([e for e in events if e.get("host") == "quince" and e["kind"] in ("locked", "unlocked")], [])
        self.assertEqual(state["waiting_since"], {"quince": 1000.0})
        watchdog.step(fleet, {"quince": "node"}, {"quince": True}, state, 1060.0, None, locked={}, unlock=later)
        self.assertEqual(state["waiting_since"], {})                           # it went on


class TestUnlockOrder(unittest.TestCase):
    def test_the_machine_with_the_tang_server_first(self):
        hs = [host("quince", u={"rings": ["home"]}), host("lychee", tang={"rings": {"home": "7500"}}, u={"rings": ["infra"]}),
              host("lime", tang={"rings": {"infra": "7501"}})]
        fleet = types.SimpleNamespace(hosts={h.name: h for h in hs})
        self.assertEqual(cli.unlock_order(fleet, ["quince", "lychee", "lime"]), ["lime", "lychee", "quince"])
        self.assertEqual(cli.unlock_order(fleet, ["quince"]), ["quince"])


if __name__ == "__main__":
    unittest.main()
