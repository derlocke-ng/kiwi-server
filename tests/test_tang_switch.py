"""One Tang server for every machine, and one switch for all of them (the owner, 20 Dec 2026)."""
import subprocess
import types
import unittest
from unittest import mock

from kiwiserver import rings, ui, unlock


def host(name, role="node", u=None, tang=None):
    mods = ["tang"] if tang else []
    return types.SimpleNamespace(name=name, role=role, modules=mods, cfg={"unlock": u or {}}, module_settings={"tang": tang} if tang else {},
                                 provider=lambda: "netcup" if role == "master" else "")


class TestOneSwitch(unittest.TestCase):
    def net(self, stopped=(), **more):
        hosts = [host("crumble", "master", tang={"rings": {"away": "7501"}, "stopped": list(stopped)}),
                 host("damson", u={"rings": ["away"]}), host("kumquat", u={"rings": ["away"]}),
                 host("nashi", u={"rings": ["away"], "opens": "by-a-person"})] + [host(n, u=u) for n, u in more.items()]
        fleet = types.SimpleNamespace(hosts={h.name: h for h in hosts})
        return fleet, {"away": (fleet.hosts["crumble"], 7501)}

    def test_it_is_off_for_all_that_need_it(self):
        fleet, servers = self.net()
        self.assertEqual(rings.bound(fleet, "away"), ["damson", "kumquat"])             # nashi waits for a person by itself
        self.assertFalse(rings.switched_off(fleet, fleet.hosts["damson"], servers))
        fleet, servers = self.net(["away"], mango={"rings": ["away", "home"], "threshold": 1}, quince={"rings": ["away", "home"], "threshold": 2})
        servers["home"] = (host("lychee", tang={"rings": {"home": "7500"}}), 7500)
        self.assertEqual([n for n in sorted(fleet.hosts) if rings.switched_off(fleet, fleet.hosts[n], servers)], ["damson", "kumquat", "nashi", "quince"])

    def test_a_machine_in_memory_starts_with_it_stopped(self):
        fleet, _servers = self.net(["away"])
        said = "\n".join(rings.role_lines(fleet.hosts["crumble"]))
        self.assertEqual(subprocess.run(["bash", "-n"], input=said, text=True).returncode, 0)
        self.assertIn("touch /etc/kiwi/rings-stopped/away", said)
        self.assertIn("/etc/systemd/system/km-tang-away.service.d/kiwi-switch.conf", said)
        self.assertEqual(rings.role_lines(self.net()[0].hosts["crumble"]), [])
        self.assertEqual(rings.role_lines(fleet.hosts["damson"]), [])

    def rows(self, on):
        away = {"ring": "away", "server": "crumble", "path": "the master's Tang port forward", "on": on}
        out = [dict(name=n, way="by itself", rings=[dict(away)], threshold=1, needs=[], power_cut="opens" if on else "you", auto=on)
               for n in ("damson", "kumquat")]
        out.append(dict(name="crumble", way="in RAM", rings=[], needs=[], power_cut="empty",
                        serves=[dict(ring="away", on=on, unlocks=["damson", "kumquat"], alone=["damson", "kumquat"], rented=True)]))
        for r in out:
            r["line"] = unlock.line(r)
        return out

    def test_the_page_has_it_first_with_the_machines_it_unlocks(self):
        place = ui.nbde(self.rows(True), ("ok", ""))
        self.assertEqual([(p["kind"], p.get("title")) for p in place["parts"][:4]], [("group", ""), ("group", "Each machine"), ("note", None), ("group", "")])
        self.assertEqual(place["parts"][2]["text"], "Nothing to unlock: crumble (runs in RAM)")
        servers = place["parts"][3]["rows"][0]
        self.assertEqual((servers["title"], servers["sub"]), ("Tang servers", "crumble"))
        row = servers["expand"][0]
        self.assertEqual((row["title"], row["sub"], row["switch"]["on"], row["switch"]["do"]), ("crumble", "Unlocks damson and kumquat. Its provider could too", True, "ring:off:away"))
        self.assertEqual(row["switch"]["ask"][:2], ["Turn off the Tang server on crumble?",
                                                    "Damson and kumquat then wait for a person after a restart. The machines go on running."])
        self.assertIn("its provider too needs no password", row["info"])
        self.assertEqual([(r["title"], r["pills"], r["expand"][0]["switch"]["do"]) for r in place["parts"][1]["rows"]],
                         [(n, [("Tang", "acc")], "run:nbde-off:" + n) for n in ("damson", "kumquat")])

    def test_off_it_says_who_waits_and_why(self):
        place = ui.nbde(self.rows(False), ("warn", ""))
        self.assertEqual(place["parts"][3]["rows"][0]["sub"], "crumble, off")
        row = place["parts"][3]["rows"][0]["expand"][0]
        self.assertEqual((row["sub"], row["switch"]["do"]), ("Off: damson and kumquat wait for a person", "ring:on:away"))
        self.assertNotIn("ask", row["switch"])                                           # turning it on asks nothing
        damson = next(r for r in place["parts"][1]["rows"] if r["title"] == "damson")
        self.assertEqual((damson["pills"], damson["sub"]), ([("Tang, on demand", "warn")], "The Tang server on crumble is stopped"))
        self.assertFalse(damson["expand"][0].get("switch"))                              # the one in the list of them is the switch


class TestTheControlNode(unittest.TestCase):
    """It sends waiting machines of its LAN their LUKS password by itself; the page called them "Manual" and nobody knew (20 Dec 2026)."""

    def rows(self, on):
        out = [dict(name="damson", way="by a person", rings=[], needs=[], power_cut="you", auto=False, sends={"on": on, "unlocks": ["kumquat", "nashi"]})]
        out += [dict(name=n, way="by a person", rings=[], needs=[], auto=False, refill="damson", by_control=on,
                     **({"power_cut": "waits", "first": ["damson"]} if on else {"power_cut": "you"})) for n in ("kumquat", "nashi")]
        for r in out:
            r["line"] = unlock.line(r)
        return out

    def test_it_is_there_with_its_switch(self):
        place = ui.nbde(self.rows(True), unlock.summary(self.rows(True)))
        row = place["parts"][2]["rows"][0]["expand"][0]
        self.assertEqual((row["title"], row["tag"], row["sub"], row["switch"]["do"]), ("damson", "control node", "Unlocks kumquat and nashi", "control-unlock:off"))
        self.assertIn("on the same LAN only", row["info"])
        kumquat = place["parts"][1]["rows"][1]
        self.assertEqual((kumquat["pills"], kumquat["sub"]), ([("Boot SSH", "acc")], "damson sends the LUKS password at boot"))
        self.assertIn("damson waits for its LUKS password; then kumquat and nashi unlock automatically", unlock.summary(self.rows(True))[1])

    def test_off_they_wait(self):
        place = ui.nbde(self.rows(False), ("warn", ""))
        row = place["parts"][2]["rows"][0]["expand"][0]
        self.assertEqual((row["sub"], row["switch"]["do"]), ("Off: kumquat and nashi wait for a person", "control-unlock:on"))
        kumquat = place["parts"][1]["rows"][1]
        self.assertEqual((kumquat["pills"], kumquat["sub"]), ([("Boot SSH, on demand", "warn")], "Unlock disk sends the LUKS password"))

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
            # the control node's own LAN is not known (DHCP): counted on as before, but for the VPN, which no boot system has
            free = at("damson", [])
            self.assertTrue(unlock.reached_at_boot(at("x", ["192.168.2.70"]), free))
            self.assertFalse(unlock.reached_at_boot(at("x", ["10.10.0.8"], vpn="10.10.0.8"), free))

    def test_a_tang_server_turned_off_holds_for_it_too(self):
        from kiwiserver import watchdog
        crumble = host("crumble", "master")
        crumble.role_settings_raw = {"modules": ["tang"], "tang": {"rings": {"away": "7501"}, "stopped": ["away"]}}
        damson, mango = host("damson", u={"rings": ["away"]}), host("mango", u={"rings": ["away", "home"], "threshold": 1})
        fleet = types.SimpleNamespace(hosts={h.name: h for h in (crumble, damson, mango)})
        damson.fleet = mango.fleet = fleet
        self.assertTrue(watchdog._waits_for_a_person(damson))
        self.assertFalse(watchdog._waits_for_a_person(mango))                            # another one still unlocks it
        crumble.role_settings_raw["tang"]["stopped"] = []
        self.assertFalse(watchdog._waits_for_a_person(damson))


if __name__ == "__main__":
    unittest.main()
