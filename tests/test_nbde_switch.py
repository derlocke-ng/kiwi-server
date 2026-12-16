"""The switch for automated unlocking (rings.own; the owner, 16 Dec 2026: damson, unlocked by crumble's Tang server alone, had
none): a machine whose only Tang server serves no other machine is switched by that one."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import facts, rings, ui  # noqa: E402


def network(**machines):
    f = types.SimpleNamespace(hosts={}, desktops={})
    for name, u in machines.items():
        f.hosts[name] = types.SimpleNamespace(name=name, cfg={"unlock": u}, module_settings={"tang": {"stopped": []}})
    return f


class TestWhoseSwitch(unittest.TestCase):
    def test_the_only_tang_server_of_one_machine_is_its_switch(self):
        f = network(crumble={}, damson={"rings": ["away"], "ssh": True})
        self.assertEqual(rings.own(f, f.hosts["damson"]), "away")
        self.assertEqual(rings.own(f, f.hosts["crumble"]), "")
        self.assertEqual(rings.users(f, "away"), ["damson"])

    def test_one_that_others_need_is_not(self):
        for other in ({"rings": ["away"]}, {"rings": ["x"], "switch": "away"}, {"control": ["away"]}):
            f = network(crumble={}, damson={"rings": ["away"]}, lime=other)
            self.assertEqual(rings.own(f, f.hosts["damson"]), "", other)
            self.assertNotIn("damson", rings.users(f, "away"))
        f = network(damson={"rings": ["away"]})
        f.desktops = {"desk": {"unlock": {"health": ["away"]}}}
        self.assertEqual(rings.own(f, f.hosts["damson"]), "")

    def test_its_own_store_may_wait_with_it_and_a_named_switch_wins(self):
        f = network(damson={"rings": ["away"], "control": ["away"]})
        self.assertEqual(rings.own(f, f.hosts["damson"]), "away")
        f = network(damson={"rings": ["away", "home"], "switch": "mine"})
        self.assertEqual(rings.own(f, f.hosts["damson"]), "mine")
        for u in ({"rings": ["away", "home"]}, {"rings": ["away"], "opens": "by-a-person"}, {}):
            f = network(damson=u)
            self.assertEqual(rings.own(f, f.hosts["damson"]), "", u)

    def test_off_now(self):
        f = network(crumble={}, damson={"rings": ["away"]})
        servers = {"away": (f.hosts["crumble"], 7501)}
        self.assertFalse(rings.switched_off(f, f.hosts["damson"], servers))
        f.hosts["crumble"].module_settings["tang"]["stopped"] = ["away"]
        self.assertTrue(rings.switched_off(f, f.hosts["damson"], servers))
        self.assertFalse(rings.switched_off(f, f.hosts["crumble"], servers))
        self.assertFalse(rings.switched_off(f, f.hosts["damson"], {}))


class TestWhatIsShown(unittest.TestCase):
    def row(self, on):
        m = {"name": "damson", "way": "by itself", "auto": on, "window": 5, "switch": "away", "switch_on": on, "switch_server": "crumble",
             "can_window": False, "threshold": 1, "rings": [{"ring": "away", "server": "crumble", "path": "the LAN"}], "power_cut": "opens",
             "line": "Unlocked by crumble (automated unlocking on)", "attention": False}
        place = ui.nbde([m], ["ok", "After a restart, everything comes back by itself."])
        return next(r for p in place["parts"] if p.get("title") == "Each machine" for r in p["rows"])

    def test_the_switch_on_its_row_and_its_tang_server_once(self):
        r = self.row(True)
        self.assertEqual((r["switch"]["on"], r["switch"]["do"]), (True, "ring:off:away"))
        self.assertEqual(len(r["expand"]), 1)                                    # (not a second time as "its own")
        self.assertIn("running", str(r["expand"][0]))
        r = self.row(False)
        self.assertEqual((r["switch"]["on"], r["switch"]["do"]), (False, "ring:on:away"))
        self.assertIn("ring:window:away", str(r["buttons"]))                      # for five minutes
        self.assertIn("stopped", str(r["expand"][0]))

    def test_a_tang_server_switched_off_is_no_trouble(self):
        f = facts.parse("now=1800000000\napplied=2026-12-16T00:00:00Z with kiwi-server 2.370.0\nservice=km-tang-away switched-off\n"
                        "service=km-nginx active\n", local_now=1800000000)
        s = next(x for x in f["services"] if x["name"] == "km-tang-away")
        self.assertTrue(s["asleep"])
        ok, problems, notes = facts.assess(f)[:3]
        self.assertFalse([p for p in problems if "tang" in p["text"]])
        self.assertIn("its Tang server away is off: automated unlocking is off", notes)
        self.assertIn("/etc/kiwi/rings-stopped/", facts.PROBE if hasattr(facts, "PROBE") else open(facts.__file__, encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main()
