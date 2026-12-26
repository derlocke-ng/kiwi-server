"""The network's areas (lib/kiwiserver/areas.py): one list for the control page's menu and the
app's sidebar, and the app has a page for each of them."""
import ast
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import areas, machtable  # noqa: E402


class AreasTest(unittest.TestCase):
    def test_sixteen_areas_each_with_its_drawing(self):
        keys = areas.keys()
        self.assertEqual([k for k, *_ in keys][:3], ["home", "machines", "services"])
        self.assertEqual(len(keys), 16)                     # (Compliance since 12 Dec 2026)
        self.assertEqual(len({k for k, *_ in keys}), 16)
        for key, words, picture, group in keys:
            self.assertTrue(words and words[0].isupper(), key)
            self.assertIn(picture, areas.ICONS, key)
            self.assertIn(group, ("", "Network", "Recovery", "Administration"), key)

    def test_the_names_and_groups_of_the_review_and_the_addresses_as_they_were(self):
        """The outside review of 20 Dec 2026, Proposed navigation: a noun per place, Disk unlock for NBDE, Overview for
        Home, Network settings for Defaults, Activity with the audit log inside; "Keep the existing route IDs and deep
        links": every address is the one it was."""
        by_group = {}
        for address, words, _picture, group in areas.NAV:
            by_group.setdefault(group, []).append((address, words))
        self.assertEqual(by_group, {
            "": [("/", "Overview"), ("/machines", "Machines"), ("/services", "Services"), ("/activity", "Activity")],
            "Network": [("/devices", "Devices"), ("/accounts", "Accounts"), ("/access", "Access rules"),
                        ("/federation", "Linked networks")],
            "Recovery": [("/backups", "Backups"), ("/recovery", "Recovery plan"), ("/unlock", "Disk unlock")],
            "Administration": [("/controllers", "Controllers"), ("/settings", "Network settings"),
                               ("/modules", "Module sources"), ("/compliance", "Compliance"), ("/help", "Help")]})
        self.assertEqual(list(by_group), ["", "Network", "Recovery", "Administration"])     # (each group in one run)
        self.assertEqual(areas.section("base:NBDE"), "base:Disk unlock")
        self.assertEqual(areas.section("base:Machine gone"), "base:Runbook")
        self.assertEqual(areas.section("base:LAN"), "base:LAN")

    def test_the_app_has_a_page_for_every_area(self):
        """The app's own tables of areas (which class fills which, which are drawn from the look)
        name every area but Home, Machines and Settings, which have pages of their own; nothing
        twice, nothing the list does not have."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            tree = ast.parse(fh.read())
        found = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                names = [t.id for t in node.targets if isinstance(t, ast.Name)] + [
                    e.id for t in node.targets if isinstance(t, ast.Tuple) for e in t.elts]
                if "AREA_CLASSES" in names:
                    found["classes"] = [k.value for k in node.value.keys]
                if "AREA_DRAWN" in names:
                    drawn, still = node.value.elts
                    found["drawn"] = [e.value for e in drawn.elts] + [e.value for e in still.elts]
        mine = found["classes"] + found["drawn"] + ["home", "machines", "settings"]
        self.assertEqual(sorted(mine), sorted(k for k, *_ in areas.keys()))

    def test_the_plus_and_a_machines_menu_are_one_list_for_page_and_app(self):
        """The + in the corner and a machine's ⋮ (the owner, 8 Dec 2026): one list each, read by the page and the app;
        every entry a name with one line, each with its drawing in the + menu."""
        # (docs/design/look.md, 12 Dec 2026: the + asks what it is first, so its entries are the kinds themselves)
        self.assertEqual([k for k, *_ in areas.ADD], ["phone", "pc", "node", "board", "master", "router", "app", "account",
                                                      "link", "controller"])
        self.assertEqual(sorted(set(areas.ADD_SECTION.values())), [1, 2])     # (the rest: the third section)
        for key, name, line, picture in areas.ADD:
            self.assertTrue(name[0].isupper() and line and not line.endswith("."), key)
            self.assertIn(picture, areas.ICONS, key)
        self.assertEqual([k for k, *_ in areas.MACHINE_MENU], ["reboot", "reboot-self", "poweroff", "vps-restart", "apply", "update", "mtu", "vps-server", "luks", "luks-new", "in-use", "standby", "netboot", "rebuild",
                                                           "remove"])
        self.assertEqual(areas.MACHINE_MENU[-1][:2], ("remove", "Remove…"))        # (what destroys: last, a section of its own)
        self.assertIn("plus", areas.ICONS)
        self.assertEqual([areas.controller_words(n, k) for n, k in (("control", None), ("recovery", None), ("ben", "phone"),
                                                                    ("ann", "computer"), ("old", None))],
                         ["Network password", "Recovery key (paper)", "Kiwi app",
                          "Kiwi Server", "Kiwi Server or the Kiwi app"])
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            gui = fh.read()
        for word in ("areasmod.ADD", "areasmod.MACHINE_MENU", "areasmod.ADD_APP"):
            self.assertIn(word, gui)
        self.assertNotIn("from the command line", gui)      # a button or a dialog does it (codes, not commands)

    def test_a_machine_in_words(self):
        self.assertEqual(machtable.kind("node"), "Node")
        self.assertEqual(machtable.kind("master", "sorbet"), "Standby master of sorbet")
        self.assertEqual(machtable.kind("something-new"), "something-new")


if __name__ == "__main__":
    unittest.main()
