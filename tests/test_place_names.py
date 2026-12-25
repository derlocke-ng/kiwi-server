"""The names of the places (the owner, 22 Dec 2026, on the outside review of 20 Dec: "still the name like NBDE … it's
disk unlock"). Disk unlock is the place, Network unlock (NBDE) the automatic method; Overview for Home, Network
settings for Defaults, Activity with the audit log inside, Recovery plan; a settings label is the word itself, never
"…its port". One thing has one name on the control page, in Kiwi Server, in the command line's texts and in the docs.

What came by an old word still arrives: Find answers "nbde", "defaults", "home" and "hostname" (the review counted no
hit for "disk unlock" and none for "hostname" with no machine in sight), a settings section opens by the address it
had, and every route, fleet key and command stays (docs/words.md lists the ones that carry an old word)."""
import glob
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(HERE, "drills"), HERE]
os.environ.setdefault("KIWI_SERVER_HOME", ROOT)

import test_ui  # noqa: E402
from kiwiserver import areas, form, recovery, ui  # noqa: E402

# a name a place, a setting or a state had, as a person read it: in no place, template or page of the docs any more.
# (`defaults`, `unlock.leash` and the like are the fleet file's keys and stay; the audit log is still the record)
# (NBDE stays where it is the technology's name in brackets: "Network unlock (NBDE)", "(network unlock, NBDE)")
OLD = (r"\bNBDE settings\b", r"(?<!\()\bNBDE\b(?!\))", r"\bDefaults\b", r"\b[Aa]utomated unlocking\b",
       r"\bauto-unlock", r"\bMachine gone\b", r"\bSwitch Tang server\b", r"\bswitch Tang server\b", r"\bOwn Tang\b",
       r"\b[Rr]emote unlock\b", r"\bInitramfs SSH\b", r"\bLeash \(", r"\bStore Tang servers\b",
       r"\bUnlock window \(minutes\)", r"\bNetwork-Bound Disk Encryption\b", r"\bMove (?:an )?app of\b", r"\bMake them\b",
       r"\bBuild all media\b", r"\bDay to day\b")
# the area that was Home: the word alone, as a place (not a "Home network" of a router's menu)
HOME = r"(?<![\w/-])Home(?!\s+[Nn]etwork)(?![\w-])"


def texts(x, out):
    """Every text of a place: its titles, labels, lines and info, wherever they are nested."""
    if isinstance(x, dict):
        for key, v in x.items():
            if key in ("title", "label", "sub", "line", "desc", "text", "info", "help", "hint", "tip", "heading", "words", "value", "ask"):
                texts(v, out) if isinstance(v, (dict, list, tuple)) else out.append(str(v)) if isinstance(v, str) else None
            else:
                texts(v, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            out.append(v) if isinstance(v, str) else texts(v, out)


class TheNames(unittest.TestCase):
    def test_no_place_says_an_old_name(self):
        said = []
        for place, _sides in test_ui.places():
            texts(place, said)
        said += [t for e in areas.MACHINE_MENU + areas.ADD for t in e[1:3]] + [words for _a, words, _p, _g in areas.NAV]
        self.assertGreater(len(said), 2000)
        bad = sorted({"%s: %s" % (o, t[:90]) for t in said for o in OLD + (HOME,) if re.search(o, t)})
        self.assertEqual(bad, [])

    def test_no_settings_label_leans_on_the_row_above(self):
        """The review: "Replace unclear pronouns, ellipses": "…port", "…its password", "…only from", "…threshold". Find
        lists a setting by its label alone."""
        labels = [(title, f["label"]) for title, fields in form.BASE_GROUPS for f in fields]
        self.assertEqual([x for x in labels if x[1].startswith(("…", "...")) or re.search(r"\b(its|it|that|them)\b", x[1])], [])
        # two of one name in a section only under a heading of their own (Disk unlock: the secret store's)
        for title, fields in form.BASE_GROUPS:
            seen = [(f.get("group", ""), f["label"]) for f in fields]
            self.assertEqual(len(seen), len(set(seen)), title)

    def test_disk_unlock_in_the_reviews_words(self):
        fields = {".".join(f["path"]): f for title, fs in form.BASE_GROUPS for f in fs}
        titles = [title for title, _fs in form.BASE_GROUPS]
        self.assertIn("Disk unlock", titles)
        self.assertNotIn("NBDE", titles)
        want = {"unlock.opens": "At boot", "unlock.rings": "Tang servers", "unlock.threshold": "Required responses",
                "unlock.via": "Tang URLs", "unlock.switch": "Dedicated Tang server", "unlock.window": "Unlock window (min)",
                "unlock.ssh": "Boot SSH", "unlock.ssh_from": "Allowed networks", "unlock.leash": "Reboot on Tang loss (min)",
                "unlock.control": "Tang servers", "unlock.control_threshold": "Required responses",
                "recovery.unlock": "Control node unlock"}
        self.assertEqual({k: fields[k]["label"] for k in want}, want)
        self.assertEqual((fields["unlock.control"]["group"], fields["unlock.control_threshold"]["group"]), ("Secret store",) * 2)
        # the fleet file's values stay, a person reads Automatic and Manual; the industry term stays LUKS password
        self.assertEqual((fields["unlock.opens"]["options"], fields["unlock.opens"]["labels"]),
                         (["by-itself", "by-a-person"], {"by-itself": "Automatic", "by-a-person": "Manual"}))
        self.assertEqual(fields["debian.passphrase"]["label"], "LUKS password")
        menu = {k: name for k, name, _line, _s in areas.MACHINE_MENU}
        self.assertEqual((menu["luks"], menu["luks-new"]), ("Show LUKS password…", "New LUKS password…"))
        self.assertFalse([t for e in areas.MACHINE_MENU for t in e[1:3] if "passphrase" in t.lower()])

    def test_a_machines_disk_unlock_section(self):
        place = test_ui.made_up_settings("quince")
        pages = next(p for p in place["parts"] if p["kind"] == "pages")
        section = next(it for it in pages["items"] if it.get("key") == "base:Disk unlock")
        self.assertEqual([p["title"] for p in section["parts"]], ["Disk unlock", "Secret store"])
        at_boot = next(r for r in section["parts"][0]["rows"] if r["title"] == "At boot")["field"]
        self.assertEqual([(o["value"], o["label"]) for o in at_boot["options"]],
                         [("", "Every machine: Automatic"), ("by-itself", "Automatic"), ("by-a-person", "Manual")])
        self.assertEqual([r["title"] for r in section["parts"][1]["rows"]], ["Tang servers", "Required responses"])
        self.assertNotIn("base:Secret store", [it.get("key") for it in pages["items"]])       # (no section of its own)
        every = test_ui.made_up_settings(None)
        keys = [it.get("key") for it in next(p for p in every["parts"] if p["kind"] == "pages")["items"]]
        self.assertIn("base:Runbook", keys)
        self.assertEqual(every["title"], "Network settings")

    def test_the_network_unlock_place(self):
        place = ui.nbde(*test_ui.made_up_nbde())
        self.assertEqual((place["key"], place["title"]), ("unlock", "Disk unlock"))
        self.assertIn("Tang servers and control node", [r["title"] for p in place["parts"] for r in p.get("rows") or []])
        self.assertEqual(ui.recovery(test_ui.made_up_recovery(True))["title"], "Recovery plan")
        net = test_ui.made_up_net()
        self.assertEqual(ui.home(net)["title"], "Overview")
        log = ui.audit_log(test_ui.made_up_log())
        self.assertEqual((log["key"], log["title"], log["sub"]), ("activity", "Activity", "Audit log"))
        self.assertEqual(ui.audit_log(test_ui.made_up_log(), host="quince")["title"], "Audit log of quince")   # (a machine's tab)

    def test_the_recovery_plans_buttons_lead_to_the_section(self):
        self.assertEqual((recovery.UNLOCK_SETTINGS, recovery._settings("quince", recovery.UNLOCK_SECTION)),
                         ("Disk unlock settings", "/hosts/quince?tab=settings&section=base:Disk+unlock"))
        src = open(recovery.__file__).read()
        self.assertNotIn("base:NBDE", src)
        self.assertNotIn("When+a+machine+is+gone", src)        # (a link to a section that was renamed twice: it opened Machine)
        titles = ["base:" + t for t, _fs in form.BASE_GROUPS]
        for section in re.findall(r"section=(base:[A-Za-z+]+)", src) + [recovery.UNLOCK_SECTION, "base:Machine"]:
            self.assertIn(section.replace("+", " "), titles, section)
        for old, new in areas.SECTION_ALIASES.items():
            self.assertNotIn(old, titles)
            self.assertIn(new, titles)


class Find(unittest.TestCase):
    """Find (Ctrl+K), the same code for the control page and Kiwi Server (ui.find)."""

    def setUp(self):
        self.net = test_ui.made_up_net()
        self.index = ui.find_index(self.net, ui.settings_index(form.BASE_GROUPS, {}, self.net))

    def first(self, text, index=None):
        found = ui.find(index or self.index, text)
        return found[0][:2] if found else None

    def test_the_old_words_find_their_place(self):
        for typed, want in (("nbde", "Disk unlock"), ("NBDE", "Disk unlock"), ("disk unlock", "Disk unlock"), ("tang", "Disk unlock"),
                            ("clevis", "Disk unlock"), ("luks", "Disk unlock"), ("network unlock", "Disk unlock"),
                            ("defaults", "Network settings"), ("network settings", "Network settings"),
                            ("home", "Overview"), ("overview", "Overview"), ("audit log", "Activity"), ("activity", "Activity"),
                            ("recovery", "Recovery plan"), ("federation", "Linked networks")):
            self.assertEqual(self.first(typed), ("area", want), typed)
        # ("nbd" while it is typed; "disk unlock" in any spelling)
        self.assertEqual(self.first("nbd"), ("area", "Disk unlock"))
        self.assertEqual(self.first("Disk-Unlock"), ("area", "Disk unlock"))
        self.assertEqual(self.first("diskunlock"), ("area", "Disk unlock"))

    def test_a_setting_by_the_name_it_had(self):
        here = ui.find_index(self.net, ui.settings_index(form.BASE_GROUPS, {}, self.net, "quince"))
        for typed, want in (("threshold", "Required responses"), ("leash", "Reboot on Tang loss (min)"),
                            ("initramfs ssh", "Boot SSH"), ("automated unlocking", "At boot"),
                            ("switch tang server", "Dedicated Tang server"), ("clevis binding", "Tang servers"),
                            ("remote unlock", "Control node unlock"), ("mail server", "SMTP server")):
            found = [f[1] for f in ui.find(here, typed) if f[0] == "setting"]
            self.assertIn(want, found[:2], typed)
        # what stands under Disk unlock is found by "nbde" too, after the place itself
        found = ui.find(here, "nbde")
        self.assertEqual(found[0][:2], ("area", "Disk unlock"))
        self.assertIn(("setting", "At boot", "Disk unlock, of quince"), [f[:3] for f in found])
        self.assertIn(("setting", "Tang servers", "Secret store, of quince"), [f[:3] for f in ui.find(here, "tang servers")])

    def test_hostname_in_one_word_or_two_from_everywhere(self):
        """The review, in the supplied test network: on a machine "hostname" found nothing and "host name" one; with no
        machine in sight neither found anything."""
        here = ui.find_index(self.net, ui.settings_index(form.BASE_GROUPS, {}, self.net, "quince"))
        for typed in ("hostname", "host name", "Host Name", "host-name"):
            self.assertEqual([f[:3] for f in ui.find(here, typed) if f[0] == "setting"],
                             [("setting", "Host name", "Machine, of quince")], typed)
            found = [f for f in ui.find(self.index, typed) if f[0] == "setting"]
            self.assertEqual({f[1] for f in found}, {"Host name"}, typed)
            self.assertIn(("setting", "Host name", "Machine, of quince", "/hosts/quince?tab=settings&section=base:Machine"), found)
            self.assertEqual(len(found), len([m for m in self.net["machines"] if not m["standby_of"]]), typed)

    def test_every_other_word_is_for_something_find_has(self):
        """areas.ALSO names places and settings by the name they have now: a renamed one would lose its old words unseen."""
        have = {(kind, title) for kind, title, _where, _do in ui.find_index(
            self.net, ui.settings_index(form.BASE_GROUPS, {}, self.net, "quince"))}
        self.assertEqual(sorted(k for k in areas.ALSO if k not in have), [])
        for (kind, name), also in areas.ALSO.items():
            for word in also:
                self.assertEqual(word, word.lower(), name)
                self.assertIn((kind, name), [f[:2] for f in ui.find(self.index if kind == "area" else ui.find_index(
                    self.net, ui.settings_index(form.BASE_GROUPS, {}, self.net, "quince")), word)], word)

    def test_what_was_found_before_is_found_as_before(self):
        found = ui.find(self.index, "back")
        self.assertEqual(found[0][:2], ("area", "Backups"))
        self.assertEqual([f[1] for f in found[1:3]], ["Back up kumquat now", "Back up lime now"])
        self.assertEqual(ui.find(self.index, "   "), [])
        self.assertEqual(self.first("quince"), ("machine", "quince"))
        self.assertEqual(self.first("quince: set"), ("machine", "quince: Settings"))
        self.assertLessEqual(len(ui.find(self.index, "e")), 40)


class TheDocs(unittest.TestCase):
    def pages(self):
        for path in sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")) + [os.path.join(ROOT, "README.md")]):
            if os.path.basename(path) in ("ROADMAP.md", "apps.md"):      # (what was; the modules' own titles: kiwi-modules)
                continue
            with open(path, encoding="utf-8") as fh:
                yield os.path.relpath(path, ROOT), fh.read()

    def test_the_docs_name_the_places_as_the_page_does(self):
        """A place in the docs is written *so* or **so**: none under a name it had."""
        bad = []
        for name, text in self.pages():
            # (a machine's and a desktop's tab is its Audit log still, and the record is the audit log)
            for old in ("Home", "NBDE", "Defaults", "Recovery", "Safety", "Machine gone"):
                for m in re.finditer(r"(\*\*?)%s\1(?!\w)" % old, text):
                    line = text.count("\n", 0, m.start()) + 1
                    row = text.split("\n")[line - 1]
                    if old == "Recovery" and "Backups" in row:                    # (the menu's group, with what is in it)
                        continue
                    bad.append("%s:%d: %s" % (name, line, m.group(0)))
            for old in OLD[2:]:
                for m in re.finditer(old, text):
                    bad.append("%s:%d: %s" % (name, text.count("\n", 0, m.start()) + 1, m.group(0)))
        self.assertEqual(bad, [])

    def test_the_glossary_has_the_new_names_and_the_old_keys(self):
        with open(os.path.join(ROOT, "docs", "words.md"), encoding="utf-8") as fh:
            words = fh.read()
        for name in ("| Overview |", "| Activity |", "| Network settings |", "| Recovery plan |", "| Disk unlock |",
                     "| Network unlock (NBDE) |", "| At boot |", "| Required responses |", "| Dedicated Tang server |",
                     "| Boot SSH |", "| Reboot on Tang loss |", "| Control node unlock |", "| LUKS password |"):
            self.assertIn(name, words)
        paths = {".".join(f["path"]) for _t, fs in form.BASE_GROUPS for f in fs}
        named = re.findall(r"`(unlock\.[a-z_]+|recovery\.[a-z_]+)(?::[^`]*)?`", words.split("## The network and its machines")[0])
        self.assertGreaterEqual(len(named), 10)
        self.assertEqual([k for k in named if k not in paths], [])         # (every key the table names is a setting)
        for row in ("| Home, Overview |", "| NBDE |", "| automated unlocking |", "| leash |", "| remote unlock |", "| threshold |"):
            self.assertNotIn(row, words)

    def test_help_names_each_page_as_the_documentation_does(self):
        """Help's list said "Day to day" for the page the documentation calls Using your network (the review: its
        subtitle only said it again)."""
        with open(os.path.join(ROOT, "docs", "kiwi-docs.yml"), encoding="utf-8") as fh:
            menu = dict(re.findall(r"^  - ([\w./-]+): (.+)$", fh.read(), re.M))
        for title, about, page in ui.DOCS:
            self.assertTrue(menu[page[len("docs/"):]].strip('"').startswith(title), page)
            self.assertTrue(os.path.isfile(os.path.join(ROOT, page)), page)
            self.assertNotEqual(about.lower(), title.lower())


class ThePage(unittest.TestCase):
    """The control page as a control node serves it (KIWI_UI=shared): every address as it was, under the new names."""

    def test_the_addresses_stay_and_an_old_sections_address_opens_it(self):
        try:
            import test_kiwiserver as t
        except ImportError as e:
            self.skipTest(str(e))
        if not t._have_web():
            self.skipTest("fastapi or uvicorn not installed")
        if not (t.have("age") and t.have("age-keygen")):
            self.skipTest("age not installed")
        os.environ["KIWI_UI"] = "shared"
        self.addCleanup(os.environ.pop, "KIWI_UI", None)
        case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
        case.setUp()
        self.addCleanup(case.tearDown)
        self.addCleanup(case.doCleanups)
        case.ask("/login", {"password": case.PW})
        status, body = case.ask("/")
        self.assertEqual(status, 200)
        nav = body.split('class="adw-nav"')[1].split("</nav>")[0]
        self.assertEqual(re.findall(r'<span class="grp">([^<]+)</span>', nav), ["NETWORK", "RECOVERY", "ADMINISTRATION"])
        self.assertEqual(re.findall(r'href="(/[a-z]*)">(?:<svg.*?</svg>)?<span>([^<]+)</span>', nav, re.S), [
            ("/", "Overview"), ("/machines", "Machines"), ("/services", "Services"), ("/activity", "Activity"),
            ("/devices", "Devices"), ("/accounts", "Accounts"), ("/access", "Access rules"), ("/federation", "Linked networks"),
            ("/backups", "Backups"), ("/recovery", "Recovery plan"), ("/unlock", "Disk unlock"),
            ("/controllers", "Controllers"), ("/settings", "Network settings"), ("/modules", "Module sources"),
            ("/compliance", "Compliance")])
        self.assertIn("<h1>Overview</h1>", body)
        for path, title in (("/unlock", "Disk unlock"), ("/settings", "Network settings"), ("/activity", "Activity"),
                            ("/recovery", "Recovery plan")):
            status, body = case.ask(path)
            self.assertEqual(status, 200, path)
            self.assertIn("<h1>%s</h1>" % title, body, path)
            self.assertIn("<title>%s · Kiwi</title>" % title, body, path)
        self.assertEqual(case.ask("/audit")[:2], (303, "/activity"))    # (an older address of Activity still)
        machine = sorted(m for m in __import__("yaml").safe_load(open(case.f.path))["hosts"])[0]
        with open(os.path.join(case.c.run, "fleet.json"), "w") as fh:         # (what the control node lists: the machine)
            json.dump({"domain": "home", "changed": [], "federation": [], "devices": [], "hosts": [
                {"name": machine, "hostname": machine + ".home", "role": "node", "modules": [], "sites": [], "phase": "applied"}]}, fh)
        stand_in, case.c.kiwi = case.c.kiwi, [os.path.join(ROOT, "bin", "kiwi-server")]
        case.c.schema()                     # (the settings there are, from the real command: kept for the page)
        case.c.kiwi = stand_in
        for section in ("base:NBDE", "base:Disk+unlock", "base:Disk%20unlock"):
            status, body = case.ask("/hosts/%s/settings?section=%s" % (machine, section))
            self.assertEqual(status, 200, section)
            self.assertIn('data-sec="base:Disk unlock" class="on"', body, section)
            self.assertIn('<h2 class="heading">Secret store</h2>', body)
        status, body = case.ask("/settings?section=base:Machine+gone")
        self.assertIn('data-sec="base:Runbook" class="on"', body)
        # Find as the page asks it: the old words, and a machine's own setting with no machine in sight
        for typed, kind, title in (("nbde", "area", "Disk unlock"), ("disk unlock", "area", "Disk unlock"),
                                   ("defaults", "area", "Network settings"), ("home", "area", "Overview"),
                                   ("hostname", "setting", "Host name"), ("host name", "setting", "Host name")):
            found = json.loads(case.ask("/find?q=%s" % typed.replace(" ", "%20"))[1])["found"]
            self.assertTrue(found, typed)
            self.assertEqual((found[0]["kind"], found[0]["title"]), (kind, title), typed)
        self.assertEqual(json.loads(case.ask("/find?q=nbde")[1])["found"][0]["href"], "/unlock")
        # the menus as data, for Kiwi: the same names under the same addresses
        nav = {x["to"]: (x["title"], x["group"]) for x in json.loads(case.ask("/api/areas")[1])["nav"]}
        self.assertEqual((nav["/"], nav["/unlock"], nav["/settings"], nav["/activity"]),
                         (("Overview", ""), ("Disk unlock", "Recovery"), ("Network settings", "Administration"), ("Activity", "")))


if __name__ == "__main__":
    unittest.main()
