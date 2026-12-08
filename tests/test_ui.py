"""One definition of a place (lib/kiwiserver/ui.py), drawn by Kiwi Server and by the control page (uihtml.py): the
places from the made-up network say what Kiwi Server says, every `do` has a way on each side or is the other side's,
and the page draws them (KIWI_UI=shared) with the same groups, rows and buttons."""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "tests", "drills"), os.path.join(ROOT, "tests")]

from kiwiserver import form, ui, uihtml  # noqa: E402
import madeup  # noqa: E402


def made_up_net(**more):
    listed, status = madeup.answers()
    said = {h["host"]: h for h in status["hosts"]}
    ms = [ui.machine(h["name"], h, said.get(h["name"]), changed=["papaya"], last_seen=1) for h in listed["hosts"]]
    sites = {h["name"]: h.get("sites") or [] for h in listed["hosts"]}
    for m in ms:
        m["sites"] = {x: "" for x in sites.get(m["name"]) or []}
    return dict({"machines": ms, "info": listed, "store": {"kind": "age", "open": True}, "locked": False, "checked": 0,
                 "here": {"on_vpn": False}, "emergencies": [{"key": "x", "text": "sorbet is gone"}],
                 "controllers": [{"name": "desktop", "words": "", "kind": "computer", "me": True, "removable": False},
                                 {"name": "office-laptop", "words": "", "kind": "computer", "me": False, "removable": True}],
                 "sshca": {"made": False}, "keys": "classic"}, **more)


def every(parts):
    for p in parts:
        yield p
        if p["kind"] == "fold":
            yield from every(p["parts"])


def dos(place):
    out = []
    for p in every(place["parts"]):
        for t in p.get("tiles") or []:
            out.append(t.get("go"))
        out += [b["do"] for b in p.get("buttons") or []] + [e["do"] for e in p.get("menu") or []]
        out += [c["go"] for c in p.get("counts") or []] + [r["go"] for g in p.get("groups") or [] for r in g["rows"]]
        out += [b["do"] for b in ((p.get("bar") or {}).get("machines") or []) + ((p.get("bar") or {}).get("desktops") or [])]
        for r in p.get("rows") or []:
            out += [r.get("go")] + [b["do"] for b in r.get("buttons") or []] + [e["do"] for e in r.get("menu") or []]
    out += [e["do"] for e in place.get("menu") or []]
    return [d for d in out if d]


def places():
    net = made_up_net(invites=madeup.open_invites(), old_store=True, control="papaya.example")
    yield ui.home(net), ("app", "page")
    for side in ("app", "page"):            # (a place made for one side: what is in it is that side's)
        yield ui.controllers(dict(net, side=side)), (side,)
        yield ui.controllers(made_up_net(sshca={"made": True, "fingerprint": "SHA256:x"}, side=side)), (side,)
        yield ui.controllers(made_up_net(locked=True, side=side)), (side,)
    for m in net["machines"]:
        yield ui.machine_place(net, m["name"]), ("app", "page")
    yield ui.backups(net), ("app", "page")
    yield ui.services(dict(net, onion={"cloud.papaya": {"address": "abc.onion", "clients": []}})), ("app", "page")
    yield ui.machines(dict(net, desktops=[{"name": "anna-pc", "kind": "Desktop", "state": "on", "level": "ok", "system": "Fedora",
                                           "line": "", "place": ""}])), ("app", "page")


class PlacesTest(unittest.TestCase):
    def test_home_says_what_kiwi_server_says(self):
        place = ui.home(made_up_net())
        tiles = place["parts"][0]["tiles"]
        self.assertEqual([(t["value"], t["label"]) for t in tiles][:3],
                         [("6/7", "machines reachable"), ("49/49", "containers running"), ("3", "warnings")])
        groups = [p.get("title") for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(groups, ["This controller is not on your VPN yet", "Incident", "Problems", "Network"])
        problems = next(p for p in place["parts"] if p.get("title") == "Problems")
        self.assertEqual([r["title"] for r in problems["rows"]], ["quince", "medlar", "lime"])
        # a standby master is its master's, not a machine of its own: counted nowhere, named under Network
        net = next(p for p in place["parts"] if p.get("title") == "Network")
        self.assertIn(("Standby master", "sorbet-b, 192.168.1.70"), [(r["title"], r.get("value")) for r in net["rows"]])

    def test_each_side_draws_its_own(self):
        place = ui.home(made_up_net())
        app = [p.get("title") or p.get("name") for p in ui.for_side(place["parts"], "app")]
        page = [p.get("title") or p.get("name") for p in ui.for_side(place["parts"], "page")]
        self.assertIn("This controller is not on your VPN yet", app)
        self.assertNotIn("This controller is not on your VPN yet", page)
        self.assertIn("notices", page)
        self.assertNotIn("notices", app)
        # Controllers: the same groups in the same order on both sides (the owner, 8 Dec 2026), as he approved them
        # (PR 576): Add controller… in the heading, the controller keys a row of the list, descriptions behind the ⓘ
        groups = ["Controllers", "Controller invites", "Network data", "This controller", "Lost controller", "SSH CA"]
        for side in ("app", "page"):
            ctl = ui.controllers(made_up_net(side=side, invites=madeup.open_invites()))
            drawn = [p for p in ui.for_side(ctl["parts"], side) if p["kind"] == "group"]
            self.assertEqual([p["title"] for p in drawn], groups, side)
            self.assertEqual([p["title"] for p in drawn if p.get("desc")], [], side)
            self.assertEqual([b["label"] for b in drawn[0]["buttons"]], ["Add controller…"])
            first = drawn[0]["rows"]
            self.assertEqual([(r["title"], r.get("tag")) for r in first[:2]], [("desktop", "this controller"), ("office-laptop", "")])
            self.assertEqual(first[-1]["title"], "Controller keys")
            self.assertEqual([e["label"] for r in drawn[1]["rows"] for e in r["menu"]], ["Revoke…", "Revoke…"])
        self.assertNotIn("Controller invites", [p.get("title") for p in ui.controllers(made_up_net(side="app"))["parts"]])

    def test_a_machines_overview_in_kiwi_servers_order(self):
        place = ui.machine_place(made_up_net(), "quince")
        kinds = [p.get("title") or p.get("name") or p["kind"] for p in ui.for_side(place["parts"], "app")]
        self.assertEqual(kinds, ["Problems", "tiles", "Actions", "Details: operating system, addresses, what is installed, runbook"])
        self.assertEqual(place["hero"]["pill"], ("Warning", "warn"))
        self.assertEqual([t["key"] for t in place["tabs"]], ["overview", "services", "settings", "backups", "history"])

    def test_machines_is_kiwi_servers_table(self):
        net = made_up_net(desktops=[{"name": "anna-pc", "kind": "Desktop", "state": "on", "level": "ok", "system": "Fedora 43",
                                     "line": "", "place": ""}])
        place = ui.machines(net)
        t = place["parts"][0]
        self.assertEqual([c[1] for c in t["cols"]], ["", "MACHINE", "STATE", "APPS", "LOAD", "BACKUP", "APPLIED"])
        self.assertEqual(t["counts"][0]["label"], "%d machines" % len(net["machines"]))
        self.assertEqual(t["groups"][0]["title"], "Masters")          # the masters a group of their own, on top
        rows = {r["name"]: r for g in t["groups"] for r in g["rows"]}
        self.assertEqual(rows["quince"]["state"][:2], ("warning", "warn"))
        self.assertTrue(rows["anna-pc"]["desk"])
        self.assertEqual([b["label"] for b in t["buttons"]], ["Update network…", "Add machine"])
        self.assertIn("Settings for every machine", [e["label"] for e in t["menu"]])
        # a count is a filter, and a second click takes it out again
        down = next(c for c in t["counts"] if "unreachable" in c["label"])
        self.assertEqual(down["go"], "/machines?q=state%3Adown")
        again = next(c for c in ui.machines(net, "state:down")["parts"][0]["counts"] if "unreachable" in c["label"])
        self.assertTrue(again["on"])
        self.assertEqual(again["go"], "/machines")
        self.assertEqual(ui.machines(net, "state:down")["parts"][-1]["where"], "page")    # "N of M shown": its address
        self.assertIn("No machine matches", ui.machines(net, "nothing-like-it")["parts"][0]["empty"])

    def test_services_by_machine_as_kiwi_server(self):
        net = made_up_net()
        place = ui.services(net)
        groups = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertTrue(groups)
        self.assertEqual([t["label"] for t in place["parts"][0]["tiles"]], ["on the Internet", "onion services"])
        first = next(r for g in groups for r in g["rows"] if r.get("link"))
        self.assertTrue(first["go"].startswith("https://"))
        # where the control node watches them: up or down, and the up and down tiles
        site = first["sub"].split(" ")[0]
        watched = ui.services(dict(net, health={site: {"asked": True, "down": True, "bars": [], "uptime": 99.5}}))
        row_ = next(r for g in watched["parts"] if g["kind"] == "group" for r in g["rows"] if r.get("go") == "https://" + site)
        self.assertIn(("Down", "bad"), row_["pills"])
        self.assertEqual(row_["value"], "99.50 %")
        self.assertEqual(watched["parts"][0]["tiles"][1]["value"], "1")
        self.assertEqual(ui.services(dict(net, machines=[]))["parts"][0]["kind"], "status")

    def test_backups_as_kiwi_server(self):
        place = ui.backups(made_up_net())
        groups = [p["title"] for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(groups[0], "Network backup")
        self.assertIn("quince", groups)
        rows = [r for p in place["parts"] if p.get("title") == "quince" for r in p["rows"]]
        self.assertEqual([b["label"] for b in rows[0]["buttons"]], ["Back up now", "Restore…"])
        page = [r["title"] for r in ui.for_side(place["parts"], "page")[0]["rows"]]
        self.assertEqual(page, ["Back up the network now", "Back up to a file", "Restore network"])

    def test_every_do_has_a_way_on_each_side_or_is_the_others(self):
        """What a button, a row, a tile or a menu entry does is looked up by each side in its own table: a `do` neither
        knows would be a dead button. Kiwi Server's table is in gui/kiwi-server-gui (ui_action), the page's in web.py
        (page_act); what only one side does is said here."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        app = app[app.index("    def ui_action(self"):app.index("    def ui_then(self")]
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
            page = fh.read()
        page = page[page.index("    def page_act(net"):page.index("    class PageCtx")]
        app_only = {"protect", "connect", "folder", "control-setup", "sync", "diff", "store-dialog", "sshca-trust", "apply-at",
                    "kept-on", "render-all", "build-all", "restore"}
        seen = set()
        for place, sides in places():
            for do in dos(dict(place, parts=[dict(p, rows=[r for r in p.get("rows") or [] if r.get("where") in (None,) + sides])
                                             for p in place["parts"] if p.get("where") in (None,) + sides])):
                if do.startswith(("/", "https://")):
                    continue
                verb = do.split(":")[0]
                seen.add(verb)
                if "app" in sides:
                    self.assertTrue(verb in ("run", "machine") or '"%s":' % verb in app, "Kiwi Server has no way for %r" % do)
                if "page" in sides and verb not in app_only:
                    self.assertTrue(verb in ("run", "machine") or '"%s"' % verb in page,
                                    "the page has no way for %r" % do)
        self.assertGreater(len(seen), 10)

    def test_find_ranks_as_kiwi_server_did(self):
        net = made_up_net()
        index = ui.find_index(net, ui.settings_index(form.BASE_GROUPS, {}, net))
        found = ui.find(index, "back")
        self.assertEqual(found[0][:2], ("area", "Backups"))
        self.assertEqual([f[1] for f in found[1:3]], ["Back up kumquat now", "Back up lime now"])
        self.assertNotIn("sorbet-b", " ".join(f[1] for f in found))     # a standby master: its master's
        self.assertEqual(ui.find(index, "   "), [])
        self.assertFalse(any(f[0] == "setting" for f in ui.find(index, "hostname")))    # a machine's own: on its page
        here = ui.find_index(net, ui.settings_index(form.BASE_GROUPS, {}, net, "quince"))
        self.assertTrue(any(f[0] == "setting" for f in ui.find(here, "host")))

    def test_the_main_menu_has_no_stray_lines(self):
        for side in ("app", "page"):
            menu = ui.main_menu(side)
            self.assertIsNotNone(menu[0])
            self.assertIsNotNone(menu[-1])
            self.assertFalse(any(a is None and b is None for a, b in zip(menu, menu[1:])), side)
        self.assertIn("Log out", [e[0] for e in ui.main_menu("page") if e])
        self.assertNotIn("Log out", [e[0] for e in ui.main_menu("app") if e])

    def test_the_page_draws_the_model_in_libadwaitas_classes(self):
        class Ctx:
            tok = ""
            open_details = False

            @staticmethod
            def act(do, label=""):
                return None if do in ("connect",) else {"href": "/x"} if do.startswith("/") else {"post": "/run", "fields": {"a": do}}

            @staticmethod
            def slot(name, part):
                return "<!--%s-->" % name
        html = str(uihtml.draw(ui.home(made_up_net())["parts"], Ctx()))
        self.assertIn('class="adw-tiles"', html)
        self.assertIn('<h2 class="heading">Problems</h2>', html)
        self.assertNotIn("This controller is not on your VPN yet", html)        # Kiwi Server's own
        self.assertIn("<!--notices-->", html)
        self.assertEqual(html.count('class="adw-row'), len(re.findall(r'class="adw-row[ "]', html)))
        # libadwaita's button measures in the page's CSS: 34 px high, 5 px 10 px, 9 px corners, bold
        self.assertIn("min-height:34px;padding:5px 10px;border:0;border-radius:9px", uihtml.CSS)


class SharedPageTest(unittest.TestCase):
    """The control page with KIWI_UI=shared: Home, Controllers and a machine from kiwiserver.ui, Find as JSON;
    ?look=classic still the page's own."""

    def test_the_page_draws_the_shared_places(self):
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
        self.assertIn('class="side adw-side"', body)            # Kiwi Server's sidebar: Find, the store at its foot
        self.assertIn('placeholder="Find…  (Ctrl+K)"', body)
        self.assertNotIn('href="/help"><svg', body.split('class="adw-nav"')[1].split("</nav>")[0])   # Help: in the menu
        # the made-up network's answers to `list` and `status`, as tests/drills/page-tour.py gives them
        import json
        import runpy
        tour = runpy.run_path(os.path.join(ROOT, "tests", "drills", "page-tour.py"), run_name="page_tour")
        listed, said = madeup.answers()
        stand_in = os.path.join(case.tmp, "stand-in.py")
        with open(stand_in, "w") as fh:
            fh.write(tour["STAND_IN"] % {"here": os.path.join(ROOT, "tests", "drills"), "bin": tour["BIN"],
                                         "listed": json.dumps(listed), "status": json.dumps(said)})
        case.c.kiwi = [sys.executable, stand_in]
        case.c.refresh_status()
        names = [h["name"] for h in (case.c.fleet_info() or {}).get("hosts") or []]
        self.assertIn("quince", names)
        for name in names:                  # each machine: Kiwi Server's header, its tabs
            status, body = case.ask("/hosts/%s" % name)
            self.assertEqual(status, 200, name)
            self.assertIn('class="adw-hero"', body)
            self.assertIn('class="adw-vs"', body)
        status, body = case.ask("/machines")             # Kiwi Server's table: counts, filter, bar, a fold per site
        self.assertEqual(status, 200)
        for words in ('class="adw-counts"', 'id="mt"', 'class="boxed-list adw-table"', ">Update network…<", ">Add machine<",
                      'name="host" value="quince"', '<span class="c-name">'):
            self.assertIn(words, body)
        self.assertIn('class="tbl mt"', case.ask("/machines?look=classic")[1])
        status, body = case.ask("/services")             # Kiwi Server's groups by machine
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">papaya</h2>', body)
        self.assertIn('data-go="https://cloud.papaya.example"', body)
        status, body = case.ask("/backups")
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Network backup</h2>', body)
        self.assertIn('href="/backups/network.tar"', body)
        status, body = case.ask("/controllers")
        self.assertEqual(status, 200)
        for title in ("Controllers", "Network data", "This controller", "Lost controller", "SSH CA"):
            self.assertIn('<h2 class="heading">%s</h2>' % title, body)
        self.assertNotIn(">Sync now<", body)                    # Kiwi Server's own
        self.assertIn('href="/controllers/lost"', body)         # Rotate its keys: Lost controller as a page
        self.assertIn("Add controller…</button>", body.split('<div class="boxed-list">')[0])     # in the heading
        status, body = case.ask("/controllers/lost")
        self.assertEqual(status, 200)
        self.assertIn("Rotate SSH keys", body)
        status, body = case.ask("/find?q=controllers")
        self.assertEqual(status, 200)
        self.assertIn('"href": "/controllers"'.replace(" ", ""), body.replace(" ", ""))
        status, body = case.ask("/controllers?look=classic")
        self.assertIn('<div class="gh" id="lost"><h2>Lost controller</h2>', body)


if __name__ == "__main__":
    unittest.main()
