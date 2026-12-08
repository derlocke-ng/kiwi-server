"""One definition of a place (lib/kiwiserver/ui.py), drawn by Kiwi Server and by the control page (uihtml.py): the
places from the made-up network say what Kiwi Server says, every `do` has a way on each side or is the other side's,
and the page draws them (KIWI_UI=shared) with the same groups, rows and buttons."""
import os
import re
import sys
import time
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
        if p["kind"] == "pages":            # (Settings: each section's parts)
            yield from every([x for it in p["items"] for x in it.get("parts") or []])


# a role and two modules as `roles --porcelain` says them, for Settings
SCHEMA = {"roles": [{"name": "bare", "title": "Bare system", "description": "A clean machine.", "settings": []},
                    {"name": "node", "title": "Node", "description": "A machine at home.", "stack": True,
                     "presets": {"cloud": {"title": "Files and passwords", "modules": ["cloud", "vault"]}, "none": {"modules": []}},
                     "settings": [{"key": "preset", "type": "enum", "label": "Preset", "options": ["cloud", "none"]},
                                  {"key": "swap", "type": "int", "label": "Swap (GB)", "default": 0}]}],
          "modules": [{"name": "cloud", "title": "Files (Nextcloud)", "description": "Files and calendars.", "category": "productivity",
                       "node_types": ["node"], "sites": [{"key": "cloud", "tor": True, "setting": "hostname"}],
                       "settings": [{"key": "hostname", "type": "string", "label": "Host name"},
                                    {"key": "image", "type": "string", "label": "Image", "group": "Advanced"}]},
                      {"name": "vault", "title": "Passwords (Vaultwarden)", "description": "Passwords.", "category": "security",
                       "node_types": ["node"], "settings": [{"key": "signups", "type": "bool", "label": "Sign-ups"}]},
                      {"name": "games", "title": "Game servers", "description": "Games.", "category": "gaming",
                       "node_types": ["node"], "settings": []}]}
FLEET = {"defaults": {"domain": "example", "timezone": "Europe/Berlin", "notify": {"ntfy": {"topic": "x"}}},
         "hosts": {"quince": {"role": "node", "node": {"preset": "cloud", "cloud": {"image": "nextcloud:30"}},
                              "network": {"dhcp": False}}}}


def made_up_settings(host, **kw):
    import copy
    return ui.settings(form.groups(SCHEMA, ["ucore", "debian"], copy.deepcopy(FLEET), host), host, **kw)


def dos(place):
    out = []
    for p in every(place["parts"]):
        for t in p.get("tiles") or []:
            out.append(t.get("go"))
        out += [b["do"] for b in p.get("buttons") or []] + [e["do"] for e in p.get("menu") or []]
        out += [c["go"] for c in p.get("counts") or []] + [r["go"] for g in p.get("groups") or [] for r in g["rows"]]
        out += [e["do"] for g in p.get("groups") or [] for r in g["rows"] for e in r.get("menu") or []]
        out += [b["do"] for b in ((p.get("bar") or {}).get("machines") or []) + ((p.get("bar") or {}).get("desktops") or [])]
        for r in [x for r in p.get("rows") or [] for x in [r] + (r.get("expand") or [])]:
            out += [r.get("go")] + [b["do"] for b in r.get("buttons") or []] + [e["do"] for e in r.get("menu") or []]
            out += [r["switch"]["do"]] if r.get("switch") else []
        out += [go for _label, go in p.get("links") or []]
    out += [e["do"] for e in place.get("menu") or []]
    out += [p["do"] for p in every(place["parts"]) if p["kind"] == "form"]
    out += [b["do"] for p in every(place["parts"]) if p["kind"] == "pages" for b in p["buttons"]]
    out += [i["do"] for p in every(place["parts"]) if p["kind"] == "filters" for i in p["items"]]
    return [d for d in out if d]


def made_up_recovery():
    """A recovery report (recovery.report) of the shape `recovery --porcelain` gives: a gap, a check that cannot be
    told, a ready one; a scenario with a step on each side, one only Kiwi Server has, one only the page names."""
    return {"looked": 1, "checks": [{"id": "copy", "ok": False, "text": "No network backup yet", "fix": "Back up the network."},
                                    {"id": "key", "ok": None, "text": "Your recovery key cannot be checked from here", "fix": "Find it."},
                                    {"id": "data", "ok": True, "text": "quince backs up", "fix": ""}],
            "cases": [{"id": "network", "title": "The network data is lost", "by_itself": "Nothing.", "you": "Restore it.",
                       "how": [{"label": "Restore network", "command": "x", "page": None, "app": "restore-copy"},
                               {"label": "Download network backup", "command": "x", "page": "/backups/network.tar", "app": "copy"}]},
                      {"id": "machine", "title": "A machine is lost", "by_itself": "Nothing.", "you": "Rebuild it.",
                       "how": [{"label": "Rebuild quince", "command": "x", "page": "/hosts/quince#rebuild", "app": "rebuild:quince"},
                               {"label": "quince's app elsewhere", "command": "x", "page": "/hosts/quince?tab=services#move",
                                "app": "move:quince"},
                               {"label": "Unlock the disk of quince", "command": "x", "page": "/hosts/quince", "app": "unlock:quince"},
                               {"label": "Restore on quince", "command": "x", "page": "/backups/quince", "app": "snapshots:quince"}]},
                      {"id": "computer", "title": "A controller was lost", "by_itself": "Nothing.", "you": "Remove it.",
                       "how": [{"label": "Controllers", "command": "x", "page": "/controllers", "app": None},
                               {"label": "Rotate keys", "command": "x", "page": "/controllers", "app": "rotate"},
                               {"label": "Devices", "command": "x", "page": "/devices", "app": "device"}]}]}


def made_up_nbde():
    from kiwiserver import unlock
    rows = madeup.nbde()
    return rows, unlock.summary(rows)


def made_up_devices(net):
    """The made-up devices as both sides read them (machtable.device_rows over their WireGuard configs) and the desktops
    as `client list --porcelain` says them."""
    import tempfile
    from kiwiserver import machtable
    with tempfile.TemporaryDirectory() as d:
        for name, text in madeup.devices():
            with open(os.path.join(d, name + ".conf"), "w") as fh:
                fh.write(text)
        rows = machtable.device_rows(d, machtable.device_names(d), dict(net["info"], groups={"family": "10.9.3.0/24",
                                                                                            "guests": "10.9.4.0/24"}))
    desks = [{"name": c["name"], "kind": c.get("kind") or "", "report": c} for c in madeup.clients()["clients"]]
    return dict(net, devices=rows, desktops_seen=desks)


SOURCES = [{"name": "community", "url": "https://example.org/kiwi-modules-community", "tag": "v0.1.0", "commit": "a" * 40,
            "modules": ["matrix", "mumble"], "newest": {"tag": "v0.2.0", "commit": "b" * 40}},
           {"name": "mine", "url": "", "tag": "", "commit": "", "modules": [], "error": "a folder on the controller that added it"}]


def made_up_log():
    from kiwiserver import timeline
    now = time.time()
    return timeline.merge(jobs=[{"id": "j1", "action": "apply", "hosts": ["quince"], "state": "failed", "user": "admin",
                                 "started": now - 60, "ended": now - 30}],
                          log=[{"time": now - 3600, "user": "admin", "action": "saved", "hosts": ["papaya"], "detail": "the time zone"}])


def places():
    yield ui.help_place("2.999.0", {"ring": "lime-tang", "server": "lime"}), ("app", "page")
    yield ui.audit_log(made_up_log()), ("app", "page")
    yield ui.module_sources(SOURCES, checked=True), ("app", "page")
    yield ui.devices(made_up_devices(made_up_net())), ("app", "page")
    yield ui.recovery(made_up_recovery()), ("app", "page")
    yield ui.nbde(*made_up_nbde()), ("app", "page")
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
    yield made_up_settings(None, extras={"status": "/status", "games": "https://games.example/play/"}), ("app", "page")
    yield made_up_settings("quince"), ("app", "page")
    yield ui.machines(dict(net, desktops=[{"name": "anna-pc", "kind": "Desktop", "state": "on", "level": "ok", "system": "Fedora",
                                           "line": "", "place": ""}])), ("app", "page")


class PlacesTest(unittest.TestCase):
    def test_home_says_what_kiwi_server_says(self):
        place = ui.home(made_up_net(checked=1))
        self.assertEqual(place["parts"][0]["rows"][0]["title"], "1 of 9 machines is critical or unreachable")    # the banner
        tiles = place["parts"][1]["tiles"]
        self.assertEqual([(t["value"], t["label"]) for t in tiles][:3],
                         [("7/9", "machines reachable"), ("49/49", "containers running"), ("2", "with warnings")])
        # one count of the machines by state for every summary (the UX review of 8 Dec 2026): the banner, the tiles, the
        # sidebar's foot and the Machines table say the same numbers
        net = made_up_net(checked=1)
        side = {x["words"]: x["n"] for x in ui.sidebar(net)["states"]}
        table = ui.machines(net)["parts"][0]["counts"]
        self.assertEqual(table[0]["label"], "%d machines" % sum(side.values()))
        self.assertEqual({c["label"].split(" ", 1)[1]: int(c["label"].split(" ")[0]) for c in table[1:]}, side)
        self.assertEqual(ui.sidebar(net)["counts"]["machines"], ("n", sum(side.values())))
        self.assertEqual(tiles[2]["value"], str(side.get("warnings", 0) + side.get("critical", 0)))
        groups = [p.get("title") for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(groups, ["", "This controller is not on your VPN yet", "Incident", "Problems", "Network", "Shortcuts"])
        # the devices on the VPN a tile, the services that do not answer a group (the page's notices said them)
        more = ui.home(made_up_net(checked=1, device_count=3, silent=[{"host": "papaya", "site": "cloud.papaya.example",
                                                                         "label": "Nextcloud", "since": 0}]))
        self.assertIn(("3", "devices on your VPN"), [(t["value"], t["label"]) for t in more["parts"][1]["tiles"]])
        down = next(p for p in more["parts"] if p.get("title") == "Services down")
        self.assertEqual([b["do"] for b in down["rows"][0]["buttons"]], ["/hosts/papaya"])
        self.assertEqual(more["parts"][0]["rows"][0]["title"], "1 of 9 machines is critical or unreachable")
        self.assertEqual(ui.home(made_up_net())["parts"][0]["rows"][0]["title"], "Checking your machines… this takes a minute.")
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
        self.assertEqual(kinds, ["Problems", "tiles", "Actions", "note", "Details: operating system, addresses, what is installed, runbook"])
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

    def test_recovery_as_kiwi_server(self):
        place = ui.recovery(made_up_recovery(), now=121)
        ready, cases = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(ready["title"], "Readiness")
        self.assertTrue(ready["desc"].startswith("1 gap: each says what to do."))
        self.assertIn("Last status check 2 min ago.", ready["desc"])
        self.assertEqual([r["icon"][:2] for r in ready["rows"]], [["dialog-warning-symbolic", "warn"],
                                                                  ["dialog-question-symbolic", "dim"], ["emblem-ok-symbolic", "ok"]])
        self.assertEqual(ready["rows"][2]["sub"], "")            # (a ready check says no fix)
        self.assertEqual([r["title"] for r in cases["rows"]], ["The network data is lost", "A machine is lost", "A controller was lost"])
        inside = cases["rows"][1]["expand"]
        self.assertEqual([(r["title"], r.get("property")) for r in inside[:2]], [("Automatic", True), ("Your steps", True)])
        self.assertEqual([b["do"] for r in inside[2:] for b in r["buttons"]],
                         ["rebuild:quince", "move-gone:quince", "run:unlock:quince", "snapshots:quince"])
        # Restore network: a button in Kiwi Server; the page says where it is done
        app = ui.for_side(place["parts"], "app")[1]["rows"][0]["expand"]
        page = ui.for_side(place["parts"], "page")[1]["rows"][0]["expand"]
        self.assertEqual([b["label"] for b in app[2]["buttons"]], ["Restore network…"])
        self.assertFalse(page[2].get("buttons"))
        self.assertIn("Kiwi Server", page[2]["sub"])
        self.assertEqual(ui.recovery(None, "it broke")["parts"][0]["kind"], "status")

    def test_nbde_as_kiwi_server(self):
        place = ui.nbde(*made_up_nbde())
        top, each = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(top["rows"][0]["title"], "After a power cut")
        self.assertEqual(top["rows"][0]["icon"][1], "warn")          # quince waits after a power cut
        rows = {r["title"]: r for r in each["rows"]}
        self.assertEqual(rows["quince"]["switch"]["do"], "ring:on:quince-own")
        self.assertEqual(rows["quince"]["icon"][2], "After a power cut it waits for you")
        self.assertEqual([b["do"] for b in rows["quince"]["buttons"]], ["ring:window:quince-own"])
        self.assertEqual(rows["papaya"]["switch"]["do"], "ring:off:papaya-own")
        self.assertNotIn("buttons", rows["papaya"])                 # (its unlock window only while it is off)
        self.assertIn("Tang server lychee-tang on lychee", [r["title"] for r in rows["papaya"]["expand"]])
        self.assertNotIn("expand", rows["lime"])                    # not encrypted: nothing inside
        self.assertEqual(ui.nbde([], None)["parts"][0]["kind"], "status")

    def test_devices_as_tables(self):
        net = made_up_devices(made_up_net())
        place = ui.devices(net)
        tables = [p for p in place["parts"] if p["kind"] == "table"]
        self.assertEqual([t["title"] for t in tables], ["On your VPN", "Desktops"])
        devs, desks = tables
        rows = {r["name"]: r for g in devs["groups"] for r in g["rows"]}
        self.assertEqual(sorted(rows), ["annas-phone", "laptop", "tablet"])
        self.assertEqual(rows["laptop"]["cells"]["traffic"]["text"], "Split tunnel")
        self.assertEqual(rows["annas-phone"]["cells"]["group"]["text"], "family")
        self.assertEqual([e["label"] for e in rows["laptop"]["menu"]], ["Show QR code", "Change to full tunnel…", "Remove…"])
        self.assertEqual([c["label"] for c in devs["counts"]], ["3 devices", "2 family", "1 guests"])     # a count per group
        self.assertIsNone(devs["filter"])                       # (three devices: no filter)
        self.assertEqual([b["label"] for b in devs["buttons"]], ["Add smartphone or PC…"])
        drows = {r["name"]: r for g in desks["groups"] for r in g["rows"]}
        self.assertEqual(drows["annas-laptop"]["cells"]["state"]["text"], "Reporting")
        self.assertEqual(drows["annas-laptop"]["cells"]["disk"]["text"], "encrypted, NBDE")
        self.assertEqual(drows["pentest-stick"]["cells"]["box"]["text"], "annas-laptop")
        self.assertEqual(drows["office-pc"]["sub"], "managed desktop")
        self.assertNotIn("Update OS", [e["label"] for e in drows["office-pc"]["menu"]])     # (no agent: takes no orders)
        self.assertEqual([b["label"] for b in desks["buttons"]], ["Add desktop…"])
        # a filter: the devices of one group; none matches; the secret store closed
        one = ui.devices(net, "group:guests")
        self.assertEqual([r["name"] for t in one["parts"] if t["kind"] == "table" for g in t["groups"] for r in g["rows"]][:1], ["tablet"])
        self.assertTrue(next(c for c in one["parts"][1]["counts"] if c["label"] == "1 guests")["on"])
        self.assertEqual(ui.devices(net, "nothing-like-it")["parts"][1]["empty"], "No device matches.")
        self.assertIn("secret store is closed", ui.devices(dict(net, locked=True))["parts"][1]["empty"])
        # Connect this controller: Kiwi Server's; the page's messages: its own
        self.assertIn("This controller", [p.get("title") for p in ui.for_side(place["parts"], "app")])
        self.assertNotIn("This controller", [p.get("title") for p in ui.for_side(place["parts"], "page")])

    def test_help_has_both_sides(self):
        place = ui.help_place("2.999.0")
        self.assertEqual([p["title"] for p in place["parts"]], ["Read", "How do I…", "Build tools", "Glossary", "About"])
        self.assertTrue(all(r["go"].startswith("https://") for r in place["parts"][0]["rows"]))
        page = ui.for_side(place["parts"], "page")
        self.assertIn("…get in after a power cut?", [r["title"] for r in page[1]["rows"]])
        self.assertNotIn("…get in after a power cut?", [r["title"] for r in ui.for_side(place["parts"], "app")[1]["rows"]])
        self.assertEqual([r["title"] for r in page[4]["rows"]], ["Version"])
        self.assertNotIn("unlock: {", str(place))           # (no configuration to type: the owner, 7 Dec 2026)

    def test_audit_log_as_kiwi_server(self):
        place = ui.audit_log(made_up_log())
        self.assertEqual([(i["label"], i["on"]) for i in place["parts"][0]["items"]][:2], [("All", True), ("Changes", False)])
        days = [p for p in place["parts"] if p["kind"] == "group" and p["title"]]
        rows = [r for p in days for r in p["rows"]]
        self.assertTrue(rows and rows[0]["title"].endswith("quince"))
        self.assertEqual(rows[0]["go"], "/jobs/j1")
        self.assertIn("bad", [k for _w, k in rows[0]["pills"]])
        self.assertEqual(ui.audit_log([])["parts"][-2]["kind"], "status")
        self.assertNotIn("Close the secret store now", str(ui.for_side(ui.audit_log([], host="quince")["parts"], "page")))

    def test_module_sources_as_kiwi_server(self):
        place = ui.module_sources(SOURCES, checked=True, said="Added community.\nThe machines that use its modules take it.")
        said, sources, form_ = place["parts"][:3]
        self.assertEqual(said["rows"][0]["title"], "Added community.")
        rows = {r["title"]: r for r in sources["rows"]}
        self.assertEqual(rows["community"]["pills"], [("v0.2.0 is out", "warn")])
        self.assertEqual([(b["label"], b["style"]) for b in rows["community"]["buttons"]], [("Update to v0.2.0", "suggested")])
        self.assertEqual([e["label"] for e in rows["community"]["menu"]], ["Repository", "Remove…"])
        self.assertFalse(rows["mine"]["buttons"])               # (a folder: nothing to update from)
        self.assertEqual([b["label"] for b in sources["buttons"]], ["Check for updates"])
        self.assertEqual((form_["kind"], [f["name"] for f in form_["fields"]]), ("form", ["url", "name", "ref"]))
        self.assertEqual(ui.module_sources([])["parts"][0]["rows"][0]["title"], "None yet: only the built-in modules.")
        self.assertEqual(ui.module_sources(None, error="no")["parts"][-1]["kind"], "status")

    def test_settings_as_kiwi_server(self):
        """Kiwi Server's sections: the machine (Machine with its next install folded, Role right after it, LAN, …,
        Advanced), then its apps (Add or remove…, a section per app it runs); one set here shows where it is set."""
        pages = made_up_settings("quince")["parts"][0]
        keys = [it.get("heading") or it["key"] for it in pages["items"] if not it.get("off")]
        self.assertEqual(keys[:3], ["This machine", "base:Machine", "role"])
        self.assertEqual(keys[keys.index("Its apps"):], ["Its apps", "parts", "mod:cloud", "mod:vault"])
        self.assertIn("base:Advanced", keys)
        self.assertTrue(next(it for it in pages["items"] if it.get("key") == "mod:games")["off"])     # (the page shows it when ticked)
        machine = next(it for it in pages["items"] if it.get("key") == "base:Machine")["parts"][0]["rows"]
        fold = next(r for r in machine if r.get("expand"))
        self.assertEqual(fold["title"], "For its next install")
        self.assertIn("target", [x["field"]["name"] for x in fold["expand"]])
        cloud = next(it for it in pages["items"] if it.get("key") == "mod:cloud")
        self.assertEqual([p.get("key") for p in cloud["parts"]], [None, "open:cloud"])          # its settings, then Exposure
        more = next(r for r in cloud["parts"][0]["rows"] if r.get("expand"))
        self.assertEqual((more["title"], more["expand"][0]["field"]["value"]), ("More", "nextcloud:30"))
        # a choice on a machine starts with what every machine has (Kiwi Server's ComboRow)
        dhcp = next(r for it in pages["items"] for p in it.get("parts") or [] for r in p.get("rows") or []
                    if (r.get("field") or {}).get("name") == "network.dhcp")
        self.assertEqual((dhcp["field"]["kind"], dhcp["field"]["value"], dhcp["field"]["options"][0]["label"]),
                         ("choice", "no", "Every machine: on"))
        self.assertEqual([(b["label"], b["style"]) for b in pages["buttons"]], [("Save", "suggested"), ("Save and apply", "")])
        # only what it sets itself: the rest hidden, and the sections left empty
        only = made_up_settings("quince", only=True)["parts"][0]
        self.assertEqual([it.get("heading") or it["key"] for it in only["items"]],
                         ["This machine", "base:Machine", "role", "base:LAN", "Its apps", "mod:cloud"])
        # what was typed wrong: its section is the one shown
        self.assertEqual(made_up_settings("quince", wrong={"network.dhcp": "yes or no"})["parts"][0]["at"], "base:LAN")
        # for every machine: Notifications with its test and the status page; Documents for audits
        every_ = made_up_settings(None, extras={"status": "/status"})["parts"][0]
        notify = next(it for it in every_["items"] if it.get("key") == "base:Notifications")["parts"][0]["rows"]
        self.assertEqual([r["go"] for r in notify if r.get("button_row")], ["tell-test", "/status"])
        self.assertEqual(every_["items"][-1]["key"], "base:Documents")
        self.assertIsNone(every_["only"])
        self.assertEqual(ui.settings_saved("quince", "1", True)[0]["rows"][0]["buttons"][0]["do"], "apply:quince")
        self.assertEqual(ui.settings_saved("quince", "", True), [])         # (Apply only when something waits)

    def test_the_page_draws_settings_as_one_form(self):
        class Ctx:
            tok = "<!--tok-->"
            open_details = False

            @staticmethod
            def act(do, label=""):
                return {"post": "/hosts/quince/settings"} if do.startswith("settings-") else {"href": do} if do.startswith("/") \
                    else {"post": "/run", "fields": {"action": do}}

            @staticmethod
            def slot(name, part):
                return "<!--%s-->" % name
        html = str(uihtml.draw(made_up_settings("quince")["parts"], Ctx()))
        # (no form in the form: a button that posts elsewhere names its own form, after the settings' one)
        self.assertEqual((html.count("<form") - html.count('<form id="xf'), html.count('class="adw-settings"')), (1, 1))
        self.assertLess(html.index("</form>"), html.index('<form id="xf'))
        self.assertLess(html.index('value="">Save</button>'), html.index('value="apply">Save and apply</button>'))  # Enter = Save
        self.assertIn('name="f:network.dhcp"', html)
        self.assertIn('<input type="hidden" name="shown:node.modules" value="1">', html)
        self.assertIn('data-sec="mod:games" hidden', html)
        everyone = str(uihtml.draw(made_up_settings(None, extras={"status": "/status"})["parts"], Ctx()))
        self.assertIn('<button form="xf0" class="adw-row button-row">', everyone)            # the test message, posted by its own form
        self.assertEqual(everyone.count("<form") - everyone.count('<form id="xf'), 1)

    def test_the_page_sends_back_nothing_it_did_not_change(self):
        """Every field of the page's Settings, sent back as drawn, is no change (form.changes): a switch that is off
        because nothing sets it, a choice with nothing set and nothing built in, an app's hidden settings."""
        import copy
        import html as htmlmod

        class Ctx:
            tok, open_details = "", False

            @staticmethod
            def act(do, label=""):
                return {"post": "/s"} if do.startswith("settings-") else {"href": "/x"}

            @staticmethod
            def slot(name, part):
                return ""
        for host in (None, "quince"):
            found = form.groups(SCHEMA, ["ucore", "debian"], copy.deepcopy(FLEET), host)
            page = str(uihtml.draw(ui.settings(found, host)["parts"], Ctx())).split("</form>")[0]
            sent = {}
            for m in re.finditer(r'<input([^>]*)>|<select[^>]*name="([^"]+)"[^>]*>(.*?)</select>|<textarea[^>]*name="([^"]+)"[^>]*>(.*?)'
                                 r'</textarea>', page, re.S):
                if m.group(1) is not None:
                    a = dict(re.findall(r'(\w[\w-]*)="([^"]*)"', m.group(1)))
                    if "name" in a and a.get("type") != "search" and (a.get("type") != "checkbox" or " checked" in m.group(1)):
                        sent.setdefault(htmlmod.unescape(a["name"]), []).append(htmlmod.unescape(a.get("value", "")))
                elif m.group(2):
                    opts = re.findall(r'<option value="([^"]*)"( selected)?', m.group(3))
                    sent.setdefault(m.group(2), []).append(next((o for o, sel in opts if sel), opts[0][0]))
                else:
                    sent.setdefault(m.group(4), []).append(htmlmod.unescape(m.group(5)))
            typed = {f["name"]: (sent.get("f:" + f["name"], []) if f["type"] == "modules" else sent["f:" + f["name"]][-1])
                     for g in found for f in g["fields"] if not f["secret"] and ("f:" + f["name"] in sent or f["type"] == "modules")}
            self.assertGreater(len(typed), 20)
            self.assertEqual(form.changes(found, typed), ({}, {}), host)

    def test_every_do_has_a_way_on_each_side_or_is_the_others(self):
        """What a button, a row, a tile or a menu entry does is looked up by each side in its own table: a `do` neither
        knows would be a dead button. Kiwi Server's table is in gui/kiwi-server-gui (ui_action), the page's in web.py
        (page_act); what only one side does is said here."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        whole_app = app
        app = app[app.index("    def ui_action(self"):app.index("    def ui_then(self")]
        # (what an area gives ui_draw as its own: `local={"show": …}`)
        app += "".join(m.group(0) for m in re.finditer(r'local=\{[^}]*\}', whole_app))
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
            page = fh.read()
        page = page[page.index("    def page_act(net"):page.index("    class PageCtx")]
        app_only = {"protect", "connect", "folder", "control-setup", "sync", "diff", "store-dialog", "sshca-trust", "apply-at",
                    "kept-on", "render-all", "build-all", "restore"}
        # (Settings' rows Kiwi Server's form draws with its own: the test message, Disks it has… beside Data disks)
        app += '"tell-test": "disks":' if "def model_row(self, r)" in whole_app and "DisksDialog(self.win, self.scope" in whole_app else ""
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
        # the page asks with its own alert dialog, as Kiwi Server (heading, body, the verb; red where it removes)
        ctl = str(uihtml.draw(ui.controllers(made_up_net(side="page"))["parts"], Ctx()))
        self.assertNotIn("confirm(", html + ctl)
        self.assertIn('data-ask="[&quot;Remove office-laptop?&quot;, &quot;It can no longer open the secret store.&quot;, '
                      '&quot;Remove&quot;, true]"', ctl)
        self.assertIn('<dialog id="adw-alert"', uihtml.ALERT)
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
            # (this checkout's kiwiserver for madeup.nbde, not one installed elsewhere)
            fh.write("import sys\nsys.path.insert(0, %r)\n" % os.path.join(ROOT, "lib")
                     + tour["STAND_IN"] % {"here": os.path.join(ROOT, "tests", "drills"), "bin": tour["BIN"],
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
        status, body = case.ask("/devices")              # Devices: Kiwi Server's groups as tables
        self.assertEqual(status, 200)
        self.assertIn('<section class="adw-group adw-grid" id="tbl-devices">', body)
        self.assertIn('<section class="adw-group adw-grid" id="tbl-desktops">', body)
        self.assertNotIn("Connect this controller", body)
        self.assertIn("<h2>Devices on your VPN</h2>", case.ask("/devices?look=classic")[1])
        status, body = case.ask("/help")                 # Help: Kiwi Server's documentation and the page's glossary
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Glossary</h2>', body)
        self.assertIn('data-go="https://github.com/derlocke-ng/kiwi-server/blob/main/docs/using.md"', body)
        status, body = case.ask("/activity")             # the audit log: its filters, a group a day
        self.assertEqual(status, 200)
        self.assertIn('<nav class="adw-linked"><a class="adw-btn on" href="/activity?show=all"', body)
        status, body = case.ask("/modules")              # Module sources: the list, the form to add one
        self.assertEqual(status, 200)
        self.assertIn('<form class="adw-form" method="post" action="/modules/add">', body)
        self.assertIn('<input name="url" placeholder="https://…"', body)
        status, body = case.ask("/unlock")               # NBDE: the power cut, each machine with its switch
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Each machine</h2>', body)
        self.assertIn('class="adw-switch on" role="switch"', body)
        self.assertIn('name="action" value="ring-on"', body)
        self.assertIn('<details class="adw-exp" id="machine-papaya">', body)
        self.assertIn("Network-Bound Disk Encryption", case.ask("/unlock?look=classic")[1])
        status, body = case.ask("/recovery")             # Recovery: readiness, then each scenario to open
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Readiness</h2>', body)
        self.assertIn('<details class="adw-exp" id="case-machine">', body)
        status, body = case.ask("/settings")             # Settings: Kiwi Server's sections beside the one looked at, one form
        self.assertEqual(status, 200)
        self.assertIn('<form class="adw-settings" method="post" action="/settings"', body)
        self.assertIn('data-sec="base:Notifications"', body)
        self.assertIn('<form id="ksdocs" method="get" action="/settings/documents.zip">', body)
        import yaml                         # (papaya in the fleet file too, as the made-up listing has it)
        with open(case.f.path) as fh:
            fleet = yaml.safe_load(fh)
        fleet["hosts"]["papaya"] = {}
        with open(case.f.path, "w") as fh:
            yaml.safe_dump(fleet, fh)
        status, body = case.ask("/hosts/papaya/settings?section=base:LAN")
        self.assertEqual(status, 200)
        self.assertIn('class="adw-vs"', body)
        self.assertIn('<a href="/hosts/papaya/settings" class="on" aria-current="page">', body)
        self.assertIn('<div class="adw-spage adw-col" id="s-base-LAN" data-sec="base:LAN">', body)       # (the one asked for)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        from unittest import mock
        saved = []                          # (the same handler as the page's own form: only what changed is written)
        with mock.patch.object(case.c, "save_settings", lambda host, changes, user="admin": saved.append((host, changes)) or ["x"]):
            code, where = case.ask("/hosts/papaya/settings", {"csrf": csrf, "then": "", "f:timezone": "Europe/Paris"})[:2]
        self.assertEqual((code, where), (303, "/hosts/papaya/settings?saved=1"))
        self.assertEqual(saved, [("papaya", {("timezone",): "Europe/Paris"})])
        self.assertIn("Saved.", case.ask(where)[1])
        self.assertIn('<div class="settings', case.ask("/hosts/papaya/settings?look=classic")[1] + '<div class="settings')
        status, body = case.ask("/find?q=controllers")
        self.assertEqual(status, 200)
        self.assertIn('"href": "/controllers"'.replace(" ", ""), body.replace(" ", ""))
        status, body = case.ask("/controllers?look=classic")
        self.assertIn('<div class="gh" id="lost"><h2>Lost controller</h2>', body)


if __name__ == "__main__":
    unittest.main()
