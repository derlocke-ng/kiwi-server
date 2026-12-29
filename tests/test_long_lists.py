"""Long lists, the same on every page and in Kiwi Server (ui.long_lists, backlog 396): nothing of a short list changes; from nine rows on
a search, with what needs somebody on top; 50 rows and Show 50 more; a form's settings that are not shown are sent as they were. And the
network map's boxes per site (picture.sites)."""
import json
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "tests")]

import test_kiwiserver as tk  # noqa: E402
from kiwiserver import picture, ui, uihtml, util  # noqa: E402


class Ctx:
    """What the page gives its drawing: a link for an address, a post for all else."""
    tok, outside, here, open_details = '<input type="hidden" name="csrf" value="x">', None, None, False
    refused = ()

    def act(self, do, _label=""):
        return {"href": do} if do and do.startswith("/") else {"post": "/do", "fields": {"do": do or ""}}

    def slot(self, *_a):
        return ""


def place(n, **more):
    return {"key": "accounts", "parts": [ui.group("Accounts", [ui.row("p%03d" % i, "Person %d" % i) for i in range(n)], **more)]}


def titles(part):
    return [r["title"] for r in part["rows"]]


class GroupTest(unittest.TestCase):
    def test_a_short_list_is_as_it_was(self):
        for n in (0, 1, 8):
            p = place(n)
            self.assertEqual(ui.long_lists(p, "/accounts"), p)
            self.assertNotIn("search", str(uihtml.draw(ui.long_lists(p, "/accounts")["parts"], Ctx())))

    def test_from_nine_rows_on_it_has_a_search_and_from_51_on_the_button(self):
        for n, shown in ((9, 9), (50, 50), (51, 50)):
            g = ui.long_lists(place(n), "/accounts")["parts"][0]
            self.assertEqual(g["long"]["search"]["name"], "q-accounts")
            self.assertEqual(len([r for r in g["rows"] if not r.get("more")]), shown)
            self.assertEqual([r["title"] for r in g["rows"] if r.get("more")], ["Show 1 more"] if n == 51 else [])

    def test_the_button_leads_to_50_more_and_the_search_starts_over(self):
        g = ui.long_lists(place(260), "/accounts")["parts"][0]
        self.assertEqual((g["rows"][-1]["title"], g["rows"][-1]["more"], g["rows"][-1]["go"]),
                         ("Show 50 more", "50 of 260", "/accounts?n-accounts=100"))
        g = ui.long_lists(place(260), "/accounts", {"n-accounts": "250", "auto": "1", "q-other": "x"})["parts"][0]
        self.assertEqual((len(g["rows"]), g["rows"][-1]["title"], g["rows"][-1]["go"]), (251, "Show 10 more", "/accounts?n-accounts=300&q-other=x"))
        self.assertEqual(g["long"]["search"]["keep"], {"q-other": "x"})
        for silly in ("-5", "abc", "0", "1e9", "²"):
            self.assertEqual(len(ui.long_lists(place(260), "/accounts", {"n-accounts": silly})["parts"][0]["rows"]), 51, silly)

    def test_the_search_finds_every_word_in_any_order(self):
        g = ui.long_lists(place(260), "/accounts", {"q-accounts": "PERSON p01"})["parts"][0]
        self.assertEqual(titles(g), ["p%03d" % i for i in range(10, 20)])
        g = ui.long_lists(place(260), "/accounts", {"q-accounts": "nobody"})["parts"][0]
        self.assertEqual((titles(g), g["long"]["search"]["q"]), (["No match"], "nobody"))

    def test_what_needs_somebody_is_on_top_and_what_follows_a_row_stays_with_it(self):
        rows = [ui.row("m%02d" % i, dot="ok") for i in range(70)]
        rows[60] = ui.row("m60", dot="bad")
        rows.insert(61, ui.row("m60: rebuilt, waiting", follows=True))
        rows[10] = ui.row("m10", pills=[("late", "warn")])
        rows[11] = ui.row("m11", pills=[("disabled", "warn")], needs=False)
        g = ui.long_lists({"key": "backups", "parts": [ui.group("Machines", rows)]}, "/backups")["parts"][0]
        self.assertEqual(titles(g)[:4], ["m10", "m60", "m60: rebuilt, waiting", "m00"])
        self.assertEqual((len(g["rows"]), g["rows"][-1]["more"]), (52, "50 of 70"))

    def test_overview_has_no_search(self):
        p = {"key": "home", "parts": [ui.group("Problems", [ui.row("m%d" % i, dot="bad") for i in range(60)], key="problems")]}
        g = ui.long_lists(p, "/")["parts"][0]
        self.assertEqual((g["long"]["search"], g["rows"][-1]["go"]), (None, "/?n-problems=100"))


class MoreListsTest(unittest.TestCase):
    """Recovery plan, Controllers and Activity."""
    def test_a_list_that_is_longer_in_every_network(self):
        rep = lambda n, how: {"checks": [{"id": "d%d" % i, "ok": i > 3, "title": "Backup of m%d" % i, "line": "x", "fix": ""} for i in range(n)],     # noqa: E731
                              "cases": [{"id": "c%d" % i, "title": "Case %d" % i, "auto": "x", "how": [{"label": "Step %d" % s} for s in range(how if i == 0 else 2)]}
                                        for i in range(9)]}
        few = ui.recovery(rep(19, 20))
        self.assertEqual(ui.long_lists(few, "/recovery"), few)
        checks, cases = ui.long_lists(ui.recovery(rep(60, 119)), "/recovery", {"n-case-c0": "100"})["parts"]
        self.assertEqual((checks["long"]["search"]["name"], checks["rows"][-1]["more"]), ("q-readiness", "50 of 60"))
        self.assertNotIn("long", cases)
        inner = cases["rows"][0]["expand"]
        self.assertEqual((len(inner), inner[-1]["title"], inner[-1]["go"]), (101, "Show 20 more", "/recovery?n-case-c0=150"))
        self.assertIn('<div class="adw-exp-in" data-list="case-c0">', str(uihtml.draw([cases], Ctx())))

    def test_controllers_keeps_its_settings_under_the_list(self):
        c = [{"name": "c%02d" % i, "words": "", "kind": "computer", "removable": True} for i in range(70)]
        net = {"machines": [], "info": {}, "controllers": c, "keys": "hybrid", "side": "page"}
        g = next(p for p in ui.long_lists(ui.controllers(net), "/controllers")["parts"] if p.get("title") == "Controllers")
        self.assertEqual((g["rows"][49]["title"], [r["title"] for r in g["rows"][50:]]), ("c49", ["Show 20 more", "Controller keys"]))
        g = next(p for p in ui.long_lists(ui.controllers(net), "/controllers", {"q-controllers": "c69"})["parts"] if p.get("title") == "Controllers")
        self.assertEqual(titles(g), ["c69", "Controller keys"])

    def test_activity_stays_in_its_order_and_keeps_its_filter(self):
        def log(n):
            return {"key": "activity", "parts": [ui.group("Day %d" % d, [ui.row("e%d-%d" % (d, i), "anna", needs=False, pills=[("failed", "bad")] if i == 40 else [])
                                                                     for i in range(n)], list="activity", few=ui.STEP) for d in range(3)]}
        self.assertEqual(ui.long_lists(log(16), "/activity"), log(16))
        many = ui.long_lists(log(45), "/activity", {"show": "failed"})["parts"][0]
        self.assertEqual([len(p["rows"]) for p in many["parts"]], [45, 5, 1])
        self.assertEqual(many["parts"][0]["rows"][40]["title"], "e0-40")
        self.assertEqual(many["parts"][-1]["rows"][0]["go"], "/activity?n-activity=100&show=failed")
        self.assertEqual(many["long"]["search"]["keep"], {"show": "failed"})
        found = ui.long_lists(log(45), "/activity", {"q-activity": "2-3"})["parts"][0]["parts"]
        self.assertEqual([p["title"] for p in found], ["Day 2"])


class FormTest(unittest.TestCase):
    """Access rules: a machine that is not shown keeps what its group may open there."""
    def rules(self, n=120):
        names = ["m%03d" % i for i in range(n)]
        machines = [{"name": x, "services": ["cloud", "git"] if i % 2 else ["dns"], "admin": [], "tor": [], "master": False} for i, x in enumerate(names)]
        reach = {x: {"whole": i % 7 == 0, "services": ["git"] if i % 7 and i % 3 == 1 and i % 2 else [], "ports": []} for i, x in enumerate(names)}
        words = [x for x, o in reach.items() if o["whole"]] + ["git." + x for x, o in reach.items() if o["services"]] + ["kiwi2"]
        return {"machines": machines, "masters": ["gate"], "who": [{
            "name": "family", "kind": "group", "range": "10.9.3.0/24", "says": "some", "devices": [], "peers": True, "internet": False, "admin": False,
            "reach": words, "block": ["dns.m118", "cloud.m001", "internet"],            # (one on the last machine: not among the first 50)
            "open": {"all": False, "apps": False, "machines": reach, "other": ["kiwi2"]}}]}

    def sent(self, html):
        """What a browser sends of this form: every field that is switched on or typed."""
        out = {}
        for tag in re.findall(r"<input [^>]*>", html):
            a = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
            if a.get("type") == "checkbox" and not re.search(r"\schecked", tag) or a.get("type") == "search" or not a.get("name"):
                continue
            self.assertNotIn(a["name"], out)
            out[a["name"]] = a.get("value", "yes")
        for name, options in re.findall(r'<select [^>]*name="([^"]*)"[^>]*>(.*?)</select>', html, re.S):
            self.assertNotIn(name, out)
            out[name] = (re.findall(r'<option value="([^"]*)"[^>]*\sselected', options) or re.findall(r'<option value="([^"]*)"', options))[0]
        return out

    def test_a_save_changes_nothing_that_is_not_shown(self):
        rules = self.rules()
        full = ui.access(rules)
        before = ui.access_changes(rules, self.sent(str(uihtml.draw(full["parts"], Ctx()))))
        self.assertEqual(before["family"]["reach"][-1], "kiwi2")
        self.assertEqual(set(before["family"]["block"]), {"dns.m118", "cloud.m001", "internet"})
        for view in ({}, {"q-who-family": "m11"}, {"q-who-family": "nothing"}, {"n-who-family": "100"}, {"q-who-family": "git", "n-who-family": "100"}):
            html = str(uihtml.draw(ui.long_lists(full, "/access", view)["parts"], Ctx()))
            got = ui.access_changes(rules, self.sent(html))
            self.assertEqual({k: sorted(v) if k in ("reach", "block") else v for k, v in got["family"].items()},
                             {k: sorted(v) if k in ("reach", "block") else v for k, v in before["family"].items()}, view)
        html = str(uihtml.draw(ui.long_lists(full, "/access")["parts"], Ctx()))
        self.assertLess(html.count("<details"), 60)
        self.assertRegex(html, r'<input type="search" name="q-who-family"[^>]* form="xf\d+">')       # (no form in a form)
        form = html[html.index("<form class=\"adw-sheet"):html.index("</form>")]
        self.assertEqual(form.count("<form"), 1)

    def test_who_may_only_read_the_rules_searches_them_too(self):
        class Reads(Ctx):
            def __init__(self):
                self.act = mock.Mock(side_effect=lambda do, _label="": {"href": do} if do.startswith("/") else None, refused={"access-save": "manage"})
        long, short = (str(uihtml.draw(ui.long_lists(ui.access(self.rules(n)), "/access")["parts"], Reads())) for n in (120, 5))
        self.assertIn("<fieldset", short)
        self.assertNotIn("<fieldset", long)
        for tag in re.findall(r"<(?:input|select|textarea|button) [^>]*>", long):
            self.assertEqual("disabled" in tag, 'type="search"' not in tag and not re.search('name="[qn]-', tag), tag)

    def test_a_machine_is_found_by_its_service(self):
        g = next(p for p in ui.long_lists(ui.access(self.rules()), "/access", {"q-who-family": "dns"})["parts"][0]["parts"] if p.get("key") == "who:family")
        self.assertEqual(g["rows"][-1].get("field", {}).get("kind"), "hidden")
        self.assertIn("50 of 60", [r.get("more") for r in g["rows"]])

    def test_what_is_typed_stays_in_kiwi_server(self):
        rules = self.rules()
        full = ui.access(rules)
        typed = {"m.family.m119": "yes", "p.family": "m001:22", "apps.family": None, "peers.family": "no", "s.family.m119.git": "block"}
        parts = ui.with_typed(full["parts"], {k: v for k, v in typed.items() if v})
        fields = {}

        def walk(ps):
            for p in ps:
                walk(p.get("parts") or [])
                for r in p.get("rows") or []:
                    for x in [r] + list(r.get("expand") or []):
                        if x.get("field"):
                            fields[x["field"]["name"]] = x["field"]["value"]
        walk(ui.long_lists(dict(full, parts=parts), "/access")["parts"])
        self.assertEqual([fields[k] for k in typed], ["yes", "m001:22", False, "no", "block"])


def hosts(n):
    """papaya with backups on fig already, and `n` more it could back up to; m3 is a backup server."""
    names = ["papaya", "fig"] + ["m%d" % i for i in range(n)]
    return [{"name": x, "hostname": x + ".home", "role": "node", "phase": "applied", "sites": [], "backs_up_to": ["fig"] if x == "papaya" else [],
             "modules": ["backup"] if x == "papaya" else ["backup-server"] if x in ("fig", "m3") else []} for x in names]


class BackUpToTest(tk.WebBase):
    """Back up to… (backlog 710): from five machines on, one entry in the ⋮ and a list (from nine on with the search); fewer stay in the ⋮."""

    @staticmethod
    def net(n):
        return {"machines": [dict(h, standby_of="") for h in hosts(n)], "info": {"hosts": hosts(n)}}

    def test_one_entry_from_five_machines_on(self):
        few = ui.backup_places(self.net(4), "papaya")
        self.assertEqual([e["label"] for e in few], ["Back up to %s too" % n for n in ("m3", "m0", "m1", "m2")])
        many, = ui.backup_places(self.net(5), "papaya")
        self.assertEqual((many["label"], many["do"], many["ask"]), ("Back up to…", "/backups/papaya/to", None))
        place = ui.backup_to_place(self.net(60), "papaya")
        rows = place["parts"][0]["rows"]
        self.assertEqual((len(rows), rows[0]["title"], rows[0]["sub"], rows[1]["sub"]),
                         (60, "m3", "It is a backup server already", "It gets the app Backup server"))
        g = ui.long_lists(place, "/backups/papaya/to", {"q-to": "m42"})["parts"][0]
        self.assertEqual(titles(g), ["m42"])
        yes, = g["rows"][0]["buttons"]
        self.assertEqual((yes["do"], yes["ask"][0], yes["ask"][2]), ("backup-to:m42:papaya", "Back up papaya to m42?", "Back up"))
        self.assertEqual(ui.backup_to_place(self.net(0), "papaya")["parts"][0]["kind"], "status")

    def test_the_list_on_the_page(self):
        self.assertNotIn("backup server already", str(self.ask("/backups/papaya/to")[1]))       # (nobody logged in: the login page)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        tk.TestWeb.wait_look(self)
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps({"hosts": hosts(60)}))
        code, body = self.ask("/backups/papaya/to")[:2]
        self.assertEqual((code, body.count("Back up papaya to "), 'name="q-to"' in body, "Show 10 more" in body), (200, 50, True, True))
        body = self.ask("/backups/papaya/to?q-to=m42")[1]
        self.assertEqual((body.count("Back up papaya to "), "Back up papaya to m42?" in body), (1, True))
        self.assertRegex(body, r'name="action" value="backup-to"')
        self.assertRegex(body, r'name="module" value="m42"')
        self.assertEqual(self.ask("/backups/nobody/to")[0], 404)


class TablesTest(unittest.TestCase):
    def table(self, sizes, **more):
        groups = [{"title": s, "slug": s, "n": n, "machines": ["%s%d" % (s, i) for i in range(n)], "desktops": [],
                   "rows": [{"name": "%s%d" % (s, i), "state": ("OK", "ok", "")} for i in range(n)]} for s, n in sizes]
        return dict({"kind": "table", "groups": groups, "filter": {"q": "", "placeholder": "Filter"}, "empty": ""}, **more)

    def test_machines_shows_50_of_all_sites_and_ticks_only_those(self):
        t = self.table((("a", 30), ("b", 30), ("c", 5)))
        t["groups"][2]["rows"][4]["state"] = ("unreachable", "bad", "")
        cut = ui.long_lists({"key": "machines", "parts": [t]}, "/machines", {"q": "x"})["parts"][0]
        self.assertEqual([(g["title"], g["n"], len(g["rows"])) for g in cut["groups"]], [("c", 5, 1), ("a", 30, 30), ("b", 30, 19)])
        self.assertEqual(cut["groups"][0]["machines"], ["c4"])
        self.assertEqual((cut["more"]["more"], cut["more"]["go"]), ("50 of 65", "/machines?n-machines=100&q=x"))
        small = {"key": "machines", "parts": [self.table((("a", 30), ("b", 20)))]}
        self.assertEqual(ui.long_lists(small, "/machines"), small)

    def test_a_table_without_a_filter_gets_the_search(self):
        t = self.table((("", 12),), filter=None, mark="desktops", title="Desktops")
        got = ui.long_lists({"key": "devices", "parts": [t]}, "/devices", {"q-desktops": "1"})["parts"][0]
        self.assertEqual((got["filter"]["name"], got["filter"]["q"], [r["name"] for r in got["groups"][0]["rows"]]), ("q-desktops", "1", ["1", "10", "11"]))

    def test_services_is_long_by_its_machines(self):
        def of(machines, each):
            return {"key": "services", "parts": [{"kind": "note", "text": "x"}] + [
                ui.group("m%02d" % m, [ui.row("s%d" % s, dot="bad" if m == 11 else "ok") for s in range(each)], list="services") for m in range(machines)]}
        self.assertEqual(ui.long_lists(of(8, 5), "/services"), of(8, 5))
        many = ui.long_lists(of(12, 5), "/services")["parts"][1]
        self.assertEqual((many["kind"], many["parts"][0]["title"], len(many["parts"]), many["parts"][-1]["rows"][0]["more"]), ("many", "m11", 11, "50 of 60"))
        found = ui.long_lists(of(12, 5), "/services", {"q-services": "m03 s1"})["parts"][1]
        self.assertEqual([(p["title"], titles(p)) for p in found["parts"]], [("m03", ["s1"])])


class MapTest(unittest.TestCase):
    def machines(self, sites, each):
        return [{"name": "s%dn%d" % (s, i), "state": "ok", "up": True, "cap": "node", "site": "site%d" % s if s else "home"} for s in range(sites) for i in range(each)]

    def test_single_machines_while_they_are_few(self):
        few = self.machines(5, 6)
        self.assertEqual(picture.sites(few), few)

    def test_a_box_per_site_which_opens(self):
        ms = self.machines(5, 7)
        ms[8].update(state="down", up=False)
        boxes = picture.sites(ms)
        self.assertEqual([(b["title"], b["cap"], b["state"], b["opens"]) for b in boxes[:2]],
                         [("Site1", "1 of 7 unreachable", "down", "site1"), ("On site", "7 machines", "ok", "home")])
        opened = picture.sites(ms, "site1")
        self.assertEqual(([m["name"] for m in opened[:7]], opened[8]["opens"]), (["s1n%d" % i for i in range(7)], "home"))
        self.assertEqual(opened[7]["opens"], "")
        lay = picture.layout({"name": "gate", "state": "ok", "cap": "master"}, opened, (), [{"name": "kiwi2", "cap": "", "state": "", "reach": ["s1n2", "cloud.s3n1"]}],
                             width=1400)
        self.assertEqual([z["label"] for z in lay["zones"]], ["Site1 · over the Internet", "Sites"])
        self.assertEqual({b["title"] if b["kind"] == "site" else b["name"] for b in lay["boxes"] if b["reached"]}, {"s1n2", "Site3"})

    def test_a_site_with_too_many_machines_leads_to_the_table(self):
        ms = self.machines(2, 31)
        self.assertEqual([b.get("lists") for b in picture.sites(ms, "site1")], ["home", "site1"])

    def test_sites_without_room_are_one_box(self):
        ms = self.machines(20, 2)
        ms[39].update(state="bad")
        boxes = picture.sites(ms, "", picture.room(340))
        self.assertEqual((len(boxes), boxes[0]["title"], boxes[-1]["title"], boxes[-1]["cap"], boxes[-1]["lists"]),
                         (9, "Site19", "12 more sites", "24 machines", ""))
        self.assertEqual([b.get("title") for b in picture.sites(ms, "site15", 8)][-3:], ["Site5", "Site15", "12 more sites"])

    def test_a_click_moves_no_box(self):
        """The owner's session, 29 Dec 2026: closed by size, opened problems first, so everything jumped."""
        ms = self.machines(42, 7)
        for n, state in ((9, "down"), (100, "warn"), (200, "bad"), (201, "down")):
            ms[n].update(state=state, up=state == "warn")
        nets = [{"name": "kiwi2", "cap": "", "state": "", "theirs": ["damson"]}]
        for width, narrow in ((1400, False), (340, True)):
            def boxes(opened):
                lay = picture.layout({"name": "gate", "state": "ok", "cap": "master"}, picture.sites(ms, opened, picture.room(width, nets, opened)), (), nets,
                                     width=width, narrow=narrow)
                return [b for b in lay["boxes"] if b["kind"] == "site"]
            closed = boxes("")
            self.assertEqual([b["title"] for b in closed[:4]], ["Site28", "Site1", "Site14", "On site"])
            self.assertRegex(closed[-1]["title"], r"^\d+ more sites$")
            for opened in ("site28", "home", "site3"):
                now = boxes(opened)
                self.assertEqual([(b["title"], b["cap"]) for b in now], [(b["title"], b["cap"]) for b in closed])
                self.assertEqual(len({(a["x"] - b["x"], a["y"] - b["y"]) for a, b in zip(now, closed)}), 1, opened)    # (all of them aside, none past another)

    def test_a_new_state_moves_no_box_until_overview_is_opened_again(self):
        ms = self.machines(12, 3)
        before = picture.site_order(ms)
        ms[35].update(state="down")
        self.assertEqual(picture.site_order(ms, before), before)
        self.assertEqual(picture.site_order(ms)[0], "site11")
        self.assertEqual(picture.site_order(ms + [{"name": "x", "state": "bad", "site": "new"}], before), before + ["new"])
        self.assertEqual(picture.site_order(ms[3:], before), before[1:])


if __name__ == "__main__":
    unittest.main()
