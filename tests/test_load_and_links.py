"""UI build 2 (26 Dec 2026): the Load bars that say what they show and a state pill shown whole (backlog 521 C, the owner:
"we take proposal C"), the rows of a machine's Overview tab and the Apps chips on Machines that lead to where their
setting is set (514 step 2), Overview's Waiting for unlock and the Network card's targets as data for Kiwi (527), and the
words 527 decided (Power on, Kiwi, Use old key)."""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_ui import made_up_net  # noqa: E402
from kiwiserver import areas, facts, machtable, ui, uihtml  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*path):
    with open(os.path.join(ROOT, *path)) as fh:
        return fh.read()


class Ctx:
    """What a page's draw needs of it: every `do` as a link."""
    tok = ""

    @staticmethod
    def act(go, label=""):
        return {"href": go} if go and go.startswith("/") else {"post": "/run"}


def rows_of(place):
    return {r["name"]: r for g in place["parts"][0]["groups"] for r in g["rows"]}


def machine(net, name):
    return next(m for m in net["machines"] if m["name"] == name)


class TheLoad(unittest.TestCase):
    def test_three_bars_each_under_its_word_and_a_line_where_the_column_is_left_out(self):
        rows = rows_of(ui.machines(made_up_net()))
        sorbet = rows["sorbet"]
        self.assertEqual([w for w, _x in sorbet["use"]], ["CPU", "RAM", "Disk"])
        self.assertEqual(sorbet["load"], "CPU 10 % · RAM 32 % · Disk 23 %")
        self.assertEqual(ui.LOAD_HEADS, ("CPU", "RAM", "DISK"))
        self.assertEqual(next(c for c in ui.MACHINE_COLS if c[0] == "use")[1], "CPU RAM DISK")
        # one that reported no memory: its place stays, so the other bars stand under their words
        self.assertEqual(ui.load_of({"load": [1.0], "cpus": 4, "disks": [{"used": 1, "size": 2}]}),
                         [("CPU", .25), ("RAM", None), ("Disk", .5)])
        self.assertEqual(ui.load_of({}), [])
        self.assertEqual(rows["medlar"]["load"], "")                    # (no report: no line)

    def test_the_page_draws_the_words_the_line_and_the_whole_pill(self):
        html = uihtml.table(ui.machines(made_up_net())["parts"][0], Ctx())
        self.assertIn('<span class="ks-mh">CPU</span><span class="ks-mh">RAM</span><span class="ks-mh">DISK</span>', html)
        self.assertIn('<span class="caption dim c-load">CPU 10 % · RAM 32 % · Disk 23 %</span>', html)
        self.assertIn("hide-narrow-use", html)          # (the line shows where the column is left out)
        phone = uihtml.CSS[uihtml.CSS.index("@media (max-width:760px){\n.adw-shell .top"):]
        self.assertIn(".adw-tr .ks-pill{max-width:100%;white-space:normal", phone)      # (was cut: "waiting for unl…")
        self.assertNotIn("ks-pill{max-width:100%;overflow:hidden;text-overflow:ellipsis", phone)
        self.assertIn(".hide-narrow-use .c-load{display:block;grid-column:2/-1", phone)

    def test_the_apps_chips_lead_to_its_apps(self):
        rows = rows_of(ui.machines(made_up_net()))
        self.assertEqual(rows["papaya"]["parts_go"], "/hosts/papaya?tab=settings&section=parts")
        html = uihtml.table(ui.machines(made_up_net())["parts"][0], Ctx())
        self.assertIn('<a class="c-parts" href="/hosts/papaya?tab=settings&amp;section=parts"', html)


class OverviewTabLeadsThere(unittest.TestCase):
    """514 step 2: each row of a machine's Overview tab that states a setting leads to where it is set (the list,
    notes/set-where-shown-2026-12-26.md); a muted warning has Unmute."""

    def test_restart_scheduled_leads_to_the_maintenance_window(self):
        m = {"name": "papaya", "engine": {"state": "held", "held": ["nextcloud"], "window": "Sun 03:30"}}
        own = ui.engine_row(m, listed=False)
        self.assertEqual(own["go"], "/hosts/papaya?tab=settings&section=base:OS%20updates")
        self.assertEqual([b["label"] for b in own["buttons"]], ["Restart now"])          # (nothing else moved)
        self.assertIsNone(ui.engine_row(m)["go"])                                        # (Overview's list: as before)

    def test_suspended_leads_to_suspend_from_and_without_wake_on_lan_to_that(self):
        net = made_up_net()
        m = machine(net, "guava")
        m.update(state="asleep", ok=False, wol=False, details=[{"title": "Suspended", "line": "Until 07:00", "info": "x"}])
        r = next(p for p in ui.machine_overview(m) if p.get("kind") == "group" and p["rows"] and p["rows"][0]["title"] == "Suspended")["rows"][0]
        self.assertEqual(r["go"], "/hosts/guava?tab=settings&section=base:Machine")
        self.assertEqual([(b["label"], b["do"]) for b in r["buttons"]], [("Wake-on-LAN", "/hosts/guava?tab=settings&section=base:LAN")])
        m["wol"] = True
        r = next(p for p in ui.machine_overview(m) if p.get("kind") == "group" and p["rows"] and p["rows"][0]["title"] == "Suspended")["rows"][0]
        self.assertEqual([b["label"] for b in r["buttons"]], ["Power on"])
        # off on demand: no field sets it (on_demand), so nothing leads anywhere
        m.update(wol=False, details=[{"title": "Off", "line": "Runs on demand", "info": ""}])
        r = next(p for p in ui.machine_overview(m) if p.get("kind") == "group" and p["rows"] and p["rows"][0]["title"] == "Suspended")["rows"][0]
        self.assertEqual((r.get("go"), r["buttons"]), (None, []))

    def test_the_unlock_notes_lead_to_disk_unlock(self):
        now = time.time()
        _s, _p, notes = facts.assess({"encryption": "key", "self_unlock": {"until": now + 3600}, "uptime": 99999}, now=now)
        said = {d["title"]: d for d in facts.details(notes)}
        self.assertEqual(said["Disk encryption"]["go"], "/unlock")
        self.assertEqual(said["Self-unlock"]["go"], "/unlock")
        self.assertEqual(ui.note_row(said["Disk encryption"], "lime")["go"], "/unlock")
        self.assertNotIn("go", said.get("Certificates") or {})          # (a fact without a setting: as before)

    def test_a_muted_warning_has_unmute(self):
        _s, problems, notes = facts.assess({"os": "Fedora CoreOS", "uptime": 99999}, quiet=("clock",))
        muted = [d for d in facts.details(notes) if d.get("quiet")]
        self.assertEqual([d["quiet"] for d in muted], ["clock"])
        r = ui.note_row(muted[0], "lime")
        self.assertEqual([(b["label"], b["do"]) for b in r["buttons"]], [("Unmute", "unmute:lime:clock")])
        self.assertEqual(ui.muted({"key": "memory", "title": "Memory"})["quiet"], "memory")       # (Mute's own note, at once)
        self.assertEqual(ui.note_row({"title": "Certificates", "line": "x"}, "lime")["buttons"], [])

    def test_a_data_disk_has_disks(self):
        g = ui.disks_group([{"name": "sdb", "model": "Data", "size": 2e12, "is": "data", "mounts": ["/mnt/data"]},
                            {"name": "sdc", "size": 1e12, "is": "empty"}, {"name": "sda", "size": 5e11, "is": "system"}], "lime")
        self.assertEqual([[(b["label"], b["do"]) for b in r["buttons"]] for r in g["rows"]],
                         [[("Disks…", "disks:lime")], [("Use for data…", "disks:lime")], []])

    def test_each_new_way_is_there_on_both_sides(self):
        page = read("lib", "kiwiserver", "web.py")
        app = read("gui", "kiwi-server-gui")
        self.assertIn('"unmute": {"post": "/hosts/%s/unquiet"', page)
        self.assertIn('"unmute": lambda: self.leave_out(rest.split(":")[0], host, on=False)', app)
        from kiwiserver import may
        self.assertEqual(may.ROUTES.get("POST:/hosts/{name}/unquiet"), may.ROUTES.get("POST:/hosts/{name}/quiet"))


class ForKiwi(unittest.TestCase):
    """/api/home equals the page's Overview (527, the Kiwi app session, 26 Dec 2026)."""

    def test_waiting_for_unlock_first_after_the_banner(self):
        net = made_up_net(checked=1)
        for name in ("lime", "guava"):
            machine(net, name).update(table_state="unlock", locked=True)
        got = json.loads(json.dumps(ui.home_json(net)))
        self.assertEqual(list(got)[:4], ["sub", "locked", "banner", "waiting"])
        self.assertEqual(sorted(w["machine"] for w in got["waiting"]), ["guava", "lime"])
        self.assertEqual(got["waiting"][0]["buttons"][0], {"label": "Unlock disk", "do": "run:unlock:%s" % got["waiting"][0]["machine"], "ask": None})
        self.assertTrue(got["waiting"][0]["text"])
        self.assertEqual(got["waiting_all"]["label"], "Unlock all")
        self.assertTrue(got["waiting_all"]["do"].startswith("unlock-all:"))
        machine(net, "guava").update(table_state="ok", locked=False)
        one = ui.home_json(net)
        self.assertEqual((len(one["waiting"]), one["waiting_all"]), (1, None))
        self.assertEqual(ui.home_json(made_up_net(checked=1))["waiting"], [])

    def test_a_waiting_machine_is_not_a_problem_too(self):
        # one fact once: the page lists a machine that waits for unlock under Waiting for unlock, not under Problems
        net = made_up_net(checked=1)
        machine(net, "lime").update(table_state="unlock", locked=True)
        self.assertIn("lime", [h for h, _ in ui.numbers(net["machines"])["attention"]])     # it has a problem to leave out
        got = ui.home_json(net)
        self.assertEqual([w["machine"] for w in got["waiting"]], ["lime"])
        self.assertNotIn("lime", [p["machine"] for p in got["problems"]])
        page = {x.get("key"): x for x in ui.home(net)["parts"] if x.get("key")}
        self.assertEqual(sorted({p["machine"] for p in got["problems"]}),
                         sorted({r.get("machine") or r["title"] for r in (page.get("problems") or {}).get("rows") or []}))
        machine(net, "lime").update(table_state="ok", locked=False)
        self.assertEqual(ui.home_json(net)["waiting"], [])

    def test_each_fact_of_the_network_card_says_where_it_is_set(self):
        got = {f["label"]: f["to"] for f in ui.home_json(made_up_net(checked=1))["facts"]}
        self.assertEqual(got["Domain"], "/settings?section=base:Machine")
        self.assertEqual(got["Master"], "/hosts/sorbet")
        self.assertIn("VPN subnet", got)


    def test_the_answer_to_a_save_says_what_the_page_says(self):
        self.assertEqual(ui.saved_said("papaya", "1", True, True), "papaya takes it within a minute")
        self.assertEqual(ui.saved_said(None, "1", True, True), "The machines take it within a minute")
        self.assertEqual(ui.saved_said("papaya", "apply", True, True), "Saved. Apply brings it to papaya.")    # (APPLY_ONLY)
        self.assertEqual(ui.saved_said(None, "1", True, False), "Saved. Update network brings it.")
        self.assertEqual(ui.saved_said(None, "1", False), "Saved. Every machine gets it at setup.")
        self.assertEqual(ui.saved_said("papaya", None, True), "")
        page = read("lib", "kiwiserver", "web.py")
        self.assertIn('"said": said or None}', page)


class TheSidebarAndTheWords(unittest.TestCase):
    def test_the_sidebar_counts_a_machine_waiting_for_unlock(self):
        net = made_up_net(checked=1)
        before = (ui.sidebar(net)["counts"]["home"] or ("pill", 0))[1]
        machine(net, "guava").update(table_state="unlock")
        self.assertEqual(ui.sidebar(net)["counts"]["home"], ("pill", before + 1))

    def test_the_words_527_decided(self):
        self.assertEqual(areas.CONTROLLER_KINDS["phone"], "Kiwi")
        self.assertEqual(areas.controller_words("x"), "Kiwi Server or Kiwi")
        page = read("lib", "kiwiserver", "web.py")
        self.assertIn(">Open in Kiwi</a>", page)
        self.assertIn(">Use old key</button>", page)
        self.assertNotIn("Restore old key", page)
        src = read("lib", "kiwiserver", "ui.py")
        self.assertNotIn('button("Wake"', src)
        self.assertNotIn("Revert key", src)
        self.assertEqual(machtable.WORDS["unlock"], "waiting for unlock")


if __name__ == "__main__":
    unittest.main()
