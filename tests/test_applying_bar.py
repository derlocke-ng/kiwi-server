"""The applying bar, the Settings foot and Overview's first line (backlog 521 A and B1, 514 step 1). The owner, 26 Dec 2026,
on the drawn pictures: "applying 7 of 12, 1 failed, open job ... I like the applying bar"; Overview: "Yeah, B1": Problems
first, the counts as chips, the first line true. A saved change says what brings it: most settings the machines fetch
themselves, only the few an apply carries out (ui.APPLY_ONLY) wait for Update network."""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase  # noqa: E402
from test_ui import made_up_net  # noqa: E402
from kiwiserver import ui, uihtml  # noqa: E402


def job(state="running", action="apply", steps=(), jid="20261226-1", ended=None, hosts=None):
    names = [n for n, _s in steps]
    return {"id": jid, "action": action, "hosts": hosts if hosts is not None else names, "state": state,
            "ended": ended if ended is not None else (None if state in ("waiting", "running") else time.time() - 60),
            "summary": {"steps": [{"name": n, "state": s} for n, s in steps]}}


NINE = [("sorbet", "ok"), ("papaya", "ok"), ("lychee", "ok"), ("quince", "ok"), ("medlar", "ok"), ("kumquat", "failed"),
        ("lime", "running"), ("guava", "waiting"), ("sorbet-b", "waiting")]


class TheBar(unittest.TestCase):
    def test_an_unfinished_update_counts_only_finished_machines(self):
        wait = job(state="stopped", action="update", steps=[("lime", "ok"), ("pear", "waiting")])
        bar = ui.applying([dict(wait, rc=75)])
        self.assertEqual((bar["title"], bar["count"], bar["failed"]), ("Update unfinished", "1 of 2", ""))

    def test_a_running_apply_says_how_far_and_what_failed_and_leads_to_its_job(self):
        b = ui.applying([job(steps=NINE)])
        self.assertEqual((b["level"], b["title"], b["count"], b["failed"], b["go"], b["button"]),
                         ("run", "Applying", "6 of 9", "1 failed", "/jobs/20261226-1", "Open job"))
        self.assertAlmostEqual(b["fraction"], 6 / 9)
        self.assertEqual(ui.applying([job(state="waiting", steps=NINE)])["count"], "waiting")
        # another job by its own words, with its machine
        other = ui.applying([dict(job(action="save", steps=()), hosts=["papaya"], summary=None)])
        self.assertEqual((other["title"], other["count"], other["fraction"]), ("Backing up papaya", "", None))

    def test_a_failed_one_stays_until_it_is_opened_and_a_good_one_goes(self):
        done = [("sorbet", "ok")] * 8 + [("kumquat", "failed")]
        failed = job(state="failed", steps=done)
        b = ui.applying([failed])
        self.assertEqual((b["level"], b["title"], b["count"], b["failed"]), ("bad", "Applied", "8 of 9", "1 failed"))
        self.assertIsNone(ui.applying([failed], seen={failed["id"]}))
        self.assertIsNone(ui.applying([dict(failed, ended=time.time() - ui.BAR_KEEP - 1)]))
        self.assertIsNone(ui.applying([job(state="ok", steps=[("sorbet", "ok")])]))
        # a newer job that went well: the failed one before it has no bar any more
        self.assertIsNone(ui.applying([job(state="ok", steps=[("sorbet", "ok")], jid="20261226-2"), failed]))
        # the running one comes first
        self.assertEqual(ui.applying([job(steps=NINE, jid="20261226-3"), failed])["level"], "run")

    def test_the_toast_when_it_ended_well(self):
        self.assertEqual(ui.bar_ended(job(state="ok", steps=[("sorbet", "ok")] * 9)), "Applied to 9 machines")
        self.assertEqual(ui.bar_ended(job(state="ok", steps=[("sorbet", "ok")] * 8 + [("lime", "skipped")])),
                         "Applied to 8 of 9 · lime when back")
        self.assertEqual(ui.bar_ended(job(state="ok", steps=[("papaya", "ok")], action="update")), "Updated papaya")

    def test_machines_that_fetch_a_saved_change_have_the_bar_while_some_have_not_got_it(self):
        engine = {"sorbet": {"state": "current"}, "papaya": {"state": "follows"}, "lychee": {"state": "held"},
                  "guava": {"state": "follows", "away": "02:10"}}
        b = ui.applying((), engine)
        self.assertEqual((b["title"], b["count"], b["go"], b["job"]), ("Applying", "2 of 3", "/", ""))
        self.assertIsNone(ui.applying((), {"sorbet": {"state": "current"}, "guava": {"state": "follows", "away": "02:10"}}))
        self.assertEqual(ui.applying([job(steps=NINE)], engine)["go"], "/jobs/20261226-1")      # a job first

    def test_the_page_draws_it(self):
        html = uihtml.bar(ui.applying([job(steps=NINE)]))
        self.assertIn('id="kiwi-bar"', html)
        self.assertIn('data-level="run"', html)
        self.assertIn('href="/jobs/20261226-1">Open job</a>', html)
        self.assertIn("<b>Applying</b> · <span>6 of 9</span> · <span class=\"f\">1 failed</span>", html)
        self.assertEqual(uihtml.bar(None), "")


class SavedSaysWhatBringsIt(unittest.TestCase):
    def test_only_the_settings_an_apply_carries_out_wait_for_one(self):
        self.assertTrue(ui.apply_only("unlock.rings"))
        self.assertTrue(ui.apply_only(("admin", "ssh_port")))
        # a new fixed address said "takes it within a minute", and stayed as it was until somebody pressed Apply (29 Dec 2026)
        self.assertTrue(all(ui.apply_only("network." + k) for k in ("address", "gateway", "dns", "dhcp")))
        self.assertFalse(ui.apply_only("network.wol"))
        self.assertFalse(ui.apply_only("admin.user"))
        self.assertFalse(ui.apply_only("updates.days"))

        def said(*a, **k):
            r = ui.settings_saved(*a, **k)[0]["rows"][0]
            return r["title"], r.get("sub"), [b["do"] for b in r.get("buttons") or []]
        # machines that fetch it: nothing waits
        self.assertEqual(said(None, "1", True, follow=True), ("Saved", "The machines take it within a minute", []))
        self.assertEqual(said("quince", "1", True, follow=True), ("Saved", "quince takes it within a minute", []))
        # a setting only an apply carries out, or machines that do not fetch it: the apply is the next step
        self.assertEqual(said(None, "apply", True, follow=True), ("Saved. Update network brings it.", "", ["update-all"]))
        self.assertEqual(said("quince", "apply", True, follow=True), ("Saved. Apply brings it to quince.", "", ["apply:quince"]))
        self.assertEqual(said(None, "1", True), ("Saved. Update network brings it.", "", ["update-all"]))
        self.assertEqual(said("quince", "1", False, follow=True), ("Saved. The machine gets it at setup.", "", []))
        # access rules alike
        saved = ui.access({"who": [], "machines": []}, saved="a rule", follow=True)["parts"][0]["rows"][0]
        self.assertEqual((saved["sub"], saved.get("buttons")), ("The machines take it within a minute", None))

    def test_the_foot_counts_and_has_discard(self):
        from test_ui import made_up_settings
        place = made_up_settings(None)

        class Ctx:
            tok = ""
            outside = here = None

            def act(self, do, label=""):
                return {"post": "/settings", "fields": {}} if do.startswith("settings-") else None
        html = uihtml.form_of(place["parts"][0], Ctx(), lambda: "", "adw-settings")
        foot = html.split('<div class="adw-sbar"', 1)[1].split("</div>", 1)[0]
        self.assertIn('type="reset" disabled>Discard</button>', foot)
        self.assertLess(foot.index("Discard"), foot.index(">Save<"))          # (Enter in a field stays Save)
        self.assertIn('data-blue="save"', foot)
        self.assertIn('data-blue="apply"', foot)
        self.assertIn("admin.ssh_port", foot)                                   # what moves the blue one to Save and apply


class Overview(unittest.TestCase):
    def test_problems_first_then_the_counts_as_chips(self):
        place = ui.home(made_up_net(checked=1, device_count=3))
        kinds = [(p["kind"], p.get("key") or p.get("title")) for p in place["parts"]][:3]
        self.assertEqual(kinds, [("group", "summary"), ("group", "problems"), ("tiles", None)])
        chips = place["parts"][2]
        self.assertTrue(chips["chips"])
        self.assertNotIn("warnings", " ".join(t["label"] for t in chips["tiles"]))     # (on the first line now)
        first = place["parts"][0]["rows"][0]
        self.assertEqual(first["go"], "/machines?q=state:bad+state:down+state:warn")
        html = uihtml.tiles(chips, type("C", (), {"act": lambda self, go, label="": {"href": go}})())
        self.assertTrue(html.startswith('<div class="adw-chips">'))
        self.assertIn('<a class="adw-chip" href="/devices"', html)

    def test_the_first_line_is_never_green_while_a_disk_waits_for_unlock(self):
        net = made_up_net(checked=1)
        for m in net["machines"]:
            if m["name"] in ("quince", "medlar", "lychee"):
                m.update(table_state="ok", state="ok", ok=True, answered=True, problems=[])
            if m["name"] == "lime":
                m.update(table_state="unlock")
        first = ui.summary(net, ui.numbers(net["machines"]))["rows"][0]
        self.assertEqual((first["title"], first["mark"][1]), ("1 waiting for unlock", "warn"))
        self.assertEqual(first["go"], "/machines?q=state:unlock")

    def test_the_rows_that_say_how_a_thing_is_set_lead_there(self):
        net = made_up_net(checked=1, emergencies=[{"key": "unreachable:sorbet", "since": 1}])
        place = ui.home(net)
        rows = {r["title"]: r.get("go") for r in next(p for p in place["parts"] if p.get("title") == "Network")["rows"]}
        self.assertEqual(rows["Domain"], "/settings?section=base:Machine")
        self.assertEqual(rows["VPN subnet"], "/hosts/sorbet?tab=settings&section=role")     # (the master's Mesh subnet)
        self.assertEqual(rows["Master"], "/hosts/sorbet")
        self.assertEqual(rows["Standby master"], "/hosts/sorbet-b")
        incident = next(p for p in place["parts"] if p.get("title") == "Incident")
        self.assertEqual([b["do"] for b in incident["buttons"]], ["/settings?section=base:Notifications"])
        # as data for Kiwi too
        self.assertEqual(json.loads(json.dumps(ui.home_json(net)))["banner"]["level"], "bad")


class OnThePage(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)

    def until(self, test, what):
        for _ in range(150):
            if test():
                return
            time.sleep(0.1)
        self.fail(what)

    def test_a_running_job_has_its_bar_on_every_page_and_a_toast_when_it_ended_well(self):
        gate = os.path.join(self.tmp, "gate")
        # (an apply waits for the gate; every other command of the node, its looks too, ends at once)
        self.c.kiwi = [sys.executable, "-c", "import os, sys, time\nwhile sys.argv[1:2] == ['apply'] and not os.path.exists(%r): "
                                             "time.sleep(0.1)" % gate]
        name = "a"                  # (StoreBase's one machine)
        jid = self.c.start("apply", [name], user="admin")
        self.until(lambda: (self.c.job(jid) or {}).get("state") == "running", "the job did not start")
        for page in ("/", "/settings", "/activity"):
            body = self.ask(page)[1]
            self.assertIn('id="kiwi-bar"', body, page)
            self.assertIn('href="/jobs/%s">Open job</a>' % jid, body, page)
        self.assertNotIn('id="kiwi-bar"', self.ask("/jobs/" + jid)[1])         # (its own page shows it)
        got = json.loads(self.ask("/api/applying?job=" + jid)[1])
        self.assertEqual((got["bar"]["level"], got["bar"]["job"], got["toast"]), ("run", jid, ""))
        open(gate, "w").close()
        self.until(lambda: (self.c.job(jid) or {}).get("state") == "ok", "the job did not end")
        got = json.loads(self.ask("/api/applying?job=" + jid)[1])
        self.assertEqual((got["bar"], got["html"], got["toast"]), (None, "", "Applied to %s" % name))
        self.assertNotIn('id="kiwi-bar"', self.ask("/")[1])


if __name__ == "__main__":
    unittest.main()
