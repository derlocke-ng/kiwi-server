"""After a start of the control node nothing is open before each machine has reported (the owner, 19 Dec 2026, after a planned
restart: Home listed three machines under Not applied, and they dropped away one by one: "why already show something is wrong
if we don't know that something is wrong?"). And an open page says that the control node restarts, before it does."""
import json
import os
import re
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have, web_module  # noqa: E402
from kiwiserver import config, machineagent, pieces, ui, util  # noqa: E402

# as much of a browser as the page's live script needs (web.LIVE)
DOM = r"""
var META = true, up = true, streams = [], timers = {}, count = 0, loads = 0, body = [], listeners = {};
function el() { return {children: [], textContent: "", setAttribute: function () {}, contains: function () { return true; },
  remove: function () { body = body.filter((x) => x !== this); }, append: function () { this.children.push(...arguments); },
  replaceChildren: function () { this.children = [...arguments]; }}; }
var main = el(), location = {href: "http://127.0.0.1/", replace: function () { loads++; }}, localStorage = {getItem: () => null, setItem: () => null};
var document = {hidden: false, body: {appendChild: (x) => body.push(x)}, createElement: el, getElementById: (id) => body.find((x) => x.id === id) || null,
  querySelector: (s) => s === "main" ? main : META ? {content: "m"} : null, addEventListener: (t, f) => (listeners[t] = listeners[t] || []).push(f)};
function EventSource() { this.on = {}; this.readyState = 1; streams.push(this); }
EventSource.prototype = {addEventListener: function (t, f) { this.on[t] = f; }, close: function () { this.readyState = 2; }};
var window = {EventSource: EventSource, fetch: 1, DOMParser: function () {}}, events = {};
function addEventListener(t, f) { (events[t] = events[t] || []).push(f); }
window.addEventListener = addEventListener;
function dispatchEvent(e) { (events[e.type] || []).forEach((f) => f(e)); }
function fetch() { return up ? Promise.resolve({ok: true, status: 200}) : Promise.reject(new Error("refused")); }
function setInterval(f) { timers[++count] = f; return count; }
function clearInterval(n) { delete timers[n]; }
function tick() { Object.values(timers).forEach((f) => f()); }
function ev(t, d) { streams[streams.length - 1].on[t]({data: JSON.stringify(d)}); }
function broken() { var s = streams[streams.length - 1]; s.readyState = 2; s.onerror(); }
function type() { listeners.input[0]({target: main}); }
function click() { listeners.click[0]({target: {closest: function () { return null; }}}); }
function settle() { return new Promise((r) => setTimeout(r, 5)); }
function state() { return {text: body.map((b) => b.children.map((c) => c.textContent).join("|")).join(""), loads: loads, asks: Object.keys(timers).length > 0}; }
"""


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class AskingTest(WebBase):
    def setUp(self):
        super().setUp()
        # Signing in starts a look of its own; begun late, on a busy computer, it said "Checking your machines…" in the middle of a test.
        self.enterContext(mock.patch.object(self.c, "refresh_status", lambda *a, **k: None))
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.names = sorted(config.Fleet.load(self.c.fleet_path).hosts)
        self.n = self.names[0]
        self.c._note_seen(self.names)                       # their agents reported here, before the restart
        self.now = [time.time()]
        self.c.clock = lambda: self.now[0]
        self.c._asks_from = self.now[0]
        rows = [{"host": x, "target": "", "ok": True, "state": "ok", "output": "", "facts": {}, "notes": [], "problems": []} for x in self.names]
        listed = {"hosts": [{"name": x, "hostname": x + ".home", "role": "node", "modules": [], "sites": [], "next": "", "phase": "applied"}
                            for x in self.names], "changed": list(self.names), "newer_release": list(self.names)}
        for name, value in (("status", {"time": self.now[0], "hosts": rows}), ("fleet_info", listed)):
            self.enterContext(mock.patch.object(self.c, name, lambda *a, value=value, **k: value))
        self.enterContext(mock.patch.object(self.c, "looking", False))
        self.enterContext(mock.patch.object(self.c, "publish", lambda *a, **k: None))
        self.enterContext(mock.patch.object(pieces, "read_sums", lambda _d, name: {"plain": "a", "secret": "b"}))

    def report(self, name, agent=9):
        body = ("os Fedora\nkiwi-agent %d\n" % agent).encode()
        when = str(int(self.now[0]))
        key = self.c._agent_keys()[name]
        with mock.patch.object(pieces, "said", lambda _b: {"runs": ("a", "b"), "failed": None, "held": [], "agent": agent, "names": None}), \
                mock.patch.object(self.c, "_back", lambda *a: None):
            self.assertIsNone(self.c.report(name, when, "boot1", machineagent.signature(key, name, when, "boot1", body), body))

    def home(self):
        return json.loads(self.ask("/?format=json")[1])["place"]

    def test_controllers_get_the_same_release_as_overview(self):
        self.c._release = {"newest": "2.999.0", "major": "3.0.0", "misses": 2}
        self.assertEqual(json.loads(self.ask("/api/machines")[1])["release"], self.c.release_state())

    def test_controller_gets_the_report_or_the_reason(self):
        from kiwiserver import controlsync
        api = controlsync.Api(self.url)
        api.token = "tok"
        with mock.patch.object(self.c, "controller", lambda t: "desk" if t == "tok" else None):
            status, (name, report) = api.call("GET", "/compliance/incident.md?since=2000-01-01&lang=en", markdown=True)
            self.assertEqual(status, 200)
            self.assertTrue(name.endswith(".md"))
            self.assertIn(b"24 hours", report)
            self.assertIn(b"72 hours", report)
            self.assertIn("error", api.call("GET", "/compliance/incident.md?since=later", markdown=True)[1])

    def test_nothing_is_open_before_each_machine_has_reported(self):
        self.assertEqual(self.c.asking(), self.names)
        got = self.home()
        first = next(p for p in got["parts"] if p.get("key") == "summary")["rows"][0]
        self.assertEqual(first["title"], "Asking the machines…")
        self.assertIn(self.n, first["sub"] + first.get("info", ""))
        self.assertEqual([p.get("title") for p in got["parts"] if p.get("key") in ("waiting", "changes")], [])
        self.assertEqual(json.loads(self.ask("/api/machines")[1])["waiting"], {"changed": [], "newer_release": [], "asking": self.names})      # Kiwi Server's foot
        self.assertNotIn("Changed since its last apply", self.ask("/")[1])
        self.assertEqual(json.loads(self.ask("/machines?format=json")[1])["place"]["sub"], "asking the machines…")

    def test_each_is_judged_by_its_own_report(self):
        before = self.c.changes()
        self.report(self.n)
        self.assertEqual(self.c.asking(), self.names[1:])
        self.assertNotEqual(self.c.changes(), before)                       # (an open page shows it at once)
        for x in self.names[1:]:
            self.report(x)
        self.assertEqual(self.c.asking(), [])
        self.assertNotIn("Asking the machines", json.dumps(self.home()))

    def test_one_that_stays_silent_is_said_as_it_is_after_a_few_minutes(self):
        for x in self.names[1:]:
            self.report(x)
        self.c.lock_after = lambda: 0           # (the page does not lock meanwhile: test_page_lock)
        self.now[0] += self.c.ASKING + 1
        self.assertEqual(self.c.asking(), [])
        self.assertIn(self.n, json.loads(self.ask("/api/machines")[1])["waiting"]["changed"])

    def test_the_time_counts_from_the_opening_of_the_store(self):
        """A control node whose store waited for a password took no report until then."""
        self.now[0] += 3600
        with mock.patch.object(self.c, "locked", lambda: True):
            self.assertEqual(self.c.asking(), [])
            self.assertEqual(self.c.report(self.n, "1", "b", "x", b""), "the control node is locked")
        self.assertEqual(self.c.asking(), self.names)

    def test_a_machine_that_never_reported_is_not_waited_for(self):
        """An agent of before, or none: Not applied is what is known of it."""
        with mock.patch.object(self.c, "agents_seen", lambda: self.names[1:]):
            self.assertNotIn(self.n, self.c.asking())
            self.assertEqual(json.loads(self.ask("/api/machines")[1])["waiting"]["changed"], [self.n])


class DownWordsTest(unittest.TestCase):
    """The words an open page shows when this node itself goes (ui.going): neutral, with who and when."""

    def going(self, **more):
        return ui.going([dict({"name": "papaya", "why": "reboot", "by": "anna", "at": 1_800_000_000, "control": True, "unlock": False}, **more)])

    def test_the_words(self):
        at = util.at(1_800_000_000)
        self.assertEqual(self.going(), {"title": "papaya restarts", "line": "Planned by anna, since %s." % at, "back": True, "quiet": False})
        self.assertEqual(self.going(why="update", by="")["title"], "papaya updates")
        self.assertEqual(self.going(by="")["line"], "Planned, since %s." % at)
        self.assertEqual(self.going(why="poweroff"), {"title": "papaya is switched off", "line": "Planned by anna, since %s." % at, "back": False, "quiet": False})
        self.assertIn("Then its disk waits for its LUKS password: send it with Kiwi or Kiwi Server.", self.going(unlock=True)["line"])
        self.assertFalse(self.going(unlock=True)["back"])
        for x in (self.going(), self.going(unlock=True), self.going(why="poweroff", unlock=True)):
            self.assertLessEqual(len(x["title"].split()), 4)
            self.assertNotIn("…", x["line"])

    def test_a_job_that_ends_with_this_nodes_restart(self):
        """Its own apply, an update: the page called it "not planned" 8 seconds after it was away (review, 22 Dec 2026)."""
        job = {"name": "papaya", "why": "update", "by": "anna", "at": 1_800_000_000, "control": True}
        got = ui.going([], job)
        self.assertEqual((got["title"], got["quiet"], got["back"]), ("papaya updates", True, True))
        self.assertEqual(ui.going([], dict(job, why="apply", name=""))["title"], "The control node restarts")
        self.assertFalse(ui.going([dict(job, why="reboot", unlock=False)], job)["quiet"])

    def test_nothing_for_another_machine(self):
        self.assertIsNone(self.going(control=False))            # (Home and Machines say it: Restarting)
        self.assertIsNone(ui.going([]))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class DownOnThePageTest(WebBase):
    def test_every_page_listens_and_the_stream_carries_the_words(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        for path in ("/", "/machines", "/settings", "/access"):
            self.assertIn('addEventListener("down"', self.ask(path)[1], path)
        with mock.patch.object(util, "zone", return_value=util.zone_named("Pacific/Auckland")):
            self.assertIn('<html lang="en" data-zone="Pacific/Auckland">', self.ask("/")[1])
        cookie, self.cookie = self.cookie, ""
        self.assertNotIn('addEventListener("down"', self.ask("/login")[1])
        self.cookie = cookie
        n = sorted(config.Fleet.load(self.c.fleet_path).hosts)[0]
        import urllib.request
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": n}):
            self.c._goes_down(n, "reboot", by="anna", boot="b1")
            req = urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": self.cookie})
            with urllib.request.urlopen(req, timeout=15) as r:
                got = ""
                while "event: down" not in got or not got.endswith("\n\n"):
                    got += r.readline().decode()
                # End the stream before stopping the test server. The locked page gets no second down event.
                self.assertTrue(self.c.lock_page(cookie.partition("=")[2]))
                self.c._came_up(n, "b2")
                rest = r.read()
                self.assertIn(b"event: gone", rest)
                self.assertNotIn(b"event: down", rest)
        said = json.loads(re.search(r"event: down\ndata: (.*)\n", got).group(1))
        self.assertEqual([x["name"] for x in said["down"]], [n])
        self.assertEqual(said["say"]["title"], "%s restarts" % n)


class OpenPageTest(unittest.TestCase):
    @unittest.skipUnless(have("node"), "node not installed")
    def test_what_an_open_page_shows_from_the_word_to_the_way_back(self):
        """The page's script with a made-up browser: `ev` sends an event of the stream, `tick` lets the next question go out."""
        web = web_module()
        # the page's own function, from its head (a stand-in under the name of before would never have been called)
        reload = re.search(r"<script>(function kiwiReload\(\)\{.*\}\n)", web.BASE).group(1)

        def shown(*steps, typed=False, mark=True, first=""):
            js = (DOM if mark else DOM.replace("META = true", "META = false")) + reload + web.LIVE.removeprefix("<script>").removesuffix("</script>") + "\n(async function () {" + "".join(
                "%s; await settle();" % x for x in (["type()"] if typed else []) + ([first] if first else []) + list(steps)) + "console.log(JSON.stringify(state()))})();"
            r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            return json.loads(r.stdout)
        shown("dispatchEvent({type:'kiwi-locked'})",
              "if (streams.length !== 1 || streams[0].readyState !== 2) throw Error('stream still open')",
              "dispatchEvent({type:'kiwi-unlocked'})", "dispatchEvent({type:'kiwi-unlocked'})",
              "if (streams.length !== 2 || streams[1].readyState !== 1) throw Error('expected one new stream')")
        say = json.dumps({"down": [1], "say": {"title": "papaya restarts", "line": "Planned by anna, since 15:02."}})
        told, none, cut = "ev('down', %s)" % say, "ev('down', {down: [], say: null})", "broken()"
        self.assertEqual(shown(told), {"text": "papaya restarts|Planned by anna, since 15:02.", "loads": 0, "asks": True})
        self.assertEqual(shown(told.replace("anna", "<b>anna</b>"))["text"], "papaya restarts|Planned by <b>anna</b>, since 15:02.")
        # it is away: the same words, however long; it is back: the page loads again, once
        self.assertEqual(shown(told, cut, "up = false", *["tick()"] * 9)["text"], "papaya restarts|Planned by anna, since 15:02.")
        self.assertEqual(shown(told, cut, "up = false", "tick()", "up = true", "tick()")["loads"], 1)
        self.assertEqual(shown(told, cut, "tick()")["loads"], 1)                     # (a restart quicker than the question)
        # nothing typed is lost
        got = shown(told, cut, "up = false", "tick()", "up = true", "tick()", typed=True)
        self.assertEqual((got["loads"], got["text"]), (0, "The control node is back|What you typed here is not saved.|Reload"))
        # a click is not typing; the page says that it loads again only when it will
        back = told.replace('since 15:02."', 'since 15:02.", "back": true')
        self.assertTrue(shown(back)["text"].endswith("since 15:02. This page loads again when it is back."))
        self.assertEqual(shown(told, cut, "up = false", "tick()", "up = true", "tick()", first="click()")["loads"], 1)
        self.assertTrue(shown(back, typed=True)["text"].endswith("since 15:02."))
        # a page a form answered (a token, a code: shown once) stays, and says so
        got = shown(back, cut, "up = false", "tick()", "up = true", "tick()", mark=False)
        self.assertEqual((got["loads"], got["text"]), (0, "The control node is back|What this page shows may be shown only once.|Reload"))
        self.assertTrue(shown(back, mark=False)["text"].endswith("since 15:02."))
        # a job that ends with its restart: nothing while it answers, the job's words as soon as it does not
        job = told.replace('since 15:02."', 'since 15:02.", "back": true, "quiet": true')
        self.assertEqual(shown(job, "tick()"), {"text": "", "loads": 0, "asks": False})
        self.assertIn("papaya restarts|Planned by anna", shown(job, cut, "up = false", *["tick()"] * 5)["text"])
        self.assertEqual(shown(job, cut, "up = false", "tick()", "up = true", "tick()")["loads"], 1)
        self.assertEqual(shown(job, cut, "tick()"), {"text": "", "loads": 0, "asks": False})           # (only the stream ended)
        self.assertEqual(shown("window.kiwiAway = 1", job, cut, "up = false", *["tick()"] * 5)["text"], "")     # (the job's own page)
        # it did not go after all
        self.assertEqual(shown(told, none, "tick()"), {"text": "", "loads": 0, "asks": False})
        # not planned: said after a while, not at the first miss
        self.assertEqual(shown(cut, "up = false", "tick()", "tick()")["text"], "")
        self.assertRegex(shown(cut, "up = false", *["tick()"] * 4)["text"],
                         r"^The control node does not answer\|Since \d\d:\d\d\. Check its power, its network and your VPN\.$")
        # ...with the network's time, not the clock of whoever looks: 14 hours ahead of UTC there
        for zone, hours in (("Pacific/Kiritimati", 14), ("Etc/GMT+12", -12)):
            got = shown("document.documentElement = {dataset: {zone: '%s'}}" % zone, cut, "up = false", *["tick()"] * 4)["text"]
            now = [time.strftime("%H:%M", time.gmtime(time.time() + hours * 3600 - x)) for x in (0, 60)]
            self.assertIn(re.search(r"Since (\d\d:\d\d)\.", got).group(1), now)
        # only the stream ended: opened again, nothing said
        self.assertEqual(shown(cut, "tick()"), {"text": "", "loads": 0, "asks": False})

    def test_nothing_of_it_is_html(self):
        """A machine's or a person's name is never HTML there."""
        script = web_module().LIVE.split("function goes(", 1)[1].split("\n  }\n", 1)[0]
        self.assertIn("textContent", script)
        self.assertNotIn("innerHTML", script)


if __name__ == "__main__":
    unittest.main()
