"""A job run again (Retry), what a job may be asked for, and what a controller is told of both: Kiwi's session and a review,
20 Dec 2026. The answers here are the examples Kiwi's own tests hold."""
import contextlib
import html
import io
import json
import os
import re
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import cli, config, control as controlmod, federation, remote, util
from kiwiserver.control import HOSTS_MOST, Control, not_taken
from kiwiserver.util import KiwiError

ASKED = 1797746400              # 20 Dec 2026, 06:00:00 UTC


def ended(action, hosts, state="failed", ask=None, steps=None, left=()):
    job = {"id": "20261220-070000-abc", "action": action, "hosts": list(hosts), "state": state, "asked": ASKED}
    if ask is not None:
        job["ask"] = ask
    if steps:
        job["summary"] = {"steps": [{"name": n, "state": s, "step": "", "error": ""} for n, s in steps], "left": list(left), "stopped": ""}
    return job


class TestRetry(unittest.TestCase):
    def setUp(self):        # (a test file that ran before in the same process leaves its network's time zone)
        zone = mock.patch.object(util, "zone", return_value=util.zone_named("UTC"))
        zone.start()
        self.addCleanup(zone.stop)

    def test_what_failed_and_what_was_not_reached(self):
        job = ended("apply", ["papaya", "quince", "mango"], ask={}, steps=[("papaya", "ok"), ("quince", "failed"), ("mango", "left")])
        self.assertEqual(Control.retry(job), {"hosts": ["quince", "mango"], "skip": ["mango"], "ask": ""})
        job["state"] = "stopped"
        job["summary"]["steps"][0]["state"] = "running"
        self.assertEqual(Control.retry(job)["hosts"], ["papaya", "quince", "mango"])
        for state in ("ok", "running", "waiting"):
            self.assertIsNone(Control.retry(dict(job, state=state)))

    def setUp(self):            # (a network another test opened leaves its time zone)
        zone = mock.patch.object(util, "zone", return_value=util.zone_named("UTC"))
        zone.start()
        self.addCleanup(zone.stop)

    def test_a_restore_says_what_it_replaces(self):
        job = ended("restore", ["papaya"], ask={"module": "vault", "at": "2026-12-19T03:15:00Z"})
        self.assertEqual(Control.retry(job), {"hosts": ["papaya"], "skip": [], "ask":
                         "Restore vault on papaya to 2026-12-19 03:15? What it has now is replaced."})

    def test_a_restore_to_the_newest_backup_means_the_newest_of_that_day(self):
        """An app broken at noon is restored to last night's backup; the backup server is away and the job fails. The next night backs
        the broken app up, and Retry took that one: something else than what had failed."""
        job, asked = ended("restore", ["papaya"], ask={"module": "vault"}), []
        self.assertRegex(Control.retry(job)["ask"], r"^Restore vault on papaya to its newest backup from before 2026-12-20 \d\d:00\? What")
        me = types.SimpleNamespace(job=lambda jid: job, retry=Control.retry, asked_again=Control.asked_again,
                                   start=lambda *a, **kw: asked.append((a, kw)) or "new")
        Control.again(me, "x", user="plum")
        self.assertEqual(asked, [(("restore", ["papaya"]), {"user": "plum", "at": "before:2026-12-20T06:00:00Z", "module": "vault", "only": False})])
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        self.assertEqual(Control.argv(me, "restore", ["papaya"], "before:2026-12-20T06:00:00Z", "vault"),
                         ["kiwi-server", "backups", "f", "papaya", "vault", "--restore", "--before", "2026-12-20T06:00:00Z"])
        for at in ("before:", "before:--ssh", "before:before:2026-12-20T06:00:00Z"):
            with self.assertRaises(KiwiError):
                Control.argv(me, "restore", ["papaya"], at, "vault")
        # one that failed again is asked for with the first one's time
        again = dict(ended("restore", ["papaya"], ask={"module": "vault", "at": "before:2026-12-20T06:00:00Z"}), asked=ASKED + 86400)
        self.assertEqual(Control.asked_again(again)["at"], "before:2026-12-20T06:00:00Z")
        self.assertEqual(Control.retry(again)["ask"], Control.retry(job)["ask"])
        self.assertIsNone(Control.retry(dict(job, asked=None)))                     # when is not known: nor which was the newest

    def test_not_what_cannot_be_asked_the_same_way(self):
        self.assertIsNone(Control.retry(ended("restore", ["papaya"])))                # from before: which app is not known
        self.assertIsNone(Control.retry(ended("setup", ["papaya"], steps=[("papaya", "failed")])))     # ...nor "never install"
        self.assertEqual(Control.retry(ended("apply", ["papaya"], steps=[("papaya", "failed")]))["hosts"], ["papaya"])
        for action in ("export", "adopt-debian", "router", "move", "switch", "rotate-ca", "erase"):
            self.assertIsNone(Control.retry(ended(action, ["papaya"], ask={})), action)

    def test_it_asks_for_the_same_again(self):
        asked = []
        job = ended("restore", ["papaya"], ask={"module": "vault", "at": "2026-12-19T03:15:00Z"})
        me = types.SimpleNamespace(job=lambda jid: job, retry=Control.retry, asked_again=Control.asked_again,
                                   start=lambda *a, **kw: asked.append((a, kw)) or "new")
        self.assertEqual(Control.again(me, "x", user="plum"), "new")
        self.assertEqual(asked.pop(), (("restore", ["papaya"]), {"user": "plum", "at": "2026-12-19T03:15:00Z", "module": "vault", "only": False}))
        job = ended("setup", ["papaya"], ask={"only": True}, steps=[("papaya", "failed")])
        Control.again(me, "x")
        self.assertIs(asked.pop()[1]["only"], True)                                   # set up, never install: so again
        job = ended("apply", ["papaya", "quince"], ask={}, steps=[("papaya", "failed"), ("quince", "left")])
        Control.again(me, "x", skip=True)
        self.assertEqual(asked.pop()[0], ("apply", ["quince"]))
        for job, why in ((dict(job, state="ok"), "it went through"), (dict(job, state="running"), "it still runs"),
                         (ended("export", [], ask={}), "cannot be run again"), (None, "no such job")):
            with self.assertRaisesRegex(KiwiError, why):
                Control.again(me, "x")
        job = ended("apply", ["papaya"], ask={}, steps=[("papaya", "failed")])
        with self.assertRaisesRegex(KiwiError, "no machine is left"):
            Control.again(me, "x", skip=True)


class TestTheNewestOfThatDay(tk.Base):
    """`backups NETWORK MACHINE [APP] --restore --before TIME`: only an app that was backed up since needs the time."""
    network = tk.TestRecovery.network

    def ran(self, *argv, snaps=()):
        f, ran, out, err = self.network(), [], io.StringIO(), io.StringIO()
        listing = "backup.lychee.kiwi\t" + json.dumps([{"short_id": "a%d" % i, "time": t, "tags": [m, "frozen"]} for i, (m, t) in enumerate(snaps)]) + "\n"
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), \
                mock.patch.object(remote, "run", lambda tgt, script, data=None, **k: listing.encode() if "snapshots" in script else b""), \
                mock.patch.object(remote, "run_stream", lambda tgt, script, **k: ran.append(script) or 0), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["backups", f.path, "papaya"] + list(argv) + ["--restore", "--before", "2026-12-20T06:00:00Z"])
        return rc, ran, out.getvalue() + err.getvalue()

    def test_an_app_backed_up_since(self):
        old, new = ("vault", "2026-12-20T03:00:00Z"), ("vault", "2026-12-21T03:00:00Z")
        proxy = ("reverse-proxy", "2026-12-20T03:00:00Z")
        self.assertEqual(self.ran("vault", snaps=[old, new])[:2], (0, ["kiwi-stack restore --at 2026-12-20T06:00:00Z vault"]))
        # (the time also for one with nothing newer: a backup can come in between)
        self.assertEqual(self.ran("vault", snaps=[old])[:2], (0, ["kiwi-stack restore --at 2026-12-20T06:00:00Z vault"]))
        self.assertEqual(self.ran(snaps=[old, new, proxy])[:2],
                         (0, ["KIWI_RESTORE_ALL=1 kiwi-stack restore --at 2026-12-20T06:00:00Z reverse-proxy vault"]))

    def test_an_app_whose_first_backup_came_since(self):
        new, proxy = ("vault", "2026-12-21T03:00:00Z"), ("reverse-proxy", "2026-12-20T03:00:00Z")
        rc, ran, said = self.ran("vault", snaps=[new])
        self.assertEqual((rc, ran), (1, []))
        self.assertIn("papaya: no backup from ", said)
        rc, ran, said = self.ran(snaps=[new, proxy])
        self.assertEqual((rc, ran), (0, ["KIWI_RESTORE_ALL=1 kiwi-stack restore --at 2026-12-20T06:00:00Z reverse-proxy"]))
        self.assertIn("papaya: not restored: vault (no backup from ", said)

    def test_it_goes_with_no_other_time(self):
        self.assertEqual(self.ran("vault", "--time", "2026-12-19 03:00")[:2], (1, []))


class TestWhatAnActionTakes(unittest.TestCase):
    def test_nothing_is_left_out_without_a_word(self):
        for asked in (("apply", ["papaya"], "", "vault"), ("status", ["papaya"], "2026-12-20 06:00"), ("backup", ["papaya", "quince"]),
                      ("restore", ["papaya"], "", "vault", True), ("apply", ["m%d" % i for i in range(HOSTS_MOST + 1)])):
            self.assertTrue(not_taken(*asked), asked)
        for asked in (("apply", ["papaya", "quince"]), ("apply", ["papaya"], "192.0.2.7"), ("restore", ["papaya"], "2026-12-20T03:00:00Z", "vault"),
                      ("netboot", ["papaya"], "", "cancel"), ("backup", []), ("setup", ["papaya"], "", "", True)):
            self.assertEqual(not_taken(*asked), "", asked)

    def test_what_a_button_sends_is_taken(self):
        """Every form of the page that posts to /run: what it sends besides the machine is what its action takes."""
        with open(controlmod.__file__.replace("control.py", "web.py"), encoding="utf-8") as fh:
            forms = re.findall(r'<form[^>]*action="/run"[^>]*>(.*?)</form>', fh.read(), re.S)
        seen = 0
        for form in forms:
            action = re.search(r'name="action"\s*value="([a-z-]+)"', form)
            if action and action.group(1) in controlmod.ACTIONS:
                seen += 1
                has = {n: "x" for n in ("at", "module") if re.search(r'name="%s"' % n, form)}
                self.assertEqual(not_taken(action.group(1), ["papaya"] if 'name="host"' in form else [], **has), "", form)
        self.assertGreater(seen, 30)

    def test_two_backup_servers_are_pruned_at_once(self):
        """The control node's own prune asks for every backup server that is due: with two of them it was "which machine?", every day."""
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        self.assertEqual(Control.argv(me, "prune", ["lychee", "quince"]), ["kiwi-server", "prune", "f", "lychee", "quince"])
        for hosts in ([], ["lychee", "quince"]):        # (this node alone; with none it was every machine)
            with self.assertRaises(KiwiError):
                Control.argv(me, "self-update", hosts)


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen") and tk._have_web(), "age, fastapi or uvicorn not installed")
class TestTheRoutes(tk.WebBase):
    def api(self, body):
        req = urllib.request.Request(self.url + "/api/jobs", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer tok"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def test_unlock_all_takes_as_many_machines_as_the_api(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
        names = ["m%d" % i for i in range(HOSTS_MOST)]
        with mock.patch.object(self.c, "start", return_value="j1") as start, \
                mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
            self.assertEqual(self.ask("/unlock/all", {"csrf": token, "hosts": ",".join(names)}), (303, "/jobs/j1"))
            self.assertEqual(start.call_args[0], ("unlock", names))
            many = names + ["extra"]
            status, where = self.ask("/unlock/all", {"csrf": token, "hosts": ",".join(many)})
            self.assertEqual(status, 303)
            self.assertTrue(where.startswith("/unlock?answer="), where)
            code, got = self.api({"action": "unlock", "hosts": many})
            self.assertEqual(code, 400)
            self.assertIn('<p class="banner bad" role="alert">%s</p>' % got["error"].capitalize(), self.ask(where)[1])
            start.assert_called_once()

    def test_the_page_and_the_api_start_what_was_asked_or_nothing(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name = sorted(self.f.hosts)[0]
        token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: started.append((action, list(hosts), kw["at"], kw["module"])) or "j1"), \
                mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
            # a Cancel lost its word here, and what was left was a reinstall
            self.assertEqual(self.ask("/run", {"csrf": token, "action": "netboot", "host": name, "module": "cancel"}), (303, "/jobs/j1"))
            self.assertEqual(self.api({"action": "apply", "hosts": [name], "at": "192.0.2.7"}), (200, {"job": "j1"}))
            self.assertEqual(started, [("netboot", [name], "", "cancel"), ("apply", [name], "192.0.2.7", "")])
            for action, more, why in (("apply", {"module": "vault"}, "apply takes no \"module\""), ("backup", {}, "name none")):
                code, where = self.ask("/run", dict({"csrf": token, "action": action, "host": name}, **more))
                self.assertEqual(code, 303)
                while code == 303:              # (its page, or the one that page leads on to)
                    code, where = self.ask(where)
                self.assertIn(why[1:].replace('"', "&#34;"), where)       # (said with a capital)
                code, got = self.api(dict({"action": action, "hosts": [name]}, **more))
                self.assertEqual(code, 400)
                self.assertIn(why, got["error"])
            many = [("csrf", token), ("action", "desk-update")] + [("desk", "pc%d" % i) for i in range(HOSTS_MOST - 1)]
            self.assertIn("answer=", self.ask("/run-many", many)[1])
        self.assertEqual(len(started), 2)

    def test_a_server_is_installed_again_only_when_asked_for_exactly(self):
        """Any text counted as yes: again=false and again=0 erased a server nobody asked to erase; beside an address the word was
        dropped, and a set-up ran instead. JSON's false is no, as left out."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name = sorted(self.f.hosts)[0]
        token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: started.append((action, list(hosts), kw["at"], kw["again"])) or "j1"), \
                mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
            form, body = {"csrf": token, "action": "setup", "host": name}, {"action": "setup", "hosts": [name]}
            for again in ("false", "0", "no", "true"):
                code, where = self.ask("/run", dict(form, again=again))
                self.assertEqual(code, 303)
                self.assertNotIn("/jobs/", where, again)
            for again in ("false", "0", "1", "true", 0, 1, None, [False], {"a": 1}):
                code, got = self.api(dict(body, again=again))
                self.assertEqual(code, 400, again)
                self.assertIn('"again" is true or false', got["error"])
            self.assertNotIn("/jobs/", self.ask("/run", dict(form, again="1", at="192.0.2.7"))[1])
            code, got = self.api(dict(body, again=True, at="192.0.2.7"))
            self.assertEqual(code, 400)
            self.assertIn('takes no "at"', got["error"])
            self.assertEqual(started, [])
            self.assertEqual(self.ask("/run", dict(form, again="1")), (303, "/jobs/j1"))
            self.assertEqual(self.api(dict(body, again=True)), (200, {"job": "j1"}))
            self.assertEqual(self.ask("/run", form), (303, "/jobs/j1"))
            self.assertEqual(self.api(dict(body, again=False)), (200, {"job": "j1"}))
            self.assertEqual(self.api(body), (200, {"job": "j1"}))
        self.assertEqual(started, [("setup", [name], "", True)] * 2 + [("setup", [name], "", False)] * 3)

    def test_only_takes_a_boolean(self):
        body = {"action": "setup", "hosts": [sorted(self.f.hosts)[0]]}
        with mock.patch.object(self.c, "start", return_value="j1") as start, \
                mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
            for value in ("false", "true", 1, 0, None, [], {}):
                code, got = self.api(dict(body, only=value))
                self.assertEqual(code, 400, value)
                self.assertIn("only", got["error"])
            start.assert_not_called()
            for asked in (dict(body, only=True), dict(body, only=False), body):
                self.assertEqual(self.api(asked), (200, {"job": "j1"}))
            self.assertEqual([c.kwargs["only"] for c in start.call_args_list], [True, False, False])

    def test_a_wrong_again_makes_nothing(self):
        """Control.start: the group of a one-time VPN key was made for the media before the job was refused."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)         # (a closed store refuses every job)
        name = sorted(self.f.hosts)[0]
        with mock.patch.object(self.c, "media_join_group") as made:
            for more in ({"again": "false"}, {"again": 1}, {"again": True, "only": True}, {"again": True, "at": "192.0.2.7"}):
                with self.assertRaisesRegex(util.KiwiError, "again"):
                    self.c.start("setup", [name], **more)
        made.assert_not_called()

    def test_retry_of_any_setup_says_that_it_installs_nothing(self):
        """A set-up asked for with neither word may install a new server; its Retry never does, and said nothing of it."""
        job = {"action": "setup", "state": "failed", "hosts": ["gate"], "ask": {}}
        self.assertEqual(self.c.retry(job)["ask"], "Set up gate now? Retry installs nothing.")
        self.assertEqual(self.c.retry(dict(job, ask={"only": True}))["ask"], "")      # the same once more

    def test_retry_of_install_at_sets_up_and_says_so_first(self):
        """The real jobs: Install at … that failed, its page's Retry with its question, and the command Retry starts."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name, ran = sorted(self.f.hosts)[0], os.path.join(self.tmp, "ran")
        self.c.kiwi = [sys.executable, "-c", "import json, sys; open(%r, 'a').write(json.dumps(sys.argv[1:]) + '\\n'); sys.exit(1)" % ran]
        jid = self.c.start("setup", [name], wait=True, again=True)
        ask = "Set up %s now? Retry does not install it. Install at … on its page does, and erases it." % name
        self.assertEqual(self.c.retry(self.c.job(jid)), {"hosts": [name], "skip": [], "ask": ask})
        page = html.unescape(self.ask("/jobs/" + jid)[1])
        self.assertIn('return confirm(%s)' % json.dumps(ask), page.replace("…", "\\u2026"))
        real = self.c.start
        with mock.patch.object(self.c, "start", lambda *a, **kw: real(*a, **dict(kw, wait=True))):
            token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
            code, where = self.ask("/jobs/%s/again" % jid, {"csrf": token})
            self.assertEqual(code, 303)
            self.c.again(self.c.start("setup", [name]))         # (asked for without the word: its Retry installs nothing either)
        with open(ran) as fh:
            cmds = [c[3:] for c in map(json.loads, fh) if c[0] == "next"]
        self.assertEqual(cmds, [["--yes", "--install-again"], ["--yes", "--set-up"], ["--yes"], ["--yes", "--set-up"]])

    def test_an_erase_takes_every_ticked_part(self):
        parts, started = ["app%d@papaya" % i for i in range(130)], []
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: started.append(kw["module"].split(",")) or "j1"), \
                mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None):
            req = urllib.request.Request(self.url + "/api/accounts", data=json.dumps({"op": "erase", "name": "dora", "parts": parts}).encode(),
                                         headers={"Content-Type": "application/json", "Authorization": "Bearer tok"})
            with urllib.request.urlopen(req) as r:
                self.assertEqual(json.loads(r.read())["job"], "j1")
        self.assertEqual(started, [parts])


class TestNamesOfTheInternet(unittest.TestCase):
    CARD = {"endpoint": "203.0.113.7", "public_key": "A" * 43 + "=", "mesh": "10.37.0.0/16"}

    def test_whose_a_domain_is(self):
        for d in ("com", "example.com", "kiwi", "de", "xn--p1ai", "\u0440\u0444", "a.DEV."):
            self.assertTrue(config.public_domain(d), d)
        for d in ("home", "kiwi2", "lan", "x.internal", "home.arpa", "my.corp", ""):
            self.assertFalse(config.public_domain(d), d)

    def test_a_link_that_takes_all_names_of_an_ending_says_so(self):
        for d, said in (("com", True), ("kiwi", True), ("plum", False), ("home", False), ("example.com", False), ("", False)):
            self.assertEqual(federation.field_problems("plum", dict(self.CARD, domain=d)), [], d)       # a warning, as for our own
            self.assertEqual("every name that ends in it" in federation.whole_ending(dict(self.CARD, domain=d)), said, d)
        self.assertEqual(federation.whole_ending(dict(self.CARD, domain="com", seen_as={"domain": "plum.home"})), "")

    def test_a_ca_for_names_of_the_internet_is_nobodys_to_import(self):
        ok, why = federation.ca_offer({"ca": "x", "domain": "example.com"}, "home", ["example.com"])
        self.assertFalse(ok)
        self.assertIn("a domain of the Internet", why)
        self.assertTrue(federation.ca_offer({"ca": "x", "domain": "plum"}, "home", ["plum"])[0])


class TestUseThisNetwork(unittest.TestCase):
    def test_the_mark_is_shown_as_two_people_compare_it(self):
        from kiwiserver import ui
        mark = "7f3a91c4" * 4
        self.assertEqual(ui.in_fours(mark), "7F3A 91C4 7F3A 91C4 7F3A 91C4 7F3A 91C4")
        link = "https://status.papaya.home/#use=" + mark
        place = ui.use_network({"mark": mark, "link": link})
        said = [r["title"] for p in place["parts"] if p["kind"] == "group" for r in p["rows"]]
        self.assertIn(ui.in_fours(mark), said)
        self.assertIn("copy:" + link, str(place))
        self.assertEqual(ui.use_network({"mark": "", "link": ""})["parts"][0]["title"], "No CA yet")



@unittest.skipUnless(tk.have("age") and tk.have("age-keygen") and tk._have_web(), "age, fastapi or uvicorn not installed")
class TestAFailedJobSaysWhy(tk.WebBase):
    def test_on_its_page_and_to_an_app(self):
        """Every job, not only an apply: "That did not work. Each machine below says why" stood above nothing (backlog 233)."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name = sorted(self.f.hosts)[0]
        self.c.kiwi = [sys.executable, "-c", "print('error: %s: its LUKS password is not on record (secrets/luks/%s.key)'); raise SystemExit(1)" % (name, name)]
        jid = self.c.start("wake", [name], user="anna")
        for _ in range(100):
            if self.c.job(jid)["state"] == "failed":
                break
            time.sleep(0.1)
        got = json.loads(self.ask("/api/jobs/" + jid)[1])
        self.assertEqual((got["state"], got["error"]), ("failed", "its LUKS password is not on record"))
        self.assertIn('class="banner bad">Failed: its LUKS password is not on record.</p>', self.ask("/jobs/" + jid)[1])
        self.c.kiwi = [sys.executable, "-c", "pass"]
        jid = self.c.start("wake", [name], user="anna")
        for _ in range(100):
            if self.c.job(jid)["state"] == "ok":
                break
            time.sleep(0.1)
        self.assertIsNone(json.loads(self.ask("/api/jobs/" + jid)[1])["error"])


if __name__ == "__main__":
    unittest.main()
