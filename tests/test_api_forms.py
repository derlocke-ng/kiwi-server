"""What only the page's forms did, for Kiwi (the Android app), on the page's own functions: the plan of *Rekey to
hybrid* in GET /api/store, a machine's History and the Audit log as JSON (GET /api/machines/{name}/history,
GET /api/timeline), and the Controllers page's forms: the network password, the SSH CA (create, sign), and
*Close store*. A change needs a controller's token and is audited under that controller; a read
takes the page's login too. Passwords go into no log, no audit line and no answer."""
import contextlib
import html
import io
import json
import logging
import os
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import cli, controlsync, store, timeline, util  # noqa: E402

NEW_PW = "another long password"
MACHINES = [{"name": "papaya", "hostname": "papaya.home", "role": "node", "modules": ["cloud", "backup"], "sites": [], "next": ""},
            {"name": "sorbet", "hostname": "sorbet.home", "role": "master", "modules": [], "sites": [], "next": ""}]


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class FormsBase(WebBase):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))

    def init(self, *a, **k):
        self.recovery = super().init(*a, **k)
        return self.recovery

    def call(self, method, path, body=None, token="tok", cookie=False):
        """(status, the answer as JSON, its headers)."""
        headers = {"Authorization": "Bearer " + token} if token else {}
        if cookie:
            headers["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"null"), r.headers
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"null"), e.headers

    def log_in(self):
        """The page's login: the store opens; the status check it starts is over before a test writes its own files."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        end = time.time() + 60
        while self.c.looking and time.time() < end:
            time.sleep(0.05)
        self.assertFalse(self.c.locked())

    def closed_again(self):
        """The store closed after it was open once: whose the controllers are is known then (without that: no role)."""
        self.log_in()
        self.c.lock_store()

    def last_audit(self):
        line = self.c.audit_tail(1)[0]
        return line["user"], line["what"]

    def caught(self):
        """Where a password must never be: everything said while asking, the audit log, the jobs."""
        said = logging.getLogger()
        seen = io.StringIO()
        catch = logging.StreamHandler(seen)
        said.addHandler(catch)
        self.addCleanup(said.removeHandler, catch)
        err = io.StringIO()
        self.enterContext(contextlib.redirect_stderr(err))

        def everything():
            texts = [seen.getvalue(), err.getvalue(), util.read_text(os.path.join(self.c.dir, "audit.jsonl"))]
            texts += [util.read_text(os.path.join(self.c.jobs_dir, f)) for f in os.listdir(self.c.jobs_dir)]
            return "\n".join(texts)
        return everything


class TestRekey(FormsBase):
    def init(self):
        with mock.patch.object(store, "pq_possible", lambda: False):      # a classic store even with a newer age
            return super().init()

    # ---- the plan of Rekey to hybrid ---------------------------------------------------------------------------
    def test_the_store_says_what_a_rekey_would_do(self):
        self.log_in()
        st = self.c.store
        self.assertFalse(st.pq())
        for name in ("laptop", "phone"):
            st.add(name, store.keygen()[1])
        self.c.note_kind("phone", "phone")                                 # a phone joins again like any controller
        everyone = [n for n, _k in st.ways() if n not in ("control", "recovery")]
        self.assertIn("phone", self.c.keys_move_plan()["join_again"])
        with mock.patch.object(store, "pq_possible", lambda: True):
            _s, page, _h = self.call("GET", "/api/store", token=None, cookie=True)
            self.assertEqual(page, {"keys": "classic", "old": [], "can": True, "why": "", "join_again": everyone})
            _s, phone, _h = self.call("GET", "/api/store")                 # the controller asking keeps its access
            self.assertEqual(phone["join_again"], [n for n in everyone if n != "phone"])
            body = self.ask("/controllers/move")[1]
            self.assertIn("On a phone, the Kiwi app joins again the same way.", body)
            self.assertNotIn("classic keys only", body)
        with mock.patch.object(store, "pq_possible", lambda: False), mock.patch.object(store, "age_version", lambda: "1.2.1"):
            _s, out, _h = self.call("GET", "/api/store")
            self.assertFalse(out["can"])
            self.assertIn("age 1.3 or later", out["why"])
            self.assertIn(out["why"], html.unescape(self.ask("/controllers/move")[1]))     # the page's words


class TestApiForms(FormsBase):
    # ---- who may ask -----------------------------------------------------------------------------------------
    def test_a_change_needs_a_controller_and_a_read_takes_the_page_login_too(self):
        self.log_in()
        writes = (("POST", "/api/control/password"), ("POST", "/api/sshca/sign"),
                  ("POST", "/api/store/lock"), ("POST", "/api/store/close"))
        reads = ("/api/store", "/api/sshca", "/api/timeline", "/api/machines/papaya/history", "/api/hosts/papaya/history")
        for method, path in writes:
            for token, cookie in ((None, False), ("not-a-token", False), (None, True)):
                self.assertEqual(self.call(method, path, {}, token=token, cookie=cookie)[0], 401, (path, token, cookie))
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps({"hosts": MACHINES}))
        with mock.patch.object(self.c, "own_history", lambda name, days=30: []):
            for path in reads:
                self.assertEqual(self.call("GET", path, token=None)[0], 401, path)
                self.assertEqual(self.call("GET", path, token="not-a-token")[0], 401, path)
                self.assertEqual(self.call("GET", path, token=None, cookie=True)[0], 200, path)
                self.assertEqual(self.call("GET", path)[0], 200, path)
        self.assertFalse(self.c.locked())                                   # nothing above closed it

    # ---- History and the Audit log -----------------------------------------------------------------------------
    def history_setup(self):
        self.log_in()
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps({"hosts": MACHINES}))
        self.c.audit("admin", "apply", hosts=["papaya"], result="failed")
        self.c.audit("laptop", "apply", hosts=["sorbet"], result="ok")
        now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        util.write_text(os.path.join(self.c.jobs_dir, "20261208-000001-aaaa.json"), json.dumps(
            {"id": "20261208-000001-aaaa", "action": "save", "hosts": ["papaya"], "user": "phone", "state": "ok", "started": now}))
        return [{"time": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - 3 * 3600)),
                 "what": "applied: 3 changes, from laptop", "kind": "apply"}]

    def test_a_machines_history_as_its_tab_shows_it(self):
        own = self.history_setup()
        with mock.patch.object(self.c, "own_history", lambda name, days=30: own if name == "papaya" else None):
            st, out, _h = self.call("GET", "/api/machines/papaya/history")
            self.assertEqual(st, 200, out)
            self.assertEqual(out["filters"], [list(f) for f in timeline.FILTERS])
            self.assertEqual((out["show"], out["own_answered"]), ("all", True))
            self.assertEqual(out["days"][0]["day"], "Today")
            items = [i for d in out["days"] for i in d["items"]]
            self.assertEqual({k for i in items for k in i},
                             {"what", "detail", "job", "state", "badge", "clock", "who", "hosts", "time"})
            failed = next(i for i in items if i["state"] == "failed")
            self.assertEqual((failed["what"], failed["badge"], failed["who"]), ("Apply failed", "did not work", "network password"))
            self.assertRegex(failed["clock"], r"^\d\d:\d\d$")
            saved = next(i for i in items if i["job"] == "20261208-000001-aaaa")
            self.assertEqual((saved["what"], saved["who"], saved["badge"]), ("Backed up", "phone", ""))
            self.assertIn("Applied (3 changes)", [i["what"] for i in items])                # what papaya remembers itself
            self.assertNotIn("laptop", [i["who"] for i in items if i["state"] == "ok" and i["what"] == "Applied"])  # sorbet's
            page = self.ask("/hosts/papaya?tab=history")[1]
            for i in items:                                                                 # the tab shows the same
                self.assertIn(i["what"], page)
            self.assertEqual(self.call("GET", "/api/hosts/papaya/history")[1], out)        # the old name of the route
            _s, problems, _h = self.call("GET", "/api/machines/papaya/history?show=problems")
            self.assertEqual([i["state"] for d in problems["days"] for i in d["items"]], ["failed"])
            _s, backups, _h = self.call("GET", "/api/machines/papaya/history?show=backups")
            self.assertEqual([i["what"] for d in backups["days"] for i in d["items"]], ["Backed up"])
            _s, other, _h = self.call("GET", "/api/machines/papaya/history?show=nonsense")
            self.assertEqual(other["show"], "all")                                          # as the page: all
            _s, sorbet, _h = self.call("GET", "/api/machines/sorbet/history")
            self.assertFalse(sorbet["own_answered"])                                        # it did not answer
            self.assertIn("did not answer", self.ask("/hosts/sorbet?tab=history")[1])
            self.assertEqual(self.call("GET", "/api/machines/nowhere/history")[:2], (404, {"error": "no such machine"}))

    def test_a_controller_fetches_its_unlock_kit_and_gives_its_key(self):
        """docs/design/unlock-kit.md (the owner, 13 Dec 2026): the phone's own SSH key goes into the boot systems by a job
        of the control node, and the kit comes as an age file only that controller's key opens."""
        from kiwiserver import config, unlock
        self.log_in()
        secret, public = store.keygen()
        ways = self.c.controllers
        self.enterContext(mock.patch.object(self.c, "controllers", lambda: list(ways()) + [("phone", public)]))
        phone = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"
        self.assertEqual(self.call("GET", "/api/unlock/kit", token="")[0], 401)                 # a controller's token only
        self.assertEqual(self.call("POST", "/api/unlock/key", {"public": "ssh-rsa AAAA"})[0], 400)
        st, out, _h = self.call("POST", "/api/unlock/key", {"public": phone + " kiwi@pixel"})
        self.assertEqual((st, out), (200, {"job": ""}))                 # (written behind the answer: tests/test_boot_keys.py)
        self.assertEqual(unlock.controller_keys(config.Fleet.load(self.c.fleet_path)), {"phone": phone})
        self.assertEqual(self.call("POST", "/api/unlock/key", {"public": phone})[1], {"job": ""})   # the same: nothing to do
        kit = {"made": 1, "sum": "abc", "machines": [{"name": "papaya", "addresses": ["192.168.2.30"], "port": 2222,
                                                      "host_key": "ssh-ed25519 AAAAboot", "password": "thediskkey", "ready": True}]}
        with mock.patch.object(unlock, "kit", lambda fleet, name: dict(kit, **{"for": name})), \
                mock.patch.object(self.c, "unlock_picture", lambda: []):
            st, state, _h = self.call("GET", "/api/unlock")
            self.assertEqual(state.get("kit"), {"sum": "abc", "key": True, "ready": ["papaya"], "waits": [], "no_pq": [],
                                                 "away": []}, state)
            self.assertNotIn("thediskkey", json.dumps(state))
            st, got, headers = self.call("GET", "/api/unlock/kit")
        self.assertEqual((st, got["sum"], headers["Cache-Control"]), (200, "abc", "no-store"))
        import base64
        path = os.path.join(self.tmp, "kit.age")
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(got["kit"]))
        inside = json.loads(store.decrypt_file(secret, path))
        self.assertEqual((inside["for"], inside["machines"][0]["password"]), ("phone", "thediskkey"))      # for its key only
        line = self.c.audit_tail(1)[0]
        self.assertEqual((line["user"], line["what"], line["hosts"]), ("phone", "unlock kit fetched", ["papaya"]))
        self.assertNotIn("thediskkey", json.dumps(self.c.audit_tail(20)))
        # the controller removed: its key leaves the boot systems too
        with mock.patch.object(self.c.store, "remove", lambda name: None), mock.patch.object(self.c, "_for_the_keys_now", lambda: None):
            self.c.remove("phone", user="admin")
        from kiwiserver import config
        self.assertEqual(unlock.controller_keys(config.Fleet.load(self.c.fleet_path)), {})
        end = time.time() + 30                  # (its boot-keys job ends before the test's folder goes)
        while any(j["state"] in ("waiting", "running") for j in self.c.jobs()) and time.time() < end:
            time.sleep(0.05)

    def test_a_new_address_is_in_the_unlock_answer_and_allowed_by_a_job(self):
        """A machine that waits at boot and dials from an address no master knows (backlog 395), for Kiwi: what the last look
        had of it, and Allow once as a job with the address the person saw."""
        self.log_in()
        x = {"machine": "papaya", "address": "198.51.33.20", "was": ["198.51.100.7"], "masters": ["crumble"]}
        let = {"machine": "papaya", "address": "198.51.33.21", "until": 9, "masters": ["crumble"]}
        other = {"machine": "sorbet", "address": "192.0.2.9"}                 # it runs: no question
        seen = {"hosts": [{"host": "papaya", "ok": False, "state": "down", "problems": [{"key": "new-address", "level": "bad", "text": "waiting"}]},
                          {"host": "sorbet", "ok": True, "state": "ok", "problems": []}]}
        from kiwiserver import bootrelay
        said = {"asks": [x, other], "allowed": [let], "silent": ["crumble-b"]}
        with mock.patch.object(self.c, "unlock_picture", lambda: []), mock.patch.object(self.c, "status", lambda *a, **k: seen), \
                mock.patch.object(self.c, "unlock_kit_state", lambda who: {}), mock.patch.object(bootrelay, "dials", lambda *a, **k: said):
            st, got, _h = self.call("GET", "/api/unlock")
            self.assertEqual((st, got["addresses"], got["allowed"], got["silent"]), (200, [x], [let], ["crumble-b"]))
            # a home's public address: for who may allow it, not for everybody who reads the page
            self.c.audit("pixel", "address-allow", hosts=["papaya"], allowed_address="198.51.33.20")
            for role, sees in (("admin", True), ("operator", False), ("viewer", False)):
                with mock.patch.object(self.c, "role_of", lambda who, role=role, **kw: role):
                    said_now = [self.call("GET", p)[:2] for p in ("/api/unlock", "/api/timeline", "/api/activity")]
                    self.assertEqual([s for s, _b in said_now], [200] * 3)
                    self.assertEqual(["198.51.33.20" in json.dumps(b) for _s, b in said_now], [sees] * 3, role)
                    self.assertEqual("address" + "es" in said_now[0][1], sees)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts, **kw: started.append((action, hosts, kw["at"])) or "job1"):
            st, got, _h = self.call("POST", "/api/jobs", {"action": "address-allow", "hosts": ["papaya"], "at": "198.51.33.20"})
        self.assertEqual((st, got, started), (200, {"job": "job1"}, [("address-allow", ["papaya"], "198.51.33.20")]))
        from kiwiserver import may
        self.assertEqual(may.job_needs("address-allow", "198.51.33.20"), "controllers")       # admins alone
        self.assertEqual(may.takes("GET", "/hosts/{name}/new-address"), "controllers")         # and its button is offered to them alone
        # its page: each address with its button, and a field for one that is not listed, both the same job
        ask = dict(x, first=1, last=2, near="", site=[], wait=None, here=False, beside=[], let=[], others=[], more=1, copied=False, changes=False)
        with mock.patch.object(self.c, "new_addresses", lambda name: {"asks": [ask], "allowed": [], "silent": []}):
            with urllib.request.urlopen(urllib.request.Request(self.url + "/hosts/papaya/new-address", headers={"Cookie": self.cookie})) as r:
                html = r.read().decode()
        self.assertEqual(html.count('name="action" value="address-allow"'), 2, html[-3000:])
        self.assertIn('name="at" value="198.51.33.20"', html)
        self.assertRegex(html, r'<input[^>]*name="at"[^>]*(required|pattern)')

    def test_a_phone_asks_before_it_sends_a_password_through_a_master(self):
        """The masters are asked live, by a run of kiwi-server of its own; its answer goes to who may read the unlock kit."""
        self.log_in()
        with open(self.c.fleet_path) as fh:
            name = sorted(__import__("yaml").safe_load(fh)["hosts"])[0]
        path = "/api/unlock/%s/tunnel" % name
        self.enterContext(mock.patch.object(self.c, "fleet_info", lambda *a, **k: {"hosts": [{"name": name}]}))

        def answers(text, rc=0):
            self.c.kiwi = [sys.executable, "-c", "import sys; assert sys.argv[1:] == %r, sys.argv; print(%r); sys.exit(%d)" % (
                ["unlock", self.c.fleet_path, name, "--tunnel", "--porcelain", "--through", name], text, rc)]
            return self.call("GET", path + "?master=" + name)
        st, got, headers = answers('{"safe": true, "why": ""}')
        self.assertEqual((st, got, headers["Cache-Control"]), (200, {"safe": True, "why": ""}, "no-store"))
        why = "no master says where its unlock tunnel comes from"
        self.assertEqual(answers(json.dumps({"safe": False, "why": why}))[:2], (200, {"safe": False, "why": why}))
        self.assertEqual(answers("{}")[1], {"safe": False, "why": ""})         # an answer that does not say it is no yes
        self.assertEqual([answers("error: x", 1)[0], answers("not JSON")[0]], [409, 409])
        self.assertEqual(self.call("GET", "/api/unlock/nobody/tunnel")[0], 404)
        # without a login or a token: nothing, not even whether there is such a machine
        self.assertEqual([self.call("GET", p, token="")[0] for p in (path, "/api/unlock/nobody/tunnel")], [401, 401])
        self.assertEqual(self.call("GET", path + "?master=--porcelain")[0], 400)
        from kiwiserver import may
        self.assertEqual(may.takes("GET", "/api/unlock/{name}/tunnel"), "secrets")

    def test_a_finished_job_keeps_which_app_or_model_it_was(self):
        from kiwiserver import ui
        self.log_in()
        for job, action, part, result in (("j1", "move", "immich", "ok"), ("j2", "ai-load", "ai: lab/model", "ok"),
                                          ("j3", "move", "nextcloud", "failed")):
            hosts = ["papaya", "sorbet"] if action == "move" else ["papaya"]
            self.c.audit("admin", action, hosts=hosts, job=job, part=part)
            self.c.audit("admin", action, hosts=hosts, job=job, result=result, error="no room" if result == "failed" else "")
        phone = self.call("GET", "/api/timeline")[1]
        items = [i for day in phone["days"] for i in day["items"] if i["job"] in ("j1", "j2", "j3")]
        self.assertCountEqual([i["what"] for i in items], ["Moved an app · immich", "Loaded a model on · ai: lab/model", "Move failed · nextcloud"])
        self.assertEqual([(i["job"], i["detail"]) for i in items if i["state"] == "failed"], [("j3", "no room")])
        page = self.ask("/activity")[1]
        got = self.call("GET", "/api/activity")[1]         # Kiwi Server reads the lines, newest first, and puts them together itself
        app = ui.audit_log(timeline.merge(jobs=got["jobs"], log=got["entries"]))
        for part in ("immich", "ai: lab/model", "nextcloud"):
            self.assertIn(part, page)
            self.assertIn(part, json.dumps(app))

    def test_the_audit_log_as_its_page_shows_it(self):
        self.history_setup()
        st, out, _h = self.call("GET", "/api/timeline")
        self.assertEqual(st, 200, out)
        self.assertEqual((out["show"], out["filters"]), ("all", [list(f) for f in timeline.FILTERS]))
        self.assertNotIn("own_answered", out)                       # no machine is asked
        items = [i for d in out["days"] for i in d["items"]]
        self.assertEqual(sorted(i["hosts"][0] for i in items if i["what"] in ("Applied", "Apply failed")), ["papaya", "sorbet"])
        page = self.ask("/activity")[1]
        for i in items:
            self.assertIn(i["what"], page)
        _s, problems, _h = self.call("GET", "/api/timeline?show=problems")
        self.assertEqual([i["hosts"] for d in problems["days"] for i in d["items"]], [["papaya"]])
        self.assertEqual(sorted(self.call("GET", "/api/activity")[1]), ["entries", "jobs"])     # /api/activity stays

    # ---- Controllers: the network password ----------------------------------------------------------------
    def test_the_control_page_password_as_the_form_changes_it(self):
        everything = self.caught()
        self.closed_again()
        st, out, _h = self.call("POST", "/api/control/password", {"old": self.PW, "new": NEW_PW})
        self.assertEqual((st, out), (409, {"error": "the secret store is closed: log in", "closed": True}))
        self.log_in()
        for body, code, said in (({"old": self.PW, "new": NEW_PW, "again": NEW_PW + "x"}, 400, "the two new passwords are not the same"),
                                 ({"old": "wrong wrong wrong", "new": NEW_PW}, 400, "the current password is not right"),
                                 ({"old": self.PW, "new": "short"}, 400, "12 characters at least"),
                                 ({"old": self.PW, "new": 12345678901234}, 400, "a JSON object"),
                                 (b"not json", 400, "a JSON object")):
            st, out, _h = self.call("POST", "/api/control/password", body)
            self.assertEqual(st, code, out)
            self.assertIn(said, out["error"])
        self.assertIsNotNone(self.c.login(self.PW))                        # nothing changed so far
        st, out, _h = self.call("POST", "/api/control/password", {"old": self.PW, "new": NEW_PW, "again": NEW_PW})
        self.assertEqual((st, out), (200, {"changed": True}))
        self.assertEqual(self.last_audit(), ("phone", "changed the control password"))
        self.c.lock_store()
        self.assertIsNone(self.c.login(self.PW))
        self.assertIsNotNone(self.c.login(NEW_PW))
        text = everything()
        for secret in (self.PW, NEW_PW):
            self.assertNotIn(secret, text)

    def test_a_forgotten_password_with_the_recovery_key(self):
        """As Recovery key under the login page's Can't log in?, for a controller: the store may be closed; what is wrong changes nothing."""
        everything = self.caught()
        self.closed_again()
        good = {"recovery": self.recovery, "new": NEW_PW}
        self.assertEqual(self.call("POST", "/api/recover", good, token=None)[0], 401)
        self.assertEqual(self.call("POST", "/api/recover", good, token="not-a-token")[0], 401)
        for body, said in ((dict(good, new="short"), "12 characters at least"),
                           (dict(good, again=NEW_PW + "x"), "the two new passwords are not the same"),
                           (dict(good, recovery=self.PW), "not this network's recovery key"),
                           (dict(good, recovery=None), "a JSON object"), (b"not json", "a JSON object")):
            st, out, _h = self.call("POST", "/api/recover", body)
            self.assertEqual(st, 400, out)
            self.assertIn(said, out["error"])
        self.assertTrue(self.c.locked())                                    # nothing opened or changed it so far
        self.assertIsNotNone(self.c.login(self.PW))
        self.c.lock_store()
        st, out, _h = self.call("POST", "/api/recover", dict(good, again=NEW_PW))
        self.assertEqual((st, out), (200, {"changed": True}))               # (no login of the page in it)
        self.assertFalse(self.c.locked())
        self.assertIn("the recovery key set a new control password", [x["what"] for x in self.c.audit_tail(5)])
        self.c.lock_store()
        self.assertIsNone(self.c.login(self.PW))
        self.assertIsNotNone(self.c.login(NEW_PW))
        text = everything()
        for secret in (self.PW, NEW_PW, self.recovery):
            self.assertNotIn(secret, text)

    def test_kiwi_gets_the_row_once_it_has_the_form(self):
        """X-Kiwi-Own names what this Kiwi has a screen of its own for: without `recover` the row would open nothing there."""
        self.log_in()

        def rows(own):
            head = {"Authorization": "Bearer tok", "Accept": "application/json", **({"X-Kiwi-Own": own} if own is not None else {})}
            with urllib.request.urlopen(urllib.request.Request(self.url + "/controllers", headers=head)) as r:
                place = json.loads(r.read())["place"]
            return [x.get("go") or "" for p in place["parts"] if p.get("title") == "This controller" for x in p["rows"] if x["title"] == title]
        title = "Network password"
        for own, there in ((None, []), ("", []), ("recovery", []), ("recover", ["/recover"]), ("move, recover", ["/recover"])):
            self.assertEqual(rows(own), there, own)
        self.enterContext(mock.patch.multiple(self.c.cred_reset(), _who=lambda: {"phone": "age1phone"}, _is_admin=lambda name: True))
        title = "Credential reset"          # (the row is there for every Kiwi; it leads somewhere where that Kiwi has the screen)
        for own, there in ((None, ""), ("recover", ""), ("recover, reset", "/credential-reset")):
            self.assertEqual(rows(own), [there], own)

    def test_the_recovery_key_is_tried_and_nothing_else_happens(self):
        """The Recovery plan's Try…, on the page and as Kiwi asks: compared only, the store as it was, the day kept until the
        network has another recovery key."""
        everything = self.caught()
        self.log_in()
        self.enterContext(mock.patch.object(self.c, "kiwi", [sys.executable, "-m", "kiwiserver"]))
        lib = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib")
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared", PYTHONPATH=lib))     # (this tree's, not one that is installed)
        said = lambda: next(c for c in self.c.recovery()["checks"] if c["id"] == "recovery-key")    # noqa: E731
        self.assertEqual((said()["ok"], said()["line"], [d["do"] for d in said()["do"]]), (None, "Never tried", ["recovery-try"]))
        self.assertIn("/recovery/try", self.ask("/recovery")[1])
        self.assertEqual(self.call("POST", "/api/recovery/try", {"recovery": self.recovery}, token=None)[0], 401)
        for body in ({"recovery": self.PW}, {"recovery": "AGE-SECRET-KEY-1NOTTHEONE"}, {}):
            self.assertEqual(self.call("POST", "/api/recovery/try", body)[0], 400, body)
        self.assertIsNone(said()["ok"])
        page = self.ask("/recovery/try")[1]
        self.assertIn('name="recovery"', page)
        wrong = self.ask("/recovery/try", {"csrf": self.c.csrf(self.cookie.split("=", 1)[1]), "recovery": NEW_PW})[1]
        self.assertIn("not this network", html.unescape(wrong))
        self.assertNotIn(NEW_PW, wrong)
        self.c.lock_store()                     # (the store closed: it stays closed)
        st, out, _h = self.call("POST", "/api/recovery/try", {"recovery": " ".join((self.recovery[:20], self.recovery[20:])).lower()})
        self.assertEqual((st, out, self.c.locked()), (200, {"good": True}, True))
        self.log_in()
        self.assertEqual((said()["ok"], said()["line"].split(" on ")[0], said()["do"]), (True, "Tried", []))
        everybody = everything()
        for secret in (self.recovery, self.recovery.lower(), NEW_PW):
            self.assertNotIn(secret, everybody)
        from kiwiserver import fleetstate
        fleetstate.change(self.c.fleet_dir, lambda s: s["recovery_tried"].update(at=int(time.time()) - 400 * 86400))
        self.c._reads.clear()
        self.assertIsNone(said()["ok"])         # over a year ago: asked for again
        self.assertIn("Last tried on", said()["line"])
        fleetstate.change(self.c.fleet_dir, lambda s: s["recovery_tried"].update(at=int(time.time()), key="age1another"))
        self.c._reads.clear()
        self.assertEqual(said()["line"], "Never tried")         # another key since: this one was never tried

    def test_a_wrong_recovery_key_is_taken_five_times(self):
        self.closed_again()
        for _ in range(5):
            self.assertIsNone(self.c.reset_password("AGE-SECRET-KEY-1NOTTHEONE", NEW_PW, "127.0.0.1"))
        for where, body in (("/api/recover", {"recovery": self.recovery, "new": NEW_PW}), ("/api/recovery/try", {"recovery": self.recovery})):
            st, out, _h = self.call("POST", where, body)
            self.assertEqual(st, 400, out)                                  # the right one neither, for ten minutes
            self.assertIn("The key was not looked at", out["error"])        # (and never "not this network's": it is)
        self.assertIsNone(self.c.login(NEW_PW))

    def test_a_right_key_that_could_not_be_checked_is_not_called_a_wrong_one(self):
        """age-keygen failing for a moment, or a file of the network missing: said as that, and no try is counted (29 Dec 2026: a new key
        was refused as "not this network's", and nobody could say why)."""
        self.closed_again()
        real = store._age
        broken = lambda argv, *a, **kw: (subprocess.CompletedProcess(argv, 2, "", "fatal error: failed to reserve page summary memory\n")     # noqa: E731
                                         if argv[0] == "age-keygen" else real(argv, *a, **kw))
        asks = (("/api/recover", {"recovery": self.recovery, "new": NEW_PW}), ("/api/recovery/try", {"recovery": self.recovery}))
        with mock.patch.object(store, "_age", broken):
            for where, body in asks * 3:
                st, out, _h = self.call("POST", where, body)
                self.assertEqual(st, 400, out)
                self.assertIn("could not be checked", out["error"])
                self.assertIn("page summary memory", out["error"])
                self.assertNotIn(self.recovery, out["error"])
        with mock.patch.object(self.c, "ready", lambda: False):
            for where, body in asks:
                self.assertIn("not complete", self.call("POST", where, body)[1]["error"])
        self.assertTrue(self.c.locked())
        self.assertEqual(self.call("POST", "/api/recover", asks[0][1])[:2], (200, {"changed": True}))      # six tries, none counted

    def test_a_typing_mistake_in_the_key_is_a_wrong_key(self):
        self.closed_again()
        typo = self.recovery[:-1] + ("Q" if self.recovery[-1] != "Q" else "P")
        for where, body in (("/api/recover", {"recovery": typo, "new": NEW_PW}), ("/api/recovery/try", {"recovery": typo})):
            st, out, _h = self.call("POST", where, body)
            self.assertEqual(st, 400, out)
            self.assertIn("not this network's recovery key", out["error"])
        self.assertEqual(len(self.c._tries("127.0.0.1", self.c.clock())), 2)

    def test_the_command_hands_both_to_the_control_node(self):
        """`control new-password` (Kiwi Server's Network password, New…): a line each on stdin, none among the arguments."""
        self.closed_again()
        api = controlsync.Api(self.url)
        api.token = "tok"
        for given, rc in (("%s\nshort\n" % self.recovery, 1), ("%s\n%s\n" % (self.recovery, NEW_PW), 0)):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(controlsync, "api_for", lambda *a, **k: (api, "key")), mock.patch.object(sys, "stdin", io.StringIO(given)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["control", "new-password", self.f.path]) or 0, rc, err.getvalue())
            self.assertNotIn(self.recovery, out.getvalue() + err.getvalue())
        self.c.lock_store()
        self.assertIsNotNone(self.c.login(NEW_PW))

    # ---- Controllers: the SSH CA ------------------------------------------------------------------------------------
    def fake_sshca(self):
        """`kiwi-server sshca` as it works, with ssh-keygen: sign signs the key file given, with the SSH CA the network
        was made with (setup.make)."""
        ca = os.path.join(self.c.fleet_dir, "secrets", "ssh_ca")

        def do(*argv, user="admin"):
            if self.c.locked():
                raise util.KiwiError("the secret store is closed: log in")
            if argv[0] == "sign":
                subprocess.run(["ssh-keygen", "-q", "-s", ca, "-I", "test", "-n", "core", "-V", "-5m:+%sd" % argv[3], argv[1]],
                               check=True, capture_output=True)
            return ""
        self.enterContext(mock.patch.object(self.c, "sshca_do", do))

    @unittest.skipUnless(have("ssh-keygen"), "ssh-keygen not installed")
    def test_the_ssh_ca_signs_as_the_page_does(self):
        self.fake_sshca()
        key = os.path.join(self.tmp, "id_ed25519")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "anna@laptop", "-f", key], check=True)
        public = util.read_text(key + ".pub").strip()
        self.closed_again()
        self.assertEqual(self.call("POST", "/api/sshca/sign", {"public_key": public})[:2], (409, {"error": "the secret store is closed: log in", "closed": True}))
        self.log_in()
        # every network has its SSH CA from its first run: nothing creates one here
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi ssh ca",
                        "-f", os.path.join(self.c.fleet_dir, "secrets", "ssh_ca")], check=True)
        self.assertEqual(self.call("POST", "/api/sshca")[0], 405)
        made = self.call("GET", "/api/sshca")[1]
        self.assertTrue(made["made"])
        self.assertTrue(made["fingerprint"].startswith("SHA256:"))
        self.assertEqual(made, self.call("GET", "/api/sshca", token=None, cookie=True)[1])
        page = self.ask("/controllers")[1]
        self.assertIn(made["fingerprint"], page)                            # the page shows the same CA
        self.assertNotIn("sshca-init", page)
        for body, said in (({"public_key": "not a key"}, "not a public SSH key"),
                           ({"public_key": public + "\n" + public}, "not a public SSH key"),
                           ({"public_key": public, "days": 0}, "1 to 365"),
                           ({"public_key": public, "days": 366}, "1 to 365"),
                           ({"public_key": public, "days": "a week"}, "1 to 365"),
                           ({"public_key": public, "days": True}, "1 to 365")):
            st, out, _h = self.call("POST", "/api/sshca/sign", body)
            self.assertEqual(st, 400, (body, out))
            self.assertIn(said, out["error"])
        st, out, headers = self.call("POST", "/api/sshca/sign", {"public_key": public, "days": 7})
        self.assertEqual(st, 200, out)
        self.assertEqual(sorted(out), ["certificate", "days"])
        self.assertEqual(out["days"], 7)
        self.assertTrue(out["certificate"].startswith("ssh-ed25519-cert-v01@openssh.com "))
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        line = self.c.audit_tail(1)[0]
        self.assertEqual((line["user"], line["what"], line["name"]), ("phone", "an SSH key signed for 7 days", "anna@laptop"))
        st, out, _h = self.call("POST", "/api/sshca/sign", {"public_key": public})          # the page's 30 when left out
        self.assertEqual((st, out["days"]), (200, 30))
        cert = os.path.join(self.tmp, "cert.pub")
        util.write_text(cert, out["certificate"] + "\n")
        shown = subprocess.run(["ssh-keygen", "-L", "-f", cert], capture_output=True, text=True).stdout
        self.assertIn("core", shown)                                        # the network's admin user, no other
        self.assertNotIn(util.read_text(key).strip(), json.dumps(out))      # the private key never came here at all

    # ---- Close store ---------------------------------------------------------------------------------
    def test_the_store_is_closed_as_the_audit_log_page_closes_it(self):
        self.log_in()
        self.assertEqual(self.call("POST", "/api/store/lock")[:2], (200, {"closed": True}))
        self.assertTrue(self.c.locked())
        self.assertEqual(self.last_audit(), ("phone", "closed the secret store"))
        self.assertEqual(self.call("GET", "/api/machines/papaya/history")[:2], (409, {"error": "the secret store is closed: log in", "closed": True}))
        self.assertEqual(self.call("GET", "/api/timeline")[0], 200)          # the audit log is not in the store
        self.assertIsNotNone(self.c.login(self.PW))
        self.assertEqual(self.call("POST", "/api/store/close")[:2], (200, {"closed": True}))     # the word list's verb
        self.assertTrue(self.c.locked())


if __name__ == "__main__":
    unittest.main()
