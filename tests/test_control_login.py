"""Logins on the control node, through the page, the game page and the API."""
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import auditchain, fleetstate, play, store, util  # noqa: E402


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class LoginTest(WebBase):
    def setUp(self):
        self.enterContext(mock.patch.dict(store.SCRYPT, n=2 ** 10))
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="192.168.2.0/24", KIWI_PROXY="127.0.0.1",
                                          KIWI_PLAY_HOST="play.example"))
        super().setUp()
        self.c.look = mock.Mock()
        self.c.arm_auto = mock.Mock()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.token = self.cookie.partition("=")[2]
        self.csrf = self.c.csrf(self.token)
        for name in ("phone", "laptop"):
            self.c.store.add(name, store.keygen(self.c.store.pq())[1])

    def send(self, path, body=None, who="", method=None, cookie="", form=None, url="", **headers):
        if who:
            headers["Authorization"] = "Bearer " + self.c._controller_token(who)
        if cookie:
            headers["Cookie"] = cookie
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request((url or self.url) + path, data=data, method=method, headers=headers)
        try:
            r = urllib.request.build_opener(Stay).open(req, timeout=20)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            raw = r.read()
            return r.status, json.loads(raw) if raw[:1] == b"{" else raw.decode(), r.headers

    def test_controller_lan(self):
        lan = {"X-Real-IP": "192.168.2.42"}
        self.assertEqual(self.send("/login", **lan)[0], 403)
        self.assertEqual(self.send("/api/me", cookie=self.cookie, **lan)[0], 403)
        self.assertEqual(self.send("/api/v1/me", who="phone", **lan)[0], 200)
        with mock.patch.object(self.c, "controller", return_value=None):
            self.assertEqual(self.send("/login", Authorization="Bearer invalid", **lan)[0], 403)
        self.assertEqual(self.send("/healthz", **lan)[0], 200)

    def test_lan_token_and_agents(self):
        from kiwiserver import web
        with mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="127.0.0.0/8"):
            _, port = serve_app(self, web.make_app(self.c), log_level="error")
        url = "http://127.0.0.1:%d" % port
        for path in ("/login", "/recover", "/api/v1/setup", "/status"):
            with self.subTest(path):
                self.assertEqual(self.send(path, url=url, Authorization="Bearer invalid")[0], 403)
        self.assertEqual(self.send("/api/me", url=url, who="laptop")[0], 200)
        watch = self.send("/api/watch", {}, who="phone", url=url)[1]["token"]
        self.assertEqual(self.send("/api/v1/watch", url=url, Authorization="Bearer " + watch)[0], 200)
        with self.subTest("watch only"):
            self.assertEqual(self.send("/login", url=url, Authorization="Bearer " + watch)[0], 403)
        for old, new, method in (("report", "machines/report", "POST"), ("client/report", "desktops/report", "POST"),
                                 ("pieces/names", "bundle/names", "GET"), ("client/join/short", "desktops/enrol/short", "GET")):
            with self.subTest(new):
                self.assertEqual(self.send("/api/" + old, method=method, url=url)[:2],
                                 self.send("/api/v1/" + new, method=method, url=url)[:2])

    def test_spare(self):
        from kiwiserver import spareweb
        taker = mock.Mock()
        _, port = serve_app(self, spareweb.make_app(self.f.path, taker=taker), log_level="error")
        url = "http://127.0.0.1:%d" % port
        take = "/api/v1/spare/take"
        with self.subTest("limit"):
            # The spare answers as soon as it sees the size, before it takes even the first byte.
            for path in (take, "/take"):
                self.assertEqual(self.send(path, url=url, method="POST", **{"Content-Length": str((1 << 20) + 1)})[0], 413)
        with self.subTest("LAN"):
            self.assertEqual(self.send(take, {"password": "pw"}, url=url, **{"X-Real-IP": "192.168.2.42"})[0], 403)
        taker.start.reset_mock()
        self.assertEqual(self.send(take, {"password": "pw"}, url=url, **{"X-Real-IP": "10.8.0.4"})[0], 202)
        taker.start.assert_called_once_with("pw", "10.8.0.4", False)

    def test_no_self_removal(self):
        for closed in (False, True):
            with self.subTest(closed=closed):
                if closed:
                    self.c.cred_reset()._tell = lambda text: None
                    self.assertEqual(self.send("/api/credential-reset", {}, "phone")[0], 200)
                    self.c.lock_store()
                status = self.send("/controllers/remove", who="phone", form={"name": "phone"}, Accept="application/json")[0]
                self.assertIn(status, (400, 409))
                self.assertEqual(self.send("/api/me", who="phone")[0], 200)
                self.assertNotIn("phone", self.c.barred()[0])

    def invites(self, person=""):
        self.c.join_approval = True
        def invite(who):
            status, out, _h = self.send("/api/invite", {}, who, **{"X-Kiwi-Person": person})
            self.assertEqual(status, 200, out)
            return out["link"].partition("#join=")[2]
        invite("laptop")
        invite("phone")
        code = invite("phone")
        self.assertTrue(self.send("/api/join", {"name": "tablet", "code": code, "key": store.keygen(self.c.store.pq())[1]})[1]["waits"])

    def withdrawn(self):
        self.assertEqual([j["by"] for j in self.send("/api/invites", who="laptop")[1]["invites"]], ["laptop"])
        self.assertEqual(self.c.join_state("tablet"), ("refused", None))

    def test_remove_withdraws_both(self):
        self.invites()
        self.assertEqual(self.send("/api/controllers/phone", who="laptop", method="DELETE")[0], 200)
        self.withdrawn()

    def test_removed_while_the_invite_is_being_made(self):
        pem = self.c.ca_pem()
        def removed():
            self.assertEqual(self.send("/api/controllers/phone", who="laptop", method="DELETE")[0], 200)
            return pem
        with mock.patch.object(self.c, "ca_pem", removed):
            self.assertEqual(self.send("/api/invite", {}, "phone")[0], 409)
        self.assertEqual(self.send("/api/invites", who="laptop")[1]["invites"], [])

    def test_first_person_withdraws_both(self):
        self.invites()
        self.accounts()
        self.assertEqual(self.ask("/controllers/person", {"name": "laptop", "person": "anna", "csrf": self.csrf})[0], 303)
        self.withdrawn()

    def accounts(self):
        self.c.has_accounts = lambda: True
        self.c._roles_put({"anna": ["admins"], "bert": ["admins"], "olga": ["operators"]})

    def test_roles_on_withdraws_both(self):
        self.accounts()
        self.c.set_roles(False)
        self.c.set_person("laptop", "anna")
        self.invites()
        self.assertEqual(self.send("/api/controllers/roles", {"on": True}, "laptop")[0], 200)
        self.withdrawn()

    def test_another_person_withdraws_both(self):
        self.accounts()
        self.c.set_person("laptop", "anna")
        self.c.set_person("phone", "bert")
        self.invites()
        self.assertEqual(self.send("/api/controllers/phone/person", {"person": "olga"}, "laptop")[0], 200)
        self.withdrawn()

    def test_shared_controller_withdraws_both(self):
        self.accounts()
        self.c.set_person("laptop", "anna")
        self.c.set_person("phone", "*")
        self.c.set_admin_here("phone", True)
        self.invites("bert")
        self.assertEqual(self.send("/api/controllers/phone/admin-here", {"on": False}, "laptop")[0], 200)
        self.withdrawn()

    def test_logout_ends_just_this_login_including_its_refresh(self):
        now = int(time.time())
        self.c.clock = lambda: now
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        other = self.cookie
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        original = self.cookie
        csrf = self.c.csrf(original.partition("=")[2])
        self.assertEqual(self.ask("/logout", {"csrf": "wrong"})[0], 303)
        now += 45
        status, _body, headers = self.send("/api/me", cookie=original)
        self.assertEqual(status, 200)
        refreshed = headers["Set-Cookie"].partition(";")[0]
        self.assertNotEqual(original, refreshed)
        self.cookie = refreshed
        self.assertEqual(self.ask("/logout", {"csrf": csrf})[0], 303)
        for cookie in (refreshed, original):
            status, _body, headers = self.send("/api/me", cookie=cookie)
            self.assertEqual(status, 401)
            self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(self.send("/api/me", cookie=other)[0], 200)

    def test_game_logout(self):
        self.c.play_client = lambda: {"client": "game"}
        def login():
            return play.token(self.c._session_key, "anna")
        first, second = login(), login()
        cookie = play.COOKIE + "=" + first
        self.assertIn("anna ·", self.send("/play/", cookie=cookie)[1])
        with self.subTest("only the game's own form"):
            self.assertNotIn("Set-Cookie", self.send("/play/out", form={"csrf": self.csrf}, cookie=cookie)[2])
        csrf = play.csrf(self.c._session_key, first)
        self.assertEqual(self.send("/play/out", form={"csrf": csrf}, cookie=cookie)[0], 303)
        self.assertNotIn("anna ·", self.send("/play/", cookie=cookie)[1])
        self.assertIn("anna ·", self.send("/play/", cookie=play.COOKIE + "=" + second)[1])

    def test_account_back_after_an_end(self):
        now = int(self.c.clock())
        self.c.clock = lambda: now
        self.c.admin_client = lambda: {"issuer": "https://id.example", "client": "page", "secret": "s"}
        self.c.admin_back = lambda: "https://control.example/login/back"
        self.c.play_conf = lambda issuer: {"authorization_endpoint": issuer + "/login"}
        def login():
            _, _, headers = self.send("/login/account")
            state = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["state"][0]
            status, _, answer = self.send("/login/back?code=ok&state=" + state, cookie=headers["Set-Cookie"].partition(";")[0])
            self.assertEqual(status, 303)
            return answer["Set-Cookie"].partition(";")[0]
        with mock.patch.object(play, "signed_in", return_value=("anna", {"admins"})):
            old = login()
            self.c.sessions_end("anna")
            self.c._ended["*"] = now
            again = login()
            with self.subTest("same second"):
                self.assertEqual(self.send("/api/me", cookie=again)[0], 200)
                self.assertEqual(self.send("/api/me", cookie=old)[0], 401)
            fleetstate.change(self.tmp, lambda s: s.update(people={"ended": {"anna": now + 600}}))
            self.assertEqual(self.send("/api/me", cookie=again)[0], 401)
            fresh = login()
            now += 5
            self.assertEqual(self.send("/api/me", cookie=fresh)[0], 200)
            self.c.sessions_end("anna")
            self.assertEqual(self.send("/api/me", cookie=fresh)[0], 401)

    def emergency(self):
        self.accounts()
        self.c.accounts_answer = self.c._admin_now = lambda: True
        self.c.set_password_emergency(True)
        secret, public = store.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, store.copy_key_from(secret))
        return secret

    def test_recover_on_page(self):
        key = self.emergency()
        new = "a different network password"
        self.c.lock_store()
        self.assertEqual(self.ask("/recover", {"password": new, "again": new, "recovery": key})[0], 303)
        self.assertEqual(self.send("/api/me", cookie=self.cookie)[1]["name"], "admin")
        self.assertEqual(self.send("/api/me", cookie="kiwi_session=" + self.token)[0], 401)
        self.assertFalse(self.c._held_closed)
        self.assertIsNone(self.c.login(new))
        self.c.lock_store()
        self.assertIsNone(self.c.login(self.PW))
        self.assertTrue(self.c.login(new))

    def test_recover_by_controller(self):
        key = self.emergency()
        self.c.set_person("phone", "olga")
        self.c.look.reset_mock()
        with self.subTest("wrong key"):
            self.assertEqual(self.send("/api/recover", {"new": self.PW, "recovery": "wrong"}, "phone")[0], 400)
            self.assertEqual(self.c.audit_tail(1)[0]["user"], "phone")
        self.assertEqual(self.send("/api/recover", {"new": "a different network password", "recovery": key}, "phone")[:2],
                         (200, {"changed": True}))
        self.c.look.assert_called_once()
        entries = [e for e in self.c.audit_tail(12) if e["what"] in ("recovery failed", "the recovery key set a new control password")]
        self.assertEqual([(e["user"], e["person"], e["address"]) for e in entries], [("phone", "olga", "127.0.0.1")] * 2)

    def test_each_login_says_why(self):
        self.emergency()
        login, refused, done, answers = self.c.login, threading.Event(), threading.Event(), []
        def together(password, *a, **kw):
            result = login(password, *a, **kw)
            if password == self.PW:
                refused.set()
                done.wait(8)
            else:
                done.set()
            return result
        with mock.patch.object(self.c, "login", together):
            first = threading.Thread(target=lambda: answers.append(self.send("/login", form={"password": self.PW})[1]))
            first.start()
            self.assertTrue(refused.wait(8))
            other = self.send("/login", form={"password": "other"})[1]
            first.join(10)
        self.assertIn("Wrong password", other)
        self.assertIn("log in with your account", answers[0])

    def test_store_open_looks_once(self):
        self.c.lock_store()
        self.c.look.reset_mock()
        for pw, status in (("bad", 403), (self.PW, 200), (self.PW, 200)):
            self.assertEqual(self.send("/api/store/open", {"password": pw}, "phone")[0], status)
        self.c.look.assert_called_once()

    def test_hoster_and_logins(self):
        from kiwiserver import offboard, providers
        self.accounts()
        self.c.set_person("phone", "anna")
        self.c.logins = lambda name: []
        via = {"X-Real-IP": "10.8.0.7"}
        with mock.patch.object(providers, "get", return_value=mock.Mock(id="netcup", servers=lambda path: [])):
            self.assertEqual(self.send("/machines/hoster", {"provider": "netcup", "csrf": self.csrf}, cookie=self.cookie, **via)[0], 200)
            self.assertEqual(self.send("/api/hosters/netcup/login", {}, "phone", **via)[0], 200)
        for path in ("/api/machines/a/logins", "/api/hosts/a/logins"):
            self.assertEqual(self.send(path, who="phone", **via)[0], 200)
        log = self.c.audit_tail(10)
        with self.subTest("hosting provider"):
            self.assertEqual([(e["user"], e["address"]) for e in log if e["what"] == "signing in at the hosting provider netcup"],
                             [("phone", "10.8.0.7"), ("admin", "10.8.0.7")])
            self.assertTrue(offboard.knew("anna", [], log)["provider"])
        self.assertEqual([(e["person"], e.get("address")) for e in log if e["what"] == "logins shown"], [("anna", "10.8.0.7")] * 2)

    def test_chain_after_a_long_line(self):
        path = os.path.join(self.c.dir, "audit.jsonl")
        self.c.audit("admin", "a long entry", detail="x" * 140000)
        self.assertEqual(self.send("/api/invite", {}, "phone")[0], 200)
        self.assertEqual(auditchain.verify(path, auditchain.keys(self.tmp))["broken"], [])

    def test_chain_after_the_clock_went_back(self):
        path = os.path.join(self.c.dir, "audit.jsonl")
        old = "2001-01-01T00:00:00+0000"
        util.write_text(path, "")
        self.c.audit("admin", "first", time=old)
        self.c.audit("admin", "second")
        self.c.audit("admin", "third", time=old)
        self.c._audit_looked = 0
        with mock.patch.object(self.c, "_audit_days", return_value=(True, 30)):
            self.assertEqual(self.send("/api/invite", {}, "phone")[0], 200)
        self.assertEqual(auditchain.verify(path, auditchain.keys(self.tmp))["broken"], [])
        self.assertEqual([x["what"] for x in self.c.audit_tail(5)][1:], ["third", "second"])

    def test_closed_store_entries_are_named_in_the_check(self):
        self.c.kiwi = [os.path.abspath(os.path.join(os.path.dirname(__file__), "../bin/kiwi-server"))]
        self.assertEqual(self.ask("/lock", {"csrf": self.csrf})[0], 303)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        status, page = self.ask("/compliance")
        self.assertEqual(status, 200)
        self.assertTrue("Audit log" in page and "unsigned" in page.lower())

    def test_desktops_leave_room_for_the_page(self):
        """One address has four desktop checks at work. All names of the report and the reads share the limit."""
        entered, let_go = threading.Barrier(5), threading.Event()
        results = []
        def check(*a):
            entered.wait(timeout=10)
            let_go.wait(10)
            return "checked"
        with mock.patch.object(self.c, "client_report", check):
            threads = [threading.Thread(target=lambda: results.append(self.send("/api/client/report", {})[0])) for _ in range(4)]
            for t in threads:
                t.start()
            try:
                entered.wait(timeout=10)
                self.assertEqual(self.send("/healthz")[0], 200)
                for path in ("client/profile", "client/near", "client/agent", "client-report", "desktops/report"):
                    self.assertEqual(self.send("/api/v1/" + path, {} if "report" in path else None)[0], 429, path)
            finally:
                let_go.set()
                for t in threads:
                    t.join(10)
        self.assertEqual(results, [403] * 4)
        self.assertEqual(self.send("/api/client/profile")[0], 403)

    def test_sign_in_that_did_not_finish(self):
        self.c.admin_client = self.c.play_client = lambda: {"issuer": "https://id.example", "client": "page", "secret": "s"}
        self.c.admin_back = lambda: "https://control.example/login/back"
        self.c.play_conf = lambda issuer: {"authorization_endpoint": issuer + "/login"}
        for start, back, name in (("/login/account", "/login/back", "kiwi_login_state"), ("/play/signin", "/play/back", play.STATE_COOKIE)):
            with self.subTest(start):
                status, _, headers = self.send(start)
                self.assertEqual(status, 303)
                state = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["state"][0]
                status, _, end = self.send(back + "?error=cancelled&state=" + state, cookie=headers["Set-Cookie"].partition(";")[0])
                self.assertEqual(status, 200)
                self.assertIn(name + "=", end.get("Set-Cookie", ""))
                self.assertIn("Max-Age=0", end["Set-Cookie"])
