"""Accounts on the control page, over HTTP with a real store."""
import os
import re
import shutil
import subprocess
import sys
import time
import unittest
import urllib.parse
from unittest import mock

import jinja2

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_page_lock as locks  # noqa: E402
from test_kiwiserver import eventually  # noqa: E402
from kiwiserver import pagelock, play, store, storeopen, util  # noqa: E402


class LoginChecks(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_wait_and_return_in_the_same_tab(self):
        env = jinja2.Environment(loader=jinja2.DictLoader({"base.html": "{% block main %}{% endblock %}"}))

        def script(template):
            page = env.from_string(template).render(resume=True, to="/")
            return re.search(r"<script>(.*?)</script>", page, re.S).group(1)

        subprocess.run(["node", "-e", """
const assert=require('node:assert/strict');
let locked=true, tick, click, reloaded=false, to, data={};
const document={getElementById:()=>({addEventListener:(k,fn)=>click=fn})};
const location={origin:"https://control.example",href:"https://control.example/machines?q=one#two",
                reload:()=>reloaded=true,replace:url=>to=url};
const sessionStorage={setItem:(k,v)=>data[k]=v,getItem:k=>data[k]||null,removeItem:k=>delete data[k]};
const setTimeout=(fn,ms)=>{assert.equal(ms,5000);tick=fn};
const fetch=async url=>({ok:url==="/healthz",json:async()=>({locked})});
function arrive(){
""" + script(pagelock.ARRIVED) + """
}
(async function(){
""" + script(pagelock.CLOSED) + """;
  await tick();assert.equal(reloaded,false);
  locked=false;await tick();assert.ok(reloaded);
  arrive();assert.equal(to,location.href);
  arrive();assert.equal(to,"/");
  click();arrive();assert.equal(to,location.href);
  location.href='https://other.example/';click();arrive();assert.equal(to,"/");
})()
"""], check=True)

    def test_a_confirmation_reads_only_the_accounts_clock(self):
        """The accounts may run on another machine, its clock ahead or behind: the login there is at most a minute old by its own."""
        for off in (0, 90, -90):
            claims = dict(iss="issuer", aud="client", iat=995 + off, auth_time=990 + off, exp=1200 + off)

            def check(**changes):
                play.asked_since(locks.id_token(**dict(claims, **changes)), "issuer", "client", 900, now=1000, max_age=60)

            check()
            check(auth_time=935 + off)
            for bad in (dict(auth_time=None), dict(auth_time=934 + off), dict(auth_time=1005 + off), dict(exp=995 + off)):
                with self.subTest(off=off, bad=bad), self.assertRaises(util.KiwiError):
                    check(**bad)


class AccountsLogin(locks.LockBase):
    def init(self):
        # Start with a classic store even on a host that makes hybrid keys by default.
        with mock.patch.object(store, "makes_pq", return_value=False):
            return super().init()

    def setUp(self):
        super().setUp()
        self.accounts()
        c = self.c
        c.has_accounts = c.accounts_answer = lambda: True
        c._disk_encrypted = lambda: False
        self.key, public = store.keygen(c.store.pq())
        with c.lock:
            c.store.take_recovery(public, store.copy_key_from(self.key))
        c.store.add("phone", store.keygen(c.store.pq())[1])
        c._roles_put({"mira": ["admins"], "jonas": ["admins"]})
        c.set_person("phone", "mira")
        self.assertTrue(c.login_person("mira", groups=["admins"]))
        self.assertTrue(c.try_recovery(self.key))
        c.switch_to_accounts()
        self.cookie = ""

    def test_account_login(self):
        status, body, _ = self.send("/login")
        self.assertEqual(status, 200)
        self.assertEqual(body.count("Log in with account"), 1)
        self.assertNotIn("mira", body)
        self.assertNotIn("jonas", body)
        self.assertIn("Can't log in?", body)
        self.assertNotIn('name="password"', body)
        self.assertNotIn("network password", body.lower())
        self.assertEqual(self.by_account(), (303, "/"))
        self.assertEqual(self.c.session(self.token), "account:mira")

    def test_the_login_page_names_who_logged_in_with_this_browser(self):
        """It showed every admin's name to anybody (outside review, 29 Dec 2026)."""
        headers = self.send("/login/account")[2]
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["location"]).query))
        self.at.update(person="mira", groups=["admins@x"], nonce=q.get("nonce"))
        headers = self.send("/login/back?code=c&state=" + q["state"], cookie=headers["set-cookie"].split(";")[0] + "; kiwi_been=omar.mira.%3Cb%3E")[2]
        been = next(v for k, v in headers.items() if k.lower() == "set-cookie" and v.startswith("kiwi_been="))
        self.assertTrue(been.startswith("kiwi_been=mira.omar;"), been)
        for word in ("httponly", "samesite=lax", "secure", "path=/login"):
            self.assertIn(word, been.lower())
        body = self.send("/login", cookie=been.split(";")[0])[1]
        self.assertRegex(body, r"<b>mira</b>[^<]*<b>omar</b>")
        self.assertNotIn("jonas", body)

    def test_a_closed_store_shows_nothing_of_the_switch(self):
        c = self.c
        for mode in ("accounts", "password"):
            if mode == "password":
                c.switch_to_password(self.PW)
            c.lock_store()
            for path in ("/controllers/accounts", "/controllers/accounts?poll=1"):
                for more in ({}, {"Accept": "application/json"}):
                    body, headers = self.send(path, **more)[1:]
                    self.assertTrue(headers["location"] == "/login" or "log in" in str(body).lower() or "locked" in str(body), (mode, path, more))
                    for word in ('href="/machines', "Your account", "Second factor", '"mode"'):
                        self.assertNotIn(word, str(body), (mode, path, more))
            self.assertTrue(c.open_with_recovery(self.key))

    def test_logout_while_the_store_is_closed(self):
        """The login went on when the store opened again: a login has its own end, whatever else is closed."""
        self.by_account()
        csrf = self.c.csrf(self.token)
        self.c.lock_store()
        self.assertFalse(self.send("/logout", form={"csrf": "x"}, cookie=self.cookie)[2].get("set-cookie"))
        self.assertIn("kiwi_session=", str(self.send("/logout", form={"csrf": csrf}, cookie=self.cookie)[2]))
        self.assertTrue(self.c.open_with_recovery(self.key))
        self.assertIsNone(self.c.session(self.token))

    def test_a_new_recovery_key_ends_the_logins_with_the_old_one(self):
        c, waits = self.c, self.recover()
        self.assertTrue(self.took(self.send("/login/who", form={"mark": waits, "person": "Someone"})[2]))
        waits = self.recover()
        mine = c.login_person("mira", groups=["admins"])
        self.assertTrue(c.session(self.token))
        new, public = store.keygen(c.store.pq())
        with mock.patch.object(c, "_second_look"):
            c.recovery_take(None, public, store.copy_key_from(new), "account:mira")
        self.assertIsNone(c.session(self.token))
        self.assertFalse(self.took(self.send("/login/who", form={"mark": waits, "person": "Someone"})[2]))
        self.assertEqual(c.session(mine), "account:mira")

    def test_password_routes_are_gone(self):
        form = {"password": self.PW}
        with mock.patch.object(self.c, "_failed", side_effect=AssertionError):
            for path in ("/login", "/recover", "/unlock-page", "/controllers/password", "/controllers/password-mode",
                         "/controllers/recovery", "/controllers/move", "/controllers/recovery-key", "/controllers/move-key"):
                with self.subTest(path=path):
                    self.assertEqual(self.send(path, form=form)[0], 404)
            for path in ("/login/recovery", "/api/store/open", "/login/finish"):
                self.assertEqual(self.send(path, form=form)[0], 404)
                self.assertEqual(self.send(path, body=form)[0], 404)
            for path in ("store/open", "store/rekey", "store/move", "store/recovery", "credential-reset/finish", "credential-reset?what=finish",
                         "recover", "control/password", "controllers/password"):
                for api in ("/api/", "/api/v1/"):
                    with self.subTest(path=api + path):
                        self.assertEqual(self.send(api + path, form, who="phone")[0], 404)

    def test_help_only_lists_current_ways(self):
        c = self.c
        for accounts in (True, False):
            if not accounts:
                c.switch_to_password(self.PW)
            body = self.send("/login/help")[1]
            for words in ("Another admin", "Sends you a reset link", "Your phone or computer",
                          "Makes a reset link in Kiwi or Kiwi Server", "Recovery key",
                          'href="/login/recovery"' if accounts else 'href="/recover"'):
                self.assertIn(words, body)
            self.assertEqual('name="password"' in body, not accounts)
            self.assertNotIn("mira", body)
            # nobody is logged in: how many admins and devices there are is not said
            with mock.patch.object(c, "admin_accounts", return_value=["mira"]), mock.patch.object(c, "_open_devices", return_value={}):
                self.assertEqual(self.send("/login/help")[1], body)
            with mock.patch.object(c, "admin_client", return_value=None):
                body = self.send("/login")[1]
                self.assertIn("Can't log in?", body)
                self.assertEqual('name="password"' in body, not accounts)
                self.assertEqual("Log in with account" in body, accounts)
                if not accounts:
                    self.assertIn("Sets a new network password", self.send("/login/help")[1])

    def recover(self):
        self.c.tell_all = mock.Mock(return_value=[])
        status, body, headers = self.send("/login/recovery", form={"recovery": self.key})
        self.assertEqual((status, headers["location"]), (303, "/login/recovery"))
        self.assertNotIn(self.key, str(headers) + body)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertFalse(self.took(headers))
        status, body, headers = self.send("/login/recovery", cookie=headers["set-cookie"].split(";")[0])
        self.assertEqual(status, 200)
        self.assertNotIn(self.key, body)
        self.assertEqual(headers["cache-control"], "no-store")
        for words in ("Who are you?", "Emergency login · Recovery key", "mira", "jonas", "Another name"):
            self.assertIn(words, body)
        return re.search(r'name="mark" value="([^"]+)"', body).group(1)

    def test_key_opens_closed_store_once_and_can_reset_an_admin(self):
        c = self.c
        c.lock_store()
        status, body, headers = self.send("/login/recovery")
        self.assertIn('autocomplete="off"', body)
        self.assertNotIn("jonas", body)
        self.assertEqual(headers["cache-control"], "no-store")
        mark = self.recover()
        self.assertFalse(c.locked())
        self.assertIn("Type your name.", self.send("/login/who", form={"mark": mark, "person": self.key})[1])
        for once in (True, False):
            status, body, headers = self.send("/login/who", form={"known": "jonas", "mark": mark})
            self.assertEqual(self.took(headers), once)
        self.assertEqual(c.session(self.token), "emergency (jonas)")
        self.assertTrue(eventually(lambda: not c.emergency_logins._running))
        c.tell_all.assert_called_once()
        self.assertIn("recovery key", c.tell_all.call_args.args[0])
        row, = c.emergency_logins.rows()
        self.assertEqual((row["why"], row["address"], row["name"], row["known"]), ("recovery-key", "127.0.0.1", "jonas", True))
        self.assertNotIn(self.key, str(c.audit_tail(30)) + str(row))
        self.assertEqual(self.get("/api/me")[1]["login"]["by"], "recovery")
        self.assertIn(("emergency (jonas)", "127.0.0.1", "named the emergency login with the recovery key"),
                      [(e["user"], e.get("address"), e["what"]) for e in c.audit_tail(30)])
        c.accounts_wait = lambda: ""
        c.accounts_read = mock.Mock(return_value=[])
        c.accounts = mock.Mock(return_value={"name": "mira", "link": "https://id.example/reset?token=once"})
        status, body, headers = self.send("/accounts/link", form={"name": "mira", "csrf": c.csrf(self.token)}, cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertIn("token=once", body)
        self.assertEqual(headers["cache-control"], "no-store")
        c.accounts.assert_called_once_with("link", "mira", user="emergency (jonas)")

    def test_a_store_that_is_stuck_is_no_wrong_key(self):
        c, stuck = self.c, mock.patch.object(store.Store, "_open", side_effect=util.KiwiError("no room in memory for /secret/path"))
        key, public = store.keygen(c.store.pq())
        with c.lock:
            c.store.add("tablet", public)
        c.set_person("tablet", "mira")
        c.lock_store()
        for _n in range(6):
            with stuck:
                status, _body, headers = self.send("/login/recovery", form={"recovery": self.key})
                self.assertEqual((status, headers["location"]), (303, "/login/recovery?wrong=store"))
                body = self.send(headers["location"])[1]
                self.assertIn("It is not the key", body)
                self.assertNotIn("/secret/path", body)
                opening = storeopen.unwrap(self.send("/api/store/open", who="tablet")[1], key, c.store.store_id())
                self.assertEqual(self.send("/api/store/open", opening, "tablet")[0], 403)
        self.assertFalse(c.failures.get("127.0.0.1"))
        self.assertTrue(c.locked())
        self.assertEqual(self.send("/api/store/open", opening, "tablet")[0], 200)

    def test_a_failed_recovery_key_check_only_logs_the_reason(self):
        self.c.lock_store()
        with mock.patch.object(store, "public_of", side_effect=util.KiwiError("age-keygen failed at /secret/path")), \
                mock.patch.object(util, "warn") as warn:
            status, _, headers = self.send("/login/recovery", form={"recovery": self.key})
            self.assertEqual((status, headers["location"]), (303, "/login/recovery?wrong=store"))
            self.assertIn("/secret/path", str(warn.call_args_list))
            self.assertNotIn("/secret/path", self.send(headers["location"])[1])
        self.assertFalse(self.c.failures.get("127.0.0.1"))
        self.assertTrue(self.c.locked())
        self.assertTrue(self.recover())

    def test_recovery_limit_and_another_name(self):
        for key in ["wrong"] * 5 + [self.key]:
            status, body, headers = self.send("/login/recovery", form={"recovery": key})
            self.assertEqual((status, headers["location"]), (303, "/login/recovery?wrong=1"))
            self.assertNotIn(self.key, str(headers) + body)
            self.assertIn("five wrong tries", self.send(headers["location"])[1])
        self.assertEqual(len(self.c.failures["127.0.0.1"]), 5)
        self.later(10)
        mark = self.recover()
        status, body, headers = self.send("/login/who", form={"mark": mark, "person": "Someone Else"})
        self.assertTrue(self.took(headers))
        self.assertIn("kiwi-closed", body)
        self.assertEqual(self.c.session(self.token), "emergency (Someone Else)")
        self.assertTrue(eventually(lambda: not self.c.emergency_logins._running))

    def test_closed_waits_at_requested_page(self):
        c = self.c
        c.lock_store()
        for path in ("/", "/login", "/login/account", "/login/help", "/recover", "/recovery", "/controllers", "/machines?q=one", "/settings"):
            with self.subTest(path=path):
                status, body, headers = self.send(path)
                self.assertEqual(status, 200)
                self.assertEqual(headers["cache-control"], "no-store")
                for words in ("The secret store is closed", "Open it with", "On your phone", "Kiwi Server", "Use recovery key",
                              'href="/login/recovery"', "/healthz", "setTimeout(check,5000)", "location.reload()"):
                    self.assertIn(words, body)
                self.assertNotIn("Network password", body)
                self.assertNotIn("mira", body)
        self.assertTrue(self.send("/healthz")[1]["locked"])
        self.assertEqual(self.send("/api/v1/events")[0], 401)
        self.assertEqual(self.send("/api/store/open", who="phone")[0], 200)
        self.assertTrue(c.open_with_recovery(self.key))
        self.assertFalse(self.send("/healthz")[1]["locked"])
        self.assertEqual(self.by_account(), (303, "/"))
        self.assertEqual(self.get("/machines?q=one")[0], 200)

    def test_an_admins_device_while_the_accounts_are_silent(self):
        """Its role is over after seven days: the store is open, and its own key makes it an admin's again, as an emergency login."""
        c, clock = self.c, self.c.clock
        key, public = store.keygen(c.store.pq())
        with c.lock:
            c.store.add("tablet", public)
        c.set_person("tablet", "mira")
        c.set_person("phone", "jonas")
        self.assertNotIn("opens", self.send("/api/me", who="tablet")[1])
        c.tell_all = mock.Mock(return_value=[])
        with mock.patch.object(c, "accounts_read", side_effect=util.KiwiError("down")):
            c.clock = lambda: clock() + (c.ADMIN_KEPT_HOURS + 1) * 3600
            me = self.send("/api/me", who="tablet")[1]
            self.assertEqual((me["role"], me["opens"]), (None, True))
            self.assertEqual(self.send("/api/controllers", who="tablet")[0], 403)
            for _ in range(6):                      # (asking for it counts as no wrong key)
                status, blob, _headers = self.send("/api/store/open", who="tablet")
                self.assertEqual(status, 200)
            opening = storeopen.unwrap(blob, key, c.store.store_id())
            status, got, _headers = self.send("/api/store/open", opening, "tablet")
            self.assertEqual((status, got["open"], got["emergency"]["name"], got["emergency"]["known"]), (200, True, "mira", True))
            me = self.send("/api/me", who="tablet")[1]
            self.assertEqual((me["role"], me.get("opens")), ("admin", None))
            self.assertEqual(self.send("/api/controllers", who="tablet")[0], 200)
            self.assertEqual(self.send("/api/controllers", who="phone")[0], 403)
            c.role_note("jonas")
            self.assertNotIn("opens", self.send("/api/me", who="phone")[1])
            self.assertEqual(self.send("/api/store/open", who="phone")[0], 403)

    def start_change(self, what="recovery", typed=None):
        url = "/controllers/" + what
        csrf = self.c.csrf(self.token)
        if typed is None:
            status, body, _ = self.send(url + "-key", cookie=self.cookie, form={"csrf": csrf})
            self.assertEqual(status, 200)
            self.assertNotIn("Network password", body)
            self.assertNotIn('name="password"', body)
            self.new_key = re.search(r"AGE-SECRET-KEY-[A-Z0-9-]+", body).group()
            typed = self.new_key[-8:]
        status, body, headers = self.send(url, cookie=self.cookie, form={"typed": typed, "csrf": csrf})
        self.assertEqual(status, 303)
        self.assertNotIn(typed, str(headers) + body)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["location"]).query))
        self.assertEqual(query["prompt"], "login")
        return "/login/back?code=c&state=" + query["state"], headers["set-cookie"].split(";")[0]

    def confirm(self, flow):
        path, state = flow
        status, body, headers = self.send(path, cookie=state)
        self.assertFalse(self.took(headers))
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(status, 200)
        found = re.search(r'name="proof" value="([^"]+)"', body)
        return found.group(1) if found else None

    def test_fresh_login_only_finishes_the_original_action_once(self):
        self.by_account()
        session = self.c.page_login(self.token)
        start = self.start_change()
        proof = self.confirm(start)
        self.assertTrue(proof)
        self.assertIsNone(self.confirm(start))
        another = "kiwi_session=" + self.c.login_person("mira", groups=["admins"])
        form = {"proof": proof, "what": "move", "typed": "ignored"}
        for cookie in ("", another):
            self.assertEqual(self.send("/login/finish", cookie=cookie, form=form)[0], 403)
        self.assertTrue(self.c.store.is_recovery(self.key))
        status, body = self.get("/controllers/recovery")
        self.assertNotIn(self.new_key, body)
        status, body, headers = self.send("/login/finish", cookie=self.cookie, form=form)
        self.assertEqual(status, 200)
        self.assertNotIn(self.new_key, body)
        self.assertTrue(self.c.store.is_recovery(self.new_key))
        self.assertEqual(self.c.page_login(self.token), session)
        self.assertEqual(self.send("/login/finish", cookie=self.cookie, form=form)[0], 403)
        self.assertNotIn(self.new_key, str(self.c.audit_tail(30)))
        self.c.lock_store()
        self.assertTrue(self.c.open_with_recovery(self.new_key))

    def test_fresh_login_checks_identity_role_time_and_session(self):
        self.by_account()
        for change in ({"person": "jonas"}, {"groups": ["operators"]}, {"auth": time.time() - 63}):
            with self.subTest(change=change), mock.patch.dict(self.at, change):
                self.assertIsNone(self.confirm(self.start_change()))
        start = self.start_change()
        self.later(5)
        self.assertIsNone(self.confirm(start))
        self.by_account()
        proof = self.confirm(self.start_change())
        self.later(1.1)
        self.assertEqual(self.send("/login/finish", cookie=self.cookie, form={"proof": proof})[0], 403)
        proof = self.confirm(self.start_change())
        self.c.logout(self.token)
        self.assertEqual(self.send("/login/finish", cookie=self.cookie, form={"proof": proof})[0], 403)
        self.assertTrue(self.c.store.is_recovery(self.key))

    def test_fresh_move_uses_only_the_saved_fields(self):
        self.by_account()
        with mock.patch.object(self.c, "keys_pending_key", return_value="example-test-key"), \
                mock.patch.object(self.c, "keys_move", return_value={"dropped": [], "old": []}) as move:
            proof = self.confirm(self.start_change("move", "test-key"))
            move.assert_not_called()
            self.assertTrue(proof)
            status, body, _ = self.send("/login/finish", cookie=self.cookie, form={"proof": proof, "typed": "other"})
            self.assertEqual(status, 200)
            self.assertNotIn("network password", body.lower())
            move.assert_called_once()
            self.assertEqual(move.call_args.kwargs["typed"], "test-key")
            self.assertEqual(move.call_args.kwargs["fresh"].what, "move")

    def test_one_pending_action_and_the_original_key_only(self):
        self.by_account()
        old = self.start_change()
        current = self.start_change()
        self.assertIsNone(self.confirm(old))
        proof = self.confirm(current)
        self.assertTrue(proof)
        new = self.c.recovery_key()
        status, body, _ = self.send("/login/finish", cookie=self.cookie, form={"proof": proof})
        self.assertEqual(status, 200)
        self.assertNotIn(new, body)
        self.assertNotIn(self.new_key, body)
        self.assertTrue(self.c.store.is_recovery(self.key))
        self.assertEqual(self.send("/login/finish", cookie=self.cookie, form={"proof": proof})[0], 403)

    def test_move_reopens_with_new_key_without_a_password(self):
        if not store.makes_pq():
            self.skipTest("hybrid keys need age 1.3")
        from kiwiserver import storeopen
        c = self.c
        self.by_account()
        proof = self.confirm(self.start_change("move"))
        self.assertTrue(proof)
        status, body, _ = self.send("/login/finish", cookie=self.cookie, form={"proof": proof})
        self.assertEqual(status, 200)
        self.assertIn("The keys are hybrid now", body)
        self.assertEqual(c.network_mode(), "accounts")
        self.assertTrue(c.store.pq())
        self.assertFalse(os.path.exists(c.salt_file))
        self.assertEqual(storeopen.read(c.fleet_dir)["for"], {})
        self.assertFalse(c._open_devices())
        c.lock_store()
        self.assertFalse(c.open_with_recovery(self.key))
        self.assertTrue(c.open_with_recovery(self.new_key))
        self.assertEqual(c.network_mode(), "accounts")
        self.assertFalse(c.damaged())

    def test_password_choices_off_the_pages(self):
        self.by_account()
        self.c.accounts_wait = lambda: ""
        self.c.accounts_read = mock.Mock(return_value=[])
        for view in ("classic", "shared"):
            for path in ("/controllers", "/controllers/lost", "/backups", "/controllers/move", "/controllers/recovery"):
                with self.subTest(path=path, view=view):
                    status, body = self.get(path + "?look=" + view)
                    self.assertEqual(status, 200)
                    self.assertNotIn("network password", body.lower())
                    self.assertNotIn('action="/controllers/password"', body)

    def test_only_account_unlock_including_an_emergency(self):
        for emergency in (False, True):
            with self.subTest(emergency=emergency):
                if emergency:
                    mark = self.recover()
                    result = self.send("/login/who", form={"mark": mark, "person": "mira"})
                    self.assertTrue(self.took(result[2]))
                else:
                    self.by_account()
                old = self.token
                login = self.c.page_login(old)[1]
                for locked in (False, True):
                    status, body = self.get("/machines")
                    self.assertEqual(status, 423 if locked else 200)
                    self.assertIn("Unlock with account", body)
                    self.assertEqual("Unsaved input will be lost." in body, emergency)
                    self.assertNotIn('name="password"', body)
                    self.assertNotIn("Network password", body)
                    if not locked:
                        self.assertTrue(self.c.lock_page(old))
                self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 404)
                self.assertFalse(self.c.failures.get("127.0.0.1"))
                self.assertEqual(self.by_account("/login/account?unlock=1&back=/machines"), (303, "/" if emergency else "/machines"))
                self.assertEqual(self.c.session(self.token), "account:mira")
                self.assertEqual(login == self.c.page_login(self.token)[1], not emergency)
                self.assertIsNone(self.c.session(old))

    def test_password_never_counts_as_a_failed_device_key_on_the_controller_lan(self):
        from test_control_login import serve_app
        from kiwiserver import web
        with mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="127.0.0.0/8"):
            _, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.c.lock_store()
        url = "http://127.0.0.1:%d" % port
        for body, expected in (({"password": self.PW}, 404), ({"key": "wrong"}, 401)):
            self.assertEqual(self.send("/api/v1/store/open", body, url=url, Authorization="Bearer invalid")[0], expected)
        self.assertEqual(len(self.c.failures["127.0.0.1"]), 1)
        self.assertTrue(self.c.locked())
