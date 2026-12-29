"""An emergency login belongs to a person (emergencylogin.py; docs/design/page-lock.md): with Emergency only on, the network password logs in
while the store is closed, the accounts are down or no admin has an account; the page then asks who it is."""
import json
import os
import re
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_page_lock as lock  # noqa: E402
from test_kiwiserver import eventually  # noqa: E402
from kiwiserver import auditwords, cli, control, controlsync, emergencylogin, notify, store, ui, util  # noqa: E402

NOT_THIS = "not the password"


class EmergencyBase(lock.LockBase):
    def setUp(self):
        super().setUp()
        self.told = []
        self.c.tell_all = lambda title, text: self.told.append(title)
        self.accounts()
        self.answers = True
        self.c.accounts_answer = lambda: self.answers
        self.c.roles_read = lambda: True
        for person in ("mira", "omar"):
            self.assertTrue(self.c.login_person(person, "10.0.0.2", ["admins@x"]))
        self.c.set_password_emergency(True)
        self.cookie = ""
        self.ones = self.c.emergency_logins

    def settled(self):
        self.assertTrue(eventually(lambda: not self.ones._running, seconds=10))

    def password(self, password=None):
        status, body, headers = self.send("/login", form={"password": password or self.PW})
        self.took(headers)
        return status, body

    def enter(self, password=None, **who):
        """Through both pages: the password, then the name."""
        body = self.password(password)[1]
        self.mark = re.search(r'name="mark" value="([^"]+)"', body).group(1)
        status, got, headers = self.send("/login/who", form=dict(who, mark=self.mark))
        self.took(headers)
        self.settled()
        return status, got

    def me(self):
        return self.c.session(self.token)

    def account(self, person):
        return "kiwi_session=" + self.c.login_person(person, "10.0.0.2", ["admins@x"])

    def answer(self, what, cookie, ident=None):
        path = "/api/emergency-logins/%s/%s" % (ident or self.ones.rows()[-1]["id"], what)
        result = self.send(path, body={}, cookie=cookie, **{"Sec-Fetch-Site": "same-origin"})[:2]
        self.settled()
        return result


class EmergencyLoginTest(EmergencyBase):
    def test_barred_admins_cannot_log_in(self):
        self.c._barred = (set(), {"mira"})
        self.assertEqual(self.c.password_why(), "")
        self.c._barred[1].add("omar")
        self.assertEqual(self.c.password_why(), "no-admin")
        self.assertIn("Who are you?", self.password()[1])

    def test_no_name_is_empty(self):
        self.answers = False
        self.assertEqual(self.enter(person=" no  name ")[0], 200)
        self.assertEqual(self.send("/login/who", form={"mark": self.mark, "person": "Jo"})[0], 303)
        self.settled()

    def check_opening(self, body, why):
        self.settled()
        self.assertEqual([(r["why"], r["name"]) for r in self.ones.seen_by(admin=True)], [(why, "")])
        self.assertEqual(self.told, [emergencylogin.TOLD])
        ident = self.ones.rows()[0]["id"]
        mark = re.search(r'name="mark" value="([^"]+)"', body).group(1)
        self.assertEqual(self.send("/login/who", form={"mark": mark, "person": "Mira"})[0], 303)
        self.settled()
        self.assertEqual([(r["id"], r["name"]) for r in self.ones.rows()], [(ident, "mira")])
        self.assertEqual(self.told, [emergencylogin.TOLD])

    def test_dismissed_before_name(self):
        self.c.lock_store()
        mark = self.c.login(self.PW)
        self.settled()
        self.ones.answer(self.ones.rows()[0]["id"], "dismiss", "account:omar", admin=True)
        self.settled()
        token = self.ones.enter(mark, "Jo", "?")
        self.assertEqual(self.c.session(token), "emergency (Jo)")
        self.assertEqual((self.ones.rows(), self.told), ([], [emergencylogin.TOLD]))

    def test_store_opening_before_name(self):
        self.c.lock_store()
        self.check_opening(self.password()[1], "store-closed")

    def test_the_page_asks_who_it_is_and_the_audit_log_names_them(self):
        self.answers = False
        status, body = self.password()
        self.assertEqual((status, self.cookie), (200, ""))                      # (the password alone is no login)
        for words in ("Who are you?", "Accounts down", 'value="mira"', 'value="omar"'):
            self.assertIn(words, body)
        status, where = self.enter(known="mira")
        self.assertEqual((status, self.me()), (303, "emergency (mira)"))
        self.assertEqual(self.c.role_of(self.me()), "admin")
        said = [e for e in self.c.audit_tail(10) if e["user"] == "emergency (mira)"]
        self.assertEqual([(e["what"], e["address"]) for e in said], [("emergency login: the accounts were down", "127.0.0.1")])
        self.assertEqual(self.told, [emergencylogin.TOLD])
        # and what is done in it
        self.assertEqual(self.form("/controllers/password-mode", emergency_only="on")[0], 303)
        self.assertEqual(self.c.audit_tail(1)[0]["user"], "emergency (mira)")
        jid = self.c.start("status", [], user=self.me())
        self.assertEqual(self.c.job(jid)["user"], "emergency (mira)")
        until = time.time() + 20
        while time.time() < until and self.c.job(jid)["state"] in ("waiting", "running"):
            time.sleep(0.1)
        self.assertEqual(self.c.job(jid)["state"], "ok")                        # (no job of it is refused as a stranger's)

    def test_enter_in_the_name_field_picks_nobody_elses_name(self):
        """29 Dec 2026, in Chromium: Enter presses the first button of the field's form, which was mira's. The names are a form of their own."""
        self.answers = False
        forms = re.findall(r"<form.*?</form>", self.password()[1], re.S)
        typed = [f for f in forms if 'name="person"' in f]
        self.assertEqual(len(typed), 1)
        self.assertNotIn('name="known"', typed[0])
        self.assertEqual(sum('name="known"' in f for f in forms), 1)

    def test_nobody_learns_a_name_without_the_password(self):
        """Compatibility with the login page, including the response to an expired name question."""
        self.answers = False
        status, body = self.password(NOT_THIS)
        self.assertEqual(status, 200)
        self.assertNotIn("mira", body)
        self.assertNotIn("mira", self.send("/login")[1])
        for mark in ("", "who|", "who|x", self.token, "admin|1|2|3|4|5|6|7"):
            status, body, headers = self.send("/login/who", form={"mark": mark, "person": "mira"})
            self.assertEqual(status, 200, mark)
            self.assertIn("That took too long. Log in again.", body)
            self.assertIn("Can't log in?", body)
            self.assertFalse(self.took(headers), mark)
            self.assertNotIn('value="mira"', body)

    def test_why_it_was_taken(self):
        self.answers = False
        self.enter(known="mira")
        with mock.patch.object(self.c, "_admin_now", lambda: False):
            self.answers = True
            self.enter(known="mira")
        self.c.lock_store()
        self.enter(known="omar")
        self.assertEqual([r["why"] for r in self.ones.rows()], ["accounts-down", "no-admin", "store-closed"])
        self.assertIn("log in with your account", self.password()[1])           # (all is well: refused, as before)
        self.assertEqual(len(self.ones.rows()), 3)

    def test_any_name_is_taken_and_marked(self):
        self.answers = False
        for typed, name, known in (("Mira", "mira", True), ("  Jo  Example ", "Jo Example", False), ("Zoë-Ann O'Neil", "Zoë-Ann O'Neil", False),
                                   ("a|b<script>(x)\nnow", "a b script x now", False), ("x" * 99, "x" * 40, False)):
            with self.subTest(typed):
                self.assertEqual(self.enter(person=typed)[0], 303)
                self.assertEqual(self.me(), "emergency (%s)" % name)
                self.assertEqual((self.ones.rows()[-1]["name"], self.ones.rows()[-1]["known"]), (name, known))
                self.assertEqual("unknown name" in self.c.audit_tail(1)[0]["what"], not known)
        status, body = self.enter(person=" | ")
        self.assertEqual(status, 200)
        self.assertIn("Type your name.", body)
        self.assertEqual(self.send("/login/who", form={"mark": self.mark, "person": "mira"})[0], 303)       # (asked again, nobody locked out)
        self.assertEqual(self.send("/login/who", form={"mark": self.mark, "person": "mira"})[0], 200)       # (once)

    def test_the_question_ends_with_its_time_and_with_the_password(self):
        self.answers = False
        body = self.password()[1]
        mark = re.search(r'name="mark" value="([^"]+)"', body).group(1)
        self.later(11)
        self.assertIsNone(self.ones.enter(mark, "mira", "127.0.0.1"))
        mark = self.c.login(self.PW)
        self.c._end_logins("admin")                                             # (another password was set meanwhile)
        self.assertIsNone(self.ones.enter(mark, "mira", "127.0.0.1"))
        self.enter(known="mira")
        token = self.token
        new = self.c.change_password(self.PW, "another long password", self.me(), page=True)
        self.assertIsNone(self.c.session(token))                                # (it ends with the password it was made with)
        self.assertEqual(self.c.session(new), "emergency (mira)")

    def test_its_page_locks_and_unlocks_as_the_same_person(self):
        self.answers = False
        self.enter(known="mira")
        self.later(6)
        self.assertIn("Logged in as <b>emergency (mira)</b>", self.get("/")[1])
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 200)
        self.assertEqual(self.me(), "emergency (mira)")

    def test_a_daily_password_asks_nobody(self):
        """Compatibility with daily login after switching Emergency only off."""
        self.answers = False
        self.assertIn("Who are you?", self.password()[1])
        self.c.set_password_emergency(False)
        self.assertEqual(self.password()[0], 303)
        self.assertEqual((self.me(), self.ones.rows(), self.told), ("admin", [], []))

    def test_one_mode_read_per_login(self):
        self.answers = False
        with mock.patch.object(self.c, "password_emergency", side_effect=[False, True]) as mode:
            self.assertEqual(self.c.session(self.c.login(self.PW)), "admin")
            self.assertEqual(mode.call_count, 1)
            mark = self.c.login(self.PW)
            self.assertEqual(self.ones.why_of(mark), "Accounts down")
            self.assertEqual(mode.call_count, 2)

    def test_no_history_for_empty_lists(self):
        with mock.patch.object(self.c, "accounts_been", side_effect=AssertionError), mock.patch.object(self.c, "role_groups", return_value={}) as roles:
            self.assertEqual(self.ones.seen_by(admin=True), [])
            roles.assert_not_called()
            self.assertEqual(self.ones.known(), [])

    def recovery_key(self):
        key, public = store.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, store.copy_key_from(key))
        return key

    def test_with_one_password_the_recovery_key_sets_a_new_one(self):
        """As before accounts came, also when admins have logged in with theirs, whatever the login page shows first."""
        self.assertEqual(self.c.network_mode(), "password")
        self.assertEqual(self.c.accounts_been(), {"mira", "omar"})
        self.c.set_password_emergency(False)
        key, new, ways = self.recovery_key(), "a new network password", {n for n, _k in self.c.store.ways()}
        for closed in (False, True):
            if closed:
                self.c.lock_store()
                body = self.send("/login")[1]
                self.assertIn('name="password"', body)                      # nobody looks for the password behind "Can't log in?"
                self.assertIn('href="/login/help"', body)                   # (one way to help, also while it is closed: backlog 728)
                self.assertIn('href="/recover"', self.send("/login/help")[1])
            body = self.send("/recover")[1]
            self.assertEqual((body.count('name="password"'), body.count('name="again"')), (1, 1))
            for typed, why in (({}, "12 characters at least"), ({"password": new, "again": new + "x"}, "not the same")):
                status, body, headers = self.send("/recover", form=dict(typed, recovery=key))
                self.assertIn(why, body)
                self.assertFalse(self.took(headers))
            self.assertEqual(self.c.locked(), closed)
        self.assertIn("not this network&#39;s recovery key", self.send("/recover", form={"recovery": "wrong", "password": new, "again": new})[1])
        self.assertTrue(self.c.locked())
        status, _body, headers = self.send("/recover", form={"recovery": key.lower(), "password": new, "again": new})
        self.assertEqual((status, self.took(headers), self.me()), (303, True, "admin"))
        self.assertFalse(self.c.locked() or self.c._held_closed)
        self.assertEqual({n for n, _k in self.c.store.ways()}, ways)
        self.assertEqual((self.ones.rows(), self.told), ([], []))
        self.assertIsNone(self.c.login(self.PW))
        self.assertTrue(self.c.login(new))

    def test_with_accounts_the_recovery_key_logs_in_once(self):
        key = self.recovery_key()
        self.c.has_accounts = lambda: True
        self.c._disk_encrypted = lambda: False
        self.c._roles_put({"mira": ["admins"], "omar": ["admins"]})
        self.c.store.add("phone", store.keygen(self.c.store.pq())[1])
        self.c.set_person("phone", "mira")
        self.assertTrue(self.c.try_recovery(key))
        self.c.switch_to_accounts()
        ways = {n: k for n, k in self.c.store.ways() if n != "control"}
        self.c.lock_store()
        self.assertNotIn('name="password"', self.send("/recover")[1])
        self.assertEqual(self.send("/recover", form={"recovery": key, "password": self.PW, "again": self.PW})[0], 404)
        self.assertTrue(self.c.locked())
        status, _body, headers = self.send("/login/recovery", form={"recovery": key})
        self.assertEqual((status, headers["location"], self.c.locked()), (303, "/login/recovery", False))
        body = self.send("/login/recovery", cookie=headers["set-cookie"].split(";")[0])[1]
        self.assertIn("Who are you?", body)
        mark = re.search(r'name="mark" value="([^"]+)"', body).group(1)
        self.assertTrue(self.took(self.send("/login/who", form={"mark": mark, "person": "mira"})[2]))
        self.settled()
        self.assertEqual((self.me(), self.told), ("emergency (mira)", ["Emergency login with the recovery key"]))
        self.assertIsNone(self.ones.enter(mark, "mira", "?"))
        self.assertEqual((self.c.network_mode(), {n: k for n, k in self.c.store.ways() if n != "control"}), ("accounts", ways))

    def test_the_recovery_keys_login_is_somebodys_too(self):
        self.c.look = mock.Mock()
        with mock.patch.object(self.c, "reset_password", lambda *a: "admin's token"):
            status, body, headers = self.send("/recover", form={"recovery": "X", "password": "another long password", "again": "another long password"})
        self.assertFalse(self.took(headers))
        self.assertIn("Who are you?", body)
        self.assertIn("Recovery key", body)
        self.check_opening(body, "recovery-key")


class AfterwardsTest(EmergencyBase):
    def setUp(self):
        super().setUp()
        self.answers = False
        self.enter(known="mira")
        self.answers = True

    def test_named_viewer_can_only_deny(self):
        viewer = "kiwi_session=" + self.c.login_person("mira", "?", ["viewers"])
        with self.subTest("offered"):
            self.assertEqual(self.send("/api/emergency-logins", cookie=viewer)[1]["logins"][0]["can"], ["not-mine"])
        self.assertEqual(self.answer("mine", viewer)[0], 409)
        self.assertEqual(self.answer("not-mine", viewer)[0], 200)

    def test_admin_who_never_logged_in_can_answer(self):
        with mock.patch.object(self.c, "accounts_been", return_value={"omar"}):
            self.assertEqual(self.ones.known(), ["omar"])
            self.assertEqual(self.ones.seen_by("omar", True)[0]["can"], [])

    def test_unreadable_list_still_allows_login(self):
        self.answers = False
        with mock.patch.object(self.ones, "rows", side_effect=OSError("cannot read")):
            self.assertEqual(self.enter(known="mira")[0], 303)
        self.assertEqual(self.me(), "emergency (mira)")

    def test_full_disk_retries(self):
        self.told.clear()
        with mock.patch.object(self.ones, "_put", side_effect=OSError("disk full")), \
                mock.patch.object(self.c, "audit", side_effect=OSError("disk full")), mock.patch.object(self.c, "tell_all", return_value=["mail"]):
            self.ones.add("accounts-down", "omar", "?")
            self.settled()
            self.assertEqual([r["name"] for r in self.ones.seen_by(admin=True)], ["omar", "mira"])
        with mock.patch.object(self.c, "tell_all", return_value=[]) as tell:
            self.ones.retry()
            self.settled()
            self.assertEqual(tell.call_args.kwargs, {"only": ["mail"]})
        row = emergencylogin.EmergencyLogins(self.c).rows()[-1]
        self.assertEqual((row["name"], row["audited"], row["told"]), ("omar", True, True))

    def test_only_mira_says_whether_it_was_her(self):
        mira, omar, itself = self.account("mira"), self.account("omar"), self.cookie
        self.c.set_password_emergency(False)
        admin = "kiwi_session=" + self.c.login(self.PW)
        for cookie, can in ((mira, ["mine", "not-mine"]), (omar, []), (itself, []), (admin, [])):
            status, got = self.send("/api/emergency-logins", cookie=cookie)[:2]
            self.assertEqual((status, got["logins"][0]["can"]), (200, can))
        for cookie in (omar, itself, admin):
            for what in ("mine", "not-mine", "dismiss"):
                status, got = self.answer(what, cookie)
                self.assertEqual((status, got["reason"]), (409, "not-yours"), what)
        self.assertEqual(self.send("/api/emergency-logins")[0], 401)
        self.assertEqual(self.answer("mine", "")[0], 401)
        self.assertEqual(self.answer("mine", mira), (200, {"logins": []}))
        e = self.c.audit_tail(1)[0]
        self.assertEqual(e["user"], "account:mira")
        self.assertRegex(e["what"], r"^confirmed an emergency login: mira, ")
        self.assertEqual(auditwords.said(e)["title"], "Emergency login confirmed")
        self.assertEqual(self.answer("mine", mira, "gone")[1]["reason"], "login-confirmed")

    def test_a_denied_one_stays_until_another_admin_has_seen_it(self):
        mira, omar = self.account("mira"), self.account("omar")
        self.told.clear()
        self.assertEqual(self.answer("not-mine", mira)[1]["logins"][0]["can"], ["dismiss"])
        self.assertEqual(self.told, ["Emergency login denied"])
        self.assertEqual(self.answer("dismiss", self.cookie)[0], 401)           # (its own login ended)
        self.c.set_password_emergency(False)
        self.assertEqual(self.answer("dismiss", "kiwi_session=" + self.c.login(self.PW))[0], 409)           # (not by the network password)
        self.assertEqual(self.answer("dismiss", omar), (200, {"logins": []}))

    def test_not_me_ends_that_login_at_once(self):
        """It went on for up to twelve hours, as an admin (seen in a whole network, 29 December 2026)."""
        self.answers = False
        self.enter(person="mira")
        denied, first = self.cookie, self.ones.rows()[-1]["id"]
        self.enter(person="mira")
        confirmed, second = self.cookie, self.ones.rows()[-1]["id"]
        self.assertEqual([self.send("/api/status", cookie=c)[0] for c in (denied, confirmed)], [200, 200])
        mira = self.account("mira")
        self.assertEqual([self.answer("not-mine", mira, first)[0], self.answer("mine", mira, second)[0]], [200, 200])
        self.assertEqual([self.send("/api/status", cookie=c)[0] for c in (denied, confirmed, mira)], [401, 200, 200])

    def test_an_unknown_name_is_dismissed_by_an_admin(self):
        self.answers = False
        self.enter(person="Somebody")
        ident = self.ones.rows()[-1]["id"]
        self.assertEqual(self.answer("mine", self.account("mira"), ident)[1]["reason"], "not-yours")
        self.assertEqual([r["name"] for r in self.answer("dismiss", self.account("omar"), ident)[1]["logins"]], ["mira"])

    def test_the_overview_shows_it_with_what_who_looks_may_do(self):
        with mock.patch.dict(os.environ, KIWI_UI="shared"):
            for person, there in (("mira", True), ("omar", False)):
                body = self.send("/", cookie=self.account(person))[1]
                self.assertIn("Emergency login", body)
                self.assertIn("Accounts down", body)
                self.assertEqual("That was me" in body, there)
        mira = self.account("mira")
        csrf = self.c.csrf(mira.partition("=")[2])
        ident = self.ones.rows()[0]["id"]
        self.assertEqual(self.send("/emergency-login/mine", form={"ident": ident, "csrf": "x"}, cookie=mira)[2]["location"], "/login")
        self.assertEqual(len(self.ones.rows()), 1)
        self.assertEqual(self.send("/emergency-login/mine", form={"ident": ident, "csrf": csrf}, cookie=mira)[0], 303)
        self.settled()
        self.assertEqual(self.ones.rows(), [])

    def test_a_viewer_sees_none_but_their_own(self):
        cookie = "kiwi_session=" + self.c.login_person("vik", "10.0.0.2", ["viewers@x"])
        self.assertEqual(self.send("/api/emergency-logins", cookie=cookie)[1], {"logins": []})

    def test_it_is_kept_over_a_restart_and_told_on_the_controllers(self):
        again = emergencylogin.EmergencyLogins(self.c)
        self.assertEqual([r["name"] for r in again.rows()], ["mira"])
        self.assertIn(emergencylogin.TOLD, [o["text"] for o in self.c.odd("phone")])
        self.answer("not-mine", self.account("mira"))
        self.assertIn("The person it names denied an emergency login", [o["text"] for o in self.c.odd("phone")])
        with open(self.ones.path, "w") as fh:
            fh.write("{")
        self.assertEqual(self.ones.rows(), [])
        self.answers = False
        self.assertEqual(self.enter(known="mira")[0], 303)                      # (a damaged file locks nobody out)
        with mock.patch.object(self.ones, "_put", side_effect=OSError("no space left on device")):
            self.assertEqual(self.enter(known="mira")[0], 303)                  # (nor a full disk)
        self.assertEqual(self.me(), "emergency (mira)")

    def restart(self):
        self.settled()
        self.ones = self.c.emergency_logins = emergencylogin.EmergencyLogins(self.c)
        # No new login or request. The first timer tick alone must pick up the saved work.
        stop = threading.Event()
        with mock.patch.object(self.c, "netboot_sweep", stop.set), mock.patch.object(self.c.cred_reset(), "look"), \
                mock.patch.object(self.c, "locked", return_value=True), mock.patch.object(self.c, "try_auto", return_value=False):
            self.c.loop(stop)
        self.settled()

    def test_every_channel_is_told(self):
        del self.c.tell_all
        cfg = {"mail": {"host": "smtp", "to": ["admin"]}, "ntfy": {"url": "push"}, "webhook": {"url": "hook"},
               "team": {"mail": ["team"], "ntfy": "team-push"}}
        with mock.patch.object(self.c.cred_reset(), "_channels", side_effect=[OSError("busy"), (cfg, "example"), (cfg, "example")]), \
                mock.patch.object(notify, "_mail") as mail, mock.patch.object(notify, "_ntfy") as push, \
                mock.patch.object(notify, "_webhook", side_effect=[OSError("busy"), None]) as hook:
            self.answers = False
            self.enter(known="mira")
            row = self.ones.rows()[-1]
            self.assertEqual((row["audited"], row["told"]), (True, False))
            self.restart()
            self.assertEqual(self.ones.rows()[-1]["ways"], ["webhook"])
            self.restart()
            self.assertTrue(self.ones.rows()[-1]["told"])
            self.assertEqual([x.args[0]["to"] for x in mail.call_args_list], [["team"], ["admin"]])
            self.assertEqual([x.args[0]["url"] for x in push.call_args_list], ["team-push", "push"])
            self.assertEqual(hook.call_count, 2)
            for channel in (mail, push, hook):
                for call in channel.call_args_list:
                    self.assertIn(emergencylogin.TOLD, call.args[1])
                    self.assertNotIn("mira", str(call.args))

    def test_audit_and_notification_do_not_hold_up_login_or_each_other(self):
        gate, entered, told = threading.Event(), threading.Event(), threading.Event()

        def blocked(*a, **kw):
            entered.set()
            gate.wait(10)
            raise OSError("audit unavailable")
        self.answers = False
        mark = self.c.login(self.PW)
        with mock.patch.object(self.c, "audit", blocked), mock.patch.object(self.c, "tell_all", lambda *a: told.set()):
            try:
                token = self.ones.enter(mark, "omar", "?")
                self.assertEqual(self.c.session(token), "emergency (omar)")
                self.assertTrue(entered.wait(5) and told.wait(5))
                self.assertTrue(eventually(lambda: self.ones.rows()[-1]["told"], seconds=5))
                self.assertIn("audited", self.ones._running)
            finally:
                gate.set()
                self.settled()
        self.assertFalse(self.ones.rows()[-1]["audited"])
        self.restart()
        self.assertTrue(self.ones.rows()[-1]["audited"])
        self.assertEqual(self.c.audit_tail(1)[0]["user"], "emergency (omar)")

    def test_denial_and_dismissal_survive_each_other_and_a_restart(self):
        ident = self.ones.rows()[0]["id"]
        self.told.clear()
        with mock.patch.object(self.c, "audit", side_effect=OSError("busy")):
            self.ones.answer(ident, "not-mine", "account:mira", person="mira")
            self.settled()
            self.assertEqual(self.told, ["Emergency login denied"])
            self.ones.answer(ident, "dismiss", "account:omar", admin=True)
            self.settled()
            self.assertEqual(self.ones.seen_by(admin=True), [])
        self.restart()
        self.assertEqual(self.ones.rows(), [])
        self.assertEqual(self.told, ["Emergency login denied"])
        self.assertEqual([e["what"].split()[0] for e in self.c.audit_tail(2)], ["dismissed", "denied"])

    def test_confirmation_does_not_cancel_an_undelivered_message(self):
        self.told.clear()
        with mock.patch.object(self.c, "tell_all", side_effect=OSError("offline")):
            row = self.ones.add("accounts-down", "omar", "?")
            self.settled()
            self.ones.answer(row["id"], "mine", "account:omar", person="omar", admin=True)
            self.settled()
            for _ in range(3):
                self.ones.retry()
                self.settled()
            saved = self.ones.rows()[-1]
            self.assertTrue(saved["audited"] and saved["resolved"]["audited"])
            self.assertFalse(saved["told"])
            self.assertEqual([r["name"] for r in self.ones.seen_by()], ["mira"])
        self.restart()
        self.assertEqual(self.told, [emergencylogin.TOLD])
        self.assertEqual([r["name"] for r in self.ones.rows()], ["mira"])

    def test_older_logins_remain_answerable(self):
        first = self.ones.rows()[0]
        self.ones._put([first] + [dict(first, id=str(i), name="omar") for i in range(99)])
        self.ones.add("accounts-down", "omar", "?")
        self.settled()
        rows = self.ones.seen_by("mira", True)
        self.assertEqual(len(rows), 101)
        self.assertEqual([r["title"] for r in ui.emergency_part(rows)["rows"]],
                         ["mira", "omar", "omar", "omar", "omar", "96 more"])
        more = [dict(rows[0], can=["dismiss"], id=str(i), name="name%s" % i) for i in range(6)]
        self.assertEqual([r["title"] for r in ui.emergency_part(more + rows)["rows"]],
                         ["mira", "name0", "name1", "name2", "name3", "name4", "name5", "100 more"])
        self.assertEqual(self.answer("mine", self.account("mira"), first["id"])[0], 200)

    def test_damaged_records_are_reported_once_and_skipped(self):
        good = self.ones.rows()[0]
        self.ones._put([{"id": "one"}, dict(good, at=10**100), dict(good, name=[]), good, dict(good, why="daily"), dict(good, known=1)])
        with mock.patch.object(util, "warn") as warn:
            for _ in range(2):
                self.assertEqual([r["id"] for r in self.ones.seen_by(admin=True)], [good["id"]])
            warn.assert_called_once()


class AppTest(EmergencyBase):
    """What an app needs for the same screens as the page (docs/control-reference.md, "For an app")."""

    def setUp(self):
        super().setUp()
        self.persons = {}
        self.c.controller_persons = lambda: self.persons

    def app(self, path, name="phone", body=None):
        with mock.patch.object(self.c, "controller", lambda _token: name):
            result = self.send(path, body=body, cookie="", Authorization="Bearer x")[:2]
            self.settled()
            return result

    def open(self, person=None, name="phone"):
        self.c.lock_store()
        return self.app("/api/store/open", name, dict({"password": self.PW}, **({} if person is None else {"person": person})))

    def test_controller_recovery(self):
        self.persons = {"phone": "mira"}
        key, public = store.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, store.copy_key_from(key))
        def recover():
            status, got = self.app("/api/recover", body={"new": self.PW, "recovery": key})
            self.assertEqual((status, got["changed"]), (200, True))
            return got["emergency"]
        said = recover()
        self.assertEqual([(r["why"], r["controller"], r["name"]) for r in self.ones.rows()], [("recovery-key", "phone", "mira")])
        self.assertEqual(self.told, [emergencylogin.TOLD])
        self.assertEqual((said["name"], said.get("reason")), ("mira", None))
        self.persons = {"phone": ""}            # (nobody's yet: the answer asks who it is, as /api/store/open does)
        said = recover()
        self.assertEqual((said["name"], said["reason"]), ("", "person-missing"))
        self.assertEqual(self.app("/api/emergency-logins/%s/name" % said["id"], body={"person": "omar"})[0], 200)

    def test_the_store_opened_by_a_controller_is_its_persons_emergency(self):
        self.persons = {"phone": "mira"}
        status, got = self.open("omar")                                          # (its own person, whatever is sent)
        self.assertEqual((status, got["open"], got["emergency"]["name"], got["emergency"]["known"]), (200, True, "mira", True))
        self.assertNotIn("reason", got["emergency"])
        e = next(e for e in self.c.audit_tail(5) if e["user"] == "emergency (mira)")
        self.assertEqual(e["what"], "emergency login: the store was closed, on phone")
        self.assertEqual(self.told, [emergencylogin.TOLD])
        self.assertEqual(self.app("/api/emergency-logins")[1]["logins"][0]["can"], ["mine", "not-mine"])
        self.assertEqual(self.app("/api/emergency-logins/%s/mine" % got["emergency"]["id"], body={}), (200, {"logins": []}))

    def test_a_controller_without_a_person_is_asked_and_never_locked_out(self):
        for person in ("", self.c.SHARED, self.c.NOBODY):
            self.persons = {"phone": person}
            status, got = self.open()                                            # (an app that does not know the field)
            self.assertEqual((status, got["open"], got["emergency"]["reason"]), (200, True, "person-missing"))
            self.assertFalse(self.c.locked())
            self.assertEqual(self.c.audit_tail(1)[0]["what"], "emergency login: the store was closed, no name, on phone")
            ident = got["emergency"]["id"]
            path = "/api/emergency-logins/%s/name" % ident
            self.assertEqual(self.app(path, "tablet", {"person": "omar"})[0], 409)       # (another controller's)
            self.assertEqual(self.app(path, body={"person": " "})[1]["reason"], "person-missing")
            self.assertEqual(self.app(path, body={"person": "no name"})[0], 409)
            status, got = self.app(path, body={"person": "Omar"})
            self.assertEqual((status, [r["name"] for r in got["logins"] if r["id"] == ident] or [r["name"] for r in self.ones.rows() if r["id"] == ident]),
                             (200, ["omar"]))
            self.assertEqual(self.app(path, body={"person": "mira"})[1]["reason"], "login-named")
            got = self.open("Jo")[1]["emergency"]
            self.assertEqual(got, {"id": got["id"], "name": "Jo", "known": False})

    def test_controller_named_admin_opens_once(self):
        self.open(name="admin")
        self.assertEqual([r["controller"] for r in self.ones.rows()], ["admin"])

    def test_only_the_controller_that_opened_the_store_is_recorded(self):
        states = iter([True, True, False])
        with mock.patch.object(self.c, "locked", lambda: next(states, False)), mock.patch.object(self.c, "_open") as opened:
            self.assertEqual(self.c.open_store_as(self.PW, "phone"), (True, None))
            opened.assert_not_called()
        self.assertEqual(self.ones.rows(), [])

    def test_two_openings_in_one_second_and_a_later_name(self):
        first = self.open()[1]["emergency"]["id"]
        second = self.open("mira")[1]["emergency"]["id"]
        self.assertEqual(self.app("/api/emergency-logins/%s/name" % first, body={"person": "omar"})[0], 200)
        log = self.c.audit_tail(20)
        self.assertEqual(auditwords.said(log[0])["title"], "Emergency login named")
        for entry in log:
            entry["time"] = log[0]["time"]
        with mock.patch.object(self.c, "audit_tail", return_value=log):
            keys = [o["key"] for o in self.c.odd("tablet") if o["text"] == emergencylogin.TOLD]
        self.assertCountEqual(keys, ["emergency-login:" + first, "emergency-login:" + second])
        self.assertEqual(self.told, [emergencylogin.TOLD] * 2)

    def test_no_emergency_without_the_setting_or_with_an_open_store(self):
        self.persons = {"phone": "mira"}
        self.assertEqual(self.app("/api/store/open", body={"password": self.PW}), (200, {"open": True}))
        self.c.set_password_emergency(False)
        self.assertEqual(self.open(), (200, {"open": True}))
        self.assertEqual(self.app("/api/store/open", body={"password": NOT_THIS})[0], 200)       # (open already)
        self.c.lock_store()
        self.assertEqual(self.app("/api/store/open", body={"password": NOT_THIS})[0], 403)
        self.assertEqual((self.ones.rows(), self.told), ([], []))

    def test_what_api_me_says(self):
        self.persons = {"phone": "mira"}
        me = self.app("/api/me")[1]
        self.assertEqual((me["name"], me["person"], me["login"]), ("phone", "mira", {"by": "controller", "name": "mira", "emergency": False}))
        self.assertEqual((me["password"], me["lock_after"]), ({"taken": False, "why": ""}, 5))
        self.assertIsInstance(me["account_login"], bool)
        me = self.send("/api/me", cookie=self.account("omar"))[1]
        self.assertEqual(me["login"], {"by": "account", "name": "omar", "emergency": False})
        self.answers = False
        self.later(0.6)
        self.enter(known="mira")
        me = self.get("/api/me")[1]
        self.assertEqual((me["role"], me["login"]), ("admin", {"by": "password", "name": "emergency (mira)", "emergency": True}))
        self.assertEqual(me["password"], {"taken": True, "why": "accounts-down"})
        self.c.lock_store()
        self.assertEqual(self.app("/api/me")[1]["password"]["why"], "store-closed")
        self.assertTrue(self.c.open_store(self.PW, "phone"))
        self.c.set_password_emergency(False)
        self.assertEqual(self.app("/api/me")[1]["password"], {"taken": True, "why": "daily"})


class DesktopTest(unittest.TestCase):
    def test_a_late_answer_belongs_to_the_old_network(self):
        callbacks = []
        app = mock.Mock(generation=1, emergency_logins=[], cli="kiwi-server")
        thread = lambda target, daemon: SimpleNamespace(start=target)  # noqa: E731
        answer = lock.gui_method("emergency_answer", json=json, threading=SimpleNamespace(Thread=thread),
                                 GLib=SimpleNamespace(idle_add=lambda *args: callbacks.append(args)),
                                 run_cli=lambda *a, **kw: (0, '{"logins": [{"id":"old"}]}', ""))
        answer(app, "mine", "one")
        app.generation = 2
        done, *args = callbacks.pop()
        done(*args)
        self.assertEqual(app.emergency_logins, [])
        app.toast.assert_not_called()
        app.render_current.assert_not_called()

    def test_login_list_is_independent_of_machine_age(self):
        from test_silent_control_node import app_window
        fleet = SimpleNamespace(dir=".", hosts={"one": {}})
        args = SimpleNamespace(hosts=[], ssh=False, porcelain=True)
        rows = [{"id": "login"}]
        seen = {"hosts": [{"host": "one"}], "time": time.time() - 901, "emergency_logins": rows}
        with mock.patch.object(controlsync, "status_api", return_value=seen), mock.patch.object(controlsync, "remote_of", return_value=True), \
                mock.patch.dict(os.environ, KIWI_CONTROL_HOST=""):
            self.assertEqual(cli.status_from_control(fleet, args), {"emergency_logins": rows})
        app, _ = app_window()
        app.emergency_logins = None
        answer = lock.gui_method("answer_logins")
        answer(app, app.generation, {"logins": rows})
        app.answer_machines(app.generation, {"hosts": []})
        answer(app, app.generation, None)
        answer(app, app.generation - 1, {"logins": []})
        self.assertEqual(app.emergency_logins, rows)
        answer(app, app.generation, {"logins": []})
        self.assertEqual(app.emergency_logins, [])


class WordsTest(unittest.TestCase):
    def test_every_reason_has_its_words(self):
        for why, (sentence, word) in emergencylogin.WHY.items():
            for mark in ("", ", unknown name", ", no name"):
                for on in ("", ", on pixel"):
                    got = auditwords.said({"what": emergencylogin.SAID + sentence + mark + on})
                    self.assertEqual((got["title"], got["line"]), ("Emergency login", mark[2:].capitalize() or word), (why, mark, on))
                    self.assertEqual(got["info"], " ".join(x for x in (word + "." if mark else "", "On pixel." if on else "") if x))

    def test_which_names_are_one(self):
        self.assertTrue(emergencylogin.is_one(emergencylogin.user("mira")))
        self.assertEqual(emergencylogin.user(""), "emergency (no name)")
        for other in ("admin", "emergency", "account:mira", "phone", "", None, store.EMERGENCY, "emergency ()"):
            self.assertFalse(emergencylogin.is_one(other), other)
        self.assertFalse(control.HOST.match(emergencylogin.user("mira")))       # (no controller can be called so)


if __name__ == "__main__":
    unittest.main()
