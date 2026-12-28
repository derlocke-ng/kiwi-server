"""An emergency login belongs to a person (emergencylogin.py; docs/design/page-lock.md): with Emergency only on, the network password logs in
while the store is closed, the accounts are down or no admin has an account; the page then asks who it is."""
import os
import re
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_page_lock as lock  # noqa: E402
from kiwiserver import auditwords, control, emergencylogin, notify, store  # noqa: E402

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
        return status, got

    def me(self):
        return self.c.session(self.token)

    def account(self, person):
        return "kiwi_session=" + self.c.login_person(person, "10.0.0.2", ["admins@x"])

    def answer(self, what, cookie, ident=None):
        return self.send("/api/emergency-logins/%s/%s" % (ident or self.ones.rows()[-1]["id"], what), body={}, cookie=cookie, **{"Sec-Fetch-Site": "same-origin"})[:2]


class EmergencyLoginTest(EmergencyBase):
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

    def test_nobody_learns_a_name_without_the_password(self):
        self.answers = False
        status, body = self.password(NOT_THIS)
        self.assertNotIn("mira", body)
        self.assertNotIn("mira", self.send("/login")[1])
        for mark in ("", "who|", "who|x", self.token, "admin|1|2|3|4|5|6|7"):
            status, body, headers = self.send("/login/who", form={"mark": mark, "person": "mira"})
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
        self.c.set_password_emergency(False)
        self.assertEqual(self.password()[0], 303)
        self.assertEqual((self.me(), self.ones.rows(), self.told), ("admin", [], []))

    def test_the_recovery_keys_login_is_somebodys_too(self):
        self.c.look = mock.Mock()
        with mock.patch.object(self.c, "reset_password", lambda *a: "admin's token"):
            status, body, headers = self.send("/recover", form={"recovery": "X", "password": "another long password", "again": "another long password"})
        self.assertFalse(self.took(headers))
        self.assertIn("Who are you?", body)
        self.assertIn("Recovery key", body)


class AfterwardsTest(EmergencyBase):
    def setUp(self):
        super().setUp()
        self.answers = False
        self.enter(known="mira")
        self.answers = True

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
        self.assertEqual(self.answer("mine", mira, "gone")[1]["reason"], "confirmed")

    def test_a_denied_one_stays_until_another_admin_has_seen_it(self):
        mira, omar = self.account("mira"), self.account("omar")
        self.told.clear()
        self.assertEqual(self.answer("not-mine", mira)[1]["logins"][0]["can"], ["dismiss"])
        self.assertEqual(self.told, ["Emergency login denied"])
        self.assertEqual(self.answer("dismiss", self.cookie)[0], 409)           # (not by the network password)
        self.assertEqual(self.answer("dismiss", omar), (200, {"logins": []}))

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

    def test_every_channel_is_told(self):
        del self.c.tell_all
        sent = threading.Event()
        with mock.patch.object(notify, "send", side_effect=lambda *a, **k: sent.set() or [("mail", True, "")]) as send, \
                mock.patch.object(self.c.cred_reset(), "_channels", lambda: ({}, "example")):
            self.answers = False
            self.enter(known="mira")
            self.assertTrue(sent.wait(10))
        self.assertIn("Emergency login", send.call_args[0][1])
        self.assertNotIn("mira", " ".join(str(a) for a in send.call_args[0]))   # (no name of a person: it may land on a lock screen)


class WordsTest(unittest.TestCase):
    def test_every_reason_has_its_words(self):
        for why, (sentence, word) in emergencylogin.WHY.items():
            for mark in ("", ", unknown name", ", no name"):
                for on in ("", ", on pixel"):
                    got = auditwords.said({"what": emergencylogin.SAID + sentence + mark + on})
                    self.assertEqual((got["title"], got["line"]), ("Emergency login", word + mark), (why, mark, on))
                    self.assertEqual(got["info"], "On pixel." if on else "")

    def test_which_names_are_one(self):
        self.assertTrue(emergencylogin.is_one(emergencylogin.user("mira")))
        self.assertEqual(emergencylogin.user(""), "emergency (no name)")
        for other in ("admin", "emergency", "account:mira", "phone", "", None, store.EMERGENCY, "emergency ()"):
            self.assertFalse(emergencylogin.is_one(other), other)
        self.assertFalse(control.HOST.match(emergencylogin.user("mira")))       # (no controller can be called so)


if __name__ == "__main__":
    unittest.main()
