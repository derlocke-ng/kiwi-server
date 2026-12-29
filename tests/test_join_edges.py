"""Joining by a login: points of the last outside reviews (29 Dec 2026)."""
import contextlib
import os
import threading
import unittest
from unittest import mock

import test_join_login as jl
from test_kiwiserver import eventually
from kiwiserver import emergencylogin, store as storemod, util


@unittest.skipUnless(jl.AGE, "age not installed")
class TestEdges(jl.Joins):
    def in_(self, name="pixel"):
        self.factor = True
        self.adds(self.ident(name=name))
        self.comes_in(name)

    def test_replace_takes_the_one_that_was_named_or_none(self):
        self.network()
        self.factor, first = True, {}
        for n in ("pixel", "pixel-2"):
            ident = self.ident()
            self.adds(ident)
            first[n] = self.keys[n] = self.keys["pixel"]
            self.comes_in(n)
            self.now[0] += 60
        self.factor = False
        ident = self.ident(replace=True)
        self.adds(ident)
        self.assertEqual(self.state(ident, name="pixel-3")["yours"]["name"], "pixel")
        self.keys.update({"pixel-3": self.keys["pixel"], "pixel": first["pixel"]})
        self.now[0] += 60
        self.comes_in("pixel")                                                  # in use after all
        self.assertEqual(self.says("waiting/pixel-3", {"allow": True}, who="laptop")[0], 200)
        self.comes_in("pixel-3")
        self.c.join_logins.tick()
        self.assertLessEqual({"pixel", "pixel-2", "pixel-3"}, set(dict(self.c.controllers())))

    def test_not_me_stops_shared_computers_and_ends_the_logins(self):
        self.network()
        self.in_()
        mira, omar = [self.c.login_person(n, groups=["admins"]) for n in ("mira", "omar")]

        def desk(at):
            return self.ident(name="office-pc", session=True, client="kiwi-server", at=at)
        fetched = desk(jl.PHONE)
        self.adds(fetched)                                                      # logged in, and not fetched yet
        self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
        self.assertIsNone(self.c.session(mira))
        self.assertEqual(self.c.session(omar), "account:omar")
        self.assertEqual(self.state(fetched, name="office-pc")["state"], "refused")
        again = desk(jl.PHONE)
        self.logs_in(again)
        self.assertEqual(self.state(again, name="office-pc")["reason"], "account-blocked")
        self.credential = "two"                                                 # a new password
        again = desk(jl.PHONE)
        self.adds(again)
        self.assertEqual(self.hello(again, name="office-pc")[0], 200)

    def test_not_me_for_one_that_went_in_between(self):
        self.network()
        self.in_()
        joins = self.c.join_logins
        with mock.patch.object(joins, "_here", side_effect=[True, False]), self.assertRaisesRegex(util.KiwiError, "no controller any more"):
            joins.not_me("pixel", "laptop", True, "mira", True)

    def test_not_me_during_a_credential_reset(self):
        """From everybody but the controller that asked for the reset."""
        self.network("password")
        self.in_()
        reset, mira = self.c.cred_reset(), self.account("mira")
        with mock.patch.object(reset, "waits", return_value=True), mock.patch.object(reset.wait, "request", {"name": "laptop"}), \
                mock.patch.object(reset, "look"):
            self.assertGreaterEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 400)
            self.assertGreaterEqual(self.says("stopped/mira", {"allow": True}, cookie=self.account("omar"))[0], 400)
            self.assertEqual(self.says("joined/pixel", {"mine": False}, cookie=mira)[0], 200)

    def test_one_that_is_put_out_is_in_no_list(self):
        self.network()
        self.in_()
        self.in_("tab")
        with mock.patch.object(self.c.join_logins, "tick"):
            self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
            self.assertIn("pixel", dict(self.c.controllers()))                  # (a job runs: its key goes later)
            names = [r["name"] for r in self.send("/api/controllers", who="tab")[1]["controllers"]]
        self.assertNotIn("pixel", names)
        self.assertIn("tab", names)

    def test_the_recovery_key_logs_in_where_the_password_does(self):
        """On a machine that is not in charge any more too: both forms are there, and /login takes the password."""
        self.network()
        c = self.c
        with mock.patch.object(c.charge, "over", (1, "quince")):
            for path, form in (("/login", {"password": "x"}), ("/login/recovery", {"recovery": "x"})):
                self.assertNotEqual(self.send(path, form=form)[2].get("location"), "/controllers", path)

    def test_one_join_is_one_emergency_login(self):
        self.network("password", people=("mira",), device=False)
        with mock.patch.object(self.c, "role_of", lambda who, controller=False, **k: "" if controller else "admin"), \
                mock.patch.object(self.c, "login", lambda *a, **k: self.c.emergency_logins.begin("no-admin", jl.PHONE)):
            ident = self.waits()
            self.assertEqual(self.c.join_logins.password(ident, jl.PHONE, "x"), "")
        self.assertEqual([r["name"] for r in self.c.emergency_logins.rows()], ["mira"])

    def test_a_key_typed_as_a_name_stays_nowhere(self):
        self.network()
        ones = self.c.emergency_logins
        for typed in (self.recovery, self.recovery.lower(), " ".join(self.recovery)):
            self.assertEqual(emergencylogin.clean(typed), "")
            row = ones.add("store-closed", typed, "?", controller="laptop")
            with self.assertRaises(util.KiwiError):
                ones.give_name(row["id"], typed, "laptop")
        self.assertNotIn(self.recovery[-20:].lower(), (util.read_text(ones.path) + str(self.c.audit_tail(50))).lower())


@unittest.skipUnless(jl.AGE, "age not installed")
class TestWaitsForAJob(jl.Joins):
    """Add was pressed, and a job holds the store. What anybody says meanwhile counts when it is over (review, 29 Dec 2026)."""

    def setUp(self):
        super().setUp()
        self.network()
        self.factor = True

    @contextlib.contextmanager
    def held(self, name="tab"):
        ident = self.ident(name=name)
        body = self.logs_in(ident)
        t = threading.Thread(target=lambda: self.adds(ident, body), daemon=True)
        with self.c.lock.anyway():
            t.start()
            self.assertTrue(eventually(lambda: self.c._join_lock.locked() and self.c.lock._asking))
            yield ident
        t.join(20)
        self.assertFalse(t.is_alive())

    def stays_out(self, ident, status, name="tab"):
        self.assertNotIn(name, dict(self.c.controllers()))
        self.assertEqual(self.hello(ident, name)[0], status)
        self.assertNotIn(name, [r["name"] for r in self.listed(who="laptop")["joined"]])
        self.assertEqual(self.c.role_of(name, controller=True), "")

    def test_a_refusal_holds(self):
        omar = self.account("omar")
        with self.held() as ident:
            self.assertEqual(self.says("waiting/tab", {"allow": False}, cookie=omar), (200, {"name": "tab", "allowed": False}))
        self.stays_out(ident, 403)
        self.assertEqual(self.state(ident, name="tab")["reason"], "not-allowed")

    def test_a_cancel_holds(self):
        with self.held() as ident:
            self.assertEqual(self.send("/api/join/%s/cancel" % ident, body={})[0], 200)
        self.stays_out(ident, 404)

    def test_not_me_holds_and_answers_at_once(self):
        self.adds(self.ident())
        self.comes_in()
        with self.held() as ident:
            self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)      # (the store is still held here)
            self.assertEqual(self.state(ident, name="tab")["reason"], "account-blocked")
            self.assertEqual(self.hello(), (404, {"error": "unknown"}))
        self.stays_out(ident, 403)
        self.assertTrue(eventually(lambda: "pixel" not in dict(self.c.controllers())))

    def test_not_me_voids_the_invites_at_once(self):
        """Also those that wait to be withdrawn, behind the job."""
        self.adds(self.ident())
        self.comes_in()
        invites = {by: self.c.new_invite("https://control.test", "account:" + by).partition("#join=")[2] for by in ("mira", "omar")}
        with mock.patch.object(self.c, "withdraw_invites_of"):
            self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
            for by, status in (("mira", 403), ("omar", 200)):
                public = storemod.keygen(self.c.store.pq())[1]
                self.assertEqual(self.send("/api/join", body={"code": invites[by], "name": by + "s", "key": public})[0], status, by)
        self.assertTrue(eventually(lambda: self.c.tell_all.called))

    def test_an_offboarding_holds(self):
        with self.held() as ident:
            with mock.patch.object(self.c, "_barred", (frozenset(), frozenset({"mira"}))):
                self.c.lock.release()
                self.assertTrue(eventually(lambda: not self.c._join_lock.locked()))
                self.c.lock.acquire()
        self.stays_out(ident, 403)

    def test_once_it_is_in_nobody_takes_it_back(self):
        ident = self.ident()
        self.adds(ident)
        self.assertEqual(self.send("/api/join/%s/cancel" % ident, body={})[0], 404)
        self.assertEqual(self.says("waiting/pixel", {"allow": False}, who="laptop")[0], 404)
        self.assertEqual(self.comes_in(ident=ident), "admin")


@unittest.skipUnless(jl.AGE, "age not installed")
class TestStopped(jl.Joins):
    """After Not me: no other way in for this account, and an end by a normal way."""

    def out(self, people=("mira", "omar"), known=True):
        self.network(people=people)
        self.factor = True if known else None
        self.adds(self.ident())
        if not known:
            self.assertEqual(self.says("waiting/pixel", {"allow": True}, who="laptop")[0], 200)
        self.comes_in()
        self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
        self.assertTrue(eventually(lambda: self.c.tell_all.called))

    def posts(self, path, by, **form):
        cookie = self.account(by)
        return self.send(path, form=dict(form, csrf=self.c.csrf(cookie.partition("=")[2])), cookie=cookie)

    def test_no_invite_and_no_controllers_person(self):
        self.out()
        says = "Devices of mira are stopped since Not me. Change the password first."
        self.assertIn(says, self.posts("/controllers/invite", "mira")[1])
        self.assertEqual(self.send("/api/invite", body={}, who="laptop")[:2], (409, {"error": says}))
        with self.assertRaisesRegex(util.KiwiError, says):
            self.c.phone_code("https://control.test", "miras-phone", user="laptop")
        self.assertEqual(self.c.invites_out(), [])
        link = self.c.new_invite("https://control.test", "account:omar")
        self.assertEqual(self.send("/api/join", body={"code": link.partition("#join=")[2], "name": "pad", "key": storemod.keygen(self.c.store.pq())[1]})[0], 200)
        for person in ("mira", "omar", self.c.SHARED):
            self.posts("/controllers/person", "mira", name="pad", person=person)
            self.assertNotIn("pad", self.c.controller_persons(), person)
        with self.assertRaisesRegex(util.KiwiError, says):
            self.c.set_person("pad", "mira", "laptop", by_controller=True)
        self.posts("/controllers/person", "omar", name="pad", person="mira")            # another admin's word
        self.assertEqual(self.c.controller_persons()["pad"], "mira")
        self.credential = "two"                                                         # a new password: everything goes on
        self.assertIn("#join=", self.posts("/controllers/invite", "mira")[1])
        self.assertEqual(self.listed(who="laptop")["stopped"], [])

    def test_the_accounts_were_away(self):
        """The only admin: the control node asks until they answer, and the next new password ends the stop."""
        self.out(people=("mira",), known=False)
        row, = self.listed(who="laptop")["stopped"]
        self.assertEqual((row["name"], row["ends"]), ("mira", "admin"))
        self.assertIn("until another admin allows it", self.send("/controllers", cookie=self.account("mira"))[1])
        self.now[0] += 61
        self.c.join_logins.tick()                                                       # (still away)
        self.assertEqual(self.c.join_logins.unknown, ["mira"])
        self.factor = True
        self.now[0] += 61
        self.c.join_logins.tick()
        self.assertEqual(self.c.join_logins.kept()["stopped"]["mira"]["credential"], "one")
        self.assertIn("until the password is changed once more", self.send("/controllers", cookie=self.account("mira"))[1])
        self.assertIn("Change the password once more, or ask another admin.", self.logs_in(self.ident(name="tab")))
        self.credential = "two"
        self.adds(self.ident(name="pad"))
        self.assertEqual(self.comes_in("pad"), "admin")

    def test_it_asks_once_a_minute(self):
        self.out(known=False)
        with mock.patch.object(self.c, "accounts", side_effect=util.KiwiError("no answer")) as asked:
            for _ in range(5):
                self.now[0] += 20
                self.c.join_logins.tick()
        self.assertEqual(asked.call_count, 1)

    def test_an_account_without_a_password(self):
        self.credential = ""
        self.out()
        self.assertEqual(self.c.join_logins.unknown, [])                                # (they answered: it has none)
        self.assertIn("Another admin allows them again, or the recovery key lets one in.", self.logs_in(self.ident(name="tab")))
        self.assertEqual(self.says("stopped/mira", {"allow": True}, cookie=self.account("omar"))[0], 200)
        self.adds(self.ident(name="pad"))
        self.assertEqual(self.comes_in("pad"), "admin")


@unittest.skipUnless(jl.AGE, "age not installed")
class TestFullDisk(jl.Joins):
    FULL = OSError(28, "No space left on device")

    def setUp(self):
        super().setUp()
        self.network()
        self.factor = True

    @contextlib.contextmanager
    def full(self, *names):
        """The disk takes none of these files."""
        real = util.write_text

        def write(path, *a, **k):
            if os.path.basename(str(path)) in names:
                raise self.FULL
            return real(path, *a, **k)
        with mock.patch.object(util, "write_text", write):
            yield

    def test_a_device_is_in_with_its_row_or_not_at_all(self):
        ident = self.ident()
        with self.full("joins.json"):
            page = self.adds(ident)
        self.assertNotIn("pixel", dict(self.c.controllers()))
        with mock.patch.object(self.c, "note_kind", side_effect=self.FULL):             # (its mark alone: no reason to say no)
            self.adds(ident, page)
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual([r["name"] for r in self.listed(who="laptop")["joined"]], ["pixel"])
        self.assertIn("joined as controller by a login", self.log())

    def test_a_cut_before_the_key(self):
        """The row is there and the key is not: nobody is shown, and the next try is one row."""
        ident = self.ident()
        with mock.patch.object(self.c, "_let_in", side_effect=self.FULL):
            page = self.adds(ident)
        self.assertEqual(len(self.c.join_logins.kept()["joined"]), 1)
        self.assertEqual(self.listed(who="laptop")["joined"], [])
        self.adds(ident, page)
        self.assertEqual(self.comes_in(), "admin")
        self.assertEqual(len(self.c.join_logins.kept()["joined"]), 1)

    def test_a_key_that_went_in_before_the_error(self):
        real, ident = self.c._let_in, self.ident()

        def cut(*a, **k):
            real(*a, **k)
            raise self.FULL
        with mock.patch.object(self.c, "_let_in", cut):
            page = self.adds(ident)
        self.assertEqual(self.send("/api/join/%s/cancel" % ident, body={})[0], 404)     # (it is in: nothing to take back)
        self.assertEqual([r["name"] for r in self.listed(who="laptop")["joined"]], ["pixel"])
        self.adds(ident, page)
        self.assertEqual(self.comes_in(ident=ident), "admin")

    def test_not_me_holds(self):
        self.adds(self.ident())
        self.comes_in()
        mira = self.account("mira")
        with self.full("joins.json"), mock.patch.object(self.c, "audit", side_effect=self.FULL):
            self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
            self.assertEqual(self.hello(), (404, {"error": "unknown"}))
            self.assertIsNone(self.c.session(mira.partition("=")[2]))
            self.assertTrue(eventually(lambda: self.c.tell_all.called))
        self.assertNotIn("mira", util.read_text(self.c.join_logins.path).partition("stopped")[2])
        self.c.join_logins.tick()
        self.assertIn("mira", util.read_text(self.c.join_logins.path).partition("stopped")[2])
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertEqual(self.c.join_logins.out, frozenset())
        self.assertIn("put out pixel: its person did not add it", [what for _u, what, _m in self.c._owed] + self.log())

    def test_keys_of_the_other_kind_are_one_line(self):
        with mock.patch.object(storemod, "kind_error", return_value="the other kind"):
            for at in [jl.PHONE] * 12 + [jl.OTHER]:
                self.assertEqual(self.begin(at=at)[0], 403)
        self.assertEqual(self.log(40).count("join refused: a controller key of the other kind"), 2)
