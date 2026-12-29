"""Joining by a login: points of the last outside reviews (29 Dec 2026)."""
import unittest
from unittest import mock

import test_join_login as jl
from kiwiserver import emergencylogin, util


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
