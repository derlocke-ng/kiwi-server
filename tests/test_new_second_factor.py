"""An account whose password predates the second-factor rule can still sign in."""
import os
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_page_lock as locks  # noqa: E402
from test_kiwiserver import eventually  # noqa: E402
from kiwiserver import fleetstate, ui, util  # noqa: E402

REFUSED = {"error": "Your network requires a second factor. Add it on the control page.", "name": "second-factor-required"}


class SecondFactor(locks.LockBase):
    def setUp(self):
        super().setUp()
        self.accounts()
        self.c.has_accounts = lambda: True
        self.answer = dict(name="mira", required=True, second_factor=False, credential="password")
        self.c.accounts = mock.Mock(return_value=self.answer)
        self.setting(True)

    def setting(self, on):
        path = self.c.fleet_path
        data = yaml.safe_load(util.read_text(path))
        data["hosts"]["fig"] = {"role": "node", "node": {"modules": ["accounts"], "accounts": {"second_factor": on}}}
        util.write_text(path, yaml.safe_dump(data))

    def test_only_the_factor_page_and_logout(self):
        for group in ("admins", "operators", "viewers"):
            self.at["groups"] = [group]
            self.assertEqual(self.by_account(), (303, "/second-factor"))
            self.assertEqual(self.c.session(self.token), "account:mira")
            self.assertNotIn("factor", self.token)
            self.later(0.1)
            for path in ("/", "/machines", "/accounts", "/settings"):
                code, _, headers = self.send(path, cookie=self.cookie, Accept="text/html")
                self.assertEqual((code, headers["location"]), (303, "/second-factor"))
                self.took(headers)
            self.assertEqual(self.get("/second-factor")[0], 200)
            for path in ("/api/me", "/api/v1/me", "/api/v1/events", "/controllers?format=json"):
                self.assertEqual(self.get(path), (403, REFUSED))
            self.assertEqual(self.form("/api/jobs/x/stop"), (403, REFUSED))
            self.assertEqual(self.send("/lock", cookie=self.cookie, form={"csrf": self.c.csrf(self.token)})[2]["location"], "/second-factor")
            self.assertFalse(self.c.locked())
            self.assertEqual(self.get("/static/icon.svg")[0], 404)
            self.assertEqual(self.form("/logout")[0], 303)
            self.assertFalse(self.c.session(self.token))
        self.assertEqual(self.c.accounts.call_args_list, [mock.call("login", "mira")] * 3)

    def test_the_ways_in_and_a_controllers_key_stay_open(self):
        c = self.c
        c.store.add("phone", locks.store.keygen(c.store.pq())[1])
        self.assertEqual(self.by_account(), (303, "/second-factor"))
        for path in ("/healthz", "/login", "/login/help", "/recover"):
            code, _, headers = self.send(path, cookie=self.cookie, Accept="text/html")
            self.assertNotEqual(headers.get("location"), "/second-factor", path)
            self.assertIn(code, (200, 303), path)
        status, body, _ = self.send("/api/me", who="phone", cookie=self.cookie)
        self.assertEqual(status, 200, body)
        self.assertEqual(self.get("/api/me"), (403, REFUSED))

    def test_accounts_that_are_away_during_the_apply_are_asked_again(self):
        self.setting(False)
        self.answer.update(required=False)
        self.by_account()
        self.setting(True)
        self.answer.update(required=True)
        self.c.accounts.side_effect = util.KiwiError("starting")
        with mock.patch.object(util, "warn"):
            for _ in range(2):
                self.assertEqual(self.get("/api/me")[0], 200)
        self.assertEqual(self.c.accounts.call_count, 2)         # (the login, and once since: no page waits for them each time)
        self.c.accounts.side_effect = None
        self.assertEqual(self.get("/api/me")[0], 200)
        factor = next(iter(self.c._login_factors.values()))
        factor.again -= factor.AGAIN
        self.assertEqual(self.get("/api/me"), (403, REFUSED))
        self.assertEqual(self.c.accounts.call_count, 3)

    def test_a_full_disk_takes_no_line_and_keeps_nobody(self):
        self.by_account()
        self.answer.update(second_factor=True)
        audit = self.c.audit

        def full(who, what, **more):
            if "second factor" in what:
                raise OSError(28, "No space left on device")
            return audit(who, what, **more)
        with mock.patch.object(self.c, "audit", side_effect=full):
            with self.assertRaises(OSError):
                self.c.needs_factor(self.token, done=True)
        self.assertEqual(self.get("/api/me")[0], 200)

    def test_the_event_stream_ends_with_the_rule(self):
        self.setting(False)
        self.answer.update(required=False)
        self.by_account()
        mark = ["1"]
        self.enterContext(mock.patch.object(self.c, "changes", lambda: mark[0]))
        req = urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": self.cookie})
        with urllib.request.urlopen(req, timeout=20) as r:
            self.assertEqual(r.readline(), b"event: change\n")
            self.answer.update(required=True)
            self.setting(True)
            mark[0] = "2"               # (something the page would be told of)
            told = []
            while b"event: gone\n" not in told and len(told) < 40:
                told.append(r.readline())
        self.assertNotIn(b"event: change\n", told)
        self.assertIn(b"event: gone\n", told)

    def test_one_login_is_not_the_whole_list(self):
        login = self.c.admin_login
        self.assertIsNone(login.without)
        login.note_factor("mira", True)
        self.assertIsNone(login.without)
        login.without = ["jonas"]
        login.note_factor("mira", True)
        self.assertEqual(login.without, ["jonas", "mira"])

    def test_setting_change_and_simultaneous_requests(self):
        self.setting(False)
        self.answer.update(required=False)
        self.assertEqual(self.by_account(), (303, "/"))
        old = self.cookie
        self.assertEqual(self.get("/api/me")[0], 200)
        self.setting(False)    # a new file, same setting
        self.assertEqual(self.get("/api/me")[0], 200)
        self.c.accounts.assert_called_once_with("login", "mira")
        self.answer.update(required=True)
        self.setting(True)
        self.assertEqual(self.c.session(self.token), "account:mira")  # a job can go on
        self.assertEqual(self.c.accounts.call_count, 1)
        def slow(*args):
            time.sleep(.1)
            return self.answer
        self.c.accounts.side_effect = slow
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(lambda _: self.get("/api/me")[0], range(4))), [403] * 4)
        self.assertEqual(self.c.accounts.call_count, 2)
        self.answer.update(second_factor=True)
        self.assertEqual(self.by_account(cookie=""), (303, "/"))
        self.assertEqual(self.get("/api/me")[0], 200)
        self.assertEqual(self.send("/api/me", cookie=old)[0], 403)
        self.answer.update(required=False, second_factor=False)
        self.setting(False)
        self.assertEqual(self.send("/api/me", cookie=old)[0], 200)
        self.assertEqual(self.c.accounts.call_count, 4)

    def test_setting_saved_before_apply(self):
        self.setting(False)
        self.answer.update(required=False)
        self.by_account()
        with mock.patch.object(self.c, "_problems", return_value=[]), mock.patch.object(self.c, "save_fleet"):
            self.c.save_settings("fig", {"node.accounts.second_factor": True})
        for _ in range(2):
            self.assertEqual(self.get("/api/me")[0], 200)
        self.assertEqual(self.c.accounts.call_count, 2)
        self.answer.update(required=True)
        fleetstate.change(self.c.fleet_dir, lambda s: s.setdefault("applied", {}).update(fig=1234))
        for _ in range(2):
            self.assertEqual(self.get("/api/me")[0], 403)
        self.assertEqual(self.c.accounts.call_count, 3)

    def test_inherited_change_during_a_job(self):
        self.setting(False)
        self.answer.update(required=False)
        self.by_account()
        go = os.path.join(self.tmp, "go")
        wait = "import os, time\nwhile not os.path.exists(%r): time.sleep(0.05)" % go
        self.c.argv = lambda *a, **kw: [sys.executable, "-c", wait]
        job = self.c.start("check", user=self.c.session(self.token))
        try:
            self.assertTrue(eventually(lambda: self.c.job(job)["state"] == "running", seconds=10))
            data = yaml.safe_load(util.read_text(self.c.fleet_path))
            data["defaults"]["node"] = {"accounts": {"second_factor": True}}
            del data["hosts"]["fig"]["node"]["accounts"]
            util.write_text(self.c.fleet_path, yaml.safe_dump(data))
            self.answer.update(required=True)
            self.c.accounts.assert_called_once_with("login", "mira")
            self.assertEqual(self.get("/api/me")[0], 403)
            self.assertEqual(self.c.job(job)["state"], "running")
        finally:
            util.write_text(go, "")
        self.assertTrue(eventually(lambda: self.c.job(job)["state"] == "ok", seconds=10))
        fleetstate.change(self.c.fleet_dir, lambda s: s.setdefault("applied", {}).update(fig=2345))
        self.assertEqual(self.get("/api/me")[0], 403)
        self.assertEqual(self.c.accounts.call_count, 2)

    def test_login_between_save_and_apply_off(self):
        self.by_account()
        self.setting(False)
        self.assertEqual(self.by_account(cookie=""), (303, "/second-factor"))
        self.answer.update(required=False)
        fleetstate.change(self.c.fleet_dir, lambda s: s.setdefault("applied", {}).update(fig=1234))
        self.assertEqual(self.get("/api/me")[0], 200)
        self.assertEqual(self.c.accounts.call_count, 3)

    def test_done_checks_once_even_if_the_setting_changed(self):
        self.by_account()
        self.setting(False)    # the group rule still applies
        self.assertEqual(self.form("/second-factor"), (403, REFUSED))
        self.assertEqual(self.c.accounts.call_count, 2)
        self.answer.update(second_factor=True)
        self.assertEqual(self.form("/second-factor")[0], 303)
        self.assertEqual(self.c.accounts.call_count, 3)
        self.assertEqual(self.get("/api/me")[0], 200)

    def test_group_rule_and_no_accounts(self):
        self.setting(False)
        self.by_account()
        self.assertEqual(self.get("/api/me")[0], 403)
        self.c.has_accounts = lambda: False
        self.assertEqual(self.by_account(cookie=""), (303, "/"))
        self.assertEqual(self.get("/api/me")[0], 200)
        self.c.accounts.assert_called_once_with("login", "mira")

    def test_my_account_and_done(self):
        self.c.fleet_info = lambda: {"domain": "garden.example"}
        self.by_account()
        status, body, headers = self.send("/second-factor", cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        for words in ("<h1>Add a second factor</h1>", "Your network requires a second factor.", "mira", "Kiwi · .garden.example",
                      'href="https://id.papaya.example/ui/profile"', 'target="_blank"', ">My account</a>", ">Done</button>"):
            self.assertIn(words, body)
        for hidden in ('href="/machines', 'href="/accounts', 'href="/controllers', "token=", 'name="name"'):
            self.assertNotIn(hidden, body)
        posts = locks.logins.Forms(body).posts
        self.assertEqual(set(posts), {"/second-factor", "/logout"})
        self.assertEqual(posts["/second-factor"]["csrf"], self.c.csrf(self.token))
        self.send("/second-factor", cookie=self.cookie, form={"csrf": "wrong"})
        self.c.accounts.assert_called_once_with("login", "mira")

        def done():
            return self.send("/second-factor", cookie=self.cookie, form=dict(posts["/second-factor"], name="jonas"))

        self.assertIn("Your account still needs a second factor.", done()[1])
        self.assertEqual(self.get("/api/me")[0], 403)
        self.answer.update(second_factor=True)
        status, _, headers = done()
        self.assertEqual((status, headers["location"].split("?")[0]), (303, "/"))
        self.assertEqual(self.get("/api/me")[1]["login"]["name"], "mira")
        self.assertEqual(self.get("/second-factor")[0], 303)
        self.assertEqual(self.c.accounts.call_args_list, [mock.call("login", "mira")] * 3)

    def test_unavailable_or_old_accounts_does_not_prevent_login(self):
        for result in (util.KiwiError("down"), OSError("away"), None, dict(second_factor=False, credential="old"),
                       dict(required=True, second_factor="false"), dict(self.answer, name="jonas")):
            with self.subTest(result=result), mock.patch.object(util, "warn") as warn:
                self.c.accounts = mock.Mock(side_effect=[result])
                self.assertEqual(self.by_account(cookie=""), (303, "/"))
                self.assertEqual(self.get("/api/me")[0], 200)
                self.assertEqual(self.get("/api/me")[0], 200)
                self.c.accounts.assert_called_once_with("login", "mira")
                self.assertIn("control: whether mira needs a second factor could not be read:", str(warn.call_args_list))

    def test_done_needs_an_answer(self):
        self.by_account()
        self.c.accounts.side_effect = util.KiwiError("down")
        with mock.patch.object(util, "warn") as warn:
            status, body, _ = self.send("/second-factor", cookie=self.cookie, form={"csrf": self.c.csrf(self.token)})
            warn.assert_any_call("control: whether mira needs a second factor could not be read: down")
        self.assertEqual(status, 200)
        self.assertIn("Accounts did not answer", body)
        self.assertEqual(self.get("/api/me")[0], 403)
        self.assertEqual(self.c.accounts.call_count, 2)

    def test_account_sign_in_to_unlock_checks_again(self):
        self.c.accounts.side_effect = [util.KiwiError("down"), self.answer, self.answer, dict(self.answer, second_factor=True)]
        with mock.patch.object(util, "warn"):
            self.assertEqual(self.by_account(), (303, "/"))
        for expected in ("/second-factor", "/second-factor", "/machines"):
            self.later(6)
            self.assertEqual(self.get("/api/me")[0], 423)
            self.assertEqual(self.by_account("/login/account?unlock=1&back=/machines"), (303, expected))
        self.assertEqual(self.c.accounts.call_args_list, [mock.call("login", "mira")] * 4)
        events = [e["what"] for e in self.c.audit_tail(30) if "second factor" in e["what"]]
        self.assertEqual(events, ["mira added a second factor", "mira logged in without a second factor and has to add one"])

    def test_other_logins_do_not_check_the_account(self):
        c = self.c
        c.store.add("phone", locks.store.keygen(c.store.pq())[1])
        c._roles_put({"mira": ["admins"]})
        c.set_person("phone", "mira")
        c.tell_all = mock.Mock(return_value=[])
        with mock.patch.object(c, "needs_factor", wraps=c.needs_factor) as checked:
            self.assertEqual(self.get("/api/me")[1]["login"]["by"], "password")
            self.assertEqual(self.send("/api/me", who="phone")[1]["login"]["by"], "controller")
            for why in ("store-closed", "recovery-key"):
                mark = c.emergency_logins.begin(why, "?", key_only=why == "recovery-key")
                token = c.emergency_logins.enter(mark, "mira", "?")
                self.assertTrue(self.send("/api/me", cookie="kiwi_session=" + token)[1]["login"]["emergency"])
            checked.assert_not_called()
        self.c.accounts.assert_not_called()

    def test_preview_before_save_and_accounts(self):
        c = self.c
        c.schema = lambda: {"roles": [dict(name="node", title="Node", stack=True, settings=[])],
                            "modules": [dict(name="accounts", title="Accounts", settings=[
                                dict(key="second_factor", type="bool", label="Require 2FA", default=False)])]}
        c.fleet_info = lambda **kw: {"hosts": [dict(name="fig", hostname="fig.example", role="node", phase="applied", modules=["accounts"])]}
        people = [dict(name=[n], memberof=[g + "@id"]) for n, g in [
            ("mira", "admins"), ("jonas", "operators"), ("ava", "viewers"), ("sue", "viewers"),
            ("off", "admins"), ("guest", "games")]]
        people[0]["passkeys"] = ["also"]
        people[2]["passkeys"] = ["laptop"]
        people[4]["account_expire"] = ["1970-01-01T00:00:00Z"]
        report = dict(people=people, required=False, enrolled=[], password_factors=dict(mira=False, jonas=False, off=False, sue=True))
        c.accounts = mock.Mock(side_effect=lambda cmd: {"list": people, "factors": report}.get(cmd, []))
        self.setting(False)
        self.assertIn("Accounts has not reported second factors yet.", self.get("/hosts/fig/settings")[1])
        c.accounts.assert_not_called()
        c.roles_tick()
        c.accounts.assert_called_once_with("factors")
        c.accounts.reset_mock()
        line = "mira and jonas add one at their next login."
        for look in ("shared", "classic"):
            status, body = self.get("/hosts/fig/settings?section=mod:accounts&look=" + look)
            self.assertEqual(status, 200)
            self.assertTrue(line in body, look)
        got = self.get("/api/settings?host=fig")[1]
        field = next(f for g in got["groups"] for f in g["fields"] if f["name"] == "node.accounts.second_factor")
        self.assertEqual(field["preview"], "If you turn this on,\n" + line)
        c.accounts.assert_not_called()
        self.assertNotIn("No second factor", self.get("/accounts")[1])
        self.setting(True)
        report.update(required=True)
        for look in ("shared", "classic"):
            status, body = self.get("/accounts?look=" + look)
            self.assertEqual(status, 200)
            self.assertEqual(body.count("No second factor"), 2, look)
        people = self.get("/api/accounts")[1]["people"]
        self.assertEqual(sorted(p["name"] for p in people if p.get("missing_factor")), ["jonas", "mira"])

        admins = c.admins()
        self.assertEqual([p["name"] for p in admins["all"] if p.get("missing_factor")], ["jonas", "mira"])
        raw = report["people"]
        desktop = locks.gui_method("account_rows", uimod=ui)
        self.assertEqual(desktop(raw, "", admins), admins["all"])
        place = ui.accounts({"available": True, "people": admins["all"]})
        rows = next(g["rows"] for g in place["parts"] if g.get("title") == "Accounts")
        self.assertEqual([r["title"] for r in rows if r["sub"] == "No second factor" and r["dot"] == "warn"], ["jonas", "mira"])
        c.admin_login.note_factor("mira", False)
        self.assertEqual(self.get("/accounts")[1].count("No second factor"), 1)

    def test_long_preview_and_one_person(self):
        names = ["jonas", "mira", "long_name" * 3, "alexander", "ali"]
        self.assertIn("jonas adds one at their next login.", ui.factor_preview(names[:1]))
        preview = ui.factor_preview(names)
        for name in names:
            self.assertIn(name, preview)
        self.assertLessEqual(max(map(len, preview.splitlines())), 50)

    def test_failed_factor_report_still_reads_roles(self):
        c = self.c
        c.accounts = mock.Mock(side_effect=[util.KiwiError("down"), [dict(name=["kim"], memberof=["viewers@id"])]])
        c.roles_tick()
        self.assertEqual(c.account_role("kim"), "viewer")
        self.assertIsNone(c.admin_login.without)

    def test_activity_once_per_login_and_on_completion(self):
        missing = "mira logged in without a second factor and has to add one"
        added = "mira added a second factor"

        def events():
            return [e["what"] for e in self.c.audit_tail(30) if e["user"] == "account:mira" and "second factor" in e["what"]]

        def done():
            return self.send("/second-factor", cookie=self.cookie, form={"csrf": self.c.csrf(self.token)})[0]

        self.by_account()
        self.assertIn("mira", self.c.last_logins())
        self.get("/second-factor")
        self.get("/machines")
        self.assertEqual(done(), 200)
        self.assertEqual(events(), [missing])
        self.by_account(cookie="")
        self.assertEqual(events(), [missing, missing])
        self.answer.update(second_factor=True)
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(lambda _: done(), range(2))), [303, 303])
        self.assertEqual(events(), [added, missing, missing])
        for look in ("shared", "classic"):
            body = self.get("/activity?look=" + look)[1]
            for words in (missing, added):
                self.assertTrue(words in body, (look, words))
        self.by_account(cookie="")
        self.assertEqual(events(), [added, missing, missing])

    def test_lifting_the_rule_does_not_mean_a_factor_was_added(self):
        self.by_account()
        self.setting(False)
        self.answer.update(required=False)
        self.assertEqual(self.get("/api/me")[0], 200)
        self.assertFalse(any("added a second factor" in e["what"] for e in self.c.audit_tail(20)))
