"""Admins (backlog 184, step 1; the owner approved the pictures on 17 Dec 2026): the people who manage the network, each
with their own account (the accounts' group admins) and its second factor, on Controllers; the login with the account
first and the network password for emergencies; the audit log naming people."""
import json
import os
import re
import shlex
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import control as controlmod, play, store, timeline, ui, util  # noqa: E402

PEOPLE = [{"name": ["anna"], "displayname": ["Anna Berg"], "memberof": ["admins@id.papaya.example"]},
          {"name": ["bert"], "displayname": ["Bert"], "memberof": ["admins@id.papaya.example", "computers@id.papaya.example"]},
          {"name": ["carla"], "displayname": ["Carla Weiss"], "memberof": []}]
CLIENT = {"client": "control-page", "secret": "x", "issuer": "https://id.papaya.example/oauth2/openid/control-page"}


class AdminsWordsTest(unittest.TestCase):
    def test_the_audit_log_names_the_person(self):
        self.assertEqual([timeline.person(x) for x in ("account:anna", "admin", "lime", "")], ["anna", "network password", "lime", ""])

    def test_the_group_on_controllers(self):
        a = {"state": "on", "emergency_only": True, "people": [{"name": "anna", "display": "Anna Berg", "last": "17 Dec 14:02"},
                                                               {"name": "bert", "display": "bert"}]}
        g = ui.admins_group(a)
        self.assertEqual([r["title"] for r in g["rows"]], ["anna", "bert", "Network password", "Controller roles"])
        self.assertEqual(g["rows"][0]["sub"], "Anna Berg · last login 17 Dec 14:02")
        self.assertEqual(g["rows"][1]["sub"], "no login yet")
        self.assertEqual(g["rows"][0]["menu"][0]["do"], "account-group:admins:off:anna")
        self.assertEqual(g["rows"][2]["switch"], {"on": True, "do": "password-emergency:off"})
        self.assertEqual(g["buttons"][0]["do"], "add-admin")
        off = ui.admins_group({"state": "off"})
        self.assertEqual((off["rows"][0]["title"], off["rows"][0]["buttons"][0]["do"]), ("Account login", "admins-login:on"))
        self.assertIsNone(off["rows"][-2]["switch"])                # the password's use only once account login is on
        self.assertEqual(ui.admins_group({"state": "none"})["rows"][0]["sub"], "Needs the Accounts app")
        self.assertEqual(ui.admins_group({"state": "locked"})["buttons"], [])
        # do roles count for the controllers: a switch that asks both ways, where a network has accounts or uses them
        roles = lambda **a: next((r for r in ui.admins_group(a)["rows"] if r["title"] == "Controller roles"), None)      # noqa: E731
        self.assertEqual((roles(state="on", roles=True)["switch"]["do"], roles(state="on")["switch"]["do"]),
                         ("controller-roles:off", "controller-roles:on"))
        self.assertEqual([roles(state="on", roles=x)["switch"]["ask"][2] for x in (True, False)], ["Turn off", "Turn on"])
        self.assertEqual((roles(state="none"), roles(state="locked", roles=True)), (None, None))
        self.assertIsNotNone(roles(state="none", roles=True))       # (the accounts app is gone: they can still be turned off)
        place = ui.admins_add_place([{"name": "anna", "display": "Anna Berg", "admin": True},
                                     {"name": "carla", "display": "Carla Weiss", "admin": False}])
        rows = place["parts"][0]["rows"]
        self.assertEqual([(r["title"], r["buttons"][0]["do"]) for r in rows], [("carla", "account-group:admins:on:carla")])


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class AdminsPageTest(WebBase):
    def accounts_on(self):
        self.c.has_accounts = lambda: True
        self.c.accounts_read = lambda *a: PEOPLE
        self.c.admin_client = lambda: None if self.c.locked() else CLIENT          # (it is in the store)
        self.c.admin_back = lambda: "https://control.papaya.example/login/back"

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.ask("/controllers")[1]).group(1)

    def test_controllers_lists_the_admins_with_their_last_login(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.accounts_on()
        self.c.audit("account:anna", "login", address="10.9.2.14")
        a = self.c.admins()
        self.assertEqual((a["state"], [p["name"] for p in a["people"]]), ("on", ["anna", "bert"]))
        self.assertTrue(a["people"][0]["last"])
        self.assertIsNone(a["people"][1]["last"])
        status, body = self.ask("/controllers?look=shared")         # (the tests draw the former templates by default)
        self.assertEqual(status, 200)
        for words in (">Admins<", ">anna<", "last login", ">Network password<", "Daily login"):
            self.assertIn(words, body)
        self.assertLess(body.index(">Admins<"), body.index(">Controllers</h2>"))
        status, body = self.ask("/controllers/admins")
        self.assertIn(">carla<", body)
        self.assertNotIn(">anna<", body)
        status, where = self.ask("/controllers/password-mode", {"emergency_only": "on", "csrf": self.csrf()})
        self.assertEqual((status, where.partition("?answer=")[0]), (303, "/controllers"))
        self.assertTrue(self.c.password_emergency())
        self.assertIn("network password: emergency only", [e.get("what") for e in self.c.audit_tail(5)])
        # without the accounts app: one row that says so; with the store closed: nothing of the people
        self.c.has_accounts = lambda: False
        self.assertEqual(self.c.admins()["state"], "none")
        with mock.patch.object(self.c, "locked", lambda: True):
            self.assertEqual(self.c.admins(), {"state": "locked"})

    def test_accounts_that_are_off_are_a_plain_sentence(self):
        """The accounts app's script names itself and the machine's address: not a sentence for Controllers."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))            # (it opens the store)
        self.accounts_on()
        for error, why in (("core@10.74.2.11: accounts: Kanidm did not give its admin over (is it running?)", "The accounts do not answer."),
                           ("papaya: no space left on device", "papaya: no space left on device")):
            with mock.patch.object(self.c, "accounts_read", side_effect=util.KiwiError(error)):
                got = self.c.admins()
            self.assertEqual((got["state"], got["why"]), ("down", why))

    def test_the_network_password_is_for_emergencies_while_the_accounts_answer(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))            # (it opens the store)
        self.c.set_password_emergency(True)
        self.accounts_on()
        with mock.patch.object(self.c, "accounts_answer", lambda: True):
            # no account is an admin: the password is the only way in, whatever the switch says (the last admin)
            self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
            self.c.role_note("olga", "operators", True)
            self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
            self.c.role_note("anna", "admins", True)
            self.assertTrue(self.c.login(self.PW, "10.0.0.1"))        # (never logged in: anna may not have set a password yet)
            self.c._password_put(lambda kept, been: been.add("anna"))
            self.assertIsNone(self.c.login(self.PW, "10.0.0.1"))
            self.assertIn("log in with your account", self.c.login_why)
        self.assertIn("login refused: network password is for emergencies", [e.get("what") for e in self.c.audit_tail(5)])
        with mock.patch.object(self.c, "accounts_answer", lambda: False):    # the accounts are down: the way in
            self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        self.c.set_password_emergency(False)
        with mock.patch.object(self.c, "accounts_answer", lambda: True):
            self.assertTrue(self.c.login(self.PW, "10.0.0.1"))

    def answers(self, **said):
        """`kiwi-server accounts` on the control node: what each word of it prints."""
        self.c.has_accounts = lambda: True
        self.c.people_soon = lambda: None
        self.c.kiwi = ["sh", "-c", "case $3 in %s *) echo '{}' ;; esac" % " ".join(
            "%s) echo %s ;;" % (k, shlex.quote(json.dumps(v))) for k, v in said.items()), "kiwi-server"]

    def test_a_disabled_account_gets_no_role_by_being_put_into_a_group(self):
        """A directory syncs groups of people who left as well. Its answer alone made that account an admin until the next look at
        the accounts, and the secret store was opened to its controllers."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        for off in (True, False):
            dora = dict({"name": ["dora"], "memberof": ["admins@id.papaya.example"]}, **({"account_expire": ["1970-01-01T00:00:00Z"]} if off else {}))
            for words, said in ((("member", "admins", "dora", "on"), {"member": "on"}), (("group", "admins", "add", "dora"), {"members": ["anna", "dora"]}),
                                (("role", "dora", "admin"), {"groups": ["admins"]})):
                self.c._roles_put({})
                self.answers(**{"list": PEOPLE + [dora], words[0]: said})
                self.c.accounts(*words)
                with self.subTest(words=words, off=off):
                    self.assertEqual(self.c.account_role("dora"), "" if off else "admin")
        self.answers(list=PEOPLE, member={"member": "off"})
        self.c.accounts("member", "admins", "anna", "off")            # (out of it: at once, by the answer itself)
        self.assertEqual(self.c.account_role("anna"), "")

    def test_a_cached_role_does_not_say_that_the_account_may_log_in(self):
        """An operator disabled at the accounts a minute ago, whom a directory puts into admins now."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        vera = {"name": ["vera"], "memberof": ["operators@id.papaya.example"]}
        self.answers(list=PEOPLE + [vera])
        self.c.roles_read()
        self.assertEqual(self.c.account_role("vera"), "operator")
        vera.update(memberof=["admins@id.papaya.example", "operators@id.papaya.example"], account_expire=["1970-01-01T00:00:00Z"])
        self.answers(list=PEOPLE + [vera], group={"members": ["anna", "vera"]})
        self.c.accounts("group", "admins", "add", "vera", user="scim")
        self.assertEqual(self.c.account_role("vera"), "")
        # a role change of three groups that broke off: what the accounts have now counts at once
        del vera["account_expire"]
        self.answers(list=PEOPLE + [vera])
        self.c.roles_read()
        self.assertEqual(self.c.account_role("vera"), "admin")
        vera["memberof"] = ["operators@id.papaya.example"]
        self.answers(list=PEOPLE + [vera])
        self.c.kiwi = ["sh", "-c", "case $3 in list) %s ;; *) echo 'error: viewers did not take it' >&2; exit 1 ;; esac" % (
            "echo " + shlex.quote(json.dumps(PEOPLE + [vera]))), "kiwi-server"]
        with self.assertRaises(controlmod.KiwiError):
            self.c.accounts("role", "vera", "operator")
        self.assertEqual(self.c.account_role("vera"), "operator")
        # the list does not answer: nobody gets a higher role by that, a lower one counts at once
        self.answers(member={"member": "on"}, role={"groups": ["viewers"]})
        self.c.kiwi[2] = self.c.kiwi[2].replace("*) echo '{}'", "*) exit 1")
        self.c.accounts("member", "admins", "vera", "on")
        self.assertEqual(self.c.account_role("vera"), "operator")
        self.c.accounts("role", "vera", "viewer")
        self.assertEqual(self.c.account_role("vera"), "viewer")

    def test_emergency_only_asks_who_is_an_admin_now_and_remembers_who_logged_in(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        self.accounts_on()
        self.c.set_password_emergency(True)
        self.c.role_note("anna", "admins", True)
        self.assertTrue(self.c.login_person("anna", groups=["admins"]))
        os.remove(os.path.join(self.c.dir, "audit.jsonl"))                      # (privacy.audit_days: the old lines go)
        with mock.patch.object(self.c, "accounts_answer", lambda: True):
            self.assertIsNone(self.c.login(self.PW, "10.0.0.1"))
            only_bert = [p for p in PEOPLE if p["name"] != ["anna"]]            # anna left; bert never logged in
            with mock.patch.object(self.c, "accounts_read", lambda *a: only_bert):
                self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        self.c.set_password_emergency(False)
        self.c.set_password_emergency(True)
        self.assertEqual(self.c.accounts_been(), {"anna"})
        self.c.audit("account:anna", "login")
        self.c.persons_over(["anna"])                   # (deleted: the next anna has not logged in, whatever the audit log says)
        self.assertEqual((self.c.accounts_been(), self.c.password_emergency()), (set(), True))

    def test_an_imported_name_brings_no_controllers_with_it(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        over = []
        self.c.persons_over = lambda names, ids=(): over.extend(names)
        self.answers(**{"import": {"people": [{"name": "dora", "link": "https://x"}, {"name": "emil", "error": "made without a link: Reset link makes one"},
                                              {"name": "anna", "exists": True}, {"name": "fritz", "error": "not made"}]}})
        self.c.accounts_import("name\ndora\n")
        self.assertEqual(over, ["dora", "emil"])

    def test_right_after_a_takeover_the_password_is_the_way_in(self):
        """Review of 25 Dec 2026: this control node took over, the password is for emergencies only and the accounts answer.
        The password was refused, and the account login sent the admin back to the control page's name, which still led to
        the one before: nobody got in. The account counts once its way back leads here."""
        from kiwiserver import charge, play
        self.assertTrue(self.c.login(self.PW, "10.0.0.1"))
        self.c.set_password_emergency(True)
        self.accounts_on()
        self.c.role_note("anna", "admins", True)
        self.c._password_put(lambda kept, been: been.add("anna"))
        charge.write(self.c.fleet_dir, charge.ACTING, 7, "quince", before="papaya", free=True)
        self.c.charge.me = "quince"
        there = {"role": charge.SPARE, "number": 7, "name": "quince", "acts": False, "unsent": [], "url": ""}
        asked = []
        ask = lambda urls, at, ca, timeout=8: asked.append(urls) or dict(there)       # noqa: E731
        with mock.patch.object(play, "discover", lambda *a: {}), mock.patch.object(charge, "ask", ask):
            self.assertTrue(self.c.login(self.PW, "10.0.0.1"))           # (the name leads to papaya: it says spare)
            self.assertEqual(asked, [["https://control.papaya.example"]])
            with mock.patch.object(self.c, "locked", lambda: False):
                self.assertNotIn("Log in with account", self.ask("/login")[1])
            there.update(role=charge.ACTING)                            # the masters followed: the name leads here
            self.c._back_heard = None
            self.assertIsNone(self.c.login(self.PW, "10.0.0.1"))
            self.assertIn("log in with your account", self.c.login_why)
            with mock.patch.object(self.c, "locked", lambda: False):
                self.assertIn("Log in with account", self.ask("/login")[1])

    def test_login_distinguishes_an_outage_from_a_refusal(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.cookie = ""
        self.accounts_on()
        url = CLIENT["issuer"] + "/.well-known/openid-configuration"
        for code in (502, 503, 504, 400, 401, 403, None):
            failure = urllib.error.HTTPError(url, code, "", {}, None) if code else urllib.error.URLError("offline")
            with self.subTest(code=code), mock.patch("urllib.request.urlopen", side_effect=failure), mock.patch.object(util, "warn") as log:
                status, page = self.ask("/login/account")
                self.assertEqual(status, 200)
                if code in (400, 401, 403):
                    self.assertIn("the accounts said no (%d) at %s" % (code, url), page)
                else:
                    self.assertIn("The accounts do not answer.", page)
                    self.assertNotIn(url, page)
                    self.assertIn(url, str(log.call_args_list))
                    self.assertIn(str(code or "offline"), str(log.call_args_list))

    def test_token_exchange_keeps_connection_details_in_the_log(self):
        url = "https://id.papaya.example/oauth2/token"
        with mock.patch.object(util, "warn") as log, self.assertRaises(util.KiwiError) as caught:
            play.finish({"token_endpoint": url + "?private"}, "app", "", "code", "verifier", "back", None, None,
                        opener=mock.Mock(side_effect=TimeoutError("timed out")))
        self.assertEqual(str(caught.exception), "The accounts do not answer.")
        self.assertIn(url, str(log.call_args))
        self.assertIn("timed out", str(log.call_args))
        self.assertNotIn("private", str(log.call_args))

    def test_the_login_page_puts_the_account_first(self):
        self.accounts_on()
        self.c.password_emergency = lambda: True
        with mock.patch.object(self.c, "locked", lambda: False):
            body = self.ask("/login")[1]
        self.assertLess(body.index("Log in with account"), body.index("Network password"))
        self.assertIn("<details", body[body.index("Log in with account"):])
        self.assertIn("Emergency only: while the accounts are down", body)
        self.assertLess(body.index("Network password"), body.index("Can't log in?"))
        for page in (body, self.ask("/login/help")[1]):
            self.assertIn('name="password"', page)
        body = self.ask("/login")[1]                                  # the store is closed (as after a restart)
        self.assertIn("Open and log in", body)
        self.assertIn('name="password"', body)

    def test_the_recovery_key_sets_a_new_password_also_after_an_admins_own_login(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.accounts_on()
        self.c.role_note("anna", "admins", True)
        self.assertTrue(self.c.login_person("carla", groups=["viewers"]))
        self.assertIn('name="password"', self.ask("/recover")[1])
        self.c.login_person("anna", groups=["admins"])
        self.assertIn('name="password"', self.ask("/recover")[1])
        self.assertIn('href="/recover"', self.ask("/controllers?look=shared")[1])
        self.c.admin_client = lambda: None
        self.assertIn('name="password"', self.ask("/recover")[1])

    def test_the_question_names_the_admin_and_the_way_left(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.accounts_on()
        self.c.accounts_read = lambda *a: PEOPLE if a == ("list",) else []
        self.c.role_note("anna", "admins", True)
        self.c.store.add("pixel", store.keygen(self.c.store.pq())[1])
        self.c.set_person("pixel", "anna")
        own = "anna can get back in only with their own phone or computer."
        other = "anna can get back in only with another admin."
        two = ui.recovery_warnings({"anna"}, {"pixel": "anna", "lime": "anna"}, False)
        self.assertIn(own, two["remove_device"]["pixel"])
        for look in ("classic", "shared"):
            body = self.ask("/controllers?look=" + look)[1]
            self.assertIn(other, body)
            if look == "shared":
                self.assertIn(own, body)
            self.assertIn(own, self.ask("/accounts?look=" + look)[1])
        a = self.c.admins()
        v = dict(a, available=True, invites=[], waiting=[], people=a["all"])
        bert = next(r for g in ui.accounts(v)["parts"] if g.get("title") == "Accounts" for r in g["rows"] if r["title"] == "bert")
        self.assertIn(own, bert["expand"][0]["switch"]["ask"][1])
        for item in bert["menu"]:
            if item["do"].startswith(("account-role:", "account-disable:", "account-delete:")):
                self.assertIn(own, item["ask"][1])
        key, public = store.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, store.copy_key_from(key))
        self.assertTrue(self.c.try_recovery(key))
        with mock.patch.object(self.c, "barred", return_value=({"pixel"}, set())):
            self.assertIn("anna can get back in only with the recovery key.", self.c.admins()["remove_admin"]["bert"])
        a = self.c.admins()
        self.assertNotIn("only", a["remove_device"]["pixel"])
        self.assertIn("bert can get back in only with the recovery key.", a["remove_admin"]["anna"])
        with self.c.lock:
            new, public = store.keygen(self.c.store.pq())
            self.c.store.take_recovery(public, store.copy_key_from(new))
        self.assertIn("bert has no known way back in.", self.c.admins()["remove_admin"]["anna"])
        self.assertEqual(self.ask("/controllers/remove", {"name": "pixel", "csrf": self.csrf()})[0], 303)

    def test_turn_on_connects_the_control_page_not_forgejo(self):
        """Controllers → Admins, Turn on… (and Accounts' own Control page row) connected Forgejo: the control page's sign-in
        was not in the list (kiwi2, 17 Dec 2026: "damson does not run git")."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        ran = []
        self.c.accounts = lambda *argv, user="admin": ran.append(argv) or {}
        tok = re.search(r'name="csrf" value="([^"]+)"', self.ask("/controllers")[1]).group(1)
        status, body = self.ask("/accounts/connect", {"name": "papaya", "note": "control-page", "csrf": tok})
        self.assertEqual(ran, [("connect", "papaya", "control-page")])

    def test_the_api_gives_kiwi_server_the_admins(self):
        import json
        import urllib.request
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.accounts_on()
        req = urllib.request.Request(self.url + "/api/controllers", headers={"Cookie": self.cookie, "Accept": "application/json"})
        with urllib.request.urlopen(req) as r:
            got = json.loads(r.read().decode())
        self.assertEqual([p["name"] for p in got["admins"]["people"]], ["anna", "bert"])
        self.assertEqual(got["admins"]["state"], "on")


if __name__ == "__main__":
    unittest.main()
