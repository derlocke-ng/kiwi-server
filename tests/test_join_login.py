"""A phone or computer joins the network by its person's login (docs/design/controllers.md, "Joining is logging in")."""
import base64
import json
import os
import re
import unittest
import urllib.parse
from unittest import mock

import test_page_lock as locks
from test_kiwiserver import eventually, have
from kiwiserver import controlsync, joinlogin, store as storemod, util

AGE = have("age") and have("age-keygen")
ID = "Zk3-" * 10


class SaysApi:
    """Answers in turn what a control node said, and keeps what it was asked."""

    def __init__(self, *answers):
        self.u, self.answers, self.asked = urllib.parse.urlsplit("https://control.test"), list(answers), []

    def call(self, method, path, body=None):
        self.asked.append((method, path, body))
        got = self.answers.pop(0)
        return got(body) if callable(got) else got


@unittest.skipUnless(AGE, "age not installed")
class TestClientPart(unittest.TestCase):
    CA = (200, {"ca": "PEM", "store": "abc123", "pq": False})

    def took(self, **more):
        return lambda body: (200, dict({"name": "desk-2", "waits": True, "login": "/join/" + ID,
                                        "fingerprint": storemod.fingerprint(body["key"])}, **more))

    def test_it_asks_without_a_code_and_says_where_to_log_in(self):
        api = SaysApi(self.CA, self.took())
        got = controlsync.join_login(api, "desk")
        self.assertEqual((got["name"], got["id"], got["page"], got["store"]), ("desk-2", ID, "https://control.test/join/" + ID, "abc123"))
        body = api.asked[1][2]
        self.assertEqual({k: body[k] for k in ("name", "client", "login")}, {"name": "desk", "client": "kiwi-server", "login": True})
        self.assertNotIn("code", body)
        self.assertNotIn("session", body)
        self.assertEqual(body["key"], storemod.public_of(got["key"]))           # the secret half stays here
        self.assertNotIn(got["key"], str(api.asked))
        self.assertEqual(controlsync.join_login(SaysApi(self.CA, self.took()), "desk", key=got["key"])["key"], got["key"])

    def test_an_answer_that_is_none(self):
        for answer in ((403, {"error": "refused"}), (200, {"name": "desk"}), (200, []), self.took(login="//elsewhere.test/join/" + ID),
                       self.took(login="https://elsewhere.test/join/" + ID), self.took(fingerprint="AAAA-AAAA-AAAA-AAAA")):
            with self.assertRaises(util.KiwiError):
                controlsync.join_login(SaysApi(self.CA, answer), "desk")
        with self.assertRaisesRegex(util.KiwiError, "Three requests"):
            controlsync.join_login(SaysApi(self.CA, (429, {"error": "Three requests wait already."})), "desk")

    def test_how_the_request_stands(self):
        def state(status, body):
            api = SaysApi((status, body))
            got = controlsync.join_state(api, "desk", ID)
            self.assertEqual(api.asked, [("POST", "/api/controller/hello", {"name": "desk", "join": ID})])
            return got
        self.assertEqual(state(200, {"challenge": "x"})["state"], "in")
        self.assertEqual(state(403, {"error": "waits", "join": {"state": "yes", "until": 9, "by": ["phone", "admin"]}}),
                         {"state": "yes", "until": 9, "by": ["phone", "admin"], "reason": "", "yours": None})
        self.assertEqual(state(403, {"error": "refused", "join": {"state": "refused", "until": 9, "reason": "no-role"}})["reason"], "no-role")
        self.assertEqual(state(404, {"error": "unknown"})["state"], "over")
        self.assertEqual(state(403, {"error": "waits"})["state"], "over")       # another request has the name
        with self.assertRaises(util.KiwiError):
            state(500, {})

    def test_the_computer_explains_the_wait(self):
        from kiwiserver import ui
        got = controlsync.join_state(SaysApi((403, {"join": dict(state="yes", reason="new-factor", by=["phone"])})), "desk", ID)
        window = mock.Mock(fingerprint="ABCD")
        locks.gui_method("heard", uimod=ui)(window, window.asking, got)
        self.assertIn("The second factor is new.", window.say.call_args.args[0])
        self.assertIn("ABCD", window.say.call_args.args[0])

    def test_cancel_and_the_recovery_key(self):
        api = SaysApi((200, {}), (404, {}), (200, {}), (400, {"error": "wrong"}))
        self.assertEqual([controlsync.join_cancel(api, ID), controlsync.join_cancel(api, ID)], [True, True])
        self.assertEqual([controlsync.join_recovery(api, ID, "K"), controlsync.join_recovery(api, ID, "K")], [True, False])
        self.assertEqual([p for _m, p, _b in api.asked], ["/api/join/%s/%s" % (ID, w) for w in ("cancel", "cancel", "recovery", "recovery")])

    def test_a_shared_computer_gets_a_login_and_joins_nothing(self):
        api = SaysApi(self.CA, self.took())
        got = controlsync.join_login(api, "desk", session=True)
        self.assertIs(api.asked[1][2]["session"], True)
        token = "account:mira|1|2|ab12|0|0|0|" + "f" * 64
        blob = base64.b64encode(storemod.encrypt_to(storemod.public_of(got["key"]), token.encode())).decode()
        said = (200, {"challenge": blob, "session": True})
        self.assertEqual(controlsync.join_state(SaysApi(said), "desk", ID, got["key"])["token"], token)
        for key in (None, storemod.keygen(False)[0]):                           # not this request's key
            with self.assertRaises(util.KiwiError):
                controlsync.join_state(SaysApi(said), "desk", ID, key)
        for odd in ("abcDEF_-", token + "; path=/", token + "\n", token.replace("mira", "m ra")):
            blob = base64.b64encode(storemod.encrypt_to(storemod.public_of(got["key"]), odd.encode())).decode()
            with self.assertRaises(util.KiwiError, msg=odd):
                controlsync.join_state(SaysApi((200, {"challenge": blob, "session": True})), "desk", ID, got["key"])
        self.assertNotIn("token", controlsync.join_state(SaysApi((200, {"challenge": blob})), "desk", ID, got["key"]))


PHONE, OTHER = "10.9.1.5", "10.9.1.6"


class Joins(locks.LockBase):
    """The control page over HTTP with a real store, asked from the addresses of devices. The accounts answer as Kanidm does."""

    def init(self):
        with mock.patch.object(storemod, "makes_pq", return_value=False):
            return super().init()

    def setUp(self):
        self.enterContext(mock.patch.object(util, "proxies", lambda: {"127.0.0.1"}))
        super().setUp()
        self.c.tell_all = mock.Mock(return_value=[])
        self.factor, self.credential = False, "one"
        self.keys = {}

    def network(self, mode="accounts", people=("mira", "omar"), device=True):
        """Accounts for `people`, all admins; mira's laptop is in."""
        self.accounts()
        c = self.c
        c.has_accounts = c.accounts_answer = lambda: True
        c._disk_encrypted = lambda: False
        c.accounts = self.asked_accounts
        self.recovery, public = storemod.keygen(c.store.pq())
        with c.lock:
            c.store.take_recovery(public, storemod.copy_key_from(self.recovery))
        c._roles_put({n: ["admins"] for n in people})
        if device:
            self.keys["laptop"], public = storemod.keygen(c.store.pq())
            c.store.add("laptop", public)
            c.set_person("laptop", "mira")
        self.assertTrue(c.login_person("mira", groups=["admins"]))
        self.assertTrue(c.try_recovery(self.recovery))
        if mode == "accounts":
            with mock.patch.object(storemod, "makes_pq", return_value=False):
                c.switch_to_accounts()
        self.cookie = ""

    def sealed(self):
        """The network's file encrypted beside the store and the open one in RAM, as a control node has it: a computer that joins fetches it."""
        c = self.c
        util.write_bytes(c.fleet_path + ".age", storemod.encrypt_bytes(c.store.recipients, util.read_bytes(c.fleet_path)), 0o600)
        c.lock_store()
        os.remove(c.fleet_path)
        self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertTrue(os.path.islink(c.fleet_path))

    def asked_accounts(self, *argv, user="admin"):
        if argv[0] != "login" or self.factor is None:
            raise util.KiwiError("the machines did not answer in time")
        return {"name": argv[1], "required": self.factor, "second_factor": self.factor, "credential": self.credential}

    def optional_factor(self, age=86400, credential=""):
        answer = dict(name="mira", required=False, second_factor=False, credential=credential, strong=True, factors="a" * 64)
        self.c.accounts = mock.Mock(return_value=answer)
        path = os.path.join(self.c.dir, "factors.json")
        util.write_text(path, json.dumps({"mira": dict(sum=answer["factors"], since=self.c.clock() - age)}), 0o600)
        return answer

    # ---- a device ----
    def begin(self, name="pixel", at=PHONE, key=None, **more):
        """POST /api/join: (status, answer). Its secret key is kept under the name it asked with."""
        secret, public = (key, storemod.public_of(key)) if key else storemod.keygen(self.c.store.pq())
        self.keys[name] = secret
        return self.send("/api/join", body=dict({"name": name, "key": public, "client": "kiwi-app", "login": True}, **more), **{"X-Real-IP": at})[:2]

    def ident(self, **more):
        status, got = self.begin(**more)
        self.assertEqual(status, 200, got)
        self.assertEqual(got["fingerprint"], storemod.fingerprint(storemod.public_of(self.keys[more.get("name", "pixel")])))
        return re.fullmatch(r"/join/([A-Za-z0-9_-]{43})", got["login"]).group(1)

    def hello(self, ident=None, name="pixel", at=PHONE):
        return self.send("/api/controller/hello", body=dict({"name": name}, **({"join": ident} if ident else {})), **{"X-Real-IP": at})[:2]

    def state(self, ident, **more):
        status, got = self.hello(ident, **more)
        self.assertEqual(status, 403, got)
        return got["join"]

    def comes_in(self, name="pixel", ident=None):
        """Its key opens the challenge, and what is in there is taken as a controller's token: its role."""
        status, got = self.hello(ident, name)
        self.assertEqual(status, 200, got)
        token = storemod._decrypt_blob(self.keys[name], base64.b64decode(got["challenge"])).decode()
        self.assertEqual(self.c.controller(token), name)
        return self.c.role_of(name, controller=True)

    # ---- its page ----
    def logs_in(self, ident, person="mira", at=PHONE, groups=("admins@x",), back=None):
        """To the accounts and back: the page that comes then."""
        self.at.update(person=person, groups=list(groups))
        ip = {"X-Real-IP": at}
        status, body, headers = self.send("/join/" + ident, cookie="", **ip)
        self.assertEqual(status, 303, body)
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["location"]).query))
        self.assertEqual(q["prompt"], "login")
        status, body, headers = self.send("/login/back?code=c&state=" + q["state"], cookie=headers["set-cookie"].split(";")[0], **{"X-Real-IP": back or at})
        self.assertNotIn("kiwi_session=", str(headers))         # (the phone's browser is not logged in to the control page)
        return body

    def adds(self, ident, body=None, at=PHONE, **more):
        body = body if body is not None else self.logs_in(ident, at=at, **more)
        proof = re.search(r'name="proof" value="([^"]+)"', body)
        self.assertTrue(proof, "no Add on the page: " + " ".join(re.sub(r"<(script|style).*?</\1>|<[^>]+>", " ", body, flags=re.S).split())[-200:])
        return self.send("/join/%s/add" % ident, form={"proof": proof.group(1)}, **{"X-Real-IP": at})[1]

    def page(self, ident, at=PHONE):
        return self.send("/join/" + ident, cookie="", **{"X-Real-IP": at})[:2]

    def waits(self, name="pixel", **more):
        ident = self.ident(name=name, **{k: v for k, v in more.items() if k == "at"})
        self.adds(ident, **more)
        self.assertEqual(self.state(ident, name=name)["state"], "yes")
        return ident

    # ---- who answers ----
    def account(self, person):
        """The cookie of this person's own login."""
        return "kiwi_session=" + self.c.login_person(person, groups=["admins"])

    def listed(self, who=None, cookie=None):
        status, got = self.send("/api/controllers/waiting", who=who, cookie=cookie)[:2]
        self.assertEqual(status, 200, got)
        return got

    def says(self, path, body, who=None, cookie=None):
        more = {"X-Kiwi-Csrf": self.c.csrf(cookie.partition("=")[2])} if cookie else {}
        return self.send("/api/controllers/" + path, body=body, who=who, cookie=cookie, **more)[:2]

    def allows(self, name="pixel", **who):
        return self.says("waiting/" + name, {"allow": True, "fingerprint": storemod.fingerprint(storemod.public_of(self.keys[name]))}, **who)

    def log(self, n=12):
        return [e["what"] for e in self.c.audit_tail(n, ssh=False)]


@unittest.skipUnless(AGE, "age not installed")
class TestJoins(Joins):
    def setUp(self):
        super().setUp()
        self.network()

    def test_roles_share_one_hourly_factor_report(self):
        c = self.c
        path = os.path.join(c.dir, "factors.json")
        people = [dict(name=[n], memberof=[g + "@id"]) for n, g in
                  (("mira", "admins"), ("omar", "operators"), ("kim", "viewers"), ("guest", "games"))]
        sums = {n: k * 64 for n, k in zip(("mira", "omar", "kim"), "abc")}
        report = dict(people=people, required=False, enrolled=[], sums=sums)
        c.accounts = mock.Mock(side_effect=lambda cmd, *sums: {"factors": report, "list": people}[cmd])
        c.accounts_wait = lambda: ""
        c.roles_tick()
        c.accounts.assert_called_once_with("factors", "sums")
        first = json.loads(util.read_text(path))
        self.assertEqual(first, {n: dict(sum=s, since=c.clock()) for n, s in sums.items()})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        sums["mira"] = "d" * 64
        people[1]["memberof"] = []
        self.later(59)
        c.roles_tick(now=True)
        self.assertEqual(json.loads(util.read_text(path)), first)
        self.assertEqual(c.accounts.call_args_list.count(mock.call("factors", "sums")), 1)
        self.later(1)
        c.roles_tick(now=True)
        second = json.loads(util.read_text(path))
        self.assertEqual(second, dict(mira=dict(sum=sums["mira"], since=c.clock()), kim=first["kim"]))
        self.later(60)
        c.accounts.side_effect = [util.KiwiError("down"), people]
        c.roles_tick(now=True)
        self.assertEqual(json.loads(util.read_text(path)), second)
        c.accounts.side_effect = None
        c.accounts.return_value = report
        self.later(60)
        report["sums"] = {"kim": "not a sum"}
        c.roles_tick(now=True)
        self.assertEqual(json.loads(util.read_text(path)), second)
        report["sums"] = dict(sums, mira="")
        self.later(60)
        c.roles_tick(now=True)
        self.assertEqual(json.loads(util.read_text(path)), second)
        report["sums"] = sums
        self.later(60)
        second["mira"]["since"] = c.clock() + 1
        util.write_text(path, json.dumps(second))
        c.roles_tick(now=True)
        self.assertEqual(json.loads(util.read_text(path))["mira"]["since"], c.clock())

    def test_factor_history_only_for_live_internal_accounts_without_the_rule(self):
        c = self.c
        c.accounts = mock.Mock(return_value=[dict(name=["mira"], memberof=["admins@id"])])
        c.accounts_wait = lambda: ""
        for owner, method, value in ((c, "has_accounts", False), (c, "admin_client", None), (c, "accounts_answer", False),
                                     (c, "accounts_wait", "fig"), (c.charge, "holds", "spare"),
                                     (c, "page_settings", (None, 0, ("fig", True), None))):
            self.later(60)
            with self.subTest(method=method), mock.patch.object(owner, method, return_value=value):
                c.roles_tick(now=True)
                c.accounts.assert_called_once_with("list")
                c.accounts.reset_mock()
        self.assertFalse(os.path.exists(os.path.join(c.dir, "factors.json")))

    def test_a_login_that_never_came_back_goes_on_from_the_login_page(self):
        """After a wrong password Kanidm 1.12.4 forgets where the login came from: the right one then ends at its list of apps, whose entry
        for the control page leads here (tried 29 December 2026)."""
        self.factor = True
        ident, ip = self.ident(), {"X-Real-IP": PHONE}
        begun = self.send("/join/" + ident, cookie="", **ip)[2]["set-cookie"].split(";")[0]
        go_on = 'href="/join/%s"' % ident
        body = self.send("/login", cookie=begun, **ip)[1]
        self.assertIn("The login for <b>pixel</b> did not finish.", body)
        self.assertIn(go_on, body)
        self.assertIn('href="/login/account"', body)                            # the page's own login stays
        for cookie, at in (("", PHONE), (begun, OTHER), (begun[:-1] + ("0" if begun[-1] != "0" else "1"), PHONE)):
            self.assertNotIn("did not finish", self.send("/login", cookie=cookie, **{"X-Real-IP": at})[1])
        # a browser that is logged in to the control page: from the accounts' list, not when its person comes by itself
        both = "%s; kiwi_session=%s" % (begun, self.c.login_person("mira", groups=["admins"]))
        status, _body, headers = self.send("/", cookie=both, **{"X-Real-IP": PHONE, "Sec-Fetch-Site": "cross-site"})
        self.assertEqual((status, headers["location"]), (303, "/login"))
        self.assertEqual(self.send("/", cookie=both, **{"X-Real-IP": PHONE, "Sec-Fetch-Site": "none"})[0], 200)
        self.adds(ident)
        self.assertNotIn("did not finish", self.send("/login", cookie=begun, **ip)[1])

    def test_with_a_second_factor_the_login_lets_it_in(self):
        self.factor = True
        ident = self.ident()
        self.assertEqual({k: v for k, v in self.state(ident).items() if k != "until"}, {"state": "login"})
        self.assertAlmostEqual(self.state(ident)["until"], self.now[0] + 900, delta=2)
        body = self.logs_in(ident)
        self.assertIn("Add this phone?", body)
        self.assertIn("pixel", body)
        self.assertIn("Logged in as mira.", body)
        self.assertEqual(self.state(ident)["state"], "login")                   # nothing before Add
        self.assertNotIn("pixel", dict(self.c.controllers()))
        added = self.adds(ident, body)
        self.assertIn("<h1>Added</h1>", added)
        self.assertNotIn('class="card"', added)          # (Kiwi closes its web view itself: nothing to say, and no empty card)
        self.assertNotIn("Go back to", added)                                   # (Kiwi closes its own window; a browser stays open)
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual(self.c.controller_persons()["pixel"], "mira")
        self.assertIn("pixel", self.c._open_devices())                          # an admin's: it opens the store
        self.assertIn("joined as controller by a login", self.log())
        self.assertIn("New device, by a login: pixel", [x["text"] for x in self.c.odd("laptop")])
        self.assertNotIn("New device, by a login: pixel", [x["text"] for x in self.c.odd("pixel")])     # (it knows)

    def test_passkey_or_password_with_code_after_one_whole_day(self):
        self.optional_factor(age=86399.9)
        ident = self.waits()
        self.assertIn("The second factor is new.", self.page(ident)[1])
        self.assertEqual(self.state(ident)["reason"], "new-factor")
        self.now[0] += 0.1
        self.adds(self.ident(name="tab"))
        self.assertEqual(self.comes_in("tab"), "admin")
        self.optional_factor(credential="one")
        self.adds(self.ident(name="pad"))
        self.assertEqual(self.comes_in("pad"), "admin")

    def test_only_a_complete_strong_login_with_the_same_sum_counts(self):
        answer = self.optional_factor()
        joins = self.c.join_logins
        self.assertTrue(joins.factor("mira")[0])
        for bad in [dict(answer, **change) for change in (
                dict(strong=False), dict(strong="true"), dict(name="omar"), dict(factors="b" * 64),
                dict(factors=""), dict(required=True), dict(credential=None), dict(second_factor=None))] + [
                {k: v for k, v in answer.items() if k != missing} for missing in answer]:
            with self.subTest(bad=bad):
                self.c.accounts.return_value = bad
                self.assertFalse(joins.factor("mira")[0])
        self.c.accounts.return_value = dict(name="mira", second_factor=True, credential="one")
        self.assertFalse(joins.factor("mira")[0])
        self.c.accounts.return_value = answer
        path = os.path.join(self.c.dir, "factors.json")
        os.remove(path)
        self.assertFalse(joins.factor("mira")[0])
        for broken in ("{", "[]", '{"mira": null}', *[json.dumps(dict(mira=dict(sum=answer["factors"], since=t)))
                                                     for t in (self.c.clock() + 1, None, "1", True, -1, float("nan"))]):
            util.write_text(path, broken)
            self.assertFalse(joins.factor("mira")[0])
        self.c.accounts.return_value = dict(answer, required=True, second_factor=True)
        self.assertTrue(joins.factor("mira")[0])

    def test_a_change_seen_between_ticks_also_starts_the_day_again(self):
        answer, ticks = self.optional_factor(), [5.0]
        self.c.join_logins.ticks = lambda: ticks[0]
        answer.update(factors="b" * 64)
        ident = self.waits()
        self.assertEqual(self.state(ident).get("reason"), "new-factor")
        answer.update(factors="a" * 64)
        self.waits(name="tab")
        self.later(1440)
        ticks[0] += 86399
        self.waits(name="desk")                 # (the clock says a day, and was set forward)
        ticks[0] += 1
        self.adds(self.ident(name="pad"))
        self.assertEqual(self.comes_in("pad"), "admin")

    def test_the_optional_factor_is_checked_again_at_add(self):
        for name, change in (("desk", dict(credential="two")), ("pad", dict(factors="b" * 64)), ("tab", None)):
            answer = self.optional_factor(credential="one")
            ident = self.ident(name=name)
            body = self.logs_in(ident)
            self.assertTrue(self.c.join_logins.at(ident, PHONE).factor)
            if change:
                answer.update(change)
            else:
                self.c.accounts.side_effect = util.KiwiError("down")
            self.adds(ident, body)
            state = self.state(ident, name=name)
            self.assertEqual(state["state"], "yes")
            self.assertEqual(state.get("reason"), "new-factor" if name == "pad" else None)
            self.assertNotIn(name, dict(self.c.controllers()))
        self.assertEqual(self.log().count("asks to manage the network, by a login"), 3)

    def test_an_old_factor_does_not_override_a_lost_role_or_block(self):
        self.optional_factor()
        ident = self.ident()
        body = self.logs_in(ident)
        self.c.role_note("mira")
        self.adds(ident, body)
        self.assertEqual(self.state(ident)["reason"], "no-role")
        ident = self.ident(name="tab")
        body = self.logs_in(ident)
        with mock.patch.object(self.c, "barred", return_value=(set(), {"mira"})):
            self.adds(ident, body)
        self.assertEqual(self.state(ident, name="tab")["reason"], "account-blocked")

    def test_without_one_it_waits_for_a_yes(self):
        ident = self.waits()
        got = self.hello(ident)[1]
        self.assertEqual(got["error"], "waits")
        self.assertEqual(got["fingerprint"], storemod.fingerprint(storemod.public_of(self.keys["pixel"])))
        self.assertEqual(got["join"]["by"], ["laptop", "admin", "recovery"])
        self.assertNotIn("reason", got["join"])
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertIsNone(self.c.challenge("pixel"))
        status, body = self.page(ident)
        self.assertEqual(status, 200)
        self.assertIn("Allow it on laptop.", body)
        self.assertNotIn("omar", body)                                          # nobody is told who the admins are
        self.assertNotIn('name="password"', body)
        watch = {"Authorization": "Bearer " + self.c.watch_token("laptop")}      # Kiwi, closed on her other phone, tells it
        self.assertEqual([j["name"] for j in self.send("/api/watch", **watch)[1]["joining"]], ["pixel"])
        self.assertEqual(self.allows("pixel", who="laptop"), (200, {"name": "pixel", "allowed": True}))
        self.assertEqual(self.comes_in(ident=ident), "admin")

    def test_a_policy_that_cannot_be_read_waits(self):
        self.factor = None
        self.waits()
        self.c.accounts = lambda *a, **k: {"second_factor": "true"}             # nor is anything else a yes
        self.waits("tab")
        self.c.accounts = lambda *a, **k: []
        self.waits("pad")

    def test_nobody_without_a_role(self):
        self.factor = True
        ident = self.ident()
        self.assertIn("mira has no role in this network", self.logs_in(ident, groups=["games@x"]))
        got = self.hello(ident)[1]
        self.assertEqual((got["error"], got["join"]["state"], got["join"]["reason"]), ("refused", "refused", "no-role"))
        self.assertEqual(self.hello()[1], {"error": "refused"})
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertEqual(self.listed(who="laptop")["waiting"], [])

    def test_a_role_that_ends_before_the_yes(self):
        ident = self.waits(person="omar")
        self.c._roles_put({"mira": ["admins"]})
        self.assertEqual(self.allows("pixel", who="laptop")[0], 400)
        self.assertEqual(self.state(ident)["reason"], "no-role")
        self.assertNotIn("pixel", dict(self.c.controllers()))

    def test_an_operators_phone_opens_nothing(self):
        self.factor = True
        ident = self.ident()
        self.adds(ident, person="jonas", groups=["operators@x"])
        self.assertEqual(self.comes_in(ident=ident), "operator")
        self.assertNotIn("pixel", dict(self.c.store.ways()))
        self.assertNotIn("pixel", self.c._open_devices())

    def test_somebody_who_leaves_is_blocked(self):
        ident = self.ident()
        with mock.patch.object(self.c, "barred", lambda: (frozenset(), frozenset({"mira"}))):
            self.logs_in(ident)
        self.assertEqual(self.state(ident)["reason"], "account-blocked")

    def test_a_wrong_or_missing_id_tells_nothing(self):
        ident = self.waits()
        fp = storemod.fingerprint(storemod.public_of(self.keys["pixel"]))
        for wrong in (None, "x", ident[:-1] + ("A" if ident[-1] != "A" else "B"), 7, {"a": 1}):
            self.assertEqual(self.hello(wrong), (403, {"error": "waits", "fingerprint": fp}), wrong)
        self.assertEqual(self.hello(ident, name="tab"), (404, {"error": "unknown"}))        # the right one, another name
        nobody = self.page("A" * 43)
        self.assertEqual(nobody[0], 404)
        self.assertEqual(self.page(ident, at=OTHER), nobody)                    # another address: as with no such request
        for word in ("mira", "laptop", "pixel", ident):
            self.assertNotIn(word, nobody[1])
        for path in ("cancel", "recovery"):
            self.assertEqual(self.send("/api/join/%s/%s" % ("A" * 43, path), body={"recovery": self.recovery})[:2], (404, {"error": "unknown"}))

    def test_the_login_is_from_the_same_address(self):
        self.factor = True
        ident = self.ident()
        self.assertIn("Request over", self.logs_in(ident, back=OTHER))
        self.assertEqual(self.state(ident)["state"], "login")
        body = self.logs_in(ident)
        self.assertIn("Request over", self.adds(ident, body, at=OTHER))
        self.assertEqual(self.state(ident)["state"], "login")
        self.assertIn("<h1>Added</h1>", self.adds(ident, body))

    def test_add_takes_its_own_proof_once(self):
        ident = self.ident()
        first = self.logs_in(ident)
        self.logs_in(ident, person="omar")                                      # another account, in the same place
        self.adds(ident, first)
        self.assertEqual(self.state(ident)["state"], "login")                   # mira's form is not omar's
        for proof in ("", "x"):
            self.send("/join/%s/add" % ident, form={"proof": proof}, **{"X-Real-IP": PHONE})
        self.assertEqual(self.state(ident)["state"], "login")

    def test_fifteen_minutes(self):
        ident, waits = self.ident(), self.waits("tab")
        self.later(15.1)
        self.assertEqual(self.state(ident)["state"], "over")
        self.assertEqual(self.state(waits, name="tab")["state"], "over")
        self.assertEqual(self.hello(), (404, {"error": "unknown"}))
        self.assertEqual(self.says("waiting/tab", {"allow": True}, who="laptop")[0], 404)
        self.assertIn("Request over", self.page(ident)[1])
        self.assertEqual(self.log().count("join request not answered"), 1)      # the one that nobody logged in to is not said
        self.later(15.1)
        self.assertEqual(self.hello(ident), (404, {"error": "unknown"}))

    def test_three_of_an_address(self):
        first = self.ident()
        self.ident(name="tab")
        third = self.ident(name="pad")
        status, got = self.begin(name="more")
        self.assertEqual((status, got["error"]), (429, joinlogin.FULL))
        self.ident(name="more", at=OTHER)
        self.assertEqual(self.send("/api/join/%s/cancel" % third, body={})[:2], (200, {}))
        self.assertEqual(self.hello(third, name="pad"), (404, {"error": "unknown"}))
        again = self.ident(key=self.keys["pixel"], name="pixel")                # the same key: its old request ends
        self.assertEqual(self.hello(first)[1].get("join"), None)
        self.assertEqual(self.state(again)["state"], "login")
        self.ident(name="more")
        self.assertEqual(self.begin(name="much")[0], 429)
        self.later(15.1)
        self.ident(name="much")

    def test_names_and_keys(self):
        self.assertEqual(self.begin(name="Bad Name")[0], 403)
        self.assertEqual(self.send("/api/join", body={"name": "pixel", "key": "age1nope", "login": True})[0], 403)
        self.assertEqual(self.begin(name="laptop", key=self.keys["laptop"])[0], 403)        # that key is in
        self.assertEqual(self.begin(name="laptop")[1]["name"], "laptop-2")
        self.assertEqual(self.begin(name="pixel")[1]["name"], "pixel")
        self.assertEqual(self.begin(name="pixel", at=OTHER)[1]["name"], "pixel-2")
        code = self.c.new_invite("https://control.test", "admin", {"as": "pixel"}).split("#join=", 1)[1]
        self.assertEqual(self.c.join(code, "", storemod.keygen(self.c.store.pq())[1], OTHER, "kiwi-app"), "pixel-3")
        pq = storemod.keygen(False)[1] if self.c.store.pq() else "age1pq1" + "q" * 1952       # (an older age makes no hybrid one)
        self.assertIn("error", self.send("/api/join", body={"name": "tab", "key": pq, "login": True})[1])
        self.assertEqual(self.send("/api/join", body={"name": "tab", "key": storemod.keygen(self.c.store.pq())[1]})[0], 403)     # no code, no login

    def test_nothing_is_said_before_the_login(self):
        self.ident()
        self.assertEqual(self.listed(who="laptop")["waiting"], [])
        self.assertFalse([w for w in self.log() if "asks" in w])

    def test_who_sees_it_and_who_says_yes(self):
        ident = self.waits()
        self.c._roles_put({"mira": ["admins"], "omar": ["admins"], "jonas": ["operators"]})
        row, = self.listed(who="laptop")["waiting"]
        self.assertEqual({k: row[k] for k in ("name", "person", "from", "kind", "can")},
                         {"name": "pixel", "person": "mira", "from": PHONE, "kind": "phone", "can": ["allow", "refuse"]})
        self.assertEqual(row["fingerprint"], storemod.fingerprint(storemod.public_of(self.keys["pixel"])))
        mira, omar, jonas = (self.account(n) if n != "jonas" else "kiwi_session=" + self.c.login_person(n, groups=["operators"]) for n in ("mira", "omar", "jonas"))
        self.assertEqual(self.listed(cookie=mira)["waiting"][0]["can"], ["refuse"])         # the same password is no second yes
        self.assertEqual(self.listed(cookie=omar)["waiting"][0]["can"], ["allow", "refuse"])
        self.assertEqual(self.listed(cookie=jonas)["waiting"], [])
        self.assertEqual(self.send("/api/controllers/waiting")[0], 401)
        self.assertEqual(self.says("waiting/pixel", {"allow": True}, cookie=mira)[0], 403)
        self.assertEqual(self.says("waiting/pixel", {"allow": True}, cookie=jonas)[0], 404)
        self.assertEqual(self.state(ident)["state"], "yes")
        self.assertEqual(self.says("waiting/pixel", {"allow": True}, cookie=omar),
                         (400, {"error": "Compare the fingerprint first: %s." % row["fingerprint"], "reason": "fingerprint-missing"}))
        self.assertEqual(self.says("waiting/pixel", {"allow": True, "fingerprint": "AAAA"}, cookie=omar)[0], 400)
        self.assertEqual(self.says("waiting/pixel", {"allow": True, "fingerprint": row["fingerprint"]}, cookie=omar)[0], 200)
        self.assertEqual(self.comes_in(), "admin")

    def test_on_the_page(self):
        """The list with its buttons on Controllers and on the Overview, and what they post."""
        self.enterContext(mock.patch.dict("os.environ", KIWI_UI="shared"))

        def presses(cookie, what, name, fingerprint="", back="/controllers", csrf=None):
            form = {"name": name, "fingerprint": fingerprint, "back": back, "csrf": self.c.csrf(cookie.partition("=")[2]) if csrf is None else csrf}
            status, _, headers = self.send("/join-request/" + what, form=form, cookie=cookie)
            self.assertEqual(status, 303)
            return self.send(headers["location"], cookie=cookie)[1] if headers["location"] != "/login" else "/login"
        self.waits()
        mira, omar, fp = self.account("mira"), self.account("omar"), storemod.fingerprint(storemod.public_of(self.keys["pixel"]))
        page = self.send("/controllers", cookie=omar)[1]
        for words in ("Waiting devices", "mira · phone · from " + PHONE, fp, 'action="/join-request/allow"', 'action="/join-request/refuse"'):
            self.assertIn(words, page)
        for screen in (page, self.send("/", cookie=omar)[1]):
            self.assertIn("Waiting devices", screen)
            allow = screen.split('action="/join-request/allow"', 1)[1].split("</form>", 1)[0]
            self.assertIn('name="fingerprint" value="%s"' % fp, allow)
        hers = self.send("/", cookie=mira)[1]
        self.assertNotIn('action="/join-request/allow"', hers)
        self.assertIn('action="/join-request/refuse"', hers)
        self.assertEqual(presses(omar, "allow", "pixel", fp, csrf="x"), "/login")
        self.assertIn("Allow it on a device of yours, or ask an admin.", presses(mira, "allow", "pixel", fp))
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertIn("pixel is in.", presses(omar, "allow", "pixel", fp))
        self.assertEqual(self.comes_in(), "admin")
        self.assertIn("New devices", self.send("/", cookie=mira)[1])
        self.assertNotIn("New devices", self.send("/", cookie=omar)[1])         # (it is hers: his is on Controllers)
        self.assertIn("Not theirs", self.send("/controllers", cookie=omar)[1])
        # (her own logins end with it, this one too: the login page says what comes next)
        status, body, _headers = self.send("/join-request/not-me", form={"name": "pixel", "back": "/", "csrf": self.c.csrf(mira.partition("=")[2])}, cookie=mira)
        self.assertEqual(status, 200)
        self.assertIn("pixel is out. Change the password now, then rotate the keys.", body)
        self.assertIsNone(self.c.session(mira.partition("=")[2]))
        self.assertIn("Joins stopped", self.send("/controllers", cookie=omar)[1])
        self.assertIn("Logins of mira can add devices again.", presses(omar, "again", "mira"))
        self.assertIn("Nothing was done.", presses(omar, "else", "mira"))

    def test_an_operators_own_phone_lets_the_next_one_in(self):
        self.factor = True
        self.adds(self.ident(), person="jonas", groups=["operators@x"])
        self.comes_in()
        self.factor = False
        self.waits("tab", person="jonas", groups=["operators@x"])
        self.waits("other", person="omar", at=OTHER)
        self.assertEqual([w["name"] for w in self.listed(who="pixel")["waiting"]], ["tab"])     # not somebody else's
        self.assertEqual(self.says("waiting/other", {"allow": True}, who="pixel")[0], 404)
        self.assertEqual(self.allows("tab", who="pixel")[0], 200)
        self.assertEqual(self.comes_in("tab"), "operator")

    def test_a_shared_computer_is_nobodys_own_device(self):
        self.keys["desk"], public = storemod.keygen(self.c.store.pq())
        with self.c.lock:
            self.c._let_in("desk", public)
        self.c.set_person("desk", self.c.SHARED)
        self.waits()
        self.assertNotIn("desk", self.c.join_logins.by(self.c.join_logins.asked("pixel")))
        status, got = self.send("/api/controllers/waiting/pixel", body={"allow": True}, who="desk", **{"X-Kiwi-Person": "mira"})[:2]
        self.assertEqual(status, 404, got)
        # with "Admin here" too: whoever sits there names the account that asks. Another admin's name is another admin's yes
        self.c.set_admin_here("desk", True, user="omar")
        fp = storemod.fingerprint(storemod.public_of(self.keys["pixel"]))
        for says, answer in (("mira", 404), ("", 404), ("omar", 200)):
            self.assertEqual(self.send("/api/controllers/waiting/pixel", body={"allow": True, "fingerprint": fp}, who="desk", **{"X-Kiwi-Person": says})[0], answer, says)

    def test_a_yes_from_another_page_is_none(self):
        """The page's login comes along with a request of another app at another port of this name: its mark is asked for."""
        self.waits()
        omar = self.account("omar")
        for path, body in (("waiting/pixel", {"allow": True}), ("joined/laptop", {"mine": False}), ("stopped/mira", {"allow": True})):
            for origin in ({"Origin": "null"}, {}):
                self.assertEqual(self.send("/api/controllers/" + path, body=body, cookie=omar, **origin)[:2],
                                 (403, {"error": "from this page only"}), (path, origin))
        self.assertEqual(self.allows("pixel", cookie=omar)[0], 200)

    def test_a_no(self):
        ident = self.waits()
        self.assertEqual(self.says("waiting/pixel", {"allow": False}, who="laptop"), (200, {"name": "pixel", "allowed": False}))
        got = self.hello(ident)[1]
        self.assertEqual((got["error"], got["join"]["reason"]), ("refused", "not-allowed"))
        self.assertIn("Somebody refused this device.", self.page(ident)[1])
        self.assertEqual(self.says("waiting/pixel", {"allow": True}, who="laptop")[0], 404)
        self.assertEqual(self.begin()[1]["name"], "pixel")

    def test_the_recovery_key_is_a_yes(self):
        ident = self.waits()
        path = "/api/join/%s/recovery" % ident
        status, got = self.send(path, body={"recovery": storemod.keygen(False)[0]}, **{"X-Real-IP": PHONE})[:2]
        self.assertEqual(status, 400)
        self.assertEqual(self.state(ident)["state"], "yes")
        self.assertEqual(self.send(path, body={"recovery": self.recovery}, **{"X-Real-IP": PHONE})[:2], (200, {"good": True}))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        one, = self.c.emergency_logins.rows()                                   # one emergency login, with its name
        self.assertEqual((one["name"], one["why"], one["address"]), ("mira", "recovery-key", PHONE))
        self.assertTrue(eventually(lambda: self.c.tell_all.called))
        self.assertNotIn(self.recovery, str(self.c.audit_tail(50)))

    def test_five_wrong_recovery_keys(self):
        ident = self.waits()
        for _ in range(5):
            self.assertIs(self.c.join_logins.recovery(ident, "AGE-SECRET-KEY-1NO", PHONE), False)
        self.assertIs(self.c.join_logins.recovery(ident, self.recovery, PHONE), False)
        self.later(10.1)
        self.assertIs(self.c.join_logins.recovery(ident, self.recovery, PHONE), True)

    def test_a_closed_store(self):
        ident = self.ident()
        self.c.lock_store("mira")
        self.assertEqual(self.state(ident)["state"], "closed")
        status, body = self.page(ident)
        self.assertEqual((status, "Secret store closed" in body), (200, True))
        self.assertNotIn('name="password"', body)
        other = self.ident(name="tab")                                          # asked while it is closed
        self.assertEqual(self.state(other, name="tab")["state"], "closed")
        self.assertEqual(self.send("/api/join/%s/recovery" % ident, body={"recovery": self.recovery}, **{"X-Real-IP": PHONE})[0], 200)
        self.assertFalse(self.c.locked())
        self.assertEqual(self.state(ident)["state"], "login")                   # the key says yes, the login says who
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertEqual([r["name"] for r in self.c.emergency_logins.rows()], [""])
        self.adds(ident)
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual([r["name"] for r in self.c.emergency_logins.rows()], ["mira"])
        self.assertIn("Add this phone?", self.logs_in(other))

    def test_nothing_is_let_in_while_it_is_closed(self):
        ident = self.waits()
        self.c.lock_store("mira")
        self.assertEqual(self.state(ident)["state"], "closed")
        status, got = self.says("waiting/pixel", {"allow": True}, who="laptop")
        self.assertEqual((status, "the secret store is closed" in got["error"]), (400, True), got)
        for allow in (True, False):                                             # also where the route let it through
            with self.assertRaisesRegex(util.KiwiError, "the secret store is closed"):
                self.c.join_logins.answer("pixel", allow, "laptop", True, "mira")
        self.assertTrue(self.c.locked())
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertEqual(self.send("/join/%s/password" % ident, form={"password": self.PW}, **{"X-Real-IP": PHONE})[0], 404)

    def test_an_add_that_was_not_saved_can_be_pressed_again(self):
        self.factor = True
        ident = self.ident()
        with mock.patch.object(self.c, "_let_in", side_effect=OSError("disk full")):
            body = self.adds(ident)
        self.assertIn("disk full", body)
        self.assertEqual(self.state(ident)["state"], "login")
        self.assertIn("<h1>Added</h1>", self.adds(ident, body))
        self.assertEqual(self.comes_in(ident=ident), "admin")


@unittest.skipUnless(AGE, "age not installed")
class TestNotMe(Joins):
    def setUp(self):
        super().setUp()
        self.network()
        self.factor = True
        self.adds(self.ident())
        self.comes_in()

    def out(self, **who):
        status, got = self.says("joined/pixel", {"mine": False}, **who)
        self.assertEqual(status, 200, got)
        self.assertTrue(eventually(lambda: "pixel" not in dict(self.c.controllers()) and self.c.tell_all.called))

    def test_it_goes_out_and_no_other_comes_in(self):
        mira = self.account("mira")
        row, = self.listed(cookie=mira)["joined"]
        self.assertEqual({k: row[k] for k in ("name", "person", "from", "mine")}, {"name": "pixel", "person": "mira", "from": PHONE, "mine": True})
        asked = self.ident(name="tab")
        body = self.logs_in(asked)
        self.out(cookie=mira)
        self.assertEqual(self.hello(), (404, {"error": "unknown"}))
        self.assertNotIn("pixel", self.c._open_devices())
        self.assertIn("put out pixel: its person did not add it", self.log())
        self.assertEqual(self.c.join_logins.out, frozenset())
        self.adds(asked, body)                                                  # the one that was already logged in
        self.assertEqual(self.state(asked, name="tab")["reason"], "account-blocked")
        later = self.ident(name="pad")
        self.assertIn("Devices of mira are stopped since Not me. Change the password first.", self.logs_in(later))
        self.assertEqual(self.state(later, name="pad")["reason"], "account-blocked")
        self.assertTrue(self.c.login_person("mira", groups=["admins"]))         # their own login goes on
        ident = self.ident(name="omars", at=OTHER)
        self.adds(ident, person="omar", at=OTHER)
        self.assertEqual(self.comes_in("omars"), "admin")

    def test_until_the_password_changed(self):
        self.out(who="laptop")
        self.credential = ""                                                    # the accounts do not say which it is
        ident = self.ident()
        self.logs_in(ident)
        self.assertEqual(self.state(ident)["reason"], "account-blocked")
        self.credential = "two"
        self.adds(self.ident(name="tab"))
        self.assertEqual(self.comes_in("tab"), "admin")
        self.assertEqual(self.c.join_logins.kept()["stopped"], {})

    def test_or_another_admin_allows_it(self):
        self.out(who="laptop")
        self.assertEqual(self.listed(who="laptop")["stopped"][0]["can"], [])
        self.assertEqual(self.says("stopped/mira", {"allow": True}, who="laptop")[0], 403)      # not the account itself
        omar = self.account("omar")
        self.assertEqual(self.listed(cookie=omar)["stopped"][0]["can"], ["again"])
        self.assertEqual(self.says("stopped/mira", {"allow": True}, cookie=omar)[0], 200)
        self.adds(self.ident())
        self.assertEqual(self.comes_in(), "admin")

    def test_nobody_allows_it_for_themself_at_a_shared_computer(self):
        self.out(who="laptop")
        self.keys["desk"], public = storemod.keygen(self.c.store.pq())
        with self.c.lock:
            self.c._let_in("desk", public)
        self.c.set_person("desk", self.c.SHARED)
        self.c.set_admin_here("desk", True, user="omar")
        for says, answer in (("mira", 403), ("omar", 200)):
            self.assertEqual(self.send("/api/controllers/stopped/mira", body={"allow": True}, who="desk", **{"X-Kiwi-Person": says})[0], answer, says)

    def test_the_recovery_key_lets_the_only_admin_in(self):
        self.out(who="laptop")
        ident = self.ident()
        self.assertEqual(self.send("/api/join/%s/recovery" % ident, body={"recovery": self.recovery}, **{"X-Real-IP": PHONE})[0], 200)
        self.adds(ident)
        self.assertEqual(self.comes_in(), "admin")

    def test_it_is_refused_at_once_and_its_key_goes_later(self):
        with mock.patch.object(self.c, "remove", side_effect=util.KiwiError("a job runs")):
            self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
            self.assertTrue(eventually(lambda: self.c.tell_all.called))
        self.assertIn("pixel", dict(self.c.controllers()))
        self.assertEqual(self.hello(), (404, {"error": "unknown"}))
        self.assertEqual(self.listed(who="laptop")["joined"], [])
        again = joinlogin.JoinLogins(self.c)                                    # after a restart
        self.assertEqual(again.out, frozenset({"pixel"}))
        self.c.join_logins.tick()
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.assertEqual(self.c.join_logins.out, frozenset())

    def test_only_what_is_theirs_for_seven_days(self):
        jonas = "kiwi_session=" + self.c.login_person("jonas", groups=["operators"])
        self.assertEqual(self.listed(cookie=jonas), {"waiting": [], "joined": [], "stopped": []})
        self.assertEqual(self.says("joined/pixel", {"mine": False}, cookie=jonas)[0], 403)
        self.assertEqual(self.says("joined/laptop", {"mine": False}, cookie=self.account("mira"))[0], 403)   # it did not join by a login
        self.assertEqual(self.listed(who="pixel")["joined"], [])                # not itself
        self.later(7 * 24 * 60 + 1)
        self.assertEqual(self.c.join_logins.joined("laptop", True, "mira", True), [])


@unittest.skipUnless(AGE, "age not installed")
class TestOwnDevice(Joins):
    """A person who is no admin takes out a device of their own that joined by a login (the app session, 29 Dec 2026)."""
    OPS, MODE = {"person": "jonas", "groups": ["operators@x"]}, "accounts"

    def setUp(self):
        super().setUp()
        self.network(self.MODE)
        self.factor = True

    def joined(self, name, comes=None, **who):
        ident = self.ident(name=name)
        self.adds(ident, **(who or self.OPS))
        return self.comes_in(comes or name, ident)

    def takes_out(self, name, who, **headers):
        return self.send("/api/controllers/" + name, method="DELETE", who=who, **headers)[:2]

    def refused(self, name, who, **headers):
        before = dict(self.c.controllers())
        self.assertEqual(self.takes_out(name, who, **headers), (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(dict(self.c.controllers()), before)

    def test_the_old_phone_right_after_the_login_on_the_new_one(self):
        self.assertEqual(self.joined("pixel-9"), "operator")
        old = self.keys["pixel-9"]
        ident = self.ident(name="pixel-9")
        self.adds(ident, **self.OPS)
        status, got = self.hello(ident, "pixel-9-2")
        self.assertEqual((status, got["join"]["yours"]["name"]), (200, "pixel-9"), got)
        self.c.watch_token("pixel-9")
        status, got = self.takes_out("pixel-9", "pixel-9-2")
        self.assertEqual((status, got["removed"]), (200, "pixel-9"), got)
        self.assertEqual([r["name"] for r in got["controllers"]], ["pixel-9-2"])            # an admin's list is an admin's
        self.assertNotIn("pixel-9", dict(self.c.controllers()))
        self.assertNotIn("pixel-9", self.c.controller_persons())
        self.assertNotIn("pixel-9", self.c._watch_load())
        self.assertIn(self.hello(name="pixel-9")[0], (403, 404))                            # its key is nobody's
        self.assertNotIn(storemod.public_of(old), dict(self.c.controllers()).values())
        line = next(e for e in self.c.audit_tail(12, ssh=False) if e["what"].startswith("removed controller pixel-9"))
        self.assertEqual((line["user"], line["person"]), ("pixel-9-2", "jonas"))
        self.assertEqual(self.c.role_of("pixel-9-2", controller=True), "operator")

    def test_the_list_of_ones_own(self):
        for name in ("pixel", "tab"):
            self.joined(name)
        self.joined("omars", person="omar")
        self.c._let_in("desk", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("desk", "jonas")                                                  # (not by a login: an admin's to remove)
        self.c._note_controller_login("tab", dict(self.c.controllers())["tab"], self.now[0], [])
        status, got = self.send("/api/controllers", who="pixel")[:2]
        self.assertEqual((status, sorted(got)), (200, ["controllers", "own"]), got)
        self.assertEqual([(r["name"], r["me"], r["removable"]) for r in got["controllers"]], [("pixel", True, False), ("tab", False, True)])
        self.assertEqual(got["controllers"][1]["at"], self.now[0])
        self.assertEqual([r["name"] for r in self.send("/api/controllers", who="desk")[1]["controllers"]], ["desk", "pixel", "tab"])
        got = self.send("/api/controllers", who="laptop")[1]                                # an admin's, as before
        self.assertLess({"desk", "omars", "laptop", "pixel", "tab"}, {r["name"] for r in got["controllers"]})
        self.assertNotIn("own", got)
        self.assertIn("rotation", got)
        # a shared computer, an account's login of the page and a role that is gone: nothing
        self.c.set_person("tab", self.c.SHARED)
        self.assertEqual(self.send("/api/controllers", who="tab", **{"X-Kiwi-Person": "jonas"})[0], 403)
        self.assertEqual(self.send("/api/controllers", cookie="kiwi_session=" + self.c.login_person("jonas", groups=["operators"]))[0], 403)
        self.c._roles_put({"mira": ["admins"], "omar": ["admins"], "jonas": []})
        self.assertEqual(self.send("/api/controllers", who="pixel")[0], 403)

    def told(self, who, of):
        return [x["text"] for x in self.c.odd(who) if x["text"].startswith(of + " was removed")]

    def test_the_persons_other_devices_hear_of_it(self):
        for name in ("old", "pixel", "tab"):
            self.joined(name)
        self.joined("omars", person="omar")
        self.assertEqual(self.takes_out("old", "pixel")[0], 200)
        said = ["old was removed from this network by jonas, on pixel."]
        self.assertEqual({n: self.told(n, "old") for n in ("tab", "pixel", "omars", "laptop")}, {"tab": said, "pixel": [], "omars": [], "laptop": []})
        got = self.send("/api/watch", **{"Authorization": "Bearer " + self.c.watch_token("tab")})[1]
        self.assertIn(said[0], [x["text"] for x in got["odd"]])
        # the last other one goes too, and another joins: nobody of then is left, so the admins hear of both
        self.assertEqual(self.takes_out("tab", "pixel")[0], 200)
        self.joined("new")
        for name in ("old", "tab"):
            self.assertEqual({n: len(self.told(n, name)) for n in ("pixel", "new", "omars", "laptop")}, {"pixel": 0, "new": 0, "omars": 1, "laptop": 1}, name)

    def test_whoever_removes_it(self):
        self.joined("pixel")
        self.joined("tab")
        self.joined("omars", person="omar")
        self.assertEqual(self.takes_out("pixel", "laptop")[0], 200)
        self.assertEqual(self.told("tab", "pixel"), ["pixel was removed from this network by mira, on laptop."])
        self.c.remove("tab", "account:mira")
        self.assertEqual({n: self.told(n, "tab") for n in ("omars", "laptop")}, dict.fromkeys(("omars", "laptop"), ["tab was removed from this network by mira."]))
        self.c._let_in("desk", storemod.keygen(self.c.store.pq())[1])                       # nobody's: the admins
        self.c.remove("desk", "control")
        self.assertEqual(self.told("omars", "desk"), ["desk was removed from this network."])

    def test_with_the_store_closed(self):
        """One that asked for a credential reset is refused at once, and its key goes when the store opens: told once."""
        self.joined("tab", person="omar")
        self.joined("omars", person="omar")
        self.c.cred_reset().wait.last = {"name": "omars", "by": ""}
        self.c.lock_store()
        self.assertEqual(self.takes_out("omars", "laptop")[0], 200)
        said = ["omars was removed from this network by mira, on laptop."]
        self.assertEqual((self.told("tab", "omars"), self.told("laptop", "omars")), (said, []))
        self.assertTrue(self.c.open_with_recovery(self.recovery) if self.MODE == "accounts" else self.c.login(self.PW))
        self.c.cred_reset()._out.acquire()
        self.c.cred_reset()._take_out()
        self.assertNotIn("omars", dict(self.c.controllers()))
        self.assertEqual(self.told("tab", "omars"), said)

    def test_nobody_elses_and_never_its_own(self):
        self.joined("pixel")
        self.joined("omars", person="omar")
        self.joined("tab", person="nora", groups=["operators@x"])
        for name in ("omars", "tab", "laptop", "control", "recovery", "no-such"):
            self.refused(name, "pixel")
        self.assertEqual(self.takes_out("pixel", "pixel")[0], 409)
        self.assertIn("pixel", dict(self.c.controllers()))
        self.assertEqual(self.takes_out("pixel", "laptop")[0], 200)                         # an admin's any, as before

    def test_one_that_did_not_join_by_a_login(self):
        self.joined("pixel")
        self.c._let_in("desk", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("desk", "jonas")
        self.refused("desk", "pixel")
        self.assertEqual(self.takes_out("pixel", "desk")[0], 200)                           # (the one that asks need not have)

    def test_whose_it_is_now_counts(self):
        self.joined("pixel")
        self.joined("tab")
        self.c.set_person("tab", "nora")
        self.refused("tab", "pixel")
        self.c.set_person("tab", self.c.NOBODY)
        self.refused("tab", "pixel")

    def test_a_role_that_was_taken_away(self):
        self.joined("pixel")
        self.joined("tab")
        self.c._roles_put({"mira": ["admins"], "omar": ["admins"], "jonas": []})
        self.refused("tab", "pixel")

    def test_it_ends_between_the_question_and_the_removal(self):
        """Another device has the name, or the role is gone, by the time the lock is free."""
        self.joined("pixel")
        self.joined("tab")
        real = self.c.cred_reset().remove

        def later(name, by, **more):
            self.c.set_person("tab", "nora")
            return real(name, by, **more)
        with mock.patch.object(self.c.cred_reset(), "remove", later):
            status, got = self.takes_out("tab", "pixel")
        self.assertEqual((status, got["error"]), (400, "tab is not yours any more."))
        self.assertIn("tab", dict(self.c.controllers()))

    def test_at_a_shared_computer(self):
        """Who sits there says so with each request: that owns nothing, there and elsewhere."""
        self.joined("pixel")
        self.joined("desk")
        self.c.set_person("desk", self.c.SHARED)
        self.refused("pixel", "desk", **{"X-Kiwi-Person": "jonas"})
        self.refused("desk", "pixel")
        self.c.set_admin_here("desk", True, user="omar")
        self.refused("pixel", "desk", **{"X-Kiwi-Person": "jonas"})
        self.assertEqual(self.takes_out("pixel", "desk", **{"X-Kiwi-Person": "omar"})[0], 200)      # (an admin there, with Admin here)

    def test_a_closed_store(self):
        self.joined("pixel")
        self.joined("tab")
        self.c.lock_store()
        status, got = self.takes_out("tab", "pixel")
        self.assertNotEqual(status, 200, got)
        self.assertIn("tab", dict(self.c.controllers()))


class TestOwnDeviceWithOnePassword(TestOwnDevice):
    MODE = "password"

    def test_with_controller_roles_off(self):
        """A device that joined by a login has its person's role then too; one that did not is an admin's, as before."""
        self.joined("pixel")
        self.joined("tab")
        self.joined("omars", person="omar")
        self.c.set_roles(False)
        self.refused("omars", "pixel")
        self.assertEqual(self.takes_out("tab", "pixel")[0], 200)


class TestSession(Joins):
    """A shared computer: a login of its person, and no device."""

    def setUp(self):
        super().setUp()
        self.network()

    def asks(self, name="office-pc", **more):
        return self.ident(name=name, session=True, client="kiwi-server", **more)

    def test_a_login_and_no_controller(self):
        before = (dict(self.c.controllers()), util.read_bytes(self.c.store.recipients))
        device = self.ident(name="office-pc", at=OTHER)                         # a device of this name, somewhere else
        ident = self.asks()
        self.assertEqual(self.hello(ident, name="office-pc")[1]["fingerprint"], storemod.fingerprint(storemod.public_of(self.keys["office-pc"])))
        self.assertEqual(self.send("/api/join/%s/cancel" % device, body={})[0], 200)
        kept, got = self.keys["office-pc"], self.begin(name="office-pc", at=OTHER)[1]
        self.assertEqual(got["name"], "office-pc")                              # (a login holds no name)
        self.assertEqual(self.send("/api%s/cancel" % got["login"], body={})[0], 200)
        self.keys["office-pc"] = kept
        self.assertAlmostEqual(self.state(ident, name="office-pc")["until"], self.now[0] + 300, delta=2)
        body = self.logs_in(ident)
        self.assertIn("Log in on this computer?", body)
        self.assertIn("office-pc", body)
        self.assertIn("At %s." % PHONE, body)
        self.assertIn("Go back to Kiwi Server.", self.adds(ident, body))
        self.assertEqual(self.hello(ident, name="office-pc", at=OTHER), (404, {"error": "unknown"}))       # another address gets nothing
        self.assertEqual(self.hello(None, name="office-pc"), (404, {"error": "unknown"}))
        status, got = self.hello(ident, name="office-pc")
        self.assertEqual((status, got["session"]), (200, True))
        self.assertEqual(self.hello(ident, name="office-pc"), (404, {"error": "unknown"}))                  # once
        token = storemod._decrypt_blob(self.keys["office-pc"], base64.b64decode(got["challenge"])).decode()
        self.assertTrue(controlsync.SESSION_TOKEN.fullmatch(token))
        self.assertEqual(self.c.session(token), "account:mira")
        self.assertEqual((dict(self.c.controllers()), util.read_bytes(self.c.store.recipients)), before)
        self.assertEqual(self.listed(who="laptop"), {"waiting": [], "joined": [], "stopped": []})
        self.assertIn("login on office-pc", self.log())
        self.assertIn("mira", self.c.last_logins())
        # it is a login of the page, and no controller's token
        self.assertIsNone(self.c.controller(token))
        self.assertIsNone(self.c.challenge("office-pc"))
        cookie = "kiwi_session=" + token
        for how in ({"Authorization": "Bearer " + token}, {"cookie": cookie}):              # the network's data and a push are for a controller
            self.assertEqual(self.send("/api/fleet", **how)[0], 401)
            self.assertIn(self.send("/api/fleet", body=b"x", method="PUT", **how)[0], (401, 403))
        self.assertEqual(self.send("/api/me", cookie=cookie)[1]["login"], {"by": "account", "name": "mira", "emergency": False})
        self.assertEqual(self.send("/logout", form={"csrf": self.c.csrf(token)}, cookie=cookie)[0], 303)
        self.assertIsNone(self.c.session(token))

    def test_five_minutes_and_a_login_nobody_fetched_ends(self):
        ident = self.asks()
        self.adds(ident)
        token = self.c.join_logins._asks[ident].token
        self.assertEqual(self.c.session(token), "account:mira")
        self.later(4.9)
        self.c.login_person("omar", groups=["admins"])
        self.later(0.2)
        self.assertEqual(self.state(ident, name="office-pc")["state"], "over")
        self.assertIn(self.c._parts(token)[3], self.c._logged_out)

    def test_a_role_that_ended_meanwhile(self):
        ident = self.asks()
        self.adds(ident, person="omar")
        self.c.role_note("omar")
        self.assertEqual(self.state(ident, name="office-pc")["reason"], "no-role")
        # the accounts say it: a login nobody used yet ends with it, and so does any other
        ident = self.asks()
        self.adds(ident)
        token, other = self.c.join_logins._asks[ident].token, self.c.login_person("mira", groups=["admins"])
        self.c._live.clear()
        self.c.accounts_read = lambda *_a, **_k: [{"name": ["omar"], "uuid": ["1"], "memberof": ["admins@x"]}]
        self.assertTrue(self.c.roles_read())
        self.assertEqual([self.c.session(t) for t in (token, other)], [None, None])
        self.assertEqual(self.state(ident, name="office-pc")["reason"], "no-role")

    def test_no_role_closed_store_and_no_recovery_key(self):
        ident = self.asks()
        self.logs_in(ident, groups=["games@x"])
        self.assertEqual(self.state(ident, name="office-pc")["reason"], "no-role")
        ident = self.asks()
        self.c.lock_store("mira")
        self.assertEqual(self.state(ident, name="office-pc")["state"], "closed")
        self.assertEqual(self.send("/api/join/%s/recovery" % ident, body={"recovery": self.recovery})[0], 404)
        self.assertTrue(self.c.locked())

    def test_a_join_is_never_a_session(self):
        self.factor = True
        ident = self.ident()
        self.adds(ident)
        status, got = self.hello(ident)
        self.assertNotIn("session", got)
        token = storemod._decrypt_blob(self.keys["pixel"], base64.b64decode(got["challenge"])).decode()
        self.assertIsNone(self.c.session(token))
        self.assertFalse(controlsync.SESSION_TOKEN.fullmatch(token))


@unittest.skipUnless(AGE, "age not installed")
class TestOnePassword(Joins):
    def allow(self, ident, password=None):
        return self.send("/join/%s/password" % ident, form={"password": password or self.PW}, **{"X-Real-IP": PHONE})[1]

    def test_without_accounts_the_network_password_is_the_login(self):
        ident = self.ident()
        status, body = self.page(ident)
        self.assertIn("Add this phone?", body)
        self.assertIn('name="password"', body)
        self.assertNotIn("account", body.split("</style>")[-1].lower())
        self.assertIn("Wrong password", self.allow(ident, "not this one at all"))
        self.assertEqual(self.state(ident)["state"], "login")
        self.assertIn("<h1>Added</h1>", self.allow(ident))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertIn("pixel", dict(self.c.store.ways()))

    def test_without_accounts_a_closed_store_opens_with_it(self):
        ident = self.ident()
        self.c.lock_store()
        self.assertEqual(self.state(ident)["state"], "closed")
        self.assertIn('name="password"', self.page(ident)[1])
        self.assertIn("<h1>Added</h1>", self.allow(ident))
        self.assertEqual(self.comes_in(ident=ident), "admin")

    def test_an_invite_joins_as_before(self):
        code = self.c.new_invite("https://control.test", "admin", {"as": "tab"}).split("#join=", 1)[1]
        key = storemod.keygen(self.c.store.pq())[1]
        self.assertEqual(self.send("/api/join", body={"code": code, "name": "", "key": key, "client": "kiwi-app"})[:2], (200, {"name": "tab"}))

    def test_the_only_admin_joins_with_a_known_passkey(self):
        self.network("password", people=("mira",), device=False)
        c = self.c
        c.accounts_wait = lambda: ""
        person = dict(name=["mira"], memberof=["admins@id"], passkeys=["phone"])
        report = dict(people=[person], required=False, enrolled=[], sums={"mira": "a" * 64})
        login = dict(name="mira", required=False, second_factor=False, credential="", strong=True, factors=report["sums"]["mira"])
        c.accounts = mock.Mock(side_effect=[report, login, login])
        c.join_logins.ticks = c.clock           # (a whole day goes by, and no clock is set)
        c.roles_tick()
        self.later(1440)
        self.adds(self.ident())
        self.assertEqual(self.comes_in(), "admin")
        self.assertEqual(c.accounts.call_args_list, [mock.call("factors", "sums"), mock.call("login", "mira"), mock.call("login", "mira")])

    def test_with_accounts_only_for_an_admin_nobody_else_can_let_in(self):
        self.network("password", people=("mira",), device=False)
        with mock.patch.object(self.c, "role_of", lambda who, controller=False, **k: "" if controller else "admin"):
            ident = self.waits()
            self.assertIn('name="password"', self.page(ident)[1])
            self.assertIn("<h1>Added</h1>", self.allow(ident))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual([(r["name"], r["why"]) for r in self.c.emergency_logins.rows()], [("mira", "new-device")])

    def test_with_accounts_not_while_somebody_else_can(self):
        self.network("password")
        ident = self.waits()
        self.assertNotIn('name="password"', self.page(ident)[1])
        self.assertIn("Log in with your account.", self.allow(ident))
        self.assertEqual(self.state(ident)["state"], "yes")

    def test_the_role_counts_with_controller_roles_off(self):
        self.network("password")
        self.c.set_roles(False)
        self.factor = True
        with mock.patch.object(self.c.store, "add", wraps=self.c.store.add) as add:     # its key opens the store at no moment
            self.adds(self.ident(), person="jonas", groups=["operators@x"])
            self.assertEqual(self.comes_in(), "operator")
        add.assert_not_called()
        self.assertEqual(self.c.role_of("laptop", controller=True), "admin")    # (the others as before)
        self.assertNotIn("pixel", dict(self.c.store.ways()))
        self.c.keys_follow()
        self.assertNotIn("pixel", dict(self.c.store.ways()))
        self.c.set_person("pixel", "")
        self.assertEqual(self.c.role_of("pixel", controller=True), "")          # nobody's is no admin's
        self.adds(self.ident(name="tab"))
        self.assertEqual(self.comes_in("tab"), "admin")
        self.assertIn("tab", dict(self.c.store.ways()))


class Marked(Joins):
    def marked(self, name="pixel", **more):
        ident = self.ident(name=name, **more)
        self.assertEqual(self.send("/api/join/%s/elsewhere" % ident, body={})[:2], (200, {"state": "elsewhere"}))
        return ident

    def operator(self, name="jonas"):
        return "kiwi_session=" + self.c.login_person(name, groups=["operators"])


@unittest.skipUnless(AGE, "age not installed")
class TestElsewhere(Marked):
    """Log in on another device: the request stands under Controllers there, for whoever may let controllers in."""
    def setUp(self):
        super().setUp()
        self.network()

    def test_nobody_else_sees_one_that_was_not_marked(self):
        ident = self.ident()
        for who in ({"who": "laptop"}, {"cookie": self.account("mira")}, {"cookie": self.account("omar")}):
            self.assertEqual(self.listed(**who)["waiting"], [], who)
            self.assertEqual(self.allows(**who)[0], 404, who)
        self.logs_in(ident)                                                     # nor one whose person has not pressed Add yet
        self.assertEqual(self.listed(who="laptop")["waiting"], [])
        self.assertNotIn("pixel", dict(self.c.controllers()))

    def test_it_stands_under_controllers_alone(self):
        self.enterContext(mock.patch.dict("os.environ", KIWI_UI="shared"))
        ident, omar = self.marked(), self.account("omar")
        got = self.hello(ident)[1]
        self.assertEqual((got["error"], got["join"]["state"], sorted(got["join"])), ("waits", "elsewhere", ["state", "until"]))
        row, = self.listed(cookie=omar)["waiting"]
        self.assertEqual({k: row[k] for k in ("name", "person", "from", "kind", "can", "elsewhere", "fingerprint")},
                         {"name": "pixel", "person": "", "from": PHONE, "kind": "phone", "can": ["allow", "refuse"], "elsewhere": True,
                          "fingerprint": got["fingerprint"]})
        self.assertIn("pixel", self.send("/controllers", cookie=omar)[1])
        self.assertNotIn("pixel", self.send("/", cookie=omar)[1])
        watch = {"Authorization": "Bearer " + self.c.watch_token("laptop")}      # nobody's phone rings for it
        self.assertEqual(self.send("/api/watch", **watch)[1]["joining"], [])
        self.c.tell_all.assert_not_called()

    def test_nobody_without_the_right_sees_it(self):
        c = self.c
        for name, person in (("jonas-pc", "jonas"), ("office", c.SHARED), ("old", c.NOBODY)):
            self.keys[name], public = storemod.keygen(c.store.pq())
            c.store.add(name, public)
            c.set_person(name, person)
        self.marked()
        emergency = "kiwi_session=" + c.emergency_logins.enter(c.emergency_logins.begin("recovery-key", OTHER, key_only=True), "mira", OTHER)
        asked = [{"cookie": self.operator()}, {"who": "jonas-pc"}, {"who": "old"}, {"cookie": emergency}]
        for who in asked:
            self.assertEqual(self.listed(**who)["waiting"], [], who)
            self.assertEqual(self.allows(**who)[0], 404, who)
        said = {"X-Kiwi-Person": "mira"}                                         # a shared computer's person is what somebody typed there
        self.assertEqual(self.send("/api/controllers/waiting", who="office", **said)[1]["waiting"], [])
        self.assertEqual(self.send("/api/controllers/waiting/pixel", body={"allow": True}, who="office", **said)[0], 404)
        self.assertEqual(self.send("/api/controllers/waiting")[0], 401)
        self.assertNotIn("pixel", dict(c.controllers()))

    def test_the_right_here_and_the_accounts_role_both_count(self):
        self.marked()
        waiting = self.c.join_logins.waiting
        self.assertEqual([w["name"] for w in waiting("laptop", True, "mira")], ["pixel"])
        self.assertEqual(waiting("laptop", True, ""), [])                       # whose it is has to be known
        with mock.patch.object(self.c, "role_of", return_value="operator"):     # who asks may less here than their account
            self.assertEqual(waiting("laptop", True, "mira"), [])
        with mock.patch.object(self.c, "account_role", return_value="operator"):
            self.assertEqual(waiting("laptop", True, "mira"), [])

    def test_it_becomes_a_device_of_who_allows_it(self):
        ident = self.marked()
        self.c._roles_put({"mira": ["admins"], "omar": ["admins"]})
        self.keys["omars"], public = storemod.keygen(self.c.store.pq())
        self.c.store.add("omars", public)
        self.c.set_person("omars", "omar")
        self.assertEqual(self.allows(who="omars"), (200, {"name": "pixel", "allowed": True}))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual(self.c.controller_persons()["pixel"], "omar")
        self.assertIn("New device, by a login: pixel", [x["text"] for x in self.c.odd("laptop")])       # told as any new one
        self.assertEqual([(r["name"], r["person"]) for r in self.listed(who="omars")["joined"]], [("pixel", "omar")])
        self.c._roles_put({"mira": ["admins"], "omar": ["operators"]})           # never more than that person has
        self.assertEqual(self.c.role_of("pixel", controller=True), "operator")

    def test_on_the_page_a_second_factor_is_enough(self):
        self.factor = True
        ident = self.marked()
        self.assertEqual(self.allows(cookie=self.account("mira")), (200, {"name": "pixel", "allowed": True}))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual(self.c.controller_persons()["pixel"], "mira")

    def test_optional_factor_on_another_device(self):
        mira = self.account("mira")
        ident = self.marked()
        answer = self.optional_factor(credential="one")
        self.c.accounts.side_effect = [answer, dict(answer, credential="two")]
        self.assertEqual(self.allows(cookie=mira), (200, {"name": "pixel", "allowed": False}))
        self.assertEqual(self.state(ident)["state"], "yes")
        self.optional_factor()
        self.marked(name="tab")
        self.assertEqual(self.allows("tab", cookie=mira), (200, {"name": "tab", "allowed": True}))
        self.assertEqual(self.comes_in("tab"), "admin")

    def test_on_the_page_a_password_alone_waits_for_a_yes(self):
        """Whoever has one stolen password adds no device with it, on this way neither."""
        for factor, name in ((False, "pixel"), (None, "tab")):                   # (None: the accounts do not say it)
            self.factor = factor
            ident, mira = self.marked(name=name), self.account("mira")
            self.assertEqual(self.allows(name, cookie=mira), (200, {"name": name, "allowed": False}))
            self.assertNotIn(name, dict(self.c.controllers()))
            said = self.state(ident, name=name)
            self.assertEqual((said["state"], said["by"][0], said["by"][-2:]), ("yes", "laptop", ["admin", "recovery"]))
            self.assertEqual(self.allows(name, cookie=mira)[0], 403)             # not twice with the same password
            row, = self.listed(who="laptop")["waiting"]
            self.assertEqual((row["person"], row.get("elsewhere")), ("mira", None))
            self.assertEqual(self.allows(name, cookie=self.account("omar"))[1], {"name": name, "allowed": True})
            self.assertEqual(self.comes_in(name, ident), "admin")
            self.assertEqual(self.c.controller_persons()[name], "mira")

    def test_the_page_says_what_comes_next(self):
        self.enterContext(mock.patch.dict("os.environ", KIWI_UI="shared"))
        self.marked()
        mira = self.account("mira")
        shown = self.send("/controllers", cookie=mira)[1]
        self.assertIn("It becomes your device, with your role.", shown)
        fp = storemod.fingerprint(storemod.public_of(self.keys["pixel"]))
        to = self.send("/join-request/allow", form={"name": "pixel", "fingerprint": fp, "back": "/controllers", "csrf": self.c.csrf(mira.partition("=")[2])}, cookie=mira)[2]
        self.assertIn("pixel waits for a yes: on another device of yours, or from another admin.", self.send(to["location"], cookie=mira)[1])

    def test_the_other_page_explains_a_new_factor(self):
        self.marked()
        mira = self.account("mira")
        self.optional_factor(age=1)
        fp = storemod.fingerprint(storemod.public_of(self.keys["pixel"]))
        to = self.send("/join-request/allow", form={"name": "pixel", "fingerprint": fp, "csrf": self.c.csrf(mira.partition("=")[2])}, cookie=mira)[2]
        self.assertIn("The second factor is new.", self.send(to["location"], cookie=mira)[1])

    def test_another_key_under_that_name_is_not_let_in(self):
        self.marked()
        self.assertEqual(self.says("waiting/pixel", {"allow": True, "fingerprint": "AAAA"}, who="laptop")[0], 400)
        self.assertNotIn("pixel", dict(self.c.controllers()))

    def test_the_page_on_the_phone_goes_on_too(self):
        self.factor = True
        ident = self.marked()
        self.assertIn("Added", self.adds(ident))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual(self.allows(who="laptop")[0], 404)

    def test_the_other_way_says_over_then(self):
        ident = self.marked()
        body = self.logs_in(ident, person="omar")                                # logged in there, and Add not pressed
        self.assertIn("Add this phone?", body)
        self.assertEqual(self.allows(who="laptop")[0], 200)
        self.assertIn("Request over", self.adds(ident, body))
        self.assertIn("Request over", self.page(ident)[1])
        self.assertEqual(self.c.controller_persons()["pixel"], "mira")

    def test_a_no(self):
        ident = self.marked()
        self.assertEqual(self.says("waiting/pixel", {"allow": False}, who="laptop")[0], 200)
        self.assertEqual({k: v for k, v in self.state(ident).items() if k != "until"}, {"state": "refused", "reason": "not-allowed"})

    def test_an_account_whose_joins_are_stopped(self):
        self.factor = True
        self.adds(self.ident(name="pad"))
        self.comes_in("pad")
        self.assertEqual(self.says("joined/pad", {"mine": False}, who="laptop")[0], 200)
        ident, mira = self.marked(), self.account("mira")
        status, got = self.allows(cookie=mira)
        self.assertEqual(status, 400)
        self.assertIn("Devices of mira are stopped since Not me.", got["error"])
        self.assertEqual(self.state(ident)["state"], "elsewhere")                # another admin still may
        self.credential = "two"                                                  # a new password ends the stop here too
        self.assertEqual(self.allows(cookie=mira)[0], 200)
        self.assertEqual(self.comes_in(ident=ident), "admin")

    def test_only_an_open_request_of_a_device(self):
        def mark(ident):
            return self.send("/api/join/%s/elsewhere" % ident, body={})[:2]
        self.assertEqual(mark("x" * 43)[0], 404)
        self.assertEqual(mark(self.ident(name="office", session=True))[0], 404)  # a shared computer: its login is there
        waits = self.waits(name="tab")
        self.assertEqual(mark(waits), (200, {"state": "yes"}))                   # its person logged in already
        self.assertEqual(self.listed(who="laptop")["waiting"][0]["person"], "mira")
        ident = self.marked()
        self.c.lock_store()
        self.assertEqual(self.state(ident)["state"], "closed")
        self.later(16)
        self.assertEqual(mark(ident)[0], 404)
        self.assertEqual(self.state(ident)["state"], "over")

    def test_an_allow_that_was_not_saved_can_be_pressed_again(self):
        ident = self.marked()
        with mock.patch.object(self.c, "_let_in", side_effect=util.KiwiError("the disk is full")):
            self.assertEqual(self.allows(who="laptop")[0], 400)
        self.assertEqual(self.state(ident)["state"], "elsewhere")
        self.assertEqual(self.listed(who="laptop")["waiting"][0]["person"], "")
        self.assertEqual(self.allows(who="laptop")[0], 200)
        self.assertEqual(self.comes_in(ident=ident), "admin")


@unittest.skipUnless(AGE, "age not installed")
class TestElsewhereWithAPassword(Marked):
    """The same in a network whose network password still logs in."""
    def setUp(self):
        super().setUp()
        self.network("password")

    def test_with_controller_roles_off_the_accounts_role_counts(self):
        c = self.c
        self.keys["jonas-pc"], public = storemod.keygen(c.store.pq())
        c.store.add("jonas-pc", public)
        c.set_person("jonas-pc", "jonas")
        c._roles_put({"mira": ["admins"], "omar": ["admins"], "jonas": ["operators"]})
        c.set_roles(False)
        self.assertEqual(c.role_of("jonas-pc", controller=True), "admin")       # every controller is one then
        self.marked()
        self.assertEqual(self.listed(who="jonas-pc")["waiting"], [])
        self.assertEqual(self.allows(who="jonas-pc")[0], 404)
        self.assertEqual(self.allows(who="laptop")[0], 200)

    def test_the_network_password_names_nobody(self):
        self.marked()
        admin = "kiwi_session=" + self.c.login(self.PW)
        self.assertEqual(self.listed(cookie=admin)["waiting"], [])
        self.assertEqual(self.allows(cookie=admin)[0], 404)


@unittest.skipUnless(AGE, "age not installed")
class TestTheSameAgain(Joins):
    """The same person's device joins again under the same name: the old one stays, unless they chose `replace`."""
    def setUp(self):
        super().setUp()
        self.network()
        self.factor = True

    def joins(self, name="pixel", person="mira", key=None, at=PHONE, **more):
        """Asks as `name` and is let in by its login: the name it got."""
        got = self.begin(name=name, at=at, key=key, **more)[1]
        self.keys[got["name"]] = self.keys[name]
        self.login_id = got["login"].rpartition("/")[2]
        self.adds(self.login_id, person=person, at=at)
        self.assertIn(got["name"], dict(self.c.controllers()))
        self.now[0] += 1
        return got["name"]

    def after(self, name):
        """`name` proves its key, and the next look round."""
        self.assertEqual(self.comes_in(name), "admin")
        self.now[0] += 1            # (never the same moment as what comes next: to the microsecond that went either way)
        self.c.join_logins.tick()
        return set(dict(self.c.controllers())) - {"laptop", "desktop", "control", "recovery"}

    def test_without_a_word_the_old_one_stays(self):
        for replace in ({}, {"replace": False}, {"replace": "true"}, {"replace": 1}):
            with self.subTest(replace):
                self.joins(**replace)
        self.assertEqual(self.after("pixel-4"), {"pixel", "pixel-2", "pixel-3", "pixel-4"})
        self.now[0] += 60
        self.assertEqual(self.after("pixel-4"), {"pixel", "pixel-2", "pixel-3", "pixel-4"})

    def test_whose_the_name_is_only_after_the_login(self):
        """The name it got, and the person's own device of the name it asked with: for its id alone, and nobody else's device."""
        self.joins()
        self.comes_in("pixel")
        came = self.c.controller_logins()["pixel"]["at"]
        self.now[0] += 60
        self.factor = False
        for person, yours in (("mira", {"name": "pixel", "last": int(came)}), ("omar", None)):
            with self.subTest(person):
                got = self.begin()[1]
                self.assertEqual((got["name"], "yours" in got), ("pixel-2", False))
                ident = got["login"].rpartition("/")[2]
                self.assertEqual(set(self.hello(ident, "pixel-2")[1]["join"]), {"state", "until"})
                self.adds(ident, person=person)
                said = self.hello(ident, "pixel-2")[1]["join"]
                self.assertEqual((said["state"], said["name"], said["yours"]), ("yes", "pixel-2", yours))
                for other in (None, "x" * 43):
                    self.assertNotIn("join", self.hello(other, "pixel-2")[1])
                self.assertEqual(self.send("/api/join/%s/cancel" % ident, body={})[0], 200)
        self.factor = True
        self.assertEqual(self.joins(), "pixel-2")
        status, said = self.hello(self.login_id, "pixel-2")
        self.assertEqual((status, said["join"]), (200, {"name": "pixel-2", "yours": {"name": "pixel", "last": int(came)}}))
        self.assertIn("challenge", said)
        for other in (None, "x" * 43):
            status, said = self.hello(other, "pixel-2")
            self.assertEqual((status, "join" in said), (200, False))
        self.joins("tab")
        self.assertEqual(self.hello(self.login_id, "tab")[1]["join"], {"name": "tab", "yours": None})

    def test_of_several_the_one_that_has_not_come_for_longest(self):
        """Two phones of one model, the second one set up anew: the first one is in use, and nobody was asked about it."""
        self.joins()
        first = self.keys["pixel"]
        self.assertEqual(self.joins(), "pixel-2")
        self.comes_in("pixel-2")
        self.now[0] += 60
        self.keys["pixel"] = first
        self.comes_in("pixel")
        self.now[0] += 60
        self.assertEqual(self.joins(replace=True), "pixel-3")
        self.assertEqual(self.hello(self.login_id, "pixel-3")[1]["join"]["yours"]["name"], "pixel-2")
        self.assertEqual(self.after("pixel-3"), {"pixel", "pixel-3"})

    def test_the_old_key_goes_once_the_new_one_was_used(self):
        self.assertEqual(self.joins(), "pixel")
        self.assertEqual(self.after("pixel"), {"pixel"})
        old = self.keys["pixel"]
        self.assertEqual(self.joins(replace=True), "pixel-2")
        self.c.join_logins.tick()
        self.assertIn("pixel", dict(self.c.controllers()))                      # the new one has not come yet
        self.c.join_logins = joinlogin.JoinLogins(self.c)                       # (a restart in between)
        self.assertEqual(self.after("pixel-2"), {"pixel-2"})
        self.keys["pixel"] = old
        self.assertEqual(self.hello(), (404, {"error": "unknown"}))
        self.assertNotIn("pixel", self.c._open_devices())
        self.assertIn("pixel-2", self.c._open_devices())
        self.assertIn("removed controller pixel: it gets nothing new; what it saw before it knows (Recovery plan: Controller lost)", self.log())
        self.assertEqual(self.joins(replace=True), "pixel")                     # the third time: the name is free again
        self.assertEqual(self.after("pixel"), {"pixel"})

    def test_a_strangers_device_of_that_name_replaces_nothing(self):
        self.joins()
        self.after("pixel")
        self.assertEqual(self.joins(person="omar", at=OTHER, replace=True), "pixel-2")
        self.assertEqual(self.after("pixel-2"), {"pixel", "pixel-2"})
        self.assertEqual({n: p for n, p in self.c.controller_persons().items() if n != "laptop"}, {"pixel": "mira", "pixel-2": "omar"})

    def test_one_that_did_not_join_by_a_login_stays(self):
        self.assertEqual(self.joins("laptop", replace=True), "laptop-2")
        self.assertIsNone(self.hello(self.login_id, "laptop-2")[1]["join"]["yours"])
        self.after("laptop-2")
        self.assertIn("laptop", dict(self.c.controllers()))

    def test_another_name_replaces_nothing(self):
        self.joins()
        self.joins("tab", replace=True)
        self.assertEqual(self.after("tab"), {"pixel", "tab"})

    def test_one_that_is_in_use_stays(self):
        """Two phones of one model: the first one proved its key while the second one joined."""
        self.joins()
        first = self.keys["pixel"]
        self.assertEqual(self.joins(replace=True), "pixel-2")
        self.keys["pixel"] = first
        self.comes_in("pixel")
        self.assertEqual(self.after("pixel-2"), {"pixel", "pixel-2"})
        self.now[0] += 60
        self.assertEqual(self.after("pixel-2"), {"pixel", "pixel-2"})           # settled, not tried for ever

    def test_the_one_that_said_yes_stays(self):
        self.joins()
        first = self.keys["pixel"]
        self.now[0] += 60
        got = self.begin(replace=True)[1]
        self.keys["pixel-2"], self.keys["pixel"] = self.keys["pixel"], first
        ident = got["login"].rpartition("/")[2]
        self.assertEqual(self.send("/api/join/%s/elsewhere" % ident, body={})[0], 200)
        self.assertEqual(self.allows("pixel-2", who="pixel")[0], 200)
        self.now[0] += 1
        self.assertEqual(self.after("pixel-2"), {"pixel", "pixel-2"})

    def test_a_job_that_runs_and_not_me(self):
        self.joins()
        self.joins(replace=True)
        with mock.patch.object(self.c, "remove", side_effect=util.KiwiError("a job runs")):
            self.assertEqual(self.after("pixel-2"), {"pixel", "pixel-2"})
        self.c.join_logins.tick()
        self.assertNotIn("pixel", dict(self.c.controllers()))
        self.joins(replace=True)                                                # "pixel" again, over pixel-2; and her: not me
        self.assertEqual(self.says("joined/pixel", {"mine": False}, who="laptop")[0], 200)
        self.assertTrue(eventually(lambda: "pixel" not in dict(self.c.controllers())))
        self.c.join_logins.tick()
        self.assertIn("pixel-2", dict(self.c.controllers()))                    # the one that was hers is still in
