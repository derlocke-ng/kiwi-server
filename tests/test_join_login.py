"""A phone or computer joins the network by its person's login (docs/design/controllers.md, "Joining is logging in")."""
import base64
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
                         {"state": "yes", "until": 9, "by": ["phone", "admin"], "reason": ""})
        self.assertEqual(state(403, {"error": "refused", "join": {"state": "refused", "until": 9, "reason": "no-role"}})["reason"], "no-role")
        self.assertEqual(state(404, {"error": "unknown"})["state"], "over")
        self.assertEqual(state(403, {"error": "waits"})["state"], "over")       # another request has the name
        with self.assertRaises(util.KiwiError):
            state(500, {})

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

    def asked_accounts(self, *argv, user="admin"):
        if argv[0] != "login" or self.factor is None:
            raise util.KiwiError("the machines did not answer in time")
        return {"name": argv[1], "second_factor": self.factor, "credential": self.credential}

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

    def log(self, n=12):
        return [e["what"] for e in self.c.audit_tail(n, ssh=False)]


@unittest.skipUnless(AGE, "age not installed")
class TestJoins(Joins):
    def setUp(self):
        super().setUp()
        self.network()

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
        self.assertIn("Go back to Kiwi.", self.adds(ident, body))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertEqual(self.c.controller_persons()["pixel"], "mira")
        self.assertIn("pixel", self.c._open_devices())                          # an admin's: it opens the store
        self.assertIn("joined as controller by a login", self.log())
        self.assertIn("New device, by a login: pixel", [x["text"] for x in self.c.odd("laptop")])
        self.assertNotIn("New device, by a login: pixel", [x["text"] for x in self.c.odd("pixel")])     # (it knows)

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
        self.assertEqual(self.says("waiting/pixel", {"allow": True}, who="laptop"), (200, {"name": "pixel", "allowed": True}))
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
        self.assertEqual(self.says("waiting/pixel", {"allow": True}, who="laptop")[0], 400)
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
        self.assertIn("Go back to Kiwi.", self.adds(ident, body))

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
        pq = storemod.keygen(not self.c.store.pq())[1]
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
        self.assertIn("Waiting devices", self.send("/", cookie=omar)[1])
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
        self.assertIn("pixel is out: change the password now, then rotate the keys.", presses(mira, "not-me", "pixel", back="/"))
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
        self.assertEqual(self.says("waiting/tab", {"allow": True}, who="pixel")[0], 200)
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
        for says, answer in (("mira", 404), ("", 404), ("omar", 200)):
            self.assertEqual(self.send("/api/controllers/waiting/pixel", body={"allow": True}, who="desk", **{"X-Kiwi-Person": says})[0], answer, says)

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
        self.assertIn("Go back to Kiwi.", self.adds(ident, body))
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
        self.assertIn("No device joins by the login of mira now.", self.logs_in(later))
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
        self.assertIn("Go back to Kiwi.", self.allow(ident))
        self.assertEqual(self.comes_in(ident=ident), "admin")
        self.assertIn("pixel", dict(self.c.store.ways()))

    def test_without_accounts_a_closed_store_opens_with_it(self):
        ident = self.ident()
        self.c.lock_store()
        self.assertEqual(self.state(ident)["state"], "closed")
        self.assertIn('name="password"', self.page(ident)[1])
        self.assertIn("Go back to Kiwi.", self.allow(ident))
        self.assertEqual(self.comes_in(ident=ident), "admin")

    def test_an_invite_joins_as_before(self):
        code = self.c.new_invite("https://control.test", "admin", {"as": "tab"}).split("#join=", 1)[1]
        key = storemod.keygen(self.c.store.pq())[1]
        self.assertEqual(self.send("/api/join", body={"code": code, "name": "", "key": key, "client": "kiwi-app"})[:2], (200, {"name": "tab"}))

    def test_with_accounts_only_for_an_admin_nobody_else_can_let_in(self):
        self.network("password", people=("mira",), device=False)
        with mock.patch.object(self.c, "role_of", lambda who, controller=False, **k: "" if controller else "admin"):
            ident = self.waits()
            self.assertIn('name="password"', self.page(ident)[1])
            self.assertIn("Go back to Kiwi.", self.allow(ident))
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
