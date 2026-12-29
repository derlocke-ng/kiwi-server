"""A phone or computer joins the network by its person's login (docs/design/controllers.md, "Joining is logging in")."""
import base64
import unittest
import urllib.parse

from test_kiwiserver import have
from kiwiserver import controlsync, store as storemod, util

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
