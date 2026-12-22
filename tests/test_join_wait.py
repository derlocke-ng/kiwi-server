"""A new controller waits until a device that is in says yes (docs/design/controllers.md, "A device that is in says
yes"; the security scan of 20 Dec 2026: whoever had a phone's code first joined, and nobody saw it). Behind
Control.join_approval, off until a Kiwi that understands `waits` is out."""
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

from kiwiserver import control as controlmod, store as storemod, ui, uihtml
from test_kiwiserver import StoreBase, _have_web, have, serve_app

AGE = have("age") and have("age-keygen")


class TestFingerprint(unittest.TestCase):
    def test_the_vector_both_sides_check(self):
        self.assertEqual(storemod.fingerprint("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"), "Z57F-NARR-GFIG-QW7R")


class TestTheRequestOnThePage(unittest.TestCase):
    ASK = {"name": "pixel", "fingerprint": "Z57F-NARR-GFIG-QW7R", "invite": "i", "since": 1, "from": "10.9.1.5", "again": False}

    def test_first_on_home_and_controllers_with_its_fingerprint_and_one_tap(self):
        net = {"machines": [], "info": {}, "joining": [self.ASK], "controllers": [], "side": "page", "session": ""}
        for place, at in ((ui.controllers(net), 0), (ui.home(net), 1)):
            g = place["parts"][at]
            self.assertEqual(g.get("key"), "joining")
            r = g["rows"][0]
            self.assertEqual((r["title"], r["value"], r["sub"]), ("pixel", self.ASK["fingerprint"], "from 10.9.1.5"))
            self.assertEqual([(b["label"], b["do"]) for b in r["buttons"]], [("Refuse", "refuse-join:pixel"), ("Allow", "allow-join:pixel")])
            for text, most in ((g["title"], "title"), (g["desc"], "desc"), (g["info"], "info"), (r["sub"], "sub")):
                self.assertLessEqual(len(text), ui.TEXT_LIMITS[most], text)
        net["joining"] = []
        self.assertIsNone(ui.joining_group(net))

    def test_one_code_two_devices(self):
        g = ui.joining_group({"joining": [dict(self.ASK, again=True), dict(self.ASK, name="pixel-2", again=True)]})
        self.assertIn("two devices", g["desc"])
        self.assertLessEqual(len(g["desc"]), ui.TEXT_LIMITS["desc"])
        self.assertEqual({r["dot"] for r in g["rows"]}, {"warn"})

    def test_patterns_a_browser_takes(self):
        self.assertEqual(uihtml.browser_pattern("[a-z0-9][a-z0-9-]*"), r"[a-z0-9][a-z0-9\-]*")
        self.assertEqual(uihtml.browser_pattern("([0-9]{1,3}\\.){3}[0-9]{1,3}|"), "([0-9]{1,3}\\.){3}[0-9]{1,3}|")
        self.assertEqual(uihtml.browser_pattern("[A-Za-z0-9._/-]+"), r"[A-Za-z0-9._\/\-]+")
        self.assertEqual(uihtml.browser_pattern(r"[a-z\-]"), r"[a-z\-]")
        from kiwiserver import web                              # the page's own forms: no class with an open - or /
        for name, text in web.TEMPLATES.items():
            for pat in re.findall(r'pattern="([^"{]*(?:\{[0-9,]+\}[^"{]*)*)"', text):
                self.assertEqual(uihtml.browser_pattern(pat), pat, name)


@unittest.skipUnless(AGE, "age not installed")
class TestJoinWaits(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.now = [1_800_000_000.0]
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"),
                                    clock=lambda: self.now[0])
        self.c.join_approval = True
        self.pq = self.c.store.pq()

    def key(self):
        return storemod.keygen(self.pq)[1]

    def invite(self, name="pixel"):
        return self.c.new_invite("https://control.test", "admin", {"as": name}).split("#join=", 1)[1]

    def test_it_waits_reads_nothing_and_joins_on_a_yes(self):
        code, key = self.invite(), self.key()
        name = self.c.join(code, "", key, "10.9.1.5", "kiwi-app")
        self.assertEqual(name, "pixel")
        self.assertEqual(self.c.waiting_fingerprint(name), storemod.fingerprint(key))
        self.assertNotIn(name, dict(self.c.controllers()))                       # no recipient: reads nothing
        self.assertEqual(self.c.join_state(name), ("waits", storemod.fingerprint(key)))
        self.assertIsNone(self.c.challenge(name))
        got = self.c.joining()
        self.assertEqual([(j["name"], j["from"], j["again"]) for j in got], [("pixel", "10.9.1.5", False)])
        self.assertTrue(got[0]["invite"])
        self.assertEqual(self.c.answer_join(name, True, "laptop"), "pixel")
        self.assertIn(name, dict(self.c.controllers()))
        self.assertIsNone(self.c.join_state(name))
        self.assertIsNotNone(self.c.challenge(name))
        self.assertEqual(self.c.joining(), [])
        self.assertIn("A new controller joined the network", [x["text"] for x in self.c.odd("nobody")])
        whats = [e["what"] for e in self.c.audit_tail(5)]
        self.assertIn("allowed pixel to manage the network", whats)

    def test_a_no_and_no_answer(self):
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        self.c.answer_join(name, False, "laptop")
        self.assertEqual(self.c.join_state(name), ("refused", None))
        self.assertNotIn(name, dict(self.c.controllers()))
        other = self.c.join(self.invite("tab"), "", self.key(), "10.9.1.6", "kiwi-app")
        self.now[0] += 901                                                       # the invite's fifteen minutes are over
        self.assertEqual(self.c.joining(), [])
        self.assertEqual(self.c.join_state(other), ("refused", None))
        self.assertIn("Nobody answered tab's request to manage the network", [x["text"] for x in self.c.odd("x")])
        self.now[0] += 901
        self.assertIsNone(self.c.join_state(other))                              # then unknown, as a name that never was
        with self.assertRaisesRegex(Exception, "nobody asks"):
            self.c.answer_join(other, True)

    def test_the_same_code_twice_waits_beside_it_and_a_yes_refuses_the_other(self):
        code = self.invite()
        mine = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
        theirs = self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app")
        self.assertEqual((mine, theirs), ("pixel", "pixel-2"))
        self.assertEqual([j["again"] for j in self.c.joining()], [True, True])
        self.assertIn("A controller invite was used a second time (pixel-2)", [x["text"] for x in self.c.odd("x")])
        self.c.answer_join(mine, True, "laptop")
        self.assertEqual(self.c.join_state(theirs), ("refused", None))
        self.assertNotIn(theirs, dict(self.c.controllers()))
        self.assertIsNone(self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app"))     # used: nothing waits with it now

    def test_off_it_joins_at_once_as_before(self):
        self.c.join_approval = False
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        self.assertIn(name, dict(self.c.controllers()))
        self.assertIsNone(self.c.waiting_fingerprint(name))


@unittest.skipUnless(AGE and _have_web(), "age or the web parts not installed")
class TestJoinWaitsApi(StoreBase):
    """As Kiwi asks: /api/join, then hello until a controller answered over /api/controllers/waiting."""
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))
        self.c.join_approval = True
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "laptop" if t == "tok" else None))
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port

    def call(self, method, path, body=None, token=None):
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.url + path, data=None if body is None else json.dumps(body).encode(), headers=h, method=method)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"null")

    def test_join_waits_hello_says_so_and_a_yes_lets_it_in(self):
        code = self.c.new_invite("https://control.test", "admin", {"as": "pixel"}).split("#join=", 1)[1]
        st, other = self.call("POST", "/api/invite", {}, token="tok")             # the device that makes a code knows its id
        self.assertEqual((st, other["id"]), (200, self.c.invite_id(other["link"])))
        self.assertIn(other["id"], [i["id"] for i in self.c.invites_out()])
        mine = self.c.invite_id("https://control.test/#join=%s&as=pixel&group=admins" % code)
        self.assertNotIn(mine, ("", other["id"]))
        self.assertEqual(self.c.invite_id("https://control.test/#join=nope"), "")
        key = storemod.keygen(self.c.store.pq())[1]
        fp = storemod.fingerprint(key)
        self.assertEqual(self.call("POST", "/api/join", {"code": code, "name": "", "key": key, "client": "kiwi-app"}),
                         (200, {"name": "pixel", "waits": True, "fingerprint": fp}))
        self.assertEqual(self.call("POST", "/api/controller/hello", {"name": "pixel"}), (403, {"error": "waits", "fingerprint": fp}))
        self.assertEqual(self.call("GET", "/api/controllers/waiting")[0], 401)
        st, got = self.call("GET", "/api/controllers/waiting", token="tok")
        self.assertEqual([(w["name"], w["fingerprint"], w["again"], w["invite"]) for w in got["waiting"]], [("pixel", fp, False, mine)])
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": "yes"}, token="tok")[0], 400)
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": True}, token="tok"),
                         (200, {"name": "pixel", "allowed": True}))
        st, got = self.call("POST", "/api/controller/hello", {"name": "pixel"})
        self.assertEqual(st, 200)
        self.assertIn("challenge", got)
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": True}, token="tok")[0], 404)


    def test_the_page_answers_with_its_form(self):
        self.c.set_password("a long enough password")
        code = self.c.new_invite("https://control.test", "admin", {"as": "pixel"}).split("#join=", 1)[1]
        name = self.c.join(code, "", storemod.keygen(self.c.store.pq())[1], "10.9.1.5", "kiwi-app")

        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        def form(path, fields, cookie=""):
            req = urllib.request.Request(self.url + path, data=urllib.parse.urlencode(fields).encode(),
                                         headers=dict({"Origin": "null"}, **({"Cookie": cookie} if cookie else {})))
            try:
                with urllib.request.build_opener(Stay).open(req) as r:
                    return r.status, r.headers
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.headers
        cookie = form("/login", {"password": "a long enough password"})[1].get("set-cookie").split(";")[0]
        form("/controllers/allow", {"name": name, "csrf": "wrong"}, cookie)
        self.assertNotIn(name, dict(self.c.controllers()))                       # not without the page's own mark
        st, h = form("/controllers/allow", {"name": name, "csrf": self.c.csrf(cookie.split("=", 1)[1])}, cookie)
        self.assertEqual((st, h.get("location")), (303, "/controllers"))
        self.assertIn(name, dict(self.c.controllers()))


if __name__ == "__main__":
    unittest.main()
