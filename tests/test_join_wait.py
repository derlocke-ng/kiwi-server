"""A new controller waits until a device that is in says yes (docs/design/controllers.md, "A device that is in says
yes"; the security scan of 20 Dec 2026: whoever had a phone's code first joined, and nobody saw it). Behind
Control.join_approval, off until a Kiwi that understands `waits` is out."""
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

from test_kiwiserver import StoreBase, _have_web, have, serve_app
from kiwiserver import cli, control as controlmod, controlsync, store as storemod, util

AGE = have("age") and have("age-keygen")


class TestFingerprint(unittest.TestCase):
    def test_the_vector_both_sides_check(self):
        self.assertEqual(storemod.fingerprint("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"), "Z57F-NARR-GFIG-QW7R")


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

    def test_compare_before_allow(self):
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        fp = self.c.waiting_fingerprint(name)
        with self.assertRaises(util.NamedError) as error:
            self.c.answer_join(name, True)
        self.assertEqual(error.exception.name, "fingerprint-missing")
        self.assertEqual(str(error.exception), "Compare the fingerprint first: %s." % fp)
        with self.assertRaisesRegex(util.KiwiError, "another key"):
            self.c.answer_join(name, True, fingerprint="AAAA-BBBB")
        self.assertEqual(self.c.waiting_fingerprint(name), fp)
        self.c.answer_join(name, False)
        self.assertEqual(self.c.join_state(name), ("refused", None))

    def test_a_withdrawn_invite_cannot_ask_for_a_comparison(self):
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        with mock.patch.object(self.c.join_logins, "stops", return_value=True):
            with self.assertRaisesRegex(util.KiwiError, "nobody asks"):
                self.c.answer_join(name, True)

    def test_allow_from_the_terminal(self):
        fp = storemod.fingerprint(self.key())
        for args in ([fp], ["--fingerprint", fp]):
            with mock.patch("builtins.print"), mock.patch.object(controlsync, "joins_api", return_value={"waiting": [], "joined": [], "stopped": []}) as sent:
                cli.main(["control", "joins", self.f.path, "allow", "pixel", *args, "--porcelain"])
                self.assertEqual(sent.call_args.args[1:], ("allow", "pixel", fp))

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
        self.assertEqual(self.c.answer_join(name, True, "laptop", self.c.waiting_fingerprint(name)), "pixel")
        self.assertIn(name, dict(self.c.controllers()))
        self.assertIsNone(self.c.join_state(name))
        self.assertIsNotNone(self.c.challenge(name))
        self.assertEqual(self.c.joining(), [])
        self.assertIn("A new controller joined the network", [x["text"] for x in self.c.odd("nobody", time.time())])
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
        self.assertIsNone(self.c.join_state(other))                              # unknown, as a name that never was: nobody said no
        self.assertIn("Nobody answered tab's request to manage the network", [x["text"] for x in self.c.odd("x", time.time())])
        with self.assertRaisesRegex(Exception, "nobody asks"):
            self.c.answer_join(other, True)

    def test_a_no_ends_with_the_next_request_under_that_name(self):
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        self.c.answer_join(name, False, "laptop")
        self.now[0] += 60
        key = self.key()
        self.assertEqual(self.c.join(self.invite(), "", key, "10.9.1.5", "kiwi-app"), name)
        self.assertEqual(self.c.join_state(name), ("waits", storemod.fingerprint(key)))
        self.c.answer_join(name, True, "laptop", self.c.waiting_fingerprint(name))
        self.assertIsNone(self.c.join_state(name))                               # hello gives the challenge, not the old no
        self.assertIsNotNone(self.c.challenge(name))

    def test_a_no_does_not_hold_for_a_controller_that_is_in(self):
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        self.c.answer_join(name, False, "laptop")
        self.c.store.add(name, self.key())                                       # (in by another way: the switch off, the command line)
        self.assertIsNone(self.c.join_state(name))

    def test_no_answer_then_a_new_request_under_the_same_name(self):
        name = self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app")
        self.now[0] += 901
        self.assertIsNone(self.c.join_state(name))
        self.assertEqual(self.c.join(self.invite(), "", self.key(), "10.9.1.5", "kiwi-app"), name)
        self.c.answer_join(name, True, "laptop", self.c.waiting_fingerprint(name))
        self.assertIsNone(self.c.join_state(name))

    def test_the_same_code_twice_waits_beside_it_and_a_yes_refuses_the_other(self):
        code = self.invite()
        mine = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
        theirs = self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app")
        self.assertEqual((mine, theirs), ("pixel", "pixel-2"))
        self.assertEqual([j["again"] for j in self.c.joining()], [True, True])
        self.assertIn("A controller invite was used a second time (pixel-2)", [x["text"] for x in self.c.odd("x", time.time())])
        self.c.answer_join(mine, True, "laptop", self.c.waiting_fingerprint(mine))
        self.assertEqual(self.c.join_state(theirs), ("refused", None))
        self.assertNotIn(theirs, dict(self.c.controllers()))
        self.assertIsNone(self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app"))     # used: nothing waits with it now

    def test_a_request_goes_with_the_invites_of_its_maker(self):
        """An admin's invites end when that admin may manage no more (withdraw_invites_of): the request that waits with one,
        and its code, end with them."""
        code = self.c.new_invite("https://control.test", "laptop", {"as": "pixel"}).split("#join=", 1)[1]
        name = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
        self.c.withdraw_invites_of("laptop")
        self.assertEqual(self.c.joining(), [])
        self.assertEqual(self.c.join_state(name), ("refused", None))
        with self.assertRaisesRegex(Exception, "nobody asks"):
            self.c.answer_join(name, True, "tablet")
        self.assertIsNone(self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app"))     # nothing waits with it to stand beside
        self.assertEqual(self.c.joining(), [])
        other = self.c.join(self.invite("tab"), "", self.key(), "10.9.1.6", "kiwi-app")  # another admin's: on as before
        self.c.withdraw_invites_of("laptop")
        self.assertEqual([j["name"] for j in self.c.joining()], [other])

    def test_a_yes_in_the_moment_of_an_offboarding(self):
        """A controller allows a request while the admin whose invite it came with is offboarded (withdraw_invites_of): the
        yes comes before the withdrawal or after it, never in between. In between it ended in a KeyError."""
        code = self.c.new_invite("https://control.test", "laptop", {"as": "pixel"}).split("#join=", 1)[1]
        name = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
        fp = self.c.waiting_fingerprint(name)
        other, got = [], []

        def offboard():
            self.c.withdraw_invites_of("laptop")

        class Looked(dict):             # the yes has found the request when the offboarding comes
            def get(self, *a):
                w = dict.get(self, *a)
                if not other:
                    other.append(threading.Thread(target=offboard))
                    other[0].start()
                    other[0].join(0.5)
                return w
        self.c._waiting = Looked(self.c._waiting)
        try:
            got.append(self.c.answer_join(name, True, "tablet", fp))
        except KeyError as e:
            self.fail("the yes ended in a KeyError: %r" % e)
        other[0].join(10)
        self.assertFalse(other[0].is_alive())
        self.assertEqual(got, [name])                   # (the yes was first: it counts)
        self.assertIn(name, dict(self.c.controllers()))
        self.assertEqual(self.c.joining(), [])
        self.assertIsNone(self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app"))     # the code is withdrawn

    def test_an_erased_account_ends_its_invites_after_the_jobs_lock(self):
        """An erase job ends the account's logins and invites as it ends, after its lock: under it, it waited for the join
        lock, which a yes held while it waited for that job's lock (the order is the join lock first)."""
        import time
        with mock.patch.object(self.c, "account_role", lambda *_a, **_k: "admin"), mock.patch.object(self.c, "roles_tick", lambda **_k: None):
            code = self.c.new_invite("https://control.test", "account:anna", {"as": "pixel"}).split("#join=", 1)[1]
        name = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
        self.c.kiwi = [sys.executable, "-c", "import time; time.sleep(1.5); print('{\"erase\": \"anna\", \"erased\": [\"accounts@gate\"]}')"]
        jid = self.c.start("erase", [], user="admin", at="anna", module="accounts@gate")
        for _i in range(100):
            if self.c.job(jid)["state"] == "running":
                break
            time.sleep(0.05)
        got = []
        fp = self.c.waiting_fingerprint(name)
        yes = threading.Thread(target=lambda: got.append(self.c.answer_join(name, True, "tablet", fp)), daemon=True)
        yes.start()                                     # (it waits for the job's lock, under the join lock)
        yes.join(15)
        for _i in range(300):
            if self.c.job(jid)["state"] not in ("waiting", "running"):
                break
            time.sleep(0.05)
        self.assertFalse(yes.is_alive(), "the yes never ended")
        self.assertEqual(self.c.job(jid)["state"], "ok")
        self.assertEqual(got, [name])
        self.assertIn("account:anna", self.c._ended)    # its logins ended with the job

    def test_two_yeses_at_once_let_one_in(self):
        """Two controllers allow the two requests of one code in the same moment: one gets in, the other is refused."""
        code = self.invite()
        mine = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
        theirs = self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app")
        fp = self.c.waiting_fingerprint(theirs)
        let_in, second, got = self.c._let_in, [], []

        def answer():
            try:
                got.append(self.c.answer_join(theirs, True, "tablet", fp))
            except Exception as e:      # (refused: what it should be)
                got.append(e)

        def slow(*a, **k):              # the first yes is under way when the second comes
            if not second:
                second.append(threading.Thread(target=answer))
                second[0].start()
                second[0].join(0.5)
            return let_in(*a, **k)
        with mock.patch.object(self.c, "_let_in", slow):
            self.c.answer_join(mine, True, "laptop", self.c.waiting_fingerprint(mine))
            second[0].join(10)
        self.assertIn(mine, dict(self.c.controllers()))
        self.assertNotIn(theirs, dict(self.c.controllers()))
        self.assertIsInstance(got[0], Exception)

    def test_one_code_twice_at_once_without_a_yes(self):
        """Off: the same code sent twice in the same moment lets one in and refuses the other, without an error."""
        self.c.join_approval = False
        code, controllers, second, got = self.invite(), self.c.controllers, [], []

        def slow():                     # the first join is between finding its invite and using it
            if not second:
                second.append(threading.Thread(target=lambda: got.append(self.c.join(code, "", self.key(), "10.9.7.7", "kiwi-app"))))
                second[0].start()
                second[0].join(0.5)
            return controllers()
        with mock.patch.object(self.c, "controllers", slow):
            first = self.c.join(code, "", self.key(), "10.9.1.5", "kiwi-app")
            second[0].join(10)
        self.assertEqual((first, got), ("pixel", [None]))
        self.assertEqual([n for n in dict(self.c.controllers()) if n.startswith("pixel")], ["pixel"])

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
        self.c.store.add("laptop", storemod.keygen(self.c.store.pq())[1])
        self.token = self.c._controller_token("laptop")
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

    def test_refuse_without_a_fingerprint(self):
        code = self.c.new_invite("https://control.test", "admin", {"as": "pixel"}).split("#join=", 1)[1]
        self.c.join(code, "", storemod.keygen(self.c.store.pq())[1], "10.9.1.5", "kiwi-app")
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": False}, token=self.token),
                         (200, {"name": "pixel", "allowed": False}))

    def test_join_waits_hello_says_so_and_a_yes_lets_it_in(self):
        code = self.c.new_invite("https://control.test", "admin", {"as": "pixel"}).split("#join=", 1)[1]
        st, other = self.call("POST", "/api/invite", {}, token=self.token)             # the device that makes a code knows its id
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
        st, got = self.call("GET", "/api/controllers/waiting", token=self.token)
        self.assertEqual([(w["name"], w["fingerprint"], w["again"], w["invite"]) for w in got["waiting"]], [("pixel", fp, False, mine)])
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": "yes"}, token=self.token)[0], 400)
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": True}, token=self.token),
                         (400, {"error": "Compare the fingerprint first: %s." % fp, "reason": "fingerprint-missing"}))
        # with the fingerprint that was shown, only that key
        st, no = self.call("POST", "/api/controllers/waiting/pixel", {"allow": True, "fingerprint": "AAAA-BBBB"}, token=self.token)
        self.assertEqual((st, got["waiting"][0]["fingerprint"] in no["error"]), (400, True), no)
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": True, "fingerprint": got["waiting"][0]["fingerprint"]}, token=self.token),
                         (200, {"name": "pixel", "allowed": True}))
        st, got = self.call("POST", "/api/controller/hello", {"name": "pixel"})
        self.assertEqual(st, 200)
        self.assertIn("challenge", got)
        self.assertEqual(self.call("POST", "/api/controllers/waiting/pixel", {"allow": True}, token=self.token)[0], 404)


if __name__ == "__main__":
    unittest.main()
