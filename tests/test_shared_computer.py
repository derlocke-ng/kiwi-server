"""Kiwi Server on a shared computer (lib/kiwiserver/nodeview.py), and whose an own computer is (controlsync.me_api)."""
import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_join_login import ID, SaysApi  # noqa: E402
from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import controlsync, nodeview, store as storemod, storeopen, util  # noqa: E402

READY = have("age") and have("age-keygen") and _have_web()


class TestWhatItKeeps(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "shared")
        with mock.patch.object(controlsync, "by_address", return_value=("https://control.test", {"ca": "PEM", "store": "abc"})):
            nodeview.set_up(self.dir, "control.test")

    def test_an_address_a_certificate_and_names(self):
        for n, name in enumerate(("mira", "jonas", "kai", "lena", "max", "nora", "jonas")):
            nodeview.note_person(self.dir, name, now=100 + n)
        nodeview.note_person(self.dir, "No Name")
        got = nodeview.kept(self.dir)
        self.assertEqual([p["name"] for p in got["people"]], ["jonas", "nora", "max", "lena", "kai"])
        self.assertEqual(got["people"][0]["at"], 106)
        self.assertEqual(sorted(os.listdir(self.dir)), ["shared-ca.pem", "shared.json"])
        self.assertEqual(set(got), {"url", "address", "people"})
        self.assertEqual(os.stat(os.path.join(self.dir, "shared.json")).st_mode & 0o777, 0o600)
        nodeview.forget_person(self.dir, "max")
        self.assertNotIn("max", str(nodeview.kept(self.dir)))
        nodeview.forget(self.dir)
        self.assertEqual((os.listdir(self.dir), nodeview.kept(self.dir)), ([], {}))

    def test_without_the_certificate_nothing_is_asked(self):
        os.remove(os.path.join(self.dir, "shared-ca.pem"))
        with self.assertRaisesRegex(util.KiwiError, "certificate is gone"):
            nodeview.api_of(self.dir)

    def test_an_address_that_is_none(self):
        for where in ("http://control.test", "https://control.test/controllers", "https://u:p@control.test", "https://", "ftp://control.test", "https://[x"):
            with self.assertRaisesRegex(util.KiwiError, "not a control page's address"):
                controlsync.by_address(where)

    def test_a_ca_this_computer_does_not_trust(self):
        refused = util.NamedError("control-node-silent", "does not answer: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        with mock.patch.object(controlsync.Api, "call", side_effect=refused), self.assertRaises(util.NamedError) as e:
            controlsync.by_address("control.test")
        self.assertEqual(e.exception.name, "no-ca")


@unittest.skipUnless(READY, "age, fastapi or uvicorn not installed")
class TestLogin(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.api = controlsync.Api(self.url)
        self.login = nodeview.Login(self.api, self.cookie.partition("=")[2])

    def test_a_place_is_the_pages_and_a_form_is_sent_as_the_page_sends_it(self):
        self.assertEqual((self.login.name, self.login.role), ("admin", "admin"))
        got = self.login.place("/controllers")
        self.assertEqual(got["place"]["key"], "controllers")
        self.assertIn("Overview", [x["title"] for x in self.login.get("/api/areas")["nav"]])
        # the store closed with the form its own button sends: as this login, and it is closed
        lock = self.login.place("/activity")["acts"]["lock"]
        self.assertEqual(lock["post"], "/lock")
        with self.assertRaises(nodeview.Ended):         # (the network password's login goes with the store)
            self.login.post(lock["post"], lock.get("fields"))
        self.assertTrue(self.c.locked())

    def test_a_form_without_the_logins_mark_does_nothing(self):
        self.login.csrf = "0" * 32
        with self.assertRaises(util.KiwiError):
            self.login.post("/lock")
        self.assertFalse(self.c.locked())

    def test_an_answer_after_the_end_brings_no_login_back(self):
        """Switch user while a place still loads: its answer renews the cookie, after the login ended."""
        login, real, fresh = self.login, self.api._connection, self.login._token

        class Slow:
            """The control node's answer comes when the login has ended."""
            def __init__(self):
                self.conn = real()

            def __getattr__(self, name):
                return getattr(self.conn, name)

            def getresponse(self):
                r = self.conn.getresponse()
                self_api.stop()
                login.end()
                r.headers["set-cookie"] = "kiwi_session=%s; HttpOnly; Path=/" % fresh
                return r
        self_api = mock.patch.object(self.api, "_connection", Slow)
        self_api.start()
        login.place("/machines")
        self.assertEqual((login._token, login.csrf), ("", ""))
        with self.assertRaises(nodeview.Ended):
            login.place("/machines")

    def test_locked_at_the_control_node(self):
        self.login.lock()
        self.assertTrue(self.login.locked())
        for ask in (lambda: self.login.place("/controllers"), lambda: self.login.post("/lock"), lambda: self.login.get("/api/areas")):
            with self.assertRaises(nodeview.Locked):
                ask()
        self.assertFalse(self.c.locked())

    def test_logged_out_there_and_forgotten_here(self):
        token = self.login._token
        self.login.end()
        self.assertEqual(self.login._token, "")
        with self.assertRaises(nodeview.Ended):
            self.login.place("/controllers")
        self.assertIsNone(self.c.session(token))
        with self.assertRaises(nodeview.Ended):
            nodeview.Login(self.api, token)

    def test_ending_a_locked_login_ends_it(self):
        token = self.login._token
        self.login.lock()
        self.login.end()
        self.assertEqual(self.c.page_state(token)[0], "")

    def test_a_control_node_that_is_away(self):
        token, self.login.api = self.login._token, controlsync.Api("http://127.0.0.1:9")
        with self.assertRaises(util.NamedError) as e:
            self.login.place("/")
        self.assertEqual(e.exception.name, "control-node-silent")
        self.login.end()
        self.assertEqual(self.login._token, "")
        self.assertTrue(self.c.session(token))

    def test_only_places_of_the_control_page(self):
        for path in ("https://elsewhere.test/", "//elsewhere.test/", "/\\elsewhere", "/a b", "/a\r\nX: y", ""):
            with self.assertRaisesRegex(util.KiwiError, "no place"):
                self.login.place(path)

    def test_clicks_count_and_its_own_reloads_do_not(self):
        at = [1000.0]
        with mock.patch.object(self.login, "_call", wraps=self.login._call) as call:
            self.assertEqual([self.login.used(now=n) for n in (at[0], at[0] + 5, at[0] + 16)], [True, False, True])
            self.assertEqual([c.args[:2] for c in call.call_args_list], [("POST", "/page-used")] * 2)
            self.login.place("/controllers", by_itself=True)
            self.assertEqual(call.call_args.args[1], "/controllers?auto=1")

    def test_a_viewer_is_answered_by_that_role(self):
        self.login.place("/controllers")
        with mock.patch.object(self.c, "role_of", return_value="viewer"):
            self.assertNotIn("/controllers", [x["to"] for x in self.login.get("/api/areas")["nav"]])
            with self.assertRaisesRegex(util.KiwiError, "Your role"):
                self.login.post("/lock")
        self.assertFalse(self.c.locked())

    def test_the_mark_for_forms_goes_to_a_login_of_the_page_only(self):
        self.assertEqual(self.login.get("/api/me")["csrf"], self.c.csrf(self.login._token))
        key, public = storemod.keygen(self.c.store.pq())
        self.c.store.add("pixel", public)
        api = controlsync.Api(self.url)
        api.login("pixel", key, self.tmp)
        self.assertNotIn("csrf", api.call("GET", "/api/me")[1])


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestAsking(unittest.TestCase):
    CA = (200, {"ca": "PEM", "store": "abc123", "pq": False})

    def asking(self, *answers):
        def took(body):
            self.public = body["key"]
            return 200, {"name": "office-pc", "waits": True, "login": "/join/" + ID, "fingerprint": storemod.fingerprint(body["key"])}
        self.api = SaysApi(self.CA, took, *answers)
        return nodeview.Asking(self.api, "office-pc")

    def test_a_login_comes_once_and_its_key_goes(self):
        token = "a|b|c|d|e|f|g|h"
        a = self.asking((403, {"error": "waits", "join": {"state": "login", "until": 9}}),
                        lambda _b: (200, {"session": True, "challenge": base64.b64encode(storemod.encrypt_to(self.public, token.encode())).decode()}))
        self.assertTrue(self.api.asked[1][2]["session"])
        self.assertEqual(a.page, "https://control.test/join/" + ID)
        self.assertEqual((a.look()[0]["state"], a.look), ("login", a.look))
        with mock.patch.object(nodeview, "Login", side_effect=lambda api, t: t):
            self.assertEqual(a.look()[1], token)
        self.assertEqual(a._asked["key"], "")

    def test_a_device_let_in_is_no_login(self):
        a = self.asking(lambda _b: (200, {"challenge": base64.b64encode(storemod.encrypt_to(self.public, b"abc")).decode()}))
        with self.assertRaisesRegex(util.KiwiError, "Nobody is logged in"):
            a.look()


@unittest.skipUnless(READY, "age, fastapi or uvicorn not installed")
class TestWhoseThisComputerIs(WebBase):
    """me_api: the person of an own computer, whether its key opens the control node's store, and what is left while that is away."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.key, public = storemod.keygen(self.c.store.pq())
        self.c.store.add("pixel", public)
        self.here = os.path.join(self.tmp, "here")
        os.makedirs(os.path.join(self.here, "control"))
        util.write_text(os.path.join(self.here, controlsync.REMOTE), json.dumps({"url": self.url, "name": "pixel", "store": "abc"}))

    def me(self, kind="accounts"):
        with mock.patch.object(controlsync, "kind_here", return_value=kind):
            return controlsync.me_api(self.here, self.key)

    def test_the_person_is_known_while_the_control_node_is_away(self):
        with mock.patch.object(self.c, "person_of", return_value="mira"), mock.patch.object(self.c, "role_of", return_value="admin"):
            self.assertEqual(self.me(), {"kind": "accounts", "person": "mira", "role": "admin", "node": "open", "opens": False, "locks": True})
            self.c.lock_store()
            self.assertEqual({k: self.me()[k] for k in ("node", "opens")}, {"node": "closed", "opens": False})      # (the network password opens it)
            # an admin's role alone does not (a shared computer with "Admin here"): what is sealed for this key does (outside review, 29 Dec 2026)
            box = lambda _dir: {"for": {"pixel": "sealed"}}      # noqa: E731
            for may, sealed, opens in ((True, box, True), (False, box, False), (True, lambda _dir: {"for": {}}, False)):
                with mock.patch.object(self.c, "_may_open", return_value=may), mock.patch.object(storeopen, "read", sealed):
                    self.assertIs(self.me()["opens"], opens)
        self.server.should_exit = True
        with mock.patch.object(controlsync, "api_for", side_effect=util.NamedError("control-node-silent", "does not answer")):
            self.assertEqual(self.me(), {"kind": "accounts", "person": "mira", "role": "admin", "node": "away", "opens": False, "locks": True})
        kept = json.loads(util.read_text(os.path.join(self.here, controlsync.PERSON)))
        self.assertEqual(kept, {"person": "mira", "role": "admin"})

    def test_an_operators_device_offers_no_opening(self):
        with mock.patch.object(self.c, "person_of", return_value="kai"), mock.patch.object(self.c, "role_of", return_value="operator"):
            self.c.lock_store()
            self.assertEqual((self.me()["node"], self.me()["opens"]), ("closed", False))

    def test_what_ends_a_lock_is_checked_on_this_computer(self):
        copy = self.c.store.dir                     # (a copy with the salt and the list of keys: as every admin's computer has)
        self.server.should_exit = True              # the control node is away
        self.assertTrue(nodeview.unlocks(copy, password=self.PW))
        self.assertTrue(nodeview.unlocks(copy, password=" %s\n" % self.PW))         # (as the control node takes it)
        for no in ({"password": "another password"}, {"password": ""}, {}, {"recovery": ""}, {"recovery": self.key}, {"recovery": "AGE-SECRET-KEY-1"}):
            self.assertFalse(nodeview.unlocks(copy, **no), no)
        key, public = storemod.keygen(self.c.store.pq())
        ways = [(n, public if n == "recovery" else k) for n, k in self.c.store.ways()]
        with mock.patch.object(storemod.Store, "ways", return_value=ways):
            self.assertTrue(nodeview.unlocks(copy, recovery=" %s\n" % key))
            self.assertTrue(nodeview.unlocks(copy, recovery=key.lower()))
        self.assertFalse(nodeview.unlocks(self.here, password=self.PW))

    def test_somebody_else_logs_in_with_the_address_alone(self):
        shared = os.path.join(self.tmp, "shared")
        nodeview.from_copy(shared, self.here)
        nodeview.note_person(shared, "jonas")
        nodeview.from_copy(shared, self.here)       # (each Switch user: the names stay)
        self.assertEqual(nodeview.kept(shared)["people"][0]["name"], "jonas")
        self.assertEqual(os.listdir(shared), ["shared.json"])
        self.assertNotIn("pixel", util.read_text(os.path.join(shared, "shared.json")))
        with self.assertRaisesRegex(util.KiwiError, "no control node"):
            nodeview.from_copy(shared, self.tmp)

    def test_this_computers_name(self):
        """A host name with other characters could not log in at all: the control node refused the name."""
        for host, name in (("desk", "desk"), ("Office_PC.lab.test", "office-pc"), ("a" * 40, "a" * 28), ("___", "computer")):
            with mock.patch.object(controlsync.socket, "gethostname", return_value=host):
                self.assertEqual(controlsync.own_name(), name)

    def test_the_networks_kind_by_this_copy(self):
        path, listed = [os.path.join(self.here, *n) for n in (("control", "salt"), ("secrets.recipients",))]
        for salt, own, kind in ((True, False, "password"), (False, True, "accounts"), (False, False, "password")):      # (the last: a restored copy)
            util.write_text(listed, storemod.Store._ways_text([("control", "age1x")], "id", None, own))
            if salt:
                util.write_text(path, "x")
            elif os.path.exists(path):
                os.remove(path)
            self.assertEqual(controlsync.kind_here(self.here), kind)



class TestTheKeyInATerminal(unittest.TestCase):
    """`control join --login` in a terminal: the recovery key is the yes there too, as in Kiwi Server (backlog 719). On a real pty."""

    def run_it(self, *turns):
        """`turns`: a state the control node says, or a line that is typed. [(the key that came, was it shown)], the output."""
        import argparse
        import contextlib
        import io
        import pty
        import termios
        from kiwiserver import cli
        ours, theirs = pty.openpty()
        self.addCleanup(os.close, ours)
        tty = os.fdopen(theirs, "r")
        self.addCleanup(tty.close)
        echo = lambda: bool(termios.tcgetattr(tty)[3] & termios.ECHO)  # noqa: E731
        got, out = [], io.StringIO()

        def join(_dir, _where, name, _address, _key, said, recovery, _over, force=False):
            for x in turns:
                if isinstance(x, dict):
                    said(x)
                    self.assertEqual(recovery(), "")            # (nothing typed yet: it does not wait)
                    continue
                os.write(ours, x.encode() + b"\n")
                for _ in range(200):
                    key = recovery()
                    if key:
                        break
                    threading.Event().wait(0.01)
                got.append((key, echo()))
            os.write(ours, b"half a k")
            return name
        args = argparse.Namespace(porcelain=False, login="control.test", address=None, identity=None, force=False)
        with mock.patch.object(controlsync, "join_by_login", join), mock.patch.object(sys, "stdin", tty), contextlib.redirect_stdout(out):
            cli.control_join_login(args, "/x", "desk")
        self.assertTrue(echo())                                 # the terminal is as before, and the half line is no command in it
        import select
        self.assertEqual(select.select([tty], [], [], 0)[0], [])
        return got, out.getvalue()

    def test_a_wrong_key_then_the_right_one(self):
        asked = {"state": "asked", "page": "https://control.test/join/x", "name": "desk", "fingerprint": "ABCD"}
        got, out = self.run_it(asked, {"state": "login"}, {"state": "yes", "by": ["anna-pc", "admin", "recovery"]}, "not the key",
                               {"state": "wrong-key"}, "AGE-SECRET-KEY-1X")
        self.assertEqual(got, [("not the key", False), ("AGE-SECRET-KEY-1X", False)])
        self.assertNotIn("SECRET", out)
        self.assertEqual(out.count("recovery key: "), 2)
        self.assertIn("Or type the recovery key", out)
        self.assertIn("that is not this network's recovery key", out)
        self.assertTrue(out.endswith("joined as controller desk: the network data is in /x\n"))

    def test_the_closed_store_opens_with_it(self):
        self.assertEqual(self.run_it({"state": "closed"}, "KEY")[0], [("KEY", False)])

    def test_no_line_is_asked_where_the_key_says_nothing(self):
        got, out = self.run_it({"state": "login"}, {"state": "yes", "by": ["anna-pc"], "reason": "new-factor"})
        self.assertIn("The second factor is less than a day old.", out)
        self.assertEqual((got, "recovery key" in out), ([], False))


@unittest.skipUnless(READY, "age, fastapi or uvicorn not installed")
class TestJoinByLogin(WebBase):
    """controlsync.join_by_login against a real control page whose join is scripted (its half is tests/test_join_login.py's)."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.fleet = util.read_bytes(self.c.fleet_path)
        home, new = storemod.Store._home_runtime, os.path.realpath(os.path.join(self.tmp, "new"))       # (two computers, two memories)
        self.enterContext(mock.patch.object(storemod.Store, "_home_runtime",
                                            lambda st: home(st) + ("-new" if os.path.realpath(st.dir) == new else "")))
        self.new, self.said, self.cancelled, self.keyring = os.path.join(self.tmp, "new"), [], [], {}
        self.enterContext(mock.patch.object(controlsync, "by_address", side_effect=lambda w, a=None: (
            self.url, {"ca": "PEM", "store": self.c.store.store_id(), "pq": self.c.store.pq()})))
        self.enterContext(mock.patch.object(controlsync, "join_login", side_effect=self.login))
        self.enterContext(mock.patch.object(controlsync, "join_cancel", side_effect=lambda _api, i: self.cancelled.append(i)))
        self.enterContext(mock.patch.object(storemod, "keyring_held", side_effect=lambda s: self.keyring.get(s)))
        self.enterContext(mock.patch.object(storemod, "keyring_change", side_effect=lambda s, _h, new: self.keyring.update({s: new}) or True))

    def login(self, api, name, **_kw):
        self.key, self.public = storemod.keygen(self.c.store.pq())
        return {"name": name, "id": ID, "page": self.url + "/join/" + ID, "fingerprint": storemod.fingerprint(self.public),
                "store": self.c.store.store_id(), "key": self.key}

    def join(self, *states, **kw):
        def state(*_a):
            now = states[min(len(asked), len(states) - 1)]
            asked.append(1)
            if now == "in":
                self.c.store.add("desk", self.public)
                util.write_bytes(self.f.path + ".age", storemod.encrypt_bytes(self.c.store.recipients, self.fleet), 0o600)
            return {"state": now, "until": 0, "by": [], "reason": kw.get("reason", "")}
        asked = []
        with mock.patch.object(controlsync, "join_state", side_effect=state):
            return controlsync.join_by_login(self.new, "control.test", "desk", said=lambda w: self.said.append(w["state"]), every=0,
                                             **{k: v for k, v in kw.items() if k != "reason"})

    def test_the_login_is_the_yes_and_the_network_comes(self):
        self.assertEqual(self.join("login", "login", "yes", "in"), "desk")
        self.assertEqual(self.said, ["asked", "login", "yes"])
        self.assertTrue(os.path.isfile(os.path.join(self.new, "fleet.yaml")))
        self.assertEqual(self.keyring, {self.c.store.store_id(): self.key})
        self.assertEqual((json.loads(util.read_text(os.path.join(self.new, controlsync.REMOTE)))["name"], self.cancelled), ("desk", []))

    def test_refused_and_given_up_leave_no_key(self):
        with self.assertRaisesRegex(util.KiwiError, "no role"):
            self.join("login", "refused", reason="no-role")
        with self.assertRaisesRegex(util.KiwiError, "within the time"):
            self.join("login", "over")
        self.assertEqual(self.cancelled, [])
        with self.assertRaisesRegex(util.KiwiError, "Nothing was joined"):
            self.join("login", over=lambda: len(self.said) > 6)
        self.assertEqual(self.cancelled, [ID])
        gave_up = iter([False, True])   # (while an answer was on its way: outside review, 29 Dec 2026)
        with self.assertRaisesRegex(util.KiwiError, "Nothing was joined"), \
                mock.patch.object(controlsync, "_joined", side_effect=AssertionError):
            self.join("yes", over=lambda: next(gave_up))
        self.assertFalse(os.path.exists(self.new))          # the next try joins into this folder again
        self.assertEqual(self.keyring, {})
        self.assertFalse(os.path.exists(os.path.join(self.new, controlsync.REMOTE)))

    def test_given_up_when_it_was_in_already(self):
        """The control node has it as a controller, and only the key made here uses it: thrown away it stood there for good, and the person
        read that nothing was joined (outside review, 29 Dec 2026)."""
        gave_up = iter([False, True, True])
        self.assertEqual(self.join("in", over=lambda: next(gave_up)), "desk")
        self.assertEqual(self.keyring, {self.c.store.store_id(): self.key})
        self.assertEqual(self.cancelled, [])

    def test_a_key_that_is_here_already_is_replaced_only_when_asked(self):
        old = storemod.keygen(self.c.store.pq())[0]
        self.keyring[self.c.store.store_id()] = old
        with self.assertRaises(util.NamedError) as e:
            self.join("in")
        self.assertEqual((e.exception.name, self.said, set(self.keyring.values())), ("key-here", [], {old}))
        self.join("in", force=True)
        self.assertEqual(set(self.keyring.values()), {self.key})

    def test_a_recovery_key_typed_here(self):
        typed = ["AGE-SECRET-KEY-WRONG", "AGE-SECRET-KEY-RIGHT"]
        with mock.patch.object(controlsync, "join_recovery", side_effect=lambda _a, _i, k: k.endswith("RIGHT")) as sent:
            self.join("yes", "yes", "in", recovery=lambda: typed.pop(0) if typed else "")
        self.assertEqual([c.args[2] for c in sent.call_args_list], ["AGE-SECRET-KEY-WRONG", "AGE-SECRET-KEY-RIGHT"])
        self.assertEqual(self.said, ["asked", "wrong-key", "yes"])
