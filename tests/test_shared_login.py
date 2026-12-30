"""Both halves of a login without a password in the app: Kiwi Server's client (nodeview.py, controlsync.join_by_login) against the control
node's own (joinlogin.py), over HTTP, with accounts that answer as Kanidm does."""
import json
import os
import unittest
from unittest import mock

from test_join_login import AGE, Joins
from kiwiserver import controlsync, nodeview, store as storemod, util

HERE = "127.0.0.1"


@unittest.skipUnless(AGE, "age not installed")
class TestBothHalves(Joins):
    def setUp(self):
        super().setUp()
        self.network()
        self.enterContext(mock.patch.object(self.c, "ca_pem", return_value="PEM"))
        logs_in = self.c.accounts                   # (its places ask the accounts for their list too: nobody is in it here)
        self.c.accounts = lambda *argv, **kw: logs_in(*argv, **kw) if argv[0] == "login" else []
        self.api = controlsync.Api(self.url)

    def logs_in_at(self, page, person="mira", **more):
        """The person, in the browser of the same computer."""
        ident = page.rpartition("/")[2]
        return self.adds(ident, self.logs_in(ident, person=person, at=HERE, **more), at=HERE)

    def test_two_people_at_a_shared_computer(self):
        before = dict(self.c.controllers())
        asked = nodeview.Asking(self.api, "office-pc")
        self.assertEqual([asked.look()[0]["state"], asked.look()[1]], ["login", None])
        self.logs_in_at(asked.page)
        _state, mira = asked.look()
        self.assertEqual((mira.name, mira.role), ("mira", "admin"))
        self.assertEqual(mira.place("/controllers")["place"]["key"], "controllers")
        self.assertEqual(asked.look()[0]["state"], "over")                          # once
        mira.end()                                                                  # Switch user: first this one ends
        with self.assertRaises(nodeview.Ended):
            mira.place("/")
        asked = nodeview.Asking(self.api, "office-pc")
        with mock.patch.object(self.c, "role_of", side_effect=lambda who, **_k: "operator" if "jonas" in who else "admin"):
            self.logs_in_at(asked.page, person="jonas", groups=("operators@x",))
            jonas = asked.look()[1]
            self.assertEqual((jonas.name, jonas.role), ("jonas", "operator"))
            self.assertNotIn("/controllers", [x["to"] for x in jonas.get("/api/areas")["nav"]])
        self.assertEqual(dict(self.c.controllers()), before)

    def test_lock_and_the_same_person_again(self):
        asked = nodeview.Asking(self.api, "office-pc")
        self.logs_in_at(asked.page)
        first = asked.look()[1]
        token = first._token
        first.lock()
        with self.assertRaises(nodeview.Locked):
            first.place("/")
        asked = nodeview.Asking(self.api, "office-pc")
        self.logs_in_at(asked.page)
        second = asked.look()[1]
        self.assertIsNotNone(self.c._parts(token))
        first.end()
        self.assertIn(self.c._parts(token)[3], self.c._logged_out)                  # (a locked login is logged out too, not only locked)
        self.assertEqual(second.place("/machines")["place"]["key"], "machines")     # (the first one's end does not end it)

    def test_no_role_and_a_closed_store(self):
        asked = nodeview.Asking(self.api, "office-pc")
        self.logs_in(asked.page.rpartition("/")[2], person="kai", at=HERE, groups=("games@x",))
        got = asked.look()[0]
        self.assertEqual((got["state"], controlsync.join_why(got["reason"])), ("refused", controlsync.JOIN_WHY["no role"]))
        self.c.lock_store("mira")
        self.assertEqual(nodeview.Asking(self.api, "office-pc").look()[0]["state"], "closed")

    def test_an_own_computer_joins_by_its_persons_login_and_opens_the_store(self):
        self.sealed()
        self.factor, here, keyring = True, os.path.join(self.tmp, "desk"), {}
        said = []

        def heard(what):
            said.append(what["state"])
            if what["state"] == "login":
                self.logs_in_at(page[0])
            page[:0] = [what["page"]] if "page" in what else []
        page = []
        home, new = storemod.Store._home_runtime, os.path.realpath(here)
        with mock.patch.object(controlsync, "by_address", return_value=(self.url, {"ca": "PEM", "store": self.c.store.store_id(), "pq": self.c.store.pq()})), \
                mock.patch.object(storemod, "keyring_held", side_effect=keyring.get), \
                mock.patch.object(storemod, "keyring_change", side_effect=lambda s, _h, k: keyring.update({s: k}) or True), \
                mock.patch.object(storemod.Store, "_home_runtime", lambda st: home(st) + ("-desk" if os.path.realpath(st.dir) == new else "")):
            name = controlsync.join_by_login(here, "control.test", "desk", said=heard, every=0.05)
        self.assertEqual((name, said[:2]), ("desk", ["asked", "login"]))
        self.assertEqual(util.read_bytes(os.path.join(here, "fleet.yaml")), util.read_bytes(self.c.fleet_path))     # (its first sync)
        self.assertEqual(json.loads(util.read_text(os.path.join(here, controlsync.REMOTE)))["name"], "desk")
        key = keyring[self.c.store.store_id()]
        with mock.patch.object(controlsync, "kind_here", return_value="accounts"):
            me = controlsync.me_api(here, key)
            self.assertEqual((me["person"], me["role"], me["node"]), ("mira", "admin", "open"))
            self.c.keys_follow()
            self.c.lock_store("mira")
            self.assertTrue(controlsync.me_api(here, key)["opens"])
            self.assertEqual(controlsync.open_there(here, key), {})
            self.assertEqual(controlsync.me_api(here, key)["node"], "open")
        self.assertFalse(self.c.locked())
