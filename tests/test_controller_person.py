"""Whose a controller is (backlog 184, step 4). The owner, 19 Dec 2026: "it just says pixel 10a did it, not who"; a phone
usually has one person, a company computer can have several; "better for compliance". The audit log keeps both."""
import json
import os
import re
import sys
import unittest
import unittest.mock
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import controlsync, remote, store as storemod, timeline, ui, util  # noqa: E402

PEOPLE = [{"name": ["anna"], "displayname": ["Anna Berg"], "memberof": ["admins@id.papaya.example"]},
          {"name": ["bert"], "displayname": ["bert"], "memberof": ["operators@id.papaya.example"]}]


class WordsTest(unittest.TestCase):
    def test_the_log_names_the_person_and_keeps_the_controller(self):
        log = [{"time": "2026-12-22T09:00:00+0100", "user": "pixel", "person": "anna", "what": "reboot", "hosts": ["olive"], "job": "j1"},
               {"time": "2026-12-22T08:00:00+0100", "user": "pixel", "what": "login"}]              # (older: as it was)
        job = {"id": "j2", "action": "apply", "hosts": ["fig"], "user": "lime", "person": "bert", "state": "ok", "started": "2026-12-22T10:00:00+0100"}
        items = timeline.merge(jobs=[job], log=log)
        self.assertEqual([(i["who"], i["device"]) for i in items], [("bert", "lime"), ("anna", "pixel"), ("pixel", "")])
        rows = [r for p in ui.audit_log(items)["parts"] if p.get("title") for r in p["rows"]]
        self.assertTrue(rows[1]["sub"].endswith(" · anna"), rows[1]["sub"])
        self.assertIn("With pixel", rows[1]["info"])
        self.assertNotIn("With", rows[2].get("info") or "")

    def test_the_row_asks_once_and_the_page_offers_the_accounts(self):
        c = [{"name": "pixel", "kind": "phone", "person": "", "removable": True}, {"name": "lime", "kind": "computer", "person": "*", "me": True},
             {"name": "fig", "kind": "computer", "person": "-"}, {"name": "olive", "kind": "computer", "person": "anna"}, {"name": "recovery"}]
        net = {"side": "app", "controllers": c, "admins": {"state": "on", "people": []}}
        rows = next(p for p in ui.controllers(net)["parts"] if p.get("title") == "Controllers")["rows"]
        self.assertEqual([r["sub"] for r in rows], ["Kiwi", "Kiwi Server · shared", "Kiwi Server", "Kiwi Server · anna", "Recovery key (paper)"])
        self.assertEqual([[b["do"] for b in r.get("buttons") or []] for r in rows], [["controller-person:pixel"], [], [], [], []])
        self.assertEqual([[m["label"] for m in r.get("menu") or []] for r in rows],
                         [["Person…", "Lost or stolen…", "Remove…"], [], ["Person…"], ["Person…"], []])     # (not one's own)
        net["admins"] = {"state": "none"}                           # no accounts in this network: a name can be typed, nobody asks for one
        rows = next(p for p in ui.controllers(net)["parts"] if p.get("title") == "Controllers")["rows"]
        self.assertEqual([m["label"] for m in rows[0]["menu"]], ["Person…", "Lost or stolen…", "Remove…"])
        self.assertEqual([r.get("buttons") for r in rows if r.get("buttons")], [])
        opts = lambda *a, **k: [o["value"] for o in ui.controller_person_place(*a, **k)["parts"][0]["parts"][0]["rows"][0]["field"]["options"]]     # noqa: E731
        people = ui.account_people(PEOPLE)
        self.assertEqual(opts("lime", "", people), ["", "anna", "bert", "*", "-"])
        self.assertEqual(opts("pixel", "gone", people, phone=True), ["anna", "bert", "gone", "-"])      # (its account was removed)

    def test_a_shared_one_has_admin_here(self):
        c = [{"name": "lime", "kind": "computer", "person": "*", "admin_here": True}, {"name": "fig", "kind": "computer", "person": "*", "admin_here": False}]
        rows = next(p for p in ui.controllers({"side": "page", "controllers": c, "admins": {"state": "on"}})["parts"] if p.get("title") == "Controllers")["rows"]
        self.assertEqual([r["sub"] for r in rows], ["Kiwi Server · shared · admin here", "Kiwi Server · shared"])
        place = lambda *a, **k: ui.controller_person_place("lime", *a, **k)["parts"]     # noqa: E731
        self.assertEqual(len(place("anna", [], admin_here=False)), 1)               # (anna's: her role counts)
        self.assertEqual(len(place("*", [])), 1)                                    # (not known here: not drawn)
        off, on = place("*", [], admin_here=False)[1]["rows"][0], place("*", [], admin_here=True)[1]["rows"][0]
        self.assertEqual((off["title"], off["switch"]["on"], off["switch"]["do"]), ("Admin here", False, "controller-admin:on:lime"))
        self.assertEqual((on["switch"]["on"], on["switch"]["do"], on["switch"]["ask"]), (True, "controller-admin:off:lime", None))
        self.assertEqual(off["switch"]["ask"][0], "Allow admin work on lime?")
        mine = place("*", [], admin_here=True, mine=True)[1]["rows"][0]             # the controller itself: said, no switch
        self.assertEqual((mine.get("switch"), mine["sub"]), (None, "On. Set on another controller"))

    def test_the_command_line_sets_admin_here(self):
        calls = []

        class Api:
            def call(self, method, path, body=None):
                calls.append((method, path, body))
                return 200, {"controllers": [{"name": "lime", "person": "*", "admin_here": body["on"]}]}
        with unittest.mock.patch.object(controlsync, "api_for", lambda fleet_dir, key=None: (Api(), "key")):
            self.assertEqual(controlsync.controllers_api("/n", admin_here=("lime", True))[0]["admin_here"], True)
            self.assertEqual(controlsync.controllers_api("/n", admin_here=("lime", False))[0]["admin_here"], False)
        self.assertEqual(calls, [("POST", "/api/controllers/lime/admin-here", {"on": True}), ("POST", "/api/controllers/lime/admin-here", {"on": False})])

    def test_who_is_logged_in_here(self):
        had = {k: os.environ.pop(k, None) for k in ("SUDO_USER", "LOGNAME")}
        try:
            for name, said in (("Anna@id.papaya.example", "anna"), ("root", ""), ("a b", "")):
                os.environ["LOGNAME"] = name
                self.assertEqual(controlsync.logged_in(), said)
        finally:
            os.environ.pop("LOGNAME", None)
            os.environ.update({k: v for k, v in had.items() if v is not None})


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class PersonTest(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.c.has_accounts, self.c.accounts_read = (lambda: True), (lambda *a: PEOPLE)
        for name in ("pixel", "lime"):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
        self.c.note_kind("pixel", "phone")
        self.c.role_note("anna", "admins", True)
        self.c.role_note("bert", "operators", True)

    def call(self, who, method, path, body=None, logged_in=""):
        headers = {"Authorization": "Bearer " + self.c._controller_token(who), "Content-Type": "application/json"}
        if logged_in:
            headers["X-Kiwi-Person"] = logged_in
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def last(self, n=1):
        return [(e["user"], e.get("person"), e["what"]) for e in self.c.audit_tail(n + 12) if "the secret store" not in e["what"]][:n]

    def test_an_admin_can_make_their_own_reset_link_without_a_page_login(self):
        for device in ("lime", "pixel"):
            self.c.set_person(device, "anna")
        self.c.logout(self.cookie.partition("=")[2])
        self.assertFalse(self.c.locked())
        link = {"name": "anna", "link": "https://id.example/reset/once"}
        self.c.kiwi = [sys.executable, "-c", "import sys; assert sys.argv[3:] == ['link', 'anna']; print(%r)" % json.dumps(link)]
        for device in ("lime", "pixel"):
            status, out = self.call(device, "POST", "/api/v1/accounts", {"op": "link", "name": "anna"})
            self.assertEqual(status, 200, out)
            self.assertEqual(out["shown"]["value"], link["link"])
            self.assertEqual(self.last(), [(device, "anna", "accounts: link")])
        self.assertNotIn(link["link"], str(self.c.audit_tail(10)))

        # Kiwi Server runs the command itself, with this computer's open copy of the network.
        self.fleet({"defaults": self.base_defaults(), "hosts": {"mango": {"role": "node",
                    "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"},
                    "node": {"modules": ["reverse-proxy", "accounts"], "vpn": False}}}})
        with unittest.mock.patch.object(remote, "reach", return_value="mango"), \
                unittest.mock.patch.object(remote, "run", return_value=json.dumps(link).encode()) as run:
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "anna")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), link)
        self.assertTrue(run.call_args.args[1].endswith("reset anna"))

    def test_a_phone_is_annas(self):
        self.c.audit("pixel", "before")
        self.c.set_person("lime", "anna")                       # (the first one, on the page: tests/test_may.py)
        status, out = self.call("lime", "POST", "/api/controllers/pixel/person", {"person": "anna"})
        self.assertEqual((status, {c["name"]: c.get("person") for c in out["controllers"]}["pixel"]), (200, "anna"))
        self.assertEqual(self.last(), [("lime", "anna", "pixel: anna's")])
        self.c.audit("pixel", "after")
        self.assertEqual(self.last(5), [("pixel", "anna", "after"), ("lime", "anna", "pixel: anna's"),
                                        ("admin", None, "controllers' roles on"), ("admin", None, "lime: anna's"),
                                        ("pixel", None, "before")])
        jid = self.c.start("status", [], user="pixel", wait=True)
        self.assertEqual((self.c.job(jid)["user"], self.c.job(jid)["person"]), ("pixel", "anna"))
        self.assertEqual(next(j for j in self.call("lime", "GET", "/api/jobs")[1]["jobs"] if j["id"] == jid)["person"], "anna")
        # removed: whoever gets the name next is asked anew
        self.c.remove("pixel", "lime")
        self.assertEqual(self.c.controller_persons(), {"lime": "anna"})

    def test_a_shared_computer_says_who_is_logged_in(self):
        """...and is an operator at most by it (tests/test_may.py): what it does there, the audit log names its person for."""
        has_it = lambda who, said="": self.call(who, "POST", "/api/v1/ack", {"key": "machine:olive"}, said)     # noqa: E731
        self.c.set_person("lime", "*")
        self.assertEqual(has_it("lime", "bert")[0], 200)
        self.assertEqual(self.last(), [("lime", "bert", "has it: olive")])
        self.assertEqual(has_it("lime", "anna")[0], 200)
        self.assertEqual(self.last(), [("lime", "anna", "has it: olive")])
        self.assertEqual(has_it("lime")[0], 403)                                # (it says nobody: no role)
        self.assertEqual(has_it("lime", 'x"<script>')[0], 403)                  # (no account's name: nobody)
        self.assertEqual(self.last(), [("lime", "anna", "has it: olive")])
        self.c.set_person("pixel", "anna")
        self.assertEqual(has_it("pixel", "bert")[0], 200)                       # (pixel is anna's, whatever it says)
        self.assertEqual(self.last(), [("pixel", "anna", "has it: olive")])
        self.assertEqual(self.call("pixel", "POST", "/api/controllers/pixel/person", {"person": "bert"})[0], 400)      # not its own
        self.assertEqual(self.c.controller_persons()["pixel"], "anna")

    def test_what_is_refused(self):
        self.assertEqual(self.call("lime", "POST", "/api/controllers/olive/person", {"person": "anna"})[0], 404)
        self.assertEqual(self.call("lime", "POST", "/api/controllers/recovery/person", {"person": "anna"})[0], 404)
        self.assertEqual(self.call("lime", "POST", "/api/controllers/pixel/person", {"person": "an na"})[0], 400)
        with self.assertRaises(util.KiwiError):
            self.c.set_person("control", "anna")

    def test_controller_choices_while_accounts_are_down(self):
        self.c.set_person("lime", "caro")
        self.c.set_person("pixel", "-")
        with unittest.mock.patch.object(self.c, "accounts_read", side_effect=util.KiwiError("offline")):
            self.assertIn("/controllers/pixel/person", self.ask("/controllers?look=shared")[1])
            page = self.ask("/controllers/pixel/person")[1]
            for name in ("anna", "bert", "caro"):
                self.assertIn('value="%s"' % name, page)
            self.assertNotIn("Anna Berg", page)
            status, add_admin = self.ask("/controllers/admins")
            self.assertEqual(status, 200)
            self.assertNotIn("caro", add_admin)
        self.c.set_person("lime", "anna")
        with unittest.mock.patch.object(self.c, "accounts_wait", return_value="mango"):
            status, out = self.call("lime", "GET", "/api/controllers")
            self.assertEqual(status, 200)
            self.assertEqual(out["admins"]["all"], [{"name": "anna"}, {"name": "bert"}])
        self.assertEqual(self.call("lime", "GET", "/api/controllers")[1]["admins"]["all"], ui.account_people(PEOPLE))
        with unittest.mock.patch.object(self.c, "accounts_read", side_effect=TimeoutError()):
            self.assertEqual(self.c.admins()["all"], [{"name": "anna"}, {"name": "bert"}])
        with unittest.mock.patch.object(self.c, "accounts_read", return_value=None):
            self.assertEqual(self.c.admins()["all"], [{"name": "anna"}, {"name": "bert"}])
        with unittest.mock.patch.object(self.c, "accounts_read", return_value=[]):
            self.assertEqual(self.c.admins()["all"], [])

    def test_device_add_cannot_approve_a_controller_by_name(self):
        c = self.c
        c.set_person("lime", "anna")
        c._roles_limited = {"anna": [c._key_sums()["lime"]]}
        with unittest.mock.patch.object(c, "devices", return_value=["pixel"]), \
                unittest.mock.patch.object(c, "add_device", return_value=""), unittest.mock.patch.object(c, "device_said", return_value=""):
            c.add_one("vpn", "pixel", person="anna")
            self.assertFalse(c.role_of("pixel", controller=True))
            c.set_person("pixel", "anna", "account:bert")
            self.assertFalse(c.role_of("pixel", controller=True))
            c.persons().set("pixel", "anna")
            self.assertEqual(c.role_of("pixel", controller=True), "admin")

    def test_only_admin_saves_can_extend_the_restored_roles(self):
        c = self.c
        c.set_person("lime", "anna")
        c.role_note("caro", "viewers", True)
        c._roles_limited = {"anna": [c._key_sums()["lime"]], "bert": []}
        before = json.loads(util.read_text(c._roles_file()))
        path, key = "/api/controllers/pixel/person", c._key_sums()["pixel"]
        self.assertEqual(self.call("lime", "POST", path, {"person": "bert"})[0], 200)
        self.assertEqual(c.role_of("pixel", controller=True), "operator")
        self.assertEqual(json.loads(util.read_text(c._roles_file())), dict(before, limited=c._roles_limited))
        for person in ("bert", "caro"):
            c.set_person("pixel", person)
            self.assertEqual(self.call("pixel", "POST", "/api/controllers/lime/person", {"person": "bert"})[0], 403)
            self.assertNotIn(c._key_sums()["lime"], c._roles_limited["bert"])
        self.assertNotIn(key, c._roles_limited["bert"])
        page = self.ask("/controllers/pixel/person")[1]
        csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        self.assertEqual(self.ask("/controllers/person", {"name": "pixel", "person": "anna", "csrf": csrf})[0], 303)
        self.assertIn(key, c._roles_limited["anna"])
        self.assertEqual(c.role_of("pixel", controller=True), "admin")

    def test_the_page(self):
        status, body = self.ask("/controllers?look=shared")
        self.assertIn("Set person…", body)
        status, body = self.ask("/controllers/pixel/person")
        self.assertEqual(status, 200)
        for words in ("Used by", "anna (Anna Berg)", "Nobody: its own name"):
            self.assertIn(words, body)
        self.assertNotIn("whoever is logged in", body)              # (a phone is no shared computer)
        self.assertIn("whoever is logged in", self.ask("/controllers/lime/person")[1])
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        status, where = self.ask("/controllers/person", {"name": "pixel", "person": "anna", "csrf": csrf})
        self.assertEqual((status, where.partition("?answer=")[0]), (303, "/controllers"))
        self.assertEqual(self.c.controller_persons(), {"pixel": "anna"})
        self.assertIn("Kiwi · anna", self.ask("/controllers?look=shared")[1])
        # a shared computer has its "Admin here" under it: off, turned on with the page's own form
        self.assertNotIn("Admin here", self.ask("/controllers/pixel/person")[1])
        status, where = self.ask("/controllers/person", {"name": "lime", "person": "*", "csrf": csrf})
        self.assertEqual((status, where.partition("?answer=")[0]), (303, "/controllers"))
        status, body = self.ask("/controllers/lime/person")
        self.assertIn("Admin here", body)
        self.assertIn('role="switch" aria-checked="false"', body)
        status, where = self.ask("/controllers/admin-here", {"name": "lime", "on": "on", "csrf": csrf})
        self.assertEqual((status, where.partition("?answer=")[0]), (303, "/controllers/lime/person"))
        self.assertEqual(self.c.admin_here(), {"lime"})
        self.assertIn('role="switch" aria-checked="true"', self.ask("/controllers/lime/person")[1])
        self.assertIn(" · shared · admin here", self.ask("/controllers?look=shared")[1])
        self.assertEqual(self.ask("/controllers/admin-here", {"name": "lime", "on": "on"})[0], 303)       # (no csrf: the login page)
        self.assertEqual(self.ask("/controllers/admin-here", {"name": "lime", "on": "off", "csrf": csrf})[0], 303)
        self.assertEqual(self.c.admin_here(), set())
        self.assertEqual(self.ask("/controllers/recovery-not/person")[0], 303)


if __name__ == "__main__":
    unittest.main()
