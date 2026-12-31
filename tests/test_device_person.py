"""Whose a device is (backlog 742, step 2): a name at a phone or a desktop, an account's or one that is typed, so that what is
somebody's goes when they leave. In a network with one admin and no accounts nobody is asked."""
import json
import os
import sys
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import addone, control as controlmod, fleetstate, machtable, persons, store as storemod, ui, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PEOPLE = [{"name": ["anna"], "displayname": ["Anna Berg"], "memberof": ["admins@id.papaya.example"], "uuid": ["0a"]},
          {"name": ["bert"], "displayname": ["bert"], "memberof": ["operators@id.papaya.example"], "uuid": ["0b"]},
          {"name": ["carla"], "displayname": ["Carla"], "memberof": [], "uuid": ["0c"]}]


class FieldTest(unittest.TestCase):
    def fields(self, way, people):
        return {f["name"]: f for f in addone.fields(way, people=people)}

    def test_only_a_network_with_persons_is_asked(self):
        for way in addone.ROUTES:
            self.assertNotIn("person", self.fields(way, None))
        typed = self.fields("phone", {"accounts": False, "names": [("bert", "bert")], "mine": ""})["person"]
        self.assertEqual((typed["type"], typed["suggestions"], typed["required"]), ("text", ["bert"], False))
        f = self.fields("vpn", {"accounts": True, "names": [("anna", "anna (Anna Berg)")], "mine": "anna"})["person"]
        self.assertEqual((f["default"], [c["value"] for c in f["choices"]], f["choices"][0]["label"]), ("", ["", "anna"], "Nobody"))

    def test_a_controller_is_asked(self):
        ask = lambda **p: addone.person_field(dict({"accounts": True, "names": [("anna", "anna")], "mine": ""}, **p), controller=True)[0]      # noqa: E731
        self.assertEqual((ask()["required"], [c["value"] for c in ask()["choices"]]), (True, ["", "anna", "*", "-"]))
        self.assertEqual((ask(mine="anna")["default"], [c["value"] for c in ask(mine="anna")["choices"]]), ("anna", ["anna", "*", "-"]))
        self.assertEqual(ask(accounts=False)["required"], False)
        parts = ui.add_controller_place({"accounts": True, "names": [("anna", "anna")], "mine": "anna"})["parts"]
        self.assertEqual((parts[0]["do"], parts[0]["buttons"][0]["label"]), ("add-controller-make", "Make invite"))

    def test_the_rows_say_whose(self):
        d = {"name": "berts-pixel", "address": "10.8.0.7", "groups": ["family"], "group": "family", "split": True, "person": "bert"}
        r = ui.device_row(d)
        self.assertEqual((r["sub"], [m["line"] for m in r["menu"] if m["label"] == "Person…"]), ("bert", ["Whose it is: bert"]))
        self.assertNotIn("Person…", [m["label"] for m in ui.device_row(dict(d, name="berts-pixel-join"))["menu"]])
        desk = ui.desktop_row({"name": "berts-pc", "report": None, "kind": "", "person": "bert"})
        self.assertEqual((desk["sub"], "device-person:berts-pc" in [m["do"] for m in desk["menu"]]), ("bert", True))
        place = ui.device_person_place("berts-pixel", "bert", None, {"controllers": ["berts-thinkpad"], "devices": ["berts-pixel", "berts-thinkpad"]})
        self.assertEqual([(x["title"], x["sub"]) for x in place["parts"][1]["rows"]], [("berts-thinkpad", "Controller"), ("berts-pixel", "Device")])
        self.assertEqual(place["parts"][1]["buttons"][0]["do"], "account-offboard:bert")

    def test_the_record(self):
        whose = {"controllers": {"berts-thinkpad": {"person": "bert", "device": {"name": "berts-tp"}}, "pc": {"person": "*"}},
                 "devices": {"berts-pixel": {"person": "bert"}, "odd": 7, "none": {"person": ""}}}
        self.assertEqual(machtable.persons_of(whose), {"berts-pixel": "bert", "berts-thinkpad": "bert", "berts-tp": "bert"})
        self.assertTrue(persons.forget(whose, "berts-pixel"))
        self.assertFalse(persons.forget(whose, "berts-pixel"))
        self.assertEqual(persons.record({"controllers": {}, "devices": []}), {})


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class PersonsTest(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.folder = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(self.folder, exist_ok=True)
        for name in ("berts-pixel", "tablet"):
            util.write_text(os.path.join(self.folder, name + ".conf"), "[Interface]\nPrivateKey = x\nAddress = 10.8.0.9/32\n")
        for name in ("thinkpad", "annas-pc"):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
        self.p = self.c.persons()

    def accounts(self, people=PEOPLE):
        self.people = people
        self.c.has_accounts, self.c.accounts_read, self.c.accounts_wait = (lambda: True), (lambda *a: self.people), (lambda *a: "")
        self.c.role_note("anna", "admins", True)
        self.c.role_note("bert", "operators", True)

    def call(self, who, method, path, body=None):
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers={
            "Authorization": "Bearer " + self.c._controller_token(who), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_accounts_that_are_not_set_up_yet_give_and_take_no_role(self):
        """A network that is being set up has the Accounts app in a machine's settings and nobody's account: a phone made for ben came in
        without any role, and a person said on the page turned the roles on for every controller (31 Dec 2026)."""
        papaya = {"name": "papaya", "modules": ["accounts"], "phase": "install"}
        real, state = self.c.fleet_info, os.path.join(self.c.fleet_dir, fleetstate.FILE)
        self.c.fleet_info = lambda *a, **kw: dict(real(*a, **kw) or {}, hosts=[papaya])
        self.c.accounts_read = mock.Mock(side_effect=KiwiError("papaya is not installed"))
        kept = util.read_text(state) if os.path.isfile(state) else "{}"
        self.assertEqual((self.c.has_accounts(), self.c.accounts_give()), (True, False))
        # that is sure, or it does not count: installed once, though its settings have an error now; a record that cannot be read
        for phase in ("invalid", "enroll", "install"):
            papaya["phase"] = phase
            for text, gives in ((json.dumps({"applied": {"papaya": 1767139200}}), True), ("{", True), (json.dumps({"applied": {"lime": 1}}), False)):
                util.write_text(state, text, 0o600)
                self.assertEqual(self.c.accounts_give(), gives, (phase, text))
        util.write_text(state, kept, 0o600)
        self.p.set("berts-pixel", "ben")
        self.assertEqual(self.p.checked("ben", controller=True), "ben")
        with self.c.lock:
            self.c._let_in("evas-phone", storemod.keygen(self.c.store.pq())[1], {"whose": "ben"})
        self.c.set_person("thinkpad", "ben")
        with self.assertRaisesRegex(KiwiError, "roles need the Accounts app"):
            self.c.set_roles(True)
        self.assertFalse(self.c.roles_on())
        self.assertEqual({n: self.c.controller_persons().get(n) for n in ("evas-phone", "thinkpad")}, {"evas-phone": "ben", "thinkpad": "ben"})
        for name in ("evas-phone", "thinkpad", "annas-pc"):
            self.assertIn(name, dict(self.c.store.ways()))
            self.assertEqual(self.call(name, "GET", "/api/controllers")[0], 200, name)
        # set up: from now on an account's groups say it, and the one who sets the first person has to be an admin by them
        self.accounts()
        self.assertTrue(self.c.accounts_give())
        self.c.set_person("thinkpad", "anna")
        self.assertTrue(self.c.roles_on())
        self.assertNotEqual(self.call("evas-phone", "GET", "/api/controllers")[0], 200)

    def test_a_controller_let_in_while_installed_accounts_are_silent_gets_its_role_when_they_answer(self):
        """Installed accounts that do not answer yet say nobody's groups: a new controller has no role, not every right, and needs nobody's
        hand once they do answer."""
        self.accounts()
        read, self.c.accounts_read = self.c.accounts_read, mock.Mock(side_effect=KiwiError("no answer"))
        with self.c.lock:
            self.c._let_in("evas-phone", storemod.keygen(self.c.store.pq())[1], {"whose": "eva"})
        self.assertEqual(self.c.controller_persons().get("evas-phone"), "eva")
        with self.assertRaises(KiwiError):
            self.c.roles_tick(now=True)
        self.assertNotEqual(self.call("evas-phone", "GET", "/api/controllers")[0], 200)
        self.people = PEOPLE + [{"name": ["eva"], "displayname": ["Eva"], "memberof": ["admins@id.papaya.example"], "uuid": ["0e"]}]
        self.c.accounts_read = read
        self.c.roles_tick(now=True)
        self.assertEqual(self.c.role_of("evas-phone", controller=True), "admin")
        self.assertEqual(self.call("evas-phone", "GET", "/api/controllers")[0], 200)

    def test_one_admin_without_accounts_gets_no_question(self):
        self.assertFalse(self.p.asks())
        self.assertEqual((self.p.choices(), self.p.choices("thinkpad", controller=True)), (None, None))
        self.assertNotIn('name="person"', self.ask("/add?kind=phone")[1])
        self.assertIn('action="/controllers/invite"', self.ask("/controllers?look=shared")[1])
        self.assertEqual(self.ask("/controllers/add")[0], 303)
        # a name typed once at a device's own page, and it is offered from then on
        self.p.set("berts-pixel", " Bert ")
        self.assertEqual(self.p.choices()["names"], [("bert", "bert")])
        page = self.ask("/add?kind=phone")[1]
        self.assertIn('name="person"', page)
        self.assertIn('<option value="bert">', page)
        self.assertIn('href="/controllers/add"', self.ask("/controllers?look=shared")[1])
        self.assertIn("Make invite", self.ask("/controllers/add")[1])
        self.assertIn(("admin", "the device berts-pixel: bert's"), [(e["user"], e["what"]) for e in self.c.audit_tail(5)])

    def test_a_name_goes_with_its_device(self):
        self.p.set("berts-pixel", "bert")
        self.p.set("tablet", "bert")
        self.assertEqual(self.p.theirs("bert"), {"controllers": [], "devices": ["berts-pixel", "tablet"]})
        fleet = types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.c.fleet_dir, p))
        controlmod.Control.device_removed(fleet, "berts-pixel")
        self.assertEqual(self.p.of_devices(), {"tablet": "bert"})
        self.p.set("tablet", "")
        self.assertEqual((self.p.of_devices(), self.p.named()), ({}, []))
        for name, person, why in (("nothing-there", "bert", "no device called"), ("tablet", "Bert Lang", "person's name")):
            with self.assertRaisesRegex(util.KiwiError, why):
                self.p.set(name, person)

    def test_a_controllers_own_phone_is_its_persons(self):
        util.write_text(os.path.join(self.folder, "thinkpad.conf"), "[Interface]\nPrivateKey = x\n")
        self.p.set("thinkpad", "bert")                                          # (said at the controller, once)
        self.assertEqual(self.c.controller_persons(), {"thinkpad": "bert"})
        self.assertEqual(self.p.theirs("bert"), {"controllers": ["thinkpad"], "devices": ["thinkpad"]})
        self.assertEqual(next(r["person"] for r in self.c.device_rows() if r["name"] == "thinkpad"), "bert")

    def test_the_accounts_are_the_choice(self):
        self.accounts()
        got = self.p.choices("account:anna")
        self.assertEqual([n for n, _l in got["names"]], ["anna", "bert", "carla"])
        self.assertEqual([n for n, _l in self.p.choices("account:anna", controller=True)["names"]], ["anna", "bert"])       # (carla has no role)
        self.assertEqual(self.p.choices("account:anna", controller=True)["mine"], "anna")
        with self.assertRaisesRegex(util.KiwiError, "no account called bertt"):
            self.p.set("tablet", "bertt")
        with self.assertRaisesRegex(util.KiwiError, "carla has no role"):
            self.p.checked("carla", controller=True)
        self.p.set("tablet", "carla")
        # her account is deleted: the name stays, and is offered; another person who gets that name later has nothing of it
        self.c._persons_ids({"carla": "0c"})
        self.people = PEOPLE[:2]
        self.assertEqual((self.p.of_devices(), self.p.choices()["names"][-1][0]), ({"tablet": "carla"}, "carla"))
        self.c._persons_ids({"carla": "99"})
        self.assertEqual(self.p.of_devices(), {})

    def test_a_device_that_is_gone_asks_nothing(self):
        """Its name stays in the record: Add controller asked for the person, had nobody to offer, and led back to where it stood."""
        whose = self.c.persons()
        self.c._whose_put(lambda got: got.setdefault("devices", {}).update({"old-phone": {"person": "bert"}}))
        self.assertEqual((whose.asks(), whose.choices()), (False, None))

    def test_a_computer_that_manages_may_be_shared(self):
        """`shared` and `nobody` are said of the controller: the device was made, and then refused for that word."""
        for word in (self.c.SHARED, self.c.NOBODY):
            made = []
            with mock.patch.object(self.c, "group_choices", return_value=[]), mock.patch.object(addone, "manage_refused", return_value=""), \
                    mock.patch.object(self.c, "add_device", side_effect=lambda name, *a, **k: made.append(name) or "[Interface]"), \
                    mock.patch.object(self.c, "device_said", return_value=""), mock.patch.object(self.c, "new_invite", return_value="kiwi://x") as invite:
                got = self.c.add_one("vpn", "office-pc", manage=True, person=word)
            self.assertEqual((got["invite"], made, invite.call_args.kwargs["meta"]), ("kiwi://x", ["office-pc"], {"as": "office-pc", "whose": word}))

    def test_an_invite_says_whose_the_controller_is(self):
        """Backlog 742: joining did not ask, and an offboarding found no controller. The account's role counts from the join on, and
        nobody else's controller loses anything by it."""
        self.accounts()
        url = "https://papaya.example"

        def join(person, name):
            link = self.c.invite_for(url, person, "account:anna") if person != "none" else self.c.new_invite(url, "admin")
            return self.c.join(link.split("#join=")[1], name, storemod.keygen(self.c.store.pq())[1], address="10.8.0.50")
        self.c.role_note("anna", "admins", True)
        for person, name in (("bert", "berts-pc"), ("*", "office-pc"), ("-", "kiosk"), ("anna", "annas-new")):
            self.assertEqual(join(person, name), name)
        self.assertEqual(self.c.controller_persons(), {"berts-pc": "bert", "office-pc": "*", "kiosk": "-", "annas-new": "anna"})
        self.assertIsNone(self.c._whose().get("roles"))
        role = lambda n: self.c.role_of(n, controller=True)      # noqa: E731
        self.assertEqual([role(n) for n in ("berts-pc", "annas-new", "thinkpad")], ["operator", "admin", "admin"])
        ways = dict(self.c.store.ways())
        self.assertEqual(("berts-pc" in ways, "annas-new" in ways), (False, True))          # (an operator's opens no store)
        self.assertIn("berts-pc: bert's", [e["what"] for e in self.c.audit_tail(20)])
        self.c.invite_for(url, "bert", "account:anna")
        self.c.withdraw_invites_of("berts-pc", "bert")
        self.assertEqual(self.c.invites_out(), [])                                          # (theirs, whoever made it)

    def test_without_accounts_a_controllers_name_takes_no_role(self):
        self.p.set("tablet", "bert")
        code = self.c.invite_for("https://papaya.example", "bert").split("#join=")[1]
        self.assertEqual(self.c.join(code, "berts-pc", storemod.keygen(self.c.store.pq())[1], address="10.8.0.50"), "berts-pc")
        self.assertEqual((self.c.controller_persons(), self.c.role_of("berts-pc", controller=True)), ({"berts-pc": "bert"}, "admin"))
        self.assertIn("berts-pc", dict(self.c.store.ways()))

    def test_two_controllers_say_whose_each_other_is(self):
        """The lab of 30 Dec 2026 (L7): without a person at either, both refused the other, and only the control page could."""
        self.accounts()
        self.assertEqual(self.call("thinkpad", "POST", "/api/controllers/annas-pc/person", {"person": "anna"})[0], 200)
        self.assertIsNone(self.c._whose().get("roles"))                         # (thinkpad would have none)
        self.assertEqual(self.call("thinkpad", "POST", "/api/controllers/thinkpad/person", {"person": "anna"})[0], 400)
        self.assertEqual(self.call("annas-pc", "POST", "/api/controllers/thinkpad/person", {"person": "bert"})[0], 200)
        self.assertEqual((self.c.controller_persons(), self.c._whose()["roles"]), ({"annas-pc": "anna", "thinkpad": "bert"}, True))

    def test_the_only_controller_says_its_own(self):
        for name in [n for n, _k in self.c.controllers() if n not in storemod.OWN_WAYS + ("thinkpad",)]:
            self.c.remove(name)
        self.assertEqual(self.call("thinkpad", "POST", "/api/controllers/thinkpad/person", {"person": "anna"})[0], 200)
        self.assertEqual(self.c.controller_persons(), {"thinkpad": "anna"})
        self.assertEqual(self.call("thinkpad", "POST", "/api/controllers/thinkpad/person", {"person": "bert"})[0], 400)     # (once)

    def test_the_api_and_the_pages(self):
        self.accounts()
        status, out = self.call("thinkpad", "PUT", "/api/devices/tablet", {"person": "bert"})
        self.assertEqual((status, self.p.of_devices()), (200, {"tablet": "bert"}))
        self.assertEqual(self.call("thinkpad", "PUT", "/api/devices/tablet", {"person": 7})[0], 400)
        self.assertEqual(self.call("thinkpad", "PUT", "/api/devices/none", {"person": "bert"})[0], 404)
        status, out = self.call("thinkpad", "GET", "/api/persons")
        self.assertEqual([(p["name"], p["account"], p["devices"]) for p in out["persons"]], [("anna", True, []), ("bert", True, ["tablet"]), ("carla", True, [])])
        self.assertIn("Offboard bert", self.ask("/devices/tablet/person")[1])
        csrf = self.c.csrf(self.cookie.partition("=")[2])
        self.assertEqual(self.ask("/devices/person", {"name": "tablet", "person": "", "csrf": csrf})[0], 303)
        self.assertEqual(self.p.of_devices(), {})
        self.assertEqual(self.ask("/devices/none/person")[0], 303)
        self.assertEqual(self.call("thinkpad", "POST", "/api/invite", {"person": "bert"})[0], 200)
        self.assertEqual(self.call("thinkpad", "POST", "/api/invite", {"person": "nobody-here"})[0], 409)


if __name__ == "__main__":
    unittest.main()
