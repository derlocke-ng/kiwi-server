"""One reset link for an existing account, from Accounts or a joined computer."""
import json
import os
import sys
import unittest
from unittest import mock

import test_controller_person as controllers
import test_device_person as devices
from test_kiwiserver import WebBase, _have_web, have
from kiwiserver import cli, control, controlsync, remote, store, ui, util


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age and the web modules required")
class ResetLinkTest(WebBase):
    call = controllers.PersonTest.call
    answer = {"name": "bert", "link": "https://id.example/reset?token=once"}

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.csrf = self.c.csrf(self.cookie.partition("=")[2])
        self.people = list(devices.PEOPLE)
        self.c.has_accounts = lambda: True
        self.c.accounts_wait = lambda *a: ""
        self.c.accounts_read = lambda op, *a: self.people if op == "list" else []
        self.c.roles_read()
        for device, person in (("laptop", "anna"), ("pixel", "bert")):
            self.c.store.add(device, store.keygen(self.c.store.pq())[1])
            self.c.set_person(device, person)
        self.c.kiwi = [sys.executable, "-c", "import sys; print(%r if sys.argv[3] in ('create', 'link') else %r)" % (
            json.dumps(self.answer), json.dumps(dict(required=False, second_factor=True)))]

    def test_short_words_and_long_names(self):
        name = "a" * 32
        self.c.accounts("link", "bert", user="account:" + name)
        line, = self.c.odd("pixel")
        self.assertEqual(line["text"], "%s made a reset link for your account, %s." % (name, util.at(line["at"], "%H:%M, %d %b")))
        row, = ui.new_devices({"odd": [line]}, overview=True)[0]["rows"]
        self.assertLessEqual(len(row["title"].split()), 3)
        self.assertLessEqual(len(row["sub"]), 50)
        self.assertIn(line["text"], (row["sub"], row.get("value")))
        self.assertLessEqual(len(line["text"]), 140)
        for warning in ("", "We could not tell the person."):
            self.c.accounts = mock.Mock(return_value=dict(self.answer, name=name, warning=warning))
            shown = self.call("laptop", "POST", "/api/accounts", {"op": "link", "name": name})[1]["shown"]
            self.assertLessEqual(len(shown["title"].split()), 3)
            for key in ("text", "note"):
                self.assertLessEqual(len(shown[key]), 50)
                self.assertTrue(shown[key].endswith("."))
            self.assertIn(name, shown["text"])
            self.assertEqual((shown.get("warning", ""), shown["note"]), (warning, ui.LINK_NOTE))
            once = ui.once_of({}, shown)["shown_once"][0]       # (Kiwi marks it, and the day stays said beside it)
            self.assertEqual((once.get("warning", ""), once["note"]), (warning, ui.LINK_NOTE))

    def test_api_choice(self):
        self.c.accounts = mock.Mock(return_value=self.answer)
        def post(**fields):
            return self.call("laptop", "POST", "/api/v1/accounts", dict(op="link", name="bert", **fields))
        for value in (0, 1, None, "false", "true", [], {}):
            self.assertEqual(post(tell=value)[0], 400, value)
        self.assertEqual(self.call("laptop", "POST", "/api/accounts", {"op": "link", "name": "--public"})[0], 400)
        self.c.accounts.assert_not_called()
        for fields, extra in (({}, []), ({"tell": False}, ["--no-tell"]), ({"tell": True}, [])):
            status, out = post(**fields)
            self.assertEqual((status, out["shown"]["value"]), (200, self.answer["link"]))
            self.c.accounts.assert_called_with("link", "bert", *extra, user="laptop")

    def test_page_choice(self):
        self.c.accounts = mock.Mock(return_value=self.answer)
        for look in ("", "?look=classic"):
            self.assertIn('href="/accounts/link/bert"', self.ask("/accounts" + look)[1])
        page = self.ask("/accounts/link/bert")[1]
        for part in ('action="/accounts/link"', 'name="tell" value="1" checked', "Tell the person", 'name="name" value="bert"'):
            self.assertIn(part, page)
        self.assertEqual(self.call("laptop", "POST", "/api/act", {"do": "account-link:bert"})[1]["href"], "/accounts/link/bert")
        make = self.call("laptop", "POST", "/api/act", {"do": "account-link-make:bert"})[1]
        self.assertEqual((make["post"], make["fields"]), ("/accounts/link", {"choice": "1", "name": "bert"}))
        self.c.accounts.assert_not_called()
        for fields, extra in (({}, []), ({"choice": "1"}, ["--no-tell"]), ({"choice": "1", "tell": "1"}, []), ({"choice": "1", "tell": "true"}, []),
                              ({"choice": "1", "tell": "false"}, ["--no-tell"])):
            self.assertIn("token=once", self.ask("/accounts/link", dict(name="bert", csrf=self.csrf, **fields))[1])
            self.c.accounts.assert_called_with("link", "bert", *extra, user="admin")

    def accounts_fleet(self):
        self.fleet({"defaults": self.base_defaults(), "hosts": {"mango": {"role": "node",
                    "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"},
                    "node": {"modules": ["reverse-proxy", "accounts"], "vpn": False}}}})

    def test_joined_command(self):
        self.accounts_fleet()
        api = mock.Mock()
        api.call.return_value = (200, {"done": "link", "shown": {"value": self.answer["link"]}})
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, "key")), \
                mock.patch.object(remote, "run") as run:
            for args in (["--no-tell"], []):
                rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert", *args)
                self.assertEqual(rc, 0, err)
                self.assertEqual(json.loads(out), self.answer)
                api.call.assert_called_with("POST", "/api/accounts", {"op": "link", "name": "bert", "tell": not args})
            api.call.return_value[1]["shown"]["warning"] = "We could not tell the person."
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert")
            self.assertEqual((rc, json.loads(out)), (0, self.answer))
            self.assertIn("We could not tell the person.", err)
            api.call.return_value = (403, {})
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert")
            self.assertNotEqual(rc, 0)
            self.assertIn("The reset link could not be made.", err)
            run.assert_not_called()

    def test_explicit_target(self):
        self.accounts_fleet()
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "api_for") as api, \
                mock.patch.object(remote, "reach", return_value="mango"), \
                mock.patch.object(remote, "run", return_value=json.dumps(dict(self.answer, account_id="id")).encode()) as run:
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert", "--to", "mango", "--no-tell")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), self.answer)
        self.assertNotIn("could not tell", err)
        run.assert_called_once()
        api.assert_not_called()

    def test_before_making_a_link(self):
        hint = "We cannot reach this person."
        def form(name):
            return self.ask("/accounts/link/" + name)[1]
        folder = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(folder, exist_ok=True)
        util.write_text(os.path.join(folder, "tablet.conf"), "[Interface]\nPrivateKey = x\nAddress = 10.8.0.9/32\n")
        self.c.persons().set("tablet", "carla")
        self.assertEqual(self.c.persons().theirs("carla"), {"devices": ["tablet"], "controllers": []})
        with self.assertRaises(util.KiwiError):
            self.c.watch_token("tablet")
        self.assertIn(hint, form("carla"))
        self.assertIn(hint, form("bert?public=1"))
        self.assertNotIn(hint, form("bert"))
        self.assertEqual(self.c.admins()["unreachable"], ["carla"])
        self.assertEqual(self.call("laptop", "GET", "/api/accounts")[1]["unreachable"], ["carla"])
        self.c.set_person("pixel", "carla")
        self.assertNotIn(hint, form("carla"))
        self.assertNotIn(hint, form("bert"))
        self.assertEqual(self.c.admins()["unreachable"], [])
        self.c.set_person("pixel", "*")
        self.assertIn(hint, form("carla"))
        self.assertNotIn("accounts: link", str(self.c.audit_tail()))

    def watch(self, who, token=None):
        import urllib.request
        if not token:
            token = self.call(who, "POST", "/api/watch", {})[1]["token"]
        request = urllib.request.Request(self.url + "/api/watch", headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(request) as reply:
            return json.load(reply)

    def test_only_the_person(self):
        status, answer = self.call("laptop", "POST", "/api/accounts", {"op": "link", "name": "bert"})
        self.assertEqual(status, 200, answer)
        line, = self.c.odd("pixel")
        self.assertIn("anna", line["text"])
        self.assertIn("reset link", line["text"])
        self.assertTrue(line["text"].endswith("."))
        self.assertLessEqual(len(line["text"]), 140)
        self.assertNotIn("token", str(line))
        self.assertEqual(self.c.odd("account:bert"), [line])
        self.assertEqual(self.watch("pixel")["odd"], [line])
        for who in ("", "admin", "laptop", "account:anna", "bert", "unknown"):
            self.assertEqual(self.c.odd(who), [], who)
        self.assertEqual(self.watch("laptop")["odd"], [])
        self.assertNotIn("made a reset link", self.ask("/")[1])
        self.cookie = "kiwi_session=" + self.c.login_person("bert", groups=["operators"])
        for path in ("/", "/?look=classic"):
            self.assertEqual(self.ask(path)[1].count(line["text"]), 1, path)
        # Controllers is also available to an admin.
        self.cookie = "kiwi_session=" + self.c.login_person("bert", groups=["admins"])
        self.assertEqual(self.ask("/controllers?look=shared")[1].count(line["text"]), 1)
        self.c.set_person("pixel", "*")
        self.assertNotIn("odd", self.call("pixel", "GET", "/api/controllers/waiting", logged_in="bert")[1])
        self.assertEqual(self.c.odd("pixel"), [])

    def test_first_link_after_start(self):
        self.c._ids = {}
        self.c.kiwi = [sys.executable, "-c", "print(%r)" % json.dumps(dict(self.answer, account_id=self.people[1]["uuid"][0]))]
        self.c.accounts("link", "bert", user="laptop")
        self.assertIs(self.c.audit_tail(1)[0]["told"], True)
        self.assertEqual(len(self.c.odd("account:bert")), 1)

    def test_app_list(self):
        self.c.accounts("link", "bert", user="account:anna")
        status, got = self.call("pixel", "GET", "/api/controllers/waiting")
        self.assertEqual(status, 200)
        api = mock.Mock()
        api.call.return_value = (200, got)
        with mock.patch.object(controlsync, "api_for", return_value=(api, "key")):
            listed = controlsync.joins_api(self.c.fleet_dir)
        self.assertEqual(listed["odd"], self.c.odd("pixel"))
        self.assertNotIn("odd", self.call("laptop", "GET", "/api/controllers/waiting")[1])
        rows = [r for g in ui.new_devices(listed, overview=True) for r in g["rows"]]
        self.assertEqual(len(rows), 1)
        self.assertIn("anna", str(rows))
        self.assertIn("reset link", str(rows).lower())
        self.assertLessEqual(len(rows[0]["sub"]), 50)
        self.assertFalse(rows[0].get("buttons"))

    def test_no_role_only_private_line(self):
        token = self.call("pixel", "POST", "/api/watch", {})[1]["token"]
        self.people[1] = dict(self.people[1], memberof=[])
        self.c.roles_read()
        self.assertEqual(self.call("pixel", "POST", "/api/watch", {})[0], 403)
        self.c.audit("admin", "changed the control password")
        self.c.accounts("link", "bert", user="account:anna")
        self.assertFalse(self.c.login_person("bert"))
        one, = self.call("pixel", "GET", "/api/controllers/waiting")[1]["odd"]
        self.assertIn("anna", one["text"])
        self.assertEqual(self.watch("pixel", token), {"odd": [one], "down": [], "joining": [], "emergencies": [],
                                                     "restarted": [], "waiting": [], "waiting_pcs": []})
        self.assertEqual(self.call("pixel", "GET", "/api/status")[0], 403)

    def test_activity_names_both_sides(self):
        for extra, told, sentence in [([], True, "bert was told."), (["--no-tell"], False, "bert was not told."),
                                      (["--public"], False, "bert was not told.")]:
            self.c.accounts("link", "bert", *extra, user="laptop")
            e = self.c.audit_tail(1)[0]
            self.assertEqual((e["user"], e["person"], e["name"], e["told"]), ("laptop", "anna", "bert", told))
            self.assertNotIn("token", str(e))
            for path in ("/activity", "/activity?look=classic"):
                self.assertIn(sentence, self.ask(path)[1])
            self.assertIn(sentence, str(cli.activity_lines({"entries": [e]})))
        self.assertEqual(len(self.c.odd("pixel")), 1)

    def test_unreachable(self):
        self.c.kiwi = [sys.executable, "-c", "print(%r)" % json.dumps(dict(self.answer, name="carla"))]
        self.c.accounts("link", "carla", user="account:anna")
        self.assertIs(self.c.audit_tail(1)[0]["told"], False)
        self.c.set_person("pixel", "carla")
        self.assertEqual(self.c.odd("pixel"), [])

    def test_unjoined_command(self):
        self.accounts_fleet()
        with mock.patch.object(remote, "reach", return_value="mango"), mock.patch.object(remote, "run", return_value=json.dumps(self.answer).encode()), \
                mock.patch("getpass.getuser", return_value="anna"):
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), self.answer)
        self.assertIn("We could not tell the person.", err)
        e = self.c.audit_tail(1)[0]
        self.assertEqual((e["user"], e["name"], e["told"]), ("anna", "bert", False))
        self.assertNotIn("token", str(e))

    def test_command_creation_and_import(self):
        self.accounts_fleet()
        with mock.patch.object(remote, "reach", return_value="mango"), mock.patch.object(remote, "run") as run, \
                mock.patch("getpass.getuser", return_value="anna"):
            run.return_value = json.dumps(self.answer).encode()
            self.assertEqual(self.run_cli("accounts", self.f.path, "create", "bert")[0], 0)
            csv = os.path.join(self.c.dir, "names.csv")
            util.write_text(csv, "name\ndora\n")
            run.return_value = json.dumps(dict(self.answer, name="dora")).encode()
            self.assertEqual(self.run_cli("accounts", self.f.path, "import", csv)[0], 0)
        created = [e for e in self.c.audit_tail() if e["what"] == "accounts: create"]
        self.assertEqual([(e["user"], e["name"], e["told"]) for e in created], [("anna", "dora", False), ("anna", "bert", False)])
        self.assertNotIn("token=once", str(created))

    def test_self_and_first_admin(self):
        for who in ("account:bert", "pixel", "control"):
            self.c.accounts("link", "bert", user=who)
            self.assertIs(self.c.audit_tail(1)[0]["told"], False, who)
            self.assertEqual(self.c.odd("account:bert"), [], who)
        self.c.accounts("link", "bert", user="admin")
        self.assertIn("admin", self.c.odd("pixel")[0]["text"])

    def test_creation_and_import(self):
        self.c.create_account("bert", user="laptop")
        self.assertEqual(self.c.odd("account:bert"), [])
        self.c.kiwi = [sys.executable, "-c", "print(%r)" % json.dumps({"people": [dict(self.answer, name="dora")]})]
        self.c.accounts_import("name\ndora\n", user="laptop")
        self.assertEqual(self.c.odd("account:dora"), [])
        created = [e for e in self.c.audit_tail() if e["what"] == "accounts: create"]
        self.assertEqual([(e["name"], e["person"], e["told"]) for e in created], [("dora", "anna", False), ("bert", "anna", False)])
        self.assertNotIn("token=once", str(created))

    def test_restart_expiry_and_two_links_at_once(self):
        c = self.c
        now = int(c.clock())
        with mock.patch.object(c, "clock", return_value=now):
            for _ in range(2):
                c.accounts("link", "bert", user="laptop")
        lines = c.odd("pixel")
        self.assertEqual(len({line["key"] for line in lines}), 2)
        restarted = control.Control(self.f.path, kiwi_cmd=c.kiwi, run_dir=c.run, resume_jobs=False)
        self.assertEqual(restarted.odd("pixel", now + 86399), lines)
        restarted._persons_ids(dict(c._ids))
        self.assertEqual(restarted.odd("account:bert", now + 86399), lines)
        self.assertEqual(restarted.odd("pixel", now + 86400), [])
        path = os.path.join(c.dir, "reset-links.json")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertNotIn("token", util.read_text(path))
        with mock.patch.object(restarted, "clock", return_value=now + 86400):
            mark = restarted.changes()
            restarted._keep_link_notices()
            self.assertNotEqual(mark, restarted.changes())
        self.assertEqual(json.loads(util.read_text(path)), [])

    def test_account_id_is_decisive(self):
        c = self.c
        self.cookie = "kiwi_session=" + c.login_person("bert", groups=["operators"])
        c.accounts("link", "bert", user="laptop")
        line, = c.odd("pixel")
        self.people[1] = dict(self.people[1], name=["ben"])
        c.roles_read()
        self.assertEqual(c.odd("account:ben"), [line])
        self.assertEqual(c.odd("account:bert"), [])
        self.people.append(dict(self.people[1], name=["bert"], uuid=["new"]))
        c.roles_read()
        self.assertEqual(c.odd("pixel"), [])
        self.assertEqual(c.odd("account:bert"), [])
        c.accounts("link", "bert", user="account:alice")
        self.assertNotIn("alice made a reset link", self.ask("/")[1])
        self.cookie = "kiwi_session=" + c.login_person("bert", groups=["operators"])
        self.assertIn("alice made a reset link", self.ask("/")[1])
        self.assertNotIn(line["text"], self.ask("/")[1])
        c.persons_over(["bert"])
        self.assertEqual(c.odd("account:bert"), [])

    def test_login_without_a_confirmed_id(self):
        self.c.accounts("link", "bert", user="laptop")
        self.assertIn("anna made a reset link", self.c.odd("account:bert")[0]["text"])
        self.people[1] = dict(self.people[1], uuid=["new"])
        # A new owner signed in before the next role refresh. Never use a previous owner's cached id.
        for reply in (dict(required=False, second_factor=True), util.KiwiError("No answer.")):
            with mock.patch.object(self.c, "accounts", side_effect=[reply]):
                self.cookie = "kiwi_session=" + self.c.login_person("bert", groups=["operators"])
            self.assertNotIn("anna made a reset link", self.ask("/")[1])

    def test_replacement_during_an_older_accounts_command(self):
        def replace(*key):
            if not key:
                self.people[1] = dict(self.people[1], uuid=["new"])
                self.c.roles_read()
        # The old script has returned the link. A role refresh has already seen the next owner.
        with mock.patch.object(self.c, "accounts_anew", side_effect=replace):
            answer = self.c.accounts("link", "bert", user="laptop")
        self.assertEqual(answer["link"], self.answer["link"])
        self.assertEqual(self.c.odd("account:bert"), [])
        self.assertIs(self.c.audit_tail(1)[0]["told"], False)

    def test_link_made_for_another_id(self):
        c = self.c
        c.kiwi = [sys.executable, "-c", "print(%r)" % json.dumps(dict(self.answer, account_id="another"))]
        answer = c.accounts("link", "bert", user="account:anna")
        self.assertEqual(answer["warning"], ui.LINK_UNSENT)
        self.assertEqual(c.odd("pixel"), [])
        self.assertEqual(c.odd("account:bert"), [])

    def test_old_session_and_reused_name_with_the_same_role(self):
        c = self.c
        self.cookie = "kiwi_session=" + c.login_person("bert", groups=["operators"])
        self.people[1] = dict(self.people[1], uuid=["new"])
        c.roles_read()
        c.accounts("link", "bert", user="account:alice")
        self.assertNotIn("alice made a reset link", self.ask("/")[1])
        self.assertFalse(json.loads(self.ask("/api/controllers/waiting")[1]).get("odd"))
        self.assertIn("alice made a reset link", c.odd("account:bert")[0]["text"])

    def test_write_failure_returns_the_link_and_warns(self):
        message = "We could not tell the person."
        with mock.patch.object(self.c, "_keep_link_notices", side_effect=OSError("disk full")):
            status, out = self.call("laptop", "POST", "/api/accounts", {"op": "link", "name": "bert"})
            self.assertEqual(status, 200)
            self.assertEqual((out["shown"]["value"], out["shown"]["warning"]), (self.answer["link"], message))
            self.assertIs(self.c.audit_tail(1)[0]["told"], False)
            page = self.ask("/accounts/link", dict(name="bert", csrf=self.csrf))[1]
            self.assertIn(self.answer["link"], page)
            self.assertIn(message, page)
            self.assertNotIn("disk full", page)
            self.assertEqual(self.c.odd("pixel"), [])
        with mock.patch.object(self.c, "accounts_read", side_effect=util.KiwiError("No answer.")):
            answer = self.c.accounts("link", "bert", user="laptop")
            self.assertEqual((answer["link"], answer["warning"]), (self.answer["link"], message))
        with mock.patch.object(self.c, "audit", side_effect=OSError("disk full")):
            answer = self.c.accounts("link", "bert", user="laptop")
            self.assertEqual(answer["link"], self.answer["link"])
        self.c._say_owed()
        self.assertIs(self.c.audit_tail(1)[0]["told"], True)
        self.assertEqual(len(self.c.odd("pixel")), 1)
