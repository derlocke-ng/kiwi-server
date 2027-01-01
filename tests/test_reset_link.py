"""One reset link for an existing account, from Accounts or a joined computer."""
import contextlib
import json
import os
import sys
import threading
import unittest
from unittest import mock

import test_controller_person as controllers
import test_device_person as devices
from test_kiwiserver import WebBase, _have_web, have
from kiwiserver import auditchain, auditwords, cli, control, controlsync, remote, store, ui, util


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
            for item in ui.accounts({"shown": shown})["parts"][0]["rows"]:
                self.assertLessEqual(len(item["title"].split()), 3)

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
        self.assertEqual(self.ask("/accounts/link/--public?format=json")[0], 400)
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

    def test_warning_on_accounts_page(self):
        self.c.accounts = mock.Mock(return_value=dict(self.answer, warning=ui.LINK_UNSENT))
        for mode, look in (("password", "classic"), ("password", "shared"), ("accounts", "classic")):
            with self.subTest(mode=mode, look=look), mock.patch.object(self.c, "network_mode", return_value=mode):
                status, page = self.ask("/accounts/link?look=" + look, dict(name="bert", csrf=self.csrf))
                self.assertEqual(status, 200)
                self.assertIn(self.answer["link"], page)
                self.assertEqual(page.count(ui.LINK_NOTE), 1)
                self.assertEqual(page.count(ui.LINK_UNSENT), 1)

    def test_warning_in_kiwi_server(self):
        from test_app_changes import gui_part
        self.c.accounts = mock.Mock(return_value=dict(self.answer, warning=ui.LINK_UNSENT))
        status, body = self.ask("/accounts/link?format=json", dict(name="bert", csrf=self.csrf))
        self.assertEqual(status, 200)
        place = json.loads(body)
        self.assertNotIn(self.answer["link"], str(place["place"]))
        once, = place["shown_once"]
        self.assertEqual((once["warning"], once["note"]), (ui.LINK_UNSENT, ui.LINK_NOTE))
        gtk, caption = mock.Mock(), mock.Mock()
        ns = gui_part("NodeView", ns=dict(Gtk=gtk, Adw=mock.Mock(), Pango=mock.Mock(),
                                         svg_picture=mock.Mock(return_value=None), caption=caption))
        ns["NodeView"].once(mock.Mock(), place["shown_once"])
        caption.assert_called_once_with(ui.LINK_NOTE)
        labels = [call.kwargs["label"] for call in gtk.Label.call_args_list]
        self.assertIn(self.answer["link"], labels)
        self.assertIn(ui.LINK_UNSENT, labels)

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
            for names in ([], ["anna", "bert"]):
                rc, out, err = self.run_cli("accounts", self.f.path, "link", *names)
                self.assertNotEqual(rc, 0)
                self.assertIn("Choose one account.", err)
            api.call.assert_not_called()
            for args in (["--no-tell"], []):
                rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert", *args)
                self.assertEqual(rc, 0, err)
                self.assertEqual(json.loads(out), self.answer)
                api.call.assert_called_with("POST", "/api/accounts", {"op": "link", "name": "bert", "tell": not args})
            api.call.return_value[1]["shown"]["warning"] = "We could not tell the person."
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert")
            self.assertEqual((rc, json.loads(out)), (0, self.answer))
            self.assertIn("We could not tell the person.", err)
            for reply in ((403, {}), (200, {"done": "link", "shown": None})):
                api.call.return_value = reply
                rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert")
                self.assertNotEqual(rc, 0)
                self.assertIn("The reset link could not be made.", err)
            run.assert_not_called()

    def test_joined_command_name(self):
        self.accounts_fleet()
        api = mock.Mock()
        api.call.return_value = (200, {"done": "link", "shown": {"value": self.answer["link"]}})
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, "key")):
            rc, out, err = self.run_cli("accounts", self.f.path, "link", " Bert ")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out), self.answer)

    def test_trailing_ssh_output(self):
        self.accounts_fleet()
        reply = json.dumps(dict(self.answer, account_id="private")) + "\nConnection closed.\n"
        with mock.patch.object(remote, "reach", return_value="mango"), mock.patch.object(remote, "run", return_value=reply.encode()):
            rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert", "--to", "mango")
        self.assertEqual(rc, 0, err)
        self.assertIn(ui.LINK_UNSENT, err)
        self.assertEqual(json.loads(out), self.answer)
        self.assertEqual(self.c.audit_tail(1)[0]["name"], "bert")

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
        self.c.account_login = lambda: True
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

    def test_role_needs_account_login(self):
        c = self.c
        c.set_person("pixel", "*")
        for enabled in (False, True):
            with self.subTest(enabled=enabled), mock.patch.object(c, "account_login", return_value=enabled):
                self.assertEqual("bert" in c.admins()["unreachable"], not enabled)
                self.assertEqual("We cannot reach this person." in self.ask("/accounts/link/bert")[1], not enabled)
        with mock.patch.object(c, "account_login", return_value=False):
            result = c.accounts("link", "bert", user="laptop")
            self.assertEqual(result.get("warning"), ui.LINK_UNSENT)
            self.assertFalse(c.audit_tail(1)[0]["told"])
            self.assertFalse(c.odd("account:bert"))
            c.set_person("pixel", "bert")
            self.assertNotIn("warning", c.accounts("link", "bert", user="laptop"))
            self.assertEqual(len(c.odd("pixel")), 1)

    def test_expired_after_role_read(self):
        self.c.set_person("pixel", "*")
        self.c.account_login = lambda: True
        self.people[1] = dict(self.people[1], account_expire=["2020-01-01T00:00:00Z"])
        self.assertIn("We cannot reach this person.", self.ask("/accounts/link/bert")[1])
        result = self.c.accounts("link", "bert", user="laptop")
        self.assertEqual(result.get("warning"), ui.LINK_UNSENT)
        self.assertFalse(self.c.audit_tail(1)[0]["told"])

    def test_accounts_not_answering(self):
        with mock.patch.object(self.c, "accounts_read", side_effect=util.KiwiError("No answer.")):
            self.assertIn("We cannot reach this person.", self.ask("/accounts/link/bert")[1])
        self.assertIn("We cannot reach this person.", self.ask("/accounts/link/absent")[1])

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
        self.assertRegex(line["key"], r"^reset-link:[0-9a-f]+$")        # (Kiwi names its note and opens Overview by this prefix)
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

    def test_control_joins_sentence(self):
        import datetime
        at = datetime.datetime(2027, 1, 1, 12, 40, tzinfo=datetime.timezone.utc).timestamp()
        with mock.patch.object(self.c, "clock", return_value=at), mock.patch.object(util, "zone", return_value=datetime.timezone.utc):
            self.c.accounts("link", "bert", user="laptop")
            notices = self.c.link_notices("pixel")
        with mock.patch.object(controlsync, "joins_api", return_value=dict(waiting=[], joined=[], stopped=[], odd=notices)):
            rc, out, err = self.run_cli("control", "joins", self.f.path)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "anna made a reset link for your account, 12:40, 01 Jan.")

    def test_watch_keeps_link_after_other_events(self):
        c = self.c
        now = int(c.clock())
        with mock.patch.object(c, "clock", return_value=now - 60):
            c.accounts("link", "bert", user="laptop")
        line, = c.link_notices("pixel")
        for i in range(25):
            c.audit("admin", "changed the control password", when=now - i)
        odd = self.watch("pixel")["odd"]
        self.assertEqual(odd[0], line)
        self.assertEqual(len(odd), 21)
        self.assertNotIn(line, self.watch("laptop")["odd"])

    def test_notice_file_errors(self):
        util.write_text(self.c._link_path, "{")
        with self.subTest(operation="read"), mock.patch.object(util, "warn") as warn:
            self.assertEqual(self.c._read_link_notices(), [])
            warn.assert_called_once_with("The reset link notices could not be read.")
        node, stop = mock.Mock(), mock.Mock()
        node._keep_link_notices.side_effect = OSError("disk full")
        node.try_auto.return_value = False
        stop.is_set.side_effect = [False, True]
        with self.subTest(operation="prune"), mock.patch.object(util, "warn") as warn:
            control.Control.loop(node, stop)
            warn.assert_any_call("The old reset link notices could not be removed.")

    def test_notice_times(self):
        now = int(self.c.clock())
        line = {"at": now, "key": "reset-link:one", "text": "A reset link was made."}
        util.write_text(self.c._link_path, json.dumps([["0b", dict(line, at=True)], ["0b", line]]))
        with self.subTest(source="disk"):
            self.assertEqual(self.c._read_link_notices(), [("0b", line)])
        with self.subTest(source="app"), mock.patch.object(ui.time, "time", return_value=now):
            for delta in (-86400, -86399, 300, 301):
                self.assertEqual(bool(ui.link_notices({"odd": [dict(line, at=now + delta)]})), -86400 < delta <= 300)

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

    def test_simultaneous_audit(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading
        path = os.path.join(self.c.dir, "audit.jsonl")
        before = auditchain.verify(path)["lines"]
        hashed, written = threading.Event(), threading.Event()
        last_hash = auditchain.last_hash

        def pause_command(path):
            prev = last_hash(path)
            if not hashed.is_set():
                hashed.set()
                written.wait(1)
            return prev

        with mock.patch.object(auditchain, "last_hash", pause_command), ThreadPoolExecutor(1) as pool:
            command = pool.submit(cli.audit_local_links, self.f, "link", [self.answer])
            self.assertTrue(hashed.wait(5))
            self.c.audit("admin", "changed the control password")
            written.set()
            command.result()
        result = auditchain.verify(path, auditchain.keys(self.f.dir))
        self.assertEqual((result["lines"], result["broken"], result["torn"]), (before + 2, [], []))

    def test_audit_lock_busy(self):
        c = self.c
        with mock.patch.object(c, "audit", side_effect=util.LockBusy()):
            answer = c.accounts("link", "bert", user="laptop")
        self.assertEqual(answer["link"], self.answer["link"])
        c._say_owed()
        self.assertTrue(c.audit_tail(1)[0]["told"])

    def test_audit_read_error(self):
        self.accounts_fleet()
        path = os.path.join(self.c.dir, "audit.jsonl")
        before = util.read_bytes(path)

        def append_only(file, *args, **kw):
            nonlocal reads
            if file == path and (reads := reads + 1) == fail_at:
                raise PermissionError()
            return open(file, *args, **kw)

        for fail_at in (1, 2):       # checking the last newline, then reading the previous hash
            reads = 0
            with self.subTest(fail_at=fail_at), mock.patch.object(auditchain, "open", append_only, create=True), \
                    mock.patch.object(remote, "reach", return_value="mango"), mock.patch.object(remote, "run", return_value=json.dumps(self.answer).encode()):
                rc, out, err = self.run_cli("accounts", self.f.path, "link", "bert", "--to", "mango")
                self.assertEqual((rc, json.loads(out)), (0, self.answer))
                self.assertIn("The audit log could not be updated.", err)
                self.assertIn(ui.LINK_UNSENT, err)
                self.assertEqual(util.read_bytes(path), before)

    def test_a_short_write_without_the_lock_cuts_no_other_line(self):
        path, real = os.path.join(self.tmp, "log.jsonl"), open
        auditchain.append(path, {"what": "first"}, None)

        def short(file, *args, **kw):
            fh = real(file, *args, **kw)
            if args[:1] != ("ab",):
                return fh
            half = mock.MagicMock(wraps=fh)
            half.__enter__.return_value, half.__exit__.side_effect = half, lambda *a: fh.close()

            def write(data):
                fh.write(data[:7])
                with open(path, "ab") as other:         # another one's line, meanwhile
                    other.write(b"\nANOTHER LINE\n")
                return 7
            half.write.side_effect = write
            return half

        @contextlib.contextmanager
        def nobody_waits(_path):
            yield False
        with mock.patch.object(auditchain, "open", short, create=True), mock.patch.object(auditchain, "alone", nobody_waits), \
                self.assertRaises(OSError):
            auditchain.append(path, {"what": "second"}, None)
        self.assertIn(b"ANOTHER LINE\n", util.read_bytes(path))

    def test_a_links_line_does_not_wait_for_a_sync(self):
        self.accounts_fleet()
        folder, done = os.path.join(os.path.dirname(self.f.path), "control"), []
        with util.dir_lock(folder):
            t = threading.Thread(target=lambda: done.append(cli.audit_local_links(self.f, "link", [{"name": "bert", "link": "x"}])))
            t.start()
            t.join(5)
            self.assertEqual(done, [None])
        t.join(70)

    def test_short_audit_write(self):
        import subprocess
        path = os.path.join(self.c.dir, "audit.jsonl")
        before = util.read_bytes(path)
        # A real short write, with the file size limit confined to the command.
        code = """
import resource, signal, sys, types
from kiwiserver import cli
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[2]), resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
cli.audit_local_links(types.SimpleNamespace(dir=sys.argv[1]), "link", [dict(name="bert", link="once")])
"""
        result = subprocess.run([sys.executable, "-c", code, self.f.dir, str(len(before) + 10)], text=True,
                                cwd=os.path.dirname(os.path.dirname(cli.__file__)), capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("The audit log could not be updated.", result.stderr)
        self.assertEqual(util.read_bytes(path), before)

    def test_incomplete_activity(self):
        for fields in ({}, {"name": None}, {"name": 17}, {"name": ""}, {"name": "a" * 41}):
            with self.subTest(fields=fields):
                entry = dict(what="accounts: link", told=False, **fields)
                self.assertEqual(auditwords.link_outcome(entry), "")

    def test_command_creation_and_import(self):
        self.accounts_fleet()
        with mock.patch.object(remote, "reach", return_value="mango"), mock.patch.object(remote, "run") as run, \
                mock.patch("getpass.getuser", return_value="anna"):
            run.return_value = (json.dumps(self.answer) + "\nConnection closed.").encode()
            self.assertEqual(self.run_cli("accounts", self.f.path, "create", "bert")[0], 0)
            csv = os.path.join(self.c.dir, "names.csv")
            util.write_text(csv, "name\ndora\n")
            run.return_value = json.dumps(dict(self.answer, name="dora")).encode()
            self.assertEqual(self.run_cli("accounts", self.f.path, "import", csv)[0], 0)
        created = [e for e in self.c.audit_tail() if e["what"] == "accounts: create"]
        self.assertEqual([(e["user"], e["name"], e["told"]) for e in created], [("anna", "dora", False), ("anna", "bert", False)])
        self.assertNotIn("token=once", str(created))

    def test_shared_computer_cannot_claim_own_link(self):
        self.c.set_person("laptop", "*")
        self.c.set_roles(False)
        status, result = self.call("laptop", "POST", "/api/accounts", {"op": "link", "name": "bert"}, logged_in="bert")
        self.assertEqual(status, 200, result)
        self.assertNotIn("warning", result["shown"])
        self.assertTrue(self.c.audit_tail(1)[0]["told"])
        line, = self.c.odd("pixel")
        self.assertTrue(line["text"].startswith("laptop made a reset link"))
        self.assertEqual(self.c.odd("laptop"), [])

    def test_same_public_name(self):
        for user in ("account:bert", "pixel"):
            with self.subTest(user=user):
                self.assertNotIn("warning", self.c.accounts("link", "bert", user=user))
                answer = self.c.accounts("link", "bert", "--public", user=user)
                self.assertEqual(answer.get("warning"), ui.LINK_UNSENT)
                self.assertFalse(self.c.audit_tail(1)[0]["told"])
                self.assertEqual(self.c.odd("pixel"), [])

    def test_public_choice(self):
        for flag, what in (("0", "link"), ("1", "public-link")):
            with self.subTest(flag=flag):
                page = self.ask("/accounts/link/bert?public=" + flag)[1]
                self.assertIn('action="/accounts/%s"' % what, page)
                self.assertEqual("We cannot reach this person." in page, flag == "1")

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
        c.account_login = lambda: True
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

    def test_retry_after_login_error(self):
        c = self.c
        c.accounts("link", "bert", user="laptop")
        for ident in ("new", c._ids["bert"]):
            with self.subTest(ident=ident), mock.patch.object(c, "accounts", side_effect=[
                    util.KiwiError("No answer."), dict(required=False, second_factor=True, account_id=ident)]):
                token = c.login_person("bert", groups=["operators"])
                self.assertEqual(c.link_notices("account:bert", token=token), [])
                factor = c._login_factors[c.page_login(token)[1]]
                factor.again -= factor.AGAIN
                c.needs_factor(token)
                self.assertEqual(factor.account_id or "", ident if ident == c._ids["bert"] else "")
                self.assertEqual(bool(c.link_notices("account:bert", token=token)), ident == c._ids["bert"])

    def test_link_id_type(self):
        for ident in (True, 1, [], {}, ""):
            with self.subTest(ident=ident):
                self.assertIsNone(self.c.link_account_id("bert", {"account_id": ident}, "0b"))
        self.people[1] = dict(self.people[1], uuid=[1])
        self.assertIsNone(self.c.link_account_id("bert", {}, 1))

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
        c.account_login = lambda: True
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
