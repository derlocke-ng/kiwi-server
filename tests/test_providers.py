"""One hoster with just a list of servers and a power switch, on every surface."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import addflow, cli, config, fleetstate, install, machtable, netcup, providers, renew, setup, targets, ui, util, watchdog, wipe  # noqa: E402
import test_api_provision as provision  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
import kiwi_test  # noqa: E402
from test_app_places import bind  # noqa: E402
from test_app_changes import window_part  # noqa: E402
from test_named_machine import Window, machines  # noqa: E402
from test_names import FLEET  # noqa: E402

NETWORK = FLEET.replace("    role: master", "    role: master\n    vps: {provider: shed, server: west-7}")


class Shed(providers.Provider):
    id, name = "shed", "The Shed"
    can = ("servers", "power")

    def __init__(self):
        self.calls = []

    def sign_in(self, code=None):
        self.calls.append(("login", code, self.token_path))
        if code is None:
            return {"show": "https://example.org/login", "code": "pick"}
        util.write_text(self.token_path, "its private token", 0o600)
        return {"token": self.token_path}

    def account(self):
        return "owner"

    def servers(self):
        return [{"id": "west-7", "name": "west", "address": "203.0.113.7", "label": "West"}]

    def server(self, sid):
        self.calls.append(("server", sid, self.token_path))
        return {"id": sid, "name": "west", "addresses": ["203.0.113.7"], "state": "on", "arch": "x86_64", "memory_mb": 4096,
                "disks": [], "raw": {}}

    def find(self, word):
        return self.server(word)

    def state(self, sid):
        return "on"

    def power(self, sid, on):
        self.calls.append(("power", sid, on))

    def boot_order(self, sid, order):
        self.calls.append(("order", sid, order))


def app_logins(env):
    """The app's own functions of a login at a provider, in `env`."""
    import ast
    tree = ast.parse(util.read_text(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gui", "kiwi-server-gui")))
    exec(compile(ast.Module([f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name in ("hoster_login", "ask_hoster_keys")], []),
                 "app", "exec"), env)
    return env


class TestShed(unittest.TestCase):
    def setUp(self):
        kiwi_test.own_network(self)
        self.shed = Shed()
        self.enterContext(mock.patch.dict(providers.PROVIDERS, shed=self.shed))
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = os.path.join(tmp, "fleet.yaml")
        util.write_text(self.path, NETWORK)
        self.f = config.Fleet.load(self.path)
        self.h = self.f.hosts["gate"]
        self.token = self.f.resolve_path(self.shed.token_file())
        util.write_text(self.token, "its private token")
        self.enterContext(mock.patch.object(netcup, "Netcup", side_effect=AssertionError("wrong provider")))

    def command(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli.main(list(args))
        self.assertNotIn("its private token", buf.getvalue())
        return rc, buf.getvalue()

    def test_commands_use_its_login_and_text_id(self):
        os.unlink(self.token)
        rc, said = self.command("vps", "login", self.path, "--provider", "shed")
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.shed.calls, [("login", None, self.token), ("login", "pick", self.token)])
        self.assertEqual(util.read_text(self.token), "its private token")
        self.shed.calls.clear()
        rc, said = self.command("vps", "list", self.path, "--provider", "shed", "--porcelain")
        self.assertEqual(rc, 0, said)
        self.assertEqual(json.loads(said), self.shed.servers())
        rc, said = self.command("vps", "probe", self.path, "gate", "--porcelain")
        self.assertEqual(rc, 0, said)
        self.assertEqual(json.loads(said)["id"], "west-7")
        rc, said = self.command("vps", "restart", self.path, "gate")
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.shed.calls, [("server", "west-7", self.token)] * 3 + [("power", "west-7", False), ("power", "west-7", True)])
        self.assertEqual(watchdog.rebootable(self.h), "west-7")
        self.assertIsNone(wipe.client_of(self.f, self.h)[0])
        self.h.target = "coreos-ram"
        self.assertFalse(renew.can(self.f, self.h))
        with self.assertRaises(util.KiwiError):
            cli._image_store(self.f, self.h)

    def test_the_explicit_text_id_wins_even_with_history(self):
        old = dict(name="gate", key="installer", target="ucore", media="old", pending=False)
        for history in ({}, {"shed:east-8": old}):
            fleetstate._write(self.f.dir, {"server_installs": history})
            plan = install.saved(self.path, "gate")
            self.assertEqual(plan["sid"], "west-7")
            self.assertIsNone(plan["before"]["server"])
            self.assertIn("The Shed server west-7", install.question(plan))
        self.shed.can += ("media", "disks")
        self.shed.find = mock.Mock(return_value={"id": "east-8"})
        self.shed.upload = mock.Mock()
        rc, said = self.command("vps", "install", self.path, "gate", "--yes", "--confirmed", install.confirmed(plan))
        self.assertEqual(rc, 1, said)
        self.assertIn("returned server east-8 for west-7", said)
        self.shed.upload.assert_not_called()
        self.assertEqual(self.shed.calls, [])

    def test_restart_checks_the_fleet_and_every_address_after_the_state_call(self):
        for change in ("settings", "address", "list"):
            with self.subTest(change=change), mock.patch.dict(os.environ, KIWI_NEVER="203.0.113.8"):
                util.write_text(self.path, NETWORK)
                server = {"id": "west-7", "addresses": ["203.0.113.7"]}
                self.shed.find = mock.Mock(return_value=server)

                def changed(sid):
                    if change == "settings":
                        util.write_text(self.path, NETWORK.replace("west-7", "east-8"))
                    elif change == "address":
                        server["addresses"].append("203.0.113.8")
                    else:
                        os.environ["KIWI_NEVER"] = sid
                    return "on"

                self.shed.state = changed
                rc, said = self.command("vps", "restart", self.path, "gate")
                self.assertEqual(rc, 1, said)
                self.assertIn("east-8" if change == "settings" else "KIWI_NEVER", said)
                self.assertEqual(self.shed.calls, [])

    def test_the_watchdog_cannot_restart_a_replacement_after_its_probe(self):
        path = self.f.resolve_path("status.json")
        util.write_text(path, '{"hosts": []}')

        def gone(fleet, kinds, said, state, now, restart, *a, **kw):
            self.assertEqual(kw["provider"]("gate"), "on")
            util.write_text(self.path, NETWORK.replace("west-7", "east-8"))
            with self.assertRaises(util.KiwiError):
                restart("gate")
            return []

        with mock.patch.object(watchdog, "step", gone):
            rc, said = self.command("gone", self.path, "--status", path)
        self.assertEqual(rc, 0, said)
        self.assertFalse(any(c[0] == "power" for c in self.shed.calls))

    def test_restart_question_includes_the_recorded_number(self):
        self.shed.is_id = lambda word: word.startswith("west-")
        util.write_text(self.path, NETWORK.replace("west-7", "west"))
        old = dict(name="gate", key="before", target="ucore", media="old", pending=False)
        fleetstate._write(self.f.dir, {"server_installs": {"shed:west-7": old}})
        key = providers.known(self.path, "gate")
        self.assertEqual(key, "shed:west-7")
        self.assertEqual(providers.server_called(self.path, "gate", key), "west, shed:west-7")
        util.write_text(self.path, NETWORK.replace("vpn.example.org", "203.0.113.7"))
        self.assertEqual(providers.server_called(self.path, "gate", "shed:west-7"), "203.0.113.7, shed:west-7")
        self.assertEqual(self.shed.calls, [])

    def test_a_resumed_update_checks_a_text_id_before_reboot(self):
        rec = dict(phase="switch", server="west-7", provider="shed", old="previous.iso", new="new.iso", version="next")
        self.shed.attached = mock.Mock(return_value=rec["old"])
        p = providers.session(self.shed, self.token)
        r = renew.Renewal(self.f, self.h, p, lambda: {renew.KEY: {"gate": rec}}, mock.Mock(), None, None,
                          run=mock.Mock(), reach=lambda h: "gate", say=mock.Mock())
        r._look = mock.Mock(return_value=("", "ready"))
        with mock.patch.dict(os.environ, KIWI_NEVER="west-7"), self.assertRaisesRegex(renew.Stuck, "KIWI_NEVER"):
            r.step()
        r.run.assert_not_called()
        self.assertFalse(any(c[0] == "power" for c in self.shed.calls))

    def test_other_provider_fields_are_not_forwarded(self):
        self.shed.servers = lambda: [dict(id="west-7", name="west", label="West", address="203.0.113.7", private="unexpected")]
        self.assertNotIn("private", providers.choices(self.shed)[0])
        rc, said = self.command("vps", "list", self.path, "--provider", "shed", "--porcelain")
        self.assertEqual(rc, 0, said)
        self.assertNotIn("unexpected", said)
        self.shed.can += ("snapshots",)
        self.shed.snapshots = lambda sid: [dict(name="safe", description="mine", extra="unexpected")]
        rc, said = self.command("vps", "snapshots", self.path, "gate", "--porcelain")
        self.assertEqual(rc, 0, said)
        self.assertEqual(json.loads(said), [{"name": "safe", "description": "mine"}])

    def test_each_power_or_disk_action_rechecks_after_its_last_read(self):
        s = self.shed
        s.can += ("rescue", "snapshots")
        s.rescue_on, s.rescue_off, s.revert, s.snapshot = (mock.Mock() for _ in range(4))

        def protect():
            os.environ["KIWI_NEVER"] = "west-7"

        s.state = lambda sid: protect() or "on"
        s.snapshots = lambda sid: protect() or [{"name": "old"}]
        s.snapshot_problems = lambda sid, online: protect() or []
        for action, name in (("rescue", "on"), ("rescue", "off"), ("snapshot", "copy"), ("revert", "old")):
            with self.subTest(action=action, name=name), mock.patch.dict(os.environ, KIWI_NEVER=""):
                rc, said = self.command("vps", action, self.path, "gate", "--name", name, "--yes")
                self.assertEqual(rc, 1, said)
                self.assertIn("KIWI_NEVER", said)
        for action in (s.rescue_on, s.rescue_off, s.revert, s.snapshot):
            action.assert_not_called()
        self.assertFalse(any(c[0] == "power" for c in s.calls))

    def test_unavailable_commands_stop_before_lookup(self):
        for action in ("install", "detach", "snapshot", "snapshots", "revert", "rescue"):
            with self.subTest(action=action):
                rc, said = self.command("vps", action, self.path, "gate", "--yes", "--server", "7")
                self.assertEqual(rc, 1, said)
                self.assertIn(self.shed.name, said)
        rc, said = self.command("next", self.path, "gate", "--install-again", "--yes", "--dry-run")
        self.assertEqual(rc, 1, said)
        self.assertIn("start it from its install media", said)
        self.assertEqual(self.shed.calls, [])

    def test_the_provider_of_a_named_machine_cannot_be_overridden(self):
        rc, said = self.command("vps", "restart", self.path, "gate", "--provider", "netcup")
        self.assertEqual(rc, 1, said)
        self.assertIn("gate is at shed", said)
        self.assertEqual(self.shed.calls, [])

    def test_never_by_id_and_address(self):
        for protected in ("west-7", "203.0.113.7"):
            with mock.patch.dict(os.environ, KIWI_NEVER=protected):
                rc, said = self.command("vps", "restart", self.path, "gate")
                self.assertEqual(rc, 1, said)
                self.assertIn("KIWI_NEVER", said)
        self.assertEqual(self.shed.calls, [("server", "west-7", self.token)] * 2)

    def test_wizard_and_add_offer_the_list_and_manual_media(self):
        master = next(s for s in setup.questions() if s["id"] == "master")
        where = next(q for q in master["questions"] if q["id"] == "master_where")
        self.assertIn("start it from the install media", next(o["label"] for o in where["options"] if o["value"] == "shed"))
        way = addflow.way("rented", "shed", alone=True)
        self.assertEqual(way["text"], "ISO to upload")
        fields = addflow.fields("master", provider=("shed", "The Shed"))
        self.assertNotIn("erased", json.dumps(fields + ui.add_machine_place("rented", way, True, fields=fields)["parts"]))

    def test_only_the_groups_it_has_are_named(self):
        machine = dict(provider="shed", new=False, role="master", standby_of="", second_of="")
        for group, title, absent in (("snapshots", "Server snapshots", "rescue"), ("rescue", "Rescue system", "snapshot")):
            self.shed.can = ("servers", "power", group)
            menu = next(e for e in ui.machine_menu(machine) if e[0] == "vps-server")
            page = ui.server_place("gate", {"provider": "shed"})
            self.assertEqual((menu[1], page["title"]), (title + "…", title))
            self.assertNotIn(absent, json.dumps([menu, page]).lower())
        self.shed.can = ("servers",)
        self.assertFalse(any(e[0].startswith("vps-") for e in ui.machine_menu(machine)))
        self.assertFalse(watchdog.rebootable(self.h))
        self.shed.can = ()
        self.assertNotIn("The Shed", json.dumps(setup.questions()))
        self.assertIsNone(addflow.way("rented", "shed", alone=True))

    def test_the_default_provider_also_needs_the_group(self):
        with mock.patch.object(providers.get("netcup"), "can", ("servers", "power")):
            self.assertFalse(providers.installs("netcup"))
            rc, said = self.command("vps", "snapshot", self.path, "7")
            self.assertEqual(rc, 1, said)
            self.assertIn("cannot snapshot", said)
            self.assertEqual(addflow.way("rented", "netcup", alone=True)["text"], "ISO to upload")

    def test_in_the_app(self):
        rows = machines()
        gate = next(m for m in rows if m["name"] == "papaya")
        gate.update(provider="shed", new=False)
        win = Window(rows, "papaya")
        self.assertIsNone(win.ui_action("machine:vps-server:papaya"))
        win.ui_action("machine:vps-restart:papaya")()
        self.assertEqual(win.did, [("vps_restart_ask", ("papaya",))])
        guide = window_part("guide_step", dict(providersmod=providers, systems=targets, machtable=machtable))
        win.status["papaya"] = gate
        win.phase_of, win.group_of = lambda h: "build", lambda h: "Masters"
        self.assertEqual(guide(win, "papaya")[1], "Make install media")

    def test_server_dialog_shows_only_what_the_provider_can_do(self):
        for group in ("snapshots", "rescue"):
            self.shed.can = ("servers", "power", group)
            dialog = mock.Mock(provider="shed", host="gate")
            dialog.win.doc.path = self.path
            adw = mock.Mock()
            snapshots, rescue = mock.Mock(), mock.Mock()
            adw.PreferencesGroup.side_effect = [snapshots, rescue]
            env = dict(Gtk=mock.Mock(), Adw=adw, plain_row=mock.Mock(), providersmod=providers, systems=targets, GLib=mock.Mock(), run_cli=mock.Mock(return_value=(0, "[]", "")), json=json)
            bind(dialog, env, "ServerDialog", "load", "show_list")
            dialog.load()
            self.assertEqual(env["run_cli"].called, group == "snapshots")
            dialog.show_list([], "")
            self.assertIn("shed:west-7", env["plain_row"].call_args_list[0].args[1])
            dialog.page.add.assert_called_once_with(snapshots if group == "snapshots" else rescue)

    def test_the_app_carries_the_id_from_all_three_questions(self):
        win, adw = mock.Mock(), mock.Mock()
        win.doc.path = self.path
        env = dict(Adw=adw, providersmod=providers, systems=targets, KiwiError=util.KiwiError, GLib=mock.Mock(idle_add=lambda f, *a: f(*a)),
                   threading=mock.Mock(Thread=lambda target, daemon: types.SimpleNamespace(start=target)))
        bind(win, env, "Window", "vps_restart_ask", "vps_restart_question")
        dialog = mock.Mock(host="gate", win=win, path=self.path, server="shed:west-7")
        bind(dialog, env, "ServerDialog", "ask_back", "ask_rescue")
        for action, ask in (("restart", lambda: win.vps_restart_ask("gate")), ("revert", lambda: dialog.ask_back(None, "saved")),
                            ("rescue", lambda: dialog.ask_rescue(None, "on"))):
            with self.subTest(action=action):
                util.write_text(self.path, NETWORK)
                ask()
                self.assertIn("shed:west-7", adw.AlertDialog.call_args.kwargs["heading"])
                util.write_text(self.path, NETWORK.replace("west-7", "east-8"))
                adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
                argv = win.spawn.call_args.args[0]
                self.assertEqual(argv[:4], ["vps", action, self.path, "gate"])
                self.assertIn("--confirmed=shed:west-7", argv)

    def test_the_app_asks_which_server_an_address_means_before_its_question(self):
        win, adw = mock.Mock(), mock.Mock()
        win.doc.path = self.path
        env = dict(Adw=adw, providersmod=providers, KiwiError=util.KiwiError, GLib=mock.Mock(idle_add=lambda f, *a: f(*a)),
                   threading=mock.Mock(Thread=lambda target, daemon: types.SimpleNamespace(start=target)))
        bind(win, env, "Window", "vps_restart_ask", "vps_restart_question")
        self.shed.is_id = lambda word: word.startswith("west-")
        util.write_text(self.path, NETWORK.replace("west-7", "203.0.113.7"))
        with mock.patch.object(Shed, "find", side_effect=util.KiwiError("The Shed does not answer")):
            win.vps_restart_ask("gate")
        win.toast.assert_called_once_with("The Shed does not answer", "bad")
        adw.AlertDialog.assert_not_called()
        with mock.patch.object(Shed, "find", lambda p, word: p.server("west-7")):
            win.vps_restart_ask("gate")
        self.assertEqual(adw.AlertDialog.call_args.kwargs["heading"], "Restart gate at 203.0.113.7, shed:west-7?")
        adw.AlertDialog.return_value.connect.call_args.args[1](None, "go")
        self.assertIn("--confirmed=shed:west-7", win.spawn.call_args.args[0])

    def test_add_in_the_app_keeps_the_selected_providers_login(self):
        win, filled = mock.Mock(), mock.Mock()
        win.doc.path, win.doc.dirty = self.path, False
        dialog = types.SimpleNamespace(win=win, close=mock.Mock())
        bind(dialog, dict(os=os, re=re, addflow=addflow), "AddMachineDialog", "go")
        filled.values.return_value = {"name": "west", "address": "203.0.113.7"}
        filled.lacks.return_value = ""
        token = self.f.resolve_path("picked.token")
        util.write_text(token, "changed-private")
        picked = dict(provider=self.shed, server="west-7", token=token)
        dialog.go("rented", "master", filled, picked)
        picked.clear()          # the dialog has gone by the time the job finishes
        self.assertNotIn("changed-private", str(win.spawn.call_args))
        win._after_spawn()
        win.doc.set.assert_called_once_with("west", ("vps",), {"provider": "shed", "server": "west-7"})
        self.assertEqual(util.read_text(self.token), "changed-private")
        self.assertFalse(os.path.exists(self.f.resolve_path(providers.get("netcup").token_file())))

    def test_two_add_forms_at_the_same_provider_keep_their_own_logins(self):
        gtk, glib, sub, threads = (mock.Mock() for _ in range(4))
        gtk.DropDown.new_from_strings.return_value.get_selected.return_value = 0
        glib.get_user_runtime_dir.return_value = self.f.dir
        glib.idle_add.side_effect = lambda fn, *args: fn(*args)
        sub.Popen.return_value.stdout = []
        sub.Popen.return_value.wait.return_value = 0
        threads.Thread.side_effect = lambda target, **kw: mock.Mock(start=lambda: target(*kw.get("args", ())))
        rows = mock.Mock(return_value=(0, json.dumps(self.shed.servers()), ""))
        dialog = types.SimpleNamespace(win=mock.Mock())
        bind(dialog, app_logins(dict(Gtk=gtk, GLib=glib, Adw=mock.Mock(), os=os, json=json, subprocess=sub, threading=threads,
                                     run_cli=rows, providersmod=providers, systems=targets)), "AddMachineDialog", "hoster")
        first, second = {}, {}
        for picked in (first, second):
            dialog.hoster({"title": "", "desc": ""}, self.shed, picked, mock.Mock())
            gtk.Button.return_value.connect.call_args.args[1]()
            self.assertEqual(picked["token"], sub.Popen.call_args.args[0][-1])
            self.assertEqual(picked["token"], rows.call_args.args[1][-1])
        self.assertNotEqual(first["token"], second["token"])

    def test_changing_the_provider_does_not_move_a_login(self):
        gtk, glib, sub, threads = (mock.Mock() for _ in range(4))
        wizard = types.SimpleNamespace(get={}, rows={}, entries={}, win=mock.Mock())
        gtk.DropDown.new_from_strings.return_value.get_selected.return_value = 0
        glib.get_user_runtime_dir.return_value = self.f.dir
        glib.idle_add.side_effect = lambda fn, *args: fn(*args)
        sub.Popen.return_value.stdout = []
        sub.Popen.return_value.wait.return_value = 0
        threads.Thread.side_effect = lambda target, args, **kw: mock.Mock(start=lambda: target(*args))
        env = dict(Gtk=gtk, GLib=glib, Adw=mock.Mock(), os=os, json=json, subprocess=sub, threading=threads,
                   run_cli=lambda *a, **kw: (0, json.dumps(self.shed.servers()), ""), providersmod=providers)
        bind(wizard, app_logins(env), "SetupWizard", "row_for", "lookup_row")
        opts = [{"label": p.name, "value": p.id} for p in (self.shed, providers.get("netcup"))]
        choice = wizard.row_for({"id": "where", "type": "choice", "label": "Where", "options": opts})
        choice.get_selected.return_value = 0
        wizard.rows["where"] = (mock.Mock(), "")      # step_page hides the surrounding group
        _, selected = wizard.lookup_row({"label": "Server", "lookup": "where"})
        gtk.Button.return_value.connect.call_args.args[1]()
        self.assertIn("kiwi-shed-", wizard.get["provider_token"]())
        self.assertEqual(selected(), "west-7")
        choice.get_selected.return_value = 1
        choice.connect.call_args.args[1]()
        self.assertEqual((selected(), wizard.get["provider_token"]()), ("", ""))
        # Back to the same choice while its first browser sign-in was still open.
        choice.get_selected.return_value = 0
        pending = []
        glib.idle_add.side_effect = lambda fn, *args: pending.append(lambda: fn(*args))
        sub.Popen.return_value.stdout = ["https://old.example.org"]
        gtk.Button.return_value.connect.call_args.args[1]()
        old = sub.Popen.call_args.args[0][-1]
        choice.get_selected.return_value = 1
        choice.connect.call_args.args[1]()
        choice.get_selected.return_value = 0
        glib.idle_add.side_effect = lambda fn, *args: fn(*args)
        sub.Popen.return_value.stdout = []
        env["run_cli"] = lambda *a, **kw: (0, json.dumps([dict(self.shed.servers()[0], id="east-8")]), "")
        gtk.Button.return_value.connect.call_args.args[1]()
        new = sub.Popen.call_args.args[0][-1]
        self.assertNotEqual(old, new)
        for done in pending:
            done()
        gtk.UriLauncher.new.assert_not_called()
        self.assertEqual((selected(), wizard.get["provider_token"]()), ("east-8", new))

    def test_unchecked_media_prevent_even_a_restart(self):
        record = dict(name="gate", key="installer", target="ucore", media="old", pending=True)
        fleetstate._write(self.f.dir, {"server_installs": {"shed:west-7": record}})
        rc, said = self.command("vps", "restart", self.path, "gate")
        self.assertEqual(rc, 1, said)
        self.assertIn("Check the install media", said)
        self.assertEqual(self.shed.calls, [("server", "west-7", self.token)])

    def test_records_belong_to_one_provider(self):
        r = dict(name="gate", key="before", media="old", target="coreos-ram", pending=True)
        state = {"server_installs": {"netcup:7": r, "shed:west-7": dict(r, key="here")}}
        fleetstate._write(self.f.dir, state)
        self.assertEqual(install.plan(self.h, self.f.dir)["before"]["server"]["key"], "here")
        self.assertEqual(wipe.isos(state, self.h), ["here"])
        self.assertEqual(wipe.isos(state, self.h, {"id": "7"}), [])
        self.assertFalse(fleetstate._readable({"server_installs": {"netcup:west-7": r}}))
        state[renew.KEY] = {"gate": {"phase": "clean", "server": 7, "uploaded": "other.iso"}}
        self.assertEqual(wipe.isos(state, self.h, {"id": "7"}), [])
        with self.assertRaises(renew.Stuck):
            renew.Renewal(self.f, self.h, self.shed, lambda: state, mock.Mock(), None, None).step()
        wipe.note(self.f, self.h, wipe.SENT, {"id": "west-7"})
        state = fleetstate.read(self.f.dir)
        self.assertTrue(wipe.record(state, self.h))
        self.h.cfg["vps"]["provider"] = "netcup"
        self.assertFalse(wipe.record(state, self.h))

    def test_changing_to_a_numeric_provider_during_attach_still_cleans_up(self):
        s = self.shed
        s.can += ("media", "disks")
        sid = "west-7"
        before = install.confirmed(install.saved(self.path, "gate", sid=sid))

        def check():
            install.check(install.saved(self.path, "gate", sid=sid), before)

        def change(server, key):
            util.write_text(self.path, NETWORK.replace("provider: shed, server: west-7", "provider: netcup, server: 7"))

        s.upload, s.attach, s.detach = mock.Mock(), change, mock.Mock()
        s.attached = mock.Mock(side_effect=[None, "installer", "installer", None, None])
        with self.assertRaisesRegex(util.KiwiError, "Check the install again"):
            install.install(s, {"id": sid, "bootorder": ["HDD"]}, self.path, "installer", mock.Mock(), check)
        s.detach.assert_called_once_with(sid)
        self.assertEqual(s.calls, [("power", sid, False), ("order", sid, ["HDD"]), ("power", sid, True)])

    def test_a_server_protected_during_the_disk_check_is_not_formatted(self):
        s = providers.session(self.shed, self.token)
        s.can += ("disks", "snapshots")
        s.state = lambda sid: "off"
        s.snapshots = mock.Mock(return_value=[])
        s.format_disk = mock.Mock()
        disk = {"name": "sda", "size_gb": 10, "key": "first"}

        def disks(sid):
            if s.disks.call_count == 3:
                os.environ["KIWI_NEVER"] = "203.0.113.7"
            return [disk]

        with mock.patch.dict(os.environ, KIWI_NEVER=""):
            s.disks = mock.Mock(side_effect=disks)
            shown = wipe.at_provider_now(s, {"id": "west-7"})
            with self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
                wipe.at_provider(self.h, s, shown, wait=False)
        s.format_disk.assert_not_called()

    def test_even_a_provider_that_cannot_format_can_protect_an_ssh_erase(self):
        with mock.patch.dict(os.environ, KIWI_NEVER="203.0.113.7"), self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
            wipe._provider(self.f, self.h, *wipe.client_of(self.f, self.h))

    def test_an_ssh_erase_needs_the_provider_to_check_all_addresses_when_the_list_is_in_use(self):
        os.unlink(self.token)
        with mock.patch.dict(os.environ, KIWI_NEVER="203.0.113.7"), self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
            wipe._provider(self.f, self.h, *wipe.client_of(self.f, self.h))
        with mock.patch.dict(os.environ, KIWI_NEVER=""):
            self.assertEqual(wipe._provider(self.f, self.h, *wipe.client_of(self.f, self.h))[2], "shed:west-7")

    def test_a_machine_at_a_hoster_kiwi_does_not_know_is_erased_over_ssh(self):
        """vps.provider takes any name. Erase and Delete network ended there with "is no hosting provider kiwi-server knows"."""
        with mock.patch.object(self.h, "provider", return_value="a-small-hoster"):
            client, why = wipe.client_of(self.f, self.h)
            self.assertIsNone(client)
            with mock.patch.dict(os.environ, KIWI_NEVER=""):
                self.assertEqual(wipe._provider(self.f, self.h, client, why), (None, "Kiwi cannot erase a server at a-small-hoster", ""))
            with mock.patch.dict(os.environ, KIWI_NEVER="203.0.113.7"), self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
                wipe._provider(self.f, self.h, client, why)

    def test_an_erase_checks_the_disk_key_and_the_provider(self):
        s = providers.session(self.shed, self.token)
        s.can += ("disks", "snapshots")
        s.snapshots = mock.Mock(return_value=[])
        s.format_disk = mock.Mock()
        disk = {"name": "sda", "size_gb": 10, "key": "first"}
        s.disks = mock.Mock(side_effect=[[disk], [dict(disk, key="second")], [dict(disk, name=None)]])
        shown = wipe.at_provider_now(s, {"id": "west-7"})
        other = dict(shown, provider="netcup")
        self.assertNotEqual(wipe._inventory(shown), wipe._inventory(other))
        with self.assertRaisesRegex(util.KiwiError, "provider"):
            wipe.at_provider(self.h, s, other, wait=False)
        with mock.patch.object(self.h, "provider", return_value="netcup"), self.assertRaisesRegex(util.KiwiError, "provider"):
            wipe.at_provider(self.h, s, shown, wait=False)
        self.assertFalse(s.calls)
        with self.assertRaisesRegex(util.KiwiError, "other disks"):
            wipe.at_provider(self.h, s, shown, wait=False)
        with self.assertRaisesRegex(util.KiwiError, "no disk"):
            wipe.at_provider_now(s, {"id": "west-7"})
        s.format_disk.assert_not_called()


class TestBoundary(unittest.TestCase):
    def test_only_plain_data_crosses_the_boundary(self):
        raw = {"id": 7, "name": "server", "serverLiveInfo": {"state": "RUNNING", "maxServerMemoryInMiB": 256}, "architecture": "x86"}
        api = mock.Mock()
        api.server.return_value = api.find.return_value = raw
        api.disks.return_value = [{"name": "first", "capacityInMiB": 2048, "storageDriver": "SATA"}]
        api.state.return_value = "SHUTOFF"
        p = providers.using(api)
        self.assertNotIn("create", p.can)
        self.assertEqual(p.state("7"), "off")
        self.assertEqual(p.find("server")["id"], "7")
        got = p.server("7")
        self.assertEqual(json.loads(json.dumps(got)), got)
        self.assertEqual((got["state"], got["memory_mb"], got["arch"], got["raw"]), ("on", 256, "x86", raw))
        self.assertEqual(got["disks"][0]["size_gb"], 2)
        self.assertIn("key", got["disks"][0])
        api.server.assert_called_once_with(7)

    def test_sign_in_only_returns_the_public_code_and_the_login_path(self):
        with tempfile.TemporaryDirectory() as folder:
            p = providers.session(providers.get("netcup"), os.path.join(folder, "login"))
            ask = {"verification_uri_complete": "https://example.org", "user_code": "visible", "device_code": "hidden"}
            done = {"access_token": "private", "refresh_token": "secret"}
            with mock.patch.object(p._api, "_form", side_effect=[(200, ask), (200, done)]), mock.patch.object(netcup.time, "sleep"):
                self.assertEqual(p.sign_in(), {"show": "https://example.org", "code": "visible"})
                self.assertEqual(p.sign_in("visible"), {"token": p.token_path})
            self.assertEqual(json.loads(util.read_text(p.token_path))["refresh_token"], "secret")
            with mock.patch.object(p._api, "_form", return_value=(200, done)) as refresh, mock.patch.object(p._api, "_http", return_value=(200, b"[]")):
                self.assertEqual(p.servers(), [])
                self.assertEqual(refresh.call_args.kwargs["grant_type"], "refresh_token")
            self.assertEqual(p._api._detail(b'{"message":"refused hidden"}'), "")
            self.assertEqual(p._api._detail(b"<Error>private upload</Error>"), "")
            self.assertEqual(p._api._detail(b'{"token":"private upload"}'), "")
            self.assertEqual(p._api._detail(b'{"message":"already there"}'), "already there")

    def test_a_prefix_can_protect_a_server_but_is_not_its_install_address(self):
        api = netcup.Netcup("")
        raw = {"id": 7, "name": "west", "ipv6Addresses": [{"networkPrefix": "2001:db8:1::"}]}
        with mock.patch.dict(os.environ, KIWI_NEVER="2001:db8:1::"):
            self.assertTrue(netcup.untouchable(raw))
            self.assertTrue(providers.untouchable(providers._server(raw)))
        with mock.patch.object(api, "servers", return_value=[raw]), mock.patch.object(api, "server", return_value=raw):
            p = providers.using(api)
            self.assertEqual(providers.choices(p), [])
            raw.update(ipv4Addresses=[{"ip": "203.0.113.7"}], nickname={"private": "unexpected"})
            self.assertEqual(providers.choices(p), [dict(id=7, name="west", address="203.0.113.7", label="west · 203.0.113.7")])

    def test_invalid_server_numbers_are_refused(self):
        for sid in ("+7", " 7", -7, 7.5, None, False, ""):
            with self.subTest(sid=sid), self.assertRaises(util.KiwiError):
                providers._server({"id": sid})

    def test_only_documented_fields_are_printed_even_when_a_description_quotes_a_token(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        path = os.path.join(folder, "fleet.yaml")
        util.write_text(path, NETWORK.replace("shed, server: west-7", "netcup, server: 7"))
        api = netcup.Netcup(os.path.join(folder, "token"))
        api._keep(dict(access_token="private-first", refresh_token="private-before"))
        api._keep(dict(access_token="private-next", refresh_token="private-current"))
        row = dict(id="007", name="west", extra="private-next", nickname="private-first", hostname={"value": "extra"})
        snap = dict(name="before", creationTime="2026-12-01", online=True, description="copy private-current", extra="private-before")
        with mock.patch.object(netcup, "Netcup", return_value=api), mock.patch.object(api, "servers", return_value=[row]), \
                mock.patch.object(api, "find", return_value=row), mock.patch.object(api, "snapshots", return_value=[snap]):
            with mock.patch.object(api, "disks", return_value=[dict(name="disk", storageDriver="SATA", extra="unexpected")]), \
                    mock.patch.object(api, "attached_iso", return_value="private-first"):
                rc, said = TestShed.command(self, "vps", "probe", path, "gate", "--porcelain")
            self.assertEqual(rc, 0, said)
            self.assertNotIn("private", said)
            self.assertNotIn("extra", said)
            self.assertEqual(json.loads(said)["disks"][0]["name"], "disk")
            rc, said = TestShed.command(self, "vps", "restart", path, "gate", "--dry-run")
            self.assertEqual(rc, 0, said)
            self.assertIn("west", said)
            self.assertNotIn("private", said)
            for args, name in ((["list", path], "west"), (["snapshots", path, "gate"], "before")):
                for output in ([], ["--porcelain"]):
                    rc, said = TestShed.command(self, "vps", *args, *output)
                    self.assertEqual(rc, 0, said)
                    self.assertIn(name, said)
                    self.assertNotIn("private", said)
                    self.assertNotIn("extra", said)
                    if output:
                        got = json.loads(said)[0]
                        if name == "west":
                            self.assertEqual(got["id"], 7)
                        else:
                            self.assertTrue(got["online"])
                            self.assertEqual(got["creationTime"], snap["creationTime"])

    def test_each_layer_rejects_an_answer_for_another_number(self):
        api = netcup.Netcup("")
        with mock.patch.object(api, "api", return_value={"id": 8}), self.assertRaisesRegex(providers.Changed, "server 8 for 7"):
            api.server(7)
        with self.assertRaisesRegex(providers.Changed, "server 8 for 7"):
            providers.identity(None, providers.using(api), "7", {"id": 8})

    def test_even_restoring_power_cannot_pass_the_last_netcup_guard(self):
        api = netcup.Netcup("")
        with mock.patch.dict(os.environ, KIWI_NEVER="7"), mock.patch.object(api, "_http", return_value=(200, b"")) as sent, \
                mock.patch.object(api, "_token", return_value="token"):
            p = providers.using(api)
            for on in (True, False):
                with self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
                    p.power("7", on)
            with self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
                p.power_back("7")
            os.environ["KIWI_NEVER"] = "007"
            with self.assertRaisesRegex(util.KiwiError, "KIWI_NEVER"):
                api.power(7, True)
            sent.assert_not_called()

    def test_private_device_code_and_previous_login_are_not_repeated(self):
        with tempfile.TemporaryDirectory() as folder:
            api = netcup.Netcup(os.path.join(folder, "token"))
            ask = dict(verification_uri_complete="https://example.org", device_code="private-device", user_code="user-code")
            with mock.patch.object(netcup.time, "sleep"), mock.patch.object(api, "_form", side_effect=[
                    (200, ask), (400, {"error_description": "refused private-device"})]):
                login = api.login()
                next(login)
                with self.assertRaises(util.KiwiError) as caught:
                    next(login)
                self.assertNotIn("private-device", str(caught.exception))
            api._keep(dict(access_token="private-old", refresh_token="private-first"))
            api.expires = 0
            with mock.patch.object(api, "_form", return_value=(200, dict(access_token="new", refresh_token="current"))):
                api._token()
            for word in ("private-old", "private-first", "private-device", "user-code"):
                with self.subTest(word=word), mock.patch.object(api, "_http", return_value=(400, ("refused " + word).encode())):
                    with self.assertRaises(util.KiwiError) as caught:
                        api.servers()
                    self.assertNotIn(word, str(caught.exception))

    def test_no_credentials_in_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            p = providers.session(providers.get("netcup"), os.path.join(folder, "login"))
            p._api._keep(dict(access_token="access-private", refresh_token="refresh-private"))
            for answer in ({"message": "refused access-private"}, {"message": "refresh-private"}, {"message": "Authorization: Bearer abc"},
                           {"message": "https://example.org/?private"}, {"token": "private"}):
                with self.subTest(answer=answer), mock.patch.object(p._api, "_http", return_value=(400, json.dumps(answer).encode())):
                    with self.assertRaises(util.KiwiError) as caught:
                        p.power("7", False)
                    self.assertEqual(caught.exception.kind, "refused")
                    self.assertNotIn("private", str(caught.exception))
                    self.assertNotIn("Bearer", str(caught.exception))


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen") and tk._have_web(), "age, fastapi or uvicorn not installed")
class TestPageAndKiwi(tk.WebBase):
    call = provision.TestProvisionApi.call

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(providers.PROVIDERS, shed=Shed()))
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        util.write_text(self.c.fleet_path, NETWORK)
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.gate = dict(name="gate", hostname="gate.kiwi", role="master", modules=[], sites=[], provider="shed", phase="build")
        self.enterContext(mock.patch.object(self.c, "fleet_info", return_value={"hosts": [self.gate]}))

    def test_add_only_offers_the_chosen_account_on_the_page_and_in_kiwi(self):
        self.c.fleet_info.return_value = {"hosts": []}
        with mock.patch.object(self.c, "schema", return_value={}):
            body = self.ask("/machines/add?kind=rented&way=shed")[1]
            self.assertTrue('data-provider="shed"' in body)
            self.assertFalse('data-provider="netcup"' in body)
            choices = self.call("GET", "/api/machines/add")[1]
        rented = next(k for k in choices["kinds"] if k["kind"] == "rented")
        way = next(w for w in rented["ways"] if w["way"] == "shed")
        self.assertEqual(way["text"], "ISO to upload")
        self.assertNotIn("erased", json.dumps(way))
        status, login, _ = self.call("POST", "/api/hosters/shed/login", {})
        self.assertEqual(status, 200)
        self.assertNotIn("private", json.dumps(login))
        self.assertEqual(self.call("GET", "/api/hosters/netcup/login/" + login["handle"])[0], 404)
        providers.get("shed").can = ()
        self.assertEqual(self.call("POST", "/api/hosters/shed/login", {})[0], 404)

    def test_add_rejects_a_login_at_a_different_provider(self):
        self.c.fleet_info.return_value = {"hosts": []}
        self.c._hoster["login"] = dict(provider="netcup", state="listed", rows=[dict(id=7, address="203.0.113.7")], token=self.c.fleet_path)
        with mock.patch.object(self.c, "schema", return_value={}):
            status, out, _ = self.call("POST", "/api/machines/add", dict(kind="rented", way="shed", hoster="login", provider_server="7"))
        self.assertEqual(status, 400, out)
        self.assertIn("log in there again", out["error"])
        with mock.patch.object(self.c, "schema", return_value={}), mock.patch.object(self.c, "_hoster_pick", wraps=self.c._hoster_pick) as pick:
            body = self.ask("/machines/add?kind=rented&way=shed")[1]
            csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
            status, where = self.ask("/machines/add-master", dict(way="shed", hoster="login", provider_server="7", csrf=csrf))
            self.assertEqual(status, 303, where)
            self.assertTrue(where.startswith("/machines/add?"), where)
            self.assertEqual(pick.call_args.args[1]["master_where"], "shed")
        self.assertEqual(util.read_text(self.c.fleet_path), NETWORK)

    def test_manual_install_and_restart(self):
        home = self.ask("/")[1]
        self.assertIn("Make install media", home)
        self.assertNotIn("Install at shed", home)
        steps = self.call("GET", "/api/steps")[1]["steps"]
        self.assertEqual(steps[0]["actions"][0]["job"]["action"], "build")
        self.assertNotIn("again", json.dumps(steps[0]["actions"]))
        self.gate.update(phase="applied")
        for path in ("/hosts/gate?look=shared", "/hosts/gate?format=json"):
            body = self.ask(path)[1]
            self.assertTrue("Restart at provider" in body, path)
            for what in ("Server snapshots", "Install at shed", "vps-server"):
                self.assertFalse(what in body, (what, path))
        with mock.patch.object(self.c, "_vps_snapshots") as snapshots:
            status, body = self.ask("/hosts/gate/server?format=json")
            self.assertEqual((status, json.loads(body)["place"]["title"]), (200, "Restart at provider"))
            self.assertNotIn("vps-snapshot", body)
            self.assertNotIn("vps-rescue", body)
            snapshots.assert_not_called()

    def test_the_question_and_the_job_name_the_same_provider_and_server(self):
        s = providers.get("shed")
        s.can += ("snapshots", "rescue")
        s.snapshots = mock.Mock(return_value=[{"name": "before"}])
        s.revert, s.rescue_on, s.rescue_off = mock.Mock(), mock.Mock(), mock.Mock()
        for do in ("machine:vps-restart:gate", "vps-revert:before:gate", "vps-rescue:on:gate", "vps-rescue:off:gate"):
            with self.subTest(do=do), mock.patch.object(self.c, "_start_job") as worker:
                path = self.c.fleet_path
                util.write_text(path, NETWORK)
                status, act, _ = self.call("POST", "/api/act", {"do": do})
                self.assertEqual(status, 200, act)
                self.assertIn("shed:west-7", act["confirm"])
                fields = act["fields"]
                job = dict(action=fields["action"], hosts=["gate"], at=fields.get("at", ""), confirmed=fields["confirmed"])
                self.assertEqual(self.call("POST", "/api/jobs", dict(job, confirmed=""))[0], 400)
                self.assertEqual(self.call("POST", "/api/jobs", job)[0], 200)
                argv = worker.call_args.args[1][len(self.c.kiwi):]
                self.assertIn("--confirmed=shed:west-7", argv)
                for changed in (NETWORK.replace("west-7", "east-8"), NETWORK.replace("shed", "other")):
                    util.write_text(path, changed)
                    other = Shed()
                    other.id, other.can = "other", s.can
                    with mock.patch.dict(providers.PROVIDERS, other=other):
                        self.assertEqual(self.call("POST", "/api/jobs", job)[0], 400)
                        rc, said = TestShed.command(self, *argv)
                        self.assertEqual(rc, 1, said)
                        self.assertIn("server changed", said)
                        self.assertFalse(any(c[0] == "power" for c in s.calls + other.calls))
                worker.assert_called_once()
                s.revert.assert_not_called()

    def test_install_card_and_steps_draw_without_the_provider(self):
        s = providers.get("shed")
        s.can = providers.INSTALL
        s.is_id = lambda word: word.startswith("west-")
        util.write_text(self.c.fleet_path, NETWORK.replace("west-7", "203.0.113.7"))
        with mock.patch.object(s, "find", side_effect=util.KiwiError("away")) as find:
            home = self.ask("/")[1]
            steps = self.call("GET", "/api/steps")[1]["steps"]
        find.assert_not_called()
        self.assertIn("server 203.0.113.7", home)
        self.assertIn("server 203.0.113.7", steps[0]["actions"][0]["confirm"])

    def test_the_snapshot_list_pins_take_rescue_and_revert(self):
        s = providers.get("shed")
        s.can += ("snapshots", "rescue")
        s.is_id = lambda word: word.startswith("west-")
        s.find = mock.Mock(return_value={"id": "west-7"})
        util.write_text(self.c.fleet_path, NETWORK.replace("west-7", "west"))
        with mock.patch("kiwiserver.control.threading.Thread") as worker:
            self.assertTrue(self.c.vps_server("gate")["waiting"])
        s.find.assert_not_called()
        with mock.patch("kiwiserver.control.subprocess.run", return_value=types.SimpleNamespace(returncode=0, stdout='[{"name":"old"}]')) as run:
            worker.call_args.kwargs["target"]()
        self.assertIn("--confirmed=shed:west-7", run.call_args.args[0])
        listed = self.c.vps_server("gate")
        s.find.reset_mock()
        with mock.patch.object(self.c, "vps_server", return_value=listed):
            acts = json.loads(self.ask("/hosts/gate/server?format=json")[1])["acts"]
            self.assertIn('name="confirmed" value="shed:west-7"', self.ask("/hosts/gate/server")[1])
        s.find.assert_not_called()
        s.find.return_value = {"id": "west-8"}
        for do in ("run:vps-snapshot:gate", "vps-revert:old:gate", "vps-rescue:on:gate"):
            with self.subTest(do=do):
                self.assertIn("shed:west-7", acts[do]["confirm"])
                fields = acts[do]["fields"]
                self.assertEqual(fields["confirmed"], "shed:west-7")
                with self.assertRaises(util.KiwiError):
                    self.c.argv(fields["action"], ["gate"], at=fields.get("at", ""), confirmed=fields["confirmed"])

    def test_snapshot_retry_keeps_the_number(self):
        s = providers.get("shed")
        s.can += ("snapshots",)
        with mock.patch.object(self.c, "_start_job") as worker:
            jid = self.c.start("vps-snapshot", ["gate"], confirmed="shed:west-7")
            job = dict(worker.call_args.args[0], state="failed")
            util.write_text(self.c.fleet_path, NETWORK.replace("west-7", "east-8"))
            with mock.patch.object(self.c, "job", return_value=job), self.assertRaises(util.KiwiError):
                self.c.again(jid)
            worker.assert_called_once()

    def test_a_page_with_a_server_known_by_its_address_asks_no_provider(self):
        """Its settings name it by its address: a provider that is away held up every page and froze the app (29 Dec 2026)."""
        path, s = self.c.fleet_path, providers.get("shed")
        s.is_id = lambda word: word.startswith("west-")
        util.write_text(path, NETWORK.replace("west-7", "203.0.113.7"))
        with mock.patch.object(s, "find", side_effect=AssertionError("asked while drawing")):
            status, act, _ = self.call("POST", "/api/act", {"do": "machine:vps-restart:gate"})
        self.assertEqual((status, act.get("href")), (200, "/hosts/gate/server"), act)       # (which server that is: asked there)
        with mock.patch.object(s, "find", side_effect=AssertionError("asked while drawing")), mock.patch("kiwiserver.control.threading.Thread") as worker:
            page = json.loads(self.ask("/hosts/gate/server?format=json")[1])
        self.assertEqual(page["acts"]["machine:vps-restart:gate"].get("href"), "/hosts/gate/server")
        with mock.patch.object(type(s), "find", lambda p, word: p.server("west-7")):
            worker.call_args.kwargs["target"]()
        act = json.loads(self.ask("/hosts/gate/server?format=json")[1])["acts"]["machine:vps-restart:gate"]
        self.assertIn("gate (203.0.113.7, shed:west-7)", act["confirm"])
        fields = act["fields"]
        self.assertEqual(fields["confirmed"], "shed:west-7")
        for by_name in ("?shed 203.0.113.7", "203.0.113.7", "west"):         # (a name or an address is no answer: another server can have it by now)
            with mock.patch.object(type(s), "find", lambda p, word: p.server("west-7")):
                self.assertEqual(self.call("POST", "/api/jobs", dict(action="vps-restart", hosts=["gate"], confirmed=by_name))[0], 400)
                self.assertEqual(cli.main(["vps", "restart", path, "gate", "--confirmed=" + by_name]), 1)
        job = dict(action=fields["action"], hosts=["gate"], confirmed=fields["confirmed"])
        at = {"203.0.113.7": "west-7", "203.0.113.8": "west-8"}
        with mock.patch.object(self.c, "_start_job") as worker, mock.patch.object(type(s), "find", lambda p, word: p.server(at[word])):
            self.assertEqual(self.call("POST", "/api/jobs", job)[0], 200)
            self.assertIn("--confirmed=shed:west-7", worker.call_args.args[1])      # (looked up now, and held to from here on)
            util.write_text(path, NETWORK.replace("west-7", "203.0.113.8"))         # another server since the question
            self.assertEqual(self.call("POST", "/api/jobs", job)[0], 400)
            worker.assert_called_once()

    def test_even_a_direct_request_cannot_queue_an_unsupported_action(self):
        for do in ("machine:vps-server:gate", "run:vps-snapshot:gate", "vps-revert:before:gate", "vps-rescue:on:gate"):
            self.assertEqual(self.call("POST", "/api/act", {"do": do})[0], 404, do)
        self.assertEqual(self.call("POST", "/api/act", {"do": "machine:vps-restart:gate"})[0], 200)
        for job in (dict(action="setup", again=True), dict(action="vps-snapshot"), dict(action="vps-revert", at="before"), dict(action="vps-rescue", at="on")):
            self.assertEqual(self.call("POST", "/api/jobs", dict(job, hosts=["gate"]))[0], 400, job)
