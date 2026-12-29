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

from kiwiserver import addflow, cli, config, fleetstate, install, machtable, netcup, providers, renew, setup, ui, util, watchdog, wipe  # noqa: E402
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
        for action in ("login", "list"):
            rc, said = self.command("vps", action, self.path, "--provider", "shed")
            self.assertEqual(rc, 0, said)
        rc, said = self.command("vps", "probe", self.path, "gate", "--porcelain")
        self.assertEqual(rc, 0, said)
        self.assertEqual(json.loads(said)["id"], "west-7")
        rc, said = self.command("vps", "restart", self.path, "gate")
        self.assertEqual(rc, 0, said)
        self.assertEqual(self.shed.calls, [("server", "west-7", self.token)] * 2 + [("power", "west-7", False), ("power", "west-7", True)])
        self.assertEqual(watchdog.rebootable(self.h), "west-7")
        self.assertIsNone(wipe.client_of(self.f, self.h)[0])
        self.h.target = "coreos-ram"
        self.assertFalse(renew.can(self.f, self.h))
        with self.assertRaises(util.KiwiError):
            cli._image_store(self.f, self.h)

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
        guide = window_part("guide_step", dict(providersmod=providers, machtable=machtable))
        win.status["papaya"] = gate
        win.phase_of, win.group_of = lambda h: "build", lambda h: "Masters"
        self.assertEqual(guide(win, "papaya")[1], "Make install media")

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
                   run_cli=lambda *a, **kw: (0, json.dumps(self.shed.servers()), ""))
        bind(wizard, env, "SetupWizard", "row_for", "lookup_row")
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
        gtk.Button.return_value.connect.call_args.args[1]()
        choice.get_selected.return_value = 1
        choice.connect.call_args.args[1]()
        choice.get_selected.return_value = 0
        for done in pending:
            done()
        self.assertEqual((selected(), wizard.get["provider_token"]()), ("", ""))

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

    def test_an_erase_checks_the_disk_key_and_the_provider(self):
        s = self.shed
        s.can += ("disks", "snapshots")
        s.snapshots = mock.Mock(return_value=[])
        s.format_disk = mock.Mock()
        disk = {"name": "sda", "size_gb": 10, "key": "first"}
        s.disks = mock.Mock(side_effect=[[disk], [dict(disk, key="second")], [dict(disk, name=None)]])
        shown = wipe.at_provider_now(s, {"id": "7"})
        other = dict(shown, provider="netcup")
        self.assertNotEqual(wipe._inventory(shown), wipe._inventory(other))
        with self.assertRaisesRegex(util.KiwiError, "provider"):
            wipe.at_provider(self.h, s, other, wait=False)
        self.assertFalse(s.calls)
        with self.assertRaisesRegex(util.KiwiError, "other disks"):
            wipe.at_provider(self.h, s, shown, wait=False)
        with self.assertRaisesRegex(util.KiwiError, "no disk"):
            wipe.at_provider_now(s, {"id": "7"})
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
            self.assertEqual(p._api._detail(b"<Error>private upload</Error>"), "")
            self.assertEqual(p._api._detail(b'{"token":"private upload"}'), "")
            self.assertEqual(p._api._detail(b'{"message":"already there"}'), "already there")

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
            self.assertEqual(status, 404)
            self.assertNotIn("vps-snapshot", body)
            self.assertNotIn("vps-rescue", body)
            snapshots.assert_not_called()

    def test_even_a_direct_request_cannot_queue_an_unsupported_action(self):
        for do in ("machine:vps-server:gate", "run:vps-snapshot:gate", "vps-revert:before:gate", "vps-rescue:on:gate"):
            self.assertEqual(self.call("POST", "/api/act", {"do": do})[0], 404, do)
        self.assertEqual(self.call("POST", "/api/act", {"do": "machine:vps-restart:gate"})[0], 200)
        for job in (dict(action="setup", again=True), dict(action="vps-snapshot"), dict(action="vps-revert", at="before"), dict(action="vps-rescue", at="on")):
            self.assertEqual(self.call("POST", "/api/jobs", dict(job, hosts=["gate"]))[0], 400, job)
