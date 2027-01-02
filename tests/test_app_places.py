"""The shared places' actions in Kiwi Server, without a display."""
import ast
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import types
import unittest
import urllib.parse
from unittest import mock

import test_ui as t
from kiwiserver import addone, areas, card, cli, controlsync, facts, install, machtable, qr, rotate, ui, util


APP = os.path.join(t.ROOT, "gui", "kiwi-server-gui")
with open(APP) as fh:
    tree = ast.parse(fh.read())
classes = {c.name: c for c in tree.body if isinstance(c, ast.ClassDef)}


def bind(obj, env, cls, *names):
    methods = [f for f in classes[cls].body if isinstance(f, ast.FunctionDef) and f.name in names]
    exec(compile(ast.Module(methods, []), APP, "exec"), env)
    for f in methods:
        setattr(obj, f.name, types.MethodType(env[f.name], obj))


def local(cls, method):
    """Only this drawing's handlers: a verb known to Accounts does not help a button in Devices."""
    draw = next(f for f in classes[cls].body if isinstance(f, ast.FunctionDef) and f.name == method)
    tables = [n.value for n in ast.walk(draw) if isinstance(n, ast.keyword) and n.arg == "local" and isinstance(n.value, ast.Dict)
              or isinstance(n, ast.Assign) and getattr(n.targets[0], "attr", "") == "handlers"]
    # (the Person… dialogs share one: what each gives it, and what it adds)
    tables += [d for n in ast.walk(draw) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "person_dialog" for d in n.args if isinstance(d, ast.Dict)]
    tables += [d for n in ast.walk(draw) if method == "person_dialog" and isinstance(n, ast.keyword) and n.arg == "local" for d in ast.walk(n.value) if isinstance(d, ast.Dict)]
    env = {"self": types.SimpleNamespace()}
    for c in [cls] + [b.id for b in classes[cls].bases if isinstance(b, ast.Name) and b.id in classes]:      # (its own, or of what it is made from; also **self.ways())
        bind(env["self"], env, c, *(v.attr for d in tables for v in (getattr(x, "func", x) for x in d.values) if isinstance(v, ast.Attribute)))
    names = {v.id for d in tables for v in d.values if isinstance(v, ast.Name)}
    nested = [f for f in ast.walk(draw) if isinstance(f, ast.FunctionDef) and f.name in names]
    exec(compile(ast.Module(nested, []), APP, "exec"), env)
    return {k: v for d in tables for k, v in eval(compile(ast.Expression(d), APP, "eval"), env).items()}


def actions(x):
    if isinstance(x, dict):
        if x.get("where") not in (None, "app"):
            return
        for key, value in x.items():
            if key in ("do", "go", "to") and isinstance(value, str) and value:
                yield value
            elif key == "links":
                yield from (path for _label, path in value)
            else:
                yield from actions(value)
    elif isinstance(x, (list, tuple)):
        for item in x:
            yield from actions(item)


class NetworkMenu(unittest.TestCase):
    """The name at the top of Kiwi Server's sidebar: the networks this computer knows, and what makes another one (455)."""

    def test_its_entries(self):
        from kiwiserver import front
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, n, "fleet.yaml") for n in ("one", "two")]
            for path, label in zip(paths, ("Zwei", "Berg")):
                os.mkdir(os.path.dirname(path))
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("defaults: {network_label: %s, domain: home}\n" % label)
            link = os.path.join(tmp, "link.yaml")
            os.symlink(paths[0], link)
            did = []
            win = types.SimpleNamespace(doc=types.SimpleNamespace(path=link), activate_action=lambda name: did.append(name),
                                        confirm_discard=lambda then: did.append("asked") or agreed, open_path=did.append)
            bind(win, {"os": os, "uimod": ui}, "Window", "network_menu", "open_recent")
            with mock.patch.object(front, "known_networks", return_value=paths):
                got = win.network_menu()
            line = got.index(None)
            self.assertEqual([(e[1], e[2], e[4]) for e in got[:line]], [("Berg", "home", False), ("Zwei", "home", True)])
            got[1][3]()                                     # the one that is open: nothing is read anew
            self.assertEqual(did, [])
            for agreed, then in ((True, ["asked", paths[1]]), (False, ["asked"])):      # (the other one: unsaved changes are asked about)
                got[0][3]()
                self.assertEqual(did, then)
                did.clear()
            self.assertEqual([e[1] for e in got[line + 1:]], ["Open fleet file…", "Start a new network…", "Join as controller…", "Restore network…"])
            for e in got[line + 1:]:
                e[3]()
            self.assertEqual(did, ["win.open", "win.new", "win.join", "win.restore"])
            win.doc.path = None                             # a computer that knows none yet
            with mock.patch.object(front, "known_networks", return_value=[]):
                self.assertEqual(len(win.network_menu()), 4)


class AppPlaces(unittest.TestCase):
    def setUp(self):
        self.env = dict(os=os, urllib=urllib, json=json, CLASSIC_UI=False, uimod=ui, areasmod=areas, addone=addone, machtable=machtable,
                        Gtk=mock.Mock(), Adw=mock.Mock(), GLib=mock.Mock(idle_add=lambda f, *a: f(*a)), Column=mock.Mock(),
                        KiwiError=util.KiwiError, DeviceDialog=type("DeviceDialog", (), {}), shared_column=mock.Mock(),
                        menu_button=mock.Mock(), svg_picture=mock.Mock(), threading=mock.Mock())
        exec(compile(ast.Module([f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name in ("person_menu", "account_scroll", "account_reset")], []), APP, "exec"), self.env)
        self.env["threading"].Thread.side_effect = lambda target, daemon: types.SimpleNamespace(start=target)
        methods = [f.name for f in classes["Window"].body if isinstance(f, ast.FunctionDef)]
        self.w = w = mock.Mock(spec=methods + ["doc", "split", "b_add"], ui_local=None, status={}, fleet_info={}, computer_reports=None, me={}, area_bins={}, store={}, generation=1)
        w.doc.dir = self.enterContext(tempfile.TemporaryDirectory())
        w.doc.path = os.path.join(w.doc.dir, "fleet.yaml")
        w.doc.hosts.return_value = []
        w.locked.return_value = False
        w.control_url.return_value = "https://control.orchard.home"
        bind(w, self.env, "Window", "ui_action", "ui_then", "ui_menu", "machine_ways", "machine_menu", "add_app",
             "ui_net", "answer_fleet", "control_page", "network_ca", "save_ca", "save_file", "incident_report", "write_card")

    def test_allow_sends_the_fingerprint_in_the_row(self):
        fp = "ABCD-EFGH-IJKL-MNOP"
        row = ui.waiting_devices({"waiting": [{"name": "pixel", "fingerprint": fp, "can": ["allow"]}]})[0]["rows"][0]
        self.assertIn(fp, row["sub"])
        run = mock.Mock(return_value=(0, "{}", ""))
        self.w.cli = "kiwi-server"
        bind(self.w, dict(self.env, run_cli=run), "Window", "join_answer")
        self.w.join_answer("allow", row["buttons"][0]["do"].partition(":")[2])
        self.assertEqual(run.call_args.args[1], ["control", "joins", self.w.doc.path, "allow", "pixel", fp, "--porcelain"])

    def test_confirm_the_key_in_add(self):
        from kiwiserver import addflow
        w, filled = self.w, mock.Mock()
        w.doc.dirty = False
        dialog = mock.Mock(win=w)
        env = dict(self.env, re=re, addflow=addflow, info_button=mock.Mock(), Pango=mock.Mock())
        bind(dialog, env, "AddMachineDialog", "go", "confirm_key")
        filled.values.side_effect = lambda: dict(name="fig", address="192.168.1.50", password="used once", login="root")
        filled.lacks.return_value = ""
        w._after_spawn, w.spawn.return_value = None, False      # (another job runs: the form stays, and that job's end is its own)
        dialog.go("home", "debian", filled)
        self.assertIsNone(w._after_spawn)
        dialog.close.assert_not_called()
        w.spawn.return_value = True
        dialog.go("home", "debian", filled)
        dialog.close.assert_called_once()
        self.assertEqual(w._after_spawn.asks, "host-key-new")
        choices = ["SHA256:one (ED25519)", "SHA256:two (RSA)"]
        answer = w.spawn.call_args.kwargs["on_name"]
        for fp in choices:
            answer("fingerprint " + fp)
        answer("host-key-new")
        w._after_spawn()
        self.assertIn("SSH host key", str(dialog.page.call_args))
        self.assertIn("Compare it with the one on the machine.", str(env["Adw"].mock_calls))
        env["info_button"].assert_called_with(ui.SSH_KEY_INFO)
        env["Gtk"].StringList.new.assert_called_with(["ED25519", "RSA"])
        self.assertEqual(env["Gtk"].Label.call_args.kwargs["label"], choices[0])
        label, again = dialog.page.call_args.args[-1]
        self.assertEqual(label, "Continue")
        env["Adw"].ComboRow.return_value.get_selected.return_value = 1
        again()
        args = w.spawn.call_args.args[0]
        self.assertEqual(args[args.index("--fingerprint") + 1], "SHA256:two")
        self.assertEqual(w.spawn.call_args.kwargs["secret"], "used once")
        self.assertNotIn("used once", args)
        # Without a name the command finds the machine of the first try, and the window opens the one at that address.
        filled.values.side_effect = lambda: dict(name="", address="192.168.1.50", password="used once", login="root")
        dialog.go("home", "debian", filled)
        args = w.spawn.call_args.args[0]
        self.assertEqual(args[:4], ["add", w.doc.path, "node", "--take-over"])
        blocks = {"lime": {"network": {"address": "192.168.1.5/24"}}, "fig": {"network": {"address": "192.168.1.50/24"}}}
        w.doc.hosts.return_value, w.doc.block = list(blocks), blocks.get
        w.select_scope.reset_mock()
        w._after_spawn()
        w.select_scope.assert_called_once_with("fig")

    def test_reset_link_in_classic_overview(self):
        w = self.w
        self.env.update(flow=mock.Mock(return_value="tiles"), tile=mock.Mock())
        bind(w, self.env, "Window", "render_fleet_classic")
        w.fleet_column, w.emergencies, w.on_network = mock.Mock(), [], True
        w.table_machines.return_value, w.picture.return_value = [], None
        w.numbers.return_value = dict(answers=False, attention=[], backup=None, running=0, expected=0)
        w.ui_draw.side_effect = lambda parts: parts
        text = "anna made a reset link for your account, 12:00, 01 Jan."
        w.joining = {"odd": [{"key": "one", "text": text, "at": ui.time.time()}]}
        w.render_fleet_classic()
        self.assertIn(text, str(w.fleet_column.show.call_args))

    def test_waiting_jobs_beside_the_bar_and_in_activity(self):
        w = self.w
        bind(w, self.env, "Window", "heard_bar", "stop_node_job")
        w.busy, w.job_queue = False, mock.Mock()
        w.ui_draw.return_value = [mock.Mock()]
        queue = [dict(id="job-1", action="apply", hosts=["a"], person="Anna", waits="until b is back"),
                 dict(id="job-2", action="status", hosts=["b"], user="admin", waits="the secret store is closed", can_stop=False)]
        bar = dict(title="Checking", job="job-3", queue=queue)
        w.heard_bar(0, bar)
        w.ui_draw.assert_not_called()
        w.heard_bar(1, bar)
        w.job_queue.set_visible.assert_called_with(True)
        group = w.ui_draw.call_args.args[0][0]
        first, second = group["rows"]
        self.assertIn("Anna", first["sub"])
        self.assertIn("Until b is back", first["sub"])
        self.assertIn("The secret store is closed", second["sub"])
        self.assertFalse(second.get("buttons"))
        stop, = first["buttons"]
        self.assertEqual(stop["label"], "Stop")
        api = mock.Mock()
        api.call.return_value = (200, {"stopped": True})
        with mock.patch.object(controlsync, "api_for", return_value=(api, None)):
            w.ui_action(stop["do"])()
        api.call.assert_called_once_with("POST", "/api/jobs/job-1/stop", {})
        self.assertEqual(w._node_bar, bar)
        w.heard_bar(1, dict(bar, job="job-1"))
        self.assertIsNone(w._node_bar)
        w.heard_bar(1, None)
        w.job_queue.set_visible.assert_called_with(False)
        dlg = types.SimpleNamespace(win=w, got={"queue": queue}, items=[dict(job="job-1", time="", what="Applying")],
                                    host=None, scroll=mock.Mock(), pick=mock.Mock(), load=mock.Mock())
        bind(dlg, self.env, "ActivityDialog", "mine", "fill")
        self.env["GLib"].idle_add = mock.Mock()
        w.ui_long.return_value = []
        dlg.fill()
        parts = w.ui_long.call_args.args[1]["parts"]
        self.assertIn(group, parts)
        self.assertEqual(list(actions(parts)).count("/jobs/job-1"), 1)
        self.env["CLASSIC_UI"] = True
        w.ui_draw.reset_mock()
        dlg.fill()
        self.assertEqual(w.ui_draw.call_args.args[0], [group])

    def card_handlers(self):
        """The card dialog handles both Back paths itself. Nothing is probed or written."""
        w, gtk = self.w, self.env["Gtk"]
        w.live, w.doc.data = {}, {}
        w.board_image.return_value = {"path": "loquat.img", "file": "loquat.img"}
        w.ui_draw.return_value = []
        gtk.Box.return_value.get_first_child.return_value = None
        back = mock.Mock()
        gtk.Button.side_effect = [back, mock.Mock()]
        with mock.patch.object(card, "unpacked_size", return_value=100), mock.patch.object(card, "build_sum", return_value="sum"), \
                mock.patch.object(card, "here", return_value=None):
            dialog = w.write_card("loquat")
        return w.ui_draw.call_args.kwargs["local"], {"/hosts/loquat/card": back.connect.call_args.args[1], "/hosts/loquat/install-media": dialog.close}

    def test_restore_from_a_machine_sends_both_lines_at_once(self):
        """The recovery key and the network password as it was last, which stays empty where admins have accounts."""
        dlg = types.SimpleNamespace(win=mock.Mock(), restore=True, keyed=False, machine=mock.Mock(), pw1=mock.Mock(),
                                    page_pw=mock.Mock(), note=mock.Mock(), go=mock.Mock(), source=mock.Mock())
        dlg.source.get_selected.return_value = 0
        dlg.machine.get_text.return_value = "papaya"
        dlg.pw1.get_text.return_value = "recovery key"
        dlg.page_pw.get_text.return_value = ""
        run = mock.Mock(return_value=(1, "", util.said("error: No answer.\n", ["copy-unreachable"])))
        self.env.update(run_cli=run, split_names=util.said, told=util.told)
        bind(dlg, self.env, "CopyDialog", "run", "done", "check", "fetches", "offsite")
        dlg.check()
        dlg.go.set_sensitive.assert_called_with(True)       # (with the password empty)
        dlg.run()
        self.assertEqual(run.call_args.kwargs["input"], "recovery key\n\n")
        dlg.page_pw.get_text.return_value = "last password"
        dlg.run()
        self.assertEqual(run.call_args.kwargs["input"], "recovery key\nlast password\n")
        self.assertEqual(run.call_count, 2)

    def test_unlock_disk_from_a_running_machines_warning(self):
        _, (p,), _ = facts.assess({"applied": True, "data_disks": facts.data_disks_of("/mnt/data locked tang")})
        w = self.w
        button = ui.problem_actions("fig", p)[0]
        w.ui_action(button["do"], button["label"])()
        args, message = ["unlock", w.doc.path, "fig", "--data"], "Kiwi is unlocking the data disks on fig."
        self.assertEqual(w.spawn.call_args.args, (args, message))
        self.env.update(dot=mock.Mock(), QUIETABLE=ui.QUIETABLE)
        bind(w, self.env, "Window", "attention_group")
        w.problem.return_value = p
        w.attention_group([("fig", "warn", p["text"])], False)
        self.assertEqual(w.action_button.call_args.args[:3], ("Unlock disk", args, message))

    def test_every_shared_action_and_path_has_a_handler(self):
        w = self.w
        # A machine not answering has grey entries. Check the handlers it has when it answers.
        net = t.made_up_net(side="app", admins={"state": "none"})
        w.status = {m["name"]: dict(m, ok=True) for m in net["machines"]}
        w.ui_machine.side_effect = w.status.__getitem__
        w.ticked_desks = set()
        cards, back = self.card_handlers()
        accounts = local("AccountsDialog", "build")
        own = {k: accounts for k in ("accounts", "account-new", "account-display", "account-erase", "account-import", "invite-new", "scim", "account-offboard")}
        own["account-link"] = local("AccountsDialog", "reset_link")
        own.update({"activity": local("ActivityDialog", "fill"), "access": local("AccessDialog", "build"),
                    "federation": local("FederationDialog", "build"), "rotate": local("RotateDialog", "show"),
                    "card": cards, "delete-network": local("Window", "delete_network_dialog"),
                    "remove": local("Window", "remove_host_dialog"), "controller-person": local("Window", "controller_person_shown"), "device-person": local("Window", "device_person"),
                    "add-controller": local("Window", "invite_controller"), "account-sign-on": accounts,
                    "logins": local("LoginsDialog", "draw")})
        for k in ("controller-person", "device-person", "add-controller"):
            own[k] = dict(own[k], **local("Window", "person_dialog"))
        # The two Add sheets and Settings have their own rows outside ui_draw.
        forms = types.SimpleNamespace()
        bind(forms, self.env, "Form", "test_message")
        bind(forms, self.env, "AddMachineDialog", "go")
        bind(forms, self.env, "DeviceDialog", "add", "add_agent")
        who = {"accounts": True, "names": [("anna", "anna"), ("carla", "carla")], "mine": ""}
        places = [p for p, sides in t.places() if "app" in sides or p["key"] == "remove"]
        w.clients_of.return_value = {p["title"]: {} for p in places if p["key"] == "desktop"}
        places += [ui.controllers(net), ui.incident_place(), dict(ui.sidebar(net), key="sidebar"),
                   {"key": "menu", "menu": [{"do": item[1]} for item in ui.main_menu("app") if item]},
                   {"key": "find", "rows": [{"go": do} for _, _, _, do in ui.find_index(net)]},
                   ui.use_network({"mark": "abcd", "link": "https://status.fig.home/#use=abcd"}),
                   ui.controller_person_place("pc", "*", [], admin_here=False), ui.add_controller_place(who),
                   ui.device_person_place("tablet", "carla", who, {"name": "carla", "controllers": ["pc"], "devices": ["tablet"]}),
                   *(ui.sign_on_place({"host": "fig", "app": "paperless", "title": "Documents (Paperless)", "connected": on, "admin": "admin", "admins": ["anna"],
                                       "accounts": ["anna"], "users": [{"user": "office", "name": "", "has": "2 documents", "how": "join", "account": "", "noted": ""}]})
                     for on in (False, True)),
                   ui.account_erase_place(), ui.account_import_place(), ui.account_link_place("anna"), ui.account_link_place("ida", public=True),
                   ui.account_display_place("anna", "Anna Berg"), ui.account_new_place(), ui.account_new_place("public"), *(ui.invite_place(k) for k in ("", "public", "xmpp"))]
        for place in places:
            key = place["key"]
            w.ui_local = own.get(key, {})
            for do in set(actions(place)):
                with self.subTest(place=key, do=do):
                    verb, _, rest = do.partition(":")
                    then = w.ui_action(do)
                    if key == "settings" and do == "tell-test":
                        then = forms.test_message
                    elif key == verb == "add-machine":
                        form, kind, way = rest.split(":")
                        self.assertTrue(any(x["form"] == form and x["key"] == way for first in ("", "sorbet")
                                            for x in ui.addflow.ways(kind, not first, first)))
                        then = forms.go
                    elif key == verb == "add-device":
                        self.assertIn(rest, ["phone"] + [k for k, *_ in ui.addone.PC_WAYS])
                        then = forms.add if rest in ("phone", "vpn") else forms.add_agent
                    elif key == verb == "machine" and rest.partition(":")[0] in ("media", "inspect"):
                        w.current_scope = rest.split(":")[1]
                        title = next(e["label"] for e in place["menu"] if e["do"] == do)
                        submenu = next(e[3] for e in w.machine_menu() if e and e[1] == title)
                        self.assertTrue(submenu[1:] and all(callable(e[3]) for e in submenu[1:]))
                        continue
                    elif key == "card" and do == place["back"]["to"]:
                        then = back.get(do)
                    self.assertTrue(callable(then))
                    if verb in ("add", "ticked"):        # a second lookup used to raise only when clicked
                        then()

    def test_a_desktops_install_media_have_their_buttons(self):
        """The control page has Download and Delete for the ones it made; the app made its own and said nothing of them (backlog 578)."""
        w = types.SimpleNamespace(doc=self.w.doc, busy=False, toast=mock.Mock(), write_stick=mock.Mock(), render_current=mock.Mock(),
                                  clients_of=lambda: {"annas-laptop": {}})
        env = dict(self.env, util=util, rotatemod=rotate, installmod=install)
        bind(w, env, "Window", "desk_media_file", "desk_media_old", "desk_stick", "desk_media_drop", "has_record")
        out = os.path.join(w.doc.dir, "output")
        self.assertIsNone(w.desk_media_file("annas-laptop"))
        for n, name in enumerate(("annas-laptop-silverblue.iso", "annas-laptop-bluefin.iso", "annas-laptop-2-bluefin.iso")):
            util.write_text(os.path.join(out, name), "x")
            os.utime(os.path.join(out, name), (1766500000 + n, 1766500000 + n))
        newest = os.path.join(out, "annas-laptop-bluefin.iso")
        self.assertEqual(w.desk_media_file("annas-laptop"), newest)
        self.assertFalse(w.desk_media_old("annas-laptop", newest))
        util.write_text(os.path.join(w.doc.dir, "secrets", "rotation.json"), json.dumps({"last": {"seed": "2025-12-24T12:00:00+00:00"}}))
        self.assertTrue(w.desk_media_old("annas-laptop", newest))
        self.assertEqual((w.has_record("annas-laptop", newest), w.has_record("fig", "fig.iso"), w.has_record("board", "board.img")), (False, True, False))
        w.busy = True                                       # (a job may be writing them)
        self.assertIsNone(w.desk_media_file("annas-laptop"))
        w.desk_media_drop("annas-laptop")
        self.assertEqual((os.path.exists(newest), w.toast.call_args[0][1]), (True, "warning"))         # (never "deleted" while they are there)
        w.busy = False
        self.w.desk_stick, self.w.desk_media_drop = w.desk_stick, w.desk_media_drop
        place = ui.desktop_place(t.made_up_desktop(media_here=1400 << 20))
        row, = [r for p in ui.for_side(place["parts"], "app") if p.get("title") == "Install media" for r in p["rows"]]
        self.assertEqual([b["label"] for b in row["buttons"]], ["Write stick…", "Delete"])
        write, drop = (self.w.ui_action(b["do"]) for b in row["buttons"])
        write()
        w.write_stick.assert_called_once_with("annas-laptop", newest)
        drop()
        self.assertEqual(os.listdir(out), ["annas-laptop-2-bluefin.iso"])
        self.assertEqual([p["where"] for p in place["parts"] if p.get("title") == "Install media"], ["app"])     # (the page's: its own)

    def test_a_desktop_is_added_without_a_master(self):
        """Its form asks nothing about a VPN there (backlog 728): what is not asked is no fault."""
        for kind, values, full in (("desktop", {}, False), ("managed", {}, True), ("desktop", {"vpn": True, "traffic": "everything"}, True)):
            said = []
            d = types.SimpleNamespace(clean=lambda: "desk", go=mock.Mock(**{"get_label.return_value": "Add desktop"}), note=mock.Mock(), form_kind=kind,
                                      form=mock.Mock(**{"values.return_value": dict(values, name="desk")}),
                                      add_computer=lambda *a, said=said, **kw: said.append((a[:4], kw)))
            bind(d, self.env, "DeviceDialog", "add_agent")
            d.add_agent()
            self.assertEqual(said, [(("desk", bool(values.get("vpn")), full, None), {"managed": kind == "managed"})])

    def test_the_persons_menu(self):
        """Whose window it is (backlog 670): in a network with one password "admin", and no word of accounts."""
        w = types.SimpleNamespace(me={}, **{k: k for k in ("lock_window", "switch_user", "log_out")})
        bind(w, self.env, "Window", "person_name", "person_entries")
        for me, name, menu in (
                ({"kind": "password", "locks": True}, "admin", ["Lock now", "Log out"]),
                ({"kind": "password", "person": "mira", "locks": True}, "admin", ["Lock now", "Log out"]),
                ({"kind": "password", "locks": False}, "admin", []),                 # (nothing could end a lock there)
                ({"kind": "accounts", "person": "mira", "locks": True}, "mira", ["Lock now", "Switch user", "Log out"]),
                ({"kind": "accounts", "person": "", "locks": True}, "No person", [])):
            w.me = me
            entries = w.person_entries()
            self.assertEqual((w.person_name(), [e[1] for e in entries]), (name, menu))
            self.assertTrue(all(len(e[2]) <= 50 for e in entries))
            if me["kind"] == "password":
                self.assertNotRegex(str(entries), "(?i)account|emergency|user")

    def test_where_admins_have_accounts_the_keys_are_the_pages(self):
        """No key is made or asked for in the app there: the control page opens, which asks for a new login (the last review, 29 Dec 2026)."""
        for kind, asks, opened in (("accounts", 0, ["https://control.example.net/controllers/recovery", "https://control.example.net/controllers/move"]),
                                   ("password", 2, [])):
            with self.subTest(kind=kind):
                ran, went = [], []
                launcher = types.SimpleNamespace(new=lambda u: types.SimpleNamespace(launch=lambda *_: went.append(u)))
                env = {"Gtk": types.SimpleNamespace(UriLauncher=launcher), "GLib": types.SimpleNamespace(idle_add=lambda f, *a: None),
                       "controlsync": types.SimpleNamespace(remote_of=lambda d: {"url": "https://control.example.net/"}), "json": json, "re": __import__("re"),
                       "run_cli": lambda *a, **k: ran.append(a[1][:2]) or (1, "", "no"),
                       "threading": types.SimpleNamespace(Thread=lambda target, daemon: types.SimpleNamespace(start=target))}
                win = types.SimpleNamespace(me={"kind": kind}, cli=[], status={}, doc=types.SimpleNamespace(path="/x/fleet.yaml", dir="/x"))
                bind(win, env, "Window", "on_page", "control_url")
                dlg = types.SimpleNamespace(win=win)
                bind(dlg, env, "LockDialog", "new_recovery", "move_keys")
                dlg.new_recovery()
                dlg.move_keys()
                self.assertEqual((len(ran), went), (asks, opened))

    def test_the_banner_opens_what_is_closed(self):
        ran = []
        w = types.SimpleNamespace(doc=types.SimpleNamespace(path="/n/fleet.yaml"), cli="cli", store_banner=mock.Mock(), locked=lambda: w.shut,
                                  shut=True, me={}, alert=mock.Mock())
        w.toggle_store = lambda then: (ran.append("here"), setattr(w, "shut", False), then())       # (one after the other: outside review, 29 Dec 2026)
        bind(w, dict(self.env, run_cli_then=lambda _c, args, _d, **_k: ran.append(args[1])), "Window", "open_store")
        for shut, opens, what in ((True, False, ["here"]), (False, True, ["open-store"]), (True, True, ["here", "open-store"])):
            w.shut, w.me = shut, {"opens": opens}
            ran.clear()
            w.open_store()
            self.assertEqual(ran, what)

    def test_the_banner_while_the_accounts_are_silent(self):
        w = types.SimpleNamespace(doc=types.SimpleNamespace(path="/n/fleet.yaml", dir="/n"), store={"store": True}, store_banner=mock.Mock(), locked=lambda: False,
                                  STORE_CLOSED="here", NODE_CLOSED="there", ACCOUNTS_SILENT="silent", update_person=mock.Mock(), delete_banner=mock.Mock(),
                                  busy=False, store_icon=mock.Mock(), store_button=mock.Mock(), store_label=mock.Mock(), store_detail=lambda: "")
        bind(w, dict(self.env, fleetstate=mock.Mock(**{"read.return_value": {}})), "Window", "update_store")
        for node, opens, title, label, shown in (("open", True, "silent", "Emergency login", True), ("closed", True, "there", "Open secret store", True),
                                                 ("closed", False, "there", "", True), ("open", False, "there", "", False)):
            w.me = {"kind": "accounts", "node": node, "opens": opens}
            w.update_store()
            self.assertEqual([getattr(w.store_banner, x).call_args.args[0] for x in ("set_title", "set_button_label", "set_revealed")],
                             [title, label, shown])

    def locked_window(self, *names, **more):
        w = types.SimpleNamespace(covered=None, held=[], file_dialogs=[], endings=[], busy=False, doc=types.SimpleNamespace(dirty=False, path="/n/fleet.yaml"),
                                  area_dirty={}, toasts=mock.Mock(), node_view=None, locked_view=None, store={}, cli="cli", ran=[], stop_watch=mock.Mock(),
                                  confirm_discard=mock.Mock(), destroy=mock.Mock(), note_locked=mock.Mock(), poll=mock.Mock(), remember=mock.Mock(),
                                  locked=lambda: bool(w.store.get("store")) and not w.store.get("open"), clips=[], sync=lambda: w.ran.append("sync"))
        for local in (True, False):
            w.clips.append(mock.Mock(**{"is_local.return_value": local}))
        w.get_clipboard, w.get_primary_clipboard = lambda: w.clips[0], lambda: w.clips[1]
        thread = mock.Mock(Thread=lambda target, daemon: types.SimpleNamespace(start=target, is_alive=lambda: False, join=lambda _s: None))
        bind(w, dict(self.env, **dict({"threading": thread}, **more)), "Window", "when_back", "forget_copied", "ending", "end_login", *names)
        return w

    def test_closing_a_locked_window(self):
        """With unsaved changes it said nothing, stayed, and the login that was open had ended (outside review, 29 Dec 2026)."""
        view = types.SimpleNamespace(gone=False, login=mock.Mock())
        w = self.locked_window("on_close")
        for covered, dirty, busy, stays, says in (("view", True, False, True, True), ("view", False, True, True, True), (None, True, False, True, False),
                                                  ("view", False, False, False, False)):
            w.covered, w.doc.dirty, w.busy, w.node_view = covered, dirty, busy, view if covered else None
            w.toasts.reset_mock()
            view.login.reset_mock()
            self.assertIs(w.on_close(), stays, (covered, dirty, busy))
            self.assertEqual((w.toasts.add_toast.called, view.login.end.called), (says, not stays))
        w.confirm_discard.assert_called_once()
        self.assertEqual([c.set_content.called for c in w.clips], [True, False])           # (what was copied elsewhere stays)

    def test_the_app_waits_for_a_login_that_ends(self):
        joined = []
        thread = mock.Mock(Thread=lambda target, daemon: types.SimpleNamespace(start=lambda: None, is_alive=lambda: True, join=joined.append))
        w = self.locked_window(threading=thread)
        w.ending(mock.Mock())
        w.end_login()
        self.assertEqual(joined, [6])

    def test_what_a_locked_window_does_not_start(self):
        """A job of the person before ended over the lock: its question, its button and the next job were there for whoever sat there."""
        w = self.locked_window("spawn", "after_spawn", "open_sign_in", "notify_waits", "uncover")
        w.set_busy, w.table_machines, w.get_application = mock.Mock(), mock.Mock(side_effect=AssertionError), mock.Mock()
        w.set_up_in_a_minute = lambda args: w.ran.append(args)
        w.covered, w._busy_msg = "view", "Setting up…"
        self.assertIs(w.spawn(["unlock"], "Unlock disk…"), False)
        w.open_sign_in("https://hoster.example")
        w.notify_waits()
        with mock.patch.dict(self.env, told=None):
            w.after_spawn(0, "", ["next", "/n/fleet.yaml", "quince"])
        w.set_busy.assert_called_once_with(False, "")
        self.assertEqual((len(w.held), w.ran, w.toasts.add_toast.called), (3, [], False))
        self.env["Gtk"].UriLauncher.new.assert_not_called()
        # its person is back
        w.held, came = [lambda: w.ran.append("held")], w.held
        w.toasts.get_child.return_value, w.shortcuts, w.list_actions = object(), mock.Mock(), lambda: []
        w.body, w.set_actions_sensitive, w.render_current = object(), mock.Mock(), mock.Mock()
        w.uncover()
        self.assertEqual((w.ran, w.held, w.covered), (["held"], [], None))
        self.assertEqual(len(came), 3)

    def test_a_file_dialog_goes_with_the_window(self):
        asked = mock.Mock()
        w = self.locked_window("cover")
        w.toasts.get_child.return_value, w.get_visible_dialog, w.shortcuts, w.list_actions = object(), lambda: None, mock.Mock(), lambda: []
        w.file_dialogs = [asked]
        w.cover("lock", "lock")
        asked.cancel.assert_called_once()
        self.assertEqual((w.file_dialogs, [c.set_content.called for c in w.clips]), ([], [True, False]))

    def test_the_machines_show_before_any_name_is_asked(self):
        """With the VPN away each name waited 10 seconds for its DNS server, before the window showed the machines (31 Dec 2026)."""
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        util.write_text(os.path.join(folder, "remote"), "{}")
        os.makedirs(os.path.join(folder, "control"))
        os.rename(os.path.join(folder, "remote"), os.path.join(folder, "control", "remote"))
        order, later = [], []
        threads = types.SimpleNamespace(Thread=lambda target, args=(), daemon=None: types.SimpleNamespace(start=lambda: later.append((target, args))))

        def run_cli(_cli, args, timeout):
            order.append(" ".join(args[:2]) if args[0] in ("secrets", "control", "client") else "list here" if "--here" in args else args[0])
            rows = {"secrets": {"store": True, "open": True}, "list": {"domain": "home", "hosts": [{"phase": "applied", "sites": ["cloud.fig.home", "git.fig.home"]}]}}
            return 0, json.dumps(rows.get(args[0], {})), types.SimpleNamespace(names=())

        def connect(at, timeout):
            order.append(at[0])
            raise OSError("no answer")
        w = types.SimpleNamespace(doc=types.SimpleNamespace(path=os.path.join(folder, "fleet.yaml"), data={}), polling=False, busy=False, covered=None, cli="cli", generation=1,
                                  on_network=None, _listed="", _asks_beside=set(), look=lambda gen, path: order.append("machines"))
        for name in ("ask_me", "watch_control", "b_refresh", "update_rows", "render_current", "answer_reset", "answer_logins", "answer_joining", "answer_computers", "answer_machines"):
            setattr(w, name, mock.Mock())
        w.answer_fleet = lambda *a: order.append("shown")
        env = dict(self.env, os=os, json=json, time=mock.Mock(**{"time.return_value": 1.0}), threading=threads, GLib=types.SimpleNamespace(idle_add=lambda f, *a: f(*a)),
                   run_cli=run_cli, split_names=lambda t, n: t, socket=types.SimpleNamespace(create_connection=connect))
        bind(w, env, "Window", "poll", "answer_on_network")
        w.poll()
        later.pop(0)[0]()
        self.assertEqual(order, ["secrets status", "list here", "shown", "list", "shown", "machines"])
        beside, args = later.pop()
        w.polling = False
        w.poll()                                # the next look while the names still wait: they are not asked twice
        later.pop(0)[0]()
        self.assertEqual(order[-4:], ["secrets status", "list", "shown", "machines"])      # (known already: one list)
        self.assertEqual((later, w._asks_beside), ([], {w.doc.path}))
        order.clear()
        beside(*args)
        self.assertEqual(order, ["cloud.fig.home", "git.fig.home", "control credential-reset", "control emergency-logins", "control joins"])
        self.assertEqual((w.on_network, w._asks_beside), (False, set()))

    def test_an_update_under_the_open_window_is_said(self):
        """Kiwi Updater put 2.452.0 under a window of 2.449.0, and nothing said so (31 Dec 2026)."""
        import kiwiserver
        ran, there = [], [kiwiserver.VERSION]
        w = types.SimpleNamespace(newer_banner=mock.Mock(), busy=True, doc=types.SimpleNamespace(path="/n/fleet.yaml", dirty=False), area_dirty={}, toast=mock.Mock(),
                                  end_login=mock.Mock(), stop_watch=mock.Mock(), confirm_discard=mock.Mock())
        env = dict(self.env, installed_version=lambda: there[0], sys=types.SimpleNamespace(argv=["gui"], executable="py"), __file__=APP,
                   os=types.SimpleNamespace(path=os.path, execv=lambda *a: ran.append(a)))
        bind(w, env, "Window", "look_for_update", "restart_app")
        for version, said in ((kiwiserver.VERSION, False), ("9.1.0", True), ("", False)):
            there[0] = version
            w.look_for_update()
            self.assertEqual(w.newer_banner.set_revealed.call_args.args[0], said, version)
        w.restart_app()                                 # a job runs: it goes on
        self.assertEqual((ran, w.toast.call_count), ([], 1))
        w.busy, w.area_dirty = False, {"settings": 1}
        w.restart_app()
        self.assertEqual((ran, w.confirm_discard.call_count), ([], 1))       # what is not saved is asked for first
        w.area_dirty = {}
        w.restart_app()
        self.assertEqual(ran, [("py", ["py", os.path.realpath(APP)])])
        function = next(f for f in ast.parse(open(APP, encoding="utf-8").read()).body if isinstance(f, ast.FunctionDef) and f.name == "installed_version")
        real = {"os": os, "re": re}
        exec(compile(ast.Module([function], []), APP, "exec"), real)
        self.assertEqual(real["installed_version"](), kiwiserver.VERSION)

    def test_a_store_not_asked_yet_is_opened_not_made_anew(self):
        """Open right after the network was read again ran Protect: "secrets.age already exists", and then the store was said to be
        not protected; and whatever was in the way, the recovery key was asked for (31 Dec 2026)."""
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        now = types.SimpleNamespace(Thread=lambda target, args=(), daemon=None: types.SimpleNamespace(start=lambda: target(*args)))
        said, ran = [0, ""], []

        def run_cli(_cli, args, input=None):
            ran.append(args[1])
            return said[0], "", said[1]
        w = types.SimpleNamespace(doc=types.SimpleNamespace(path=os.path.join(folder, "fleet.yaml"), dir=folder), store={}, cli="cli", poll=mock.Mock(),
                                  protect=mock.Mock(), alert=mock.Mock(), recovery_key_dialog=mock.Mock(), sync=mock.Mock())
        adw = mock.Mock()
        env = dict(self.env, os=os, threading=now, GLib=types.SimpleNamespace(idle_add=lambda f, *a: f(*a)), run_cli=run_cli, told=util.told, Adw=adw)
        bind(w, env, "Window", "toggle_store", "store_did_not_open", "locked")
        w.toggle_store()                        # no store at all: it is made
        self.assertEqual((ran, w.protect.call_count), ([], 1))
        util.write_text(os.path.join(folder, "secrets.age"), "x")
        w.toggle_store()
        self.assertEqual((ran, w.protect.call_count, w.store), (["unlock"], 1, {"store": True, "open": True}))
        w.toggle_store()
        self.assertEqual(ran, ["unlock", "lock"])
        for text, offered in (("error: secrets exists and is not the secret store's link: move it away first", False), ("error: no space left on device", False),
                              ("error: no key in the keyring and nobody to ask", True), ("error: that key does not open this secret store", True)):
            adw.AlertDialog.reset_mock()
            w.alert.reset_mock()
            w.store, said[:] = {"store": True, "open": False}, [1, text]
            w.toggle_store()
            self.assertEqual((adw.AlertDialog.called, w.alert.called), (offered, not offered), text)

    def test_the_local_copy_closes_before_the_first_look_and_opens_after_it_closed(self):
        ends = []
        w = self.locked_window("close_here", "own_again", run_cli_then=lambda _c, args, done, **_k: (w.ran.append(args[1]), ends.append(done)))
        w.uncover = lambda: None
        w.toggle_store = lambda then: (w.ran.append("open" if w.locked() else "close"), then())
        w.close_here()                      # (nothing known of the store yet)
        w.own_again(None)                   # back before it is closed
        self.assertEqual(w.ran, ["lock"])
        ends.pop()(0, "", "")
        self.assertEqual(w.ran, ["lock", "open", "sync"])
        w.ran.clear()
        w.store = {"store": True, "open": True}
        w.close_here()
        ends.pop()(1, "", "busy")
        self.assertTrue(w.toasts.add_toast.called)          # it did not close, and that is said
        w.own_again(None)
        self.assertEqual(w.ran, ["lock", "sync"])
        w.ran.clear()
        for store in ({"store": False}, {"store": True, "open": False}):
            w.store = store
            w.close_here()
        self.assertEqual(w.ran, [])

    def test_a_locked_window_learns_whose_it_is(self):
        w = self.locked_window("ask_me", "person_name", run_cli_then=lambda _c, _a, done, **_k: done(0, json.dumps(got), ""))
        w.update_store, w.lock_window, w.me, w.covered = mock.Mock(), mock.Mock(), {"kind": "accounts", "person": ""}, "lock"
        got = {"kind": "accounts", "person": "mira"}
        w.ask_me()
        w.lock_window.assert_called_once()
        w.ask_me()
        w.lock_window.assert_called_once()

    def test_each_store_line_says_its_own_store(self):
        names = ("store_banner", "store_icon", "store_button", "store_label", "delete_banner")
        for mine, there, kind, line, close, banner in (
                (True, "closed", "accounts", "Local copy open", True, True), (False, "closed", "accounts", "Secret store closed", False, True),
                (False, "open", "accounts", "Secret store closed", True, True), (True, "open", "accounts", "Secret store open", True, False),
                (True, "closed", "password", "Secret store open", True, False)):
            w = self.locked_window("update_store", fleetstate=mock.Mock(**{"read.return_value": {}}))
            w.store, w.me, w.doc.dir, w.busy = {"store": True, "open": mine}, {"kind": kind, "node": there}, "/n", False
            w.STORE_CLOSED, w.NODE_CLOSED, w.update_person, w.store_detail = "here", "there", mock.Mock(), lambda: ""
            for n in names:
                setattr(w, n, mock.Mock())
            w.update_store()
            self.assertEqual((w.store_label.set_label.call_args.args[0], w.store_button.set_visible.call_args.args[0],
                              w.store_banner.set_revealed.call_args.args[0]), (line, close, banner), (mine, there, kind))

    def test_who_is_logged_in_is_shown_where_there_is_a_control_node(self):
        for me, there in ({"node": "none", "kind": "password"}, False), ({"node": "open", "kind": "password"}, True), ({"node": "", "kind": "accounts"}, True), ({}, False):
            w = types.SimpleNamespace(doc=types.SimpleNamespace(path="/n/fleet.yaml"), me=me, person=mock.Mock(), person_name=lambda: "admin")
            bind(w, self.env, "Window", "update_person")
            w.update_person()
            w.person.set_visible.assert_called_once_with(there)

    def test_a_device_that_waits_without_what_can_be_done(self):
        self.assertIn("pixel", str(ui.waiting_devices({"waiting": [{"name": "pixel", "fingerprint": "AB", "person": "", "kind": "", "since": 1, "from": ""}]})))

    def test_back_up_to_opens_its_list(self):
        went = []
        win = types.SimpleNamespace(doc=types.SimpleNamespace(path="/n/fleet.yaml"), back_up_to=went.append)
        bind(win, dict(self.env), "Window", "ui_action")
        win.ui_action("/backups/papaya/to")()
        self.assertEqual(went, ["papaya"])

    def test_a_place_of_somebodys_login_goes_by_its_own_acts(self):
        """Nothing a shared computer shows may fall back to this window's own commands."""
        did = []
        login = types.SimpleNamespace(post=lambda p, f: did.append((p, f)))
        win = types.SimpleNamespace(covered="view", doc=types.SimpleNamespace(path="/n/fleet.yaml"), ui_ask=lambda q, then: did.append(q[1]) or then())
        view = types.SimpleNamespace(win=win, login=login, touch=lambda: None, ask=lambda work, then=None, **_k: work(), went=None,
                                     acts={"lock": {"post": "/lock", "confirm": "Close?"}, "mine": None})
        env = dict(self.env)
        bind(view, env, "NodeView", "action", "do")
        win.node_view = view
        bind(win, env, "Window", "ui_action", "ui_then")
        win.ui_action("lock")({"a": "b"})
        self.assertEqual(did, ["Close?", ("/lock", {"a": "b"})])
        for do in ("mine", "protect", "apply:papaya", "/machines"):
            self.assertIsNone(win.ui_action(do), do)
            self.assertIsNone(win.ui_then(do, "", ["A", "b", "c"]), do)

    def test_a_file_of_somebodys_login(self):
        """One that came with the place and one that is asked for; an error of the disk is the view's to say."""
        saved, asked = [], []
        win = types.SimpleNamespace(save_file=lambda *a, say=None: saved.append((*a, *([say] if say else []))))
        login = types.SimpleNamespace(download=lambda path: asked.append(path) or ("report.md", b"# R"))
        view = types.SimpleNamespace(win=win, login=login, touch=lambda: None, say="says", ask=lambda work, then=None, **_k: then(work()))
        bind(view, self.env, "NodeView", "do")
        view.do({"type": "download", "href": "data:text/plain,one%20line", "download": "key.txt"})
        self.assertEqual((saved, asked), ([("key.txt", b"one line", "says")], []))
        view.do({"type": "download", "href": "/report?lang=en"}, {"since": "2026-12-29 10:00"})
        view.do({"type": "download", "download": "/audit.txt"})
        self.assertEqual(asked, ["/report?lang=en&since=2026-12-29+10%3A00", "/audit.txt"])
        self.assertEqual(saved[1], ("report.md", b"# R", "says"))

    def test_a_switch_of_somebodys_login_asks_once(self):
        """The row's own question, not the control node's beside it."""
        asked, posted = [], []
        win = types.SimpleNamespace(ui_ask=lambda q, then: asked.append(q[1]) or then())
        view = types.SimpleNamespace(win=win, touch=lambda: None, went=None, acts={"account-disable:mira": {"post": "/x", "confirm": "Really?"}},
                                     ask=lambda work, then=None, **_k: work(), login=types.SimpleNamespace(post=lambda p, f: posted.append(p)))
        bind(view, self.env, "NodeView", "action", "do")
        view.action("account-disable:mira", "Disable", [])()
        self.assertEqual((asked, posted), ([], ["/x"]))
        view.action("account-disable:mira", "Disable")()
        self.assertEqual((asked, posted), (["Really?"], ["/x", "/x"]))

    def test_a_sheet_of_somebodys_login_is_the_one_of_the_other_window(self):
        """Offboard on a shared computer: its question once, its red button, the switches that go together, and one that is off is not sent
        (as "None" it was, and the page took it for yes)."""
        asked, posted = [], []
        win = types.SimpleNamespace(ui_ask=lambda q, then: asked.append(q[0]) or then(), toast=mock.Mock())
        view = types.SimpleNamespace(win=win, touch=lambda: None, went=None, find=None, typing=False, ask=lambda work, then=None, **_k: work(),
                                     login=types.SimpleNamespace(post=lambda p, f: posted.append((p, f))),
                                     acts={"account-offboard-go:carla": {"post": "/accounts/offboard/carla", "fields": {"last": "1"}, "confirm": "Really?"}})
        bind(view, self.env, "NodeView", "draw", "action", "do")
        rows = {"rotate:ssh": mock.Mock(), "rotate:luks": mock.Mock()}
        form = types.SimpleNamespace(groups=[], rows=rows, lacks=lambda: "", asked=[("Service secrets", {"name": "rotate:ssh", "with": "rotate:luks"})],
                                     values=lambda: {"rotate:ssh": None, "rotate:luks": "yes", "take:cloud@fig": "anna"})
        self.env.update(AddForm=lambda _win, _p: form, enter_does=mock.Mock())
        bind(win, self.env, "Window", "ui_own_sheet")
        self.env["Gtk"].Button.reset_mock()
        view.draw([ui.sheet([], "account-offboard-go:carla", "Offboard carla", "", own=True, style="destructive", ask=["Offboard carla?", "Now.", "Offboard"])])
        self.assertIn("destructive-action", self.env["Gtk"].Button.call_args.kwargs["css_classes"])
        rows["rotate:luks"].connect.assert_called_once()
        self.env["Gtk"].Button.return_value.connect.call_args.args[1](None)
        self.assertEqual((asked, posted), (["Offboard carla?"], [("/accounts/offboard/carla", {"last": "1", "rotate:luks": "yes", "take:cloud@fig": "anna"})]))
        view.do({"post": "/x"}, {"rotate:ssh": None, "off": False, "on": True, "name": ""})
        self.assertEqual(posted[-1], ("/x", {"on": "yes", "name": ""}))

    def offboard(self, *answers):
        """The offboarding's dialog, its command answered one after the other: (the dialog, the commands)."""
        ran, answers = [], list(answers)

        def run_cli(_cli, args, timeout=0):
            ran.append(args[4:])
            got = answers.pop(0)
            return (0, json.dumps(got) + "\n", "") if isinstance(got, dict) else (1, "", "error: %s\n" % got)
        self.env.update(run_cli=run_cli)
        self.env["Adw"].NavigationPage.side_effect = lambda **kw: mock.Mock(**kw)
        stack = []
        nav = types.SimpleNamespace(stack=stack, replace=lambda pages: stack.__setitem__(slice(None), pages), push=stack.append, pop=stack.pop,
                                    get_visible_page=lambda: stack[-1])
        self.w.cli = "kiwi-server"
        d = types.SimpleNamespace(win=self.w, name="carla", nav=nav, asking=False, load=mock.Mock())
        bind(d, self.env, "OffboardPages", "offboard", "offboard_ways", "offboard_shown", "offboard_mark", "offboard_job")
        bind(d, self.env, "OffboardDialog", "ask", "wait_for", "push", "offboard_refused")
        self.w.ui_draw.return_value = []
        d.ask()
        return d, ran

    VIEW = {"name": "carla", "display": "Carla", "account": True, "record": None, "admin": True, "last_admin": False, "controllers": [], "devices": [], "unset": [], "steps": [], "hand": [],
            "take": []}

    def test_no_page_asks_the_control_node_under_the_answer(self):
        d, _ran = self.offboard(self.VIEW)
        self.assertEqual([p.title for p in d.nav.stack], ["Offboard carla"])
        self.assertFalse(d.asking)
        # one that does not answer says so in that place, with Retry, and that asks again
        d, ran = self.offboard("the control node does not answer", self.VIEW)
        self.assertEqual((len(d.nav.stack), d.asking), (1, True))
        self.assertEqual(self.env["Adw"].StatusPage.call_args.kwargs["title"], "Not available now")
        self.env["Gtk"].Button.return_value.connect.call_args.args[1](None)
        self.assertEqual((len(ran), len(d.nav.stack), d.asking), (2, 1, False))
        # a step that fails leaves its page as it is
        d.offboard_shown(None, "not now", False)
        self.assertEqual(len(d.nav.stack), 1)
        self.w.toast.assert_called_with("not now")

    def test_the_last_admin_goes_with_the_question_that_said_so(self):
        for last in (False, True):
            d, ran = self.offboard(dict(self.VIEW, last_admin=last), {"name": "carla", "record": None, "ended": True})
            d.offboard_ways()["account-offboard-go"]("carla", {"rotate:ssh": "yes", "rotate:seed": None, "take:cloud@fig": "anna", "take:git@fig": ""})
            self.assertEqual(ran[-1], ["--yes", "--only", "ssh", "--over", "cloud@fig=anna"] + ["--last"] * last + ["--porcelain"])

    def test_who_takes_over_in_an_app_that_answers_now(self):
        d, ran = self.offboard(self.VIEW, self.VIEW, self.VIEW)
        d.offboard_ways()["offboard-give"]("carla:over:cloud@fig", {"to": "anna"})
        d.offboard_ways()["offboard-give"]("carla:over:cloud@fig", {"to": ""})
        self.assertEqual(ran[1:], [["--mark", "give=over:cloud@fig", "--over", "cloud@fig=anna", "--porcelain"], ["--mark", "give=over:cloud@fig", "--porcelain"]])

    def test_account_fields_follow_the_person_and_controller(self):
        sheet = ui.add_device_place("phone", people={"accounts": True, "names": [], "new_account": True})["parts"][0]
        form = types.SimpleNamespace()
        rows = {r["field"]["name"]: mock.Mock(ks_field=r["field"]["name"]) for r in sheet["parts"][0]["rows"]}
        values = dict(name="mobile", person="", new_account="", display="May Ray", role="", manage=None)
        win = mock.Mock()

        def draw(parts, slots, fields):
            fields.update({k: lambda k=k: values[k] for k in values})
            return [mock.Mock()]
        win.ui_draw.side_effect = draw
        self.env["below"] = lambda g: rows.values()
        bind(form, self.env, "AddForm", "__init__", "account_rows", "values", "lacks", "use_account")
        form.__init__(win, sheet)
        rows["display"].set_visible.assert_called_with(False)
        self.assertEqual(form.lacks(), "")
        values.update(person="+")
        form.account_rows()
        rows["display"].set_visible.assert_called_with(True)
        rows["role"].set_visible.assert_called_with(False)
        self.assertEqual(form.lacks(), "Account name")
        values.update(new_account="may", manage="yes")
        form.account_rows()
        rows["role"].set_visible.assert_called_with(True)
        self.assertEqual(form.lacks(), "Role")
        values.update(role="operator")
        self.assertEqual(addone.person_args(form.values(), True), ["--new-account", "may", "--display", "May Ray", "--role", "operator"])
        self.assertNotIn("--role", addone.person_args(form.values(), False))
        rows["person"].get_selected.return_value = 1
        form.use_account("may")
        rows["role"].set_selected.assert_called_with(0)
        rows["new_account"].set_text.assert_called_with("")
        self.assertEqual(addone.person_args(form.values(), True), ["--person", "may"])

    def test_tall_account_form_scrolls(self):
        defs = [f for f in classes["DeviceDialog"].body if isinstance(f, ast.FunctionDef) and f.name == "step_page"]
        exec(compile(ast.Module(defs, []), APP, "exec"), self.env)
        scroll = self.env["Gtk"].ScrolledWindow
        self.env["step_page"]("Phone", [])
        scroll.assert_not_called()
        self.env["step_page"]("Phone", [], account=True)
        self.assertIs(self.env["Adw"].NavigationPage.call_args.kwargs["child"], scroll.return_value)
        self.assertEqual(scroll.call_args.kwargs["hscrollbar_policy"], self.env["Gtk"].PolicyType.NEVER)

    def test_copy_only_the_account_reset_link(self):
        self.w.get_clipboard = mock.Mock()
        box = mock.Mock()
        self.env["account_reset"](self.w, {"link": "invite"}, box)
        box.append.assert_not_called()
        self.env["account_reset"](self.w, {"person": "ada", "link": "invite", "reset_link": "secret"}, box)
        self.assertEqual(self.env["Adw"].ActionRow.call_args.kwargs["title"], "Reset link")
        self.env["Gtk"].Button.return_value.connect.call_args.args[1]()
        self.w.get_clipboard().set.assert_called_once_with("secret")
        box.append.assert_called_once()

    def test_new_account_device_uses_the_node_even_without_manage(self):
        d = types.SimpleNamespace(win=self.w, form=mock.Mock(), go=mock.Mock(), note=mock.Mock(), clean=lambda: "desk",
                                  form_kind="managed", add_computer=mock.Mock())
        d.form.values.return_value = dict(person="+", new_account="may", display="May Ray", name="desk", vpn=None)
        self.w.cli = "kiwi-server"
        self.env.update(run_cli=mock.Mock(return_value=(1, json.dumps({"person": "may", "reset_link": "secret"}),
                                                       "The account may was created.")), told=lambda *a: False, account_reset=mock.Mock())
        bind(d, self.env, "DeviceDialog", "add_agent", "by_control_node", "person_typed")
        d.add_agent()
        args = self.env["run_cli"].call_args.args[1]
        self.assertIn("--no-vpn", args)
        self.assertNotIn("--manage", args)
        self.assertEqual(args[args.index("--new-account"):][:4], ["--new-account", "may", "--display", "May Ray"])
        d.form.use_account.assert_called_once_with("may")
        d.note.set_label.assert_called_with("The account may was created.")
        d.add_computer.assert_not_called()

    def test_new_phone_was_made_but_the_copy_is_away(self):
        d = types.SimpleNamespace(win=self.w, form=mock.Mock(), go=mock.Mock(), note=mock.Mock())
        self.env["account_reset"] = mock.Mock()
        bind(d, self.env, "DeviceDialog", "done")
        created = {"person": "may", "reset_link": "secret", "name": "mobile"}
        d.done(0, "", "mobile", created=created)
        d.form.use_account.assert_called_once_with("may")
        self.env["account_reset"].assert_called_once_with(self.w, created)
        why = d.note.set_label.call_args.args[0]
        self.assertIn("may", why)
        self.assertIn("mobile", why)
        self.assertNotIn("secret", why)

    def test_invite_with_account_stays_open_on_failure(self):
        w = self.w
        bind(w, self.env, "Window", "invite", "invite_controller")
        people = {"accounts": True, "names": [], "new_account": True}
        w.with_persons.side_effect = lambda then: then({"choices": {"controller": people}})
        w.cli = "kiwi-server"
        run = mock.Mock(side_effect=lambda cli, args, done, timeout: done(1, "", "Accounts is unavailable."))
        self.env.update(Area=mock.Mock(), run_cli_then=run, account_reset=mock.Mock(), InviteDialog=mock.Mock())
        w.invite_controller()
        dlg, place, ways = w.person_dialog.call_args.args
        make = ways["add-controller-make"]
        typed = dict(person="+", new_account="may", display="May Ray", role="viewer")
        make("", typed)
        dlg.close.assert_not_called()
        args = run.call_args.args[1]
        self.assertEqual(args[-6:], ["--new-account", "may", "--display", "May Ray", "--role", "viewer"])
        made = dict(person="may", reset_link="secret")
        run.side_effect = lambda cli, args, done, timeout: done(1, json.dumps(made), "The invite failed.")
        make("", typed)
        self.assertEqual(w.person_dialog.call_args.args[1]["parts"][0]["parts"][0]["rows"][0]["field"]["value"], "may")
        self.env["account_reset"].assert_called_once_with(w, made)
        data = dict(made, link="invite", qr="picture")
        run.side_effect = lambda cli, args, done, timeout: done(0, json.dumps(data), "")
        w.invite_controller()
        w.person_dialog.call_args.args[2]["add-controller-make"]("", typed)
        self.env["InviteDialog"].assert_called_with(w, "invite", "picture", created=data)

    def test_accounts_display_commands(self):
        dialog = types.SimpleNamespace(act=mock.Mock(), win=self.w)
        bind(dialog, self.env, "AccountsDialog", "create", "update_display")
        dialog.of = lambda kind: []
        dialog.create("--public", "", "anna")
        dialog.act.assert_not_called()
        dialog.create("anna", "", "Anna Green")
        self.assertEqual(dialog.act.call_args.args[0], ["create", "anna", "Anna Green"])
        dialog.update_display("anna", {"display": "Anna G"})
        self.assertEqual(dialog.act.call_args.args[0], ["update", "anna", "Anna G"])
        dialog.update_display("anna", {"display": ""})
        self.assertEqual(dialog.act.call_args.args[0], ["update", "anna", "anna"])

    def test_a_new_devices_person_is_said_when_the_control_node_has_it(self):
        did = []
        self.w.sync.side_effect = lambda after_save=False, then=None, **_k: did.append("sync") or then and then()
        self.w.set_device_person.side_effect = lambda name, person: did.append((name, person))
        self.w.cli, self.w.writing.return_value, self.w.doc.dirty, self.w.doc.path = "kiwi-server", "", False, "/n/fleet.yaml"
        d = types.SimpleNamespace(win=self.w, clients=lambda: {}, person_typed=lambda: "carla")
        d.client_command = lambda args, name, new, then: then(0, "", "", True, "")
        self.env.update(join_code_of=lambda out: "", ComputerJoinDialog=mock.Mock())
        bind(d, self.env, "DeviceDialog", "add_computer")
        d.add_computer("carlas-pc", False, False, "")
        self.assertEqual(did, ["sync", ("carlas-pc", "carla")])
        # a phone or a PC with only its VPN
        did.clear()
        self.w.doc.dir = self.enterContext(tempfile.TemporaryDirectory())
        os.makedirs(os.path.join(self.w.doc.dir, "secrets", "devices"))
        with open(os.path.join(self.w.doc.dir, "secrets", "devices", "pixel.conf"), "w") as fh:
            fh.write("[Interface]\n")
        self.env.update(jobsummary=mock.Mock(untold_words=lambda x: ""), wgconf=mock.Mock(OWN_KEY="%s"), subprocess=mock.Mock(run=mock.Mock(side_effect=OSError), TimeoutExpired=TimeoutError))
        self.env["GLib"].Error = ValueError
        for own in (False, True):
            d = types.SimpleNamespace(win=self.w, note=mock.Mock(), go=mock.Mock(), own_key=lambda conf, own=own: own, nav=mock.Mock(), vpn_wait=mock.Mock(), finish=None, save=None)
            bind(d, self.env, "DeviceDialog", "done")
            did.clear()
            d.done(0, "made", "pixel", person="carla")
            self.assertEqual(did, ["sync", ("pixel", "carla")], own)

    def test_a_desktop_in_devices_has_its_person(self):
        os.makedirs(os.path.join(self.w.doc.dir, "secrets"))
        with open(os.path.join(self.w.doc.dir, "secrets", "controllers.json"), "w") as fh:
            json.dump({"controllers": {}, "devices": {"carlas-pc": {"person": "carla"}}}, fh)
        d = types.SimpleNamespace(win=self.w, col=mock.Mock(), q=mock.Mock(get_text=lambda: ""), clients=lambda: {"carlas-pc": {"kind": ""}, "office-pc": {}})
        self.env.update(accessmod=mock.Mock(DeviceError=KeyError))
        bind(d, self.env, "DeviceDialog", "draw_shared")
        d.draw_shared()
        drawn = json.dumps(self.w.ui_long.call_args.args[1], default=str)
        self.assertIn("device-person:carlas-pc", drawn)
        self.assertIn("Whose it is: carla", drawn)
        self.assertIn("device-person:office-pc", drawn)

    def test_what_the_takeover_of_users_says(self):
        for got, words in (({"job": "j7"}, "The control node hands over on fig now: Activity shows it"), ({"users": [{"user": "carla", "account": "carla", "done": True}]}, "Handed over on fig"),
                           ({"job": "", "users": [{"user": "carla", "account": "carla", "done": False}, {"user": "ben", "account": "", "done": False}]},
                            "carla: handed over with the next apply of fig")):
            self.assertEqual(ui.joined_words(got, "fig"), words)
        a = types.SimpleNamespace(win=self.w, sign_on_seen={"connected": True}, nav=mock.Mock(), act=mock.Mock())
        bind(a, self.env, "AccountsDialog", "sign_on_go")
        a.sign_on_go("paperless:fig", {"join:carla": "carla", "join:office": "-"})
        args, said = a.act.call_args.args
        self.assertEqual((args, said({"job": "j7"})), (["join", "paperless@fig", "carla=carla"], "The control node hands over on fig now: Activity shows it"))

    def test_a_join_that_ends_after_it_was_given_up(self):
        """The yes came first: this computer is a controller, and it is said. Another network that is open stays open."""
        for path in ("", "/other/fleet.yaml"):
            win = mock.Mock(doc=types.SimpleNamespace(path=path))
            dlg = types.SimpleNamespace(win=win, asking=None, close=mock.Mock(), say=mock.Mock(), quiet_again=mock.Mock())
            bind(dlg, dict(self.env, tilde=str, told=util.told), "JoinDialog", "login_over")
            dlg.login_over(object(), 0, "", self.w.doc.path, "x")
            win.open_path.assert_not_called()                                   # (no such file: nothing came in)
            util.write_text(self.w.doc.path, "")
            dlg.login_over(object(), 1, "", self.w.doc.path, "x")
            win.toast.assert_not_called()
            dlg.login_over(object(), 0, "", self.w.doc.path, "x")
            self.assertEqual(win.open_path.call_count, 0 if path else 1)
            self.assertIn("had joined already", win.toast.call_args.args[0])
            dlg.close.assert_not_called()
            os.remove(self.w.doc.path)

    def test_a_network_opened_while_a_shared_computer_is_set_up_stays_open(self):
        """The control node's answer may take a while, and the window goes on."""
        for meanwhile, shared in ((None, True), ("other", False), ("dirty", False), ("closed", False)):
            keeps = []
            env = dict(self.env, load_copies=lambda: [], nodeview=mock.Mock(), SHARED_DIR="/s", FleetDoc=mock.Mock(), gui_conf_set=lambda **k: keeps.append(k),
                       threading=mock.Mock(Thread=lambda target, daemon: types.SimpleNamespace(start=lambda: keeps.append(target))))
            had = types.SimpleNamespace(path="/a/folder/that/is/gone/fleet.yaml", dirty=False)
            dlg = types.SimpleNamespace(win=types.SimpleNamespace(doc=had, show_start=mock.Mock()), go=mock.Mock(), say=mock.Mock(), close=mock.Mock(), gone=False)
            bind(dlg, env, "JoinDialog", "set_up_shared")
            dlg.set_up_shared("control.example")
            work = keeps.pop()
            if meanwhile == "other":
                dlg.win.doc = types.SimpleNamespace(path="/n/fleet.yaml", dirty=False)
            had.dirty, dlg.gone = meanwhile == "dirty", meanwhile == "closed"
            work()
            self.assertEqual(keeps, [{"shared": True}] if shared else [], meanwhile)
            self.assertEqual(dlg.win.show_start.call_count, int(shared), meanwhile)

    def test_a_copy_whose_settings_file_is_gone_is_still_a_copy(self):
        """A computer with one is not made a shared one: its secret store and its key are still there."""
        env = dict(self.env, gui_conf=lambda: {"recent": [self.w.doc.path, "/gone/fleet.yaml", 7]})
        exec(compile(ast.Module([f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name in ("load_recent", "load_copies")], []), APP, "exec"), env)
        self.assertEqual((env["load_recent"](), env["load_copies"]()), ([], []))
        util.write_text(os.path.join(self.w.doc.dir, "secrets.age"), "x")
        self.assertEqual((env["load_recent"](), env["load_copies"]()), ([], [self.w.doc.path]))

    def test_new_keys_of_an_accounts_network_are_the_control_nodes(self):
        for kind in ("accounts", "password"):
            w = types.SimpleNamespace(me={"kind": kind}, on_page=mock.Mock())
            env = dict(self.env, LockDialog=mock.Mock())
            bind(w, env, "Window", "rekey")
            w.rekey()
            self.assertEqual((w.on_page.call_count, env["LockDialog"].call_count), (1, 0) if kind == "accounts" else (0, 1))

    def test_add_app_opens_the_machine_picker(self):
        w = self.w
        bind(w, self.env, "Window", "add_menu")
        place = ui.controllers(t.made_up_net(side="app", admins={"state": "none"}))
        do = next(d for d in t.dos(place) if d == "add:app")
        w.status = {"quince": {"role": "node"}}
        w.sorted_hosts.return_value = ["quince"]
        w.split.get_collapsed.return_value = False
        w.ui_action(do)()
        w.b_add.popup.assert_called_once()
        title = w.b_add.get_popover().show_page.call_args.args[0]
        choices = next(e[3] for e in w.add_menu() if e and e[1] == title)
        next(e[3] for e in choices[1:] if e[1] == "quince")()
        w.open_settings.assert_called_once_with("quince", "parts")

    def test_use_network_draws_the_link_it_encodes(self):
        w, area = self.w, mock.Mock(win=self.w)
        bind(area, self.env, "DeviceDialog", "use_network")
        bind(area, self.env, "Area", "push_place")
        w.area_do.side_effect = lambda key, then: then(area)
        w.fleet_info = {"domain": "home"}
        w.status = {"fig": {"sites": ["status.foreign", "status.fig.home"]}}
        show = w.ui_action("/devices/use")
        show()
        self.assertEqual(w.ui_draw.call_args.args[0], ui.use_network({})["parts"])
        pem = "one CA\n"
        util.write_text(os.path.join(w.doc.dir, "secrets", "ca", "kiwiCA.pem"), pem)
        show()
        mark = util.ca_mark(pem)
        link = "https://status.fig.home/#use=" + mark
        parts, slots = w.ui_draw.call_args.args
        self.assertEqual(parts, ui.use_network({"mark": mark, "link": link})["parts"])
        slot = next(p for p in ui.for_side(parts, "app") if p["kind"] == "slot")
        slots[slot["name"]](slot)
        self.assertEqual(self.env["svg_picture"].call_args.args[0], qr.svg(link))
        self.assertEqual(area.push.call_count, 2)
        w.status = {}
        show()
        self.assertIn("copy:" + w.control_url() + "/#use=" + mark, actions(w.ui_draw.call_args.args[0]))

    def test_compliance_menu_and_report(self):
        w, got = self.w, t.madeup.compliance()
        self.env.update(Area=type("Area", (types.SimpleNamespace,), dict(area_title="Compliance", set_child=mock.Mock(), push=mock.Mock())),
                        last_look=mock.Mock(), run_cli_looked=mock.Mock(return_value=(0, json.dumps(got), "")))
        exec(compile(ast.Module([classes["ComplianceDialog"]], []), APP, "exec"), self.env)
        w.cli = "kiwi-server"
        area = self.env["ComplianceDialog"](w)
        bind(area, self.env, "Area", "push_place")
        w.area_do.side_effect = lambda key, then: then(area)
        self.env["Adw"].HeaderBar.return_value.pack_end.assert_called_with(self.env["menu_button"].return_value)
        entries = self.env["menu_button"].call_args.args[0]()
        self.assertEqual([e[1:3] for e in entries], [(e["label"], e["line"]) for e in ui.conformity(got)["menu"]])
        entries[0][3]()
        w.open_settings.assert_called_once_with("defaults", "base:Documents")
        entries[1][3]()
        form = ui.incident_place()["parts"]
        w.ui_draw.assert_called_with(form, None)
        api = controlsync.Api("https://control.orchard.home")
        response = mock.Mock(status=200)
        response.headers.get_content_type.return_value = "text/markdown"
        response.headers.get_filename.return_value = "incident-20261212-2100.md"
        response.read.return_value = b"# Report"
        conn = mock.Mock()
        conn.getresponse.return_value = response
        fields = {"since": "2026-12-12 20:00", "until": "2026-12-12 21:00", "lang": "en"}
        with mock.patch.object(controlsync, "api_for", return_value=(api, None)), mock.patch.object(api, "_connection", return_value=conn):
            make = w.ui_action(form[0]["do"])
            make(fields)
            self.assertEqual(conn.request.call_args.args, ("GET", "/compliance/incident.md?" + urllib.parse.urlencode(fields)))
            dialog = self.env["Gtk"].FileDialog
            self.assertEqual(dialog.call_args.kwargs["initial_name"], response.headers.get_filename())
            dest = os.path.join(w.doc.dir, "report.md")
            dialog.return_value.save_finish.return_value.get_path.return_value = dest
            dialog.return_value.save.call_args.args[-1](dialog.return_value, None)
            self.assertEqual(util.read_bytes(dest), b"# Report")
            response.headers.get_content_type.return_value = "application/json"
            response.read.return_value = b'{"error":"bad period"}'
            make(dict(fields, since="later"))
            dialog.assert_called_once()
            self.assertIn("bad period", str(w.toast.call_args))

    def test_release_from_the_control_node_reaches_overview(self):
        w = self.w
        w._controllers = w._admins = w._sshca = w._spare = w.emergency_logins = w.joining = None
        w.polling, w.checked, w.unsaved, w.reset, w.silent, w.emergencies, w.on_network = False, 0, None, None, [], [], False
        w.rotation_pending.return_value = {}
        w.computer_reports = {"quince": {"waits": True, "waits_away": True}, "fig": {"waits": True}, "plum": {"waits": False}}
        self.env["rotatemod"] = mock.Mock(under_way_words=lambda _: [])
        rel = {"running": "2.1", "newest": "2.2", "newer": True, "major": "3.0", "silent": True}
        api = mock.Mock()
        api.call.return_value = (200, {"release": rel})
        util.write_text(w.doc.path, "defaults: {domain: home}\nhosts: {lime: {role: bare}}\n")
        with mock.patch.object(controlsync, "api_for", return_value=(api, None)), mock.patch.object(controlsync, "remote_of", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(cli.main(["list", w.doc.path, "--porcelain"]))
        w.answer_fleet(1, {}, json.loads(out.getvalue()), "")
        net = w.ui_net()
        self.assertEqual(net.get("release"), rel)
        self.assertEqual((net["pcs_waiting"], net["pcs_away"]), (["fig", "quince"], ["quince"]))        # (the PCs that wait at boot, and away from home)
        net["machines"] = t.made_up_net()["machines"]
        parts = [p for p in ui.home(net)["parts"] if p.get("key", "").startswith("release")]
        self.assertEqual([p["key"] for p in parts], ["release", "release-major", "release-unknown"])
        w.ui_action(parts[0]["rows"][0]["buttons"][0]["do"])()
        w.update_all.assert_called_once()

    def test_status_and_job_open_on_this_network(self):
        w = self.w
        for path in ("/status", "/jobs/j1"):
            w.ui_action(path)()
            self.env["Gtk"].UriLauncher.new.assert_called_with(w.control_url() + path)

    def test_rotate_keys_and_rekey_open_by_their_address(self):
        """An offboarding's By hand and Compliance name them by address: their buttons did nothing here (backlog 721)."""
        self.env["RotateDialog"] = mock.Mock()
        self.w.ui_action("/controllers/lost")()
        self.env["RotateDialog"].return_value.present.assert_called_once_with(self.w)
        self.w.ui_action("/controllers/move")()
        self.w.rekey.assert_called_once()

    def test_download_the_whole_network_ca(self):
        w = self.w
        pem = "first\nsecond\n"
        util.write_text(os.path.join(w.doc.dir, "secrets", "ca", "kiwiCA.pem"), pem)
        dest = os.path.join(w.doc.dir, "saved.pem")
        for place in (ui.devices(t.made_up_devices(t.made_up_net())), ui.rotate_keys(t.made_up_net(side="app"), t.made_up_rotation(True))):
            do = next(d for d in t.dos(dict(place, parts=ui.for_side(place["parts"], "app"))) if d.startswith("/api/client/ca"))
            w.ui_action(do)()
            dialog = self.env["Gtk"].FileDialog.return_value
            dialog.save_finish.return_value.get_path.return_value = dest
            dialog.save.call_args.args[-1](dialog, None)
            self.assertEqual(util.read_text(dest), pem)
        self.assertEqual(dialog.save.call_count, 2)

    def test_use_as_master_targets_the_standby(self):
        w = self.w
        ms = {m["name"]: m for m in t.made_up_net()["machines"]}
        w.current_scope, w.status = "sorbet", ms
        w.ui_machine.side_effect = ms.__getitem__
        use = next(e[1] for e in ui.machine_menu(ms["sorbet-b"]) if e[0] == "in-use")
        next(e for e in w.machine_menu() if e and e[1] == use)[3]()
        w.master_use_ask.assert_called_once_with("sorbet-b")
