"""Kiwi Server's Save when the network has a control node (authority.md §1b, step 2; backlog 5): what the person changed
goes there as the control page's Settings changes them (form.doc_changes, POST /api/settings through `kiwi-server
control settings`), checked there field by field, and this copy follows. Without a control node it writes its file."""
import ast
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
os.environ["KIWI_SERVER_HOME"] = ROOT           # (this checkout's roles and modules, not an installed kiwi-server's)

import yaml  # noqa: E402

from kiwiserver import cli, config, controlsync, form, modules as modmod, roles as rolesmod, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

TARGETS = list(config.TARGETS)
_SCHEMA = []


def schema():
    """The roles and modules as `roles --porcelain` says them (Kiwi Server and the control node read the same)."""
    if not _SCHEMA:
        ms = modmod.discover()
        _SCHEMA.append({"roles": [r.as_dict(ms) for r in rolesmod.discover().values()],
                        "modules": [m.as_dict() for m in ms.modules.values()]})
    return _SCHEMA[0]


def on_node(data, bodies):
    """What the control node makes of the bodies, one after the other: its form of the machine as its copy is then
    (form.groups), the API's reading (form.posted), the page's (form.changes), into its copy (Doc.apply)."""
    doc = form.Doc(copy.deepcopy(data))
    for b in bodies:
        host = b["host"] or None
        found = form.groups(schema(), TARGETS, doc, host)
        typed, secrets, error, wrong = form.posted(found, json.loads(json.dumps(b["values"])), b.get("clear") or [])
        if wrong:
            raise AssertionError("refused: %s %s" % (error, wrong))
        changes, wrong = form.changes(found, dict(typed, **secrets))
        if wrong:
            raise AssertionError("refused: %s" % wrong)
        doc.apply(host, changes)
    return doc.data


def pruned(x):
    """Without the empty blocks a value taken away leaves (the node prunes them, the app may keep one)."""
    if isinstance(x, dict):
        out = {k: pruned(v) for k, v in x.items()}
        return {k: v for k, v in out.items() if v != {}}
    return x


NET = {"defaults": {"domain": "home", "timezone": "UTC", "admin": {"user": "core"}},
       "hosts": {"gate": {"role": "master", "target": "debian", "master": {
                     "modules": ["vpn-server", "dns"], "vpn-server": {"wg_host": "vpn.example.org"}}},
                 "papaya": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24"},
                            "node": {"modules": ["vpn-client", "reverse-proxy", "git", "vault", "onion"],
                                     "onion": {"services": {"git": {}}}}}}}


class TestDocChanges(unittest.TestCase):
    """form.doc_changes: the app's copy as it was read and as it is now -> the settings API's bodies, and what no field
    of a form says."""

    def changed(self, change, old=None):
        old = copy.deepcopy(old or NET)
        new = copy.deepcopy(old)
        change(new)
        bodies, rest = form.doc_changes(schema(), TARGETS, old, new)
        return old, new, bodies, rest

    def sends(self, change, old=None):
        """The bodies, and that the control node makes of them what the app has (the same document)."""
        old, new, bodies, rest = self.changed(change, old)
        self.assertEqual(rest, [])
        self.assertEqual(pruned(on_node(old, bodies)), pruned(new))
        return bodies

    def test_a_machines_settings(self):
        def change(d):
            d["hosts"]["papaya"]["network"]["address"] = "192.168.1.31/24"
            d["hosts"]["papaya"]["admin"] = {"ssh_port": 2222}
            d["hosts"]["papaya"]["timezone"] = "Europe/Berlin"
        self.assertEqual(self.sends(change), [{"host": "papaya", "values": {
            "network.address": "192.168.1.31/24", "admin.ssh_port": "2222", "timezone": "Europe/Berlin"}}])

    def test_the_defaults_come_first(self):
        def change(d):
            d["hosts"]["papaya"]["quiet"] = ["clock"]
            d["defaults"]["timezone"] = "Europe/Berlin"
            d["defaults"]["notify"] = {"ntfy": {"url": "https://ntfy.sh/kiwi"}}
        bodies = self.sends(change)
        self.assertEqual([b["host"] for b in bodies], ["", "papaya"])
        self.assertEqual(bodies[0]["values"], {"timezone": "Europe/Berlin", "notify.ntfy.url": "https://ntfy.sh/kiwi"})

    def test_only_what_the_person_changed(self):
        """A setting the person left alone is not sent, so what changed on the control node meanwhile stays."""
        _old, _new, bodies, _rest = self.changed(lambda d: d["hosts"]["gate"]["master"]["vpn-server"].update(wg_host="vpn2.example.org"))
        self.assertEqual(bodies, [{"host": "gate", "values": {"master.vpn-server.wg_host": "vpn2.example.org"}}])
        there = copy.deepcopy(NET)
        there["defaults"]["timezone"] = "Asia/Tokyo"                           # another controller, meanwhile
        there["hosts"]["gate"]["master"]["modules"].append("tor")
        got = on_node(there, bodies)
        self.assertEqual(got["defaults"]["timezone"], "Asia/Tokyo")
        self.assertEqual(got["hosts"]["gate"]["master"]["modules"], ["vpn-server", "dns", "tor"])
        self.assertEqual(got["hosts"]["gate"]["master"]["vpn-server"]["wg_host"], "vpn2.example.org")
        self.assertEqual(self.changed(lambda d: None)[2:], ([], []))

    def test_a_modules_settings_and_an_app_switched_on(self):
        bodies = self.sends(lambda d: d["hosts"]["papaya"]["node"].update(git={"git_hostname": "git.example.org"}))
        self.assertEqual(bodies, [{"host": "papaya", "values": {"node.git.git_hostname": "git.example.org"}}])

        def on(d):
            d["hosts"]["papaya"]["node"]["modules"].append("paste")
            d["hosts"]["papaya"]["node"]["paste"] = {"title": "Ours"}
        self.assertEqual(self.sends(on), [{"host": "papaya", "values": {        # together: its required ones may be among them
            "node.modules": ["vpn-client", "reverse-proxy", "git", "vault", "onion", "paste"], "node.paste.title": "Ours"}}])

    def test_a_removed_value(self):
        """A value taken away is "": what every machine has; a secret taken away is cleared."""
        old = copy.deepcopy(NET)
        old["defaults"]["notify"] = {"mail": {"password": "geheim", "host": "mail.example.org"}}

        def change(d):
            del d["hosts"]["papaya"]["network"]["address"]
            del d["defaults"]["notify"]["mail"]["password"]
            del d["defaults"]["timezone"]
        old, new, bodies, rest = self.changed(change, old)
        self.assertEqual((bodies, rest), ([{"host": "", "values": {"timezone": ""}, "clear": ["notify.mail.password"]},
                                           {"host": "papaya", "values": {"network.address": ""}}], []))
        self.assertEqual(pruned(on_node(old, bodies)), pruned(new))

    def test_a_secret_goes_with_the_changes(self):
        bodies = self.sends(lambda d: d["defaults"].update(notify={"mail": {"password": "geheim"}}))
        self.assertEqual(bodies, [{"host": "", "values": {"notify.mail.password": "geheim"}}])

    def test_lists_maps_and_objects(self):
        def change(d):
            d["hosts"]["papaya"]["quiet"] = ["clock", "memory"]                      # a list
            d["hosts"]["papaya"]["admin"] = {"ssh_keys": ["ssh-ed25519 AAAA one", "ssh-ed25519 BBBB two"]}     # lines
            d["hosts"]["papaya"]["node"]["git"] = {"extra_env": {"FORGEJO__x": "1", "B": "two"}}               # a map
            d["hosts"]["papaya"]["node"]["onion"]["services"]["git"] = {"clients": ["anna"]}                  # an object
        values = self.sends(change)[0]["values"]
        self.assertEqual(values["quiet"], ["clock", "memory"])
        self.assertEqual(values["admin.ssh_keys"], ["ssh-ed25519 AAAA one", "ssh-ed25519 BBBB two"])
        self.assertEqual(values["node.git.extra_env"], {"FORGEJO__x": "1", "B": "two"})
        self.assertEqual(yaml.safe_load(values["node.onion.services"]), {"git": {"clients": ["anna"]}})    # as text
        was = copy.deepcopy(NET)
        was["hosts"]["papaya"]["quiet"] = ["clock"]
        old, _new, bodies, _rest = self.changed(lambda d: d["hosts"]["papaya"].update(quiet=[]), was)   # emptied: none
        self.assertEqual(bodies, [{"host": "papaya", "values": {"quiet": []}}])
        self.assertNotIn("quiet", on_node(old, bodies)["hosts"]["papaya"])

    def test_an_onion_service_by_its_switch(self):
        """On or off is the page's switch (Open to: Tor); its clients change the services as a whole."""
        self.assertEqual(self.sends(lambda d: d["hosts"]["papaya"]["node"]["onion"]["services"].clear()),
                         [{"host": "papaya", "values": {"open.git.git.tor": False}}])
        old = copy.deepcopy(NET)
        old["hosts"]["papaya"]["node"]["onion"]["services"].clear()
        self.assertEqual(self.sends(lambda d: d["hosts"]["papaya"]["node"]["onion"]["services"].update(git={}), old),
                         [{"host": "papaya", "values": {"open.git.git.tor": True}}])
        old["hosts"]["papaya"]["node"]["modules"].remove("onion")

        def on(d):                  # the app brings the onion part along, as the page does: the list first
            d["hosts"]["papaya"]["node"]["modules"].append("onion")
            d["hosts"]["papaya"]["node"]["onion"]["services"]["git"] = {}
        self.assertEqual(self.sends(on, old), [
            {"host": "papaya", "values": {"node.modules": ["vpn-client", "reverse-proxy", "git", "vault", "onion"]}},
            {"host": "papaya", "values": {"open.git.git.tor": True}}])

    def test_the_apps_back_to_the_usual_list(self):
        bodies = self.sends(lambda d: d["hosts"]["papaya"]["node"].pop("modules"))
        self.assertEqual(list(bodies[0]["values"]), ["node.modules"])
        self.assertNotIn("modules", on_node(NET, bodies)["hosts"]["papaya"]["node"])

    def test_what_decides_the_form_goes_first(self):
        """Another role drops the old one's settings in the same change, a field of another operating system is not in
        the form before it, a preset sets the list of apps anew, and in a change of the list only the apps in it count:
        those go one after the other, each on its own."""
        def role(d):
            d["hosts"]["gate"]["role"] = "node"
            d["hosts"]["gate"]["node"] = {"preset": "cloud"}
        self.assertEqual(self.sends(role), [{"host": "gate", "values": {"role": "node"}},
                                            {"host": "gate", "values": {"node.preset": "cloud"}}])

        def target(d):
            d["hosts"]["papaya"]["target"] = "debian"
            d["hosts"]["papaya"]["debian"] = {"release": "forky"}
        self.assertEqual(self.sends(target), [{"host": "papaya", "values": {"target": "debian"}},
                                              {"host": "papaya", "values": {"debian.release": "forky"}}])
        self.assertEqual(self.sends(lambda d: d["hosts"]["papaya"].update(target="coreos", timezone="Europe/Paris")),
                         [{"host": "papaya", "values": {"target": "coreos", "timezone": "Europe/Paris"}}])   # nothing waits

        def preset(d):
            d["hosts"]["papaya"]["node"]["preset"] = "cloud"
            d["hosts"]["papaya"]["node"]["modules"] = ["vpn-client", "cloud", "git"]
        self.assertEqual(self.sends(preset), [{"host": "papaya", "values": {"node.preset": "cloud"}},
                                              {"host": "papaya", "values": {"node.modules": ["vpn-client", "cloud", "git"]}}])
        old = copy.deepcopy(NET)
        old["hosts"]["papaya"]["node"]["modules"] = ["vpn-client", "vault"]

        def needed(d):              # git needs the reverse proxy: on, though not in the list
            d["hosts"]["papaya"]["node"]["modules"] = ["git"]
            d["hosts"]["papaya"]["node"]["reverse-proxy"] = {"public": True}
        self.assertEqual(self.sends(needed, old), [{"host": "papaya", "values": {"node.modules": ["git"]}},
                                                   {"host": "papaya", "values": {"node.reverse-proxy.public": True}}])

    def test_what_no_settings_field_says(self):
        """The desktops, a machine added or removed, a key no form has: the whole copy is written, as before. A machine
        the app only asked about (an empty block) is no change."""
        def change(d):
            d["clients"] = {"desk": {}}
            d["hosts"]["lime"] = {"role": "node"}
            d["hosts"]["kiwano"] = {}
            del d["hosts"]["gate"]
            d["hosts"]["papaya"]["vps"] = {"provider": "netcup", "server": "1"}
            d["hosts"]["papaya"]["timezone"] = "UTC"
        _old, _new, bodies, rest = self.changed(change)
        self.assertEqual(rest, ["clients", "lime: added", "gate: removed", "papaya: vps"])
        self.assertEqual(bodies, [{"host": "papaya", "values": {"timezone": "UTC"}}])


def gui_part(*names, ns=None):
    """Functions and classes out of Kiwi Server's source, without GTK."""
    src = util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui"))
    tree = ast.parse(src)
    ns = dict({"os": os, "json": json, "yaml": yaml}, **(ns or {}))
    for name in names:
        node = next(n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == name)
        exec(compile(ast.Module(body=[node], type_ignores=[]), "kiwi-server-gui", "exec"), ns)
    return ns


class TestAppSave(unittest.TestCase):
    """Kiwi Server's save: to the control node as changes when the network has one, else into its file."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-app-changes-")
        self.path = os.path.join(self.tmp, "fleet.yaml")
        util.write_text(self.path, yaml.safe_dump(NET, sort_keys=False))
        self.ran, self.answer = [], (0, json.dumps({"saved": ["timezone"], "error": "", "wrong": {}, "host": "", "reached": True,
                                                    "pulled": True}), "")

        def run_cli(cli, args, timeout=120, input=None):
            self.ran.append((list(args), json.loads(input) if input else None))
            return self.answer
        self.ns = gui_part("FleetDoc", "to_control_node", "send_changes", ns={"run_cli": run_cli})
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in ("KIWI_NO_FORWARD", "KIWI_CONTROL_HOST"):
            os.environ.pop(k, None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def joined(self):
        util.write_text(os.path.join(self.tmp, "control", "remote"), json.dumps({"url": "https://control.x"}))

    def doc(self, change=None):
        doc = self.ns["FleetDoc"](self.path)
        doc.set("defaults", ("timezone",), "Europe/Berlin")
        if change:
            change(doc)
        return doc

    def send(self, doc):
        return self.ns["send_changes"]("kiwi-server", doc, schema(), TARGETS)

    def test_without_a_control_node_it_writes_its_file(self):
        self.assertEqual(self.send(self.doc()), ("file", ""))
        self.assertEqual(self.ran, [])
        self.joined()
        os.environ["KIWI_NO_FORWARD"] = "1"             # (as the command line: kept here)
        self.assertEqual(self.send(self.doc()), ("file", ""))
        self.assertEqual(self.ran, [])

    def test_with_a_control_node_the_changes_go_there(self):
        self.joined()
        doc = self.doc()
        before = util.read_text(self.path)
        where, got = self.send(doc)
        self.assertEqual((where, got["saved"]), ("node", ["timezone"]))
        self.assertEqual(self.ran, [(["control", "settings", self.path, "--porcelain"],
                                     {"changes": [{"host": "", "values": {"timezone": "Europe/Berlin"}}]})])
        self.assertEqual(util.read_text(self.path), before)                      # not written here: it is pulled
        self.ran.clear()
        doc.saved()
        self.assertEqual((self.send(doc)[0], self.ran, doc.dirty), ("node", [], False))     # nothing more to send

    def test_a_refusal_comes_back_with_its_field(self):
        self.joined()
        self.answer = (1, json.dumps({"saved": [], "error": "Not saved: SSH port: a whole number is needed, like 22",
                                      "wrong": {"admin.ssh_port": "SSH port: a whole number is needed, like 22"},
                                      "host": "papaya", "reached": True, "pulled": False}), "")
        where, got = self.send(self.doc(lambda d: d.set("papaya", ("admin", "ssh_port"), "x")))
        self.assertEqual((where, got["host"], list(got["wrong"])), ("node", "papaya", ["admin.ssh_port"]))

    def test_what_the_settings_cannot_say_and_a_silent_node_go_into_the_file(self):
        self.joined()
        where, why = self.send(self.doc(lambda d: d.data.update(clients={"desk": {}})))
        self.assertEqual((where, self.ran), ("file", []))
        self.assertIn("clients", why)
        self.answer = (1, json.dumps({"saved": [], "error": "the control node at control.x does not answer: timed out",
                                      "wrong": {}, "host": "", "reached": False, "pulled": False}), "")
        self.assertEqual(self.send(self.doc()), ("file", "the control node at control.x does not answer: timed out"))
        self.answer = (1, "", util.said("error: an older kiwi-server\n"))
        self.assertEqual(self.send(self.doc()), ("file", "an older kiwi-server"))

    def test_the_copy_knows_what_it_was_read_as(self):
        doc = self.ns["FleetDoc"](self.path)
        self.assertEqual((doc.base, doc.dirty), (doc.data, False))
        doc.set("papaya", ("timezone",), "UTC")
        self.assertNotEqual(doc.base, doc.data)
        sent = copy.deepcopy(doc.data)
        doc.set("papaya", ("locale",), "de_DE.UTF-8")            # typed while it was sent
        doc.saved(sent)
        self.assertEqual((doc.base, doc.dirty), (sent, True))
        doc.save()
        self.assertEqual((doc.base, doc.dirty), (doc.data, False))
        self.assertEqual(yaml.safe_load(util.read_text(self.path))["hosts"]["papaya"]["locale"], "de_DE.UTF-8")


class TestControlSettings(unittest.TestCase):
    """`kiwi-server control settings NETWORK`: the bodies on stdin to the control node, then this copy follows."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-control-settings-")
        self.path = os.path.join(self.tmp, "fleet.yaml")
        util.write_text(self.path, yaml.safe_dump(NET, sort_keys=False))
        util.write_text(os.path.join(self.tmp, "control", "remote"), json.dumps({"url": "https://control.x"}))
        self.pulled = []
        p = mock.patch.object(controlsync, "pull_api", lambda d, n, **kw: self.pulled.append(n) or 1)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, stdin, *more):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO(stdin)):
            try:
                rc = cli.main(["control", "settings", self.path] + list(more))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    BODIES = [{"host": "", "values": {"timezone": "Europe/Berlin"}}, {"host": "papaya", "values": {"quiet": ["clock"]}}]

    def test_the_changes_go_there_and_the_copy_follows(self):
        sent = []
        with mock.patch.object(controlsync, "settings_api", lambda d, bodies, key=None: sent.append(bodies) or
                               {"saved": ["timezone", "papaya: quiet"], "error": "", "wrong": {}, "host": ""}):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out), {"saved": ["timezone", "papaya: quiet"], "error": "", "wrong": {}, "host": "",
                                               "reached": True, "pulled": True})
            rc, out, err = self.run_cli(json.dumps(self.BODIES))
            self.assertEqual(rc, 0, err)
            self.assertIn("saved on the control node: timezone, papaya: quiet", out + err)
        self.assertEqual(sent, [self.BODIES, self.BODIES])
        self.assertEqual(self.pulled, ["fleet.yaml", "fleet.yaml"])

    def test_a_refusal_is_said_with_its_field(self):
        no = {"saved": [], "error": "Not saved: SSH port: a whole number is needed, like 22",
              "wrong": {"admin.ssh_port": "SSH port: a whole number is needed, like 22"}, "host": "papaya"}
        with mock.patch.object(controlsync, "settings_api", lambda d, bodies, key=None: dict(no)):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["wrong"], no["wrong"])
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}))
            self.assertEqual(rc, 1)
            self.assertIn("papaya: admin.ssh_port: SSH port: a whole number", err)
        self.assertEqual(self.pulled, [])               # nothing changed there: nothing to follow

    def test_a_node_that_cannot_be_asked(self):
        def silent(d, bodies, key=None):
            raise util.NamedError("control-node-silent", "the control node at control.x does not answer: timed out")
        with mock.patch.object(controlsync, "settings_api", silent):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
            self.assertEqual((rc, json.loads(out)["reached"]), (1, False))
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}))
            self.assertEqual(rc, 1)
            self.assertIn("does not answer", err)
        self.assertEqual(self.pulled, [])

    def test_what_it_refuses_to_start_with(self):
        self.assertIn("as JSON on stdin", self.run_cli("not json")[2])
        self.assertIn("as JSON on stdin", self.run_cli(json.dumps({"changes": [["timezone"]]}))[2])
        os.remove(os.path.join(self.tmp, "control", "remote"))
        rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}))
        self.assertEqual(rc, 1)
        self.assertIn("belongs to no control node", err)

    def test_the_api_one_body_after_the_other(self):
        """settings_api: each body a POST /api/settings; at a refusal the rest is not sent; a machine the node does not
        have is a refusal too; an older node says so."""
        class Page:
            def __init__(self, answers):
                self.answers, self.calls = list(answers), []

            def call(self, method, where, body=None):
                self.calls.append((method, where, body))
                return self.answers.pop(0)
        page = Page([(200, {"saved": ["timezone"], "job": None}), (200, {"saved": ["quiet"], "job": None})])
        with mock.patch.object(controlsync, "api_for", lambda d, key=None, timeout=None: (page, "key")):
            got = controlsync.settings_api(self.tmp, self.BODIES)
            self.assertEqual(got, {"saved": ["timezone", "papaya: quiet"], "error": "", "wrong": {}, "host": ""})
            self.assertEqual(page.calls, [("POST", "/api/settings", {"host": "", "values": {"timezone": "Europe/Berlin"}, "clear": []}),
                                          ("POST", "/api/settings", {"host": "papaya", "values": {"quiet": ["clock"]}, "clear": []})])
            page = Page([(200, {"saved": ["timezone"]}), (400, {"error": "Not saved: x", "wrong": {"quiet": "why"}})])
            got = controlsync.settings_api(self.tmp, self.BODIES + [{"host": "gate", "values": {"timezone": "UTC"}}])
            self.assertEqual(got, {"saved": ["timezone"], "error": "Not saved: x", "wrong": {"quiet": "why"}, "host": "papaya"})
            self.assertEqual(len(page.calls), 2)
            page = Page([(404, {"error": "no such machine: papaya"})])
            self.assertEqual(controlsync.settings_api(self.tmp, self.BODIES[1:])["error"], "no such machine: papaya")
            page = Page([(405, {})])
            with self.assertRaises(KiwiError) as e:
                controlsync.settings_api(self.tmp, self.BODIES)
            self.assertIn("older", str(e.exception))
            page = Page([(409, {"error": "the secret store is closed: log in"})])
            with self.assertRaises(KiwiError):
                controlsync.settings_api(self.tmp, self.BODIES)


class TestValidateNamesItsField(unittest.TestCase):
    def test_a_refusal_of_validate_names_its_field(self):
        """form.named: the field one of `validate`'s errors is about, which form.plain says by its label."""
        found = form.groups(schema(), TARGETS, copy.deepcopy(NET), "papaya")
        error = "papaya: admin.user 'Bad User' is not a valid unix user name"
        self.assertEqual(form.named(error, found, "papaya"), "admin.user")
        self.assertIn("“User name”", form.plain(error, found, "papaya"))
        self.assertEqual(form.named("papaya: something else entirely", found, "papaya"), "")


if __name__ == "__main__":
    unittest.main()
