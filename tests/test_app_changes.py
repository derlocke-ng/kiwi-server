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

from kiwi_test import checkout as setUpModule, own_network  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

import yaml  # noqa: E402

from kiwiserver import cli, config, controlsync, form, machtable, modules as modmod, roles as rolesmod, ui, util  # noqa: E402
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


def desktops_on_node(data, bodies):
    """What the control node makes of a desktop's bodies: its Settings' checks and changes (control.set_computer and
    set_desk_install: machtable.desk_settings with the network's Tang servers, machtable.desk_install), the API's keys as
    web.py reads them (tunnel_choice is the choice; a Wi-Fi null is none). The real node: test_api_node_writes.py."""
    data = copy.deepcopy(data)
    for b in bodies:
        block = data["clients"][b["desktop"]] or {}
        if "settings" in b:
            s = b["settings"]
            block = machtable.desk_settings(block, network_rings=machtable.rings_of(data), managed=s.get("managed"),
                                            tunnel=s.get("tunnel"), choice=s.get("tunnel_choice"), rings=s.get("rings"), apps=s.get("apps"))
        else:
            block = machtable.desk_install(block, **{k: ({} if k == "wifi" and v is None else v) for k, v in b["install"].items()})
        data["clients"][b["desktop"]] = block
    return data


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
        """(old, new, the bodies as the API takes them, rest); with the rest of each (`paths`, `resets`, `dropped`,
        `not_kept`) in self.raw."""
        old = copy.deepcopy(old or NET)
        new = copy.deepcopy(old)
        change(new)
        self.raw, rest = form.doc_changes(schema(), TARGETS, old, new)
        return old, new, [{k: b[k] for k in ("host", "values", "clear") if k in b} for b in self.raw], rest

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

    def test_the_network_label_is_sent_once(self):
        label = '家 < & " 🥝'
        self.assertEqual(self.sends(lambda d: d["defaults"].update(network_label=label)),
                         [{"host": "", "values": {"network_label": label}}])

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
        self.assertEqual(bodies, [{"host": "papaya", "values": {"quiet": ""}}])     # nothing to inherit: the same
        self.assertNotIn("quiet", on_node(old, bodies)["hosts"]["papaya"])

    def test_an_emptied_list_that_would_inherit_one_is_written_here(self):
        """Review of #743: every Tang server switched off on a machine with a list of its own is `rings: []`, "none"; sent,
        "" would put the machine back on the defaults' rings, the ones the person switched off. The API cannot say it:
        the copy is written as a whole. Where nothing is inherited, empty is sent as what every machine has."""
        was = copy.deepcopy(NET)
        was["defaults"]["unlock"] = {"rings": ["home"]}
        was["hosts"]["papaya"]["unlock"] = {"rings": ["away"]}
        old, new, bodies, rest = self.changed(lambda d: d["hosts"]["papaya"]["unlock"].update(rings=[]), was)
        self.assertEqual((bodies, rest), ([], ["papaya: unlock.rings"]))
        self.assertEqual(config.deep_merge(new["defaults"], new["hosts"]["papaya"])["unlock"]["rings"], [])   # what it means
        _old, _new, bodies, rest = self.changed(lambda d: d["hosts"]["papaya"]["unlock"].update(rings=["home"]), was)
        self.assertEqual((bodies, rest), ([{"host": "papaya", "values": {"unlock.rings": ["home"]}}], []))
        del was["defaults"]["unlock"]
        old, new, bodies, rest = self.changed(lambda d: d["hosts"]["papaya"]["unlock"].update(rings=[]), was)
        self.assertEqual((bodies, rest), ([{"host": "papaya", "values": {"unlock.rings": ""}}], []))
        self.assertEqual(config.deep_merge(on_node(old, bodies)["defaults"], on_node(old, bodies)["hosts"]["papaya"]).get(
            "unlock", {}).get("rings") or [], [])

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

    def test_a_preset_goes_on_its_own_then_the_list_and_the_settings(self):
        """Review of #743: another preset sets the list of apps anew on the node, and the apps it brings have their settings
        only after it. In one change the node dropped the list this copy keeps (git off at the next apply) and the
        settings of an app only the new preset brings (the pulled copy lost them)."""
        olive = {"defaults": {"domain": "home"}, "hosts": {"olive": {"role": "node", "node": {"preset": "minimal"}}}}

        def vault(d):
            d["hosts"]["olive"]["node"]["preset"] = "cloud"
            d["hosts"]["olive"]["node"]["vault"] = {"signups_allowed": True}
        self.assertEqual(self.sends(vault, olive), [{"host": "olive", "values": {"node.preset": "cloud"}},
                                                    {"host": "olive", "values": {"node.vault.signups_allowed": True}}])
        listed = copy.deepcopy(olive)
        listed["hosts"]["olive"]["node"]["modules"] = ["vpn-client", "reverse-proxy", "git"]
        self.assertEqual(self.sends(lambda d: d["hosts"]["olive"]["node"].update(preset="cloud"), listed), [
            {"host": "olive", "values": {"node.preset": "cloud"}},
            {"host": "olive", "values": {"node.modules": ["vpn-client", "reverse-proxy", "git"]}}])     # kept, sent again
        self.assertEqual(self.sends(lambda d: d["hosts"]["olive"]["node"].update(preset="cloud"), olive),
                         [{"host": "olive", "values": {"node.preset": "cloud"}}])                       # alone: one

    def test_another_role_drops_the_old_ones_settings_as_the_page_does(self):
        """Review of #743: a setting of the old role changed in the same save has no field after the role changed: sent,
        the node refused it ("no such setting") at every save. It is dropped, as the page's changes() drops it, and goes
        with the role's body, so that a save which stops after it does not send it again."""
        was = {"defaults": {"domain": "home"}, "hosts": {"olive": {"role": "node", "node": {
            "preset": "minimal", "modules": ["vpn-client", "reverse-proxy", "paste"], "paste": {"title": "A"}}}}}

        def bare(d):
            d["hosts"]["olive"]["node"]["paste"]["title"] = "B"
            d["hosts"]["olive"]["role"] = "bare"
        old, new, bodies, rest = self.changed(bare, was)
        self.assertEqual((bodies, rest), ([{"host": "olive", "values": {"role": "bare"}}], []))
        self.assertEqual((self.raw[0]["paths"], self.raw[0]["dropped"]), ([["role"]], [["node", "paste", "title"]]))
        got = on_node(old, bodies)
        self.assertEqual(form.Doc(got).value("olive", ("role",), "bare"), "bare")
        self.assertEqual(got["hosts"]["olive"]["node"]["paste"]["title"], "A")          # as the page leaves it
        self.assertEqual(form.doc_changes(schema(), TARGETS, form.advance(old, new, self.raw), new), ([], []))
        here = form.advance(old, new, self.raw, dropped=False)             # this copy of what the node holds
        self.assertEqual((here["hosts"]["olive"]["role"], here["hosts"]["olive"]["node"]["paste"]["title"]), ("bare", "A"))

    def test_a_save_that_stopped_part_of_the_way_sends_the_rest(self):
        """Review of #743: the bodies the node took before a refusal (or a cut connection) are saved there: `advance` moves
        what this copy was read as by them, and the next save sends only the rest, which the node then takes."""
        def change(d):
            d["defaults"]["timezone"] = "Europe/Berlin"
            d["hosts"]["papaya"]["admin"] = {"ssh_port": 2222}
            d["hosts"]["gate"]["timezone"] = "Asia/Tokyo"
        old, new, bodies, rest = self.changed(change)
        self.assertEqual([b["host"] for b in bodies], ["", "gate", "papaya"])
        there = on_node(old, bodies[:2])                        # the third was refused, say: what is there now
        base = form.advance(old, new, self.raw[:2])
        again, rest = form.doc_changes(schema(), TARGETS, base, new)
        self.assertEqual(([{k: v for k, v in b.items() if k != "paths"} for b in again], rest),
                         ([{"host": "papaya", "values": {"admin.ssh_port": "2222"}}], []))
        self.assertEqual(pruned(on_node(there, again)), pruned(new))
        self.assertEqual(form.advance(old, new, []), old)

    def test_a_preset_saved_before_a_refusal_takes_the_list_away_there(self):
        """Second review of #743: preset and a kept list of apps, and a port the node refuses. The node takes the preset,
        which takes the list away there, and refuses the rest. advance() does the same to what this copy was read as, so
        that the person's next save (the port put right) sends the list again: git stays on."""
        was = {"defaults": {"domain": "home"}, "hosts": {"olive": {"role": "node", "node": {
            "preset": "minimal", "modules": ["vpn-client", "reverse-proxy", "git"]}}}}

        def change(d):
            d["hosts"]["olive"]["node"]["preset"] = "cloud"
            d["hosts"]["olive"]["admin"] = {"ssh_port": "x"}
        old, new, bodies, _rest = self.changed(change, was)
        self.assertEqual(self.raw[0]["resets"], [["node", "modules"]])
        there = on_node(old, bodies[:1])                                    # the preset is taken ...
        with self.assertRaises(AssertionError):
            on_node(there, bodies[1:])                                       # ... the port refused
        self.assertNotIn("modules", there["hosts"]["olive"]["node"])         # the list went with the preset there
        base = form.advance(old, new, self.raw[:1])
        self.assertNotIn("modules", base["hosts"]["olive"]["node"])          # and here
        new["hosts"]["olive"]["admin"]["ssh_port"] = 2222                    # put right, saved again
        again, rest = form.doc_changes(schema(), TARGETS, base, new)
        self.assertEqual(([b["values"] for b in again], rest),
                         ([{"node.modules": ["vpn-client", "reverse-proxy", "git"], "admin.ssh_port": "2222"}], []))
        self.assertEqual(pruned(on_node(there, again)), pruned(new))
        self.assertIn("git", on_node(there, again)["hosts"]["olive"]["node"]["modules"])

    def test_a_form_that_cannot_be_read_says_nothing_field_by_field(self):
        """Second review of #743: when the form of a machine as it is now cannot be read, every change of it counted as one
        another role has no field for, the role among them: one empty body, "Nothing changed", and the change was lost.
        Now it is rest: the copy is written as a whole."""
        real = form.groups
        calls = []

        def groups(schema_, targets, data, host=None):
            calls.append(host)
            if (data.get("hosts") or {}).get("papaya", {}).get("role") == "bare":
                raise KiwiError("cannot read it")
            return real(schema_, targets, data, host)
        with mock.patch.object(form, "groups", groups):
            _old, _new, bodies, rest = self.changed(lambda d: d["hosts"]["papaya"].update(role="bare", timezone="UTC"))
        self.assertEqual(bodies, [])
        self.assertEqual(sorted(rest), ["papaya: role", "papaya: timezone"])

    def test_a_maintenance_window_kept_at_the_time_defaults_have(self):
        """Backlog 99: lime's window moves after papaya's, where its Tang server runs. Defaults' time typed on lime is a
        choice of its own and stays (form.Kept), on the control node as in this copy, and the form says so; on a machine
        whose window would not move it still means "as Defaults", as every other field."""
        was = copy.deepcopy(NET)
        was["defaults"]["updates"] = {"time": "03:30"}         # (written down: Doc.set compares with it)
        was["hosts"]["papaya"]["node"]["modules"].append("tang")
        was["hosts"]["lime"] = {"role": "node", "unlock": {"rings": ["infra"]},
                                "network": {"dhcp": False, "address": "192.168.1.31/24"}}      # (on papaya's LAN)

        def time_field(data, host):
            return next(f for g in form.groups(schema(), TARGETS, data, host) for f in g["fields"] if f["name"] == "updates.time")
        self.assertEqual(time_field(was, "lime")["help"], "HH:MM local time. Its window now: Sunday from 05:30. After "
                                                          "papaya's maintenance window: its Tang server runs there")
        # Kiwi Server's save: the node keeps it
        bodies = self.sends(lambda d: d["hosts"]["lime"].update(updates={"time": "03:30"}), was)
        self.assertEqual(bodies, [{"host": "lime", "values": {"updates.time": "03:30"}}])
        pinned = on_node(was, bodies)
        self.assertEqual(pinned["hosts"]["lime"]["updates"], {"time": "03:30"})
        self.assertIs(type(pinned["hosts"]["lime"]["updates"]["time"]), str)        # (plain in the file)
        self.assertTrue(time_field(pinned, "lime")["help"].startswith(
            "HH:MM local time. Kept at 03:30 on purpose. It restarts while papaya may restart, where its Tang server infra runs"))
        # the page's Save: the same, and sent back untouched it stays; taken away, lime follows its Tang server again
        found = form.groups(schema(), TARGETS, was, "lime")
        self.assertEqual(form.changes(found, {"updates.time": "03:30"})[0], {("updates", "time"): "03:30"})
        found = form.groups(schema(), TARGETS, pinned, "lime")
        self.assertEqual(form.changes(found, {"updates.time": "03:30"}), ({}, {}))
        self.assertEqual(form.changes(found, {"updates.time": ""})[0], {("updates", "time"): None})
        # from a time of its own back to Defaults' time: kept too
        own = form.Doc(copy.deepcopy(pinned))
        own.set("lime", ("updates", "time"), "04:00")
        found = form.groups(schema(), TARGETS, own, "lime")
        changes = form.changes(found, {"updates.time": "03:30"})[0]
        own.apply("lime", changes)
        self.assertEqual(own.get("lime", ("updates", "time")), "03:30")
        # a machine whose window does not move: Defaults' time is "as Defaults", nothing written
        found = form.groups(schema(), TARGETS, was, "papaya")
        self.assertEqual(form.changes(found, {"updates.time": "03:30"}), ({}, {}))
        doc = form.Doc(copy.deepcopy(was))
        doc.set("papaya", ("updates", "time"), "03:30")
        self.assertIsNone(doc.get("papaya", ("updates",)))
        self.assertNotIn("Kept at", time_field(was, "papaya")["help"])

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
        self.assertEqual(rest, ["lime: added", "gate: removed", "papaya: vps", "desktop desk: added"])
        self.assertEqual(bodies, [{"host": "papaya", "values": {"timezone": "UTC"}}])


# a network with desktops and a Tang server for them (papaya's tang: the ring infra)
DESKS = copy.deepcopy(NET)
DESKS["hosts"]["papaya"]["node"]["modules"].append("tang")
DESKS["clients"] = {"desk": {}, "office": {"kind": "managed", "apps": ["org.mozilla.firefox"]}}


class TestDesktopChanges(unittest.TestCase):
    """form.doc_changes for a desktop's settings (backlog 5, step 2: #743 left them in `rest`): as its Settings on the
    control page save them, PUT /api/desktops/NAME/settings ({managed, tunnel, tunnel_choice, rings}) and /install, after the
    machines' bodies. Kiwi Server changes the block with the page's own functions (machtable.desk_settings, desk_install)."""

    def changed(self, change, old=None):
        old = copy.deepcopy(old or DESKS)
        new = copy.deepcopy(old)
        change(new)
        self.raw, rest = form.doc_changes(schema(), TARGETS, old, new)
        return old, new, [{k: b[k] for k in ("host", "values", "clear", "desktop", "settings", "install") if k in b}
                          for b in self.raw], rest

    def sends(self, change, old=None):
        old, new, bodies, rest = self.changed(change, old)
        self.assertEqual(rest, [])
        self.assertEqual(desktops_on_node(old, bodies), new)
        return bodies

    @staticmethod
    def settings(d, name, **what):         # (Kiwi Server's change(): its switch, its mode, its Tang servers)
        d["clients"][name] = machtable.desk_settings(d["clients"][name], network_rings=machtable.rings_of(d), **what)

    @staticmethod
    def install(d, name, **what):          # (Kiwi Server's set_install())
        d["clients"][name] = machtable.desk_install(d["clients"][name], **what)

    def test_its_settings_and_how_it_is_installed(self):
        self.assertEqual(machtable.rings_of(DESKS), ["infra"])

        def change(d):
            self.settings(d, "desk", managed=True)
            self.settings(d, "desk", tunnel="split", choice=True, rings=["infra"], apps=["org.gimp.GIMP"])
            self.install(d, "desk", keymap="de", network={"address": "192.168.1.40/24", "gateway": "192.168.1.1", "dns": "192.168.1.1"},
                         wifi={"ssid": "Home", "password": "a wifi password"})
        self.assertEqual(self.sends(change), [
            {"desktop": "desk", "settings": {"managed": True, "tunnel": "split", "tunnel_choice": True, "rings": ["infra"],
                                             "apps": ["org.gimp.GIMP"]}},
            {"desktop": "desk", "install": {"keymap": "de", "network": {"address": "192.168.1.40/24", "gateway": "192.168.1.1",
                                                                       "dns": ["192.168.1.1"]},
                                            "wifi": {"ssid": "Home", "password": "a wifi password"}}}])

    def test_managed_off_and_back_to_the_defaults(self):
        """Managed off takes its tunnel and its choice with it, there as here; a setting of the
        install taken away is "" (its default), the Wi-Fi null (none)."""
        old = copy.deepcopy(DESKS)
        old["clients"]["office"].update(tunnel="split", tunnel_choice=True, install={"keymap": "de", "wifi": {"ssid": "Home"}},
                                        unlock={"rings": ["infra"]})

        def change(d):
            self.settings(d, "office", managed=False, rings=[])
            self.install(d, "office", keymap="", wifi={})
        self.assertEqual(self.sends(change, old), [{"desktop": "office", "settings": {"managed": False, "rings": []}},
                                                   {"desktop": "office", "install": {"keymap": "", "wifi": None}}])
        self.assertEqual(self.sends(lambda d: self.settings(d, "office", tunnel="full", choice=False), old),
                         [{"desktop": "office", "settings": {"tunnel": "full", "tunnel_choice": False}}])
        self.assertEqual(self.sends(lambda d: self.settings(d, "office", tunnel="off"), old),       # (the choice goes with it)
                         [{"desktop": "office", "settings": {"tunnel": "off", "tunnel_choice": False}}])

    def test_what_its_settings_cannot_say(self):
        """A desktop added or removed (its own commands), and what its Settings have no field for: the copy is written as a
        whole, as before."""
        def change(d):
            d["clients"]["office"]["login_groups"] = ["staff"]
            d["clients"]["office"]["install"] = {"colour": "red"}
            d["clients"]["new-pc"] = {}
            del d["clients"]["desk"]
        _old, _new, bodies, rest = self.changed(change)
        self.assertEqual((bodies, rest), ([], ["desktop new-pc: added", "desktop desk: removed",
                                               "desktop office: install.colour", "desktop office: login_groups"]))
        _old, _new, _bodies, rest = self.changed(lambda d: d["clients"]["office"].update(kind="kiosk"))
        self.assertEqual(rest, ["desktop office: kind"])
        _old, _new, _bodies, rest = self.changed(lambda d: d.update(clients=["desk"]))
        self.assertEqual(rest, ["clients"])

    def test_after_the_machines_and_part_of_the_way(self):
        """The machines' settings first (a desktop's Tang server can be one they make); a save that stopped after the
        settings sends only how it is installed next time."""
        def change(d):
            self.settings(d, "desk", managed=True)
            self.install(d, "desk", system="phoenix")
            d["hosts"]["papaya"]["timezone"] = "Europe/Berlin"
        old, new, bodies, rest = self.changed(change)
        self.assertEqual(([b.get("host", b.get("desktop")) for b in bodies], rest), (["papaya", "desk", "desk"], []))
        base = form.advance(old, new, self.raw[:2])
        again, rest = form.doc_changes(schema(), TARGETS, base, new)
        self.assertEqual(([{k: v for k, v in b.items() if k != "paths"} for b in again], rest),
                         ([{"desktop": "desk", "install": {"system": "phoenix"}}], []))
        self.assertEqual(form.doc_changes(schema(), TARGETS, form.advance(old, new, self.raw), new), ([], []))


def gui_part(*names, ns=None):
    """Functions and classes out of Kiwi Server's source, without GTK."""
    src = util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui"))
    tree = ast.parse(src)
    ns = dict({"os": os, "json": json, "yaml": yaml}, **(ns or {}))
    for name in names:
        node = next(n for n in tree.body if (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == name) or (
            isinstance(n, ast.Assign) and any(getattr(t, "id", "") == name for t in n.targets)))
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
        self.ns = gui_part("TIMED_OUT", "FleetDoc", "to_control_node", "send_changes", "OLDER_HERE", "keep_desktops",
                           ns={"run_cli": run_cli, "copy": copy})
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in ("KIWI_NO_FORWARD", "KIWI_CONTROL_HOST"):
            os.environ.pop(k, None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def joined(self):
        util.write_text(os.path.join(self.tmp, "control", "remote"), json.dumps({"url": "https://control.x"}))

    def test_network_title(self):
        from test_app_places import bind
        win = mock.Mock(doc=self.ns["FleetDoc"](), status={}, current_scope=None, generation=0, area_bins={}, _busy_msg="", saving=False)
        win.writing.return_value = ""
        win.save_on_node.return_value = ("file", "")
        env = dict(self.ns, tilde=lambda p: p, KiwiError=KiwiError, network_zone=lambda path: None, controlsync=controlsync,
                   load_recent=list, save_recent=lambda paths: None, gui_conf=dict, FLEET="fleet", time=mock.Mock(),
                   mediaexpiry=mock.Mock())
        bind(win, env, "Window", "open_path", "mark_dirty", "update_title", "set_busy", "save", "note_saved")
        def check(title, subtitle, path):
            win.title.set_title.assert_called_with(title)
            win.title.set_subtitle.assert_called_with(subtitle)
            win.title.set_tooltip_text.assert_called_with(path)
        win.open_path(self.path, sync=False)
        check("Kiwi Server", self.path, None)
        win.doc.set("defaults", ("network_label",), '家 < & " 🥝')
        win.mark_dirty()
        check('家 < & " 🥝 •', ".home", self.path)
        self.assertTrue(win.save())
        check('家 < & " 🥝', ".home", self.path)
        self.assertEqual(win.saved_at, {})
        win.doc.data["hosts"]["papaya"]["node"]["modules"].append("control")
        win.doc.save()
        win.mark_dirty()
        check('家 < & " 🥝', "papaya.home", self.path)
        # A sync reopens the same file before the next listing arrives.
        win.current_scope = "fleet"
        win.status = {"papaya": {"modules": ["control"], "hostname": "papaya.home"}}
        win.doc.data["hosts"]["papaya"]["hostname"] = "damson.example"
        win.doc.data["defaults"]["network_label"] = "kiwi2"
        win.doc.save()
        win.open_path(self.path, sync=False)
        check("kiwi2", "damson.example", self.path)
        win._pulse = None
        win.set_busy(False, "")
        check("kiwi2", "damson.example", self.path)
        # A sync can take the control app away while its old listing is still in memory.
        win.current_scope = "fleet"
        del win.doc.data["hosts"]["papaya"]["node"]["modules"]
        win.doc.save()
        win.open_path(self.path, sync=False)
        check("kiwi2", ".home", self.path)
        other = os.path.join(self.tmp, "other.yaml")
        util.write_text(other, yaml.safe_dump(NET))
        win.open_path(other, sync=False)
        check("Kiwi Server", other, None)

    def test_save_rejects_repeated_tang_servers(self):
        from test_app_places import bind
        for scope in ("defaults", "papaya"):
            with self.subTest(scope=scope):
                win = mock.Mock(doc=self.ns["FleetDoc"](self.path), saving=False)
                win.writing.return_value = ""
                win.save_on_node.return_value = ("file", "")
                bind(win, dict(self.ns, KiwiError=KiwiError), "Window", "save")
                win.doc.set(scope, ("unlock", "rings"), ["home", "home"])
                self.assertFalse(win.save())
                win.show_wrong.assert_called_once_with(scope, {"unlock.rings": "List each Tang server only once."})
                win.save_on_node.assert_not_called()
                self.assertEqual(yaml.safe_load(util.read_text(self.path)), NET)

    def test_network_label_save(self):
        from test_app_places import bind
        win = mock.Mock(doc=self.ns["FleetDoc"](self.path), saving=False)
        win.writing.return_value = ""
        win.save_on_node.return_value = ("file", "")
        bind(win, dict(self.ns, KiwiError=KiwiError), "Window", "save")
        editor = mock.Mock(scope="defaults", doc=win.doc, loading=False, wrong_rows={})
        bind(editor, gui_part("to_text", "from_text", ns={"Adw": mock.Mock()}), "Form", "entry_row", "write")
        row = editor.entry_row({"path": ("network_label",), "label": "Network name", "type": "string"})
        for bad in ("x" * 41, "x\ny", "name\t"):
            row.get_text.return_value = bad
            row.connect.call_args.args[1](row)
            self.assertFalse(win.save())
            win.save_on_node.assert_not_called()
            self.assertEqual(yaml.safe_load(util.read_text(self.path)), NET)
        label = "家" * 40
        win.doc.set("defaults", ("network_label",), " " + label + " ")
        self.assertTrue(win.save())
        self.assertEqual(yaml.safe_load(util.read_text(self.path))["defaults"]["network_label"], label)
        win.doc.set("defaults", ("network_label",), " ")
        self.assertTrue(win.save())
        self.assertEqual(yaml.safe_load(util.read_text(self.path)), NET)

    def test_a_new_master_does_not_take_the_shared_address(self):
        from test_sites_reported import gui_method
        doc = self.ns["FleetDoc"](self.path)
        path = ("master", "vpn-server", "wg_host")
        doc.set("defaults", path, "shared.example.org")
        doc.save()
        add, gtk, adw = gui_method("add_host_dialog"), mock.Mock(), mock.Mock()
        add.__globals__.update(Gtk=gtk, Adw=adw, re=__import__("re"))
        gtk.DropDown.new_from_strings.return_value.get_selected.return_value = 1
        gtk.Entry.return_value.get_text.return_value = "sorbet"
        add(mock.Mock(doc=doc))
        adw.AlertDialog.return_value.connect.call_args.args[1](None, "add")
        doc.save()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["add", self.path, "master", "pudding"]), 0)
            self.assertEqual(cli.main(["add", self.path, "master", "tart", "--address", "vpn.example.net"]), 0)
        fleet = config.Fleet.load(self.path)
        self.assertEqual([fleet.hosts[n].role_settings_raw["vpn-server"]["wg_host"] for n in ("sorbet", "pudding", "tart")],
                         ["", "", "vpn.example.net"])
        self.assertEqual(fleet.defaults["master"]["vpn-server"]["wg_host"], "shared.example.org")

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

    def test_a_desktops_settings_go_there_too(self):
        """Backlog 5, step 2: a desktop's settings go to its own API there through `control settings`, not into the file."""
        util.write_text(self.path, yaml.safe_dump(dict(NET, clients={"desk": {}}), sort_keys=False))
        self.joined()
        doc = self.ns["FleetDoc"](self.path)
        doc.data["clients"]["desk"] = {"kind": "managed", "install": {"wifi": {"ssid": "Home", "password": "a wifi password"}}}
        before = util.read_text(self.path)
        self.assertEqual(self.send(doc)[0], "node")
        self.assertEqual(self.ran, [(["control", "settings", self.path, "--porcelain"], {"changes": [
            {"desktop": "desk", "settings": {"managed": True}},
            {"desktop": "desk", "install": {"wifi": {"ssid": "Home", "password": "a wifi password"}}}]})])
        self.assertEqual(util.read_text(self.path), before)

    def test_an_older_control_node_and_a_desktops_settings(self):
        """Review of #750: a control node older than the desktops' API took the machines' settings and answers 404 for the
        desktop's: those go into the file here at once, onto the copy it pulled, and the sync takes them there. With only
        a desktop's settings to send: the file here, as what its settings cannot say, with why."""
        util.write_text(self.path, yaml.safe_dump(dict(NET, clients={"desk": {}}), sort_keys=False))
        self.joined()
        older = "the control node is older than this kiwi-server: it takes no desktop's settings yet (Update network)"
        self.answer = (1, json.dumps({"saved": [], "done": 0, "error": older, "wrong": {}, "host": "desk", "older": True,
                                      "reached": True, "pulled": False}), "")
        doc = self.ns["FleetDoc"](self.path)
        doc.data["clients"]["desk"] = {"kind": "managed"}
        self.assertEqual(self.send(doc), ("file", self.ns["OLDER_HERE"]))

        def pulled(cli, args, timeout=120, input=None):         # the node took the machine's, then said 404; the pull
            self.ran.append(args)
            there = dict(copy.deepcopy(NET), clients={"desk": {}, "other": {"kind": "managed"}})
            there["hosts"]["gate"]["timezone"] = "Asia/Tokyo"                   # (another controller's, meanwhile)
            there["defaults"]["timezone"] = "Europe/Berlin"
            util.write_text(self.path, yaml.safe_dump(there, sort_keys=False))
            return 1, json.dumps({"saved": ["timezone"], "done": 1, "error": older, "wrong": {}, "host": "desk",
                                  "older": True, "reached": True, "pulled": True}), ""
        self.ns["run_cli"] = pulled
        doc = self.doc(lambda d: d.data["clients"].update(desk={"kind": "managed", "install": {"keymap": "de"}}))
        where, got = self.send(doc)
        self.assertEqual((where, got["error"], got["kept_here"]), ("node", "", ["desk"]))
        now = yaml.safe_load(util.read_text(self.path))
        self.assertEqual(now["clients"], {"desk": {"kind": "managed", "install": {"keymap": "de"}}, "other": {"kind": "managed"}})
        self.assertEqual((now["defaults"]["timezone"], now["hosts"]["gate"]["timezone"]), ("Europe/Berlin", "Asia/Tokyo"))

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
        self.assertIn("desktop desk: added", why)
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


def window_part(name, ns):
    """A method of Kiwi Server's Window, out of its source without GTK, to call with a stand-in for the window."""
    src = util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui"))
    cls = next(n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == "Window")
    node = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[node], type_ignores=[]), "kiwi-server-gui", "exec"), ns)
    return ns[name]


class SaveOnNodeBase(unittest.TestCase):
    """Window.save_on_node and its callers, with a stand-in window."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-app-node-")
        self.path = os.path.join(self.tmp, "fleet.yaml")
        util.write_text(self.path, yaml.safe_dump(NET, sort_keys=False))
        util.write_text(os.path.join(self.tmp, "control", "remote"), json.dumps({"url": "https://control.x"}))
        self.answer, self.did = None, []
        ns = gui_part("SavedThere", "SAVED_THERE", "FleetDoc", "to_control_node", ns={"copy": copy, "time": __import__("time"),
                                                        "wait_for": lambda work: work(), "run_cli": None})
        ns["send_changes"] = lambda cli, doc, schema_, targets, wait=None: self.answer
        self.ns, self.FleetDoc = ns, ns["FleetDoc"]
        self.save_on_node = window_part("save_on_node", ns)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in ("KIWI_NO_FORWARD", "KIWI_CONTROL_HOST"):
            os.environ.pop(k, None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def window(self, change):
        doc = self.FleetDoc(self.path)
        change(doc.data)
        doc.dirty = True
        did = self.did
        import types
        return types.SimpleNamespace(
            doc=doc, roles=schema()["roles"], module_schemas={m["name"]: m for m in schema()["modules"]}, targets=TARGETS,
            cli="kiwi-server", saving=False, saved_at={},
            toast=lambda text, kind=None, hint="": did.append(("toast", text)),
            append_log=lambda text: did.append(("log", text)), open_path=lambda p, sync=True: did.append(("open", p)),
            mark_dirty=lambda: did.append(("dirty",)), poll=lambda: None, note_saved=lambda was: did.append(("noted",)),
            show_wrong=lambda scope, wrong: did.append(("wrong", scope, wrong)),
            keep_passwords=lambda: did.append(("keep",)))

    def bodies(self, change):
        new = copy.deepcopy(NET)
        change(new)
        return form.doc_changes(schema(), TARGETS, NET, new)[0]



class TestAppSaveOnNode(SaveOnNodeBase):
    """Window.save_on_node with a stand-in window: what Kiwi Server does with the control node's answer."""

    def test_saved_there_and_this_copy_follows(self):
        change = lambda d: d["defaults"].update(timezone="Europe/Berlin")     # noqa: E731
        win = self.window(change)
        before = util.read_text(self.path)
        self.answer = ("node", {"saved": ["timezone"], "done": 1, "error": "", "wrong": {}, "host": "", "pulled": True,
                                "bodies": self.bodies(change)})
        self.assertEqual(self.save_on_node(win), ("node", True))
        self.assertIn(("open", self.path), self.did)                        # the pulled copy, read again
        self.assertEqual(util.read_text(self.path), before)                 # (the stand-in pulled nothing)
        self.assertFalse(win.doc.dirty)

    def test_desktops_kept_here_for_an_older_control_node(self):
        """Review of #750: the machines' settings saved there, the desktops' kept in the file here (send_changes): said,
        and the sync takes them there."""
        change = lambda d: d["defaults"].update(timezone="Europe/Berlin")     # noqa: E731
        win = self.window(change)
        win.sync = lambda after_save=False: self.did.append(("sync", after_save))
        self.answer = ("node", {"saved": ["timezone"], "done": 1, "error": "", "wrong": {}, "host": "desk", "pulled": True,
                                "kept_here": ["desk"], "bodies": self.bodies(change)})
        self.assertEqual(self.save_on_node(win), ("node", True))
        self.assertIn(("toast", "Saved on the control node. The control node is older: the desktop's settings were saved "
                                "here and go with the next sync."), self.did)
        self.assertEqual(self.did[-1], ("sync", True))

    def test_saved_there_and_the_pull_did_not_come(self):
        """Second review of #743: the control node has it, and this copy did not follow (the command line tried three
        times). The file stays as it is: none of the app's own values (a value equal to the inherited one, a string where
        the node keeps a list) and no password is written into it. The change stays to be saved; the next save sends it
        again, which changes nothing there, and brings the node's copy. What reads the file waits (the save says no)."""
        change = lambda d: d["defaults"].update(timezone="Europe/Berlin", notify={"mail": {"password": "geheim"}})  # noqa: E731
        win = self.window(change)
        bodies = self.bodies(change)
        before = util.read_text(self.path)
        self.answer = ("node", {"saved": ["timezone", "notify.mail.password"], "done": 1, "error": "", "wrong": {},
                                "host": "", "pulled": False, "bodies": bodies})
        self.assertEqual(self.save_on_node(win), ("node", self.ns["SAVED_THERE"]))   # false for what reads the file
        self.assertFalse(self.ns["SAVED_THERE"])
        self.assertEqual(util.read_text(self.path), before)                 # not written: no password on this disk
        self.assertNotIn(("keep",), self.did)
        self.assertIn(("toast", "Saved on the control node; this copy follows at the next sync."), self.did)
        self.assertTrue(win.doc.dirty)
        again = form.doc_changes(schema(), TARGETS, win.doc.base, win.doc.data)[0]
        self.assertEqual([b["values"] for b in again], [b["values"] for b in bodies])      # sent again ...
        there = on_node(NET, bodies)
        self.assertEqual(on_node(there, again), there)                                      # ... which changes nothing there

    def test_a_cut_while_it_waited(self):
        """Second review of #743: the command stopped after its time (run_cli: TIMED_OUT) is no "did not answer": the
        node may have taken some of it, and a whole file written here would go over it at the next sync. What it said it
        took (a progress line per body) is said; the file stays as it is."""
        self.ran_rc = None

        def run_cli(cli, args, timeout=120, input=None):
            if self.ran_rc:
                return self.ran_rc, self.out, util.said("Traceback …\nOSError: disk full\n")
            return 124, self.out, util.said("no answer within 10 minutes\n")
        ns = gui_part("TIMED_OUT", "FleetDoc", "to_control_node", "send_changes", ns={"run_cli": run_cli})
        change = lambda d: d["defaults"].update(timezone="Europe/Berlin") or d["hosts"]["papaya"].update(timezone="UTC")  # noqa
        doc = ns["FleetDoc"](self.path)
        change(doc.data)
        self.out = json.dumps({"progress": {"done": 1, "saved": ["timezone"]}}) + "\n"
        where, got = ns["send_changes"]("kiwi-server", doc, schema(), TARGETS)
        self.assertEqual((where, got["done"], got["saved"], got["pulled"]), ("node", 1, ["timezone"], False))
        self.assertIn("No answer from the control node after that", got["error"])
        self.out = ""
        where, got = ns["send_changes"]("kiwi-server", doc, schema(), TARGETS)
        self.assertEqual((where, got["done"]), ("node", 0))
        self.assertIn("it may have saved it", got["error"])
        # broken after the node took a body, not stopped after its time (a crash of the pull, say): the same, never the file
        self.ran_rc, self.out = 1, json.dumps({"progress": {"done": 1, "saved": ["timezone"]}}) + "\n"
        where, got2 = ns["send_changes"]("kiwi-server", doc, schema(), TARGETS)
        self.assertEqual((where, got2["done"]), ("node", 1))
        self.assertIn("Stopped after that (OSError: disk full)", got2["error"])
        self.ran_rc, self.out = 1, ""
        self.assertEqual(ns["send_changes"]("kiwi-server", doc, schema(), TARGETS), ("file", "OSError: disk full"))
        self.ran_rc = None
        win = self.window(change)
        before = util.read_text(self.path)
        self.answer = ("node", got)
        self.assertEqual(self.save_on_node(win), ("node", False))
        self.assertEqual(util.read_text(self.path), before)
        self.assertIn(("toast", "No answer from the control node: it may have saved it; Sync now shows"), self.did)

    def test_what_another_role_did_not_keep_is_said(self):
        """Second review of #743: a setting of the old role changed with the role is not kept: the person is told."""
        was = copy.deepcopy(NET)
        was["hosts"]["papaya"]["node"]["modules"].append("paste")
        was["hosts"]["papaya"]["node"]["paste"] = {"title": "A"}
        util.write_text(self.path, yaml.safe_dump(was, sort_keys=False))

        def change(d):
            d["hosts"]["papaya"]["node"]["paste"]["title"] = "B"
            d["hosts"]["papaya"]["role"] = "bare"
        win = self.window(change)
        new = copy.deepcopy(was)
        change(new)
        bodies = form.doc_changes(schema(), TARGETS, was, new)[0]
        self.assertEqual(bodies[0]["not_kept"], ["paste title (another role)"])
        self.answer = ("node", {"saved": ["papaya: role"], "done": 1, "error": "", "wrong": {}, "host": "", "pulled": True,
                                "bodies": bodies})
        self.assertEqual(self.save_on_node(win), ("node", True))
        self.assertIn(("toast", "Saved on the control node. Not kept: paste title (another role)."), self.did)
        self.assertEqual(on_node(was, bodies)["hosts"]["papaya"]["node"]["paste"]["title"], "A")     # nor did the node

    def test_a_save_that_stopped_part_of_the_way(self):
        """Review of #743: the node took the defaults, then refused papaya's port. Said with what was saved; what this
        copy was read as moves by what was saved, so the next save sends only papaya's."""
        def change(d):
            d["defaults"]["timezone"] = "Europe/Berlin"
            d["hosts"]["papaya"]["admin"] = {"ssh_port": "x"}
        win = self.window(change)
        bodies = self.bodies(change)
        wrong = {"admin.ssh_port": "SSH port: a whole number is needed, like 22"}
        self.answer = ("node", {"saved": ["timezone"], "done": 1, "error": "Not saved: " + wrong["admin.ssh_port"],
                                "wrong": wrong, "host": "papaya", "pulled": True, "bodies": bodies})
        self.assertEqual(self.save_on_node(win), ("node", False))
        self.assertIn(("toast", "Saved on the control node: timezone. Not saved: SSH port: a whole number is needed, like 22"),
                      self.did)
        self.assertIn(("wrong", "papaya", wrong), self.did)
        self.assertTrue(win.doc.dirty)
        self.assertEqual(win.doc.base["defaults"]["timezone"], "Europe/Berlin")
        again = form.doc_changes(schema(), TARGETS, win.doc.base, win.doc.data)[0]
        self.assertEqual([(b["host"], b["values"]) for b in again], [("papaya", {"admin.ssh_port": "x"})])
        there = on_node(NET, bodies[:1])                    # what the node holds now: the defaults as the app has them
        self.assertEqual(pruned(there)["defaults"], pruned(win.doc.data)["defaults"])
        with self.assertRaises(AssertionError):             # and the port is still refused, until it is changed
            on_node(there, again)

    def test_a_mute_waits_for_a_save_under_way(self):
        """Review of #743: a Mute during the wait for the control node started a second save."""
        leave_out = window_part("leave_out", dict(self.ns, uimod=ui))
        win = self.window(lambda d: None)
        win.doc.dirty, win.saving, win.writing = False, True, lambda: ""
        leave_out(win, "papaya", "clock")
        self.assertEqual(self.did, [("toast", "Saving on the control node…")])
        self.assertIsNone(win.doc.get("papaya", ("quiet",)))


class TestSavedThere(SaveOnNodeBase):
    """Third review of #743: saved on the control node while this copy did not follow is neither a failure nor a save
    whose file can be read: closing goes on, Save and apply waits, Mute counts."""

    def callers(self, saved):
        import types
        self.did.clear()
        win = self.window(lambda d: None)
        win.save = lambda: saved
        win.confirm_apply = lambda host: self.did.append(("apply", host))
        win.update_all = lambda: self.did.append(("update all",))
        return win

    def test_rename_needs_no_apply(self):
        win = self.callers(True)
        win.doc.set("defaults", ("network_label",), "Berg family")
        save_and_apply = window_part("save_and_apply", self.ns)
        save_and_apply(win, None)
        self.assertEqual(self.did, [])
        win.doc.set("defaults", ("timezone",), "Europe/Berlin")
        save_and_apply(win, None)
        self.assertEqual(self.did, [("update all",)])

    def test_save_and_apply_waits_for_this_copy(self):
        save_and_apply = window_part("save_and_apply", self.ns)
        save_and_apply(self.callers(self.ns["SAVED_THERE"]), "papaya")
        self.assertEqual(self.did, [("toast", "Saved on the control node; apply once this copy follows (Sync now)")])
        save_and_apply(self.callers(True), "papaya")
        self.assertEqual(self.did, [("apply", "papaya")])
        save_and_apply(self.callers(False), "papaya")
        self.assertEqual(self.did, [])

    def test_closing_goes_on_when_it_is_safe_there(self):
        import types
        dialogs = []

        class Dialog:
            def __init__(self, **kw):
                self.responses = {}
                dialogs.append(self)

            def connect(self, signal, fn):
                self.responses[signal] = fn

            def __getattr__(self, name):
                return lambda *a, **kw: None
        self.ns["Adw"] = types.SimpleNamespace(AlertDialog=Dialog, ResponseAppearance=types.SimpleNamespace(
            DESTRUCTIVE=1, SUGGESTED=2))
        confirm_discard = window_part("confirm_discard", self.ns)
        for saved, goes_on in ((self.ns["SAVED_THERE"], True), (True, True), (False, False)):
            win = self.callers(saved)
            win.area_dirty, gone = {}, []
            win.doc.dirty = True
            self.assertFalse(confirm_discard(win, lambda: gone.append(1)))
            dialogs[-1].responses["response"](None, "save")
            self.assertEqual(bool(gone), goes_on, saved)

    def test_a_mute_saved_there_counts(self):
        leave_out = window_part("leave_out", dict(self.ns, uimod=ui))
        win = self.window(lambda d: None)
        win.doc.dirty, win.writing = False, lambda: ""
        win.live = {"papaya": {"problems": [{"key": "clock", "level": "warn", "text": "its clock is off"}], "state": "warn"}}
        win.render_current = lambda: None
        win.save_on_node = lambda said: ("node", self.ns["SAVED_THERE"])
        leave_out(win, "papaya", "clock")
        self.assertEqual((win.live["papaya"]["problems"], win.live["papaya"]["state"]), ([], "ok"))


class TestRunCli(unittest.TestCase):
    def test_apply_here_stays_here_when_the_cli_would_forward_it(self):
        settings = {"apply_on_node": False}
        env = gui_part("job_env", ns={"cli_env": lambda: {}, "gui_conf": lambda: settings})["job_env"]
        self.assertEqual(env(["apply", "fleet.yaml", "lime"]), {"KIWI_NO_FORWARD": "1"})
        self.assertEqual(env(["accounts", "fleet.yaml", "connect"]), {})
        settings["apply_on_node"] = True
        self.assertEqual(env(["apply", "fleet.yaml", "lime"]), {})
        self.assertEqual(env(["apply", "fleet.yaml", "lime", "--ssh", "core@lime"]), {"KIWI_NO_FORWARD": "1"})

    def test_the_app_asks_the_cli_when_an_older_helper_refuses(self):
        import subprocess
        args = ["secrets", "status", "fleet.yaml", "--porcelain"]
        helper = mock.Mock(return_value={"rc": 2, "out": "", "err": "the helper answers only commands that read"})
        run = gui_part("AGENT_READS", "agent_reads", "run_cli", ns={
            "subprocess": subprocess, "agent_ask": helper, "cli_env": lambda: {},
            "split_names": lambda text: text, "app_words": lambda text: text})["run_cli"]
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "open", "")) as cli:
            self.assertEqual(run("kiwi-server", args), (0, "open", ""))
            self.assertEqual(cli.call_args.args[0], ["kiwi-server"] + args)
            helper.return_value["err"] = "no such network"
            self.assertEqual(run("kiwi-server", args), (2, "", "no such network"))
            cli.assert_called_once()

    def test_only_reads_go_to_the_helper(self):
        reads = gui_part("AGENT_READS", "agent_reads")["agent_reads"]
        for words in ("secrets status fleet.yaml --porcelain", "sources fleet.yaml list --check"):
            self.assertTrue(reads(words.split()), words)
        for words in ("secrets close status", "sources new list", "sources --name list new folder"):
            self.assertFalse(reads(words.split()), words)

    def test_a_command_stopped_after_its_time_keeps_what_it_said(self):
        """run_cli: TIMED_OUT, with what was said until then, and the time in words that fit it."""
        import subprocess
        import types

        def run(*a, timeout=None, **kw):
            raise subprocess.TimeoutExpired(a[0], timeout, output=b'{"progress": {"done": 1}}\n', stderr=b"working\n")
        ns = gui_part("TIMED_OUT", "run_cli", ns={
            "subprocess": types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired, DEVNULL=-3),
            "agent_reads": lambda args: False, "agent_ask": lambda *a: None, "cli_env": lambda: {},
            "split_names": lambda text, names=(): text, "app_words": lambda text: text})
        for timeout, words in ((90, "90 seconds"), (60, "60 seconds"), (120, "2 minutes"), (600, "10 minutes")):
            rc, out, err = ns["run_cli"]("kiwi-server", ["control", "settings"], timeout=timeout, input="{}")
            self.assertEqual((rc, out), (124, '{"progress": {"done": 1}}\n'))
            self.assertEqual(err, "working\n\nno answer within %s\n" % words)


class TestControlSettings(unittest.TestCase):
    """`kiwi-server control settings NETWORK`: the bodies on stdin to the control node, then this copy follows."""

    def setUp(self):
        own_network(self)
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
        def node(d, bodies, key=None, on_saved=None):
            sent.append(bodies)
            on_saved(1, ["timezone"])
            on_saved(2, ["timezone", "papaya: quiet"])
            return {"saved": ["timezone", "papaya: quiet"], "done": 2, "error": "", "wrong": {}, "host": ""}
        with mock.patch.object(controlsync, "settings_api", node):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
            self.assertEqual(rc, 0, err)
            lines = [json.loads(x) for x in out.splitlines()]
            self.assertEqual(lines[:2], [{"progress": {"done": 1, "saved": ["timezone"]}},                # as they come
                                         {"progress": {"done": 2, "saved": ["timezone", "papaya: quiet"]}}])
            self.assertEqual(lines[-1], {"saved": ["timezone", "papaya: quiet"], "done": 2, "error": "", "wrong": {},
                                         "host": "", "reached": True, "pulled": True})
            rc, out, err = self.run_cli(json.dumps(self.BODIES))
            self.assertEqual(rc, 0, err)
            self.assertIn("saved on the control node: timezone, papaya: quiet", out + err)
        self.assertEqual(sent, [self.BODIES, self.BODIES])
        self.assertEqual(self.pulled, ["fleet.yaml", "fleet.yaml"])

    def test_this_copy_follows_after_three_tries(self):
        """Second review of #743: a pull that fails once is tried again (three times, a short pause between), before
        Kiwi Server is told this copy did not follow."""
        tries, slept = [], []

        def pull(d, n, **kw):
            tries.append(n)
            if len(tries) < self.fails:
                raise KiwiError("the control node at control.x does not answer: reset")
            return 1
        ok = {"saved": ["timezone"], "done": 1, "error": "", "wrong": {}, "host": ""}
        with mock.patch.object(controlsync, "settings_api", lambda d, bodies, key=None, on_saved=None: dict(ok)), \
                mock.patch.object(controlsync, "pull_api", pull), mock.patch.object(controlsync.time, "sleep", slept.append):
            self.fails = 3
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES[:1]}), "--porcelain")
            self.assertEqual((rc, json.loads(out.splitlines()[-1])["pulled"], len(tries)), (0, True, 3))
            tries.clear()
            self.fails = 9
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES[:1]}), "--porcelain")
            self.assertEqual((rc, json.loads(out.splitlines()[-1])["pulled"], len(tries)), (0, False, 3))
            self.assertIn("did not come back here yet", err)
        self.assertEqual(slept, [2.0, 4.0, 2.0, 4.0])

    def test_a_refusal_is_said_with_its_field(self):
        no = {"saved": [], "done": 0, "error": "Not saved: SSH port: a whole number is needed, like 22",
              "wrong": {"admin.ssh_port": "SSH port: a whole number is needed, like 22"}, "host": "papaya"}
        with mock.patch.object(controlsync, "settings_api", lambda d, bodies, key=None, on_saved=None: dict(no)):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["wrong"], no["wrong"])
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}))
            self.assertEqual(rc, 1)
            self.assertIn("papaya: admin.ssh_port: SSH port: a whole number", err)
        self.assertEqual(self.pulled, [])               # nothing changed there: nothing to follow

    def test_a_node_that_cannot_be_asked(self):
        def silent(d, bodies, key=None, on_saved=None):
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
            self.assertEqual(got, {"saved": ["timezone", "papaya: quiet"], "done": 2, "error": "", "wrong": {}, "host": ""})
            self.assertEqual(page.calls, [("POST", "/api/settings", {"host": "", "values": {"timezone": "Europe/Berlin"}, "clear": []}),
                                          ("POST", "/api/settings", {"host": "papaya", "values": {"quiet": ["clock"]}, "clear": []})])
            page = Page([(200, {"saved": ["timezone"]}), (400, {"error": "Not saved: x", "wrong": {"quiet": "why"}})])
            got = controlsync.settings_api(self.tmp, self.BODIES + [{"host": "gate", "values": {"timezone": "UTC"}}])
            self.assertEqual(got, {"saved": ["timezone"], "done": 1, "error": "Not saved: x", "wrong": {"quiet": "why"},
                                   "host": "papaya"})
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

    def test_a_cut_after_the_node_took_part_of_it(self):
        """Review of #743: the connection lost after the node took a body is no "did not answer": part of it is saved
        there, so Kiwi Server must not write its whole file and push it. It is said as an error, with what was saved, and
        this copy follows."""
        class Page:
            def __init__(self):
                self.n = 0

            def call(self, method, where, body=None):
                self.n += 1
                if self.n == 1:
                    return 200, {"saved": ["timezone"]}
                raise util.NamedError("control-node-silent", "the control node at control.x does not answer: reset")
        with mock.patch.object(controlsync, "api_for", lambda d, key=None, timeout=None: (Page(), "key")):
            got = controlsync.settings_api(self.tmp, self.BODIES)
            self.assertEqual((got["saved"], got["done"], got["host"]), (["timezone"], 1, "papaya"))
            self.assertIn("does not answer", got["error"])
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
        said = json.loads(out.splitlines()[-1])
        self.assertEqual((rc, said["reached"], said["done"], said["pulled"]), (1, True, 1, True))
        self.assertEqual(self.pulled, ["fleet.yaml"])
        with mock.patch.object(controlsync, "api_for", lambda d, key=None, timeout=None: (Page(), "key")):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}))
        self.assertEqual(rc, 1)
        self.assertIn("saved on the control node before that: timezone", out + err)

    def test_whatever_breaks_after_the_node_took_a_body_is_still_an_answer(self):
        """Third review of #743: a broken answer from the node (http.client's own errors) or a pull that cannot write here
        (OSError) after the node took a body: the command still says what was saved, as its last line, `reached`."""
        import http.client

        class Page:
            def __init__(self):
                self.n = 0

            def call(self, method, where, body=None):
                self.n += 1
                if self.n == 1:
                    return 200, {"saved": ["timezone"]}
                raise http.client.BadStatusLine("garbage")
        with mock.patch.object(controlsync, "api_for", lambda d, key=None, timeout=None: (Page(), "key")):
            got = controlsync.settings_api(self.tmp, self.BODIES)
        self.assertEqual((got["done"], got["saved"]), (1, ["timezone"]))
        self.assertIn("BadStatusLine", got["error"])

        def node(d, bodies, key=None, on_saved=None):
            on_saved(1, ["timezone"])
            raise ValueError("a broken answer")

        def pull(d, n, **kw):
            raise OSError(28, "No space left on device")
        with mock.patch.object(controlsync, "settings_api", node), mock.patch.object(controlsync, "pull_api", pull):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES}), "--porcelain")
        last = json.loads(out.splitlines()[-1])
        self.assertEqual((rc, last["reached"], last["done"], last["saved"], last["pulled"]), (1, True, 1, ["timezone"], False))
        self.assertIn("ValueError: a broken answer", last["error"])
        self.assertIn("No space left on device", err)
        ok = {"saved": ["timezone"], "done": 1, "error": "", "wrong": {}, "host": ""}
        with mock.patch.object(controlsync, "settings_api", lambda d, bodies, key=None, on_saved=None: dict(ok)), \
                mock.patch.object(controlsync, "pull_api", pull), mock.patch.object(controlsync.time, "sleep", lambda s: None):
            rc, out, err = self.run_cli(json.dumps({"changes": self.BODIES[:1]}), "--porcelain")
        self.assertEqual((rc, json.loads(out.splitlines()[-1])["pulled"]), (0, False))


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
