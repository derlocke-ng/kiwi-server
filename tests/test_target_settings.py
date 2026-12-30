"""The settings supplied by the operating system folders, including inherited settings."""
import io
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

from kiwi_test import checkout as setUpModule  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import cli, config, targets  # noqa: E402


class TargetSettings(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "fleet.yaml")

    def host(self, **settings):
        return config.Fleet(self.path, {"defaults": {"admin": {"password": "x"}}, "hosts": {"fig": settings}}).hosts["fig"]

    def test_blocks_and_list_merging_come_from_the_folders(self):
        self.assertEqual(config.DEFAULTS["target"], targets.DEFAULT)
        self.assertEqual([k for k in config.DEFAULTS if k in {s.BLOCK for s in targets.every()}],
                         ["coreos", "ucore", "ram", "debian", "armbian", "ubuntu"])
        for s in targets.every():
            self.assertEqual(config.DEFAULTS[s.BLOCK], s.DEFAULTS)
            self.assertEqual({k for b, k in config.EXTEND_LISTS if b == s.BLOCK}, set(s.EXTEND))
            for key in s.EXTEND:
                base = {s.BLOCK: {key: ["one"]}}
                over = {s.BLOCK: {key: ["two", "one"]}}
                self.assertEqual(config.deep_merge(base, over)[s.BLOCK][key], ["one", "two"])
                self.host().cfg[s.BLOCK][key].append("x")
                self.assertEqual(self.host().cfg[s.BLOCK][key], [])
                self.assertEqual(s.DEFAULTS[key], [])

    def test_validation_keeps_the_order_and_scope_of_inherited_problems(self):
        bad = dict(debian={"arch": "x", "partitioning": "x"}, coreos={"units": "x"},
                   armbian={"variant": "x"}, ucore={"image": "x"})
        for name in ("debian", "ucore", "armbian", "coreos"):
            host = self.host(target=name, **bad)
            expected = (["armbian.board", "armbian.variant"] if name == "armbian" else [])
            expected += ["debian.partitioning", "debian.arch"]
            if name == "ucore":
                expected.append("ucore.image")
            expected.append("coreos.units")
            self.assertEqual([line.split()[1] for line in host.validate(None)], expected)

    def test_validation_uses_the_folder_even_for_an_unused_block(self):
        host = self.host(target="debian")
        with mock.patch.object(targets.get("coreos"), "validate_image", return_value=["image error"]) as check:
            self.assertEqual(host.validate(None), ["fig: image error"])
            check.assert_called_once_with(host)

    def test_show_masks_each_systems_password_even_in_an_unused_block(self):
        host = self.host(target="debian", ucore={"passphrase": "hide-this-password"},
                         ubuntu={"passphrase": "hide-this-password"})
        modules = types.SimpleNamespace(modules={})
        with mock.patch.object(targets.get("ucore"), "PASSPHRASE", True), \
                mock.patch.object(cli, "load", return_value=(host.fleet, {}, modules)), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.cmd_show(types.SimpleNamespace(host="fig", porcelain=True))
        self.assertNotIn("hide-this-password", out.getvalue())
        self.assertIn('"passphrase": "********"', out.getvalue())

    def test_editors_use_the_folders_fields_and_defaults(self):
        from kiwiserver import form, ui
        self.assertEqual(form.ADVANCED_SECTIONS, ("admin", "ucore", "ram", "debian", "ubuntu", "coreos", "post_script"))
        self.assertIs(ui.ADVANCED_SECTIONS, form.ADVANCED_SECTIONS)
        self.assertIs(ui.SECTION_LABELS, form.SECTION_LABELS)
        self.assertEqual(form.SECTION_TARGETS["CoreOS (advanced)"], ("coreos", "ucore", "coreos-ram"))
        self.assertEqual([title for title, _ in form.BASE_GROUPS][-7:],
                         ["uCore", "RAM", "Debian", "Armbian", "Ubuntu Server 26.04 LTS", "CoreOS (advanced)", "After the role"])
        for s in targets.every():
            self.assertEqual(dict(form.BASE_GROUPS)[s.SECTION], s.fields())
            self.assertIn(s.NAME, form.SECTION_TARGETS[s.SECTION])
            for field in s.fields():
                block, key = field["path"]
                self.assertEqual(block, s.BLOCK)
                with mock.patch.dict(s.DEFAULTS, {key: "changed"}):
                    self.assertEqual(next(f for f in s.fields() if f["path"] == field["path"])["default"], "changed")

    def test_creation_choices_keep_their_own_labels_and_order(self):
        from kiwiserver import addflow, setup
        self.assertEqual(targets.add_names(), ["ucore", "coreos", "debian", "armbian", "ubuntu"])
        self.assertEqual(addflow.OS_CHOICES, (("ucore", "uCore"), ("debian", "Debian 13"),
                                              ("ubuntu", "Ubuntu Server 26.04 LTS (untried on real hardware)")))
        self.assertEqual([s.NAME for s in targets.choices()], [x for x, _ in addflow.OS_CHOICES])
        self.assertIn("{ucore,coreos,debian,armbian,ubuntu}", self.add_help())
        found = dict(subnet="", gateway="", timezone="UTC", keyboard="us", locale="en_US.UTF-8", ssh_key="", addresses=[])
        with mock.patch.object(setup, "apps_catalogue", return_value=([], {})):
            steps = setup.questions(found)
        nodes = next(q for step in steps for q in step["questions"] if q["id"] == "nodes")
        field = next(f for f in nodes["fields"] if f["id"] == "target")
        self.assertEqual(field["default"], "ucore")
        self.assertEqual(field["options"], [{"value": "ucore", "label": "uCore (updates itself, rolls back)"},
                                            {"value": "debian", "label": "Debian 13"},
                                            {"value": "ubuntu", "label": "Ubuntu Server 26.04 LTS (untried on real hardware)", "untested": True}])
        with mock.patch.object(targets.get("coreos"), "ADD", ()):
            self.assertIn("{ucore,debian,armbian,ubuntu}", self.add_help())
            with self.assertRaisesRegex(config.KiwiError, "ucore, debian, armbian or ubuntu"):
                setup.add_home_machine(self.path, "cloud", target="coreos")

    def add_help(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out, self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["add", "--help"])
        return out.getvalue()

    def test_home_settings_are_supplied_by_the_selected_system(self):
        from kiwiserver import setup, util
        util.write_text(self.path, "hosts:\n  gate:\n    role: master\n")
        for system in targets.default_first():
            if system.NAME not in targets.add_names():
                continue
            with mock.patch.object(system, "setup_fields", return_value=(["    custom: true"], False)) as fields, \
                    mock.patch.object(setup, "add_host") as add:
                setup.add_home_machine(self.path, "cloud", name="lime", target=system.NAME, board="odroidn2", builder="gate")
                fields.assert_called_once()
                self.assertEqual(add.call_args.kwargs["more"], ["    custom: true"])

    def test_add_asks_the_system_for_its_special_questions(self):
        from kiwiserver import addflow
        for way, form in (("board", "board"), ("takeover", "debian"), ("starter", "stick")):
            system = targets.for_add(way)
            with mock.patch.object(system, "add_fields", return_value=[{"name": "new"}]):
                self.assertEqual(addflow.fields(form), [{"name": "new"}])

    def test_role_defaults_and_compatibility_belong_to_the_server_targets(self):
        from kiwimodules.profiles import Profile
        from kiwiserver import roles, util
        root = os.path.dirname(self.path)
        path = os.path.join(root, "example")
        os.mkdir(path)
        util.write_text(os.path.join(path, "apply.sh"), "")
        meta = os.path.join(path, "role.yaml")
        settings = "settings: [{key: extra, type: list, targets: [debian, coreos]}]\n"
        util.write_text(meta, settings)
        self.assertEqual(Profile(path, root).targets, ["coreos", "ucore", "debian"])
        bare = roles.Role(path, root)
        self.assertEqual(bare.targets, ["coreos", "ucore", "debian", "armbian", "coreos-ram", "ubuntu"])
        self.assertEqual(bare.settings[0].targets, ["debian", "armbian", "coreos", "ubuntu"])
        with mock.patch.object(targets.get("armbian"), "extend_role") as extend:
            role = roles.Role(path, root)
            extend.assert_called_once_with(role)
            self.assertNotIn("armbian", role.targets)
        with mock.patch.object(targets, "every", return_value=[targets.get("ucore")]):
            self.assertEqual(roles.Role(path, root).targets, ["ucore"])
        for kind, expected in (("node", ["debian", "armbian", "coreos", "ubuntu"]), ("master", ["debian", "armbian", "coreos", "coreos-ram", "ubuntu"])):
            util.write_text(meta, settings + "targets: [debian, coreos]\nmodules: [dns]\nnode_type: %s\n" % kind)
            self.assertEqual(roles.Role(path, root).targets, expected)

    def test_creation_calls_have_no_private_system_defaults(self):
        import ast
        # The public "debian" form and route keep their keys. Check only arguments which choose a system.
        for path in ("gui/kiwi-server-gui", "lib/kiwiserver/web.py", "lib/kiwiserver/control.py", "lib/kiwiserver/cli.py"):
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
                name = getattr(call.func, "attr", getattr(call.func, "id", ""))
                index = {"add_home_machine": 4, "add_machine": 3, "add_bare": 1, "Form": 0}.get(name)
                if name in ("set", "value_of") and len(call.args) > 1 and ast.unparse(call.args[1]) in ("('target',)", "'target'"):
                    index = 2
                values = [kw.value for kw in call.keywords if kw.arg == "target"]
                if index is not None and len(call.args) > index:
                    values.append(call.args[index])
                for value in values:
                    for part in ast.walk(value):
                        if isinstance(part, ast.Constant):
                            self.assertNotIn(part.value, config.TARGETS, "%s:%s" % (path, call.lineno))

    def test_control_refuses_only_choices_off_the_bare_menu(self):
        from kiwiserver import addflow, control
        with mock.patch.object(addflow, "OS_CHOICES", (("one", "One"), ("two", "Two"))):
            with self.assertRaisesRegex(config.KiwiError, "the operating system is one or two"):
                control.Control.add_bare(types.SimpleNamespace(locked=lambda: False), "fig", "other")

    def test_compliance_words_in_both_languages_come_from_the_folders(self):
        from kiwiserver import compliance
        for lang in compliance.LANGS:
            words = compliance._env(lang).get_template("words.j2").module
            self.assertEqual(list(words.SYSTEM), ["ucore", "coreos", "debian", "armbian", "coreos-ram", "ubuntu"])
            for s in targets.every():
                self.assertEqual((words.SYSTEM[s.NAME], words.UPDATES[s.NAME]), s.COMPLIANCE[lang])
            with mock.patch.dict(targets.get("ucore").COMPLIANCE, {lang: ("name", "updates")}):
                words = compliance._env(lang).get_template("words.j2").module
                self.assertEqual((words.SYSTEM["ucore"], words.UPDATES["ucore"]), ("name", "updates"))

    def test_install_refusal_names_just_the_systems_that_install(self):
        host = self.host(target="armbian", armbian={"board": "odroidm1"}, install={"over_vpn": True})
        with mock.patch.object(targets.get("ucore"), "INSTALLS", False):
            self.assertIn("fig: install.over_vpn is for Debian and CoreOS machines", host.validate(None))

    def test_builder_selection_belongs_to_the_board(self):
        from kiwiserver import addflow
        self.assertIs(addflow.builders, targets.get("armbian").builders)
        self.assertEqual(addflow.BOARDS, targets.get("armbian").BOARDS)

    def test_the_app_keeps_its_own_fallback_for_local_media(self):
        from test_sites_reported import gui_method
        media = gui_method("media_file")
        media.__globals__.update(os=os, systems=targets)
        doc = types.SimpleNamespace(get=lambda *args: None, dir=os.path.dirname(self.path))
        with mock.patch.object(targets, "get", wraps=targets.get) as get:
            media(types.SimpleNamespace(doc=doc), "fig")
            get.assert_called_once_with("coreos")
        with mock.patch.object(targets, "LOCAL_MEDIA_DEFAULT", "armbian"), mock.patch.object(os.path, "isfile", return_value=True):
            self.assertTrue(media(types.SimpleNamespace(doc=doc), "fig").endswith("fig.img"))

    def test_first_node_with_no_ring_asks_its_system_about_boot_ssh(self):
        from kiwiserver import setup
        from test_kiwiserver import TestSetup
        answers = dict(TestSetup.ANSWERS, nodes=[{"name": "lime", "address": "192.168.2.30/16"}])
        with mock.patch.object(targets.get("ucore"), "first_on_site") as first:
            setup.make(answers, os.path.dirname(self.path))
            first.assert_called_once()
            self.assertEqual(first.call_args.args[0]["target"], "ucore")
