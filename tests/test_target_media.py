"""Media dispatch and the boundaries between a machine's files and its install media."""
import os
import sys
import tempfile
import unittest
from unittest import mock

from kiwi_test import checkout as setUpModule  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import cli, config, targets, util  # noqa: E402


class TargetMedia(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.fleet = config.Fleet(os.path.join(self.folder, "fleet.yaml"), {
            "defaults": {"role": "bare", "disk": "auto", "admin": {"password": "x"}},
            "hosts": {s.NAME: {"target": s.NAME} for s in targets.every()}})
        self.renderer = cli.Renderer(self.fleet, {}, self.folder, mock.Mock(), {"modules": {}})
        self.enterContext(mock.patch.object(self.renderer, "script", return_value=("KS_STACK=0", None)))
        self.enterContext(mock.patch.object(cli.agentmod, "install_text", return_value=None))

    def test_build_uses_the_folders_render_and_build(self):
        for name, h in self.fleet.hosts.items():
            media = targets.get(name).media
            with self.subTest(target=name), mock.patch.object(media, "render", return_value={}) as render, \
                    mock.patch.object(media, "build", side_effect=util.KiwiError("at build")) as build, \
                    mock.patch.object(media, "convert", return_value=[], create=True):
                with self.assertRaisesRegex(util.KiwiError, "at build"):
                    self.renderer.build(h, self.folder)
                render.assert_called_once()
                build.assert_called_once()

    def test_output_name_status_and_readme_come_from_the_folder(self):
        h = self.fleet.hosts["debian"]
        media = targets.get(h.target).media
        with mock.patch.object(media, "suffix", return_value=".test"), mock.patch.object(media, "CONFIG", "script"), \
                mock.patch.object(media, "instructions", return_value=["Test instructions.", ""]):
            o = cli.Outputs(self.folder, h)
            util.write_text(o.script, "script")
            self.assertTrue(o.iso.endswith("/debian.test"))
            self.assertTrue(o.status()["config"])
            self.assertTrue(cli.host_readme(h, o).endswith("Test instructions.\n"))

    def test_board_render_removes_previous_installer_inputs_only(self):
        h = self.fleet.hosts["armbian"]
        o = cli.Outputs(self.folder, h)
        old = [o.ign, o.bu, o.preseed, os.path.join(o.files, "late.sh")]
        for path in old + [o.iso]:
            util.write_text(path, "old")
        self.assertTrue(o.status()["ignition"])  # Before a render an old .ign counts, even on a board.
        _, made = self.renderer.render(h)
        self.assertEqual(made, [o.script])
        self.assertFalse(any(os.path.exists(p) for p in old + [o.files]))
        self.assertEqual(util.read_text(o.iso), "old")

    def test_iso_compatibility_names_lead_to_the_folders(self):
        from kiwiserver import iso
        from kiwiserver.targets.coreos import iso as coreos
        from kiwiserver.targets.debian import iso as debian
        for module, names in [(coreos, ("coreos_iso", "customize_args", "live_butane", "fcos_base_iso", "guard_script")),
                              (debian, ("debian_iso", "debian_sums", "debian_base_iso", "auto_grub_cfg", "auto_txt_cfg"))]:
            for name in names:
                self.assertIs(getattr(iso, name), getattr(module, name))
        self.assertEqual(iso.MEDIA_ENDS, (".iso", ".iso.thin", ".img", ".img.xz"))
        self.assertEqual(set(iso.MEDIA_ENDS), {end for s in targets.every() for end in s.media.ENDS})

    def test_generic_stick_uses_the_starter_folder(self):
        from kiwiserver import starter
        from kiwiserver.targets.coreos import starter as implementation
        self.assertIs(starter, implementation)
        self.assertIs(cli.startermod.build_iso, implementation.build_iso)
        self.assertEqual(starter.__package__, targets.for_add("starter").__name__)

    def test_only_the_systems_with_a_pxe_installer_offer_netboot(self):
        from kiwiserver import netboot
        self.assertEqual(netboot.KINDS, ("coreos", "ucore", "debian"))
        for system in targets.every():
            h = self.fleet.hosts[system.NAME]
            self.assertEqual(hasattr(system.media, "netboot"), system.NETBOOT)
            if system.NETBOOT:
                with mock.patch.object(system.media, "netboot", return_value="installer"):
                    self.assertEqual(netboot.piece(None, h, None, [], self.folder, "", "", b""), "installer")
            else:
                with self.assertRaisesRegex(util.KiwiError, "is not one"):
                    netboot.piece(None, h, None, [], self.folder, "", "", b"")

    def test_pxe_rejects_an_earlier_ignition_and_never_powers_off_debian(self):
        from kiwiserver import netboot
        h = self.fleet.hosts["ucore"]
        o = cli.Outputs(self.folder, h)
        util.write_text(o.ign, "earlier")
        with self.assertRaisesRegex(util.KiwiError, "no Ignition config: butane"):
            netboot.piece(None, h, o, [o.bu], self.folder, "", "", b"")
        h = self.fleet.hosts["debian"]
        o = cli.Outputs(self.folder, h)
        with mock.patch.object(cli.debian_t, "preseed", return_value="answers") as preseed, \
                mock.patch.object(netboot, "debian_piece") as build:
            netboot.piece(None, h, o, [], self.folder, "mac", "https", b"ca")
            preseed.assert_called_once_with(h, cli.VERSION, poweroff=False)
            build.assert_called_once_with(None, h, "answers", o.files, self.folder, "mac", "https", b"ca")

    def test_record_and_question_use_the_image_targets_disks(self):
        from kiwiserver import install
        h = self.fleet.hosts["ucore"]
        disks = dict(scratch="", erase=["/dev/vdb"], mirror=["/dev/vdc"])
        with mock.patch.object(targets.get(h.target).media, "disks", return_value=disks):
            image = dict(install.disks(h), id="new")
            self.assertTrue(install.matches(h, image))
        self.assertFalse(install.matches(h, image))
        plan = dict(name=h.name, build=False, target="coreos-ram", image=image, provider="netcup",
                    ref="7", sid=7, address="", before={"server": None})
        self.assertIn("Disk auto. Everything on that server is erased. Setting up LUKS erases /dev/vdb. "
                      "Mirroring the system disk erases /dev/vdc.", install.question(plan))
        plan["image"] = dict(install.disks(self.fleet.hosts["coreos-ram"]), id="live", scratch="/dev/sdb")
        with mock.patch.object(targets.get("coreos-ram").media, "boot_words", return_value="Scratch warning.") as words:
            self.assertIn("Scratch warning.", install.question(plan))
            words.assert_called_once_with("/dev/sdb")

    def test_ignition_disk_record_names_only_the_affected_devices(self):
        from kiwiserver import install
        for name, h in self.fleet.hosts.items():
            h.cfg["coreos"].update(luks=[{"device": "/dev/sdb", "wipe_volume": True, "key_file": "secret"},
                                        {"device": "/dev/sdc"}], boot_device={"mirror": {"devices": ["/dev/sdd"]}})
            h.cfg["ram"] = {"scratch_disk": " /dev/vdb "}
            rec = install.disks(h)
            self.assertNotIn("secret", str(rec))
            self.assertEqual(rec["scratch"], "/dev/vdb" if name == "coreos-ram" else "")
            self.assertEqual((rec["erase"], rec["mirror"]),
                             (["/dev/sdb"], ["/dev/sdd"]) if name in ("coreos", "ucore") else ([], []))

    def test_adoption_selects_only_the_matching_payload(self):
        from kiwiserver import adopt
        for system in targets.every():
            h = self.fleet.hosts[system.NAME]
            self.assertEqual(hasattr(system, "adopt_files"), bool(system.ADOPT))
            if system.ADOPT == "ssh":
                with mock.patch.object(system, "adopt_files", return_value={"adopt.sh": ("script", 0o700)}) as files:
                    self.assertIn("adopt.sh", adopt.bundle_files(h, lock_root=True))
                    files.assert_called_once_with(h, lock_root=True)
            else:
                runner = mock.Mock()
                with self.assertRaisesRegex(util.KiwiError, "adopt is for target"):
                    adopt.run(h, "root@host", runner=runner)
                runner.assert_not_called()
            if system.ADOPT == "starter":
                with mock.patch.object(system, "adopt_files", return_value={"payload": ()}) as files:
                    self.assertEqual(adopt.coreos_files(h, "role", True), {"payload": ()})
                    files.assert_called_once_with(h, "role", root_encrypted=True)
            else:
                with self.assertRaisesRegex(util.KiwiError, "adopted as target: coreos"):
                    adopt.coreos_files(h, "role", True)

    def test_command_and_overview_follow_the_same_media_actions(self):
        from kiwiserver import ui
        h = self.fleet.hosts["armbian"]
        h.role = "node"
        o = cli.Outputs(self.folder, h)
        actions = targets.get(h.target).actions
        with mock.patch.object(actions, "BUILD_HINT", "Make a test image."), \
                mock.patch.object(actions, "FIRST", {"build": "A test image is needed."}), \
                mock.patch.object(util, "from_an_app", return_value=True):
            self.assertEqual(cli.next_step(self.fleet, {}, h, [], o), ("build", "Make a test image."))
            row = ui.first_step(dict(target=h.target, phase="build", name=h.name))["rows"][0]
            self.assertEqual(row["sub"], "A test image is needed.")
            self.assertEqual(row["buttons"][0]["label"], "Disk image")

    def test_media_place_and_board_instructions_belong_to_the_folder(self):
        from kiwiserver import addflow, ui
        board = targets.get("armbian").actions
        self.assertIs(addflow.board_steps, board.board_steps)
        self.assertIs(addflow.board_build, board.board_build)
        for system in targets.every():
            with mock.patch.object(system.actions, "parts", return_value=[{"kind": "test"}]):
                self.assertEqual(ui.media_place("fig", {}, target=system.NAME)["parts"][0], {"kind": "test"})

    def test_list_media_details_keep_the_board_and_scratch_disk_separate(self):
        for name, h in self.fleet.hosts.items():
            h.cfg["armbian"].update(builder="pear", encrypt=True, kernel_build=True)
            h.cfg["ram"] = {"scratch_disk": "/dev/sdb"}
            details = targets.get(name).media.describe(h)
            if name == "armbian":
                self.assertEqual(details, dict(disk=None, builder="pear", kernel_build=True, on_done="", scratch_disk=""))
            else:
                self.assertEqual(details, dict(disk="auto", builder="", kernel_build=False, on_done="poweroff",
                                               scratch_disk="/dev/sdb" if name == "coreos-ram" else ""))

    def test_build_result_describes_the_actual_download(self):
        for suffix, mime in ((".img", "application/octet-stream"), (".img.xz", "application/x-xz"),
                             (".iso", "application/x-iso9660-image")):
            actions = targets.actions_for_file("new" + suffix)
            self.assertEqual(actions.FETCH, "Fetch install media" if suffix == ".iso" else "Download")
            self.assertEqual("Image ready" in actions.BUILT, suffix != ".iso")
            self.assertEqual({s.media.TYPES[suffix[1:]] for s in targets.every() if suffix in s.media.ENDS}, {mime})

    def test_desktop_uses_the_folder_for_the_local_filename_and_the_board_guide(self):
        from test_sites_reported import gui_method
        from kiwiserver import addflow
        media_file, guide, image = (gui_method(name) for name in ("media_file", "guide_step", "board_image"))
        for method in (media_file, guide, image):
            method.__globals__.update(os=os, systems=targets, addflow=addflow)
        board = targets.get("armbian")
        path = os.path.join(self.folder, "output", "fig", "fig.img.xz")
        util.write_text(path, "compressed image")
        win = mock.Mock(status={"fig": dict(target="armbian", iso=path, status={"iso": True}, builder="pear")})
        win.doc.dir = self.folder
        win.doc.get.return_value = "armbian"
        self.assertIsNone(media_file(win, "fig"))   # The local lookup has always looked for raw .img only.
        with mock.patch.object(board.media, "LOCAL_SUFFIX", ".img.xz"):
            self.assertEqual(media_file(win, "fig"), path)
        win.phase_of.return_value = "build"
        with mock.patch.object(board.actions, "BUILD", "Test build"):
            words, label, act = guide(win, "fig")
            self.assertEqual(label, "Test build")
            self.assertIn("built on pear", words)
            act()
            win.confirm_build.assert_called_once_with("fig")
        win.phase_of.return_value = "install"
        win.board_image.return_value = image(win, "fig")
        with mock.patch.object(board.actions, "board_steps", return_value=["Write the test image."]):
            words, label, act = guide(win, "fig")
            self.assertTrue(words.endswith("Write the test image."))
            self.assertEqual(label, "Set up")
            act()
            win.confirm_apply.assert_called_once_with("fig")

    def test_build_dialog_keeps_the_disk_warning_and_only_builds_after_confirmation(self):
        from test_sites_reported import gui_method
        from kiwiserver import addflow
        confirm = gui_method("confirm_build")
        adw = mock.Mock()
        confirm.__globals__.update(Adw=adw, systems=targets, addflow=addflow)
        win = mock.Mock(status={"fig": {"target": "debian"}, "pear": {"target": "armbian", "builder": "fig"}})
        win.doc.get.return_value = "/dev/sda"
        for name, appearance, warning in [("fig", adw.ResponseAppearance.DESTRUCTIVE, "fig  →  /dev/sda"),
                                          ("pear", adw.ResponseAppearance.SUGGESTED, "built on fig")]:
            actions = targets.get(win.status[name]["target"]).actions
            with mock.patch.object(actions, "confirmation", wraps=actions.confirmation) as ask:
                confirm(win, name)
                ask.assert_called_once()
            dialog = adw.AlertDialog.return_value
            dialog.set_response_appearance.assert_called_with("build", appearance)
            self.assertIn(warning, adw.AlertDialog.call_args.kwargs["body"])
            response = dialog.connect.call_args.args[1]
            response(dialog, "cancel")
            win.spawn.assert_not_called()
            response(dialog, "build")
            self.assertEqual(win.spawn.call_args.args[0], ["build", win.doc.path, name])
            win.spawn.reset_mock()

    def test_installer_rejects_missing_disk_before_replacing_existing_media(self):
        for name in ("debian", "coreos", "ucore", "ubuntu"):
            h = self.fleet.hosts[name]
            h.cfg["disk"] = None
            o = cli.Outputs(self.folder, h)
            util.write_text(o.iso, "previous image")
            util.write_text(o.ign, "current ignition")
            with self.subTest(target=name), self.assertRaisesRegex(util.KiwiError, "disk: is required"):
                targets.get(name).media.build(None, h, o, self.folder, [o.ign])
            self.assertEqual(util.read_text(o.iso), "previous image")

    def test_only_debians_installer_uses_the_sites_package_proxy(self):
        role = mock.Mock(node_type="node", stack=False)
        cache = (None, "pear", [], True, "home", "192.168.10.1")
        self.renderer._caches = [cache]
        media = targets.get("debian").media
        with mock.patch.object(self.renderer, "scan"), mock.patch.object(cli, "site_of", return_value="home"), \
                mock.patch.object(media, "install_cache", wraps=media.install_cache) as choose:
            for name, h in self.fleet.hosts.items():
                self.renderer.use_cache(h, role)
                self.assertEqual(h.install_cache, "http://192.168.10.1:3142" if name == "debian" else None)
            choose.assert_called_once_with([cache])

    def test_card_keeps_the_build_checksum_for_every_image_suffix(self):
        board = self.fleet.hosts["armbian"]
        self.fleet.data = {}
        media = targets.get(board.target).media
        path = os.path.join(self.folder, "output", board.name, board.name + ".test")
        util.write_text(path, "built image")
        args = cli.build_parser().parse_args(["card", self.fleet.path, board.name, "/dev/test", "--file", path])
        with mock.patch.object(cli, "load", return_value=(self.fleet, None, None)), \
                mock.patch.object(media, "ENDS", media.ENDS + (".test",)), \
                mock.patch.object(cli.cardmod, "build_sum", side_effect=util.KiwiError("needs its build sum")), \
                mock.patch.object(cli.cardmod, "check_image", side_effect=AssertionError("skipped the build sum")), \
                self.assertRaisesRegex(util.KiwiError, "needs its build sum"):
            cli.cmd_card(args)

    def test_only_the_live_image_rejects_the_role_on_its_media(self):
        h = self.fleet.hosts["coreos-ram"]
        args = mock.Mock(offline=True, bare=False, hosts=[h.name])
        with mock.patch.object(cli, "load", return_value=(self.fleet, {}, {})), \
                mock.patch.object(targets.get(h.target).media, "check_offline", side_effect=util.KiwiError("Test refusal.")), \
                self.assertRaisesRegex(util.KiwiError, "Test refusal"):
            cli._render_or_build(args, True)

    def test_only_a_fresh_card_needs_the_root_login_before_setup(self):
        from kiwiserver import remote
        h = self.fleet.hosts["armbian"]
        address = "192.0.2.3"
        for system in targets.every():
            self.assertEqual(hasattr(system.media, "adopt_login"), system.NAME == "armbian")
        login = targets.get(h.target).media.adopt_login
        for known, admin, expected in [(True, False, ""), (False, True, ""), (False, False, "root@" + address)]:
            with mock.patch.object(remote, "shows_key_from", return_value=known) as host_key, \
                    mock.patch.object(remote, "run_ok", return_value=admin) as connect:
                self.assertEqual(login(h, address, "core@" + address, True), "root@" + address)
                host_key.assert_not_called()
                self.assertEqual(login(h, address, "core@" + address, False), expected)
                self.assertEqual(connect.called, not known)

    def test_build_tool_selection_and_starter_command_use_the_folders(self):
        from kiwiserver import starter
        self.assertEqual(cli.MEDIA_TOOLS, ("butane", "coreos-installer", "xorriso"))
        self.assertEqual(set(cli.MEDIA_TOOLS), {t for s in targets.every() for t in s.media.TOOLS})
        args = cli.build_parser().parse_args(["build", "--starter", "--stream", "testing"])
        with mock.patch.object(starter, "build") as build:
            cli.cmd_build(args)
            build.assert_called_once()
            self.assertIs(build.call_args.args[0], args)

    def test_build_warning_prioritizes_erasure_in_a_mixed_fleet(self):
        live, board, disk = (self.fleet.hosts[n] for n in ("coreos-ram", "armbian", "debian"))
        self.assertIn("boot from it every time", targets.build_done([live]))
        self.assertIn("SD card or eMMC", targets.build_done([live, board]))
        self.assertIn("wipes its machine's disk", targets.build_done([board, disk, live]))
        self.assertEqual(targets.build_done(), targets.build_done([disk]))  # fetched on another controller

    def test_the_command_takes_the_whole_writing_instruction_from_the_folder(self):
        h = self.fleet.hosts["armbian"]
        h.role = "node"
        o = cli.Outputs(self.folder, h)
        with mock.patch.object(targets.get(h.target).actions, "BUILD_COMMAND", "Test %s on %s."), \
                mock.patch.object(util, "from_an_app", return_value=False):
            self.assertEqual(cli.next_step(self.fleet, {}, h, [], o),
                             ("build", "Test %s on armbian." % cli.typed_path(self.fleet.path)))
