"""Install media in the network's output folder."""
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from kiwiserver import cli, clientiso, config, install, mediaexpiry as expiry, thin, util


DAY = 86400
NOW = 1798761600  # 1 Jan 2027
BARE = "this ISO carries no role and none of its secrets\n"
RAM = "This ISO carries no role. It has the SSH host key and the administrator password hash.\n"


class Wordings(unittest.TestCase):
    def test_every_wording_ever_written_counts(self):
        """An ISO of 13 Dec 2026 stayed on a control node for ever: its marker had a wording that the clean-up did not know."""
        for text in (BARE, RAM, "this ISO carries no role and none of its secrets, only the machine's SSH host key\n",
                     "This ISO carries no role. It has the SSH host key and its own console password hash.\n"):
            with tempfile.TemporaryDirectory() as tmp:
                host = Path(tmp) / "plum"
                host.mkdir()
                (host / "plum.iso").write_bytes(b"x" * 4096)
                (host / "plum.iso.bare").write_text(text)
                expiry.sweep(tmp, 7, NOW)
                self.assertTrue((host / ("plum.iso" + expiry.END)).is_file(), text)
                expiry.sweep(tmp, 7, NOW + 7 * DAY - 60)
                self.assertTrue((host / "plum.iso").is_file(), text)
                for more in (1, 3602, 7300):        # (after a gap two looks, an hour apart)
                    expiry.sweep(tmp, 7, NOW + 7 * DAY + more)
                self.assertFalse((host / "plum.iso").exists(), text)

    def test_a_new_wording_is_known_here_too(self):
        lib = Path(__file__).resolve().parents[1] / "lib" / "kiwiserver"
        said = {m for f in lib.rglob("*.py") if f.name != "mediaexpiry.py"
                for m in re.findall(r'"((?:this|This) ISO carries no role[^"]*)\\n"', f.read_text(encoding="utf-8"))}
        self.assertTrue(said)
        self.assertFalse({m + "\n" for m in said} - set(expiry._BARE))


class Media(unittest.TestCase):
    def setUp(self):
        from kiwi_test import own_network
        own_network(self)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "output"
        self.host = self.root / "plum"
        self.host.mkdir(parents=True)
        self.iso = self.host / "plum.iso"
        self.path = self.base / "fleet.yaml"
        self.path.write_text("hosts: {plum: {target: coreos}}\n")
        self.removed = []
        self.fleet = config.Fleet.load(str(self.path))
        self.enterContext(mock.patch("time.time", return_value=NOW))

    def make(self, path=None, files=()):
        path = path or self.iso
        path.write_text("keys")
        expiry.record(str(self.root), "plum", str(path), files, made=NOW)
        return path

    def sweep(self, days=None, **kw):
        # Without a specific time, give expiry both looks at the end of the week.
        if days is None:
            self.sweep(7, **kw)
            days = 7 + 1 / 24
        expiry.sweep(str(self.root), now=NOW + days * DAY, removed=self.removed.append, **kw)

    def test_build_records_only_its_own_outputs(self):
        h = self.fleet.hosts["plum"]
        renderer = cli.Renderer(self.fleet, {}, str(self.root), None, mock.Mock())
        out = cli.Outputs(str(self.root), h)
        (self.host / "plum.preseed.cfg").write_text("mine")
        (self.host / "plum.ign").write_text("mine too")
        (self.host / "plum.bu").write_text("private")
        Path(out.script).write_text("KS_STACK=0")

        def build(*args):
            self.iso.write_text("image")
            Path(out.iso + ".id").write_text("0123456789abcdef\n")

        with mock.patch.object(renderer, "render", return_value=(out, [out.script, out.bu])), \
                mock.patch.object(cli.systems.get(h.target).media, "build", build), mock.patch("time.time", return_value=NOW):
            renderer.build(h, "cache")
        self.assertEqual(expiry.created(str(self.iso)), NOW)
        self.sweep()
        self.assertEqual(sorted(p.name for p in self.host.iterdir()), ["plum.ign", "plum.preseed.cfg", "plum.role.sh"])
        self.assertEqual(self.removed, ["plum"])

    def test_board_build_holds_its_lock_and_drops_its_checksum(self):
        h = config.Fleet(str(self.path), {"hosts": {"plum": {"target": "armbian"}}}).hosts["plum"]
        renderer = cli.Renderer(h.fleet, {}, str(self.root), None, mock.Mock())
        out = cli.Outputs(str(self.root), h)
        self.make(Path(out.iso))
        Path(out.script).write_text("KS_STACK=0")

        def render(host):
            self.sweep()
            self.assertTrue(Path(out.iso).is_file())
            return out, [out.script]

        def build(*args):
            Path(out.iso).write_text("image")
            Path(out.iso + ".sha256").write_text("build sum")

        with mock.patch.object(renderer, "render", render), mock.patch.object(cli.systems.get(h.target).media, "build", build):
            renderer.build(h, "cache")
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [Path(out.script)])

    def test_formats_and_neighbours(self):
        items = [self.host / ("plum" + s) for s in (".iso.thin", ".img", ".img.xz", ".tar")]
        items.append(self.root / "plum-bluefin.iso")
        for p in items:
            self.make(p)
        safe = [self.root / "starter.iso", self.host / "plum.iso", self.host / "stock.iso",
                self.host / "plum.ign", self.base / "plum.iso"]
        for p in safe:
            p.write_text("mine")
        expiry.record(str(self.root), "plum", str(safe[-1]), made=NOW)
        self.sweep()
        self.assertFalse(any(p.exists() for p in items))
        self.assertTrue(all(p.read_text() == "mine" for p in safe))
        self.assertEqual(len(list(self.base.iterdir())), 3)

    def test_debian_files_and_replacements(self):
        folder = self.host / "plum.kiwi-server"
        folder.mkdir()
        key, other = folder / "agent-install.key", folder / "mine"
        key.write_text("key")
        other.write_text("mine")
        side = self.host / "plum.bu"
        side.write_text("old")
        self.make(files=[str(side), str(key)])
        side.unlink()
        side.write_text("new")
        self.sweep()
        self.assertFalse(key.exists())
        self.assertEqual(other.read_text(), "mine")
        self.assertEqual(side.read_text(), "new")

    def test_a_hard_link_does_not_make_another_copy_ours(self):
        self.make()
        os.link(self.iso, self.base / "original")
        self.sweep()
        self.assertTrue(self.iso.exists())
        self.assertFalse(self.removed)

    def test_links_above_output(self):
        home = self.base / "var" / "home"
        network = home / "sam" / "network"
        network.mkdir(parents=True)
        (self.base / "home").symlink_to(home)
        (self.base / "work").symlink_to(network)
        self.root.rename(network / "output")
        for parent in (self.base / "home" / "sam" / "network", self.base / "work"):
            with self.subTest(parent=parent), mock.patch.object(util, "warn") as warning:
                root = parent / "output"
                image = root / "plum" / "plum.iso"
                image.write_text("keys")
                self.assertTrue(expiry.record(root, "plum", image))
                self.assertEqual(expiry.created(image), NOW)
                expiry.sweep(root, now=NOW + 7 * DAY)
                expiry.sweep(root, now=NOW + 7 * DAY + 3600)
                self.assertFalse(image.exists())
                warning.assert_not_called()

    def test_custom_export_rejects_a_linked_output_folder(self):
        image = self.host / "laptop.iso"
        image.write_text("image")
        self.assertTrue(expiry.record(self.root, "plum", image, export=True))
        self.assertEqual(expiry.created(image), NOW)
        self.root.rename(self.base / "real")
        self.root.symlink_to(self.base / "real")
        self.assertIsNone(expiry.created(image))

    def test_flat_export_accepts_a_link_above_the_output_folder(self):
        from test_app_places import bind, machtable
        network = self.base / "network"
        network.symlink_to(self.base)
        root = network / "output"
        image = root / "plum-bluefin.iso"
        image.write_text("image")
        self.assertTrue(expiry.record(root, "plum", image, export=True))
        self.assertEqual(expiry.created(image, root), NOW)
        w = mock.Mock(busy=False, fleet_info={})
        w.doc.dir, w.doc.path, w.doc.data = str(network), str(self.path), {}
        w.clients_of.return_value = {"plum": {}}
        w.table_machines.return_value = []
        ui = mock.Mock()
        ui.desktop_place.side_effect = StopIteration
        bind(w, dict(os=os, mediaexpiry=expiry, machtable=machtable, uimod=ui),
             "Window", "desk_media_file", "render_desktop_shared")
        with self.assertRaises(StopIteration):
            w.render_desktop_shared("plum")
        self.assertEqual(ui.desktop_place.call_args.args[0]["media_here_deletion"], "It will be deleted on 8 Jan.")

    def test_linked_network_does_not_allow_a_linked_machine(self):
        self.make()
        network = self.base / "network"
        network.symlink_to(self.base)
        root = network / "output"
        image = root / "plum" / "plum.iso"
        self.assertEqual(expiry.created(image), NOW)
        self.host.rename(self.base / "outside")
        self.host.symlink_to(self.base / "outside")
        self.assertIsNone(expiry.created(image))
        with mock.patch.object(util, "warn"):
            self.assertFalse(expiry.record(root, "plum", image))
        expiry.sweep(root, now=NOW + 7 * DAY)
        self.assertTrue(self.host.is_symlink())
        self.assertEqual(image.read_text(), "keys")

    def test_no_links_and_no_changed_image(self):
        self.make()
        self.iso.rename(self.base / "real")
        self.iso.symlink_to(self.base / "real")
        self.sweep()
        self.assertTrue(self.iso.is_symlink())
        self.iso.unlink()
        self.iso.write_text("mine")
        self.sweep()
        self.assertEqual(self.iso.read_text(), "mine")
        self.make()
        self.host.rename(self.base / "outside")
        self.host.symlink_to(self.base / "outside")
        self.sweep()
        self.assertTrue(self.iso.exists())
        self.host.unlink()
        (self.base / "outside").rename(self.host)
        self.root.rename(self.base / "different")
        self.root.symlink_to(self.base / "different")
        self.sweep()
        self.assertTrue(self.iso.exists())
        self.assertFalse(self.removed)

    def test_corrupt_note_or_path_in_note_is_no_authority(self):
        self.make()
        note = Path(str(self.iso) + expiry.END)
        data = json.loads(note.read_text())
        mine = self.base / "mine"
        mine.write_text("mine")
        data["files"]["../../mine"] = list(thin.stamp(mine.as_posix()))
        note.write_text(json.dumps(data))
        self.sweep()
        self.assertTrue(mine.exists())
        self.assertTrue(self.iso.exists())
        note.write_text("{")
        self.sweep()
        self.assertTrue(self.iso.exists())

    def test_deadline_and_rebuild(self):
        self.make()
        self.sweep(7 - 1 / DAY)
        self.assertTrue(self.iso.exists())
        expiry.record(str(self.root), "plum", str(self.iso), made=NOW + DAY)
        self.sweep()
        self.assertTrue(self.iso.exists())
        self.sweep(8)
        self.assertFalse(self.iso.exists())

    def test_a_long_gap_needs_two_expired_looks_an_hour_apart(self):
        for before, after in ((0, 7), (0, 8), (0, 30), (-10, 15), (0, 365)):
            with self.subTest(before=before, after=after):
                self.make()
                self.sweep(before)
                self.sweep(after)
                self.assertTrue(self.iso.exists())
                self.sweep(after + 3599 / DAY)
                self.assertTrue(self.iso.exists())
                self.sweep(after + 3600 / DAY)
                self.assertFalse(self.iso.exists())

    def test_a_day_between_looks_is_not_a_jump(self):
        self.make()
        for day in range(1, 8):
            self.sweep(day)
            self.assertEqual(self.iso.exists(), day < 7)

    def test_a_return_to_the_right_time_cancels_the_first_expired_look(self):
        self.make()
        self.sweep(12)
        self.sweep(1)
        self.sweep(12)
        self.assertTrue(self.iso.exists())
        self.sweep(12 + 3600 / DAY)
        self.assertFalse(self.iso.exists())

    def test_a_jump_waits_for_a_stable_clock(self):
        self.make()
        self.sweep(-10)
        self.sweep(365)
        self.sweep(365)
        self.assertTrue(self.iso.exists())
        self.sweep(7)
        self.assertTrue(self.iso.exists())
        self.sweep(8)
        self.assertFalse(self.iso.exists())

    def test_first_look_needs_an_intact_build_record(self):
        self.iso.write_text("image")
        os.utime(self.iso, (1, 1))
        Path(str(self.iso) + ".id").write_text("0123456789abcdef\n")
        install.made(self.fleet.hosts["plum"], str(self.iso))
        self.sweep(0)
        self.assertIsNone(expiry.created(self.iso))
        os.utime(str(self.iso) + ".id", (1, 1))
        with thin.open_media(str(self.iso)):
            self.sweep(1)
            self.assertIsNone(expiry.created(str(self.iso)))
        self.sweep()
        self.assertEqual(expiry.created(str(self.iso)), NOW + 7 * DAY)
        self.sweep(13)
        self.assertTrue(self.iso.exists())
        self.sweep(14)
        self.assertEqual(list(self.host.iterdir()), [])

    def test_device_number_changes_after_a_build(self):
        self.iso.write_bytes(b"x" * (2 * expiry._SAMPLE + 1))
        side = self.host / "plum.ign"
        side.write_text("keys")
        expiry.record(self.root, "plum", self.iso, [side])
        note = Path(str(self.iso) + expiry.END)
        data = json.loads(note.read_text())
        for stamp in data["files"].values():
            stamp[0] += 1
        note.write_text(json.dumps(data))
        self.assertEqual(expiry.created(self.iso), NOW)
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [])

    def test_device_number_changes_before_first_look(self):
        self.iso.write_text("image")
        Path(str(self.iso) + ".id").write_text("0123456789abcdef\n")
        install.made(self.fleet.hosts["plum"], str(self.iso))
        record = Path(str(self.iso) + ".install")
        data = json.loads(record.read_text())
        device = data["stamp"][0]
        data["stamp"][0] = None
        record.write_text(json.dumps(data))
        self.sweep(0)
        self.assertIsNone(expiry.created(self.iso))
        data["stamp"][0] = device + 1
        record.write_text(json.dumps(data))
        self.sweep(0)
        self.assertEqual(expiry.created(self.iso), NOW)
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [])

    def test_old_image_starts_its_clock_even_when_the_store_is_locked(self):
        self.iso.write_text("image")
        Path(str(self.iso) + ".id").write_text("0123456789abcdef\n")
        install.made(self.fleet.hosts["plum"], str(self.iso))
        self.path.unlink()
        expiry.local(str(self.path), str(self.root), now=NOW)
        self.assertEqual(expiry.created(str(self.iso)), NOW)
        expiry.local(str(self.path), str(self.root), now=NOW + 7 * DAY)
        self.assertTrue(self.iso.exists())  # nobody knows yet whether this network keeps its media
        self.path.write_text("defaults: {install_media_days: 7}\nhosts: {plum: {}}\n")
        expiry.local(str(self.path), str(self.root), now=NOW + 7 * DAY)
        self.assertFalse(self.iso.exists())

    def test_a_plain_checksum_is_not_proof_of_a_kiwi_build(self):
        image = self.host / "plum.img"
        image.write_text("board")
        Path(str(image) + ".sha256").write_text(util.sha256_file(str(image)) + "\n")
        desktop = self.root / "plum-bluefin.iso"
        desktop.write_text("desktop")
        self.sweep()
        self.sweep(15)
        for f in (image, desktop):
            self.assertTrue(f.exists())
            self.assertIsNone(expiry.created(str(f)))

    def test_old_markers_must_be_within_a_day_of_the_image(self):
        for suffix, end, text in ((".iso", ".id", "0123456789abcdef"), (".iso.thin", ".bare", RAM),
                                  (".img", ".bare", BARE), (".img.xz", ".id", "a" * 16)):
            image = self.host / ("plum" + suffix)
            marker = self.host / (image.name.removesuffix(".thin") + end)
            image.write_text("image")
            marker.write_text(text)
            os.utime(image, (NOW, NOW))
            for offset in (-DAY - 1, DAY + 1):
                with self.subTest(suffix=suffix, offset=offset):
                    os.utime(marker, (NOW, NOW + offset))
                    self.sweep(0)
                    self.assertFalse(Path(str(image) + expiry.END).exists())
            os.utime(marker, (NOW, NOW - DAY))
            self.sweep(0)
            self.assertEqual(expiry.created(image), NOW)
            self.sweep()
            self.assertFalse(image.exists())
            self.assertFalse(marker.exists())

    def test_an_existing_note_with_a_stale_marker_is_ignored(self):
        self.iso.write_text("image")
        (self.host / "plum.iso.id").write_text("a" * 16)
        self.sweep(0)
        note = Path(str(self.iso) + expiry.END)
        data = json.loads(note.read_text())
        data["files"]["plum.iso.id"][3] = 1
        note.write_text(json.dumps(data))
        self.sweep()
        self.assertTrue(self.iso.exists())
        self.assertIsNone(expiry.created(self.iso))

    def test_a_rebuild_replaces_the_old_note(self):
        self.iso.write_text("image")
        (self.host / "plum.iso.id").write_text("a" * 16)
        self.sweep(0)
        self.assertEqual(expiry.created(self.iso), NOW)
        self.iso.write_text("new image")
        self.assertTrue(expiry.record(self.root, "plum", self.iso, made=NOW + DAY))
        self.assertEqual(expiry.created(self.iso), NOW + DAY)

    def test_a_fresh_marker_does_not_claim_a_stale_one(self):
        self.iso.write_text("image")
        mid = self.host / "plum.iso.id"
        mid.write_text("0123456789abcdef")
        os.utime(mid, (1, 1))
        (self.host / "plum.iso.bare").write_text(BARE)
        self.sweep(0)
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [mid])

    def test_a_touch_after_discovery_retires_the_old_note(self):
        image = self.host / "plum.img"
        image.write_text("image")
        marker = self.host / "plum.img.bare"
        marker.write_text(BARE)
        self.sweep(0)
        self.assertEqual(expiry.created(image), NOW)
        os.utime(image, (1, 1))
        self.sweep()
        self.assertTrue(image.exists())
        self.assertTrue(marker.exists())
        self.assertIsNone(expiry.created(image))

    def test_old_bare_images_start_at_first_look(self):
        for suffix, text in ((".iso", BARE), (".iso.thin", RAM), (".img", BARE), (".img.xz", BARE)):
            with self.subTest(suffix=suffix):
                image = self.host / ("plum" + suffix)
                marker = self.host / (image.name.removesuffix(".thin") + ".bare")
                image.write_text("image")
                os.utime(image, (1, 1))
                marker.write_text(text)
                os.utime(marker, (1, 1))
                with thin.shared_file(image):
                    self.sweep(0)
                    self.assertIsNone(expiry.created(image))
                self.sweep(2)
                self.assertEqual(expiry.created(image), NOW + 2 * DAY)
                self.sweep(9 - 1 / DAY)
                self.assertTrue(image.exists())
                self.sweep(9)
                self.assertEqual(list(self.host.iterdir()), [])

    def test_old_media_id_needs_sixteen_hex_digits(self):
        self.iso.write_text("image")
        mid = self.host / "plum.iso.id"
        bare = self.host / "plum.iso.bare"
        bare.write_text(BARE + "extra\n")
        for value in ("a" * 15, "a" * 17, "0123456789abcdeg", " " + "a" * 16):
            mid.write_text(value)
            self.sweep(0)
            self.assertIsNone(expiry.created(self.iso))
        for suffix in (".iso", ".img", ".img.xz"):
            with self.subTest(suffix=suffix):
                image = self.host / ("plum" + suffix)
                image.write_text("image")
                Path(str(image) + ".id").write_text("0123456789aBcDeF\n")
                self.sweep(0)
                self.assertEqual(expiry.created(image), NOW)
                self.sweep()
                self.assertEqual(list(self.host.iterdir()), [bare])

    def test_old_markers_only_cover_the_matching_machine_image(self):
        for path in (self.root / "plum.iso", self.host / "mine.iso", self.host / "plum.tar"):
            path.write_text("mine")
            Path(str(path) + ".bare").write_text(BARE)
        self.iso.write_text("image")
        bare = self.host / "plum.iso.bare"
        bare.symlink_to(self.host / "mine.iso.bare")
        self.sweep(0)
        self.assertIsNone(expiry.created(self.iso))
        bare.unlink()
        bare.write_text(BARE)
        (self.host / "plum.iso.id").write_text("0123456789abcdef")
        self.sweep(0)
        self.sweep()
        self.assertFalse(self.iso.exists())
        self.assertTrue((self.root / "plum.iso").exists())
        self.assertEqual(sorted(p.name for p in self.host.iterdir()), ["mine.iso", "mine.iso.bare", "plum.tar", "plum.tar.bare"])

    def test_old_board_date_on_the_page_and_in_read_only_list(self):
        from kiwiserver import control, ui
        self.path.write_text("hosts: {plum: {target: armbian, armbian: {board: odroidm1}}}\n")
        image = self.host / "plum.img"
        image.write_text("board")
        (self.host / "plum.img.bare").write_text(BARE)

        def listed():
            before = {p: p.stat().st_mtime_ns for p in self.host.iterdir()}
            with mock.patch.object(sys, "stdout", io.StringIO()) as out:
                self.assertEqual(cli.main(["list", str(self.path), "--porcelain"]), 0)
            self.assertEqual({p: p.stat().st_mtime_ns for p in self.host.iterdir()}, before)
            return json.loads(out.getvalue())["hosts"][0]["media_deletion"]

        self.assertEqual(listed(), "")
        self.sweep(0)
        line = "It will be deleted on 8 Jan."
        self.assertEqual(listed(), line)
        c = control.Control(str(self.path), run_dir=str(self.base / "run"))
        state = c.media_state("plum")
        self.assertEqual(state["deletion"], line)
        self.assertIn(line, str(ui.media_place("plum", state, target="armbian")))

    def test_an_incomplete_old_record_does_not_name_a_build(self):
        self.iso.write_text("image")
        Path(str(self.iso) + ".id").write_text("0123456789abcdef\n")
        install.made(self.fleet.hosts["plum"], str(self.iso))
        rec = Path(str(self.iso) + ".install")
        data = json.loads(rec.read_text())
        del data["target"]
        rec.write_text(json.dumps(data))
        self.sweep()
        self.assertIsNone(expiry.created(str(self.iso)))

    def test_old_record_does_not_cover_a_new_file(self):
        self.iso.write_text("image")
        Path(str(self.iso) + ".id").write_text("0123456789abcdef\n")
        install.made(self.fleet.hosts["plum"], str(self.iso))
        self.iso.unlink()
        self.iso.write_text("other")
        self.sweep()
        self.sweep(14)
        self.assertEqual(self.iso.read_text(), "other")
        self.assertIsNone(expiry.created(str(self.iso)))

    def test_desktop_build_only_inside_the_media_folder(self):
        self.path.write_text("hosts: {pear: {}}\nclients: {plum: {kind: personal, install: {disk_key: own}}}\n")
        link = self.base / "network"
        link.symlink_to(self.base)
        self.root = link / "output"
        self.iso = self.root / "plum" / "plum.iso"
        join = "echo QkVHSU4gQ0VSVElGSUNBVEU= | base64 -d; https://control.test/api/client/join/abcdefghijklmnop"
        for dest in (self.root / "plum-bluefin.iso", self.iso, self.root / "work laptop.iso", self.base / "plum-bluefin.iso"):
            with mock.patch.object(sys, "stdin", io.StringIO(join)), mock.patch.object(cli, "make_tc"), \
                    mock.patch.object(util, "ram_dir", return_value=str(self.base)), mock.patch.object(util, "say") as said, \
                    mock.patch.object(clientiso, "build", side_effect=lambda tc, base, out, ks, work: Path(out).write_text(ks)):
                self.assertEqual(cli.main(["desktop", "iso", str(self.path), "plum", "--join-stdin", "--base", "base.iso",
                                           "--output", str(dest), "--output-dir", str(self.root)]), 0)
                self.assertEqual(bool(expiry.created(dest, self.root)), self.root in dest.parents)
                self.assertEqual(mock.call("It will be deleted on 8 Jan.") in said.call_args_list, self.root in dest.parents)
        self.sweep()
        self.assertTrue(dest.exists())
        self.assertFalse((self.root / "work laptop.iso").exists())

    def netboot(self, *options, main=False):
        host = self.fleet.hosts["plum"]
        out = cli.Outputs(str(self.root), host)
        Path(out.bu).write_text("private")
        Path(out.ign).write_text("private")
        argv = ["netboot", str(self.path), "plum", *options]
        with mock.patch.object(cli, "load", return_value=(self.fleet, {}, mock.Mock())), \
                mock.patch.object(cli.netbootmod, "mac_of"), mock.patch.object(cli.netbootmod, "check", return_value=(host, "mac")), \
                mock.patch.object(cli.netbootmod, "https_of"), mock.patch.object(cli, "make_bare"), mock.patch.object(cli, "check"), \
                mock.patch.object(cli, "lan_cache", return_value=None), mock.patch.object(cli.Renderer, "render", return_value=(out, [out.bu, out.ign])), \
                mock.patch.object(cli.Renderer, "ca_cert", return_value="cert"), mock.patch.object(cli.netbootmod, "piece"), \
                mock.patch.object(cli.netbootmod, "tar", return_value=b"installer"), mock.patch.object(util, "say") as said:
            if main:
                self.assertEqual(cli.main(argv), 0)
            else:
                cli.cmd_netboot(cli.build_parser().parse_args(argv))
        return said

    def test_netboot_checks_only_after_making_or_sending_an_installer(self):
        from kiwiserver import controlsync
        with mock.patch.object(expiry, "local") as cleanup, mock.patch.object(cli.remote, "reach"), \
                mock.patch.object(cli.netbootmod, "put"), mock.patch.object(cli.netbootmod, "boot_next"), \
                mock.patch.object(controlsync, "remote_of", return_value=None) as remote, mock.patch.object(controlsync, "run_api"):
            self.netboot(main=True)
            cleanup.assert_not_called()
            self.netboot("--out", str(self.root / "plum.tar"), main=True)
            cleanup.assert_called_once()
            cleanup.reset_mock()
            self.netboot("--yes", main=True)
            cleanup.assert_called_once()
            cleanup.reset_mock()
            remote.return_value = "control"
            self.netboot("--cancel", main=True)
            cleanup.assert_not_called()
            self.netboot("--yes", main=True)
            cleanup.assert_called_once()

    def test_pxe_export_and_its_ignition(self):
        link = self.base / "network"
        link.symlink_to(self.base)
        self.root = link / "output"
        tar = self.root / "my installer"
        for _ in range(2):
            self.netboot("--out", str(tar), "--output-dir", str(self.root)).assert_any_call("It will be deleted on 8 Jan.")
        self.assertEqual(tar.read_bytes(), b"installer")
        self.sweep()
        self.assertFalse(tar.exists())
        self.assertEqual(list(self.host.iterdir()), [])

    def test_netboot_without_an_export_dates_its_inputs(self):
        with mock.patch.object(cli.remote, "reach"), mock.patch.object(cli.netbootmod, "put") as put, \
                mock.patch.object(cli.netbootmod, "boot_next"):
            self.netboot("--yes")
            put.assert_called_once()
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [])

    def test_netboot_cannot_replace_inputs_or_their_notes(self):
        self.make()
        for name in ("plum.bu", "plum.ign", "plum.bu" + expiry.END, "plum.iso"):
            with self.subTest(name=name), self.assertRaises(util.KiwiError):
                self.netboot("--out", str(self.host / name))
        self.assertEqual(self.iso.read_text(), "keys")
        self.assertEqual((self.host / "plum.bu").read_text(), "private")
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [])

    def test_netboot_does_not_write_through_a_link(self):
        mine = self.base / "mine"
        mine.write_text("untouched")
        link = self.root / "network.tar"
        link.symlink_to(mine)
        folder = self.root / "linked"
        folder.symlink_to(self.base)
        for path in (link, folder / "mine"):
            with self.subTest(path=path), self.assertRaises(util.KiwiError):
                self.netboot("--out", str(path))
        self.assertEqual(mine.read_text(), "untouched")
        self.root.rename(self.base / "real")
        self.root.symlink_to(self.base / "real")
        with mock.patch.object(util, "warn"), self.assertRaises(util.KiwiError):
            self.netboot("--out", str(self.host / "network.tar"))
        self.assertFalse((self.host / "network.tar").exists())

    def test_gui_board_copy_holds_the_source(self):
        from test_app_places import bind
        w, gtk, threads = mock.Mock(), mock.Mock(), mock.Mock()
        image = self.make(self.host / "plum.img")
        w.board_image.return_value = {"path": str(image), "file": image.name}
        dst = self.base / "copy.img"
        dialog = gtk.FileDialog.return_value
        dialog.save_finish.return_value.get_path.return_value = str(dst)

        def copy(src, dest):
            self.sweep()
            Path(dest).write_bytes(Path(src).read_bytes())

        env = dict(Gtk=gtk, GLib=mock.Mock(), shutil=mock.Mock(copyfile=copy), os=os, threading=threads)
        bind(w, env, "Window", "save_board_image")
        w.save_board_image("plum")
        dialog.save.call_args.args[-1](dialog, None)
        threads.Thread.call_args.kwargs["target"]()
        self.sweep()
        self.assertFalse(image.exists())
        self.assertEqual(dst.read_text(), "keys")

    def test_build_lock_covers_discovery_and_expiry(self):
        self.make()
        with util.dir_lock(str(self.root), ".build-plum"):
            self.sweep()
            self.assertTrue(self.iso.exists())
        self.sweep()
        self.assertFalse(self.iso.exists())

    def test_download_stick_and_card_hold_the_file(self):
        from kiwi_test import check_media_lock
        from kiwiserver import card, stick
        for source in (thin.open_media, stick._source, lambda p: card._checked_image(p, "")):
            img = self.host / "plum.img"
            img.write_bytes(b"x" * card.HEAD)
            expiry.record(str(self.root), "plum", str(img), made=NOW)
            with source(str(img)):
                check_media_lock(self, img, True)
                self.sweep()
                self.assertTrue(img.exists())
            self.sweep()
            self.assertFalse(img.exists())

    def test_failed_thin_open_closes_both_files_even_with_a_live_exception(self):
        stock = self.base / "publisher.iso"
        stock.write_bytes(b"base")
        path = self.host / "plum.iso.thin"
        for ranges in (None, [[0, "a"]]):
            with self.subTest(ranges=ranges):
                path.write_text(json.dumps(dict(base=str(stock), size=4, ranges=ranges, stock=[4, stock.stat().st_mtime_ns])))
                reader = thin.Thin.__new__(thin.Thin)
                self.addCleanup(reader.close)
                with self.assertRaises((util.KiwiError, ValueError)):
                    reader.__init__(str(path))
                self.assertTrue(reader._source.closed)
                if ranges:
                    self.assertTrue(reader._base.closed)

    def test_thin_download_holds_no_claim_on_stock(self):
        from kiwi_test import check_media_lock
        stock = self.base / "publisher.iso"
        stock.write_bytes(b"base")
        p = self.host / "plum.iso.thin"
        p.write_text(json.dumps(dict(base=str(stock), size=4, ranges=[], stock=[4, stock.stat().st_mtime_ns])))
        expiry.record(str(self.root), "plum", str(p), made=NOW)
        with thin.open_media(str(p)):
            check_media_lock(self, p, True)
            self.sweep()
            self.assertTrue(p.exists())
        self.sweep()
        self.assertFalse(p.exists())
        self.assertEqual(stock.read_bytes(), b"base")

    def test_fetch_preserves_the_build_date(self):
        from kiwiserver import controlsync
        import hashlib
        data = b"keys"
        sha = hashlib.sha256(data).hexdigest()
        api = mock.Mock()
        for suffix in (".iso", ".img.xz"):
            image = self.host / ("plum" + suffix)
            api.call.return_value = (200, dict(state="ready", file=image.name, made=NOW, build_sha256=sha, sha256=sha))
            api.fetch.side_effect = lambda _, dest, progress: Path(dest).write_bytes(data)
            with mock.patch.object(controlsync, "run_api", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, None)):
                controlsync.media_api(str(self.base), "fleet.yaml", "plum", str(self.root))
            self.assertEqual(expiry.created(str(image)), NOW)
            self.sweep()
            self.assertFalse(image.exists())

    def test_control_and_app_show_the_date_then_offer_a_build(self):
        from kiwiserver import control, ui
        from test_ui import made_up_desktop
        self.make()
        c = control.Control(str(self.path), run_dir=str(self.base / "run"))
        with mock.patch.object(c, "media_record", return_value={"sha256": "abc"}):
            state = c.media_state("plum")
            self.assertEqual(state["made"], NOW)
            line = "It will be deleted on 8 Jan."
            self.assertEqual(state["deletion"], line)
            self.assertIn(line, str(ui.media_place("plum", state, target="coreos", disk="auto")))
            for key in ("media", "media_here"):
                desktop = made_up_desktop(**{key: 123, key + "_deletion": line})
                self.assertIn(line, str(ui.desktop_place(desktop)))
            self.sweep()
            state = c.media_state("plum")
            self.assertEqual(state["state"], "none")
            page = str(ui.media_place("plum", state, target="coreos", disk="auto"))
            self.assertNotIn(line, page)
            self.assertIn("Make", page)

    def test_list_supplies_the_app_date_without_doing_housekeeping(self):
        from test_app_places import bind
        self.make()
        w, adw, row = mock.Mock(), mock.Mock(), mock.Mock()
        bind(w, dict(Adw=adw, info_row=row), "Window", "deploy_group")
        for ready in (True, False):
            with mock.patch.object(sys, "stdout", io.StringIO()) as out, mock.patch.object(expiry, "local") as cleanup:
                self.assertEqual(cli.main(["list", str(self.path), "--porcelain"]), 0)
                cleanup.assert_not_called()
            state = json.loads(out.getvalue())["hosts"][0]
            line = "It will be deleted on 8 Jan."
            self.assertEqual(state["media_deletion"], line if ready else "")
            w.deploy_group("plum", state, {}, shared=True)
            self.assertEqual(row.call_args.args[1] == line, ready)
            if ready:
                self.sweep()

    def test_command_announces_download_date(self):
        from kiwiserver import controlsync
        self.make()
        args = cli.build_parser().parse_args(["build", str(self.path), "plum", "--on-node"])
        with mock.patch.object(cli, "load", return_value=(self.fleet, {}, None)), \
                mock.patch.object(controlsync, "remote_of", return_value=True), \
                mock.patch.object(controlsync, "media_api", return_value=(str(self.iso), 4)), mock.patch.object(util, "say") as said:
            self.assertTrue(cli.build_on_node(args))
        said.assert_any_call("It will be deleted on 8 Jan.")

    def test_pc_audit_line(self):
        self.make()
        self.sweep(6)
        expiry.local(str(self.path), str(self.root), now=NOW + 7 * DAY)
        log = json.loads((self.base / "control" / "audit.jsonl").read_text())
        self.assertEqual((log["what"], log["hosts"]), ("install media removed", ["plum"]))

    def test_control_timer_runs_locked_and_skips_active_jobs(self):
        from kiwiserver import control
        import inspect
        c = control.Control(str(self.path), run_dir=str(self.base / "run"))
        self.assertIn("self.media_tick(", inspect.getsource(c.loop))
        # one round of its timers with the store closed: it looks; not where another machine may be the control node
        for why, looked in (("", 1), ("quince may be the control node", 0)):
            stop = mock.Mock(is_set=mock.Mock(side_effect=[False, True]))
            with mock.patch.object(c, "media_tick") as tick, mock.patch.object(c.charge, "holds", return_value=why), \
                    mock.patch.object(c, "locked", return_value=True), mock.patch.object(c, "try_auto", return_value=False):
                c.loop(stop)
            self.assertEqual(tick.call_count, looked, why)
        cache = self.base / "run" / "fleet.json"
        cache.parent.mkdir(exist_ok=True)
        cache.write_text('{"hosts": ["old"]}')
        self.make()
        with mock.patch.object(c, "locked", return_value=True), mock.patch.object(c, "jobs") as jobs:
            jobs.return_value = [dict(action="card", hosts=["plum"], state="running")]
            c.media_tick(NOW + 7 * DAY)
            self.assertTrue(self.iso.exists())
            jobs.return_value = []
            c.media_tick(NOW + 8 * DAY)
            self.assertTrue(self.iso.exists())
            c.media_tick(NOW + 8 * DAY + 3600)
        self.assertEqual(cache.read_text(), '{"hosts": ["old"]}')
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "_env", return_value={}), \
                mock.patch.object(control.subprocess, "run", return_value=mock.Mock(stdout='{"hosts": ["fresh"]}')) as run:
            self.assertEqual(c.fleet_info()["hosts"], ["fresh"])
            run.assert_called_once()
        self.assertFalse(self.iso.exists())
        log = json.loads((self.base / "control" / "audit.jsonl").read_text())
        self.assertEqual((log["what"], log["hosts"]), ("install media removed", ["plum"]))

    def test_build_checks_the_selected_directory_only_after_success(self):
        other = self.base / "media"
        self.root.rename(other)
        self.root = other
        self.host = other / "plum"
        self.iso = self.host / "plum.iso"
        for options, env in ((["--output-dir", str(other)], {}), ([], {"KIWI_MEDIA_DIR": str(other)})):
            self.make()
            self.sweep(6)
            with mock.patch.dict(os.environ, env), mock.patch.object(cli, "cmd_build") as build, \
                    mock.patch.object(cli, "save_store"), mock.patch("time.time", return_value=NOW + 7 * DAY), \
                    mock.patch.object(cli.store.Store, "for_fleet", side_effect=AssertionError("secret store")):
                build.side_effect = lambda _: self.assertTrue(self.iso.exists())
                self.assertEqual(cli.main(["build", str(self.path), "plum", *options]), 0)
                self.assertFalse(self.iso.exists())

    def test_readers_do_not_even_date_older_media(self):
        self.make()
        for command in ("list F", "show F plum", "plan F plum", "preview F plum", "validate F", "status F",
                        "vps list F", "client list F", "secrets status F", "control diff F", "netboot F",
                        "rotate F", "card F plum", "device qr F", "unlock F plum --boot-key", "vps offers F",
                        "secrets recovery F --make", "netboot F plum --porcelain --yes", "netboot F --yes", "apply F plum --dry-run --yes", "next F --dry-run",
                        "access F group", "device groups F plum", "secrets rekey F --porcelain", "secrets move-pq F --porcelain",
                        "ai bench F plum", "accounts F export", "accounts F export anne --out file.zip", "accounts F access",
                        "link F --end pear", "netboot F plum", "netboot F plum --cancel",
                        "vps install F plum --dry-run", "update F --dry-run", "power F plum off", "move F plum pear fig", "build F --starter"):
            words = command.replace(" F", " " + str(self.path)).split()
            handler = cli.build_parser().parse_args(words).fn
            with self.subTest(command=command), mock.patch.object(cli, handler.__name__), mock.patch.object(cli, "save_store"), \
                    mock.patch.object(expiry, "local") as cleanup:
                cli.main(words)
                cleanup.assert_not_called()

    def test_only_completed_media_commands_check_afterwards(self):
        for command in ("add F bare pear", "desktop iso F plum", "client iso F plum", "netboot F plum --out plum.tar",
                        "netboot F plum --yes", "card F plum /dev/sdb --erase", "vps install F plum --yes"):
            words = command.replace(" F", " " + str(self.path)).split()
            handler = cli.build_parser().parse_args(words).fn
            with self.subTest(command=command), mock.patch.object(cli, handler.__name__) as work, mock.patch.object(cli, "save_store"), \
                    mock.patch.object(expiry, "local") as cleanup, mock.patch.object(util, "error"):
                work.side_effect = util.KiwiError("Nothing changed.")
                self.assertEqual(cli.main(words), 1)
                cleanup.assert_not_called()
                work.side_effect = lambda args: cleanup.assert_not_called() or True
                self.assertEqual(cli.main(words), 0)
                cleanup.assert_called_once_with(str(self.path), str(self.root))

    def test_stick_checks_its_own_network_after_writing(self):
        from kiwiserver import stick
        self.make()
        with mock.patch.object(stick, "usb_sticks", return_value=[]), mock.patch.object(stick, "Bus"), \
                mock.patch.object(stick, "check"), mock.patch.object(stick, "pin", return_value=("drive", "", "/dev/sdb")), \
                mock.patch.object(stick, "write_open", return_value=4) as write, mock.patch.object(expiry, "local") as cleanup, \
                mock.patch.object(util, "say"), mock.patch.object(util, "error"):
            write.side_effect = lambda *a, **k: cleanup.assert_not_called() or 4
            self.assertEqual(cli.main(["stick", str(self.iso)]), 0)
            with mock.patch.object(sys.stdin, "isatty", return_value=False):
                self.assertEqual(cli.main(["stick", str(self.iso), "/dev/sdb"]), 1)
            with mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch.object(stick, "not_removable", return_value=False), \
                    mock.patch.object(stick, "on_it", return_value=[]), mock.patch("builtins.input", return_value="n"), mock.patch.object(util, "warn"):
                self.assertEqual(cli.main(["stick", str(self.iso), "/dev/sdb"]), 0)
            cleanup.assert_not_called()
            write.assert_not_called()
            self.assertEqual(cli.main(["stick", str(self.iso), "/dev/sdb", "--erase"]), 0)
            cleanup.assert_called_once_with(str(self.path), str(self.root))
            cleanup.reset_mock()
            other = self.base / "my.iso"
            other.write_text("mine")
            self.assertEqual(cli.main(["stick", str(other), "/dev/sdb", "--erase"]), 0)
            cleanup.assert_not_called()

    def test_setting_is_for_the_network_and_only_whole_days(self):
        self.assertEqual(expiry.days({}), 7)
        for value in (0, 1, 7, 90, 91, -1, True, False, 2.5, None, "7"):
            with self.subTest(value=value):
                block = {"install_media_days": value}
                f = config.Fleet(str(self.path), {"defaults": block, "hosts": {"plum": {}}})
                self.assertEqual(config.unknown_keys(block, {}, "defaults"), [])
                self.assertTrue(config.unknown_keys(block, {}, "plum"))
                self.assertEqual(any("install_media_days" in s for s in f.errors), type(value) is not int or not 0 <= value <= 90)

    def test_keep_forever_and_changed_days(self):
        self.make()
        for days in (0, 91, -3, 10, 1):
            self.path.write_text("defaults: {install_media_days: %d}\nhosts: {plum: {}}\n" % days)
            expiry.local(str(self.path), str(self.root), now=NOW + 8 * DAY)
            self.assertEqual(self.iso.exists(), days != 1)

    def test_a_failed_unlink_warns_and_can_be_retried(self):
        self.make()
        self.make(self.host / "plum.img")
        unlink = os.unlink

        def fail(name, **kw):
            if name == "plum.iso":
                raise OSError("read only")
            unlink(name, **kw)

        with mock.patch.object(os, "unlink", fail), mock.patch.object(util, "warn") as warning:
            self.sweep()
        self.assertEqual(self.removed, ["plum"])
        self.assertIn(str(self.iso), warning.call_args.args[0])
        self.assertIn("read only", warning.call_args.args[0])
        self.sweep()
        self.assertFalse(self.iso.exists())

    def test_gui_checks_on_open(self):
        from test_app_places import bind
        w = mock.Mock(generation=0, area_bins={})
        w.doc.path = None
        doc = mock.Mock(path=str(self.path), dir=str(self.base), data={})
        env = dict(os=os, network_zone=mock.Mock(), mediaexpiry=expiry, controlsync=mock.Mock(), FLEET="fleet",
                   FleetDoc=lambda path: doc, load_recent=lambda: [], save_recent=mock.Mock(), gui_conf=lambda: {})
        bind(w, env, "Window", "open_path")
        self.make()
        self.sweep(6)
        with mock.patch("time.time", return_value=NOW + 7 * DAY):
            w.open_path(str(self.path))
        self.assertFalse(self.iso.exists())

    def test_gui_uses_the_same_folder_as_the_builder(self):
        from test_app_places import bind
        w = mock.Mock(busy=False)
        w.doc.dir = str(self.base)
        w.doc.get.return_value = "coreos"
        bind(w, dict(os=os, systems=cli.systems), "Window", "media_file", "desk_media_file")
        with mock.patch.dict(os.environ, KIWI_MEDIA_DIR=str(self.root)):
            self.make()
            desktop = self.make(self.root / "plum-bluefin.iso")
            w.doc.dir = str(self.host)
            self.assertEqual(w.media_file("plum"), str(self.iso))
            self.assertEqual(w.desk_media_file("plum"), str(desktop))

    def test_early_drop_leaves_no_forgotten_keys(self):
        side = self.host / "plum.ign"
        side.write_text("key")
        self.make(files=[str(side)])
        self.iso.unlink()
        self.sweep()
        self.assertEqual(list(self.host.iterdir()), [])
        self.assertEqual(self.removed, ["plum"])

    def test_startup_has_a_budget_even_with_flat_files(self):
        self.make(self.root / "plum-bluefin.iso")
        with mock.patch.object(expiry.time, "monotonic", return_value=10):
            self.sweep(until=9)
        self.assertFalse(self.removed)

    def test_locked_audit_defers_deletion(self):
        self.make()
        self.sweep(6)
        lock = self.base / "control" / ".kiwi-lock"
        lock.parent.mkdir()
        import fcntl
        with lock.open("w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            expiry.local(str(self.path), str(self.root), now=NOW + 7 * DAY)
            self.assertTrue(self.iso.exists())
        expiry.local(str(self.path), str(self.root), now=NOW + 7 * DAY)
        self.assertFalse(self.iso.exists())

    def test_an_expired_download_is_locked_during_the_checksum(self):
        from kiwiserver import control
        self.make()
        c = control.Control(str(self.path), run_dir=str(self.base / "run"))
        import hashlib
        digest = hashlib.sha256()

        def during(data):
            self.sweep()
            self.assertTrue(self.iso.exists())
            digest.update(data)

        sha = hashlib.sha256
        with mock.patch.object(control.hashlib, "sha256", side_effect=lambda *a: sha(*a) if a else mock.Mock(update=during, hexdigest=digest.hexdigest)):
            c.media_sum(str(self.iso))
        self.sweep()
        self.assertFalse(self.iso.exists())

    def test_no_store_file_uses_the_days_kept_with_the_build(self):
        self.iso.write_text("keys")
        expiry.record(str(self.root), "plum", str(self.iso), made=NOW, keep=0)
        self.path.unlink()
        expiry.local(str(self.path), str(self.root), now=NOW + 7 * DAY)
        self.assertTrue(self.iso.exists())
        expiry.record(str(self.root), "plum", str(self.iso), made=NOW, keep=2)
        expiry.local(str(self.path), str(self.root), now=NOW + 2 * DAY)
        expiry.local(str(self.path), str(self.root), now=NOW + 3 * DAY)
        self.assertFalse(self.iso.exists())

    def test_a_reused_inode_and_timestamp_do_not_authorise_new_bytes(self):
        for size in (4, 1024 * 1024):
            self.iso.write_bytes(b"a" * size)
            expiry.record(str(self.root), "plum", str(self.iso), made=NOW)
            stamp = self.iso.stat()
            self.iso.write_bytes(b"b" * size)
            real = expiry._stamp
            with mock.patch.object(expiry, "_stamp", side_effect=lambda s: real(stamp if s.st_ino == stamp.st_ino else s)):
                self.sweep()
            self.assertTrue(self.iso.exists())

    def test_touch_does_not_restart_the_clock(self):
        self.make()
        os.utime(self.iso, (NOW + 6 * DAY, NOW + 6 * DAY))
        self.assertEqual(expiry.created(str(self.iso)), NOW)
        self.sweep()
        self.assertFalse(self.iso.exists())

    def test_a_large_image_expires_after_a_new_label(self):
        """restorecon and chmod change no byte: the image went on for good."""
        for touch, gone in ((lambda: os.chmod(self.iso, 0o640), True), (lambda: os.utime(self.iso, (NOW + DAY, NOW + DAY)), False)):
            with self.subTest(gone=gone):
                self.iso.write_bytes(b"k" * 200000)
                expiry.record(str(self.root), "plum", str(self.iso), made=NOW)
                before = os.stat(self.iso).st_ctime_ns
                while os.stat(self.iso).st_ctime_ns == before:
                    touch()
                self.sweep()
                self.assertEqual(self.iso.exists(), not gone)

    def test_an_older_image_expires_after_a_new_label(self):
        """Dated at the first look, by its .id: a relabel afterwards (restorecon) does not keep it for good."""
        self.iso.write_bytes(b"k" * 200000)
        Path(str(self.iso) + ".id").write_text("0123456789abcdef\n")
        expiry.sweep(str(self.root), 7, now=NOW, removed=self.removed.append)
        self.assertTrue(Path(str(self.iso) + ".kiwi-media.json").exists())
        before = os.stat(self.iso).st_ctime_ns
        while os.stat(self.iso).st_ctime_ns == before:
            os.chmod(self.iso, 0o640)
        for later in (0, 3601):         # (after a long gap two looks an hour apart decide)
            expiry.sweep(str(self.root), 7, now=NOW + 30 * DAY + later, removed=self.removed.append)
        self.assertFalse(self.iso.exists())

    def test_a_date_cut_off_by_a_power_cut(self):
        note = Path(str(self.iso) + ".kiwi-media.json")
        for left in (b"", b"\0" * 90, b'{"ki', b'{"kiwi": 1, "ho'):
            with self.subTest(left=left):
                self.make()
                note.write_bytes(left)
                self.assertTrue(expiry.record(str(self.root), "plum", str(self.iso), made=NOW))     # made again: dated again
                self.assertEqual(expiry.created(str(self.iso)), NOW)
                note.write_bytes(left)
                expiry.sweep(str(self.root), 7, now=NOW + DAY, removed=self.removed.append)         # found so: gone, and dated by
                self.assertFalse(note.exists())                                                     # a later look if it is ours
                self.assertTrue(self.iso.exists())
        for other in (b'{"somebody": "else"}', b"keep me\n", b"\xff\xfe"):
            note.write_bytes(other)
            expiry.sweep(str(self.root), 7, now=NOW + 30 * DAY, removed=self.removed.append)
            self.assertTrue(self.iso.exists())
            self.assertEqual(note.read_bytes(), other)

    def test_the_output_folder_under_two_names(self):
        """Bluefin: /home is a link to /var/home, and --output can name either."""
        other = self.base.parent / (self.base.name + "-link")
        other.symlink_to(self.base)
        self.addCleanup(other.unlink)
        self.iso.write_text("keys")
        path = other / "output" / "plum" / "plum.iso"
        self.assertTrue(expiry.record(str(self.root), "plum", str(path), made=NOW))
        self.assertEqual(expiry.created(str(path), str(self.root)), NOW)
        self.assertEqual(expiry.inside(str(self.root), "plum", str(path)), "plum")
        self.assertIsNone(expiry.inside(str(self.root), "pear", str(path)))
        self.sweep()
        self.assertFalse(self.iso.exists())

    def test_link_in_place_of_debian_directory(self):
        folder = self.host / "plum.kiwi-server"
        folder.mkdir()
        key = folder / "agent-install.key"
        key.write_text("key")
        self.make(files=[str(key)])
        folder.rename(self.base / "moved")
        folder.symlink_to(self.base / "moved")
        self.sweep()
        self.assertTrue(key.exists())
        self.assertFalse(self.iso.exists())

    def test_failure_names_the_actual_file(self):
        side = self.host / "plum.ign"
        side.write_text("key")
        self.make(files=[str(side)])
        with mock.patch.object(os, "unlink", side_effect=PermissionError("access denied")), mock.patch.object(util, "warn") as warning:
            self.sweep()
        self.assertIn(str(side), warning.call_args.args[0])
        self.assertFalse(self.removed)
        self.sweep()
        self.assertFalse(side.exists())
        self.assertFalse(self.iso.exists())

    def test_note_failure_does_not_lose_the_audit(self):
        self.make()
        unlink = os.unlink

        def fail(name, **kw):
            if name.endswith(expiry.END):
                raise PermissionError("locked note")
            unlink(name, **kw)

        with mock.patch.object(os, "unlink", fail), mock.patch.object(util, "warn") as warning:
            self.sweep()
        self.assertIn("locked note", warning.call_args.args[0])
        self.assertEqual(self.removed, ["plum"])

    def test_broken_note_and_lock_links_stay_out_of_scope(self):
        self.make()
        note = Path(str(self.iso) + expiry.END)
        moved = self.base / "outside"
        note.rename(moved)
        note.symlink_to(moved)
        self.sweep()
        self.assertTrue(self.iso.exists())
        note.unlink()
        moved.rename(note)
        (self.root / ".build-plum").symlink_to(self.base / "fleet.yaml")
        self.sweep()
        self.assertTrue(self.iso.exists())
