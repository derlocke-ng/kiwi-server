"""Write card through Control.start and the command it queues. No SSH or real devices."""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from kiwi_test import own_network

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_card import CARD, MB, card, sample, util  # noqa: E402
from kiwiserver import cli, control  # noqa: E402


class Jobs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        own_network(self)
        self.folder = tmp.name
        self.path = os.path.join(self.folder, "fleet.yaml")
        util.write_text(self.path, "hosts: {}\n")
        self.image = os.path.join(self.folder, "output", "loquat", "loquat.img")
        os.makedirs(os.path.dirname(self.image))
        util.write_bytes(self.image, b"i" * MB, 0o600)
        self.sha = hashlib.sha256(b"i" * MB).hexdigest()
        util.write_text(self.image + ".sha256", self.sha + "\n")
        self.look = sample(6 * MB)
        self.mark = card.drives(*self.look)[0]["seen"]
        # Real CLI, with just the fleet lookup and the reader simulated. A write here would say WRONG and succeed.
        code = """
import sys, types
sys.path.insert(0, %r)
from kiwiserver import cli, card
fleet = types.SimpleNamespace(raw={}, hosts={"fig": None}, dir=%r, select=lambda names: [types.SimpleNamespace(target='armbian', name=names[0])])
cli.load = lambda *a, **k: (fleet, None, None)
cli.save_store = lambda args, busy=None: True
cli.remote.reach = lambda host: host.name
card.probe_on = lambda tgt: %r
def wrong(*a, **k):
    print("WRONG")
    return "bad"
card.write_on = wrong
sys.exit(cli.main(sys.argv[1:]))
""" % (os.path.dirname(os.path.dirname(card.__file__)), self.folder, self.look)
        self.c = control.Control(self.path, kiwi_cmd=[sys.executable, "-c", code], run_dir=os.path.join(self.folder, "run"))
        self.c.locked = lambda: False
        self.c.status = lambda: {"hosts": [{"host": "fig", "facts": {"drives": [{"is": "data", "serial": "C542CARD"}]}}]}

    def test_the_command_with_a_real_network(self):
        """Nothing simulated but the reader: until 2.459.0 the command broke off at the network's own disks, and the fake network of
        these tests had what the real one lacks."""
        util.write_text(self.path, json.dumps({"defaults": {"domain": "example.internal"}, "hosts": {
            "loquat": {"role": "node", "target": "armbian", "armbian": {"board": "orangepi4-lts"}, "mounts": [{"device": "LABEL=data", "at": "/mnt/data"}]}}}))
        written = []
        with mock.patch.object(card, "here", lambda: self.look), mock.patch.object(
                card, "write_open", lambda *a, **k: written.append((a, k)) or {"drive": card.drives(*self.look)[0], "sum": self.sha, "raw": "", "total": MB}):
            self.assertIn(cli.main(["card", self.path, "loquat", CARD, "--file", self.image, "--sha256", self.sha, "--erase", "--seen", self.mark]), (0, None))
        (a, k), = written
        self.assertEqual((a[0][:2], a[1], k["seen_as"]), ((MB, self.sha), CARD, self.mark))
        self.assertIn("data", " ".join(k["known"]))

    def test_each_ordered_job_makes_a_command(self):
        for action in control.ORDERED:
            with self.subTest(action=action):
                hosts = ["loquat"] if action.startswith("switch") else ["loquat", "lime"]
                at, module = (CARD, "seen-" + self.mark) if action == "card" else ("", "paste")
                argv = self.c.argv(action, hosts, at, module)
                self.assertEqual([arg for arg in argv if arg in hosts], hosts)

    def test_control_at_either_end_keeps_order_and_reported_disks(self):
        for me in ("loquat", "lime"):
            with self.subTest(me=me), mock.patch.dict(os.environ, KIWI_CONTROL_HOST=me):
                jid = self.c.start("card", ["loquat", "lime"], at=CARD, module="seen-" + self.mark, wait=True)
                job = self.c.job(jid)
                log = self.c.log(jid, 0)[0]
                self.assertEqual(job["hosts"], ["loquat", "lime"])
                self.assertIn("A disk of the network (fig)", log)
                self.assertNotIn("WRONG", log)
                self.assertEqual(job["state"], "failed")

    def test_report_newer_than_the_page_also_protects_the_disk(self):
        from kiwiserver import facts
        self.c.status = lambda: {"hosts": [{"host": "lime", "facts": {}}]}
        os.makedirs(self.c.reports_dir, exist_ok=True)
        other = {"name": "sdb", "type": "disk", "serial": "C542CARD", "mountpoints": ["/"]}
        util.write_text(os.path.join(self.c.reports_dir, "fig.txt"), facts.MARK + "\nblockdevs=" + json.dumps({"blockdevices": [other]}))
        jid = self.c.start("card", ["loquat", "lime"], at=CARD, module="seen-" + self.mark, wait=True)
        self.assertIn("A disk of the network (fig)", self.c.log(jid, 0)[0])
        self.assertEqual(self.c.job(jid)["state"], "failed")

    def test_control_requires_the_build_sum(self):
        os.unlink(self.image + ".sha256")
        with self.assertRaises(util.KiwiError):
            self.c.argv("card", ["loquat", "lime"], CARD, "seen-" + self.mark)
        util.write_text(self.image + ".sha256", "0" * 64)
        with self.assertRaises(util.KiwiError):
            self.c.argv("card", ["loquat", "lime"], CARD, "seen-" + self.mark)

    def test_card_keeps_an_expired_image_from_the_question_through_the_write(self):
        from kiwiserver import mediaexpiry
        root = os.path.join(self.folder, "output")
        util.write_text(self.path, "hosts: {loquat: {target: armbian, armbian: {board: odroidm1}}}\n")
        mediaexpiry.record(root, "loquat", self.image, made=1)
        argv = ["card", self.path, "loquat", CARD]

        def confirm(question):
            mediaexpiry.sweep(root)
            self.assertTrue(os.path.isfile(self.image))
            return "sda"

        def write(drive, chunks, total, **kw):
            mediaexpiry.sweep(root)
            self.assertTrue(os.path.isfile(self.image))
            self.assertEqual(b"".join(chunks), b"i" * MB)
            return self.sha

        with mock.patch.object(card, "here", return_value=self.look), mock.patch.object(card, "write_here", write), \
                mock.patch.object(util, "say"), mock.patch.object(util, "error"), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=confirm) as ask, mock.patch.object(card, "_checked_image", wraps=card._checked_image) as check:
            self.assertEqual(cli.main(argv), 0)
            ask.assert_called_once()
            check.assert_called_once()
        self.assertFalse(os.path.exists(self.image))

    def test_an_unconfirmed_card_never_checks_expiry(self):
        util.write_text(self.path, "hosts: {loquat: {target: armbian, armbian: {board: odroidm1}}}\n")
        with mock.patch.object(sys.stdin, "isatty", return_value=False), mock.patch.object(util, "error"), \
                mock.patch.object(cli.mediaexpiry, "local") as cleanup:
            self.assertEqual(cli.main(["card", self.path, "loquat", CARD]), 1)
            cleanup.assert_not_called()

    def test_cli_build_sum_cannot_be_overridden(self):
        fleet = mock.Mock(dir=self.folder, path=self.path, raw={})
        board = mock.Mock(target="armbian", cfg={"armbian": {}})
        board.name = "loquat"
        fleet.select.return_value = [board]
        util.write_text(self.image + ".sha256", "0" * 64)
        with mock.patch.object(cli, "load", return_value=(fleet, None, None)), mock.patch.object(card, "write_open") as writer:
            for extra in ([], ["--file", self.image, "--sha256", self.sha]):
                args = cli.build_parser().parse_args(["card", self.path, "loquat", CARD, "--erase", "--seen", self.mark] + extra)
                with self.assertRaisesRegex(util.KiwiError, "SHA-256"):
                    cli.cmd_card(args)
            writer.assert_not_called()

    def test_command_refuses_a_reader_without_python_before_sending_the_image(self):
        import contextlib
        import io
        fleet = mock.Mock(dir=self.folder, raw={})
        board = mock.Mock(target="armbian", cfg={"armbian": {}})
        board.name = "loquat"
        reader = mock.Mock()
        reader.name = "lime"
        fleet.select.side_effect = lambda names: [board if names == ["loquat"] else reader]
        text, links = self.look
        reply = text + "\n--- by-id\n" + "".join("%s %s\n" % (dev, n) for dev in links for n in links[dev]) + "card_python=no\n"
        argv = ["card", self.path, "loquat", "--on", "lime", "--file", self.image]
        why = "This machine cannot write SD cards without python3."
        with mock.patch.object(cli, "load", return_value=(fleet, None, None)), mock.patch.object(cli.remote, "reach", return_value="lime"), \
                mock.patch.object(cli.remote, "run", return_value=reply.encode()), mock.patch.object(card, "write_on") as writer:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.cmd_card(cli.build_parser().parse_args(argv))
            self.assertIn(why, out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.cmd_card(cli.build_parser().parse_args(argv + ["--porcelain"]))
            self.assertEqual(json.loads(out.getvalue())["drives"][0]["refused"], why)
            with self.assertRaisesRegex(util.KiwiError, "without python3. Nothing was written"):
                cli.cmd_card(cli.build_parser().parse_args(argv[:3] + [CARD] + argv[3:] + ["--erase", "--seen", self.mark, "--typed", "sda"]))
            writer.assert_not_called()

    def test_card_broken_pipe_fails(self):
        with mock.patch.object(cli, "cmd_card", side_effect=BrokenPipeError), mock.patch.object(cli, "save_store"), \
                mock.patch.object(os, "dup2"), mock.patch.object(os, "open", return_value=19):
            self.assertNotEqual(cli.main(["card", self.path, "loquat", CARD]), 0)

    def test_lab_stops_before_setup_on_wrong_or_extra_disk(self):
        import runpy
        import subprocess
        drill = os.path.join(os.path.dirname(__file__), "drills", "card-lab.py")
        for fault in ("extra", "refused", "other", "changed"):
            plain = sample(2 << 30)
            text, links = plain
            data = json.loads(text)
            disk = data["blockdevices"][0]
            if fault == "extra":
                data["blockdevices"].append(dict(disk, name="sdb", path="/dev/sdb"))
            if fault == "refused":
                disk["ro"] = True
            if fault == "other":
                disk.update(serial="OTHER", **{"id-link": "usb-Generic_SD_MMC_OTHER-0:0"})
                links = {disk["path"]: [disk["id-link"]]}
            if fault == "changed":
                disk.update(diskseq="49")
            got = (json.dumps(data), links)
            looks = [plain, got] if fault == "changed" else [got, got]
            with self.subTest(fault=fault), mock.patch.object(sys, "argv", [drill, "conf", "vm", self.image, "refused"]), \
                    mock.patch.object(card, "probe_on", side_effect=looks), mock.patch.object(card, "write") as writer, \
                    mock.patch("kiwiserver.remote.ssh_opts"), mock.patch("kiwiserver.remote._strict"), mock.patch("kiwiserver.remote._reused"), \
                    mock.patch.object(subprocess, "run", side_effect=AssertionError("setup ran")), mock.patch("builtins.print"):
                with self.assertRaises((SystemExit, util.KiwiError)):
                    runpy.run_path(drill)
                writer.assert_not_called()

    def test_build_and_fetch_keep_the_build_sum(self):
        from kiwiserver import controlsync
        board = mock.Mock(target="armbian", cfg={"armbian": {}})
        board.name = "loquat"
        out = cli.Outputs(self.folder, board, os.path.join(self.folder, "output"))
        util.write_text(out.script, "KS_STACK=0\n")
        renderer = cli.Renderer(mock.Mock(defaults={}), {}, self.folder, None, mock.Mock(), os.path.dirname(out.media))
        renderer.render = mock.Mock(return_value=(out, [out.script]))
        def made(*args):
            util.write_bytes(out.iso, b"z" * MB, 0o600)
        with mock.patch.object(cli.isomod, "room_for"), mock.patch.object(cli.armbian_t, "base_image"), mock.patch.object(cli.armbian_t, "image", made):
            renderer.build(board, self.folder)
        self.assertIsNotNone(cli.mediaexpiry.created(out.iso))
        digest = hashlib.sha256(b"z" * MB).hexdigest()
        self.assertEqual(card.build_sum(out.iso), digest)
        api = mock.Mock()
        api.fetch.return_value = MB
        with mock.patch.object(controlsync, "run_api", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, "key")):
            state = self.c.media_state("loquat", sha=True)
            self.assertEqual(state["build_sha256"], digest)
            for wrong in ("", "1" * 64):
                api.call.return_value = 200, dict(state, build_sha256=wrong)
                with self.assertRaises(util.KiwiError):
                    controlsync.media_api(self.folder, "fleet.yaml", "loquat", os.path.dirname(out.media))
            api.call.return_value = 200, state
            os.unlink(out.iso + ".sha256")
            controlsync.media_api(self.folder, "fleet.yaml", "loquat", os.path.dirname(out.media))
        self.assertEqual(card.build_sum(out.iso), digest)
