"""Kiwi Server as a Flatpak (packaging/flatpak/): what its sandbox cannot do is said, and how to get it, not tried and
failed with a program's error (backlog 140)."""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kiwiserver import cli, setup, toolchain, util  # noqa: E402
from test_first_use import answers  # noqa: E402


class InFlatpak(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-flatpak-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.info = os.path.join(self.tmp, ".flatpak-info")

    def sandbox(self):
        """As inside the Flatpak: the file it puts there (FLATPAK_INFO points at it in each test)."""
        with open(self.info, "w") as f:
            f.write("[Application]\nname=eu.kiwinetwork.KiwiServer\n")

    def test_known_by_the_file_flatpak_puts_into_its_sandbox(self):
        with mock.patch.object(util, "FLATPAK_INFO", self.info):
            self.assertFalse(util.in_flatpak())
            self.sandbox()
            self.assertTrue(util.in_flatpak())

    def test_a_missing_tool_says_the_flatpak_not_podman(self):
        self.sandbox()
        with mock.patch.object(util, "FLATPAK_INFO", self.info), mock.patch.object(util, "which", lambda name: None):
            tc = toolchain.Toolchain()
            how, why = tc.how("butane")
            self.assertIsNone(how)
            self.assertEqual(why, "butane is not part of Kiwi Server as a Flatpak: the network's control node makes install media")
            self.assertEqual(tc.how("certutil")[1], "certutil is not part of Kiwi Server as a Flatpak")
            self.assertFalse(tc.image_missing("butane"))       # (the app's offer to build the image: not in a Flatpak)
            with self.assertRaises(util.KiwiError) as e:
                tc.build_image(os.path.join(self.tmp, "container"))
            self.assertIn("cannot build the toolchain image", str(e.exception))
        # outside it, as before
        with mock.patch.object(util, "FLATPAK_INFO", self.info + ".none"), mock.patch.object(util, "which", lambda name: None):
            self.assertEqual(toolchain.Toolchain().how("butane")[1], "butane is not installed and neither podman nor docker is available")

    def network(self):
        data, _made = setup.make(answers(("papaya", "cloud")), self.tmp)
        path = os.path.join(self.tmp, "fleet.yaml")
        setup.write(path, data)
        return path

    def test_connect_says_how_to_import_the_vpn(self):
        path = self.network()
        self.sandbox()
        out = io.StringIO()
        with mock.patch.object(util, "FLATPAK_INFO", self.info), mock.patch.object(cli, "main", lambda argv: 0), \
                mock.patch("kiwiserver.connect.have_networkmanager", lambda: False), \
                mock.patch("kiwiserver.connect.up", side_effect=AssertionError("no NetworkManager from a sandbox")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.cmd_connect(cli.build_parser().parse_args(["connect", path, "--name", "laptop", "--no-trust"]))
            cli.cmd_connect(cli.build_parser().parse_args(["connect", path, "--name", "laptop", "--remove"]))
        said = out.getvalue()
        self.assertIn("Kiwi Server as a Flatpak cannot set up this computer's VPN: import ", said)
        self.assertIn("laptop.conf into its network settings as a WireGuard VPN", said)
        self.assertIn("remove its WireGuard VPN of this network in its network settings yourself", said)
        self.assertNotIn("has no NetworkManager", said)

    def test_kiwi_agent_onto_this_computer_takes_its_invite_code(self):
        path = self.network()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["desktop", "add", path, "laptop"]) or 0, 0)
        self.sandbox()
        with mock.patch.object(util, "FLATPAK_INFO", self.info), \
                mock.patch("subprocess.run", side_effect=AssertionError("no sudo in a sandbox")):
            with self.assertRaises(util.Worded) as e:
                cli.cmd_client(cli.build_parser().parse_args(["desktop", "install", path, "laptop", "--here"]))
        self.assertIn("kiwi-server desktop invite", e.exception.cli)
        self.assertIn("--code gives the code to type into Kiwi Agent here", e.exception.cli)
        self.assertNotIn("kiwi-server", e.exception.page)


if __name__ == "__main__":
    unittest.main()
