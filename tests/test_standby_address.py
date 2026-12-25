"""A standby master carries its master's settings, its public address (`wg_host`) with them. What is done to the standby has to go to
the standby: its set-up ran on the master in use (a lab with two masters, 25 Dec 2026), and an install at the hoster looked its server up
by the same address."""
import contextlib
import io
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import test_masters                                                             # noqa: E402
from kiwiserver import cli, remote                                              # noqa: E402


class StandbyAddress(test_masters.Base):
    network = test_masters.TestMasters.network

    def test_its_own_address_only(self):
        f = self.network()
        self.assertEqual((remote.public_address(f.hosts["crumble"]), remote.public_address(f.hosts["crumble-b"])), ("vpn.example.org", "45.0.0.8"))
        f.hosts["crumble-b"].standby_endpoint = ""
        self.assertIsNone(remote.public_address(f.hosts["crumble-b"]))              # none is said, never its master's

    def set_up(self, endpoint=True):
        f, calls, asked = self.network(), [], []
        load = cli.config.Fleet.load

        def loaded(*a, **k):
            fleet = load(*a, **k)
            if not endpoint:
                fleet.hosts["crumble-b"].standby_endpoint = ""
            return fleet
        real_main = cli.main
        with mock.patch.object(cli, "next_step", lambda f, r, h, e, o: ("install", "x") if h.name == "crumble-b" else ("applied", "")), \
                mock.patch.object(cli.config.Fleet, "load", loaded), \
                mock.patch.object(remote, "_answers", lambda a, *r, **k: asked.append(a) or True), \
                mock.patch.object(cli, "main", lambda argv: calls.append(argv) or 0), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = real_main(["next", f.path, "crumble-b", "--yes", "--set-up"])
        return rc, calls, asked

    def test_its_set_up_goes_to_it(self):
        rc, calls, asked = self.set_up()
        self.assertEqual((rc, set(asked)), (0, {"45.0.0.8"}))
        self.assertEqual([(c[0], c[2], c[4].split("@")[1]) for c in calls], [("apply", "crumble-b", "45.0.0.8")])

    def test_without_an_address_of_its_own_nothing_is_set_up(self):
        rc, calls, asked = self.set_up(endpoint=False)
        self.assertNotEqual(rc, 0)
        self.assertEqual((calls, asked), ([], []))                                  # the master in use is not even asked

    def test_its_server_at_the_hoster_is_not_its_masters(self):
        f, looked = self.network(), []
        client = types.SimpleNamespace(find=lambda ref: looked.append(ref) or {"id": 1})
        cli.vps_server(client, f, "crumble-b", None)
        f.hosts["crumble-b"].standby_endpoint = ""
        cli.vps_server(client, f, "crumble-b", None)
        cli.vps_server(client, f, "crumble", None)
        self.assertEqual(looked, ["45.0.0.8", "crumble-b", "vpn.example.org"])

    def test_ssh_config_names_each_with_its_own_address(self):
        f = self.network()
        text = cli.ssh_config_text(f)
        self.assertIn("Host crumble %s\n    HostName vpn.example.org\n" % f.hosts["crumble"].hostname, text)
        self.assertIn("Host crumble-b\n    HostName 45.0.0.8\n", text)
        f.hosts["crumble-b"].standby_endpoint = ""
        text = cli.ssh_config_text(f)
        self.assertIn("# crumble-b: a standby master without an address of its own", text)
        self.assertNotIn("Host crumble-b", text)


if __name__ == "__main__":
    unittest.main()
