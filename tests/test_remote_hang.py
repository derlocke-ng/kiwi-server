"""A machine switched off under an open SSH connection must not stop a look at every machine
(1 Dec 2026: the control page stayed on "Checking your machines…" while lemonaide was off)."""
import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver as suite  # noqa: E402
from kiwiserver import cli, config, connect, remote  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class TestRemoteHang(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(tempfile, "tempdir", self.enterContext(tempfile.TemporaryDirectory())))

    def test_a_dead_connection_is_noticed(self):
        opts = remote.SSH_OPTS
        self.assertIn("ServerAliveInterval=10", opts)
        self.assertIn("ServerAliveCountMax=3", opts)

    def test_a_call_that_hangs_ends_with_a_reason(self):
        seen = {}

        def runner(argv, **kw):
            seen.update(kw)
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        with self.assertRaisesRegex(KiwiError, "did not answer within 90 s"):
            remote.run("core@lemonaide.home", "true", runner=runner, timeout=90)
        self.assertEqual(seen["timeout"], 90)

    def test_without_a_timeout_nothing_changes(self):
        seen = {}

        def runner(argv, **kw):
            seen.update(kw)
            return subprocess.CompletedProcess(argv, 0, b"ok", b"")
        self.assertEqual(remote.run("core@x", "true", runner=runner), b"ok")
        self.assertNotIn("timeout", seen)

    def host(self, port=22):
        self.enterContext(mock.patch.dict(os.environ, KIWI_SSH_JUMP=""))
        self.enterContext(mock.patch.object(remote, "_ca_known", return_value=False))
        self.enterContext(mock.patch.object(remote, "_lookup", return_value=[]))
        return config.Fleet("fleet.yaml", {"defaults": {"domain": "home", "admin": {"user": "core", "ssh_port": port}},
                                          "hosts": {"fig": {"network": {"dhcp": False, "address": "192.168.9.9/24"}}}}).hosts["fig"]

    def test_a_failed_name_does_not_hide_the_lan_answer(self):
        h, lan = self.host(2222), "192.168.9.9"
        self.enterContext(mock.patch.object(remote, "addresses", return_value=[h.hostname, lan, "10.8.0.4"]))
        self.enterContext(mock.patch.object(remote, "_on_record", return_value=True))
        dns = b"ssh: Could not resolve hostname fig.home: Name or service not known"

        def run(err):
            return remote.run(remote.reach(h), "true", runner=lambda *a, **k: subprocess.CompletedProcess([], 255, b"", err))
        for failure, words in ((ConnectionRefusedError(), "refused"), (socket.timeout(), "timed out")):
            def connect(where, **kw):
                if where == (lan, 2222):
                    raise failure
                if where[0] == h.hostname:
                    raise socket.gaierror()
                raise OSError("No route to host")
            with mock.patch.object(socket, "create_connection", connect):
                self.assertIsNone(remote.answering(h))
                with self.assertRaises(remote.Unreachable) as raised:
                    run(dns)
                self.assertIn(lan, str(raised.exception))
                self.assertIn(words, str(raised.exception))
                self.assertIn("2222", str(raised.exception))
                self.assertNotIn(h.hostname, str(raised.exception))
                self.assertTrue(remote.never_opened(raised.exception))
                proc = mock.Mock(stdout=io.BytesIO(), stderr=io.BytesIO(dns))
                proc.wait.return_value = 255
                with self.assertRaisesRegex(KiwiError, words):
                    remote.run_into(remote.reach(h), "true", io.BytesIO(), popen=lambda *a, **k: proc)
                with self.assertRaisesRegex(KiwiError, "Permission denied"):
                    run(b"Permission denied (publickey)")
                self.assertEqual(remote.run(remote.reach(h), "true", runner=lambda *a, **k: subprocess.CompletedProcess([], 0, b"ok", b"")), b"ok")
        with mock.patch.object(remote, "_on_record", return_value=False), mock.patch.object(socket, "create_connection", side_effect=socket.gaierror()):
            with self.assertRaisesRegex(remote.Unreachable, "Could not resolve hostname fig.home"):
                run(dns)

    def test_a_standbys_own_lan_address_comes_before_its_other_endpoint(self):
        h = self.host()
        h.standby_of, h.standby_endpoint = "plum", "203.0.113.8"
        with mock.patch.object(remote, "_on_record", return_value=True), \
                mock.patch.object(socket, "create_connection", side_effect=ConnectionRefusedError()):
            self.assertIn("192.168.9.9 refused", remote.tried(h)[1])

    def test_ssh_gave_an_address_error_before_the_name_error(self):
        stderr = (b"ssh: connect to host 192.168.0.9 port 22: Connection refused\n"
                  b"ssh: Could not resolve hostname fig.home: Name or service not known\n")
        with self.assertRaisesRegex(remote.Unreachable, "192.168.0.9 refused the SSH connection on port 22.") as got:
            remote._fail("core@fig.home", subprocess.CompletedProcess([], 255, b"", stderr))
        self.assertNotIn("fig.home", str(got.exception))

    def test_a_jump_hosts_probe_also_counts(self):
        h = self.host()
        self.enterContext(mock.patch.dict(os.environ, KIWI_SSH_JUMP="gate"))
        self.enterContext(mock.patch.object(remote, "_on_record", side_effect=lambda a, p: a == "192.168.9.9"))
        for code, error, words in ((124, b"", "timed out"), (1, b"bash: connect: Connection refused", "refused")):
            with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], code, b"", error)) as probe:
                target = remote.reach(h)
                self.assertTrue([c for c in probe.call_args_list if "/dev/tcp/192.168.9.9/22" in c.args[0][-1]])     # (what ssh makes of the name is asked too)
                with self.assertRaises(remote.Unreachable) as got:
                    remote._fail(target, subprocess.CompletedProcess([], 255, b"", b"channel 0: open failed: connect failed: Name or service not known"))
                self.assertIn("192.168.9.9", str(got.exception))
                self.assertIn(words, str(got.exception))

    def test_status_asks_with_a_limit(self):
        self.assertTrue(30 <= cli.STATUS_TIMEOUT <= 300)


class TestLanAnswer(suite.Base):
    def test_apply_and_status_say_what_the_known_address_answered(self):
        network = {"dhcp": False, "address": "192.168.2.30/24", "gateway": "192.168.2.1"}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {"network": network}}})
        self.enterContext(mock.patch.dict(os.environ, KIWI_SSH_JUMP=""))
        self.enterContext(mock.patch.object(connect, "resolves", return_value=False))
        self.enterContext(mock.patch.object(remote, "_on_record", side_effect=lambda a, p: a == "192.168.2.30"))
        self.enterContext(mock.patch.object(remote, "_lookup", return_value=[]))
        self.enterContext(mock.patch.object(socket, "create_connection", side_effect=ConnectionRefusedError()))
        for action in ("apply", "status"):
            with self.subTest(action=action):
                _, out, err = suite.TestManage.run_cli(self, action, f.path, "fig")
                self.assertIn("192.168.2.30 refused the SSH connection on port 22.", out + err)


if __name__ == "__main__":
    unittest.main()
