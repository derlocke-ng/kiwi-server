"""A machine switched off under an open SSH connection must not stop a look at every machine
(1 Dec 2026: the control page stayed on "Checking your machines…" while lemonaide was off)."""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import cli, remote  # noqa: E402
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

    def test_status_asks_with_a_limit(self):
        self.assertTrue(30 <= cli.STATUS_TIMEOUT <= 300)


if __name__ == "__main__":
    unittest.main()
