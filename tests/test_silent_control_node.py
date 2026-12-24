"""A control node that is off (backlog 424, 24 Dec 2026): its connection attempt ends after seconds, not after the time an
answer may take; a slow answer still gets its time."""
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import cli, controlsync, unlock, util  # noqa: E402


class SilentControlNode(unittest.TestCase):
    def test_every_way_to_it_connects_within_seconds(self):
        for url, address in (("https://control.x.internal", "192.0.2.1"), ("https://control.x.internal", None),
                             ("http://control.x.internal", None)):
            asked = []

            def no(at, timeout=None, *more):
                asked.append((at, timeout))
                raise socket.timeout("timed out")
            with self.subTest(url=url, address=address), mock.patch.object(controlsync.socket, "create_connection", no):
                with self.assertRaises(util.KiwiError):
                    controlsync.Api(url, address=address, verify=False).call("GET", "/api/status")
                self.assertEqual([t for _at, t in asked], [controlsync.CONNECT_TAKES])
                self.assertEqual(asked[0][0][0], address or "control.x.internal")

    def test_a_shorter_limit_stays_shorter(self):
        with mock.patch.object(controlsync.socket, "create_connection", side_effect=socket.timeout("timed out")) as dial:
            with self.assertRaises(util.KiwiError):
                controlsync.Api("http://control.x.internal").call("GET", "/", timeout=2)
        self.assertEqual(dial.call_args[0][1], 2)

    def test_a_slow_answer_gets_its_time(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)

        def slow():
            c, _ = srv.accept()
            c.recv(4096)
            time.sleep(0.6)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"a\": true}")
            c.close()
        threading.Thread(target=slow, daemon=True).start()
        with mock.patch.object(controlsync, "CONNECT_TAKES", 0.2):
            got = controlsync.Api("http://127.0.0.1:%d" % srv.getsockname()[1]).call("GET", "/", timeout=5)
        self.assertEqual(got, (200, {"a": True}))


class TangServersAway(unittest.TestCase):
    """An update while a machine's Tang servers are off (backlog 426): its boot system is brought up to date all the same."""
    def run_it(self, target, bound, ssh=True, fails=False):
        did, said = [], []
        h = mock.Mock(target=target, cfg={"unlock": {"ssh": ssh, "rings": ["home"]}})
        h.name = "lemonaide"

        def boot(_h, tgt, servers):
            did.append(("boot ssh", tgt, servers))
            if fails:
                raise util.KiwiError("no room")
        with mock.patch.object(unlock, "rings_bound", lambda *_a: bound), mock.patch.object(unlock, "_initramfs_ssh", boot), \
                mock.patch.object(unlock, "drop_standin", lambda *_a: did.append("standin")), \
                mock.patch.object(cli.remote, "run", lambda *_a, **_k: did.append("key only") or b""), \
                mock.patch.object(cli.util, "warn", said.append):
            cli.tang_away(h, "t", {"home": 1}, util.KiwiError("papaya: timed out"))
        return did, said

    def test_a_bound_machine_gets_its_boot_ssh(self):
        for target in ("ucore", "coreos", "debian", "armbian"):
            did, said = self.run_it(target, ["2"])
            self.assertEqual(did, [("boot ssh", "t", {"home": 1})], target)
            self.assertEqual(len(said), 1)
            self.assertIn("Clevis binding stays as it was", said[0])

    def test_one_that_was_never_bound_as_before(self):
        self.assertEqual(self.run_it("debian", [])[0], ["key only", ("boot ssh", "t", {"home": 1})])
        self.assertEqual(self.run_it("ucore", [])[0], ["standin"])

    def test_without_boot_ssh_nothing_is_put_there(self):
        self.assertEqual(self.run_it("ucore", ["2"], ssh=False)[0], [])

    def test_a_boot_system_that_was_not_updated_is_said(self):
        did, said = self.run_it("ucore", ["2"], fails=True)
        self.assertEqual(len(said), 2)
        self.assertIn("after a restart Unlock disk may not open it", said[1])


if __name__ == "__main__":
    unittest.main()
