"""Install media made by the control node and fetched here (backlog 150): a Flatpak and a fresh computer have none of the programs
that make them, and "Make install media" asked for podman."""
import argparse
import hashlib
import http.server
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver  # noqa: E402,F401
import test_master_updates  # noqa: E402
from kiwiserver import cli, controlsync, install, util  # noqa: E402

DATA = os.urandom(3 * (1 << 20) + 17)
SHA = hashlib.sha256(DATA).hexdigest()


class Node(http.server.BaseHTTPRequestHandler):
    """The control node's GET /api/machines/NAME/media: whole, from where it broke off, or breaking off (`breaks` times)."""
    breaks, asked, data, sha = 0, [], DATA, SHA

    def do_GET(self):
        c = type(self)
        rng = self.headers.get("Range")
        c.asked.append((rng, self.headers.get("If-Range"), self.headers.get("Authorization")))
        start = int(rng[6:-1]) if rng and self.headers.get("If-Range") == '"%s"' % c.sha else 0
        body = c.data[start:]
        self.send_response(206 if start else 200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-SHA256", c.sha)
        self.end_headers()
        if c.breaks:
            c.breaks -= 1
            self.wfile.write(body[:1 << 20])
            self.wfile.flush()
            self.connection.close()
            return
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestFetch(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.multiple(Node, breaks=0, asked=[], data=DATA, sha=SHA))
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.api = controlsync.Api("http://127.0.0.1:%d" % self.srv.server_port)
        self.api.token = "tok"
        self.dest = os.path.join(self.tmp, "papaya", "papaya.iso")

    def test_whole(self):
        said = []
        self.assertEqual(self.api.fetch("/m", self.dest, lambda got, size: said.append((got, size))), len(DATA))
        with open(self.dest, "rb") as fh:
            self.assertEqual(fh.read(), DATA)
        self.assertEqual(os.stat(self.dest).st_mode & 0o777, 0o600)         # (they hold a machine's SSH host key)
        self.assertEqual(said[-1], (len(DATA), len(DATA)))
        self.assertEqual(Node.asked[0][2], "Bearer tok")
        self.assertEqual(os.listdir(os.path.dirname(self.dest)), ["papaya.iso"])

    def test_it_goes_on_where_it_broke_off(self):
        Node.breaks = 2
        self.assertEqual(self.api.fetch("/m", self.dest), len(DATA))
        with open(self.dest, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), SHA)
        self.assertEqual(len(Node.asked), 3)
        self.assertEqual(Node.asked[1][1], '"%s"' % SHA)

    def test_a_file_that_is_not_the_one_named_is_not_kept(self):
        Node.sha = "0" * 64
        with self.assertRaises(util.KiwiError):
            self.api.fetch("/m", self.dest)
        Node.sha, Node.breaks = SHA, 99
        with self.assertRaises(util.KiwiError):
            self.api.fetch("/m", self.dest, tries=2)
        self.assertEqual(os.listdir(os.path.dirname(self.dest)), [])


class TestWhoMakesThem(test_master_updates.Base):
    def ask(self, tools=False, runtime=None, joined=True, on_node=False):
        f, made = self.fleet(), []

        def build(fleet_dir, fleet_name, action, hosts, key):
            self.assertEqual(action, "build")
            made.append((fleet_name, hosts[0]))
            return True
        # The download puts .bare beside the ISO only when the control node's record says so.
        api = mock.Mock()
        rec = dict(install.disks(f.hosts["papaya"]), sha256=SHA, id="fresh", bare=True)
        api.call.return_value = (200, dict(state="ready", file="papaya.iso", sha256=SHA, media_id="fresh", install=rec))
        api.fetch.side_effect = lambda path, dest, progress: util.write_bytes(dest, DATA) or len(DATA)
        args = argparse.Namespace(fleet=f.path, hosts=["papaya"], on_node=on_node, output_dir=os.path.join(self.tmp, "out"))
        with mock.patch.object(cli, "make_tc", lambda _a: mock.Mock(runtime=lambda: runtime)), \
                mock.patch.object(cli.util, "which", lambda t: "/usr/bin/" + t if tools else None), \
                mock.patch.object(controlsync, "remote_of", lambda d: {"url": "x"} if joined else None), \
                mock.patch.object(controlsync, "run_api", build), mock.patch.object(controlsync, "api_for", return_value=(api, None)), \
                mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": ""}):
            return cli.build_on_node(args), made

    def test_who(self):
        self.assertEqual(self.ask(), (True, [("fleet.yaml", "papaya")]))            # nothing here: the node
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "out", "papaya", "papaya.iso.bare")))
        for kw in ({"tools": True}, {"runtime": "podman"}, {"joined": False}):      # here, as ever
            self.assertEqual(self.ask(**kw), (False, []), kw)
        with self.assertRaises(util.KiwiError):
            self.ask(joined=False, on_node=True)


if __name__ == "__main__":
    unittest.main()
