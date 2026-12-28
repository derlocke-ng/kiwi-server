"""Install media kept as their difference from the stock image (kiwiserver/thin.py), and everything that reads them."""
import hashlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from kiwiserver import iso, lifecycle, netcup, thin  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

# what coreos-installer does with `-o -`: the stock image to its output, some places changed, the last one over its end
CUSTOMIZE = """
import sys
d = bytearray(open(sys.argv[-1], "rb").read())
d[70000:70005] = b"hello"; d[131070:131080] = b"0123456789"; d[-3:] = b"end"
sys.stdout.buffer.write(bytes(d) + b"and more")
"""


class Media(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name
        self.base = os.path.join(self.tmp, "stock.iso")
        with open(self.base, "wb") as f:
            f.write(os.urandom(5 * thin.STEP + 1234))
        self.out = os.path.join(self.tmp, "nashi", "nashi.iso")
        with open(self.base, "rb") as f:
            d = bytearray(f.read())
        d[70000:70005] = b"hello"
        d[131070:131080] = b"0123456789"
        d[-3:] = b"end"
        self.whole = bytes(d) + b"and more"

    def make(self):
        return thin.write([sys.executable, "-c", CUSTOMIZE, self.base], self.base, self.out)

    def test_the_same_bytes_and_hardly_any_room(self):
        path = self.make()
        self.assertEqual(path, self.out + ".thin")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)                  # it holds the machine's keys
        self.assertEqual(thin.find(self.out), path)
        self.assertEqual((thin.size(path), thin.name_of(path)), (len(self.whole), "nashi.iso"))
        self.assertEqual(thin.sha256(path), hashlib.sha256(self.whole).hexdigest())
        with thin.open_media(path) as f:
            self.assertEqual(f.read(), self.whole)
            for at, n in ((0, 10), (69998, 10), (131060, 40), (len(self.whole) - 12, 99), (3 * thin.STEP - 5, 2 * thin.STEP)):
                f.seek(at)
                self.assertEqual(f.read(n), self.whole[at:at + n], (at, n))
            f.seek(-4, os.SEEK_END)
            self.assertEqual(f.read(), b"more")
        own = sum(len(b) for _at, b in json.load(open(path))["ranges"])
        self.assertLess(own, len(self.whole))                                   # (pieces of 64 KB; of a real image, three)
        self.assertEqual(lifecycle.media_time(self.tmp, "nashi"), int(os.path.getmtime(path)))

    def test_without_its_stock_image_there_are_no_media(self):
        path = self.make()
        with open(self.base, "ab") as f:
            f.write(b"x")                                                       # another release took its place
        self.assertIsNone(thin.find(self.out))
        with self.assertRaisesRegex(KiwiError, "nashi.iso: the stock image .* make them again"):
            thin.open_media(path)
        os.remove(self.base)
        self.assertIsNone(thin.find(self.out))
        with open(self.base, "wb") as f:
            f.write(os.urandom(5 * thin.STEP + 1234))
        self.assertEqual(thin.find(self.make()[:-len(".thin")]), path)          # made again: read again
        self.assertTrue(thin.drop(self.out))
        self.assertFalse(os.path.exists(path))

    def test_a_replacement_stock_image_needs_a_new_check(self):
        from kiwiserver import install
        path = self.make()
        sha = thin.sha256(path)
        with install.checked_media(path, sha) as f:
            self.assertEqual(f.read(), self.whole)
        st = os.stat(self.base)
        with open(self.base, "r+b") as f:
            f.write(b"changed")
        os.utime(self.base, ns=(st.st_atime_ns, st.st_mtime_ns))
        with self.assertRaisesRegex(KiwiError, "again"):
            install.checked_media(path, sha)

    def test_a_tool_that_fails_leaves_nothing_behind(self):
        with self.assertRaisesRegex(KiwiError, r"failed \(exit 3\)\n  no such disk"):
            thin.write([sys.executable, "-c", "import sys; print('no such disk', file=sys.stderr); sys.exit(3)"], self.base, self.out)
        self.assertIsNone(thin.find(self.out))

    def test_a_control_node_keeps_them_thin_and_a_controller_whole(self):
        ran = []
        tc = types.SimpleNamespace(argv_for=lambda argv, mounts: [sys.executable, "-c", CUSTOMIZE, argv[-1]],
                                   run=lambda argv, mounts: (ran.append(argv), open(argv[-2], "wb").close()))
        os.makedirs(os.path.dirname(self.out))
        with mock.patch.dict(os.environ, {"KIWI_MEDIA_DIR": self.tmp}):
            iso.customized(tc, ["coreos-installer", "iso", "customize"], self.base, self.out, [])
        self.assertEqual((ran, os.listdir(os.path.dirname(self.out))), ([], ["nashi.iso.thin"]))
        with mock.patch.dict(os.environ):
            os.environ.pop("KIWI_MEDIA_DIR", None)
            iso.customized(tc, ["coreos-installer", "iso", "customize"], self.base, self.out, [])
        self.assertEqual(ran, [["coreos-installer", "iso", "customize", "-o", self.out, self.base]])
        self.assertEqual(os.listdir(os.path.dirname(self.out)), ["nashi.iso"])              # the thin ones are gone with it

    def test_a_hosting_provider_gets_the_whole_image(self):
        path, sent = self.make(), {}

        class Client(netcup.Client if hasattr(netcup, "Client") else object):
            def __init__(self):
                pass

            def api(self, *a, **kw):
                return {"presignedUrl": "https://store.example/x"}

            def user_id(self):
                return "1"

            def _http(self, method, url, data=None, headers=None):
                sent.update(body=data.read(), length=headers["Content-Length"])
                return 200, b""
        upload = next(v for k, v in vars(netcup).items() if isinstance(v, type) and hasattr(v, "upload_iso")).upload_iso
        upload(Client(), "key", path)
        self.assertEqual((sent["length"], sent["body"]), (str(len(self.whole)), self.whole))

    def test_it_reads_like_a_file(self):
        with thin.open_media(self.make()) as f:
            self.assertIsInstance(f, io.BufferedReader)
            got = b"".join(iter(lambda: f.read(100000), b""))
        self.assertEqual(got, self.whole)


if __name__ == "__main__":
    unittest.main()
