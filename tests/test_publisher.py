"""Install downloads. Give curl local bytes, and gpgv real signatures made here with throwaway keys."""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from kiwiserver import iso, netboot, util  # noqa: E402
from kiwiserver.targets import armbian  # noqa: E402
from kiwiserver.toolchain import Toolchain  # noqa: E402


class Downloads(unittest.TestCase):
    def setUp(self):
        self.cache = self.enterContext(tempfile.TemporaryDirectory())
        self.tc = Toolchain("native")
        self.urls, self.calls = {}, []
        run = self.tc.run

        def fetch(argv, **kw):
            if argv[0] != "curl":
                return run(argv, **kw)
            url = argv[-1]
            self.calls.append(url)
            if "-w" in argv:
                return subprocess.CompletedProcess(argv, 0, self.redirect, "")
            if url not in self.urls:
                if kw.get("check", True):
                    raise util.KiwiError("missing " + url)
                return subprocess.CompletedProcess(argv, 22, "", "")
            data = self.urls[url]
            if "-o" in argv:
                util.write_bytes(argv[argv.index("-o") + 1], data)
                data = b""
            return subprocess.CompletedProcess(argv, 0, data.decode(), "")
        self.tc.run = fetch
        self.enterContext(mock.patch.object(iso, "LAN_CACHE", None))

    def test_manual_images(self):
        for build, key, end in ((iso.debian_base_iso, "iso", "iso"), (armbian.base_image, "image", "img.xz")):
            url = self.redirect = "https://example.org/mine." + end
            self.urls[url] = b"by hand"
            cfg = {key + "_url": url}
            with mock.patch.object(util, "warn") as warn, mock.patch.object(iso, "through_cache") as lan:
                path = build(self.tc, cfg, self.cache)
                warn.assert_called_once()
                self.assertIn("unchecked", warn.call_args.args[0])
                lan.assert_not_called()
            self.assertEqual(util.read_bytes(path), b"by hand")
            cfg[key + "_sha256"] = hashlib.sha256(b"by hand").hexdigest()
            with mock.patch.object(util, "warn") as warn:
                self.assertEqual(path, build(self.tc, cfg, self.cache))
                warn.assert_not_called()
            cfg[key + "_sha256"] = "0" * 64
            with self.assertRaisesRegex(util.KiwiError, "checksum"):
                build(self.tc, cfg, self.cache)

    def test_a_sum_beside_an_image_of_ones_own_finds_a_broken_download(self):
        url = self.redirect = "https://example.org/mine.img.xz"
        self.urls[url] = b"by hand"
        self.urls[url + ".sha"] = (hashlib.sha256(b"by hand").hexdigest() + "  mine.img.xz\n").encode()
        with mock.patch.object(util, "warn"):
            self.assertEqual(util.read_bytes(armbian.base_image(self.tc, {"image_url": url}, self.cache)), b"by hand")
            self.urls[url + ".sha"] = b"0" * 64
            with self.assertRaisesRegex(util.KiwiError, "checksum"):
                armbian.base_image(self.tc, {"image_url": url}, self.cache)
            self.urls[url + ".sha"] = b"<html>not here</html>"
            armbian.base_image(self.tc, {"image_url": url}, self.cache)

    def test_a_file_supplied_by_hand_needs_no_download(self):
        for build, key in ((iso.debian_base_iso, "iso"), (armbian.base_image, "image")):
            path = os.path.join(self.cache, "my-" + key)
            util.write_bytes(path, b"my own")
            cfg = {key + "_url": path}
            with mock.patch.object(util, "warn") as warn:
                self.assertEqual(build(self.tc, cfg, self.cache), path)
                warn.assert_called_once()
            cfg[key + "_sha256"] = util.sha256_file(path)
            self.assertEqual(build(self.tc, cfg, self.cache), path)
            util.write_bytes(path, b"changed")
            with self.assertRaisesRegex(util.KiwiError, "checksum"):
                build(self.tc, cfg, self.cache)
        self.assertFalse(self.calls)

    def test_tools(self):
        self.assertIn("gpgv", Toolchain().status())
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for name in ("container/Dockerfile", "container/Containerfile.control"):
            self.assertIn("gpgv --version", util.read_text(os.path.join(root, name)))
        # A user install on a computer without gpgv. Only a stand-in for podman sees the build command.
        for name in ("bash", "python3", "dirname", "basename", "realpath", "mkdir", "rm", "cp", "find", "install"):
            os.symlink(shutil.which(name), os.path.join(self.cache, name))
        util.write_text(os.path.join(self.cache, "podman"), '#!/bin/sh\necho "$@" >> "$HOME/calls"\n[ "$1" = build ]\n', 0o755)
        env = dict(HOME=self.cache, PATH=self.cache, KIWI_GUI="0", KIWI_SCOPE="user")
        r = subprocess.run(["bash", os.path.join(root, "install.sh")], env=env, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("build -t localhost/kiwi-server-toolchain", util.read_text(os.path.join(self.cache, "calls")), r.stderr)
        for publisher in ("armbian", "debian-archive", "debian-cd"):
            name = publisher + ".gpg"
            self.assertEqual(util.read_bytes(os.path.join(self.cache, ".local/lib/kiwi-server/kiwiserver/keys", name)),
                             util.read_bytes(os.path.join(iso.KEYS, name)))


@unittest.skipUnless(all(shutil.which(x) for x in ("gpg", "gpgv", "gpg-agent")), "GnuPG not installed")
class Signed(unittest.TestCase):
    setUp = Downloads.setUp

    @classmethod
    def setUpClass(cls):
        cls.home = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.gpg = ["gpg", "--homedir", cls.home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "",
                   "--agent-program", shutil.which("gpg-agent")]
        for who in ("Debian", "Armbian"):
            subprocess.run(cls.gpg + ["--quick-gen-key", who, "ed25519", "sign", "0"], check=True, capture_output=True)
            data = subprocess.check_output(cls.gpg + ["--export", who])
            for name in (("debian-cd", "debian-archive") if who == "Debian" else ("armbian",)):
                util.write_bytes(os.path.join(cls.home, name + ".gpg"), data)
        cls.enterClassContext(mock.patch.object(iso, "KEYS", cls.home))

    def sign(self, data, who="Debian", clear=False):
        return subprocess.check_output(self.gpg + ["-u", who, "--output", "-", "--clearsign" if clear else "--detach-sign"], input=data)

    def test_iso_signed_before_cache_or_lan(self):
        base, name = iso.DEBIAN_BASE % "amd64", "debian-amd64-netinst.iso"
        sums = ("%s  %s\n" % (hashlib.sha256(b"iso").hexdigest(), name)).encode()
        self.urls[base + "SHA256SUMS"] = sums
        self.urls[base + name] = b"iso"
        def build():
            return iso.debian_base_iso(self.tc, {}, self.cache)
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            build()
        self.urls[base + "SHA256SUMS.sign"] = self.sign(sums)
        self.assertEqual(util.read_bytes(build()), b"iso")
        self.urls[base + "SHA256SUMS.sign"] = self.sign(sums, "Armbian")
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            build()
        self.urls[base + "SHA256SUMS.sign"] = self.sign(sums)
        self.urls[base + "SHA256SUMS"] += b"extra\n"
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            build()
        with mock.patch.object(util, "which", return_value=None), self.assertRaisesRegex(util.KiwiError, "gpgv"):
            build()

    def test_netboot_sums_from_a_mirror(self):
        root = "https://mirror.example/debian/dists/trixie/"
        rel = "main/installer-amd64/current/images/SHA256SUMS"
        host = types.SimpleNamespace(cfg={"debian": {"mirror": "mirror.example", "release": "trixie"}})
        data = b"no installer here\n"
        release = ("Codename: trixie\nSHA256:\n %s %d %s\n" % (hashlib.sha256(data).hexdigest(), len(data), rel)).encode()
        self.urls[root + rel] = data
        def piece():
            return netboot.debian_piece(self.tc, host, "", self.cache, self.cache, "", "", b"")
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            piece()
        self.urls["https://deb.debian.org/debian/dists/trixie/InRelease"] = self.sign(release, clear=True)
        with self.assertRaisesRegex(util.KiwiError, "names no netboot"):
            piece()
        self.urls[root + "InRelease"] = self.sign(release, "Armbian", clear=True)
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            piece()
        self.urls[root + "InRelease"] = self.sign(release, clear=True)
        self.urls[root + rel] += b"extra"
        with self.assertRaisesRegex(util.KiwiError, "checksum"):
            piece()

    def test_armbian_checks_the_image_even_on_a_cache_hit(self):
        cfg = {"board": "odroidn2", "release": "trixie", "branch": "current", "variant": "minimal"}
        url = self.redirect = "https://mirror.example/arm.img.xz"
        own = armbian.download_url(cfg)
        self.urls[url] = b"image"
        self.urls[url + ".sha"] = hashlib.sha256(b"image").hexdigest().encode()
        def build():
            return armbian.base_image(self.tc, cfg, self.cache)
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            build()
        self.assertFalse(os.path.exists(os.path.join(self.cache, "arm.img.xz")))
        self.urls[own + ".asc"] = self.sign(b"image", "Armbian")
        self.assertEqual(util.read_bytes(build()), b"image")
        self.urls[url + ".asc"] = self.sign(b"other", "Armbian")
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            build()
        self.urls[url] = b"other"
        self.urls[url + ".sha"] = hashlib.sha256(b"other").hexdigest().encode()
        self.urls[url + ".asc"] = self.sign(b"image", "Armbian")
        with self.assertRaisesRegex(util.KiwiError, "signature"):
            build()


if __name__ == "__main__":
    unittest.main()
