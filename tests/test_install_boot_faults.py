"""An install erases no disk that holds data, and a machine can open its disk at boot (backlog 642; an outside review, 28 Dec
2026). The scripts as they are made, run with stand-ins for the installer's and the machine's tools."""
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from kiwiserver import netboot
from kiwiserver.targets import debian
from test_kiwiserver import Base, VERSION, write


class TestTheInstallersFiles(Base):
    """Without its files the installer had no guard: a machine that was installed already was erased and installed again."""

    def setUp(self):
        super().setUp()
        self.t = tempfile.mkdtemp(prefix="kiwi-early-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.cd = os.path.join(self.t, "cdrom")
        for name, body in (("list-devices", "[ $1 = disk ] && echo /dev/kwa"), ("debconf-set", 'echo "$*" >> %s/set' % self.t),
                           ("sleep", "kill -9 $PPID"), ("poweroff", "exit 0"), ("logger", "exit 0"), ("modprobe", "exit 0"),
                           ("kill-all-dhcp", "exit 1"), ("netcfg", "echo the network again"),
                           ("fetch-url", 'cp %s/served "$2"' % self.t)):
            write(os.path.join(self.t, "bin", name), "#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(self.t, "bin", name), 0o755)

    def made(self, **host):
        f = self.fleet({"defaults": self.base_defaults(target="debian"), "hosts": {"d": host}})
        s = self.render(f, "d")
        return f.hosts["d"], debian.preseed(f.hosts["d"], VERSION), debian.iso_files(f.hosts["d"], s)

    def early(self, preseed, which):
        """What the installer runs of the preseed's `which`, and whether it goes on after it. It goes on after a command that
        fails, too (preseed_command: the error is shown, then the next step)."""
        line = next(ln for ln in preseed.splitlines()[::-1] if ln.startswith("d-i %s string " % which)).split(" string ", 1)[1]
        line = line.replace(debian.CDROM_DIR, self.cd).replace("/tmp/kiwi-server.tar", self.t + "/kiwi-server.tar")
        r = subprocess.run(["sh", "-c", "sh -c \"$1\"; [ $? = 137 ] || echo went on", "sh", line], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"]))
        return r.stdout

    def files(self, files, **over):
        shutil.rmtree(self.cd, ignore_errors=True)
        for name, text in dict({"guard.sh": files["guard.sh"][0], "media-id": "0123456789abcdef\n"}, **over).items():
            if text is not None:
                write(os.path.join(self.cd, name), text.replace(debian.CDROM_DIR, self.cd).replace("/tmp/kiwi-guard", self.t + "/mnt"))

    def test_no_disk_is_touched_without_the_guard(self):
        for disk in ("/dev/sda", "auto"):
            _h, ps, files = self.made(disk=disk)
            with self.subTest(disk=disk):
                self.files(files)
                self.assertIn("went on", self.early(ps, "partman/early_command"))
                self.files(files, **{"media-id": None})                                 # (the rendered files, on media of one's own)
                self.assertIn("went on", self.early(ps, "partman/early_command"))
                self.files(files, **{"guard.sh": None})
                self.assertNotIn("went on", self.early(ps, "partman/early_command"))
                self.files(files, **{"guard.sh": "exit 1\n"})
                self.assertNotIn("went on", self.early(ps, "partman/early_command"))
                self.files(files, **{"media-id": None})
                write(os.path.join(self.cd, "media-id", "x"), "")                       # there, and it cannot be read
                self.assertNotIn("went on", self.early(ps, "partman/early_command"))

    def test_a_netboot_install_without_its_files_stops(self):
        h, ps, files = self.made(disk="/dev/sda")
        folder = os.path.join(self.t, "files")
        for name, (text, _mode) in files.items():
            write(os.path.join(folder, name), text)
        sums = "".join("aaa  ./netboot/debian-installer/amd64/%s\n" % x for x in ("linux", "initrd.gz", "bootnetx64.efi", "grubx64.efi"))
        tc = mock.Mock(run=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, sums, ""))
        with mock.patch.object(netboot, "ca_hash", lambda pem: "0a0b0c0d"):
            piece = netboot.debian_piece(tc, h, ps, folder, self.t, "52:54:00:81:00:22", "https://192.0.2.30:8443", b"CA")
        own, served = piece["secret"]["preseed.cfg"].decode(), piece["secret"]["kiwi-server.tar"]
        for what, data, goes_on in (("all there", served, True), ("not there", None, False), ("cut off", served[:700], False), ("a page", b"<html>", False)):
            with self.subTest(what):
                shutil.rmtree(self.cd, ignore_errors=True)
                if data is None:
                    os.remove(os.path.join(self.t, "served"))
                else:
                    with open(os.path.join(self.t, "served"), "wb") as fh:
                        fh.write(data)
                said = self.early(own, "preseed/early_command")
                self.assertEqual(("went on" in said, "the network again" in said), (goes_on, goes_on))
        with tarfile.open(fileobj=io.BytesIO(served)) as t:
            self.assertIn("guard.sh", t.getnames())


if __name__ == "__main__":
    unittest.main()
