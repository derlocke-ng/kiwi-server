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

from kiwiserver import cli, luks, netboot, opener, remote, roles as rolesmod, tangkeys, unlock, util
from kiwiserver.targets import debian
from kiwiserver.toolchain import Toolchain
from kiwiserver.util import KiwiError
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


class TestTheFirstBoot(Base):
    def test_no_tang_server_is_forwarded_before_the_first_apply(self):
        """Its boot system's host key is on nobody's record then: whoever answered at its address got the way to the Tang server."""
        d = self.base_defaults(network={"dhcp": False, "gateway": "192.168.2.1", "dns": ["9.9.9.9"]})
        node = {"vpn_ip": "10.8.0.9", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}
        f = self.fleet({"defaults": d, "hosts": {
            "papaya": {"network": {"address": "192.168.2.30/16"}, "disk": "/dev/sda", "role": "node",
                       "node": dict(node, modules=["vpn-client", "reverse-proxy", "tang"])},
            "lychee": {"target": "debian", "network": {"address": "192.168.2.61/16"}, "disk": "/dev/sda", "debian": {"encrypt": True},
                       "unlock": {"rings": ["infra"], "via": {"infra": "http://127.0.0.1:7500"}, "ssh": True},
                       "role": "node", "node": dict(node, preset="minimal")}}})
        h = f.hosts["lychee"]
        write(luks.once_file(h), "onetimekey\n")
        self.assertTrue(luks.at_first_boot(h))
        servers = unlock.ring_servers(f, lambda x: rolesmod.resolve_settings(self.roles[x.role], x, self.ms))
        ran = []

        def runner(argv, input=None, **kw):
            ran.append((argv, input))
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        now = iter(range(0, 10 ** 6, 50))
        with mock.patch.object(remote, "_answers", lambda *a, **k: True):
            with self.assertRaisesRegex(KiwiError, "no Tang server is forwarded to it before its first apply"):
                unlock.open_disk(h, servers, runner=runner, clock=lambda: next(now), sleep=lambda s: None)
            self.assertEqual(ran, [])
            self.assertTrue(unlock.type_key(h, runner=runner, sleep=lambda s: None))         # the one-time password goes as before
        self.assertEqual([x[1] for x in ran], [b"onetimekey"])
        self.assertFalse([a for a in ran[0][0] if "7500" in a])
        # Unlock disk of such a machine: its one-time password, at once
        typed = []
        with mock.patch.object(tangkeys, "let", lambda *a, **k: {"lychee": ["infra"]}), mock.patch.object(remote, "_answers", lambda *a, **k: True), \
                mock.patch.object(unlock, "waiting_place", lambda *a, **k: ("192.168.2.61", 2222, None)), \
                mock.patch.object(unlock, "type_key", lambda host, **k: typed.append(host.name)):
            cli.unlock_disks(f, servers, ["lychee"], timeout=1)
        self.assertEqual(typed, ["lychee"])

    def test_ucore_that_a_tang_server_is_forwarded_to_starts_with_its_tpm_first(self):
        """It restarts twice on its way to uCore, before the apply that brings Boot SSH: with no way to a Tang server and no
        LUKS password it waited at the first restart for good."""
        tang = [{"url": "http://127.0.0.1:7500", "thp": "thp", "adv": "{}"}]
        for target, via, want in (("ucore", {"home": "http://127.0.0.1:7500"}, "tpm2"), ("ucore", {}, "tang"),
                                  ("coreos", {"home": "http://127.0.0.1:7500"}, "tang")):
            with self.subTest(target=target, via=via):
                f = self.fleet({"defaults": self.base_defaults(target=target, admin={"user": "core", "password": "pw", "ssh_keys": ["ssh-ed25519 AAAA x"]}),
                                "hosts": {"fig": {"role": "bare", "network": {"dhcp": False, "address": "192.168.2.61/24", "gateway": "192.168.2.1"},
                                                  "unlock": {"rings": ["home"], "via": via}}}})
                r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out-" + target + str(len(via))), Toolchain(mode="native"), self.ms)
                with mock.patch.object(unlock, "pins", lambda host, servers: tang), \
                        mock.patch.object(unlock, "ring_servers", lambda *a: {}):
                    r._render(f.hosts["fig"])
                luks_of = cli.coreos_t.build_butane(f.hosts["fig"], "echo role\n")["boot_device"]["luks"]
                self.assertEqual(sorted(k for k in luks_of if k in ("tang", "tpm2")), [want])


class TestTheOpener(unittest.TestCase):
    """The machine on site that opens the way for one that waits at boot for its Tang server (opener.SCRIPT), against OpenSSH's own
    look-up of a host key: under HostKeyAlias as it is, else [address]:port, and the bare address on port 22."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="kiwi-opener-")
        self.addCleanup(shutil.rmtree, self.t, True)
        tools = {"timeout": 'shift; [ "$1" = bash ] && exit 0; exec "$@"', "logger": 'echo "$*" >> %s/log' % self.t, "flock": "exit 0",
                 "ssh-keyscan": 'echo "# $5:22 SSH-2.0"; echo "$5 ssh-ed25519 $(cat %s/shows)"' % self.t,
                 "ssh": 'alias=; port=; for a; do case $prev in -p) port=$a ;; esac; case $a in HostKeyAlias=*) alias=${a#*=} ;; root@*) at=${a#root@} ;; esac; prev=$a; done\n'
                        '[ -n "$alias" ] || { alias=$at; [ "$port" = 22 ] || alias="[$at]:$port"; }\n'
                        'grep -qxF "$alias ssh-ed25519 $(cat %s/shows)" %s/known_hosts || { echo "refused $at" >> %s/ssh; exit 255; }\n'
                        'echo "in $at $port" >> %s/ssh; exit 255' % ((self.t,) * 4)}
        for name, body in tools.items():
            write(os.path.join(self.t, "bin", name), "#!/bin/bash\n%s\n" % body)
            os.chmod(os.path.join(self.t, "bin", name), 0o755)

    def look(self, port, shows, known="AAAAboot"):
        for name in ("log", "ssh"):
            write(os.path.join(self.t, name), "")
        write(os.path.join(self.t, "shows"), shows)
        write(os.path.join(self.t, "targets"), "fig 192.0.2.7 %d 7500 127.0.0.1:7500\n" % port)
        write(os.path.join(self.t, "known_hosts"), "[192.0.2.7]:%d ssh-ed25519 %s\n" % (port, known) if known else "")
        sh = opener.SCRIPT.replace(opener.DIR, self.t).replace("/run/kiwi-opener.lock", self.t + "/lock")
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"]))
        self.assertEqual(r.stderr, "")
        return util.read_text(os.path.join(self.t, "ssh")), util.read_text(os.path.join(self.t, "log"))

    def test_it_opens_a_coreos_machine_and_a_debian_one(self):
        for port in (22, 2222):
            got, log = self.look(port, "AAAAboot")
            self.assertEqual(got, "in 192.0.2.7 %d\n" % port)
            self.assertIn("fig waits at 192.0.2.7", log)

    def test_a_coreos_machine_that_runs_is_left_alone(self):
        for known in ("AAAAboot", ""):
            self.assertEqual(self.look(22, "AAAArunning", known), ("", ""))                # (its running system has port 22 too, with another key)
        self.assertEqual(self.look(2222, "AAAAother")[0], "refused 192.0.2.7\n")           # Debian's boot port with a key that is not on record


if __name__ == "__main__":
    unittest.main()
