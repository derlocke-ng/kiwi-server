"""An install erases no disk that holds data, and a machine can open its disk at boot (backlog 642; an outside review, 28 Dec
2026). The scripts as they are made, run with stand-ins for the installer's and the machine's tools."""
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import yaml
from unittest import mock

from kiwiserver import cli, luks, netboot, opener, remote, roles as rolesmod, selfunlock, tangkeys, unitsh, unlock, util
from kiwiserver.targets.debian import install as debian
from kiwiserver.toolchain import Toolchain
from kiwiserver.util import KiwiError
from test_kiwiserver import Base, VERSION, write
from test_unlock_hardening import Machine, image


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

    def test_partman_sizes_only_the_new_header(self):
        path = self.t + "/crypto-base.sh"
        fmt = "/sbin/cryptsetup -c $cipher-$iv -h $hash -s $size luksFormat $device $pass"
        other = "/sbin/cryptsetup -d $pass luksOpen $device $mapping"
        for settings in ({}, {"encrypt": True}, {"partitioning": "crypto"}):
            _, ps, files = self.made(debian=settings)
            self.files(files)
            write(path, fmt + "\n" + other)
            for _ in range(2):
                self.early(ps.replace("/lib/partman/lib/crypto-base.sh", path), "partman/early_command")
                want = fmt.replace("luksFormat", "luksFormat --luks2-metadata-size 64k --luks2-keyslots-size 16646144") if settings else fmt
                self.assertEqual(util.read_text(path), want + "\n" + other)

    def test_an_unknown_partman_format_is_left_alone_and_reported(self):
        _, ps, files = self.made(debian={"encrypt": True})
        self.files(files)
        path = self.t + "/crypto-base.sh"
        other = "/sbin/cryptsetup luksFormat --hw-opal-only $device $pass"
        write(path, other)
        write(self.t + "/bin/logger", '#!/bin/sh\necho "$*"\n')
        line = self.early(ps.replace("/lib/partman/lib/crypto-base.sh", path), "partman/early_command")
        self.assertIn("This installer could not set the LUKS metadata size. It will use its own default.", line)
        self.assertEqual(util.read_text(path), other)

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
                self.files(files, **{"media-id": ""})                                   # there, and cut short
                self.assertNotIn("went on", self.early(ps, "partman/early_command"))

    def test_autoinstall_stops_if_the_answers_or_guard_change(self):
        from kiwiserver.targets.ubuntu import install
        for disk in ("/dev/sda", "auto"):
            f = self.fleet({"defaults": self.base_defaults(target="ubuntu", disk=disk), "hosts": {"d": {}}})
            h = f.hosts["d"]
            answers = install.answers(h)
            cmd, = yaml.safe_load(answers)["autoinstall"]["early-commands"]
            cmd[-1] = cmd[-1].replace("/cdrom", self.cd)
            files = install.payload(h, self.render(f, "d"), answers)
            for name, (body, _) in files.items():
                write(os.path.join(self.cd, "kiwi-server", name), body)
            write(os.path.join(self.cd, "autoinstall.yaml"), answers)
            for name in ("autoinstall.yaml", "kiwi-server/guard.py", "kiwi-server/disk", "kiwi-server/SHA256SUMS"):
                path = os.path.join(self.cd, name)
                original = util.read_text(path)
                os.remove(path)
                for missing in (True, False):
                    if not missing:
                        write(path, "exit(0)\n")
                    with self.subTest(disk=disk, name=name, missing=missing):
                        r = subprocess.run(cmd, capture_output=True, text=True)
                        self.assertNotEqual(r.returncode, 0)
                        self.assertNotIn("Traceback", r.stderr)
                write(path, original)

    def test_a_netboot_install_without_its_files_stops(self):
        h, ps, files = self.made(disk="/dev/sda")
        folder = os.path.join(self.t, "files")
        for name, (text, _mode) in files.items():
            write(os.path.join(folder, name), text)
        sums = "".join("aaa  ./netboot/debian-installer/amd64/%s\n" % x for x in ("linux", "initrd.gz", "bootnetx64.efi", "grubx64.efi"))
        tc = mock.Mock()
        with mock.patch.object(netboot.isomod, "debian_sums", return_value=sums), mock.patch.object(netboot, "ca_hash", lambda pem: "0a0b0c0d"):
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

    def test_autoinstall_boot_uses_the_same_interface_as_the_installer(self):
        from kiwiserver.targets.ubuntu import install, netplan
        for dhcp in (True, False):
            network = dict(interface="enp2s0", dhcp=dhcp, address="192.168.1.9/24", gateway="192.168.1.1")
            f = self.fleet({"defaults": self.base_defaults(target="ubuntu"), "hosts": {"d": {"network": network}}})
            profile = yaml.safe_load(install.answers(f.hosts["d"]))["autoinstall"]["network"]
            self.assertEqual(list(profile["ethernets"]), ["enp2s0"])
            self.assertIn("enp2s0:" + ("dhcp" if dhcp else "none"), netplan.cmdline(profile))

    def test_debians_boot_system_takes_the_interface_the_settings_name(self):
        """Its media took the default route's: with several cards, or none with a route yet, its Boot SSH came up on another one."""
        for named, route, want in (("enp2s0", "default via 192.168.1.1 dev enp1s0 proto dhcp", "enp2s0"), ("enp2s0", "", "enp2s0"),
                                   (None, "default via 192.168.1.1 dev enp1s0 proto dhcp", "enp1s0")):
            with self.subTest(named=named, route=route):
                f = self.fleet({"defaults": self.base_defaults(target="debian"), "hosts": {"d": {
                    "debian": {"encrypt": True}, "unlock": {"ssh": True},
                    "network": dict({"dhcp": False, "address": "192.168.1.9/24", "gateway": "192.168.1.1"}, **({"interface": named} if named else {}))}}})
                h = f.hosts["d"]
                self.assertEqual(h.validate(self.roles), [])
                late = debian.late_script(h).splitlines()
                part = "\n".join(late[next(i for i, ln in enumerate(late) if ln.startswith("dev=")):next(i for i, ln in enumerate(late) if "s/IFACE/" in ln) + 1])
                write(os.path.join(self.tmp, "S", "kiwi-unlock-ip"), debian.iso_files(h, "#!/bin/sh\n")["kiwi-unlock-ip"][0])
                os.makedirs(os.path.join(self.tmp, "T/etc/initramfs-tools/conf.d"), exist_ok=True)
                r = subprocess.run(["sh", "-euc", "ip() { echo '%s'; }\nS=%s/S T=%s/T\n%s" % (route, self.tmp, self.tmp, part)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(util.read_text(os.path.join(self.tmp, "T/etc/initramfs-tools/conf.d/kiwi-unlock")),
                                 "IP=192.168.1.9::192.168.1.1:255.255.255.0::%s:off\n" % want)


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


class TestSelfUnlockOnEveryKernel(Machine, unittest.TestCase):
    def test_each_kernels_boot_system_can_ask_the_tpm(self):
        """Self-unlock made the newest kernel's boot system only: a machine that starts another one (an Armbian board, a kernel
        chosen in its menu) waited for its LUKS password though Self-unlock was said to be on."""
        m = self.debian()
        for kernel in ("6.1", "6.12"):
            write(m.path("boot", "initrd.img-" + kernel), "etc\n")
        script = "set -eu\n" + unitsh.PRELUDE + selfunlock.install_text(mock.Mock(target="debian")).split(unitsh.PRELUDE, 1)[1].split("install -d /usr/local/sbin", 1)[0]
        self.assertNotIn(b"no ", m.run(script))
        self.assertNotEqual(image(m, "6.1"), ["etc"])                                       # (made anew, the older one's too)
        now = [f for f in image(m, "6.12") if f.startswith("etc/kiwi-boot/")]
        self.assertTrue(now)
        self.assertEqual([f for f in image(m, "6.1") if f.startswith("etc/kiwi-boot/")], now)
        built = util.read_text(m.path("state", "built"))
        self.assertNotIn(b"no ", m.run(script))                                             # asked again: nothing made
        self.assertEqual(util.read_text(m.path("state", "built")), built)
        # an older kernel's that cannot be made is no reason against it; the one it starts by default is
        for kernel, want in (("6.1", False), ("6.12", True)):
            m = self.debian()
            write(m.path("state", "full-" + kernel), "")
            self.assertEqual(b"no initramfs\n" in m.run(script), want, kernel)
        # a board whose link stays on another kernel: its image is there, and the board starts the other one
        for said, want in (("image 6.12 ok", False), ("image 6.12 ok\\nimage 6.12 failed 9 9 - link", True), ("image 6.1 ok", True)):
            cut = script.replace("said=$(boot_images", "boot_images() { printf '%s\\nimage-boots 6.12\\n'; }\nsaid=$(boot_images" % said)
            self.assertNotEqual(cut, script)
            self.assertEqual(b"no initramfs\n" in self.debian().run(cut), want, said)


if __name__ == "__main__":
    unittest.main()
