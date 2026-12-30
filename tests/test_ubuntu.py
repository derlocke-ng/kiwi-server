"""Offline checks for Ubuntu Server. Never partition a device or fetch an image."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml
from kiwi_test import checkout as setUpModule  # noqa: F401

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from kiwiserver import addflow, cli, config, form, iso, luks, roles, targets, util
from test_target_golden import KEY, STATIC


class Machine(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.system = targets.get("ubuntu")
        self.assertEqual(self.system.NAME, "ubuntu")

    def host(self, **kw):
        defaults = dict(target="ubuntu", disk="auto", admin=dict(user="kiwi", ssh_keys=[KEY]))
        h = config.Fleet(str(self.root / "fleet.yaml"), dict(defaults=defaults, hosts={"lime": kw})).hosts["lime"]
        util.write_text(str(self.root / "secrets/unlock_ed25519"), "test only", 0o600)
        util.write_text(str(self.root / "secrets/unlock_ed25519.pub"), KEY + "\n")
        return h

    def render(self, h):
        out = self.system.media.render(None, h, "PRIVATE ROLE", "test")
        self.assertEqual((out["autoinstall"][1], out["files"][1]), (0o600, 0o700))
        return yaml.safe_load(out["autoinstall"][0])["autoinstall"], out["files"][0]


class Installer(Machine):
    def test_choice(self):
        label = "Ubuntu Server 26.04 LTS (untried on real hardware)"
        self.assertEqual(form.TARGETS["ubuntu"], label)
        self.assertEqual(dict(addflow.OS_CHOICES)["ubuntu"], label)
        self.assertEqual(self.system.SETUP_LABEL, label)
        self.assertIn(label, config.TARGETS["ubuntu"])
        for way in ("bare", "media"):
            choice = next(f for f in addflow.fields(way) if f["name"] == "target")
            self.assertEqual(choice["choices"][-1], {"value": "ubuntu", "label": label, "untested": True})
            self.assertFalse(any("untested" in item for item in choice["choices"][:-1]))
        self.assertIn("ubuntu", targets.add_names())
        self.assertFalse(self.system.ADOPT or self.system.NETBOOT)
        self.assertEqual(self.host().validate(roles.discover()), [])
        lines, serve = self.system.setup_fields([], "house", as_is=False)
        self.assertTrue(serve)
        self.assertIn("    ubuntu: { encrypt: true }", lines)
        self.assertIn("rings: [house]", lines[-1])
        self.assertEqual(self.system.media.TOOLS, ("xorriso",))
        self.assertFalse(self.system.noswap({}))

    def test_admin_access(self):
        h = self.host(admin=dict(ssh_port=2222), network=dict(STATIC, address="192.0.2.10"))
        a, files = self.render(h)
        self.assertIn("Port 2222\n", files["sshd-kiwi.conf"][0])
        self.assertEqual(a["network"]["ethernets"]["eth0"]["addresses"], ["192.0.2.10/24"])
        late = files["late.sh"][0]
        self.assertIn("inside sh -ec 'sh /root/kiwi-boot.sh < /root/kiwi-boot.keys'", late)
        self.assertIn('rm -f $T/root/kiwi-boot.keys', late)
        with self.assertRaises(util.KiwiError):
            self.system.setup_fields([], "", as_is=False, arch="arm64")

    def test_bad_settings(self):
        for bad in (dict(ubuntu=dict(arch="arm64")), dict(admin=dict(user="root")),
                    dict(ubuntu=dict(release="24.04")), dict(ubuntu=dict(encrypt="no")),
                    dict(network=dict(interface="*")), dict(ubuntu=dict(iso_url=67, iso_sha256="b" * 64)),
                    dict(ubuntu=dict(packages=[123])), dict(disk="/dev/sda "), dict(ubuntu=dict(passphrase="bad\nline")),
                    dict(ubuntu=dict(packages=["--allow-unauthenticated"])),
                    dict(ubuntu=dict(encrypt=False), unlock=dict(rings=["home"])),
                    dict(install=dict(over_vpn=True))):
            with self.subTest(bad=bad):
                self.assertTrue(self.host(**bad).validate(None))

    def test_plain(self):
        h = self.host(ubuntu=dict(encrypt=False, packages=["htop"]), keyboard="de", timezone="Europe/Berlin")
        a, files = self.render(h)
        self.assertEqual((a["version"], a["shutdown"], a["updates"]), (1, "poweroff", "security"))
        self.assertEqual((a["locale"], a["keyboard"]["layout"], a["timezone"]), ("en_US.UTF-8", "de", "Europe/Berlin"))
        self.assertIn("htop", a["packages"])
        self.assertNotIn("snaps", a)
        self.assertEqual(a["identity"], dict(username="kiwi", hostname="lime", password="!"))
        self.assertEqual(a["ssh"], {"authorized-keys": [KEY], "install-server": True, "allow-pw": False})
        self.assertTrue(next(iter(a["network"]["ethernets"].values()))["dhcp4"])
        self.assertFalse(any(x["type"] == "dm_crypt" for x in a["storage"]["config"]))
        self.assertFalse(luks.one_time_key(h))
        self.assertNotIn("luks.key", files)
        self.assertIn("switches off", "\n".join(self.system.media.instructions(h, "auto")))

    def test_encrypted(self):
        h = self.host(ubuntu=dict(encrypt=True), network=STATIC, install=dict(on_done="reboot"),
                      admin=dict(password="test-password", ssh_password_auth=True, groups=["adm"]))
        h.agent_install, h.agent_key = "install", "private agent key"
        a, files = self.render(h)
        self.assertEqual(a["shutdown"], "reboot")
        self.assertTrue(a["ssh"]["allow-pw"])
        self.assertTrue(a["identity"]["password"].startswith("$6$"))
        self.assertNotIn("test-password", str(a))
        self.assertEqual(a["network"]["renderer"], "networkd")
        eth = a["network"]["ethernets"]["eth0"]
        self.assertEqual(eth["addresses"], [STATIC["address"]])
        self.assertEqual(eth["routes"], [{"to": "default", "via": STATIC["gateway"]}])
        self.assertEqual(eth["nameservers"]["addresses"], STATIC["dns"])
        actions = {x["type"]: x for x in a["storage"]["config"]}
        self.assertEqual(actions["lvm_volgroup"]["devices"], [actions["dm_crypt"]["id"]])
        self.assertEqual(actions["dm_crypt"]["keyfile"], "/cdrom/kiwi-server/luks.key")
        self.assertEqual(files["luks.key"], (luks.one_time_key(h), 0o600))
        self.assertTrue(luks.one_time_key(h))
        for p in ("role.sh", "agent-install.key", "agent-install.sh", "authorized_keys"):
            self.assertEqual(files[p][1], 0o600)
        self.assertIn("guard.py", str(a["early-commands"]))
        self.assertIn("late.sh", str(a["late-commands"]))
        late = files["late.sh"][0]
        for word in ("curtin in-target", "kiwi-role.service", "kiwi-installed", "media-id", "0440", "adm", "luks2"):
            self.assertIn(word, late)
        subprocess.run(["sh", "-n"], input=late, text=True, check=True)
        for secret in (luks.one_time_key(h), h.agent_key, "PRIVATE ROLE"):
            self.assertNotIn(secret, str(a) + late)

    def test_passphrase(self):
        h = self.host(ubuntu=dict(encrypt=True, passphrase="fixed key"))
        a, files = self.render(h)
        self.assertEqual(files["luks.key"], ("fixed key", 0o600))
        self.assertNotIn("fixed key", str(a))
        self.assertFalse(luks.uses_one_time_key(h))
        self.assertEqual(luks.current_key(h), "fixed key")
        h.validate(None)
        self.assertIn("passphrase", str(h.warnings))
        self.assertNotIn("fixed key", str(h.warnings))


class Guard(Machine):
    @staticmethod
    def device(name="vda", **kw):
        return dict(dict(name="/dev/" + name, type="disk", ro=False, rm=False, tran=None, mountpoints=[None],
                         fstype=None, label=None), **kw)

    def test_exact_disk(self):
        from kiwiserver.targets.ubuntu import guard
        a, b = self.device(), self.device("vdb")
        usb = self.device("sda", tran="usb")
        iso_disk = self.device("sdb", children=[self.device("sdb1", type="part", mountpoints=["/cdrom"])])
        data = ["/dev/vdb"]
        with mock.patch.object(guard.os.path, "realpath", side_effect=lambda p, **kw: "/dev/vda" if p == "/dev/disk/by-id/root" else p):
            for bad in ([], [a, b], [usb], [iso_disk], [self.device(ro=True)], [self.device(rm=True)],
                        [self.device(fstype="iso9660")], [self.device(children=[self.device(type="lvm")])]):
                with self.assertRaises(SystemExit):
                    guard.select(bad, "auto", [])
            for wrong in ("/dev/vdb", "/dev/vdc", "/dev/sda", "/dev/sdb", "/dev/vda1"):
                with self.assertRaises(SystemExit):
                    guard.select([a, b, usb, iso_disk], wrong, data)
            self.assertEqual(guard.select([b, a, usb, iso_disk], "auto", data), "/dev/vda")
            self.assertEqual(guard.select([b, a], "/dev/disk/by-id/root", []), "/dev/vda")

    def test_early_command(self):
        a, files = self.render(self.host(ubuntu=dict(encrypt=False), mounts=["UUID=missing /mnt/data"]))
        self.assertIn("kiwi_data_disks auto", files["data-disks.sh"][0])
        self.assertNotEqual(subprocess.run(["sh"], input=files["data-disks.sh"][0], text=True).returncode, 0)
        cmd = a["early-commands"][0]
        self.assertIn("sha256sum -c", cmd[-1])
        self.assertIn("&& exec python3", cmd[-1])
        self.assertIn("  autoinstall.yaml", files["SHA256SUMS"][0])
        self.assertIn("  kiwi-server/guard.py", files["SHA256SUMS"][0])
        self.assertIn("  kiwi-server/disk", files["SHA256SUMS"][0])
        self.assertNotIn("layout", a["storage"])
        self.assertEqual(a["storage"]["config"][0]["path"], "/dev/kiwi-guard-required")
        self.assertEqual(a["storage"]["config"][0]["match"], {"path": "/dev/kiwi-guard-required"})

    def test_resolved(self):
        from kiwiserver.targets.ubuntu import guard
        for efi in (False, True):
            a, files = self.render(self.host(ubuntu=dict(encrypt=False)))
            guard.resolve(a, "/dev/nvme0n1", "ens3", efi)
            self.assertIn("ens3", a["network"]["ethernets"])
            actions = a["storage"]["config"]
            drive = actions[0]
            self.assertEqual(drive["path"], "/dev/nvme0n1")
            self.assertEqual(drive["match"], {"path": "/dev/nvme0n1"})
            self.assertEqual([x["id"] for x in actions if x.get("grub_device")], ["firmware" if efi else "disk"])
            self.assertEqual(actions[1]["flag"], "boot" if efi else "bios_grub")
            self.assertEqual({x["device"] for x in actions if x["type"] == "partition"}, {"disk"})
            self.assertEqual("/boot/efi" in str(actions), efi)

    def test_guard_handoff(self):
        from kiwiserver.targets.ubuntu import guard, install
        h = self.host(ubuntu=dict(encrypt=False))
        medium = self.root / "cdrom/kiwi-server"
        medium.mkdir(parents=True)
        (medium / "disk").write_text("auto\n")
        (medium / "media-id").write_text("0123456789abcdef\n")
        (medium.parent / "autoinstall.yaml").write_text(install.answers(h))
        (self.root / "run").mkdir()
        interfaces = self.root / "sys/class/net"
        for iface in ("ens3", "ens4"):
            (interfaces / iface / "device").mkdir(parents=True)
        self.enterContext(mock.patch.object(guard, "MEDIA", medium))
        self.enterContext(mock.patch.object(guard, "Path", side_effect=lambda p: self.root / str(p).lstrip("/")))
        self.enterContext(mock.patch.object(Path, "is_block_device", return_value=True))
        self.enterContext(mock.patch.object(guard, "run", return_value="/dev/vdb"))
        devices = self.enterContext(mock.patch.object(guard, "devices"))
        self.addCleanup(os.umask, os.umask(0o077))
        a = self.device(serial="one")
        b = self.device("vdb", serial="data")
        devices.return_value = [a, b]
        answers = self.root / "autoinstall.yaml"
        with self.assertRaisesRegex(SystemExit, "network.interface"):
            guard.main()
        self.assertFalse(answers.exists())
        (interfaces / "ens4/device").rmdir()
        devices.side_effect = [[a, b], [dict(a, serial="another"), b]]
        with self.assertRaisesRegex(SystemExit, "disk changed"):
            guard.main()
        self.assertFalse(answers.exists())
        devices.side_effect = None
        guard.main()
        selected = yaml.safe_load(answers.read_text())
        self.assertEqual(selected["storage"]["config"][0]["match"], {"path": "/dev/vda"})
        self.assertEqual(list(selected["network"]["ethernets"]), ["ens3"])
        self.assertEqual(selected["network"], yaml.safe_load((self.root / "run/kiwi-netplan.yaml").read_text()))

    def test_repeat(self):
        from kiwiserver.targets.ubuntu import guard
        def run(*cmd):
            if cmd[0] == "mount":
                self.assertIn("ro,noload,nosuid,nodev,noexec", cmd)
                Path(cmd[-1], "kiwi-installed").write_text("lime matching-id at")
        with mock.patch.object(guard, "run", side_effect=run) as invoke:
            guard.check_marker("/dev/vda2", "other")
            with self.assertRaises(SystemExit):
                guard.check_marker("/dev/vda2", "matching-id")
            self.assertIn(mock.call("poweroff"), invoke.call_args_list)
            self.assertEqual(invoke.call_args.args[0], "umount")
        with mock.patch.object(guard, "run", side_effect=OSError):
            with self.assertRaises(OSError):
                guard.check_marker("/dev/vda2", "matching-id")


class Image(Machine):
    def test_signed_base(self):
        from kiwiserver.targets.ubuntu import iso as live
        key = self.root / "trusted.gpg"
        key.write_bytes(b"key")
        h = self.host(ubuntu=dict(keyring=str(key)))
        tc = mock.Mock()
        tc.run.return_value.returncode = 1
        with mock.patch.object(iso, "fetch", return_value=True), mock.patch.object(iso, "download_image") as fetch:
            with self.assertRaises(util.KiwiError):
                live.base(tc, h.cfg["ubuntu"], str(self.root))
            self.assertEqual(tc.run.call_args.args[0][:2], ["gpgv", "--keyring"])
            fetch.assert_not_called()
        sha = "a" * 64
        name = "ubuntu-26.04.1-live-server-amd64.iso"
        for wrong in ("../" + name, "ubuntu-26.04-desktop-amd64.iso", name.replace("amd64", "arm64"), "other.iso"):
            with self.assertRaises(util.KiwiError):
                live.resolve(sha + " *" + wrong)
        self.assertEqual(live.resolve(sha + " *" + name), (name, sha))

    def test_build(self):
        from kiwiserver.targets.ubuntu import iso as live
        source = self.root / "stock.iso"
        source.write_bytes(b"verified")
        opts = dict(iso_url=str(source), iso_sha256=util.sha256_file(source), encrypt=False)
        # Building from an already verified local ISO needs no writable download cache.
        self.assertEqual(live.base(None, opts, str(source / "invalid")), str(source))
        for sha in ("", "b" * 64):
            with self.assertRaises(util.KiwiError):
                live.base(None, dict(opts, iso_sha256=sha), str(self.root))
        h = self.host(ubuntu=opts)
        tc = mock.Mock()

        release = "Ubuntu-Server 26.04 LTS Resolute Raccoon - Release amd64"

        def run(args, **kw):
            self.assertEqual(args[0], "xorriso")
            if "-extract" in args:
                Path(args[-1]).write_text(release if args[-2] == "/.disk/info" else "set timeout=30\nlinux /casper/vmlinuz ---\ninitrd /casper/initrd\n")
            else:
                self.assertIn("replay", args)
                for name in ("/autoinstall.yaml", "/kiwi-server", "/boot/grub/grub.cfg", "/md5sum.txt"):
                    self.assertIn(name, args)
                grub = Path(args[args.index("/boot/grub/grub.cfg") - 1]).read_text()
                self.assertIn("autoinstall", grub)
                self.assertIn("/casper/initrd", grub)
                self.assertIn("autoinstall.yaml", Path(args[args.index("/md5sum.txt") - 1]).read_text())
                Path(args[args.index("-outdev") + 1]).write_bytes(b"iso")
            return mock.Mock(returncode=0)
        tc.run.side_effect = run
        self.enterContext(mock.patch.object(iso, "room_for"))  # This stand-in writes a three-byte image.
        r = cli.Renderer(h.fleet, {}, str(self.root / "out"), tc, {})
        with mock.patch.object(r, "script", return_value=("PRIVATE ROLE", None)), mock.patch.object(cli.agentmod, "install_text", return_value=None):
            o = r.build(h, str(self.root))
        self.assertEqual(Path(o.iso).stat().st_mode & 0o777, 0o600)
        self.assertEqual(Path(o.iso + ".id").read_text(), Path(o.files, "media-id").read_text())
        self.assertFalse(Path(o.work).exists())
        self.assertTrue(o.status()["config"])
        self.assertIn(util.sha256_file(o.autoinstall), Path(o.files, "SHA256SUMS").read_text())
        self.assertIn(util.sha256_file(Path(o.files, "media-id")), Path(o.files, "SHA256SUMS").read_text())
        with mock.patch.dict(h.cfg, disk="/dev/another"), self.assertRaisesRegex(util.KiwiError, "disk changed"):
            live.build(tc, h, o, str(self.root))
        with mock.patch.object(live, "base") as stock:
            spare = Path(o.files, "unexpected")
            spare.write_text("a file that does not belong on the media")
            with self.assertRaisesRegex(util.KiwiError, "files changed"):
                live.build(tc, h, o, str(self.root))
            stock.assert_not_called()
            spare.unlink()
        release = "Ubuntu-Server 26.04 LTS wrong architecture arm64"
        with self.assertRaises(util.KiwiError):
            live.build(tc, h, o, str(self.root))
        Path(o.autoinstall).write_text("corrupted")
        with self.assertRaisesRegex(util.KiwiError, "files changed"):
            live.build(tc, h, o, str(self.root))
        self.assertEqual(Path(o.iso).read_bytes(), b"iso")


class Drill(Machine):
    def test_local_guard_drill(self):
        script = Path(__file__).with_name("drills").joinpath("install-guard-vm.sh").read_text()
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        setup = script.split('''python3 - fleet/fleet.yaml "$target" <<'EOF'\n''')[1].split("\nEOF")[0]
        path = self.root / "fleet.yaml"
        source = self.root / "ubuntu.iso"
        source.write_bytes(b"fixture")
        env = dict(os.environ, UBUNTU_ISO=str(source), UBUNTU_SHA256=util.sha256_file(source))
        path.write_text("hosts: {kumquat: {ubuntu: {encrypt: true}, unlock: {rings: [home]}}}")
        subprocess.run(["python3", "-", path, "ubuntu"], input=setup, text=True, env=env, check=True)
        machine = yaml.safe_load(path.read_text())["hosts"]["kumquat"]
        self.assertEqual(machine["ubuntu"], dict(iso_url=str(source), iso_sha256=env["UBUNTU_SHA256"], encrypt=False))
        self.assertEqual(machine["unlock"], dict(ssh=False, rings=[]))
        self.assertEqual(machine["disk"], "/dev/disk/by-id/virtio-kiwi-system")
        self.assertIn("disk-plain", machine["quiet"])
        self.assertIn("serial=kiwi-system", script)
        self.assertIn("sha256sum -c spare.sha256", script)


class Runtime(Machine):
    def test_engine(self):
        node = roles.discover()["node"]
        for opts, expected in (({}, "distro"), ({"docker_source": "ce"}, "ce")):
            h = self.host(role="node", node=dict(modules=[], runtime="docker", **opts))
            roles.resolve_settings(node, h)
            self.assertEqual(h.role_settings["docker_source"], expected)
        doc = form.Doc({"hosts": {"lime": {"target": "ubuntu", "role": "node"}}})
        fields = [f for g in form._role_groups(doc, "lime", node.as_dict(), {}) for f in g["fields"]]
        source = next(f for f in fields if f["name"] == "node.docker_source")
        self.assertEqual(source["default"], "distro")
        self.assertIn("Ubuntu", source["help"])
        # Exercise the actual role's version check without installing packages.
        text = roles.common_lib()
        check = text[text.index("    local pv\n", text.index("ks_ensure_podman()")):]
        check = check[:check.index("    ks_podman_storage")]
        for version, ok in (("4.3.9", False), ("4.4.0", True), ("5.0.1", True)):
            code = 'podman() { echo podman version "$1" ' + version + '; }\nks_die() { exit 1; }\n' + check
            self.assertEqual(subprocess.run(["bash"], text=True, input=code.replace("local pv", "pv=")).returncode == 0, ok)

    def test_origins(self):
        h = self.host(ubuntu=dict(encrypt=False))
        a, files = self.render(h)
        self.assertIn("needrestart", a["packages"])
        policy = files["52kiwi-updates"][0]
        self.assertIn('#clear Unattended-Upgrade::Allowed-Origins;', policy)
        for origin in ("Ubuntu:resolute", "Ubuntu:resolute-security", "UbuntuESMApps:resolute-apps-security",
                       "UbuntuESM:resolute-infra-security"):
            self.assertIn('"' + origin + '"', policy)
        for unsupported in ("-updates", "proposed", "backports"):
            self.assertNotIn(unsupported, policy)
        self.assertIn('Automatic-Reboot "false"', policy)
        self.assertIn('Remove-Unused-Kernel-Packages "false"', policy)
        exclusions = files["90-kiwi.conf"][0]
        self.assertIn("override_rc", exclusions)
        self.assertIn("systemd-networkd", exclusions)
        self.assertIn("ssh", exclusions)
        self.assertNotIn(".*", exclusions)
        self.assertIn("/etc/needrestart/conf.d/", files["late.sh"][0])
        self.assertNotIn("snap remove", files["late.sh"][0])

    def test_window(self):
        from test_windows_after_rings import TestTheWindowReachesTheMachine
        step = TestTheWindowReachesTheMachine()
        root = str(self.root)
        for enabled in (True, False, True):
            h = self.host(ubuntu=dict(encrypt=False), updates=dict(enabled=enabled, time="04:12", days=["Tue"]))
            _, files = self.render(h)
            self.assertIn('"1"' if enabled else '"0"', files["20auto-upgrades"][0])
            self.assertEqual("enable kiwi-reboot-if-required.timer" in files["late.sh"][0], enabled)
            self.assertEqual(roles.window_timer(h), ("kiwi-reboot-if-required.timer", str(int(enabled))))
            script = roles.render_script(h, roles.discover()["bare"], "test")
            step.put(root, "/usr/lib/systemd/system/apt-daily-upgrade.timer")
            step.put(root, "/usr/lib/systemd/system/apt-daily-upgrade.service")
            step.put(root, "/etc/needrestart/needrestart.conf")
            step.put(root, "/etc/systemd/system/kiwi-reboot-if-required.timer")
            step.put(root, "/etc/systemd/system/apt-daily-upgrade.timer.d/kiwi-window.conf")
            (self.root / "etc/needrestart/conf.d").mkdir(exist_ok=True)
            (self.root / "etc/apt/apt.conf.d").mkdir(parents=True, exist_ok=True)
            step.step(script, root)
            step.os_step(script, root)
            for path, text in targets.os_updates(h)[1]:
                self.assertEqual(step.read(root, path), text)
            timer = step.read(root, "/etc/systemd/system/apt-daily-upgrade.timer.d/kiwi-window.conf")
            self.assertIn("OnCalendar=\nOnCalendar=Tue", timer)
            self.assertIn("04:12", timer)
            self.assertIn("Persistent=false", timer)
            self.assertIn("RandomizedDelaySec=0", timer)
            self.assertIn("ExecCondition=", step.read(root, "/etc/systemd/system/apt-daily-upgrade.service.d/05-kiwi-skip.conf"))
            self.assertIn("systemd-networkd", step.read(root, "/etc/needrestart/conf.d/90-kiwi.conf"))
            self.assertIn("kiwi-key-only", files["window-restart.sh"][0])
            self.assertNotIn("rpm-ostree", files["window-restart.sh"][0])
            self.assertIn("After=apt-daily-upgrade.service", files["kiwi-reboot-if-required.service"][0])

    def test_baseline(self):
        from kiwiserver import baseline
        h = self.host(admin={"ssh_port": 2222})
        self.assertIn("ubuntu", baseline.SYSCTL_TARGETS)
        self.assertIn("ubuntu", baseline.TARGETS)
        self.assertIn("KS_BASELINE_SSH='2222'", roles.baseline_setting_lines(h, None))
        self.assertIs(self.system.baseline_lines, targets.get("debian").baseline_lines)


class FixedAddress(Machine):
    def setUp(self):
        super().setUp()
        from kiwiserver.targets.ubuntu import netplan
        self.n = netplan
        self.enterContext(mock.patch.object(netplan, "ETC", self.root / "etc"))
        self.enterContext(mock.patch.object(netplan, "RUN", self.root / "run"))
        self.n.ETC.mkdir()
        self.n.RUN.mkdir()
        self.profile = self.n.ETC / self.n.NAME
        self.trial = self.n.RUN / self.n.NAME
        self.old = {"version": 2, "renderer": "networkd", "ethernets": {"eth0": {"dhcp4": True}}}
        self.n.write(self.profile, self.old)
        self.new = self.render(self.host(network=STATIC, ubuntu=dict(encrypt=False)))[0]["network"]
        self.run_tool = self.enterContext(mock.patch.object(netplan, "run", return_value=""))
        self.active = self.enterContext(mock.patch.object(netplan, "active", return_value=False))
        self.enterContext(mock.patch.object(netplan, "busy", return_value=False))

    def test_installer_handoff(self):
        _, files = self.render(self.host(ubuntu=dict(encrypt=False)))
        self.assertIn("kiwi-netplan install", files["late.sh"][0])
        self.assertIn("netplan generate", files["late.sh"][0])
        self.assertIn("config: disabled", files["disable-cloud-network.cfg"][0])
        self.assertIn("/run/kiwi-netplan.yaml", files["guard.py"][0])
        self.assertEqual(self.n.stage(self.new, "one", detach=True), "trial")
        self.assertIn("--unit=kiwi-address", self.run_tool.call_args.args)
        self.assertFalse(self.trial.exists())

    def test_trial(self):
        old = self.profile.read_bytes()
        self.n.stage(self.new, "one")
        self.assertIn("--on-active=75s", self.run_tool.call_args_list[0].args)
        self.assertIn(mock.call("netplan", "generate"), self.run_tool.call_args_list)
        self.assertIn(mock.call("netplan", "apply"), self.run_tool.call_args_list)
        self.assertEqual(self.profile.read_bytes(), old)
        self.assertEqual(self.n.read(self.trial), self.new)
        with self.assertRaises(SystemExit):
            self.n.confirm("one")
        self.n.revert("one")
        self.assertEqual(self.profile.read_bytes(), old)
        self.assertFalse(self.trial.exists())
        self.run_tool.assert_called_with("netplan", "apply")

    def test_success(self):
        self.n.stage(self.new, "two")
        self.active.return_value = True
        self.n.revert("stale")
        self.assertTrue(self.trial.exists())
        self.n.confirm("two")
        self.n.revert("two")
        self.assertFalse(self.trial.exists())
        self.assertEqual(self.n.read(self.profile), self.new)
        self.assertEqual(self.profile.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.n.stage(self.new, "three"), "unchanged")

    def test_failure_and_human_edits(self):
        self.run_tool.side_effect = ["", OSError("generate failed"), ""]
        with self.assertRaises(OSError):
            self.n.stage(self.new, "bad")
        self.assertFalse(self.trial.exists())
        self.assertEqual(self.n.read(self.profile), self.old)
        self.profile.write_text(self.profile.read_text() + "# a person's change\n")
        with self.assertRaises(SystemExit):
            self.n.stage(self.new, "other")
        self.assertIn("person", self.profile.read_text())

    def test_self_apply(self):
        from kiwiserver import address
        with mock.patch.object(address, "settle", return_value="new") as settle:
            h = self.host(network=STATIC)
            self.assertEqual(address.before_self_apply(h, "old"), ("new", None))
            settle.assert_called_once_with(h, "old")
            h = self.host(target="debian", network=STATIC)
            self.assertEqual(address.before_self_apply(h, "old"), ("old", address.wanted(h)))
            self.assertIn("addressmod.before_self_apply(h, tgt)", Path(cli.__file__).read_text())

    def test_confirm_at_new_ip_only(self):
        from kiwiserver import address, remote
        h = self.host(network=STATIC)
        old, new = "kiwi@192.0.2.9", "kiwi@192.0.2.10"
        for answers in (False, True):
            with mock.patch.object(remote, "recorded_as", return_value=old.split("@")[1]), \
                    mock.patch.object(address, "_known_as") as known, \
                    mock.patch.object(remote, "run", side_effect=[b"trial", b"confirmed"]) as run:
                result = address.settle(h, old, say=mock.Mock(), warn=mock.Mock(), wait=2 if answers else 0, sleep=lambda n: None)
                self.assertIn("kiwi-netplan", run.call_args_list[0].args[1])
                self.assertEqual(result, new if answers else old)
                if answers:
                    self.assertEqual(run.call_args.args[0], new)
                    self.assertTrue(run.call_args.kwargs["strict"])
                    self.assertIn("HostKeyAlias=192.0.2.9", run.call_args.kwargs["options"])
                    known.assert_called_once()
                else:
                    known.assert_not_called()


class Boot(Machine):
    def test_installer(self):
        h = self.host(network=STATIC)
        a, files = self.render(h)
        for package in ("dracut", "dracut-network", "clevis", "clevis-luks", "clevis-dracut", "openssh-server"):
            self.assertIn(package, a["packages"])
        self.assertIn("inside sh", files["late.sh"][0])
        self.assertIn("boot-authorized_keys", files["late.sh"][0])
        self.assertIn("restrict,command=", files["boot-authorized_keys"][0])
        self.assertIn("/usr/bin/kiwi-boot-unlock", files["boot-authorized_keys"][0])
        self.assertEqual(files["boot-authorized_keys"][1], 0o600)
        script = files["boot.sh"][0]
        self.assertIn("ssh-keygen -q -t ed25519 -N '' -C kiwi-boot", script)
        self.assertIn("PermitRootLogin forced-commands-only", script)
        self.assertIn("PasswordAuthentication no", script)
        self.assertIn("/dev/mapper/kiwi-crypt", script)
        self.assertIn("systemd-reply-password", script)
        self.assertIn("/etc/kernel/postinst.d/zz-kiwi-dracut", script)
        self.assertIn("clevis-luks-askpass.service.d/kiwi.conf", script)
        self.assertIn("is-active --quiet ssh.service", script)
        self.assertIn("is-active --quiet ssh.socket", script)
        self.assertNotIn('install -d "$(dirname', script)
        self.assertIn("sshd-session", script)
        self.assertIn("sshd-auth", script)
        for secret in (luks.one_time_key(h), "PRIVATE KEY", "ssh_host_ed25519_key", "rpm-ostree", "update-initramfs", "dropbear"):
            self.assertNotIn(secret, script)
        subprocess.run(["sh", "-n"], input=script, text=True, check=True)
        a, files = self.render(self.host(ubuntu=dict(encrypt=False)))
        self.assertNotIn("boot.sh", files)
        self.assertNotIn("clevis-dracut", a["packages"])
        _, files = self.render(self.host(unlock={"ssh": False}))
        self.assertNotIn("boot-authorized_keys", files)
        self.assertNotIn("ssh-keygen", files["boot.sh"][0])

    def test_machine_generates_and_keeps_its_boot_identity(self):
        # Exercise only the key installation part. All paths are under the temporary d.
        script = 'set -eu\numask 077\nd=$1\n' + self.system.boot.KEYS
        def supply(lines):
            return subprocess.run(["sh", "-c", script, "sh", self.root], input=lines, text=True, capture_output=True)
        self.assertEqual(supply(KEY + "\n").returncode, 0)
        host = self.root / "host"
        authorized = self.root / "authorized_keys"
        for path in (host, authorized):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        public = (self.root / "host.pub").read_text()
        self.assertTrue(public.startswith("ssh-ed25519 "))
        self.assertNotEqual(public.strip(), KEY)
        self.assertNotEqual(supply("").returncode, 0)
        self.assertEqual(authorized.read_text(), KEY + "\n")
        changed = 'from="192.0.2.0/24" ' + KEY + "\n"
        self.assertEqual(supply(changed).returncode, 0)
        self.assertEqual(authorized.read_text(), changed)
        self.assertEqual((self.root / "host.pub").read_text(), public)
        self.assertEqual(subprocess.check_output(["ssh-keygen", "-y", "-f", host], text=True), public)

    def test_disk(self):
        from kiwiserver import atrest, remote, unlock
        h = self.host()
        self.assertTrue(atrest.written(h))
        self.assertTrue(unlock.ssh_only(h))
        with mock.patch.object(remote, "run", return_value=b"") as run:
            self.system.disk.without_rings(h, "t")
            self.assertIn("kiwi-key-only", run.call_args.args[1])
            self.assertNotIn("rpm-ostree", run.call_args.args[1])
        util.write_text(luks.key_file(h), "existing", 0o600)
        h = self.host(ubuntu=dict(encrypt=False))
        self.assertTrue(h.cfg["unlock"]["ssh"])
        self.assertEqual(unlock._way(h), "by a person")

    def test_install_remove(self):
        from kiwiserver import remote, unlock
        h = self.host(unlock={"ssh_from": ["192.0.2.0/24"]})
        b = self.system.boot
        script = b.prepare(h, [])
        self.assertNotIn("rpm-ostree", script)
        with mock.patch.object(remote, "run", return_value=b"image 7 made\nimage-boots 7\nssh-ed25519 host-key\n") as run:
            unlock._initramfs_ssh(h, "target")
            self.assertIn('from="192.0.2.0/24"', run.call_args.args[2].decode())
            self.assertIn("ssh-ed25519 host-key", util.read_text(unlock._known_hosts(h)))
            h.cfg["unlock"]["ssh"] = False
            run.return_value = b"removed\nimage 7 failed 0 ssh unmarked\nimage-boots 7\n"
            with mock.patch.object(util, "warn"):
                self.assertFalse(unlock.boot_ssh_off(h, "target"))
            self.assertEqual(unlock.images_left(h), (["7"], True))
            self.assertIn("authorized_keys", run.call_args.args[1])
            self.assertNotIn("rpm-ostree", run.call_args.args[1])

    def test_binding(self):
        from kiwiserver import remote, unlock
        h = self.host(unlock={"ssh": False, "rings": ["home"]})
        events = []
        def run(tgt, script, data=None):
            events.append(script)
            return b"image 7 made\nimage-boots 7\n"
        with mock.patch.object(remote, "run", run), mock.patch.object(luks, "current_key", return_value="key"), \
                mock.patch.object(unlock, "_binding_trees", return_value=({}, ())), mock.patch.object(unlock, "leash_script", return_value=""), \
                mock.patch.object(unlock, "_rebind", side_effect=lambda *a, **k: events.append("bind")), \
                mock.patch.object(unlock, "data_disks", side_effect=util.KiwiError("end")):
            with self.assertRaisesRegex(util.KiwiError, "end"):
                unlock.bind(h, "target", {}, force=True)
        self.assertIn("clevis", events[0])
        self.assertEqual(events[1], "bind")
        self.assertIn("kiwi-dracut", "\n".join(events[2:]))
        self.assertNotIn("rpm-ostree", "\n".join(events))

    def test_boot_network(self):
        from kiwiserver.targets.ubuntu import netplan
        h = self.host(network=STATIC, ubuntu=dict(encrypt=False))
        a, _ = self.render(h)
        self.assertEqual(netplan.cmdline(a["network"]), "rd.neednet=1 ip=192.0.2.10::192.0.2.1:255.255.255.0::eth0:none:192.0.2.1:192.0.2.2")
        a, _ = self.render(self.host(network=dict(interface="ens3"), ubuntu=dict(encrypt=False)))
        self.assertEqual(netplan.cmdline(a["network"]), "rd.neednet=1 ip=ens3:dhcp")


class Inspect(Machine):
    def test_candidate(self):
        from kiwiserver.targets.ubuntu import dracut as d
        self.enterContext(mock.patch.object(d, "CONF", self.root))
        self.enterContext(mock.patch.object(d, "RELAY", self.root / "relay"))
        for name in ("authorized_keys", "sshd_config", "host", "cmdline", "unlock", "kiwi-sshd.service", "kiwi-id.service"):
            (self.root / name).write_bytes(b"right")
        contents = {"etc/crypttab": b"kiwi-crypt UUID=aaa none luks\n"}
        paths = d.required(True, False) | {"usr/lib/systemd/systemd-cryptsetup", "usr/sbin/lvm",
            "usr/lib/systemd/systemd-networkd", "usr/lib/systemd/system/clevis-luks-askpass.service"}
        def inspect(cmd, **kwargs):
            if "-f" in cmd:
                return contents.get(cmd[2], b"right")
            return " ".join(paths)
        self.enterContext(mock.patch.object(subprocess, "check_output", side_effect=inspect))
        self.assertTrue(d.verify("img"))
        for p in ("usr/sbin/sshd", "usr/lib/systemd/systemd-networkd", "usr/lib/systemd/systemd-cryptsetup",
                  "usr/lib/systemd/system/clevis-luks-askpass.service", "usr/bin/clevis-decrypt-tang"):
            paths.remove(p)
            self.assertFalse(d.verify("img"), p)
            paths.add(p)
        for p in ("etc/ssh/ssh_host_ed25519_key", "etc/kiwi-relay/key", "etc/luks.key"):
            paths.add(p)
            self.assertFalse(d.verify("img"))
            paths.remove(p)
        contents["usr/bin/kiwi-boot-unlock"] = b"old"
        self.assertFalse(d.verify("img"))
        contents.pop("usr/bin/kiwi-boot-unlock")
        contents["etc/kiwi-boot/host"] = b"wrong"
        self.assertFalse(d.verify("img"))
        contents.pop("etc/kiwi-boot/host")
        contents["etc/crypttab"] = b"kiwi-crypt UUID=aaa /cdrom/kiwi-server/luks.key luks"
        self.assertFalse(d.verify("img"))
        (self.root / "authorized_keys").unlink()
        self.assertFalse(d.verify("img"))


class Images(Machine):
    def setUp(self):
        super().setUp()
        from kiwiserver.targets.ubuntu import dracut
        self.d = dracut
        self.enterContext(mock.patch.object(dracut, "BOOT", self.root))
        self.live = self.root / "initrd.img-7"
        self.live.write_bytes(b"old")
        self.previous = self.root / "kiwi-previous/initrd.img-7"
        self.made = b"new"
        self.calls = []
        def build(args, **kw):
            self.calls.append(args)
            Path(args[-1]).write_bytes(self.made)
        self.enterContext(mock.patch.object(subprocess, "run", side_effect=build))
        self.verify = self.enterContext(mock.patch.object(dracut, "verify", return_value=True))

    def test_kernel_hook_rebuilds_the_new_version(self):
        # The kernel also supplies a second argument, the path to the kernel itself.
        hook = self.system.boot.POSTINST.replace("/usr/local/sbin/kiwi-dracut", "/bin/echo")
        version = "7.0.0-10-generic"
        command = ["sh", "-c", hook, "postinst", version, "/boot/vmlinuz-" + version]
        # subprocess.run is stubbed for the image build in this fixture.
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
            args = proc.communicate()[0].split()
            self.assertEqual(proc.returncode, 0)
        self.assertEqual(args, [version])
        self.enterContext(mock.patch.object(self.d, "CONF", self.root))
        self.enterContext(mock.patch.object(Path, "is_dir", return_value=True))
        self.addCleanup(os.umask, os.umask(0o077))
        net = b"rd.neednet=1 ip=ens3:dhcp\n"
        with mock.patch.object(subprocess, "check_output", return_value=net) as cmd, \
                mock.patch.object(self.d, "build", return_value="made") as build:
            self.d.main(args)
            cmd.assert_called_once_with(["/usr/local/sbin/kiwi-netplan", "boot"])
            self.assertEqual((self.root / "cmdline").read_bytes(), net)
            build.assert_called_once_with(version, True)

    def test_vendor_image(self):
        with mock.patch.object(self.d, "STATE", self.root), mock.patch.object(self.d, "fingerprint", return_value="digest"), \
                mock.patch.object(self.d, "image_id", side_effect=[subprocess.CalledProcessError(1, "lsinitrd"), "new", "new"]):
            (self.root / "dracut-7").write_text("digest old")
            self.assertEqual(self.d.build("7", False), "made")
            self.assertEqual(self.d.build("7", False), "ok")
            self.assertEqual(len(self.calls), 1)

    def test_failed_build(self):
        self.verify.return_value = False
        with self.assertRaises(ValueError):
            self.d.rebuild("7")
        self.assertEqual(self.live.read_bytes(), b"old")
        self.assertNotIn(str(self.live), self.calls[-1])
        self.assertEqual(self.calls[-1][:2], ["dracut", "-f"])

    def test_cut_before_promotion(self):
        self.d.rebuild("7")
        self.assertEqual(self.previous.read_bytes(), b"old")
        self.assertEqual(self.live.read_bytes(), b"new")
        self.assertEqual(self.live.stat().st_mode & 0o777, 0o600)
        self.made = b"unproven"
        self.d.rebuild("7")
        self.assertEqual(self.previous.read_bytes(), b"old")
        with mock.patch.object(self.d, "image_id", return_value="two"):
            self.d.prove("7", "one")
            self.assertEqual(self.previous.read_bytes(), b"old")
            self.d.prove("7", "two")
            self.assertEqual(self.previous.read_bytes(), b"unproven")

    def test_contents(self):
        d = self.d
        paths = d.required(True, True)
        self.assertIn("usr/sbin/sshd", paths)
        self.assertIn("usr/bin/kiwi-boot-unlock", paths)
        self.assertIn("etc/kiwi-relay/key", paths)
        self.assertIn("etc/kiwi-boot/host", paths)
        self.assertIn("etc/cmdline.d/90-kiwi.conf", paths)
        self.assertIn("usr/bin/clevis-decrypt-tang", paths)
        self.assertIn("usr/bin/clevis-decrypt-sss", paths)
        self.assertNotIn("usr/sbin/sshd", d.required(False, False))


if __name__ == "__main__":
    unittest.main()
