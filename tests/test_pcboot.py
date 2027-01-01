"""Build the PC boot files in temporary roots. No host SSH keys or services are used."""
import base64
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import pcboot
from kiwiserver.targets import _boot
from kiwiserver.targets.coreos import boot as openssh
from kiwiserver.targets.debian import boot as dropbear

KEYS = ["ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes([n]) * 32).decode() + " comment" for n in (1, 2)]
FEDORA = dict(network_manager=True, source="/dev/disk/by-uuid/1234-abcd", mapper="/dev/mapper/luks-1234-abcd")
MODULE = "/usr/lib/dracut/modules.d/91kiwi-pc/module-setup.sh"
TOOLS = "/etc/initramfs-tools"
HOOK = TOOLS + "/hooks/kiwi-pc-ssh"

# The builders supply copy helpers, shared libraries and the native password prompt.
INITRAMFS = r'''
copy_exec() { install -D "$host$1" "$DESTDIR$1"; }
copy_file() { install -D "$host$2" "$DESTDIR$3"; }
'''
DRACUT = r'''
require_binaries() {
    for binary; do
        case $binary in
            /*) [ -x "$host$binary" ] || return 1 ;;
            *) [ -x "$host/usr/bin/$binary" ] || [ -x "$host/usr/sbin/$binary" ] || return 1 ;;
        esac
    done
}
dracut_module_included() { [[ " systemd $network " == *" $1 "* ]]; }
inst_simple() { install_file "$1" "$initdir$2"; }
install_file() { command install -D -m "$(stat -c %a "$1")" "$1" "$2"; }
inst_multiple() {
    for f; do
        case $f in /*) ;; *) f=/usr/bin/$f ;; esac
        install_file "$host$f" "$initdir$f" || return 1
    done
}
'''


class BootFiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = self.root / "host"
        self.image = self.root / "image"
        self.source = self.host / "etc/kiwi-client/boot"
        self.put(self.source / "host_key", "private host key", 600)
        self.put(self.root / "stubs/dropbearkey", '''#!/bin/sh
[ "$1 $2" = "-y -f" ] && grep -qx "private host key" "$3" || exit 1
echo ssh-test
''', 755)
        self.put(self.root / "stubs/ssh-keygen", "#!/bin/sh\necho ssh-test", 755)

    def put(self, path, text, mode=644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(int(str(mode), 8))

    def stage(self, system, **kw):
        files = pcboot.render(system, KEYS, **kw)
        self.assertEqual(len(files), len(set(p for p, _, _ in files)))
        self.assertEqual(files, pcboot.render(system, KEYS, **kw))
        for path, mode, text in files:
            if text.startswith("#!") or path.endswith(".conf") or "/conf.d/" in path:
                subprocess.run(["sh", "-n"], input=text, text=True, check=True)
            self.assertNotRegex(text, r"kiwi-relay|configure_networking|ip=dhcp|\bIP=|ipconfig|udhcpc|nm-initrd|network-online|rpm-ostree")
            self.assertNotIn("private host key", text)
            self.assertTrue(path.startswith(("/etc/kiwi-client/boot/", TOOLS + "/", "/etc/dracut.conf.d/", "/usr/lib/dracut/modules.d/")))
            self.put(self.host / path[1:], text, mode)

    def build(self, script, ok=True, network="network-manager"):
        script = script.replace("/etc/kiwi-client/boot", str(self.source)).replace("/etc/initramfs-tools/", str(self.host) + TOOLS + "/")
        script = script.replace(MODULE, str(self.host) + MODULE)
        env = dict(os.environ, host=str(self.host), DESTDIR=str(self.image), initdir=str(self.image), network=network,
                   PATH=str(self.root / "stubs") + ":" + os.environ["PATH"])
        shell = "bash" if script.startswith(DRACUT) else "sh"
        result = subprocess.run([shell, "-c", script], env=env, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def contents(self, path, mode=None):
        p = self.image / path
        if mode is not None:
            self.assertEqual(p.stat().st_mode & 0o777, mode, path)
        return p.read_text()

    def check_keys(self, path, boot):
        keys = self.contents(path, 0o600).splitlines()
        self.assertEqual(keys, [boot.controller_line(k) for k in KEYS])
        self.assertEqual(self.contents("etc/kiwi-boot/host_key", 0o600), "private host key")
        self.assertEqual(len(list((self.image / "etc/kiwi-boot").glob("[0-9a-f]" * 32))), 1)
        self.assertFalse((self.image / "etc/kiwi-relay").exists())
        self.assertFalse((self.image / "etc/ssh").exists())
        self.assertEqual(len(list(self.image.rglob("authorized_keys"))), 1)
        self.assertEqual(len(list(self.image.rglob("host_key"))), 1)
        for key in keys:
            self.assertNotIn("comment", key)
            self.assertNotIn("permitlisten", key)
            self.assertIn('command="%s"' % boot.COMMAND, key)

    def debian(self):
        self.stage("debian")
        self.put(self.host / "usr/sbin/dropbear", "mlkem768x25519-sha256", 755)
        self.put(self.host / "usr/bin/dbclient", "client", 755)
        self.put(self.host / "usr/share/cryptsetup/initramfs/bin/cryptroot-unlock", "cryptroot", 755)
        self.put(self.image / "lib/cryptsetup/askpass", "askpass", 755)
        self.put(self.image / "bin/busybox", "busybox", 755)
        for path in (self.host / "etc/initramfs-tools/scripts").glob("*/*"):
            target = self.image / "scripts" / path.parent.name / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target)
        return (self.host / HOOK[1:]).read_text().replace(". /usr/share/initramfs-tools/hook-functions", INITRAMFS).replace(
            "' /usr/sbin/dropbear\n", "' \"$host/usr/sbin/dropbear\"\n")

    def test_debian(self):
        self.build(self.debian())
        self.build((self.host / "etc/initramfs-tools/hooks/kiwi-boot-sum").read_text())
        self.check_keys("root/.ssh/authorized_keys", dropbear)
        self.assertEqual(self.contents("bin/cryptroot-unlock", 0o755), "cryptroot")
        self.assertEqual(self.contents("usr/bin/dbclient", 0o755), "client")
        self.assertEqual(self.contents("usr/sbin/dropbear", 0o755), "mlkem768x25519-sha256")
        self.assertIn(":/root:/bin/sh", self.contents("etc/passwd"))
        self.assertIn("UMASK=0077", (self.host / "etc/initramfs-tools/conf.d/kiwi-pc-ssh").read_text())
        start = self.contents("scripts/init-premount/kiwi-pc-ssh", 0o755)
        self.assertIn("-p 2222 -s -j -k -T 3 -I 600 -r /etc/kiwi-boot/host_key", start)
        self.assertIn("kill ", self.contents("scripts/local-bottom/kiwi-pc-ssh", 0o755))

    def test_debian_refuses_a_conflict_or_missing_hybrid_exchange(self):
        script = self.debian()
        self.put(self.image / "usr/sbin/dropbear", "other")
        self.build(script, ok=False)
        self.assertEqual(self.contents("usr/sbin/dropbear"), "other")
        (self.image / "usr/sbin/dropbear").unlink()
        self.put(self.host / "usr/sbin/dropbear", "unsupported")
        self.build(script, ok=False)
        self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())

    def test_debian_rejects_an_invalid_host_key_before_replacing_the_image(self):
        script = self.debian()
        self.put(self.source / "host_key", "wrong format", 600)
        self.put(self.root / "initrd", "old")
        self.build(script + '\necho new > "$host/../initrd"', ok=False)
        self.assertEqual((self.root / "initrd").read_text(), "old")
        self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())

    def test_debian_requires_both_package_hooks(self):
        for path in ("bin/busybox", "lib/cryptsetup/askpass"):
            with self.subTest(path=path):
                script = self.debian()
                (self.image / path).unlink()
                self.build(script, ok=False)
                self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())
                shutil.rmtree(self.image)

    def test_debian_refuses_a_second_server_or_other_keys(self):
        script = self.debian()
        for path in ("usr/sbin/sshd", "root/.ssh/authorized_keys"):
            with self.subTest(path=path):
                self.put(self.image / path, "other")
                self.build(script, ok=False)
                self.assertEqual(self.contents(path), "other")
                self.assertFalse((self.image / "usr/sbin/dropbear").exists())
                (self.image / path).unlink()

    def test_debian_checks_the_root_shell_but_allows_a_locked_password(self):
        script = self.debian()
        self.put(self.image / "etc/passwd", "root:!:0:0::/root:/bin/false\n")
        self.build(script, ok=False)
        shutil.rmtree(self.image)
        script = self.debian()
        self.put(self.image / "etc/passwd", "root:!:0:0::/root:/bin/sh\n")
        self.build(script)

    def test_debian_mark_includes_conf(self):
        self.debian()
        script = "set -- sum\n" + (self.host / "etc/initramfs-tools/hooks/kiwi-boot-sum").read_text()
        before = self.build(script).stdout
        self.put(self.host / "etc/initramfs-tools/conf.d/kiwi-pc-ssh", "UMASK=0022\n")
        self.assertNotEqual(before, self.build(script).stdout)

    def test_debian_stops_the_listener_and_sessions(self):
        self.debian()
        daemon = self.image / "usr/sbin/dropbear"
        self.put(self.image / "usr/bin/server", '#!/bin/sh\necho 23 > "$3"\n', 755)
        daemon.parent.mkdir(parents=True)
        daemon.symlink_to("../bin/server")
        for pid in (23, 24, 25):
            exe = self.image / f"proc/{pid}/exe"
            exe.parent.mkdir(parents=True)
            exe.symlink_to(daemon.resolve() if pid != 25 else "/bin/sh")
        (self.image / "run").mkdir()

        def run(stage, stubs=""):
            script = self.contents(f"scripts/{stage}/kiwi-pc-ssh")
            for path in ("/usr/sbin/dropbear", "/run/", "/proc/"):
                script = script.replace(path, str(self.image) + path)
            return self.build(stubs + script + "\nwait").stdout

        run("init-premount")
        pidfile = self.image / "run/kiwi-pc-ssh.pid"
        self.assertTrue(pidfile.is_file())
        self.assertEqual(pidfile.read_text(), "23\n")
        events = run("local-bottom", '''
kill() { echo "$*"; }
sleep() { echo wait; rm -f "$DESTDIR/proc/23/exe"; }
''')
        self.assertEqual(events.splitlines(), ["-TERM 23", "-TERM 24", "wait", "-KILL 24"])
        self.assertFalse(pidfile.exists())

    def fedora(self):
        self.stage("fedora", **FEDORA)
        self.put(self.root / "stubs/ssh", "#!/bin/sh\necho mlkem768x25519-sha256", 755)
        for path in ("usr/sbin/sshd", "usr/libexec/openssh/sshd-session", "usr/libexec/openssh/sshd-auth", "usr/bin/ssh", "usr/bin/nmcli",
                     "usr/lib/systemd/systemd-reply-password", "bin/sh", "usr/bin/grep", "usr/bin/sed", "usr/bin/sleep", "usr/bin/cat", "usr/bin/stat"):
            self.put(self.host / path, path, 755)
        self.put(self.host / "etc/passwd", "sshd:x:74:74::/var/empty/sshd:/sbin/nologin\n")
        self.put(self.host / "etc/group", "sshd:x:74:\n")
        self.put(self.image / "etc/passwd", "")
        self.put(self.image / "etc/group", "")
        script = (self.host / MODULE[1:]).read_text().replace(" /etc/passwd ", ' "$host/etc/passwd" ').replace(" /etc/group ", ' "$host/etc/group" ')
        # Dracut 106 fails if a module named in add_dracutmodules cannot load.
        conf = self.host / "etc/dracut.conf.d/kiwi-pc.conf"
        return DRACUT + (conf.read_text() if conf.exists() else "") + script + r'''
if check; then
    for dep in $(depends); do
        if ! dracut_module_included "$dep"; then
            echo "Dracut skipped kiwi-pc because $dep is missing." >&2
            [[ $add_dracutmodules != *kiwi-pc* ]] || exit 1
            exit 0
        fi
    done
    install
elif [[ $add_dracutmodules == *kiwi-pc* ]]; then
    exit 1
fi
exit 0
'''

    def test_fedora_depends_on_network_manager(self):
        self.fedora()
        script = (self.host / MODULE[1:]).read_text()
        self.assertEqual(set(self.build(script + "\ndepends").stdout.split()), {"systemd", "network-manager"})

    def test_fedora(self):
        self.assertEqual(self.build(self.fedora()).stderr, "")
        self.check_keys("etc/kiwi-boot/authorized_keys", openssh)
        for path in ("usr/sbin/sshd", "usr/libexec/openssh/sshd-session", "usr/libexec/openssh/sshd-auth", "usr/bin/ssh",
                     "usr/lib/systemd/systemd-reply-password", "usr/bin/stat"):
            self.assertEqual(self.contents(path, 0o755), path)
        self.assertIn("root:x:0:0:", self.contents("etc/passwd"))
        self.assertIn("sshd:x:74:", self.contents("etc/passwd"))
        self.assertTrue(self.contents("etc/kiwi-shadow", 0o600).startswith("root:*:"))
        command = self.contents("usr/bin/kiwi-boot-unlock", 0o755)
        self.assertIn(FEDORA["source"], command)
        self.assertIn(FEDORA["mapper"], command)
        unit = self.contents("etc/systemd/system/sysinit.target.wants/kiwi-pc-ssh.service")
        for line in ("ConditionPathExists=/etc/initrd-release", "Conflicts=initrd-switch-root.target", "BindReadOnlyPaths=/etc/kiwi-shadow:/etc/shadow",
                     "TimeoutStopSec=5s",
                     "ExecStart=/usr/sbin/sshd -D -e -f /etc/kiwi-boot/sshd_config"):
            self.assertIn(line, unit)
        config = self.contents("etc/kiwi-boot/sshd_config", 0o600)
        for line in ("Port 2222", "PidFile none", "HostKey /etc/kiwi-boot/host_key", "AuthorizedKeysFile /etc/kiwi-boot/authorized_keys",
                     "AuthenticationMethods publickey", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
                     "UsePAM no", "PermitRootLogin forced-commands-only", "PermitTTY no", "PermitTunnel no", "PermitUserRC no",
                     "DisableForwarding yes", "AllowTcpForwarding no", "AllowAgentForwarding no", "AllowStreamLocalForwarding no", "X11Forwarding no"):
            self.assertIn(line, config.splitlines())
        self.assertNotIn("Include", config)
        self.assertIn("KexAlgorithms mlkem768x25519-sha256", config)

    def test_fedora_with_only_sshd_session(self):
        script = self.fedora()
        (self.host / "usr/libexec/openssh/sshd-auth").unlink()
        self.put(self.root / "stubs/ssh", "#!/bin/sh\necho sntrup761x25519-sha512@openssh.com", 755)
        self.assertEqual(self.build(script).stderr, "")
        self.check_keys("etc/kiwi-boot/authorized_keys", openssh)
        self.assertTrue((self.image / "usr/libexec/openssh/sshd-session").exists())
        self.assertFalse((self.image / "usr/libexec/openssh/sshd-auth").exists())
        self.assertIn("KexAlgorithms sntrup761x25519-sha512@openssh.com", self.contents("etc/kiwi-boot/sshd_config").splitlines())

    def skipped(self, script, network="network-manager"):
        result = self.build(script, network=network)
        self.assertRegex(result.stderr, "Dracut (skipped|could not install)")
        self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())
        self.assertFalse((self.image / "etc/systemd/system/sysinit.target.wants/kiwi-pc-ssh.service").is_symlink())
        self.assertFalse(list((self.image / "etc/kiwi-boot").glob("[0-9a-f]" * 32)))

    def test_fedora_without_network_module(self):
        script = self.fedora()
        self.skipped(script, network="none")
        self.skipped(DRACUT + (self.host / MODULE[1:]).read_text() + "\ninstall", network="none")
        self.assertFalse((self.image / "usr/sbin/sshd").exists())

    def test_fedora_without_a_required_program(self):
        for path in ("usr/libexec/openssh/sshd-session", "usr/bin/nmcli"):
            with self.subTest(path=path):
                script = self.fedora()
                (self.host / path).unlink()
                self.skipped(script)
                self.assertFalse((self.image / "usr/sbin/sshd").exists())

    def test_fedora_preserves_the_console_shell(self):
        script = self.fedora()
        root = "root:x:0:0::/root:/bin/missing\n"
        self.put(self.image / "etc/passwd", root)
        self.skipped(script)
        self.assertEqual(self.contents("etc/passwd"), root)

    def test_fedora_leaves_an_existing_server_alone(self):
        script = self.fedora()
        self.skipped(script, network="network-manager sshd")
        for name in ("sshd", "dropbear"):
            with self.subTest(name=name):
                path = "usr/sbin/" + name
                self.put(self.image / path, "other")
                self.skipped(script)
                self.assertEqual(self.contents(path), "other")
                (self.image / path).unlink()

    def test_fedora_does_not_enable_an_incomplete_install(self):
        script = self.fedora()
        (self.source / "host_key").unlink()
        self.skipped(script)

    def test_fedora_does_not_enable_an_unmarked_image(self):
        script = self.fedora()
        self.put(self.source / "mark", "exit 1")
        self.skipped(script)

    def test_unsupported_system_or_unknown_disk(self):
        for system, options in (("bluefin", FEDORA), ("fedora", {}), ("fedora", dict(FEDORA, network_manager=False)),
                                ("fedora", dict(FEDORA, source="")), ("fedora", dict(FEDORA, mapper="/dev/mapper/x;exit"))):
            with self.assertRaises(ValueError):
                pcboot.render(system, KEYS, **options)

    def test_bad_keys_never_make_an_image(self):
        for keys in ([], [KEYS[0], KEYS[0] + " repeated"], ["ssh-ed25519 AAAA"], ["ssh-ed25519 " + "A" * 68],
                     ["restrict " + KEYS[0]], ["\n".join(KEYS)], [KEYS[0] + "\n"], ["ssh-rsa AAAA"], [None]):
            with self.assertRaises(ValueError):
                pcboot.render("debian", keys)

    def test_only_unlock_reads_stdin(self):
        for system, kw in (("debian", {}), ("fedora", FEDORA)):
            text = next(t for p, _, t in pcboot.render(system, KEYS, **kw) if p.endswith("/authorized_keys"))
            command = re.search(r'command="([^"]+)"', text)[1].replace("/usr/bin/kiwi-boot-unlock", "kiwi-boot-unlock")
            subprocess.run(["sh", "-n", "-c", command], check=True)
            for name in ("cryptroot-unlock", "kiwi-boot-unlock"):
                self.put(self.root / "stubs" / name, "#!/bin/sh\ncat", 755)
            self.put(self.root / "stubs/sleep", "#!/bin/sh\nexit 0", 755)
            for request in ("", "sh", "unlock extra", "unlock; cat", "$(cat)", "unlock"):
                env = dict(os.environ, SSH_ORIGINAL_COMMAND=request, PATH=str(self.root / "stubs") + ":" + os.environ["PATH"])
                result = subprocess.run(["sh", "-c", command], input="password", text=True, capture_output=True, env=env, timeout=3, check=True)
                self.assertEqual(result.stdout, "password" if request == "unlock" else _boot.CONNECTED + "\n")
