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
from kiwiserver.targets import _boot, _bootimages as images
from kiwiserver.targets.coreos import boot as openssh
from kiwiserver.targets.debian import boot as dropbear

KEYS = ["ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes([n]) * 32).decode() + " comment" for n in (1, 2)]
FEDORA = dict(network_manager=True, source="/dev/disk/by-uuid/1234-abcd", mapper="/dev/mapper/luks-1234-abcd")
MODULE = "/usr/lib/dracut/modules.d/91kiwi-pc/module-setup.sh"
TOOLS = "/etc/initramfs-tools"
HOOK = TOOLS + "/hooks/kiwi-pc-ssh"

# The builders supply copy helpers, shared libraries and the native password prompt.
INITRAMFS = r'''
copy_exec() { install -D "$host$1" "$DESTDIR${2:-$1}"; }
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


class Settings(unittest.TestCase):
    def test_only_explicit_booleans_are_valid(self):
        for value in (None, 1, "yes", True, False):
            with self.subTest(value=value):
                block = {"unlock": {"ssh": value}}
                self.assertIs(pcboot.setting(block), value is True)
                errors = [] if isinstance(value, bool) else ["Use true or false for clients.desk.unlock.ssh."]
                self.assertEqual(pcboot.problems({"desk": block}), errors)

    def test_no_implicit_opt_in(self):
        for block in (None, 1, "yes", {}, {"unlock": None}, {"install": {"ssh": True}}, {"unlock": {"groups": {"office": True}}}):
            self.assertFalse(pcboot.setting(block))
            self.assertEqual(pcboot.problems({"desk": block}), [])
        for clients in (None, 1, "yes"):
            self.assertEqual(pcboot.problems(clients), [])


class BootFiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = self.root / "host"
        self.image = self.root / "image"
        self.source = self.host / "etc/kiwi-client/boot"
        self.put(self.source / "host_key", "private host key", 600)
        for program, check in (
                ("dropbearkey", '[ "$#:$1:$2" = "3:-y:-f" ] || exit 1\necho "Public key portion is:"'),
                ("ssh-keygen", '[ "$#:$1:$2:$3:$4" = "5:-y:-P::-f" ] || exit 1')):
            self.put(self.root / "stubs" / program, "#!/bin/sh\n" + check + '''
for key; do :; done
case $(cat "$key") in
    "private host key") echo "ssh-ed25519 public" ;;
    rsa) echo "ssh-rsa public" ;;
    encrypted) echo "ssh-ed25519 public"; exit 1 ;;
    *) echo "Cannot load the host key." >&2; exit 1 ;;
esac
''', 755)

        self.put(self.root / "stubs/chown", '#!/bin/sh\necho "$@" > "$host/ownership"\n', 755)

    def put(self, path, text, mode=644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(int(str(mode), 8))

    def stage(self, system, **kw):
        for name in pcboot.DATA.split():
            self.put(self.source / name, "data for " + name)
        files = pcboot.render(system, KEYS, **kw)
        self.assertEqual(len(files), len(set(p for p, _, _ in files)))
        self.assertEqual(files, pcboot.render(system, KEYS, **kw))
        for path, mode, text in files:
            if text.startswith("#!") or path.endswith(".conf") or "/conf.d/" in path:
                subprocess.run(["sh", "-n"], input=text, text=True, check=True)
            self.assertNotRegex(text, r"kiwi-relay|configure_networking|ip=dhcp|\bIP=|ipconfig|udhcpc|nm-initrd|network-online|rpm-ostree")
            self.assertNotIn("private host key", text)
            self.assertTrue(path.startswith(("/etc/kiwi-client/boot/", TOOLS + "/", "/etc/dracut.conf.d/", "/usr/lib/dracut/modules.d/")))
            text = text.replace("/etc/kiwi-client/boot", str(self.source)).replace("/etc/initramfs-tools/", str(self.host) + TOOLS + "/")
            text = text.replace(MODULE, str(self.host) + MODULE)
            self.put(self.host / path[1:], text, mode)

    def build(self, script, ok=True, network="network-manager", umask="0022"):
        env = dict(os.environ, host=str(self.host), DESTDIR=str(self.image), initdir=str(self.image), network=network,
                   PATH=str(self.root / "stubs") + ":" + os.environ["PATH"])
        shell = "bash" if script.startswith(DRACUT) else "sh"
        result = subprocess.run([shell, "-c", "umask " + umask + "\n" + script], env=env, text=True, capture_output=True, timeout=5)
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
        for name in pcboot.DATA.split():
            self.assertEqual(self.contents("etc/kiwi-boot/" + name, 0o600), "data for " + name)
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
        self.put(self.host / "usr/bin/ip", "ip", 755)
        self.put(self.host / "usr/bin/dropbearkey", "reader", 755)
        self.put(self.host / "usr/bin/dbclient", "client", 755)
        self.put(self.host / "usr/share/cryptsetup/initramfs/bin/cryptroot-unlock", "cryptroot", 755)
        self.put(self.image / "lib/cryptsetup/askpass", "askpass", 755)
        self.put(self.image / "bin/busybox", "busybox", 755)
        conf = "conf/conf.d/kiwi-pc-ssh"
        self.put(self.image / conf, (self.host / TOOLS[1:] / "conf.d/kiwi-pc-ssh").read_text())
        for path in (self.host / "etc/initramfs-tools/scripts").glob("*/*"):
            target = self.image / "scripts" / path.parent.name / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target)
        script = (self.host / HOOK[1:]).read_text().replace('$(command -v ip)', '/usr/bin/ip')
        return script.replace(". /usr/share/initramfs-tools/hook-functions", INITRAMFS).replace(
            "' /usr/sbin/dropbear ", "' \"$host/usr/sbin/dropbear\" ")

    def test_debian(self):
        self.build(self.debian())
        self.assertEqual(list((self.host / TOOLS[1:] / "hooks").iterdir()), [self.host / HOOK[1:]])
        self.check_keys("root/.ssh/authorized_keys", dropbear)
        self.assertEqual(self.contents("bin/cryptroot-unlock", 0o755), "cryptroot")
        self.assertFalse((self.image / "usr/bin/dbclient").exists())
        self.assertEqual(self.contents("etc/kiwi-boot/ip", 0o755), "ip")
        self.assertEqual(self.contents("usr/bin/dropbearkey", 0o755), "reader")
        self.assertEqual(self.contents("usr/sbin/dropbear", 0o755), "mlkem768x25519-sha256")
        self.assertIn(":/root:/bin/sh", self.contents("etc/passwd"))
        self.assertIn("UMASK=0077", (self.host / "etc/initramfs-tools/conf.d/kiwi-pc-ssh").read_text())
        self.assertFalse((self.image / "scripts/init-premount/kiwi-pc-ssh").exists())
        self.assertIn("kill ", self.contents("scripts/local-bottom/kiwi-pc-ssh", 0o755))

    def debian_skipped(self, script):
        result = self.build(script)
        self.assertRegex(result.stderr, r"^[^.!?\n]{1,139}\.\n$")
        self.assertIn("Boot SSH", result.stderr)
        for path in ("etc/kiwi-boot/host_key", "conf/conf.d/kiwi-pc-ssh", "scripts/init-premount/kiwi-pc-ssh",
                     "scripts/local-bottom/kiwi-pc-ssh", "root/.ssh/authorized_keys", "usr/sbin/dropbear", "usr/bin/dropbearkey", "etc/kiwi-boot/ip"):
            if (self.image / path).exists():
                self.assertEqual(self.contents(path), "other", path)
        for name in pcboot.DATA.split():
            self.assertFalse((self.image / "etc/kiwi-boot" / name).exists())
        self.assertFalse(list((self.image / "etc/kiwi-boot").glob("[0-9a-f]" * 32)))

    def test_debian_skips_a_conflict_or_missing_hybrid_exchange(self):
        script = self.debian()
        self.put(self.image / "usr/sbin/dropbear", "other")
        self.debian_skipped(script)
        self.assertEqual(self.contents("usr/sbin/dropbear"), "other")
        (self.image / "usr/sbin/dropbear").unlink()
        self.put(self.host / "usr/sbin/dropbear", "unsupported")
        self.debian_skipped(script)

    def test_debian_keeps_console_unlock_after_a_failure(self):
        for path in ("host_key", "authorized_keys", "ca.pem", "local-bottom", "mark"):
            with self.subTest(path=path):
                script = self.debian()
                self.put(self.image / "bin/cryptroot-unlock", "native", 755)
                if path == "host_key":
                    self.put(self.source / path, "wrong format", 600)
                else:
                    (self.source / path).unlink()
                self.debian_skipped(script)
                for name in ("passwd", "group"):
                    self.assertFalse((self.image / "etc" / name).exists())
                self.assertEqual(self.contents("bin/cryptroot-unlock", 0o755), "native")
                self.assertEqual(self.contents("lib/cryptsetup/askpass", 0o755), "askpass")
                self.put(self.source / "host_key", "private host key", 600)
                shutil.rmtree(self.image)

    def test_debian_unmarked_console_image_does_not_replace_a_private_image(self):
        self.put(self.host / "hook", self.debian(), 755)
        current = self.root / "initrd"
        current.write_text("old")
        script = images.private_build(str(self.root), 'builder "$i"', "cat") + r'''
builder() {
    sh "$host/hook" || return 1
    (cd "$DESTDIR" && find . -type f -printf '%P\n') > "$1"
    cp "$1" "$host/listing"
}
mark=$(sh "$host/etc/kiwi-client/boot/mark" sum)
build_image 6 initrd 1 "$mark"
'''
        self.put(self.source / "host_key", "invalid", 600)
        self.build(script, ok=False)
        self.assertIn("lib/cryptsetup/askpass", (self.host / "listing").read_text().splitlines())
        self.assertEqual(current.read_text(), "old")
        self.put(self.source / "host_key", "private host key", 600)
        self.build(script)
        self.assertIn("scripts/local-bottom/kiwi-pc-ssh", current.read_text().splitlines())

    def test_debian_restores_existing_accounts_on_late_failure(self):
        hook = self.debian()
        self.put(self.image / "etc/passwd", "nobody:x:65534:65534::/:/bin/false\n")
        self.put(self.image / "etc/group", "nogroup:x:65534:\n")
        self.put(self.source / "mark", "exit 1")
        self.debian_skipped(hook)
        self.assertEqual(self.contents("etc/passwd"), "nobody:x:65534:65534::/:/bin/false\n")
        self.assertEqual(self.contents("etc/group"), "nogroup:x:65534:\n")
        self.assertFalse((self.image / "bin/cryptroot-unlock").exists())

    def test_debian_requires_both_package_hooks(self):
        for path in ("bin/busybox", "lib/cryptsetup/askpass"):
            with self.subTest(path=path):
                script = self.debian()
                (self.image / path).unlink()
                self.debian_skipped(script)
                self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())
                shutil.rmtree(self.image)

    def test_debian_refuses_a_second_server_or_other_keys(self):
        script = self.debian()
        for path in ("usr/sbin/sshd", "root/.ssh/authorized_keys", "etc/kiwi-boot/host_key"):
            with self.subTest(path=path):
                self.put(self.image / path, "other")
                self.debian_skipped(script)
                self.assertEqual(self.contents(path), "other")
                self.assertFalse((self.image / "usr/sbin/dropbear").exists())
                (self.image / path).unlink()

    def test_debian_preserves_an_existing_unlock_link(self):
        script = self.debian()
        link = self.image / "bin/cryptroot-unlock"
        link.symlink_to("missing")
        self.debian_skipped(script)
        self.assertEqual(os.readlink(link), "missing")

    def test_debian_checks_the_root_shell_but_allows_a_locked_password(self):
        script = self.debian()
        for entry in ("root:!:0:0::/root:/bin/false\n", "nobody:x:65534:65534::/:/bin/false"):
            self.put(self.image / "etc/passwd", entry)
            self.debian_skipped(script)
            self.assertEqual(self.contents("etc/passwd"), entry)
        shutil.rmtree(self.image)
        script = self.debian()
        self.put(self.image / "etc/passwd", "root:!:0:0::/root:/bin/sh\n")
        self.assertEqual(self.build(script).stderr, "")
        self.check_keys("root/.ssh/authorized_keys", dropbear)

    def test_debian_mark_includes_conf(self):
        hook = self.debian()
        script = "set -- sum\n" + (self.source / "mark").read_text()
        before = self.build(script).stdout
        self.build(hook)
        self.assertTrue((self.image / "etc/kiwi-boot" / before.strip()).is_file())
        self.put(self.host / "etc/initramfs-tools/conf.d/kiwi-pc-ssh", "UMASK=0022\n")
        self.assertNotEqual(before, self.build(script).stdout)

    def test_debian_stops_the_listener_and_sessions(self):
        self.build(self.debian())
        daemon = self.image / "usr/sbin/dropbear"
        self.put(self.image / "usr/bin/server", '#!/bin/sh\necho 23 > "$3"\n', 755)
        daemon.unlink()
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

        pidfile = self.image / "run/kiwi-pc-ssh.pid"
        pidfile.write_text("23\n")
        events = run("local-bottom", '''
kill() { echo "$*"; }
sleep() { echo wait; rm -f "$DESTDIR/proc/23/exe"; }
''')
        self.assertEqual(events.splitlines(), ["-TERM 23", "-TERM 24", "wait", "-KILL 24"])
        self.assertFalse(pidfile.exists())

    def fedora(self):
        self.stage("fedora", **FEDORA)
        self.put(self.root / "stubs/ssh", "#!/bin/sh\necho mlkem768x25519-sha256", 755)
        for path in ("usr/sbin/sshd", "usr/libexec/openssh/sshd-session", "usr/libexec/openssh/sshd-auth", "usr/bin/ssh", "usr/bin/ssh-keygen", "usr/bin/nmcli",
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

    def test_only_a_loadable_ed25519_host_key_can_start_a_server(self):
        for build, skipped in ((self.debian, self.debian_skipped), (self.fedora, self.skipped)):
            for key in ("wrong format", "rsa", "encrypted"):
                with self.subTest(system=build.__name__, key=key):
                    script = build()
                    self.put(self.source / "host_key", key, 600)
                    skipped(script)
                    self.assertFalse((self.image / "usr/sbin/sshd").exists())
                    shutil.rmtree(self.image)

    def test_directory_modes_do_not_depend_on_umask(self):
        for build in (self.debian, self.fedora):
            for mask in ("0002", "0077"):
                with self.subTest(system=build.__name__, umask=mask):
                    if self.image.exists():
                        shutil.rmtree(self.image)
                    script = build()
                    if mask == "0077":
                        for path in ("root/.ssh", "etc/kiwi-boot", "var/empty/sshd"):
                            (self.image / path).mkdir(parents=True)
                            (self.image / path).chmod(0o775)
                    self.assertEqual(self.build(script, umask=mask).stderr, "")
                    for path in ("root", "root/.ssh", "etc/kiwi-boot", "var/empty/sshd"):
                        self.assertEqual((self.image / path).stat().st_mode & 0o777, 0o711 if path == "var/empty/sshd" else 0o700, path)
                    self.assertEqual((self.host / "ownership").read_text().split(), ["0:0", str(self.image / "var/empty/sshd")])
                    (self.host / "ownership").unlink()

    def test_fedora_depends_on_network_manager(self):
        self.fedora()
        script = (self.host / MODULE[1:]).read_text()
        self.assertEqual(set(self.build(script + "\ndepends").stdout.split()), {"systemd", "network-manager"})

    def test_fedora(self):
        self.assertEqual(self.build(self.fedora()).stderr, "")
        self.check_keys("etc/kiwi-boot/authorized_keys", openssh)
        self.assertFalse((self.image / "usr/bin/ssh").exists())
        for path in ("usr/sbin/sshd", "usr/libexec/openssh/sshd-session", "usr/libexec/openssh/sshd-auth",
                     "usr/lib/systemd/systemd-reply-password", "usr/bin/stat"):
            self.assertEqual(self.contents(path, 0o755), path)
        self.assertEqual((self.image / "usr/share/empty.sshd").stat().st_mode & 0o777, 0o711)     # (its sshd -t fails without it)
        self.assertIn("root:x:0:0:", self.contents("etc/passwd"))
        self.assertIn("sshd:x:74:", self.contents("etc/passwd"))
        self.assertTrue(self.contents("etc/kiwi-shadow", 0o600).startswith("root:*:"))
        command = self.contents("usr/bin/kiwi-boot-unlock", 0o755)
        self.assertIn(FEDORA["source"], command)
        self.assertIn(FEDORA["mapper"], command)
        self.assertFalse(list((self.image / "etc/systemd/system").glob("*.wants/*ssh*")))
        unit = self.contents("etc/systemd/system/kiwi-pc-ssh@.service")
        for line in ("ConditionPathExists=/etc/initrd-release", "Conflicts=initrd-switch-root.target", "BindReadOnlyPaths=/etc/kiwi-shadow:/etc/shadow",
                     "TimeoutStopSec=5s",
                     "ExecStart=/usr/sbin/sshd -D -e -f /etc/kiwi-boot/sshd_config -o ListenAddress=%i"):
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
        self.assertRegex(result.stderr, r"^Dracut skipped [^.!?\n]{1,124}\.\n$")
        for name in ("host_key", "authorized_keys", "sshd_config"):
            self.assertFalse((self.image / "etc/kiwi-boot" / name).exists(), name)
        self.assertFalse((self.image / "etc/systemd/system/sysinit.target.wants/kiwi-pc-ssh.service").is_symlink())
        for name in pcboot.DATA.split():
            self.assertFalse((self.image / "etc/kiwi-boot" / name).exists())
        self.assertFalse(list((self.image / "etc/kiwi-boot").glob("[0-9a-f]" * 32)))

    def test_fedora_without_network_module(self):
        script = self.fedora()
        self.skipped(script, network="none")
        self.skipped(DRACUT + (self.host / MODULE[1:]).read_text() + "\ninstall", network="none")
        self.assertFalse((self.image / "usr/sbin/sshd").exists())

    def test_fedora_without_a_required_program(self):
        for path in ("usr/libexec/openssh/sshd-session", "usr/bin/nmcli", "usr/bin/ssh-keygen"):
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

    def test_fedora_skips_shells_that_refuse_the_forced_command(self):
        for shell in ("sbin/nologin", "usr/sbin/nologin", "bin/false", "usr/bin/false"):
            with self.subTest(shell=shell):
                script = self.fedora()
                root = f"root:x:0:0::/root:/{shell}\n"
                self.put(self.image / "etc/passwd", root)
                self.put(self.image / shell, "refuse", 755)
                self.skipped(script)
                self.assertEqual(self.contents("etc/passwd"), root)
                self.assertFalse((self.image / "usr/sbin/sshd").exists())

    def test_fedora_skips_kdump_images(self):
        for settings in ("outfile=/boot/initramfs-6.1kdump.img", 'network="network-manager kdumpbase"'):
            with self.subTest(settings=settings):
                script = self.fedora().replace("if check;", settings + "\nif check;")
                self.skipped(script)
                self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())
                shutil.rmtree(self.image)

    def test_fedora_skips_rescue_images(self):
        for settings in ("kernel=0-rescue-1234", "outfile=/boot/initramfs-0-rescue-1234.img",
                         'hostonly=; network="network-manager rescue"'):
            with self.subTest(settings=settings):
                script = self.fedora().replace("if check;", settings + "\nif check;")
                self.skipped(script)
                self.assertFalse((self.image / "usr/sbin/sshd").exists())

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

    def test_fedora_preserves_existing_keys(self):
        script = self.fedora()
        self.put(self.image / "etc/kiwi-boot/authorized_keys", "other")
        self.assertIn("Dracut skipped", self.build(script).stderr)
        self.assertEqual(self.contents("etc/kiwi-boot/authorized_keys"), "other")
        self.assertFalse((self.image / "usr/sbin/sshd").exists())

    def test_fedora_rolls_back_partial_installs(self):
        for failure in ("sshd_config", "edit", "addresses", "mark"):
            with self.subTest(failure=failure):
                if self.image.exists():
                    shutil.rmtree(self.image)
                script = self.fedora()
                if failure in ("sshd_config", "addresses"):
                    (self.source / failure).unlink()
                elif failure == "edit":
                    self.put(self.root / "stubs/ssh", "#!/bin/sh\nexit 0", 755)
                    script = script.replace("if check;", 'sed() { [ "$1" != -i ] && command sed "$@"; }\nif check;')
                else:
                    self.put(self.source / "mark", "exit 1")
                self.skipped(script)
                for path in ("etc/kiwi-shadow", "usr/bin/kiwi-boot-unlock", "etc/systemd/system/kiwi-pc-ssh@.service"):
                    self.assertFalse((self.image / path).exists(), path)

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

    def test_package_builders_obey_the_trial_kernel_list(self):
        for build, skipped, var in ((self.debian, self.debian_skipped, "version"), (self.fedora, self.skipped, "kernel")):
            with self.subTest(builder=build.__name__):
                script = build()
                self.put(self.source / "kernels", "6.10\n")
                if var == "version":
                    skipped("version=6.1\n" + script)
                else:
                    skipped(script.replace("if check;", "kernel=6.1\nif check;"))
                self.assertFalse((self.image / "etc/kiwi-boot/host_key").exists())
                shutil.rmtree(self.image)

    def test_existing_dropbearkey_survives_a_failed_hook(self):
        script = self.debian()
        self.put(self.image / "usr/bin/dropbearkey", "other", 755)
        (self.source / "mark").unlink()
        self.debian_skipped(script)
        self.assertEqual(self.contents("usr/bin/dropbearkey"), "other")

    @unittest.skipUnless(shutil.which("shellcheck"), "ShellCheck is unavailable.")
    def test_shellcheck(self):
        for shell, text in (("sh", pcboot.HOOK), ("bash", pcboot.MODULE), ("bash", pcboot.SH)):
            result = subprocess.run(["shellcheck", "-S", "warning", "-e", "SC2154", "-s", shell, "-"],
                                    text=True, input=text, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout)
