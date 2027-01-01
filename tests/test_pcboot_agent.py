"""Run the PC's agent with temporary boot images and stand-ins for both builders."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(sys.path[0], "..", "lib"))

import desktop_keys
import test_agent_away
from kiwiserver import awayboot, clientagent, pcboot
from kiwiserver.targets import _bootssh
from test_pcboot import KEYS

BARE = [k.rsplit(" ", 1)[0] for k in KEYS]
HOST = BARE[0]
PIN = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(HOST.split()[1])).digest()).decode().rstrip("=")


def section(keys=BARE, pin=PIN):
    encoded = base64.b64encode("".join(k + "\n" for k in keys).encode()).decode()
    return f"boot_ssh on\nboot_ssh_keys {encoded}\n" + (f"boot_ssh_pin {pin}\n" if pin else "")


class Parse(unittest.TestCase):
    def test_strict_facts(self):
        for name, value in (("boot_ssh_key", HOST), ("boot_ssh_keys", "b" * 64),
                            *(("boot_ssh", state) for state in "off waiting installed on removing failed".split()),
                            *(("boot_ssh_why", why) for why in "profile image boot-system no-disk other-ssh room packages build".split())):
            line = f"{name} {value}\n"
            self.assertEqual(clientagent.parse(line)[name], value)
            for bad in (line + line, line + name + " bad\n", name + " bad\n" + line, line.rstrip() + "x" * 500, line.rstrip() + " ", name + " ?"):
                self.assertNotIn(name, clientagent.parse(bad))
        for value in ("ssh-ed25519 " + "A" * 68, HOST + " comment", "restrict " + HOST, HOST[:-1]):
            self.assertNotIn("boot_ssh_key", clientagent.parse("boot_ssh_key " + value))


class Agent(test_agent_away.Agent):
    def setUp(self):
        super().setUp()
        self.root = Path(self.t)
        self.st = self.root / "state"
        self.pc = self.root / "agent/pc"
        self.boot = self.root / "images"
        self.boot.mkdir()
        (self.root / "bin/rpm-ostree").unlink()
        self.script = (self.script.replace("/usr/share/initramfs-tools", self.t + "/tools")
                       .replace("/usr/lib/dracut", self.t + "/dracut").replace("/boot/", self.t + "/images/")
                       .replace('"/boot"', '"' + str(self.boot) + '"'))
        self.script = self.script.replace("#!/bin/bash\n", "#!/bin/bash\nexport T=" + self.t + "\n", 1)
        self.env = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], T=self.t)
        self.profile += b"control https://control.test 192.168.1.1 10.1.1.1\n"
        self.w("agent/ca.pem", self.ca + "\n")
        self.w("agent/facts.sh", pcboot.FACTS.replace("/var/lib/kiwi-client", self.t + "/state"))
        self.stub("findmnt", "echo /dev/mapper/luks-abcd")
        self.stub("lsblk", '[ -e "$T/plain" ] || printf "/dev/mapper/luks-abcd crypt\\n/dev/vda2 part\\n"')
        self.stub("cryptsetup", '[ "$1" = luksUUID ] && echo abcd || echo "$*" >> "$T/unsafe"')
        self.stub("clevis", 'echo "$*" >> "$T/unsafe"')
        self.stub("dpkg-query", 'if [[ $* == *dropbear-bin ]]; then [ -e "$T/installed" ]; else [ -e "$T/conflict" ]; fi && echo installed')
        self.stub("rpm", 'if [[ $* == *openssh-server ]]; then [ -e "$T/installed" ]; else [ -e "$T/conflict" ]; fi')
        for name in ("apt-get", "dnf"):
            self.stub(name, 'echo "$*" >> "$T/packages"; [ ! -e "$T/fail-pkg" ] && touch "$T/installed"')
        for name in ("dropbearkey", "ssh-keygen"):
            self.stub(name, f'''[ -e "$T/installed" ] || exit 1
case "$1" in
    -y) echo "{HOST} user@host" ;;
    *) while [ "$1" != -f ]; do shift; done; echo private > "$2"; echo made >> "$T/keygen" ;;
esac''')
        self.stub("stat", 'if [ -e "$T/full" ] && [ "$1" = -f ]; then echo "0 4096"; elif [ "$3" = "%a %S" ]; then echo "100000 4096"; else exec /usr/bin/stat "$@"; fi')
        self.stub("systemctl", "exit 0")
        self.stub("flock", 'exec /usr/bin/flock "$@"')
        self.debian()

    def stub(self, name, body):
        self.w("bin/" + name, "#!/bin/bash\n" + body + "\n", 0o755)

    def debian(self):
        (self.root / "tools").mkdir()
        self.w("tools/hook-functions", "")
        self.stub("update-initramfs", 'echo "$*" >> "$T/all"')
        self.stub("mkinitramfs", "exit 1")
        self.stub("lsinitramfs", 'cat "$1"')
        self.w("images/initrd.img-6.1", "lib/cryptsetup/askpass\n")

    def fedora(self):
        (self.root / "tools/hook-functions").unlink()
        (self.root / "dracut/modules.d/35network-manager").mkdir(parents=True)
        self.stub("dracut", "exit 1")
        self.stub("lsinitrd", 'awk \'{print "-rw-r--r-- root " $1}\' "$1"')
        (self.boot / "initrd.img-6.1").unlink()
        self.w("images/initramfs-6.1.img", "usr/lib/systemd/systemd-cryptsetup\n")

    def agent(self, lines=None, command="pc_reconcile"):
        if lines is not None:
            self.w("profile", self.profile.decode() + lines)
            command = 'pc_profile "$T/profile"'
        script = self.script.partition('if [ "${1:-}" = prove-disk ]; then')[0]
        self.w("short", script + "\n" + command + "\n")
        return subprocess.run(["bash", self.t + "/short"], env=self.env, text=True, capture_output=True, timeout=10, check=True)

    def facts(self):
        raw = subprocess.check_output(["bash", self.t + "/agent/facts.sh"], env=self.env, text=True)
        return clientagent.parse(raw)

    def test_signed_apply_and_report(self):
        body = self.profile + section(pin=None).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent()
        self.run_agent()
        self.assertIn("boot_ssh waiting\n", self.read("run/sent.1"))
        self.assertIn("boot_ssh_key " + HOST + "\n", self.read("run/sent.1"))
        self.assertNotIn("private", self.read("run/sent.1"))

    def test_boot_ssh_comes_after_the_vpn_and_holds_up_nothing(self):
        """A boot image takes minutes, and one that could not be noted ended the whole profile before its VPN was set up."""
        for old, new in (('vpn_part "$p" ) 7>', 'echo vpn >> "$T/order"; [ ! -e "$T/no-vpn" ] ) 7>'),
                         ('pc_profile "$p" || return 1', 'echo ssh >> "$T/order"; [ ! -e "$T/no-ssh" ] || return 1')):
            self.assertEqual(self.script.count(old), 1)
            self.script = self.script.replace(old, new)
        body = self.profile + section(pin=None).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        for bad, done in (("no-ssh", False), ("no-vpn", False), ("", True)):
            for name in ("order", "no-ssh", "no-vpn"):
                (self.root / name).unlink(missing_ok=True)
            if bad:
                self.w(bad, "")
            self.answer("profile " + hashlib.sha256(body).hexdigest())
            self.run_agent()
            self.assertEqual((self.read("order"), (self.st / "profile.sum").exists()), ("vpn\nssh\n", done), bad)

    def test_no_section_invalid_waiting_and_wrong_pin(self):
        self.agent("")
        self.agent("boot_ssh off\n")
        self.assertFalse(list(self.st.glob("ssh.*")))
        self.assertFalse(self.pc.exists())
        self.agent(section(pin=None))
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "waiting", "boot_ssh_key": HOST})
        self.assertEqual(self.pc.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.pc / "host_key").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.read("state/ssh.keys"), "\n".join(sorted(BARE)) + "\n")
        self.agent("")
        self.assertEqual(self.facts()["boot_ssh"], "waiting")
        self.agent(section(pin="SHA256:" + "A" * 43))
        self.assertEqual(self.facts()["boot_ssh"], "waiting")
        self.assertEqual(self.read("keygen"), "made\n")
        self.assertFalse((self.pc / "authorized_keys").exists())
        before = self.read("state/ssh.keys")
        for bad in ("boot_ssh on\n", "boot_ssh off\nboot_ssh_keys xx\n", section([]), section([HOST + " garbage"]),
                    section([HOST, HOST]), section(["ssh-ed25519 " + "A" * 68]), section(pin="x"),
                    section() + "boot_ssh off\n", section() + "boot_ssh_pin " + PIN + "\n", section() + "boot_ssh_keys abc\n"):
            self.agent(bad)
            self.agent()
            self.assertEqual(self.facts()["boot_ssh"], "failed", bad)
            self.assertEqual(self.facts()["boot_ssh_why"], "profile", bad)
            self.assertEqual(self.read("state/ssh.keys"), before)
        self.assertEqual(self.read("unsafe"), "")

    def test_refusals(self):
        for n, (why, file) in enumerate((("image", "bin/bootc"), ("image", "bin/rpm-ostree"), ("no-disk", "plain"),
                                         ("other-ssh", "conflict"), ("room", "full"), ("packages", "fail-pkg"))):
            self.w(file, "", 0o755)
            self.profile += f"attempt {n}\n".encode()
            self.agent(section())
            self.assertEqual(self.facts()["boot_ssh_why"], why)
            self.assertFalse(self.pc.exists())
            (self.root / file).unlink()
        self.assertIn("dropbear-bin", self.read("packages"))
        self.assertNotIn("dropbear-initramfs", self.read("packages"))
        self.fedora()
        (self.root / "dracut/modules.d/35network-manager").rmdir()
        self.profile += b"attempt other\n"
        self.agent(section())
        self.assertEqual(self.facts()["boot_ssh_why"], "boot-system")
        self.assertEqual(self.read("unsafe"), "")

    def builders(self):
        for command in ("mkinitramfs", "dracut"):
            self.stub(command, r'''
[ "$KIWI_BOOT_LOCKED" = 1 ] || exit 5
if flock -n "$T/state/boot-images.lock" true; then exit 6; fi
echo "$3" >> "$T/made"
[ ! -e "$T/fail-$3" ] || exit 1
if [ "$1" = -o ]; then echo lib/cryptsetup/askpass
else echo usr/lib/systemd/systemd-cryptsetup; echo usr/lib/systemd/systemd-ask-password-console; fi > "$2"
[ ! -e "$T/no-console" ] || echo broken > "$2"
if [ -e "$T/sys/kiwi-away/loop" ] && [ ! -e "$T/no-loop" ]; then echo etc/kiwi-away/loop >> "$2"; fi
s=$T/agent/pc
if [ -s "$s/authorized_keys" ] && [ ! -e "$T/no-ssh" ] && grep -qxF -e all -e "$3" "$s/kernels"; then
    echo etc/kiwi-boot/host_key >> "$2"
    echo "etc/kiwi-boot/$(sh "$s/mark" sum)" >> "$2"
fi
exit 0
''')

    def kernels(self):
        self.builders()
        for v in ("6.2", "6.10"):
            self.w("images/initrd.img-" + v, "lib/cryptsetup/askpass\n")

    def ready(self):
        mark = self.read("state/ssh.built").split()[0]
        self.assertRegex(mark, "^[0-9a-f]{32}$")
        (self.root / "run/kiwi-pc-ssh").mkdir(exist_ok=True)
        self.w("run/kiwi-pc-ssh/ready", mark + "\n")

    def prove(self):
        self.ready()
        self.w("boot_id", "boot-2\n")
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "on")

    def test_trial_and_proof(self):
        self.kernels()
        self.agent(section(BARE[::-1]))
        self.assertEqual(self.read("made"), "6.10\n")
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.facts()["boot_ssh_keys"], hashlib.sha256(("\n".join(sorted(BARE)) + "\n").encode()).hexdigest())
        self.assertEqual((self.pc / "authorized_keys").read_text().splitlines(), [_bootssh.dropbear_controller(k) for k in sorted(BARE)])
        self.assertEqual((self.pc / "page").read_text(), "https://control.test\n")
        self.assertEqual((self.pc / "addresses").read_text(), "192.168.1.1 10.1.1.1\n")
        self.assertEqual((self.pc / "ca.pem").read_text(), self.ca + "\n")
        self.assertIn("ssh_ready", self.read("sys/kiwi-away/loop"))
        self.ready()
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.read("made"), "6.10\n")
        self.w("run/kiwi-pc-ssh/ready", "b" * 32 + "\n")
        self.w("boot_id", "boot-2\n")
        self.agent()
        self.assertEqual(self.read("made"), "6.10\n")
        self.prove()
        self.agent()
        self.assertCountEqual(self.read("made").split(), ["6.1", "6.2", "6.10"])
        for f in self.boot.glob("initrd.*"):
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            self.assertIn(self.read("state/ssh.built").split()[0], f.read_text())

    def test_fedora_single(self):
        self.fedora()
        self.builders()
        self.agent(section())
        self.assertIn("openssh-server", self.read("packages"))
        self.assertEqual(self.read("made"), "6.1\n")
        self.assertIn("/dev/disk/by-uuid/abcd", self.read("agent/pc/kiwi-boot-unlock"))
        self.assertIn("/dev/mapper/luks-abcd", self.read("agent/pc/kiwi-boot-unlock"))
        self.assertEqual((self.pc / "authorized_keys").read_text().splitlines(), [_bootssh.openssh_controller(k) for k in sorted(BARE)])
        self.assertIn("network-manager", self.read("sys/dracut.conf.d/kiwi-away.conf"))
        self.assertNotIn("clevis", self.read("sys/dracut.conf.d/kiwi-away.conf"))
        self.assertIn("flock", self.read("sys/dracut.conf.d/kiwi-pc.conf"))
        self.prove()
        self.assertEqual(self.read("made"), "6.1\n")

    def test_reject_incomplete_build_and_retry_after_a_day(self):
        self.builders()
        for i, marker in enumerate(("no-ssh", "no-loop", "no-console")):
            self.w(marker, "")
            self.profile += f"attempt {i}\n".encode()
            self.agent(section())
            self.assertEqual(self.facts()["boot_ssh_why"], "build")
            self.assertEqual(self.read("images/initrd.img-6.1"), "lib/cryptsetup/askpass\n")
            (self.root / marker).unlink()
        self.agent()
        self.assertEqual(self.read("made").split(), ["6.1"] * 3)
        os.utime(self.st / "ssh.tried", (0, 0))
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")

    def test_rotation_updates_every_image_and_never_claims_mixed_keys(self):
        self.kernels()
        self.agent(section())
        self.prove()
        self.w("made", "")
        self.w("fail-6.2", "")
        self.agent(section(BARE[1:]))
        self.assertCountEqual(self.read("made").split(), ["6.1", "6.2", "6.10"])
        self.assertEqual(self.facts()["boot_ssh"], "failed")
        self.assertNotIn("boot_ssh_keys", self.facts())
        (self.root / "fail-6.2").unlink()
        self.agent()
        self.assertEqual(len(self.read("made").split()), 3)
        self.agent(section(BARE[:1]))
        self.assertEqual(self.facts()["boot_ssh_keys"], hashlib.sha256((HOST + "\n").encode()).hexdigest())
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.read("keygen"), "made\n")
        self.assertEqual(self.read("unsafe"), "")

    def test_waiting_can_be_switched_off_without_building(self):
        self.agent(section(pin=None))
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "off"})
        self.assertFalse(self.pc.exists())
        self.assertEqual(self.read("made"), "")

    def test_removing_and_leave_keep_host_and_agent_until_every_image_is_clean(self):
        self.kernels()
        self.agent(section())
        self.prove()
        self.w("fail-6.2", "")
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "removing", "boot_ssh_key": HOST})
        self.assertEqual(self.read("agent/pc/host_key"), "private\n")
        self.assertFalse((self.pc / "authorized_keys").exists())
        self.assertFalse((self.root / "sys/initramfs-tools/hooks/kiwi-pc-ssh").exists())
        for path in self.boot.glob("initrd.*"):
            self.assertEqual("host_key" in path.read_text(), path.name.endswith("6.2"))
        self.stub("id", "echo 0")
        self.stub("nft", "exit 0")
        self.stub("ip", "exit 0")
        self.run_agent("leave", rc=1)
        self.assertTrue((self.root / "bin/kiwi-client-agent").exists())
        self.assertTrue((self.pc / "host_key").exists())
        (self.root / "fail-6.2").unlink()
        self.run_agent("leave")
        self.assertFalse((self.root / "bin/kiwi-client-agent").exists())
        self.assertFalse(self.pc.exists())
        for path in self.boot.glob("initrd.*"):
            self.assertNotIn("kiwi-", path.read_text())
        self.assertEqual(self.read("unsafe"), "")

    def test_off_keeps_network_for_binding(self):
        self.fedora()
        self.builders()
        self.w("state/unlock.slot", "1\n")
        self.w("state/boot.sum", awayboot.SUM + "\n")
        self.agent(section())
        self.assertIn("clevis", self.read("sys/dracut.conf.d/kiwi-away.conf"))
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "off"})
        self.assertIn("etc/kiwi-away/loop", self.read("images/initramfs-6.1.img"))
        self.assertNotIn("ssh_ready", self.read("sys/kiwi-away/loop"))
        self.assertFalse((self.root / "sys/dracut.conf.d/kiwi-pc.conf").exists())
        self.assertFalse(self.pc.exists())
        self.assertEqual(self.read("state/unlock.slot"), "1\n")
        self.assertEqual(self.read("unsafe"), "")

    def test_shared_builds_preserve_the_other_part_and_share_the_lock(self):
        self.kernels()
        self.agent(section())
        self.w("state/unlock.slot", "1\n")
        self.w("made", "")
        self.agent(command="away_boot on")
        self.assertCountEqual(self.read("made").split(), ["6.1", "6.2", "6.10"])
        self.assertEqual(self.read("state/boot.sum").strip(), awayboot.SUM)
        self.assertIn("ssh_ready", self.read("sys/kiwi-away/loop"))
        self.assertEqual(self.read("all"), "")
        trial = self.boot / "initrd.img-6.10"
        for path in self.boot.glob("initrd.*"):
            self.assertIn("kiwi-away/loop", path.read_text())
            self.assertEqual("host_key" in path.read_text(), path == trial)
        self.w("no-ssh", "")
        self.agent(command="! away_boot on")
        self.assertIn("The computer kept each boot image it could not rebuild.", self.read("logged"))
        self.assertIn("host_key", trial.read_text())
        self.assertIn("kiwi-away/loop", trial.read_text())
        self.assertEqual(self.read("state/boot.sum").strip(), awayboot.SUM)
        self.assertFalse((self.st / "boot.failed").exists())
        self.assertEqual(self.read("unsafe"), "")
        self.agent(section(BARE[:1]))
        self.assertEqual(self.facts()["boot_ssh"], "failed")
        self.assertIn("kiwi-away/loop", trial.read_text())
        self.assertTrue((self.root / "sys/kiwi-away/loop").is_file())
        (self.root / "no-ssh").unlink()
        (self.st / "unlock.slot").unlink()
        self.agent(command="away_boot off")
        self.assertIn("host_key", trial.read_text())
        self.assertIn("kiwi-away/loop", trial.read_text())
        self.assertFalse((self.st / "boot.sum").exists())
        self.agent("boot_ssh off\n")
        self.assertFalse((self.root / "sys/kiwi-away/loop").exists())
        for path in self.boot.glob("initrd.*"):
            self.assertNotIn("kiwi-", path.read_text())

    def test_power_cut_after_each_note(self):
        self.builders()
        self.stub("mv", r'''
/usr/bin/mv "$@" || exit 1
path=${@: -1}
if [ "${path##*/}" = "$(cat "$T/cut" 2>/dev/null)" ]; then
    rm -f "$T/cut"
    kill -KILL "$PPID"
fi
''')
        def cut(name, lines=None):
            self.w("cut", name + "\n")
            with self.assertRaises(subprocess.CalledProcessError, msg=name):
                self.agent(lines)
            self.assertFalse((self.root / "cut").exists(), name)

        cut("ssh.pending", section())
        for note in ("ssh.ca", "ssh.keys", "ssh.pin", "ssh.control", "ssh.want", "ssh.profile", "host_key", "ssh.public",
                     "ssh.seen", "ssh.active", "ssh.built", "ssh.digest", "ssh.state"):
            cut(note)
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.read("made"), "6.1\n")
        self.assertEqual(self.read("keygen"), "made\n")
        self.assertFalse((self.st / "ssh.scan").exists())
        self.prove()
        cut("ssh.pending", "boot_ssh off\n")
        cut("ssh.state")
        self.agent()
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "off"})
        self.assertFalse(self.pc.exists())
        cut("host_key", section())
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.read("made").split(), ["6.1"] * 3)
        cut("ssh.why", "boot_ssh on\n")
        self.agent()
        self.assertEqual(self.facts()["boot_ssh_why"], "profile")
        self.assertEqual(self.facts()["boot_ssh"], "failed")

    def test_backup_copies_rotate_and_leave_with_their_kernel(self):
        self.builders()
        self.agent(section())
        current = self.boot / "initrd.img-6.1"
        copies = [self.boot / (current.name + suffix) for suffix in (".dpkg-bak", ".bak", ".old-dkms", ".dpkg-old")]
        for copy in copies:
            os.link(current, copy)
        before = current.read_text()
        self.agent(section(BARE[:1]))
        self.assertNotEqual(before, current.read_text())
        for copy in copies:
            self.assertEqual(copy.read_text(), current.read_text())
        self.agent("boot_ssh off\n")
        for path in [current, *copies]:
            self.assertNotIn("kiwi-", path.read_text())

    def test_room_includes_the_old_image(self):
        self.builders()
        self.stub("stat", 'if [ "$3" = "%a %S" ]; then echo "10000 4096"; else exec /usr/bin/stat "$@"; fi')
        with (self.boot / "initrd.img-6.1").open("ab") as f:
            f.truncate(10000000)
        self.agent(section())
        self.assertEqual(self.facts()["boot_ssh_why"], "room")
        self.assertFalse(self.pc.exists())
        self.assertEqual(self.read("packages"), "")

    def test_missing_section_leaves_the_image_inputs_alone(self):
        self.builders()
        self.agent(section())
        self.w("agent/ca.pem", "new network CA\n")
        self.agent("")
        self.agent()
        self.assertEqual(self.read("made"), "6.1\n")
        self.assertEqual(self.read("agent/pc/ca.pem"), self.ca + "\n")

    def test_an_unreadable_image_is_never_proof_of_removal(self):
        self.builders()
        self.agent(section())
        self.stub("lsinitramfs", 'echo lib/cryptsetup/askpass; exit 1')
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts()["boot_ssh"], "removing")
        self.assertTrue((self.pc / "host_key").exists())
        self.assertIn("host_key", self.read("images/initrd.img-6.1"))

    def test_interrupted_private_build_is_removed_even_if_no_image_was_published(self):
        self.builders()
        self.w("no-ssh", "")
        self.agent(section())
        abandoned = self.boot / ".kiwi-boot.abcdefgh"
        abandoned.mkdir()
        (abandoned / "initrd.img-6.1").write_text("private")
        self.agent("boot_ssh off\n")
        self.assertFalse(abandoned.exists())
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_missing_loop_or_unreadable_listing_cannot_count_as_current(self):
        self.builders()
        self.agent(section())
        image = self.boot / "initrd.img-6.1"
        image.write_text(image.read_text().replace("etc/kiwi-away/loop\n", ""))
        self.agent()
        self.assertIn("etc/kiwi-away/loop", image.read_text())
        self.stub("lsinitramfs", 'cat "$1"; exit 1')
        image.touch()
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "failed")
        self.assertNotIn("boot_ssh_keys", self.facts())

    def test_invalid_profile_preserves_an_active_install(self):
        self.builders()
        self.agent(section())
        old = {f: f.read_bytes() for root in (self.pc, self.boot) for f in root.iterdir()}
        self.agent(section([HOST + "\ncommand=bad"]))
        self.agent()
        self.assertEqual(self.facts()["boot_ssh_why"], "profile")
        self.assertEqual({f: f.read_bytes() for root in (self.pc, self.boot) for f in root.iterdir()}, old)
        self.assertEqual(self.read("made"), "6.1\n")

    def test_real_openssh_fingerprint_and_pin(self):
        self.fedora()
        self.builders()
        (self.root / "bin/ssh-keygen").unlink()
        self.agent(section(pin=None))
        public = self.facts()["boot_ssh_key"]
        self.assertNotEqual(public, HOST)
        fp = subprocess.check_output(["ssh-keygen", "-lf", "-"], input=public + "\n", text=True).split()[1]
        self.agent(section(pin=fp))
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.facts()["boot_ssh_key"], public)

    def test_off_during_an_interrupted_reactivation(self):
        self.builders()
        self.agent(section(pin=None))
        self.agent("boot_ssh off\n")
        self.agent("boot_ssh off\n")
        self.assertFalse((self.st / "ssh.pin").exists())
        self.stub("mv", r'''
/usr/bin/mv "$@" || exit 1
if [ "${@: -1}" = "$T/state/ssh.built" ]; then kill -KILL "$PPID"; fi
''')
        with self.assertRaises(subprocess.CalledProcessError):
            self.agent(section())
        self.assertTrue((self.pc / "host_key").exists())
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "off"})
        self.assertFalse(self.pc.exists())
        self.assertFalse((self.st / "ssh.active").exists())

    def test_missing_clevis_never_requests_its_modules(self):
        self.fedora()
        self.builders()
        self.w("state/unlock.slot", "1\n")
        (self.root / "bin/clevis").unlink()
        self.script = self.script.replace("command -v clevis ", "command -v no-clevis-here ")      # (the system the tests run in can have it)
        self.agent(section())
        self.assertNotIn("clevis", self.read("sys/dracut.conf.d/kiwi-away.conf"))
        self.assertNotIn("clevis", self.read("packages"))
        self.assertEqual(self.read("state/unlock.slot"), "1\n")

    def test_retry_reclaims_private_space_before_checking_room(self):
        self.builders()
        self.agent(section())
        abandoned = self.boot / ".kiwi-boot.abcdefgh"
        abandoned.mkdir()
        self.stub("stat", 'if [ -d "$T/images/.kiwi-boot.abcdefgh" ] && [ "$1" = -f ]; then echo "0 4096"; elif [ "$3" = "%a %S" ]; then echo "100000 4096"; else exec /usr/bin/stat "$@"; fi')
        self.agent()
        self.assertFalse(abandoned.exists())
        self.assertEqual(self.facts()["boot_ssh"], "installed")

    def test_rollout_continues_after_a_cut_and_a_fallback_boot(self):
        self.kernels()
        self.agent(section())
        self.ready()
        self.w("boot_id", "boot-2\n")
        self.stub("mv", r'''
/usr/bin/mv "$@" || exit 1
if [ "${@: -1}" = "$T/agent/pc/kernels" ] && grep -qx all "$T/agent/pc/kernels"; then kill -KILL "$PPID"; fi
''')
        with self.assertRaises(subprocess.CalledProcessError):
            self.agent()
        self.w("boot_id", "boot-3\n")
        (self.root / "run/kiwi-pc-ssh/ready").unlink()
        self.agent()
        self.assertCountEqual(self.read("made").split(), ["6.1", "6.2", "6.10"])
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.prove()

    def test_fedora_rotation_keeps_the_console(self):
        self.fedora()
        self.builders()
        self.agent(section())
        image = self.boot / "initramfs-6.1.img"
        before = image.read_bytes()
        self.stub("dracut", self.read("bin/dracut").replace("echo usr/lib/systemd/systemd-ask-password-console", "echo usr/bin/systemd-ask-password"))
        self.agent(section(BARE[1:]))
        self.assertEqual(self.facts()["boot_ssh"], "failed")
        self.assertEqual(image.read_bytes(), before)
        self.assertNotIn("boot_ssh_keys", self.facts())

    def test_current_mark_without_console_does_not_count(self):
        self.builders()
        self.agent(section())
        image = self.boot / "initrd.img-6.1"
        image.write_text(image.read_text().replace("lib/cryptsetup/askpass\n", ""))
        self.agent()
        self.assertIn("lib/cryptsetup/askpass", image.read_text())

    def test_removal_cleans_an_interrupted_input_write(self):
        self.builders()
        self.agent(section())
        leftovers = [self.pc / "authorized_keys.kiwi-new", self.root / "sys/kiwi-away/loop.kiwi-new",
                     self.root / "sys/initramfs-tools/hooks/kiwi-pc-ssh.kiwi-new"]
        for path in leftovers:
            path.write_text("partial")
        self.agent("boot_ssh off\n")
        for path in leftovers:
            self.assertFalse(path.exists(), path)
        self.assertFalse(self.pc.exists())
