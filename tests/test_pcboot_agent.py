"""Run the PC's agent with temporary boot images and stand-ins for both builders."""
import base64
import hashlib
import os
import re
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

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
                       .replace("/usr/lib/modules/", self.t + "/usr-modules/").replace("/lib/modules/", self.t + "/modules/")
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
        (self.root / "modules/6.1").mkdir(parents=True)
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
            command = 'pc_profile "$T/profile" && pc_reconcile'
        script = self.script.partition('if [ "${1:-}" = prove-disk ]; then')[0]
        self.w("short", script + "\n" + command + "\n")
        return subprocess.run(["bash", self.t + "/short"], env=self.env, text=True, capture_output=True, timeout=10, check=True)

    def facts(self):
        raw = subprocess.check_output(["bash", self.t + "/agent/facts.sh"], env=self.env, text=True)
        return clientagent.parse(raw)

    def test_exact_input_bytes(self):
        self.w("state/ssh.active", "debian\n")
        for text in ("key\n\n", "key"):
            self.w("source", text)
            for _ in range(2):
                self.agent(command='away_file 600 "$T/target" < "$T/source"')
                self.assertEqual(self.read("target"), text)

    def test_private_before_write_and_synced_before_rename(self):
        self.w("target", "old")
        self.agent(command=r'''
umask 022
cat() { stat -Lc %a /proc/self/fd/3 3>&1 > "$T/mode"; command cat; }
sync() { return 1; }
! away_file 600 "$T/target" <<< secret
''')
        self.assertEqual(self.read("mode"), "600\n")
        self.assertEqual(self.read("target"), "old")

    def test_profile_only_queues_work(self):
        self.builders()
        self.w("profile", self.profile.decode() + section())
        self.agent(command='pc_profile "$T/profile"')
        self.assertEqual(self.read("packages") + self.read("made"), "")
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "waiting"})
        self.run_agent("boot-ssh")
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        previous = self.facts()
        self.stub("mkinitramfs", 'bash "$T/agent/facts.sh" > "$T/during"\n' + self.read("bin/mkinitramfs"))
        self.agent(section(BARE[:1]))
        self.assertEqual(clientagent.parse(self.read("during")), previous)
        self.assertNotEqual(self.facts()["boot_ssh_keys"], previous["boot_ssh_keys"])

    def test_report_schedules_only_changed_work(self):
        self.builders()
        body = self.profile + section().encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent()
        self.assertTrue((self.st / "profile.sum").exists())
        self.assertIn("--unit=kiwi-client-boot-ssh", self.read("said"))
        self.assertNotIn("--wait", self.read("said"))
        self.assertEqual(self.read("packages") + self.read("made"), "")
        self.run_agent("boot-ssh")
        self.stub("dpkg-query", 'echo query >> "$T/queries"; exit 1')
        self.w("said", "")
        self.run_agent()
        self.assertNotIn("kiwi-client-boot-ssh", self.read("said"))
        self.assertEqual(self.read("queries"), "")
        for change in (lambda: self.w("images/extra", "one"), lambda: self.w("images/extra", "two"),
                       lambda: self.w("images/extra", "longer"), lambda: self.w("boot_id", "boot-2\n"),
                       lambda: setattr(self, "script", re.sub(r"(?m)^VERSION=\d+$", "VERSION=999", self.script))):
            change()
            self.w("said", "")
            self.run_agent()
            self.assertIn("--unit=kiwi-client-boot-ssh", self.read("said"))
            self.run_agent("boot-ssh")

    def test_limits_and_single_worker(self):
        self.builders()
        self.stub("timeout", 'echo "$*" >> "$T/limits"; exec /usr/bin/timeout "$@"')
        self.w("profile", self.profile.decode() + section())
        self.agent(command='pc_profile "$T/profile"')
        self.agent(command='exec 5>"$T/run/kiwi-client-boot-ssh.lock"; flock 5; pc_reconcile')
        self.assertEqual(self.read("made"), "")
        self.agent()
        for name in ("apt-get", "mkinitramfs"):
            self.assertIn(name, self.read("limits"))

    def test_request_during_build_survives(self):
        self.builders()
        self.w("next", self.profile.decode() + "boot_ssh off\n")
        self.stub("mkinitramfs", 'cp "$T/queued" "$T/state/ssh.pending"\n' + self.read("bin/mkinitramfs"))
        self.w("profile", self.profile.decode() + section())
        self.agent(command='pc_request "$T/next" > "$T/queued"; pc_profile "$T/profile"')
        self.agent()
        self.assertNotIn("host_key", self.read("images/initrd.img-6.1"))
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "waiting"})
        self.agent(command="pc_job")
        self.assertIn("kiwi-client-boot-ssh", self.read("said"))
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_shared_build_runs_outside_report(self):
        self.builders()
        self.agent(section())
        self.w("made", "")
        self.w("state/unlock.slot", "1\n")
        self.answer()
        self.run_agent()
        self.assertEqual(self.read("made"), "")
        self.assertIn("--unit=kiwi-client-boot-ssh", self.read("said"))
        self.run_agent("boot-ssh")
        self.assertEqual(self.read("state/boot.sum").strip(), awayboot.SUM)

    def test_leave_waits_for_worker(self):
        self.builders()
        self.agent(section())
        self.agent(command=r'''
( flock 5; touch "$T/locked"; sleep 1.5; touch "$T/finished" ) 5>"$T/run/kiwi-client-boot-ssh.lock" &
while [ ! -e "$T/locked" ]; do sleep .01; done
pc_leave && [ -f "$T/finished" ]
''')
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_busy_boot_lock_retries_next_report(self):
        self.builders()
        self.stub("flock", 'if [ "${@: -1}" = 9 ]; then exit 1; fi; exec /usr/bin/flock "$@"')
        self.agent(section())
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "waiting"})
        self.assertFalse((self.st / "ssh.tried").exists())
        self.stub("flock", 'exec /usr/bin/flock "$@"')
        self.agent(command="pc_job")
        self.assertIn("kiwi-client-boot-ssh", self.read("said"))
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")

    def test_busy_packages(self):
        self.builders()
        for name, message in (("apt-get", "Could not get lock /var/lib/dpkg/lock-frontend"),
                              ("dnf", "Waiting for process with pid 321 to finish.")):
            with self.subTest(name=name):
                if name == "dnf":
                    self.fedora()
                    self.builders()
                self.stub(name, f'echo "{message}" >&2; exit 100')
                self.agent(section())
                self.assertEqual(self.facts()["boot_ssh"], "waiting")
                self.assertFalse((self.st / "ssh.tried").exists())
                self.assertEqual(self.read("logged"), "")
        self.stub("dnf", 'touch "$T/installed"')
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")

    def test_room_retry_conditions(self):
        self.builders()
        self.stub("stat", 'if [ "$3" = "%a %S" ]; then cat "$T/free"; else exec /usr/bin/stat "$@"; fi')
        self.w("free", "0 4096\n")
        self.agent(section())
        self.agent(command="pc_job")
        self.assertNotIn("kiwi-client-boot-ssh", self.read("said"))
        self.assertIn("room", self.read("logged"))
        for change in (lambda: self.w("images/extra", "one"), lambda: self.w("free", "1 4096\n"),
                       lambda: os.utime(self.st / "ssh.tried", (0, (self.st / "ssh.tried").stat().st_mtime - 3610))):
            self.w("said", "")
            change()
            self.agent(command="pc_job")
            self.assertIn("kiwi-client-boot-ssh", self.read("said"))
            self.agent()
        self.assertEqual(self.read("logged").count("room"), 1)
        self.w("free", "100000 4096\n")
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")

    def test_failure_logs_once_and_retries_on_boot_or_upgrade(self):
        self.builders()
        self.w("no-ssh", "")
        self.agent(section())
        self.w("images/extra", "")
        self.agent(command="pc_job")
        self.assertNotIn("kiwi-client-boot-ssh", self.read("said"))
        self.agent()
        self.assertEqual(self.read("made"), "6.1\n")
        self.w("boot_id", "boot-2\n")
        self.agent()
        self.assertEqual(self.read("made"), "6.1\n6.1\n")
        self.assertEqual(self.read("logged").count("build"), 1)
        (self.root / "no-ssh").unlink()
        self.script = re.sub(r"(?m)^VERSION=\d+$", "VERSION=999", self.script)
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "installed")

    def test_trial_moves_to_new_kernel(self):
        self.kernels()
        self.agent(section())
        self.w("images/initrd.img-6.12", "lib/cryptsetup/askpass\n")
        (self.root / "usr-modules/6.12").mkdir(parents=True)
        self.agent()
        self.assertEqual(self.read("made"), "6.10\n6.12\n")
        self.assertEqual(self.read("state/ssh.built").split()[-1], "6.12")
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.prove()
        self.assertCountEqual(self.read("made").split(), ["6.1", "6.2", "6.10", "6.12"])

    def test_only_installed_kernels_and_real_backups(self):
        self.builders()
        self.w("images/initrd.img-7.5", "lib/cryptsetup/askpass\n")
        self.w("images/vmlinuz-7.6", "kernel")
        self.agent(section())
        self.assertEqual(self.read("made"), "6.1\n")
        current = self.boot / "initrd.img-6.1"
        for name in ("6.1.bak", "7.4"):
            (self.boot / ("initrd.img-" + name)).symlink_to(current)
        for name in ("0-rescue-test.bak", "6.1kdump.dpkg-bak"):
            self.w("images/initrd.img-" + name, current.read_text())
        self.agent(section(BARE[:1]))
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertEqual(self.read("made"), "6.1\n6.1\n")
        self.assertTrue((self.boot / "initrd.img-6.1.bak").is_symlink())

    def test_skip_rescue_and_kdump_backups(self):
        self.fedora()
        self.builders()
        self.agent(section())
        for name in ("0-rescue-test", "6.1kdump"):
            self.w("images/initramfs-" + name + ".img.bak", self.read("images/initramfs-6.1.img"))
        self.agent(section(BARE[:1]))
        self.assertEqual(self.read("made"), "6.1\n6.1\n")

    def test_orphans_during_rotation_and_off(self):
        self.builders()
        self.agent(section())
        current = self.boot / "initrd.img-6.1"
        for name, request in (("5.1", section(BARE[1:])), ("5.2.bak", "boot_ssh off\n")):
            orphan = self.boot / ("initrd.img-" + name)
            orphan.write_bytes(current.read_bytes())
            self.w("images/initrd.img-5.3", "scripts/local-bottom/kiwi-pc-ssh\n")
            self.agent(request)
            self.assertFalse(orphan.exists())
            self.assertIn(orphan.name, self.read("logged"))
            self.assertTrue((self.boot / "initrd.img-5.3").exists())
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_missing_modules_keep_bootable_image(self):
        self.builders()
        self.agent(section())
        current = self.boot / "initrd.img-6.1"
        old = self.boot / "initrd.img-5.1"
        old.write_bytes(current.read_bytes())
        self.w("images/vmlinuz-5.1", "kernel")
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts()["boot_ssh"], "removing")
        self.assertIn("host_key", old.read_text())
        self.assertIn(old.name, self.read("logged"))
        self.assertNotIn("host_key", current.read_text())
        self.assertTrue((self.pc / "host_key").exists())
        (self.boot / "vmlinuz-5.1").unlink()
        self.agent(command="pc_leave")
        self.assertFalse(old.exists())

    def test_last_orphan_on_leave(self):
        self.builders()
        self.agent(section())
        (self.root / "modules/6.1").rmdir()
        self.agent(command="pc_leave")
        self.assertFalse((self.boot / "initrd.img-6.1").exists())
        self.assertIn("initrd.img-6.1", self.read("logged"))
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_old_kdump_is_cleaned_once(self):
        self.fedora()
        self.builders()
        self.stub("dracut", self.read("bin/dracut").replace('if [ -s "$s/authorized_keys" ]', r"""
module=$T/dracut/modules.d/91kiwi-pc/module-setup.sh
if [[ $2 == *kdump.img ]] && grep -qs kdumpbase "$module"; then exit 0; fi
if [ -s "$s/authorized_keys" ]"""))
        self.agent(section())
        self.w("dracut/modules.d/91kiwi-pc/module-setup.sh", "old module", 0o755)
        dump = self.boot / "initramfs-6.1kdump.img"
        current = self.boot / "initramfs-6.1.img"
        for request in (section(BARE[:1]), "boot_ssh off\n"):
            dump.write_bytes(current.read_bytes())
            self.w("made", "")
            self.agent(request)
            self.agent()
            self.assertNotIn("host_key", dump.read_text())
            self.assertEqual(self.read("made"), "6.1\n6.1\n")
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_fedora_preserves_live_ssh_settings(self):
        self.fedora()
        self.builders()
        self.stub("systemctl", r'''
unit=${@: -1}
echo "$1 $unit" >> "$T/unit-log"
case $1 in
    is-enabled) [ -e "$T/enabled-$unit" ] ;;
    is-active) [ -e "$T/active-$unit" ] ;;
    disable) rm -f "$T/enabled-$unit" ;;
    stop) rm -f "$T/active-$unit" ;;
    *) exit 1 ;;
esac
''')
        self.stub("dnf", 'touch "$T/installed" "$T"/{active,enabled}-sshd.{service,socket}')
        self.w("active-sshd.service", "")
        self.w("enabled-sshd.socket", "")
        self.agent(section())
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        for unit in ("sshd.service", "sshd.socket"):
            self.assertEqual((self.root / ("active-" + unit)).exists(), unit == "sshd.service")
            self.assertEqual((self.root / ("enabled-" + unit)).exists(), unit == "sshd.socket")
        self.assertNotIn("stop sshd.service", self.read("unit-log"))
        self.assertNotIn("disable sshd.socket", self.read("unit-log"))
        self.w("unit-log", "")
        self.agent(section(BARE[:1]))
        self.assertEqual(self.read("unit-log"), "")

    def test_refused_profile_supersedes_pending_request(self):
        self.builders()
        self.w("valid", self.profile.decode() + section())
        for line in (section().splitlines()[1], "boot_ssh_pin " + PIN, "boot_ssh on"):
            with self.subTest(line=line):
                self.w("bad", self.profile.decode() + line + "\n")
                self.agent(command='pc_profile "$T/valid" && pc_profile "$T/bad" && pc_reconcile')
                self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "failed", "boot_ssh_why": "profile"})
                self.assertFalse((self.st / "ssh.pending").exists())
                self.assertEqual(self.read("made"), "")

    def test_on_requires_control(self):
        self.builders()
        self.profile = self.profile.split(b"control ")[0]
        for control in ("", "control http://control.test 10.1.1.1\n", "control https://control.test\n",
                        "control https://control.test *\n", "control https://control.test:90000 10.1.1.1\n"):
            with self.subTest(control=control):
                self.agent(control + section())
                self.assertEqual(self.facts().get("boot_ssh_why"), "profile")
                self.assertEqual(self.read("made"), "")
        self.agent(section() + "control http://control.test 10.1.1.1")
        self.assertEqual(self.facts().get("boot_ssh_why"), "profile")
        self.agent("control https://control.test:8443 fd00::1\n" + section())
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_refusal_cancels_waiting_request(self):
        self.builders()
        self.agent(section(pin=None))
        self.agent("boot_ssh on\n")
        self.assertFalse((self.st / "ssh.want").exists())
        self.w("boot_id", "boot-2\n")
        self.agent()
        self.assertEqual(self.facts().get("boot_ssh_why"), "profile")
        self.assertEqual(self.read("made"), "")

    def test_leave_without_want(self):
        self.builders()
        for missing in (("want",), ("want", "active")):
            with self.subTest(missing=missing):
                self.agent(section())
                for name in (*missing, "request"):
                    (self.st / ("ssh." + name)).unlink()
                self.agent(command="pc_leave")
                self.assertFalse(self.pc.exists())
                self.assertNotIn("host_key", self.read("images/initrd.img-6.1"))
                self.assertEqual(self.facts()["boot_ssh"], "off")

    def test_network_while_removing(self):
        self.builders()
        self.agent(section())
        self.w("state/unlock.slot", "1\n")
        self.w("fail-6.1", "")
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts()["boot_ssh"], "removing")
        self.assertFalse((self.pc / "mark").exists())
        (self.root / "fail-6.1").unlink()
        self.agent(command="away_boot on")
        self.assertIn("kiwi-away/loop", self.read("images/initrd.img-6.1"))
        self.assertNotIn("host_key", self.read("images/initrd.img-6.1"))
        self.assertNotIn("ssh_ready", self.read("sys/kiwi-away/loop"))

    def test_removal_room(self):
        self.builders()
        self.agent(section())
        self.stub("stat", 'if [ "$3" = "%a %S" ]; then echo "1024 4096"; else exec /usr/bin/stat "$@"; fi')
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts()["boot_ssh"], "removing")
        self.stub("stat", 'if [ "$3" = "%a %S" ]; then echo "1025 4096"; else exec /usr/bin/stat "$@"; fi')
        self.agent()
        self.assertEqual(self.facts()["boot_ssh"], "off")
        self.assertNotIn("host_key", self.read("images/initrd.img-6.1"))

    def test_waiting_clears_installed_digest(self):
        self.builders()
        self.agent(section())
        self.assertIn("boot_ssh_keys", self.facts())
        self.agent(section(pin=None))
        self.assertEqual(self.facts()["boot_ssh"], "waiting")
        self.assertNotIn("boot_ssh_keys", self.facts())

    def test_image_mode_must_stick(self):
        self.builders()
        self.stub("chmod", r'''
if [[ $1 = 0600 && $2 = "$T/images/".kiwi-boot.*/* ]]; then
    exec /usr/bin/chmod 0644 "$2"
fi
exec /usr/bin/chmod "$@"
''')
        before = self.read("images/initrd.img-6.1")
        self.agent(section())
        self.assertEqual(self.facts().get("boot_ssh_why"), "build")
        self.assertNotIn("boot_ssh_keys", self.facts())
        self.assertEqual(self.read("images/initrd.img-6.1"), before)

    def test_network_request_while_waiting_for_pin(self):
        self.agent(section(pin=None))
        self.w("state/unlock.slot", "1\n")
        self.agent(command="pc_reporting=yes; away_boot on")
        self.assertEqual(self.read("all"), "")
        self.run_agent("boot-ssh")
        self.assertEqual(self.facts()["boot_ssh"], "waiting")
        self.assertEqual(self.read("state/boot.sum").strip(), awayboot.SUM)
        self.assertEqual(self.read("all"), "-u -k all\n")

    def test_shared_failure_backs_off(self):
        self.builders()
        self.agent(section())
        self.w("state/unlock.slot", "1\n")
        self.w("no-ssh", "")
        self.agent(command="pc_reporting=yes; away_boot on")
        self.agent()
        self.agent(command="pc_job")
        self.assertNotIn("kiwi-client-boot-ssh", self.read("said"))
        self.assertFalse((self.st / "boot.sum").exists())
        self.assertIn("host_key", self.read("images/initrd.img-6.1"))

    def test_kernel_arrives_during_build(self):
        self.builders()
        self.stub("mkinitramfs", '''
if [ ! -e "$T/images/initrd.img-6.2" ]; then
    mkdir "$T/modules/6.2"
    echo lib/cryptsetup/askpass > "$T/images/initrd.img-6.2"
fi
''' + self.read("bin/mkinitramfs"))
        self.agent(section())
        self.agent(command="pc_job")
        self.assertIn("kiwi-client-boot-ssh", self.read("said"))
        self.agent()
        self.assertEqual(self.read("made"), "6.1\n6.2\n")

    def test_removal_with_only_active_note(self):
        self.builders()
        self.agent(section())
        for name in ("request", "want"):
            (self.st / ("ssh." + name)).unlink()
        for path in self.pc.iterdir():
            path.unlink()
        self.pc.rmdir()
        self.agent(command="pc_leave")
        self.assertEqual(self.facts()["boot_ssh"], "off")
        self.assertNotIn("host_key", self.read("images/initrd.img-6.1"))

    def test_off_with_lost_request(self):
        self.builders()
        self.agent(section())
        for name in ("request", "want"):
            (self.st / ("ssh." + name)).unlink()
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts()["boot_ssh"], "off")
        self.assertNotIn("host_key", self.read("images/initrd.img-6.1"))

    def test_a_stock_fedora_gets_dracut_network(self):
        """Its NetworkManager module for dracut is in a package of its own, which only Clevis brought (tests/drills/pc-boot-ssh-vm.py)."""
        self.fedora()
        self.builders()
        module = self.root / "dracut/modules.d/35network-manager"
        module.rmdir()
        self.w("fail-pkg", "")
        self.agent(section())
        self.assertEqual(self.facts()["boot_ssh_why"], "packages")
        (self.root / "fail-pkg").unlink()
        self.stub("dnf", 'echo "$*" >> "$T/packages"; if [[ $* == *dracut-network ]]; then mkdir "%s"; else touch "$T/installed"; fi' % module)
        self.profile += b"attempt other\n"
        self.agent(section())
        self.assertEqual(self.facts()["boot_ssh"], "installed")
        self.assertIn("install dracut-network", self.read("packages"))
        module.rmdir()                      # (somebody takes that package away: Boot SSH still goes off)
        self.agent("boot_ssh off\n")
        self.assertEqual(self.facts(), {"vpn": [], "boot_ssh": "off"})
        self.assertNotIn("kiwi-", (self.boot / "initramfs-6.1.img").read_text())
        self.assertFalse((self.root / "dracut/modules.d/91kiwi-pc").exists())

    def test_busy_dnf_does_not_change_live_units(self):
        self.fedora()
        self.builders()
        self.stub("dnf", 'touch "$T/other-installer"; echo "Failed to obtain lock." >&2; exit 1')
        self.stub("systemctl", r'''
case $1 in
    is-active|is-enabled) [ -e "$T/other-installer" ] ;;
    *) echo "$*" >> "$T/changes" ;;
esac
''')
        self.agent(section())
        self.assertEqual(self.read("changes"), "")
        self.assertEqual(self.facts()["boot_ssh"], "waiting")

    def test_signed_apply_and_report(self):
        body = self.profile + section(pin=None).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent()
        self.run_agent("boot-ssh")
        self.run_agent()
        report = sorted((self.root / "run").glob("sent.*"))[-1].read_text()
        self.assertIn("boot_ssh waiting\n", report)
        self.assertIn("boot_ssh_key " + HOST + "\n", report)
        self.assertNotIn("private", report)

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
else echo usr/bin/systemd-cryptsetup; echo usr/lib/systemd/systemd-ask-password-console; fi > "$2"
[ ! -e "$T/no-console" ] || echo broken > "$2"
if [ -e "$T/sys/kiwi-away/loop" ] && [ ! -e "$T/no-loop" ]; then echo etc/kiwi-away/loop >> "$2"; fi
# (mkinitramfs copies conf.d into every image; our hook takes its file out again, while there is one)
if [ "$1" = -o ] && [ -e "$T/sys/initramfs-tools/conf.d/kiwi-pc-ssh" ] && [ ! -e "$T/sys/initramfs-tools/hooks/kiwi-pc-ssh" ]; then echo conf/conf.d/kiwi-pc-ssh >> "$2"; fi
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
            (self.root / "modules" / v).mkdir()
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
            self.assertNotIn("kiwi-", path.read_text().replace("conf/conf.d/kiwi-pc-ssh", ""))     # (that copy does nothing in a boot system)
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
            self.assertNotIn("kiwi-", path.read_text().replace("conf/conf.d/kiwi-pc-ssh", ""))     # (that copy does nothing in a boot system)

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
            self.assertNotIn("kiwi-", path.read_text().replace("conf/conf.d/kiwi-pc-ssh", ""))     # (that copy does nothing in a boot system)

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
        (self.root / "bin/mv").unlink()     # (a system without cmp puts the same file there again)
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
