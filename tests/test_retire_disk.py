"""Run the desktop's slot removal against a system disk and a second disk with the same keys."""
import os
import shutil
import subprocess
import tempfile
import unittest

import fake_token
from kiwiserver import clientagent, unlock
from fake_luks import Disks


class TestRetire(unittest.TestCase):
    def setUp(self):
        self.home = self.enterContext(tempfile.TemporaryDirectory())
        self.d = Disks(self.home, ["sdb"])
        self.d.script("systemctl", 'case $1 in is-active) [ ! -e "$st/inactive" ] ;; is-system-running) echo running ;; list-units) cat "$st/jobs" ;; esac')
        self.d.put("jobs")
        self.d.put("log")
        self.d.script("keyctl", 'case $1 in search) echo 3 ;; pipe) cat "$st/boot-key" ;; esac')
        self.d.put("boot-key")
        self.d.put("resp")
        self.d.put("uptime", "31.1 12")
        with open(self.home + "/bin/cryptsetup") as f:
            tool = f.read()
        self.d.script("cryptsetup", '''echo "$old $password $proof" >> "$st/log"
case $1 in
luksUUID) echo "abcd-1234"; exit 0 ;;
luksHeaderBackup) echo "backup $4" >> "$st/log"; [ ! -e "$st/no-backup" ] && cp "$2.json" "$4"; exit $? ;;
luksHeaderRestore) echo restore >> "$st/log"; rm -f "$st/fail-after"; cp "$5" "$3.json"; exit $? ;;
open) if [ -e "$st/writes" ] && [ -e "$st/fail-after" ]; then exit 1; fi ;;
esac
''' + tool)
        self.old = "abcdefgh23456789"
        self.before = self.d.head()
        self.before["slots"]["0"]["key"] = self.old
        self.before["slots"]["7"] = {"key": " my own words "}
        self.set_head()

    def set_head(self):
        self.d.set_head(self.before)

    def retire(self, typed="", old=None, current="own"):
        other = self.d.head(self.d.others[0])
        script = clientagent.RETIRE.replace("/proc/uptime", self.home + "/uptime").replace("/run/systemd/shutdown/scheduled", self.home + "/scheduled")
        script += '''
export st=$PWD
resp=$st/resp
IFS= read -r old
luks() { echo "$st/dev/sda4"; }
disksum() { echo c94c; }
current=%s
retire_slots "$1"
''' % current
        r = subprocess.run(["bash", "-c", script, "agent", "prove-disk" if typed else ""],
                           input=(old or self.old) + "\n" + typed + "\n", text=True, capture_output=True, cwd=self.home,
                           env=dict(os.environ, PATH=self.home + "/bin:" + os.environ["PATH"], old="", password="", proof=""))
        self.assertEqual(self.d.head(self.d.others[0]), other)
        log = self.log()
        for key in (self.old, "of-tang", "my own words"):
            self.assertNotIn(key, log + r.stdout + r.stderr)
        for line in log.splitlines():
            if line.startswith("backup "):
                self.assertFalse(os.path.exists(line.split()[1]))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def log(self):
        with open(self.home + "/log") as f:
            return f.read()

    def test_emergency_answer_cannot_retire_the_only_password(self):
        del self.before["slots"]["7"]
        self.set_head()
        pins = [{"url": url, "adv": {}} for url in ("http://a", "http://b")]
        tree = unlock.tree_of(pins, 2, pins[:1])
        fake_token.reader(self.home + "/bin", "echo '%s'" % fake_token.token(tree))
        self.assertEqual(self.retire(), "proof")
        self.assertEqual(self.d.head(), self.before)
        self.assertNotIn("luksKillSlot", self.log())
        self.d.script("clevis", """case $1 in
            decrypt) [ "$(cat)" = "%s" ] ;;
            luks) case $2 in list) echo '1: sss {"t":1,"pins":{"tang":[{}]}}' ;; pass) echo of-tang ;; esac ;;
        esac""" % fake_token.token(tree["pins"]["sss"][0]))
        self.assertEqual(self.retire(), "done")
        self.assertEqual(set(self.d.head()["slots"]), {"1"})

    def test_tang_and_personal_slots_stay(self):
        self.assertEqual(self.retire(), "done")
        del self.before["slots"]["0"]
        self.assertEqual(self.d.head(), self.before)
        log = self.log()
        self.assertLess(log.index("backup "), log.index("luksKillSlot"))
        self.assertIn("--key-slot 0", log)
        self.assertGreater(log.rindex("--key-slot 1"), log.index("luksKillSlot"))
        self.assertEqual(self.retire(), "done")
        self.assertEqual(self.log().count("luksKillSlot"), 1)

    def test_password_typed_here_or_cached_by_this_start(self):
        self.d.put("no-tang")
        self.assertEqual(self.retire("wrong"), "proof")
        self.assertEqual(self.retire(self.old), "proof")
        self.assertEqual(self.d.head(), self.before)
        self.assertEqual(self.retire(" my own words "), "done")
        self.set_head()
        self.d.put("boot-key", " my own words \0")
        self.d.put("uptime", "4000.1 123")
        self.assertEqual(self.retire(), "proof")
        self.d.put("uptime", "48.1 123")
        self.assertEqual(self.retire(), "done")

    def test_no_proof_or_unsafe_header(self):
        self.d.put("no-tang")
        self.assertEqual(self.retire(), "proof")
        self.before["slots"] = {"0": {"key": self.old}}
        self.before["tokens"] = {}
        self.set_head()
        self.assertEqual(self.retire(), "last")
        self.assertNotIn("luksKillSlot", self.log())

    def test_another_binding_is_not_a_tang_proof(self):
        self.before["tokens"]["0"]["pin"] = "tpm2"
        self.set_head()
        self.assertEqual(self.retire(), "proof")
        self.assertEqual(self.d.head(), self.before)

    def test_a_cached_token_key_is_not_a_personal_password(self):
        self.d.put("boot-key", "of-tang\0")
        self.d.put("no-tang")
        self.assertEqual(self.retire(), "proof")
        self.assertEqual(self.d.head(), self.before)

    def test_a_policy_that_can_open_without_tang_is_not_proof(self):
        self.d.script("clevis", """case $2 in
            list) echo '1: sss {"t":1,"pins":{"tang":[{}],"null":[{}]}}' ;;
            pass) echo of-tang ;; esac""")
        self.assertEqual(self.retire(), "proof")
        self.assertEqual(self.d.head(), self.before)

    def test_wrong_tang_key_and_a_password_from_another_slot(self):
        self.d.script("clevis", """case $2 in
            list) echo '1: tang {}' ;;
            pass) printf ' my own words ' ;; esac""")
        self.assertEqual(self.retire(), "proof")
        self.assertEqual(self.d.head(), self.before)
        self.assertNotIn("backup ", self.log())

    def test_all_old_passwords_are_checked_separately(self):
        self.before["slots"]["5"] = {"key": "otherold23456789"}
        self.set_head()
        self.assertEqual(self.retire(old=self.old + " otherold23456789"), "done")
        self.assertEqual(set(self.d.head()["slots"]), {"1", "7"})
        self.assertEqual(self.log().count("luksKillSlot"), 2)

    def test_the_last_tang_slot_cannot_be_unbound(self):
        def can_unbind():
            return subprocess.run(["bash", "-c", clientagent.RETIRE + '\ncan_unbind "$1" 1', "agent", self.d.own],
                                  env=dict(os.environ, PATH=self.home + "/bin:" + os.environ["PATH"])).returncode == 0
        self.assertTrue(can_unbind())
        self.before["slots"] = {"1": self.before["slots"]["1"]}
        self.set_head()
        self.assertFalse(can_unbind())

    def test_a_slot_that_opens_nothing_is_no_way_in(self):
        """cryptsetup names a key slot of no segment `(unbound)`."""
        dump = "Version: 2\nKeyslots:\n  1: luks2\n  2: luks2 (unbound)\n  3: luks2\nTokens:\n  0: clevis\nDigests:\n"
        got = subprocess.run(["bash", "-c", clientagent.RETIRE + "\ndisk_slots"], input=dump, capture_output=True, text=True)
        self.assertEqual((got.returncode, got.stdout.split()), (0, ["1", "3"]))

    def test_update_restart_several_disks_or_backup_failure(self):
        for file, value in (("jobs", "kiwi-order-42.service"), ("resp", "order a restart - 1 x"), ("scheduled", "later")):
            self.d.put(file, value)
            self.assertEqual(self.retire(), "busy")
            self.d.put(file)
        os.unlink(self.home + "/scheduled")
        self.d.on([self.d.own, self.d.others[0]])
        self.assertEqual(self.retire(), "disk")
        self.d.on([self.d.own])
        self.d.put("no-backup")
        self.assertEqual(self.retire(), "backup")
        self.assertNotIn("luksKillSlot", self.log())

    def test_the_networks_new_password_is_a_way_in_where_the_network_keeps_it(self):
        self.d.put("no-tang")
        self.d.put("disk.key", " my own words ")
        self.assertEqual(self.retire(current="c94c"), "done")
        self.assertNotIn(self.old, [s.get("key") for s in self.d.head()["slots"].values()])
        self.d.put("disk.key", "opens nothing")
        self.set_head()
        self.assertEqual(self.retire(current="c94c"), "disk")
        self.assertEqual(self.d.head(), self.before)

    def test_a_network_password_cannot_count_as_the_persons(self):
        self.d.put("no-tang")
        self.d.put("disk.key", " my own words ")
        self.assertEqual(self.retire(" my own words "), "proof")
        self.assertEqual(self.d.head(), self.before)

    def test_a_boot_key_requires_this_disks_active_boot_unit(self):
        self.d.put("no-tang")
        self.d.put("boot-key", " my own words \0")
        self.d.put("inactive")
        self.assertEqual(self.retire(), "proof")
        self.assertEqual(self.d.head(), self.before)

    def test_a_wrong_or_ambiguous_network_password_cannot_remove_another_slot(self):
        self.retire(old="bbbbbbbbbbbbbbbb")
        self.assertEqual(self.d.head(), self.before)
        self.before["slots"]["5"] = {"key": self.old}
        self.set_head()
        self.assertEqual(self.retire(), "disk")
        self.assertEqual(self.d.head(), self.before)
        self.assertNotIn("luksKillSlot", self.log())

    def test_the_header_changes_while_waiting_for_tang(self):
        with open(self.home + "/bin/clevis") as f:
            tool = f.read()
        self.d.script("clevis", """if [ "$2" = pass ]; then sed -i 's/"7":/"5":/' "$st/dev/sda4.json"; fi
""" + tool)
        self.assertEqual(self.retire(), "disk")
        self.assertNotIn("luksKillSlot", self.log())

    def test_an_update_starts_while_waiting_for_tang(self):
        with open(self.home + "/bin/clevis") as f:
            tool = f.read()
        self.d.script("clevis", 'if [ "$2" = pass ]; then echo kiwi-update-now.service > "$st/jobs"; fi\n' + tool)
        self.assertEqual(self.retire(), "busy")
        self.assertEqual(self.d.head(), self.before)
        self.assertNotIn("luksKillSlot", self.log())

    def test_a_slot_test_error_does_not_mean_the_password_is_gone(self):
        with open(self.home + "/bin/cryptsetup") as f:
            tool = f.read()
        self.d.script("cryptsetup", 'if [ "$1" = open ] && [ "$4" = 0 ]; then exit 4; fi\n' + tool)
        self.assertEqual(self.retire(), "disk")
        self.assertEqual(self.d.head(), self.before)

    def test_after_a_failed_check_the_header_is_back(self):
        self.d.put("fail-after")
        self.assertNotEqual(self.retire(), "done")
        self.assertIn("restore", self.log())
        self.assertEqual(self.d.head(), self.before)


@unittest.skipUnless(shutil.which("cryptsetup"), "cryptsetup not installed")
class TestImage(unittest.TestCase):
    def test_password_with_a_real_luks_header(self):
        for kind in ("luks1", "luks2"):
            with self.subTest(kind=kind):
                self.check_image(kind)

    def check_image(self, kind):
        with tempfile.TemporaryDirectory() as home:
            disk = home + "/system"
            with open(disk, "wb") as f:
                f.truncate(32 * 1024 * 1024)
            old, own = b"abcdefgh23456789", b" my own words "

            def crypt(*args, key, check=True):
                return subprocess.run(["cryptsetup", *args], input=key, capture_output=True, check=check).returncode
            fast = ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--batch-mode"]
            crypt("luksFormat", "--type", kind, *fast, "--key-file=-", disk, key=old)
            crypt("luksAddKey", *fast, "--key-file=-", "--keyfile-size", str(len(old)), disk, "-", key=old + own)
            script = clientagent.RETIRE + '''
st=$PWD
own_disks() { echo "$PWD/system"; }
disk_idle() { return 0; }
cryptsetup() {
    if [ "$1" = open ] && [ -f fail ]; then rm fail; return 1; fi
    command cryptsetup "$@" || return $?
    if [ "$1" = luksKillSlot ] && [ "$simulate" = failure ]; then touch fail; fi
}
read -r old
retire_slots prove-disk
'''
            for simulate, status, old_rc in (("failure", b"restored\n", 0), ("success", b"done\n", 2)):
                r = subprocess.run(["bash", "-c", script], cwd=home, input=old + b"\n" + own + b"\n", capture_output=True,
                                   env=dict(os.environ, simulate=simulate))
                self.assertEqual(r.stdout, status, r.stderr)
                for key, result in ((own, 0), (old, old_rc)):
                    self.assertEqual(crypt("open", "--test-passphrase", "--key-file=-", disk, key=key, check=False), result)

    @unittest.skipUnless(all(shutil.which(x) for x in ("clevis", "tangd", "tangd-keygen")), "Tang and Clevis not installed")
    def test_local_tang(self):
        import json
        import socketserver
        import threading

        class Tang(socketserver.BaseRequestHandler):
            def handle(self):
                subprocess.run(["tangd", directory], stdin=self.request, stdout=self.request, stderr=subprocess.DEVNULL, timeout=10)

        with tempfile.TemporaryDirectory() as home, socketserver.TCPServer(("127.0.0.1", 0), Tang) as server:
            directory = home + "/tang"
            os.mkdir(directory)
            subprocess.run(["tangd-keygen", directory], capture_output=True, check=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            url = "http://127.0.0.1:%s" % server.server_address[1]
            tree = json.dumps({"t": 1, "pins": {"tang": [{"url": url}]}})
            disk, old = home + "/system", b"abcdefgh23456789"
            with open(disk, "wb") as f:
                f.truncate(32 * 1024 * 1024)
            subprocess.run(["cryptsetup", "luksFormat", "--type", "luks2", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations",
                            "1000", "--batch-mode", "--key-file=-", disk], input=old, capture_output=True, check=True)
            bound = subprocess.run(["clevis", "luks", "bind", "-y", "-k", "-", "-d", disk, "sss", tree],
                                   input=old, capture_output=True, timeout=30)
            self.assertEqual(bound.returncode, 0, bound.stderr)
            script = clientagent.RETIRE + '''
st=$PWD
own_disks() { echo "$PWD/system"; }
disk_idle() { return 0; }
read -r old
retire_slots
'''
            r = subprocess.run(["bash", "-c", script], cwd=home, input=old + b"\n", capture_output=True, timeout=40)
            self.assertEqual(r.stdout, b"done\n", r.stderr)
            check = ["cryptsetup", "open", "--test-passphrase", "--key-file=-", disk]
            self.assertEqual(subprocess.run(check, input=old, capture_output=True).returncode, 2)
            key = subprocess.check_output(["clevis", "luks", "pass", "-d", disk, "-s", "1"], timeout=20)
            self.assertEqual(subprocess.run(check, input=key, capture_output=True).returncode, 0)
