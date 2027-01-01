"""The LUKS password over SSH on Fedora CoreOS and uCore (backlog 71): what its boot system runs when the password comes,
and what the sender makes of a session that ends with the boot system."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import luks, remote, unlock  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

# systemd's side: the question goes once it is answered; the right password opens the disk, a wrong one brings the next question
REPLY = r'''#!/bin/sh
pw=$(cat); echo "$pw" >> "$NET/given"; rm -f "$NET"/ask/ask.*
if [ "$pw" = right ]; then : > "$NET/root"; else printf '[Ask]\nId=cryptsetup:/dev/vda4\nSocket=%s/ask/sck.2\n' "$NET" > "$NET/ask/ask.2"; fi
'''


@unittest.skipUnless(shutil.which("sh") and shutil.which("sed"), "sh and sed needed")
class TestWhatTheBootSystemRuns(unittest.TestCase):
    def setUp(self):
        self.net = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.net, True)
        os.makedirs(os.path.join(self.net, "ask"))
        for name, text in (("unlock", unlock.BOOT_UNLOCK), ("reply", REPLY), ("sleep", "#!/bin/sh\nexit 0\n")):
            with open(os.path.join(self.net, name), "w") as fh:
                fh.write(text)
            os.chmod(os.path.join(self.net, name), 0o755)

    def ask(self, what="cryptsetup:/dev/vda4"):
        with open(os.path.join(self.net, "ask", "ask.1"), "w") as fh:
            fh.write("[Ask]\nPID=1\nId=%s\nSocket=%s/ask/sck.1\n" % (what, self.net))

    def go(self, password, pc=False):
        env = dict(os.environ, PATH=self.net + ":" + os.environ["PATH"], NET=self.net, KIWI_ASK=self.net + "/ask", KIWI_REPLY=self.net + "/reply",
                   KIWI_ROOT=self.net + "/root")
        if pc:
            env.pop("LC_ALL", None)
            for k in ("KIWI_ASK", "KIWI_REPLY", "KIWI_ROOT"):
                del env[k]
        r = subprocess.run([self.net + "/unlock"], input=password, env=env, capture_output=True, text=True, timeout=30)
        try:
            with open(self.net + "/given") as fh:
                given = fh.read().split()
        except OSError:
            given = []
        return r.returncode, r.stdout, r.stderr, given

    def pc(self, *devices, source="/dev/null"):
        from kiwiserver.targets import _bootssh
        # Give two harmless nodes block device numbers. Keep real file types for everything else.
        with open(self.net + "/stat", "w") as f:
            f.write('''#!/bin/sh
if [ "$5" -ef /dev/null ] || [ "$5" -ef /dev/zero ]; then
    [ "$LC_ALL" = C ] && [ "$1" = -L ] || exit 1
    if [ "$5" -ef /dev/null ]; then echo "block special file 8:1"; else echo "block special file 8:2"; fi
else
    exec /usr/bin/stat "$@"
fi
''')
        os.chmod(self.net + "/stat", 0o755)
        for n, device in enumerate(devices):
            s = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
            path = "%s/sck.%d" % (self.net, n)
            s.bind(path)
            with open("%s/ask/ask.%d" % (self.net, n), "w") as f:
                f.write("Id=cryptsetup:%s\nSocket=%s\n" % (device, path))
        script = _bootssh.boot_unlock(source, self.net + "/luks-abcd", ask=self.net + "/ask", program=self.net + "/reply")
        with open(self.net + "/unlock", "w") as f:
            f.write(script)
        with open(self.net + "/reply", "w") as f:
            f.write(REPLY.replace("$NET/root", "$NET/luks-abcd").replace("/ask/sck.2", "/sck.1").replace("/dev/vda4", "/dev/null")
                    .replace("pw=$(cat)", 'echo "$2" > "$NET/socket"; pw=$(cat)'))

    def test_only_the_pc_root_question_gets_the_password(self):
        alias = self.net + "/by-uuid"
        os.symlink("/dev/null", alias)
        self.pc("/dev/zero", alias)
        rc, out, err, given = self.go("right", pc=True)
        self.assertEqual((rc, err, given), (0, "", ["right"]))
        self.assertEqual(out.splitlines(), [unlock.GIVEN, "The disk is open."])
        with open(self.net + "/socket") as f:
            self.assertEqual(f.read().strip(), self.net + "/sck.1")

    def test_no_pc_prompt_within_the_timeout(self):
        self.pc()
        self.assertEqual(self.go("right", pc=True), (3, "", "The disk did not ask for a password within 90 seconds.\n", []))

    def test_another_disk_gets_nothing(self):
        self.pc("/dev/zero")
        self.assertEqual(self.go("right", pc=True)[::3], (3, []))

    def test_the_caller_can_name_the_root_by_link(self):
        alias = self.net + "/by-id"
        os.symlink("/dev/null", alias)
        self.pc("/dev/null", source=alias)
        self.assertEqual(self.go("right", pc=True)[::3], (0, ["right"]))

    def test_missing_devices_do_not_match_even_by_name(self):
        missing = self.net + "/missing"
        self.pc(missing, source=missing)
        self.assertEqual(self.go("right", pc=True)[::3], (3, []))

    def test_character_devices_are_not_disks(self):
        self.pc("/dev/full", source="/dev/full")
        self.assertEqual(self.go("right", pc=True)[::3], (3, []))

    def test_regular_files_are_not_disks(self):
        self.pc(self.net + "/reply", source=self.net + "/reply")
        self.assertEqual(self.go("right", pc=True)[::3], (3, []))

    def test_ambiguous_questions_get_nothing(self):
        alias = self.net + "/by-uuid"
        os.symlink("/dev/null", alias)
        self.pc("/dev/null", alias)
        self.assertEqual(self.go("right", pc=True)[::3], (1, []))

    def test_a_second_question_gets_no_second_reply(self):
        self.pc("/dev/null", "/dev/zero")
        rc, out, _, given = self.go("wrong", pc=True)
        self.assertEqual((rc, out.splitlines(), given), (2, [unlock.GIVEN], ["wrong"]))

    def test_empty_or_failed_pc_reply(self):
        self.pc("/dev/null")
        self.assertEqual(self.go("", pc=True), (1, "", "No disk password arrived.\n", []))
        with open(self.net + "/reply", "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        rc, _, err, given = self.go("right", pc=True)
        self.assertEqual((rc, err, given), (1, "The boot system could not take the disk password.\n", []))

    def test_the_pc_waits_for_the_mapper_after_a_reply(self):
        self.pc("/dev/null")
        with open(self.net + "/reply", "w") as f:
            f.write('#!/bin/sh\ncat >> "$NET/given"\nrm "$NET"/ask/ask.*\n')
        rc, _, err, given = self.go("right", pc=True)
        self.assertEqual((rc, err, given), (3, "The disk did not open within 90 seconds.\n", ["right"]))

    def test_the_right_one_opens(self):
        self.ask()
        rc, out, err, given = self.go("right")             # (no line end, as Kiwi and kiwi-server send it)
        self.assertEqual((rc, err, given), (0, "", ["right"]))
        self.assertEqual(out.split("\n")[:2], [unlock.GIVEN, "the disk is open"])

    def test_a_wrong_one_is_given_once(self):
        self.ask()
        rc, _out, err, given = self.go("wrong\n")
        self.assertEqual((rc, given), (2, ["wrong"]))
        self.assertIn("does not open the disk", err)

    def test_nobody_asks_or_for_something_else(self):
        self.assertEqual(self.go("right")[0], 3)
        self.ask("plymouth:something")
        rc, _out, err, given = self.go("right")
        self.assertEqual((rc, given), (3, []))
        self.assertIn("nothing asked for a LUKS password", err)
        self.assertEqual(self.go("")[0], 1)

    def test_it_is_in_the_boot_system(self):
        script = unlock.PREPARE_DRACUT_SSHD
        self.assertIn(unlock.BOOT_UNLOCK, script)
        self.assertIn("--arg=/usr/bin/kiwi-boot-unlock", script)
        self.assertIn("systemd-reply-password grep sed sleep", script)
        self.assertEqual(subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True).stderr, "")


class TestTheSender(unittest.TestCase):
    def host(self, target="coreos", ssh=True):
        return types.SimpleNamespace(name="papaya", hostname="papaya.home", target=target, provider=lambda: "", admin={}, fleet=None,
                                     cfg={"unlock": {"ssh": ssh, "rings": []}, "debian": {}})

    def send(self, results, away=True, host=None):
        ran = []

        def runner(argv, input=None, capture_output=True, timeout=None):
            ran.append(input)
            return types.SimpleNamespace(**dict({"stdout": b"", "stderr": b""}, **results.pop(0)))
        t = iter(range(0, 10000, 50))
        with mock.patch.object(luks, "current_key", lambda h: "the key"), mock.patch.object(remote, "addresses", lambda h: ["10.0.0.5"]), \
                mock.patch.object(remote, "_answers", lambda a, p: True), mock.patch.object(unlock, "_initramfs_ssh_argv", lambda *a: ["ssh"]), \
                mock.patch.object(unlock, "_known_hosts", lambda h: "/nowhere/known_hosts"), \
                mock.patch.object(unlock, "_over", lambda *a, **k: "" if away else "its boot system answers still"), mock.patch("builtins.print"):
            return unlock.type_key(host or self.host(), runner=runner, clock=lambda: next(t), sleep=lambda s: None), ran

    def test_the_session_goes_with_the_boot_system(self):
        self.assertEqual(self.send([{"returncode": 0}]), (True, [b"the key"]))
        self.assertEqual(self.send([{"returncode": 255, "stdout": unlock.GIVEN.encode() + b"\n"}]), (True, [b"the key"]))
        # no session at all: tried again, nothing was given yet
        self.assertEqual(self.send([{"returncode": 255}, {"returncode": 0}]), (True, [b"the key"] * 2))

    def test_a_wrong_one_ends_it(self):
        with self.assertRaises(KiwiError) as e:
            self.send([{"returncode": 2, "stderr": b"the LUKS password does not open the disk\n"}])
        self.assertIn("does not open the disk", str(e.exception))

    def test_where_there_is_no_ssh(self):
        for h in (self.host(ssh=False), self.host(target="coreos-ram")):
            with self.assertRaises(KiwiError):
                self.send([], host=h)
        self.assertTrue(unlock.takes_password(self.host()))
        self.assertTrue(unlock.takes_password(self.host("ucore")))


class TestWhileItUpdates(unittest.TestCase):
    """A machine from a starter stick a few weeks old installs its first update just when it is taken into the network: rpm-ostree
    refused the second thing, and taking it in failed (the lab, 16 Dec 2026)."""
    def run_it(self, says, fails):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        with open(os.path.join(tmp, "rpm-ostree"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/bash\necho x >> %s/asked\n[ $(wc -l < %s/asked) -gt %d ] && exit 0\necho 'error: %s' >&2\nexit 1\n" % (tmp, tmp, fails, says))
        os.chmod(os.path.join(tmp, "rpm-ostree"), 0o755)
        r = subprocess.run(["bash", "-c", "set -eu\n" + unlock.OSTREE_WAITS + "ostree_waits kargs --append-if-missing=rd.neednet=1 >/dev/null; echo done"],
                           capture_output=True, text=True, env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"], KIWI_OSTREE_SLEEP="0", KIWI_OSTREE_TRIES="5"))
        with open(os.path.join(tmp, "asked"), encoding="utf-8") as fh:
            return r.returncode, r.stdout, r.stderr, len(fh.readlines())

    def test_it_waits_for_the_update(self):
        busy = "Transaction in progress: deploy --lock-finalization"
        rc, out, err, asked = self.run_it(busy, 3)
        self.assertEqual((rc, out, asked), (0, "done\n", 4))
        self.assertEqual(err.count("waiting for it"), 1)
        rc, _out, err, asked = self.run_it(busy, 99)            # never longer than it may
        self.assertEqual((rc, asked), (1, 6))
        self.assertIn("Transaction in progress", err)
        rc, _out, err, asked = self.run_it("no such karg", 99)      # anything else is said at once
        self.assertEqual((rc, asked), (1, 1))
        self.assertIn("ostree_waits()", unlock.BOOT_NETWORK_COREOS)


if __name__ == "__main__":
    unittest.main()
