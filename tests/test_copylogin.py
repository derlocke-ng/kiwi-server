"""The key with which a new machine fetches the network backup (copylogin.py, backlog 73): derived, let in for one command."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import backup, cli, copylogin, recovery, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

COPY_KEY = "ab" * 32


class TestTheKey(unittest.TestCase):
    def test_from_the_copy_key_alone(self):
        with mock.patch("hashlib.scrypt", side_effect=AssertionError):
            pair = copylogin.pair(COPY_KEY)
            self.assertEqual(copylogin.pair(COPY_KEY + "\n"), pair)
            self.assertNotEqual(copylogin.pair("cd" * 32)[1], pair[1])
        self.assertNotEqual(copylogin.pair(COPY_KEY, "")[1], pair[1])

    def test_from_both_and_always_the_same(self):
        private, public = copylogin.pair(COPY_KEY, "a long password")
        self.assertEqual(copylogin.pair(COPY_KEY, " a long password ")[1], public)      # (as the page takes it)
        self.assertNotEqual(copylogin.pair(COPY_KEY, "a long passwore")[1], public)
        self.assertNotEqual(copylogin.pair("cd" * 32, "a long password")[1], public)
        if shutil.which("ssh-keygen"):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            with open(os.path.join(d, "key"), "w") as fh:
                fh.write(private)
            os.chmod(os.path.join(d, "key"), 0o600)
            r = subprocess.run(["ssh-keygen", "-y", "-f", os.path.join(d, "key")], capture_output=True, text=True)
            self.assertEqual(r.stdout.strip(), public, r.stderr)

    def test_what_a_person_types_as_an_address(self):
        for typed, got in (("203.0.113.40", ("203.0.113.40", 22)), (" sorbet.example.org:2222 ", ("sorbet.example.org", 2222)),
                           ("[2001:db8::1]:41022", ("2001:db8::1", 41022)), ("2001:db8::1", ("2001:db8::1", 22))):
            self.assertEqual(copylogin.address_of(typed), got)
        for bad in ("", "-oProxyCommand=sh", "a b", "root@host", "host:0", "host:99999", "host;id"):
            with self.assertRaises(KiwiError, msg=bad):
                copylogin.address_of(bad)


@unittest.skipUnless(shutil.which("bash"), "bash needed")
class TestOnAMachine(unittest.TestCase):
    """The scripts, with their paths in a folder."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for p in ("root", "usr/local/sbin", "etc/ssh/sshd_config.d", "backups", "bin"):
            os.makedirs(os.path.join(self.d, p))
        with open(os.path.join(self.d, "bin", "systemctl"), "w") as fh:
            fh.write('#!/bin/sh\necho "$*" >> %s/did\n' % self.d)
        os.chmod(os.path.join(self.d, "bin", "systemctl"), 0o755)

    def install(self, public):
        def run(_tgt, script, data):
            script = script.replace("/root/", self.d + "/root/").replace(" /root/.ssh", " %s/root/.ssh" % self.d)
            r = subprocess.run(["bash", "-c", script], input=data, capture_output=True, env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"]))
            self.assertEqual(r.returncode, 0, r.stderr.decode())
        with mock.patch.object(copylogin, "SEND_PATH", self.d + "/usr/local/sbin/kiwi-last-copy"), \
                mock.patch.object(copylogin, "SSHD", self.d + "/etc/ssh/sshd_config.d/00-kiwi-copy.conf"), \
                mock.patch.object(backup, "REMOTE_DIR", self.d + "/backups"):
            copylogin.install(None, "t", public, runner=run)

    def read(self, rel):
        with open(os.path.join(self.d, rel)) as fh:
            return fh.read()

    def test_one_key_one_command_and_the_newest_backup(self):
        os.makedirs(os.path.join(self.d, "root/.ssh"), mode=0o700)
        with open(os.path.join(self.d, "root/.ssh/authorized_keys"), "w") as fh:
            fh.write('command="/x",restrict ssh-ed25519 AAAAother kiwi-standby\n')
        self.install("ssh-ed25519 AAAAold")
        self.install("ssh-ed25519 AAAAnew")
        self.assertEqual(self.read("root/.ssh/authorized_keys").splitlines(), [
            'command="/x",restrict ssh-ed25519 AAAAother kiwi-standby',                     # another's line stays
            'command="%s/usr/local/sbin/kiwi-last-copy",restrict ssh-ed25519 AAAAnew kiwi-copy' % self.d])
        self.assertIn("PermitRootLogin forced-commands-only", self.read("etc/ssh/sshd_config.d/00-kiwi-copy.conf"))
        self.assertEqual(self.read("did").split("\n")[:-1], ["reload sshd"])                # (once: the second time it was there)
        send = os.path.join(self.d, "usr/local/sbin/kiwi-last-copy")
        self.assertEqual(subprocess.run([send], capture_output=True).returncode, 4)          # none here yet
        for i, name in enumerate(("fleet-a-1.tar", "fleet-a-2.tar", "fleet-a-0.tar.enc")):
            path = os.path.join(self.d, "backups", name)
            with open(path, "w") as fh:
                fh.write(name)
            os.utime(path, (1000 + i, 1000 + i))
        self.assertEqual(subprocess.run([send], capture_output=True, text=True).stdout, "fleet-a-2.tar")


class TestAsking(unittest.TestCase):
    KEY = "AGE-SECRET-KEY-1" + "Q" * 58

    def test_only_a_refusal_asks_for_the_password(self):
        args = types.SimpleNamespace(archive=None, ssh=None, fetch="papaya", recovery_file=None, into="/nowhere")
        denied = util.NamedError("copy-login-refused", "This machine refused the recovery key alone.")
        with mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch.object(backup, "recovery_key", return_value=self.KEY), \
                mock.patch.object(backup, "kind", return_value="store"), mock.patch.object(cli, "restore_copy"), \
                mock.patch("getpass.getpass", return_value="last password") as ask, contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(copylogin, "fetch", side_effect=[b"copy", util.NamedError("copy-none", "none"), denied, b"copy"]) as fetch:
            cli.cmd_restore(args)
            with self.assertRaisesRegex(KiwiError, "none"):
                cli.cmd_restore(args)
            ask.assert_not_called()
            cli.cmd_restore(args)
            ask.assert_called_once()
            self.assertIn(str(denied), out.getvalue())
            self.assertEqual(fetch.call_args_list, [mock.call("papaya", self.KEY, None)] * 3 +
                             [mock.call("papaya", self.KEY, "last password")])

    def test_one_line_on_stdin(self):
        with mock.patch.object(sys, "stdin", io.StringIO(self.KEY.lower() + "\n")):
            self.assertEqual(cli.fetch_secrets(None), (self.KEY, None))

    def fetch(self, rc, out=b"", err=b""):
        with mock.patch("kiwiserver.store.is_identity", lambda k: k.startswith("AGE-SECRET-KEY-1")):
            return copylogin.fetch("203.0.113.40", self.KEY, "pw", runner=lambda argv, **kw: subprocess.CompletedProcess(argv, rc, out, err))

    def test_what_comes_and_what_is_said(self):
        self.assertEqual(self.fetch(0, b"the backup"), b"the backup")
        for rc, err, says in ((255, b"root@203.0.113.40: Permission denied (publickey).\n", "does not let this recovery key and this password in together"),
                              (255, b"ssh: connect to host 203.0.113.40 port 22: Connection timed out\n", "does not answer on SSH port 22"),
                              (4, b"this machine keeps no network backup\n", "keeps no network backup: try another machine")):
            with self.assertRaises(KiwiError) as e:
                self.fetch(rc, err=err)
            self.assertIn(says, str(e.exception))

    def test_in_a_terminal_both_come_on_stdin(self):
        seen = []
        args = types.SimpleNamespace(archive=None, ssh=None, fetch="203.0.113.40", recovery_file=None, passphrase_file=None, into="/nowhere",
                                     list=False, name=None, unsigned=False)
        with mock.patch.object(sys, "stdin", io.StringIO("age-secret-key-1qq\nthe network password\n")), \
                mock.patch.object(copylogin, "fetch", lambda *a: seen.append(a) or b"x"), mock.patch.object(backup, "kind", lambda d: "store"), \
                mock.patch.object(cli, "restore_copy", lambda a, name, data, into: seen.append((a.identity, data))), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_restore(args)
        self.assertEqual(seen, [("203.0.113.40", "AGE-SECRET-KEY-1QQ", "the network password"), ("AGE-SECRET-KEY-1QQ", b"x")])
        with mock.patch.object(sys, "stdin", io.StringIO("only one line\n")), self.assertRaises(KiwiError):
            cli.cmd_restore(args)


class TestRecovery(unittest.TestCase):
    def test_only_the_recovery_line(self):
        with tempfile.TemporaryDirectory() as d:
            copylogin.note(d, "ssh-ed25519 old", recovery="ssh-ed25519 first")
            self.assertTrue(copylogin.note(d, recovery="ssh-ed25519 next", now=9))
            self.assertFalse(copylogin.note(d, recovery="ssh-ed25519 next", now=10))
            mine = copylogin.read(d)
            self.assertEqual(mine, {"recovery": "ssh-ed25519 next", "at": 9})
            state = {"copy": {"hosts": {"a": 8}}}
            self.assertTrue(copylogin.waits(mine, state))
            self.assertTrue(copylogin.waits(mine, {"copy": {"hosts": {"a": 9}}}))       # (the same second: it may be the old one's)
            self.assertFalse(copylogin.waits(mine, {"copy": {"hosts": {"a": 10}}}))
            copylogin.stored(state, "a", mine["recovery"])
            self.assertEqual(copylogin.ready(mine, state, ["a"]), ["a"])

    def test_not_alone_beside_a_password(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(copylogin.note(d, "ssh-ed25519 pw", recovery="ssh-ed25519 key", alone=False, now=1))
            self.assertEqual(copylogin.read(d), {"key": "ssh-ed25519 pw", "at": 1})
            self.assertFalse(copylogin.note(d, recovery="ssh-ed25519 key", alone=False, now=2))
            copylogin.note(d, recovery="ssh-ed25519 key", now=3)
            self.assertTrue(copylogin.note(d, recovery="ssh-ed25519 key", alone=False, now=4))
            self.assertEqual(copylogin.read(d), {"key": "ssh-ed25519 pw", "at": 4})

    def test_the_machine_to_fetch_from(self):
        def host(name, modules=(), wg_host="", port=22):
            return types.SimpleNamespace(name=name, modules=list(modules), role_settings_raw={"vpn-server": {"wg_host": wg_host}} if wg_host else {},
                                         admin={"ssh_port": port}, cfg={"network": {"address": "192.168.1.30/24", "dhcp": False}})
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        fleet = types.SimpleNamespace(resolve_path=lambda rel: d, hosts={"papaya": host("papaya", ["control"]), "lychee": host("lychee"), "sorbet": host("sorbet", (), "203.0.113.40", 2222)})
        public = "ssh-ed25519 AAAA"
        state = {"copy": {"hosts": {"papaya": 5, "lychee": 5, "sorbet": 5}}}
        self.assertIsNone(recovery.fetch_from(fleet, state))                # nobody logged in to the control page yet
        self.assertTrue(copylogin.note(d, public, now=9))
        self.assertFalse(copylogin.note(d, public, now=10))
        self.assertTrue(copylogin.waits(copylogin.read(d), state))          # no network backup since: one is made
        self.assertIsNone(recovery.fetch_from(fleet, state))                # no machine lets it in yet
        for n in fleet.hosts:
            copylogin.stored(state, n, public)
        with mock.patch.object(recovery, "_lan_ip", lambda h: "192.168.1.30"):
            self.assertEqual(recovery.fetch_from(fleet, state), ("sorbet", "203.0.113.40:2222"))       # the one that answers from everywhere
            copylogin.note(d, "ssh-ed25519 BBBB")                           # another password since
            self.assertIsNone(recovery.fetch_from(fleet, state))

    def test_fetch_after_losing_the_control_node(self):
        with tempfile.TemporaryDirectory() as d:
            public = "ssh-ed25519 AAAA"
            copylogin.note(d, public)
            state = {"copy": {"hosts": {"papaya": 5, "gone": 5}}}
            for name in state["copy"]["hosts"]:
                copylogin.stored(state, name, public)
            h = types.SimpleNamespace(name="papaya", modules=["control"], admin={"user": "core"},
                                      role_settings_raw={}, cfg={"network": {"dhcp": False, "address": "192.168.1.30/24"}})
            fleet = types.SimpleNamespace(resolve_path=lambda rel: d, hosts={"papaya": h})
            self.assertIsNone(recovery.fetch_from(fleet, state))
            h.modules = []                 # a surviving backup server with the same login
            self.assertEqual(recovery.restore_command(fleet, state, [(5, h.name)]),
                             "kiwi-server restore --fetch 192.168.1.30 --into ~/kiwi")


if __name__ == "__main__":
    unittest.main()
