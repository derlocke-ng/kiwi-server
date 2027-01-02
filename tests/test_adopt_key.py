"""The first SSH connection that can carry a password or a bundle."""
import contextlib
import functools
import io
import os
import signal
from pathlib import Path
import subprocess
import sys
from unittest import mock

import test_kiwiserver as server
from kiwiserver import adopt, cli, luks, remote, util


class HostKey(server.Base):
    address = "192.168.1.33"
    login = "odroid@" + address

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": dict(self.base_defaults(target="debian"), disk=None),
                             "hosts": {"fig": {"role": "node", "quiet": ["disk-plain"]}}})
        self.host = self.f.hosts["fig"]
        self.known = self.f.resolve_path("secrets/known_hosts")
        self.addCleanup(remote.configure, remote.KNOWN_HOSTS, remote.IDENTITIES, remote.CERTIFICATES)
        remote.configure(self.known)
        self.ed, self.ec, self.other = [self.key(t, n) for n, t in enumerate(("ed25519", "ecdsa", "ed25519"))]
        self.keys = [self.ec, self.ed]
        self.calls = []
        self.failure = b""
        self.copy = self.enterContext(mock.patch.object(adopt, "bundle", return_value=b"secret bundle"))
        self.enterContext(mock.patch.object(remote, "run_ok", return_value=True))
        self.enterContext(mock.patch.object(sys, "stdin", io.StringIO()))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def key(self, kind, i):
        path = self.tmp + "/testkey%d" % i
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", path], check=True)
        key = " ".join(util.read_text(path + ".pub").split()[:2])
        fp = subprocess.check_output(["ssh-keygen", "-lf", path + ".pub"], text=True).split()[1]
        return key, fp

    def ssh(self, argv, **kw):
        if argv[0] == "ssh-keygen":
            return subprocess.run(argv, **kw)
        env = kw.get("env") or {}
        self.calls.append((argv, env, kw.get("input")))
        if argv[0] == "ssh-keyscan":
            return subprocess.CompletedProcess(argv, 0, "".join("host %s\n" % k for k, _ in self.keys), "")
        if "tar -xz" in argv[-1]:
            path = next((x.split("=", 1)[1] for x in argv if x.startswith("UserKnownHostsFile=")), "")
            self.pin = util.read_text(path) if os.path.exists(path) else ""
            self.before = util.read_text(self.known) if os.path.exists(self.known) else ""
            if self.failure:
                self.keys = [self.other]
                return subprocess.CompletedProcess(argv, 255, b"", self.failure)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def take(self, password="example", **kw):
        return adopt.run(self.host, self.login, runner=self.ssh, password=password, **kw)

    def test_unknown_password_and_key_only(self):
        for password in ("example", ""):
            with self.subTest(password=password), self.assertRaises(util.NamedError) as caught:
                self.take(password)
            self.assertEqual(caught.exception.name, "host-key-new")
            self.assertEqual(caught.exception.fingerprints, [self.ed[1] + " (ED25519)", self.ec[1] + " (ECDSA)"])
            self.copy.assert_not_called()
            for argv, env, data in self.calls:
                self.assertEqual(argv[0], "ssh-keyscan")
                self.assertNotIn("KIWI_ASKPASS_FILE", env)
                self.assertIsNone(data)
            self.assertFalse(os.path.exists(self.known))

    def test_stop_takes_the_password_along_and_a_machine_that_went_away_is_noticed(self):
        """In the lab (2 Jan 2027) the server lost its power during a takeover: the job ran on for good, and after Stop the password lay in RAM."""
        files = []

        def stopped(argv, **kw):
            if "KIWI_ASKPASS_FILE" in (kw.get("env") or {}):
                files.append(kw["env"]["KIWI_ASKPASS_FILE"])
                self.assertEqual(util.read_text(files[0]), "example")
                self.assertIn("ServerAliveInterval=10", argv)
                self.assertIn("ServerAliveCountMax=12", argv)       # (two minutes: its script changes the machine's network)
                if "adopt.sh" in argv[-1]:
                    os.kill(os.getpid(), signal.SIGTERM)
            return self.ssh(argv, **kw)
        with self.assertRaises(KeyboardInterrupt):
            adopt.run(self.host, self.login, runner=stopped, password="example", fingerprint=self.ed[1])
        self.assertEqual(len(files), 2)
        self.assertFalse(os.path.exists(os.path.dirname(files[0])))

    def test_it_waits_for_an_earlier_takeover_that_still_runs_there(self):
        """In the lab (2 Jan 2027): after Stop its script ran on, and the same takeover again failed at apt's lock."""
        self.take(fingerprint=self.ed[1])
        self.assertTrue(self.calls[1][0][-1].startswith(adopt.EARLIER % "/tmp/kiwi-adopt" + "rm -rf /tmp/kiwi-adopt"))
        box = os.path.dirname(self.known)
        for name, text in (("pgrep", '[ "$2" = "/tmp/kiwi-adopt/[a]dopt.sh" ] || exit 9; echo x >> %s/asked; [ $(wc -l < %s/asked) -le ${RUNS:-2} ]' % (box, box)), ("sleep", ":")):
            util.write_text(os.path.join(box, name), "#!/bin/sh\n" + text + "\n", 0o755)
        for runs, rc, said, asked in (("2", 0, "copied", 3), ("99", adopt.STILL, "", 61)):
            util.write_text(box + "/asked", "")
            got = subprocess.run(["sh", "-c", adopt.EARLIER % "/tmp/kiwi-adopt" + "echo copied"], env={"PATH": box + ":" + os.environ["PATH"], "RUNS": runs},
                                 capture_output=True, text=True)
            self.assertEqual((got.returncode, got.stdout.strip(), len(util.read_text(box + "/asked").split())), (rc, said, asked), got.stderr)

        def busy(argv, **kw):
            return subprocess.CompletedProcess(argv, adopt.STILL, b"", b"") if "KIWI_ASKPASS_FILE" in (kw.get("env") or {}) else self.ssh(argv, **kw)
        with self.assertRaisesRegex(util.KiwiError, "an earlier takeover still runs there"):
            adopt.run(self.host, self.login, runner=busy, password="example", fingerprint=self.ed[1])

    def test_confirm_the_second_key_on_its_port(self):
        self.login = "ssh://" + self.login + ":2200"
        with mock.patch.object(remote, "installed_anew"), mock.patch.object(remote, "writing", wraps=remote.writing) as write:
            self.take(fingerprint=self.ec[1])
            write.assert_called_once()
        self.assertFalse(self.before)
        self.assertIn(self.ec[0], self.pin)
        self.assertNotIn(self.ed[0], self.pin)
        self.assertIn("[%s]:2200 %s" % (self.address, self.ec[0]), util.read_text(self.known))
        for argv, env, data in self.calls[1:]:
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("GlobalKnownHostsFile=/dev/null", argv)
            self.assertIn("KnownHostsCommand=none", argv)
            self.assertIn("HostKeyAlgorithms=ecdsa-sha2-nistp256", argv)
            self.assertNotIn("UserKnownHostsFile=" + self.known, argv)
        self.assertIn("KIWI_ASKPASS_FILE", self.calls[1][1])
        self.assertEqual(self.calls[2][2], b"example\n")

    def test_changed_before_continue(self):
        with self.assertRaisesRegex(util.NamedError, "It shows another key now") as caught:
            self.take(fingerprint=self.other[1])
        self.assertEqual(caught.exception.name, "host-key-new")
        self.assertIn(self.ed[1], caught.exception.fingerprints[0])
        self.copy.assert_not_called()
        self.assertFalse(os.path.exists(self.known))

    def test_changed_during_login(self):
        self.failure = b"Host key verification failed."
        with self.assertRaisesRegex(util.NamedError, "It shows another key now") as caught:
            self.take(fingerprint=self.ed[1])
        self.assertEqual(caught.exception.fingerprints, [self.other[1] + " (ED25519)"])
        self.assertIn(self.ed[0], self.pin)
        self.assertFalse(os.path.exists(self.known))

    def test_login_refused_does_not_save(self):
        self.failure = b"Permission denied (password)."
        with self.assertRaisesRegex(util.NamedError, "password"):
            self.take(fingerprint=self.ed[1])
        self.assertFalse(os.path.exists(self.known))

    def test_recorded_key_stays(self):
        line = "%s %s\n" % (self.address, self.ed[0])
        util.write_text(self.known, line)
        self.failure = b"Host key verification failed."
        with self.assertRaisesRegex(util.NamedError, "^Kiwi knew another key at this address") as caught:
            self.take()
        self.assertEqual((caught.exception.name, caught.exception.fingerprints), ("host-key-new", [self.other[1] + " (ED25519)"]))
        self.assertEqual([c[0][0] for c in self.calls], ["ssh", "ssh-keyscan"])
        self.assertIn("StrictHostKeyChecking=yes", self.calls[0][0])
        self.assertIn("HostKeyAlias=" + self.address, self.calls[0][0])
        self.assertEqual(util.read_text(self.known), line)
        self.failure = b""
        self.take()
        self.assertIn(self.ed[0], self.pin)

    def test_a_new_image_counts_before_the_key_on_record(self):
        """A board written anew at its old address: the key its image brought is the only one, whatever is on record and whoever confirms another."""
        line = "%s %s\n" % (self.address, self.other[0])
        util.write_text(self.known, line)
        with mock.patch.object(adopt, "image_key", return_value=self.ed[0]):
            with self.assertRaisesRegex(util.KiwiError, "differs from the one on record"):
                self.take(fingerprint=self.other[1])
            self.copy.assert_not_called()
            self.assertEqual(util.read_text(self.known), line)
            self.take()
        self.assertIn(self.ed[0], self.pin)
        self.assertNotIn(self.other[0], self.pin)
        self.assertIn(self.ed[0], util.read_text(self.known))
        self.assertNotIn(self.other[0], util.read_text(self.known))

    def test_a_compared_key_replaces_the_one_of_an_earlier_machine(self):
        util.write_text(self.known, "%s %s\n" % (self.address, self.ed[0]))
        self.take(fingerprint=self.ed[1])
        self.assertIn("HostKeyAlgorithms=ssh-ed25519", self.calls[0][0])
        self.assertIn(self.ed[0], self.pin)
        line = "%s,another %s\n" % (self.address, self.other[0])
        util.write_text(self.known, line)
        self.failure = b"Permission denied (password)."
        with self.assertRaisesRegex(util.NamedError, "password"):
            self.take(fingerprint=self.ec[1])
        self.assertEqual(util.read_text(self.known), line)      # (only a login that worked changes the record)
        self.failure, self.keys = b"", [self.ec, self.ed]
        self.take(fingerprint=self.ec[1])
        self.assertIn(self.ec[0], self.pin)
        self.assertNotIn(self.other[0], self.pin)
        self.assertEqual((remote._keys_at(self.address), remote._keys_at("another")), ([self.ec[0]], [self.other[0]]))

    def test_a_key_that_kiwi_made_is_the_only_one(self):
        with mock.patch.object(adopt, "image_key", return_value=self.ed[0]):
            with self.assertRaisesRegex(util.KiwiError, "differs from the one on record"):
                self.take(fingerprint=self.ec[1])
            self.assertFalse(self.calls)
            self.failure = b"Host key verification failed."
            with self.assertRaisesRegex(util.KiwiError, "could not copy"):
                self.take()
        self.copy.assert_called_once()
        self.assertFalse(os.path.exists(self.known))

    def test_reflash_keeps_the_other_name(self):
        line = "%s,another %s\n" % (self.address, self.other[0])
        util.write_text(self.known, line)
        with self.assertRaises(util.NamedError):
            self.take(new_host_key=True)
        self.assertEqual(util.read_text(self.known), line)
        self.take(new_host_key=True, fingerprint=self.ed[1])
        self.assertEqual(self.before, line)
        self.assertEqual(remote._keys_at("another"), [self.other[0]])
        self.assertEqual(remote._keys_at(self.address), [self.ed[0]])

    def test_setup_key(self):
        with remote.setup_key(self.address, [self.ec[0]]):
            self.take(new_host_key=True)
        self.assertEqual(self.calls[0][0][0], "ssh")
        self.assertIn("KnownHostsCommand=none", self.calls[0][0])
        self.assertIn(self.ec[0], self.pin)

    def test_without_terminal(self):
        with self.assertRaisesRegex(util.NamedError, "--fingerprint SHA256:"):
            self.take(None)
        self.copy.assert_not_called()

    def test_command_without_terminal(self):
        args = ["adopt", self.f.path, "fig", "--as", self.login]
        with mock.patch.object(cli, "check"), mock.patch.object(cli, "cmd_apply") as apply, \
                mock.patch.object(adopt, "run", functools.partial(adopt.run, runner=self.ssh)):
            self.assertTrue(cli.main(args))
            self.assertIn("--fingerprint " + self.ed[1], sys.stderr.getvalue())
            self.copy.assert_not_called()
            apply.assert_not_called()
            self.assertFalse(cli.main(args + ["--fingerprint", self.ed[1]]))
            self.assertIn(self.ed[0], self.pin)
            apply.assert_called_once()

    def test_declined(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch("builtins.input", return_value=""):
            with self.assertRaisesRegex(util.KiwiError, "not confirmed"):
                self.take(None)
        self.copy.assert_not_called()
        self.assertFalse(os.path.exists(self.known))

    def test_terminal(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch("builtins.input", return_value="y") as ask:
            self.take(None)
        self.assertIn(self.ed[1], sys.stdout.getvalue())
        self.assertIn("Continue? [y/N]", ask.call_args.args[0])
        self.assertIn(self.ed[0], self.pin)

    def test_terminal_keeps_what_ssh_says(self):
        """Without a password given ssh asks on the terminal. Its own words stay there, and another key is still the question."""
        util.write_text(self.known, "%s %s\n" % (self.address, self.ed[0]))
        seen = []

        def ssh(argv, **kw):
            if argv[0] == "ssh" and "tar -xz" in argv[-1]:
                seen.append(kw["stderr"])
                return subprocess.CompletedProcess(argv, 255, b"", None)
            return self.ssh(argv, **kw)
        for keys, why in (([self.other], "^Kiwi knew another key at this address"), ([self.ed], "could not copy"), ([], "could not copy")):
            self.keys = keys
            with self.subTest(keys=keys), self.assertRaisesRegex(util.KiwiError, why):
                adopt.run(self.host, self.login, runner=ssh)
        self.assertEqual(seen, [None] * 3)

    def test_cli_and_local_add_again(self):
        from kiwiserver import addflow
        values = dict(name="lime", login="root", address=self.address, password="example",
                      fingerprint=self.ed[1], gateway="192.168.1.1", preset="minimal", plain=True)
        args, _ = addflow.command("debian", values, "board")
        self.assertIn("--fingerprint", args)
        self.assertNotIn(values["password"], args)
        args[1] = self.f.path
        with mock.patch.object(cli, "check"), mock.patch.object(cli, "cmd_apply") as apply, mock.patch.object(adopt, "run", return_value=self.login) as take:
            for i in range(2):
                with mock.patch.object(sys, "stdin", io.StringIO("example\n")):
                    self.assertIn(cli.main(args), (0, None), sys.stderr.getvalue())
            self.assertEqual(take.call_count, 2)
            self.assertEqual(take.call_args.kwargs["fingerprint"], self.ed[1])
            self.assertFalse(apply.call_args.args[0].new_host_key)

    def test_add_again_with_the_generated_name(self):
        args = ["add", self.f.path, "node", "--take-over", self.login, "--gateway", "192.168.1.1",
                "--accept-plain-disk", "--at-boot", "planned"]
        with mock.patch.object(cli, "check"), mock.patch.object(cli, "cmd_apply"), mock.patch.object(cli, "set_at_boot") as boot, \
                mock.patch.object(adopt, "run", functools.partial(adopt.run, runner=self.ssh)):
            with self.assertRaises(SystemExit):
                cli.main(args)
            self.assertIn(self.ed[1], sys.stderr.getvalue())
            self.copy.assert_not_called()
            self.assertFalse(cli.main(args + ["--fingerprint", self.ed[1]]), sys.stderr.getvalue())
            made, = set(cli.config.Fleet.load(self.f.path).hosts) - {"fig"}
            self.assertEqual(self.copy.call_args.args[0].name, made)
            boot.assert_called_once()
            self.assertEqual(boot.call_args.args[2:], ([made], "planned"))

    def test_a_second_try_without_name_or_fingerprint_adds_no_second_machine(self):
        """Cancel, or a wrong password, and then the same form again: each try added another machine at the same address."""
        args = ["add", self.f.path, "node", "--take-over", self.login, "--gateway", "192.168.1.1", "--accept-plain-disk", "--password-stdin"]
        with mock.patch.object(cli, "check"), mock.patch.object(cli, "cmd_apply"), \
                mock.patch.object(adopt, "run", functools.partial(adopt.run, runner=self.ssh)):
            for _ in range(2):
                with self.assertRaises(SystemExit), mock.patch.object(sys, "stdin", io.StringIO("wrong\n")):
                    cli.main(args)
            made, = set(cli.config.Fleet.load(self.f.path).hosts) - {"fig"}
            self.assertIn("%s was added already." % made, sys.stdout.getvalue() + sys.stderr.getvalue())
            other = [a.replace(self.address, "192.168.1.34") for a in args]
            with self.assertRaises(SystemExit), mock.patch.object(sys, "stdin", io.StringIO("wrong\n")):
                cli.main(other)
            self.assertEqual(len(set(cli.config.Fleet.load(self.f.path).hosts) - {"fig"}), 2)

    def test_add_on_the_control_node(self):
        from kiwiserver import controlsync
        args = ["add", self.f.path, "node", "lime", "--take-over", self.login, "--password-stdin", "--fingerprint", self.ed[1]]
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "push_api"), \
                mock.patch.object(cli, "add_machine_there", return_value=True) as sent, mock.patch.object(sys, "stdin", io.StringIO("example\n")):
            self.assertFalse(cli.main(args))
        body = sent.call_args.args[1]
        self.assertEqual((body["fingerprint"], body["password"]), (self.ed[1], "example"))

    def test_the_question_of_the_control_nodes_job(self):
        from kiwiserver import controlsync
        args = ["add", self.f.path, "node", "lime", "--take-over", self.login, "--password-stdin"]
        prints, api = [self.ed[1] + " (ED25519)", self.ec[1] + " (ECDSA)"], mock.Mock()
        job = {"state": "failed", "reason": "host-key-new", "fingerprints": prints,
               "error": "Kiwi knew another key at this address. Compare the SSH host key %s and send it again." % self.ed[1]}
        for out, named in ((job, True), ({"state": "failed", "error": "No."}, False)):
            api.call.return_value = 200, out
            with self.subTest(named=named), mock.patch.object(cli, "to_control_node", return_value=True), \
                    mock.patch.multiple(controlsync, push_api=mock.DEFAULT, pull_after=mock.DEFAULT, api_for=mock.Mock(return_value=(api, "")),
                                        machine_add_api=mock.Mock(return_value={"name": "lime", "job": "J1"}),
                                        follow_job=mock.Mock(return_value="failed")), \
                    mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), mock.patch.object(sys, "stdin", io.StringIO("example\n")), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(args), 1)
                said = util.said(err.getvalue())
                self.assertEqual("host-key-new" in said.names, named)
                self.assertEqual(adopt.fingerprints(said.names), prints if named else [])
                self.assertEqual("Kiwi knew another key at this address. Compare the SSH host key and run this again with --fingerprint %s."
                                 % self.ed[1] in said, named)
                api.call.assert_called_with("GET", "/api/jobs/J1")

    def test_built_board_without_an_unlock_in_this_process(self):
        self.host = self.fleet({"defaults": self.base_defaults(target="armbian"), "hosts": {"fig": {
            "armbian": {"board": "orangepi4-lts", "builder": "lime", "encrypt": True}}}}).hosts["fig"]
        luks.install_key(self.host)
        util.write_text(luks._path(self.host.fleet, self.host.name, "host"), self.ec[0] + "\n")
        self.take(new_host_key=True)
        self.assertIn("HostKeyAlgorithms=ecdsa-sha2-nistp256", self.calls[0][0])
        self.assertIn(self.ec[0], self.pin)

        # A failed check of an image key is never an invitation to accept another one.
        self.failure = b"Host key verification failed."
        self.calls.clear()
        with self.assertRaises(util.KiwiError) as err:
            self.take(new_host_key=True)
        self.assertFalse(util.named(err.exception, "host-key-new"))
        self.assertEqual(len(self.calls), 1)

    def test_proven_reinstall_keeps_the_key_for_apply(self):
        rec = {"stage": cli.reinstallmod.PROVEN, "keys": [self.ed[0]]}
        with mock.patch.object(cli, "check"), mock.patch.object(cli, "cmd_apply") as apply, \
                mock.patch.object(cli.reinstallmod, "record", return_value=rec), \
                mock.patch.object(adopt, "run", functools.partial(adopt.run, runner=self.ssh)):
            self.assertFalse(cli.main(["adopt", self.f.path, "fig", "--as", self.login, "--new-host-key"]), sys.stderr.getvalue())
            self.assertEqual(self.calls[0][0][0], "ssh")
            self.assertIn(self.ed[0], self.pin)
            self.assertFalse(apply.call_args.args[0].new_host_key)

    def test_no_other_key_than_the_proven_one(self):
        util.write_text(self.known, "%s %s\n" % (self.address, self.ed[0]))
        rec = {"stage": cli.reinstallmod.PROVEN, "keys": [self.ed[0]]}
        with mock.patch.object(cli, "check"), mock.patch.object(cli, "cmd_apply") as apply, \
                mock.patch.object(cli.reinstallmod, "record", return_value=rec), mock.patch.object(cli.reinstallmod, "first_login"), \
                mock.patch.object(adopt, "run", functools.partial(adopt.run, runner=self.ssh)):
            self.assertEqual(cli.main(["adopt", self.f.path, "fig", "--as", self.login, "--fingerprint", self.ec[1]]), 1)
            self.assertIn("differs from the one on record", sys.stderr.getvalue())
            self.failure = b"Host key verification failed."
            self.assertEqual(cli.main(["adopt", self.f.path, "fig", "--as", self.login]), 1)
        self.assertNotIn("Compare the SSH host key", sys.stderr.getvalue())
        self.assertEqual([c[0][0] for c in self.calls], ["ssh"])
        apply.assert_not_called()
        self.assertIn(self.ed[0], util.read_text(self.known))

    def test_known_hosts_is_private(self):
        self.take(fingerprint=self.ed[1])
        self.assertEqual(os.stat(self.known).st_mode & 0o777, 0o600)

    def test_jump_hosts_as_proxyjump_has_them(self):
        for jump, want in (("lab", ["--", "lab"]), ("anna@lab:2222", ["--", "ssh://anna@lab:2222"]), ("one:22,two", ["-J", "one:22", "--", "two"]),
                           ("ssh://lab:2222", ["--", "ssh://lab:2222"]), ("anna@[fd00::1]:22", ["--", "ssh://anna@[fd00::1]:22"]), ("fd00::1", ["--", "fd00::1"])):
            run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
            with self.subTest(jump=jump):
                remote.host_keys(self.address, 22, run, jump=jump)
                self.assertEqual(run.call_args.args[0][5:-1], want)

    def test_behind_the_lab_jump_host(self):
        def through(argv, **kw):
            if argv[0] == "ssh" and "ssh-keyscan" in argv[-1]:
                self.assertIn("lab", argv)
                self.assertIn("BatchMode=yes", argv)
                self.assertNotIn("input", kw)
                self.assertNotIn("KIWI_ASKPASS_FILE", kw.get("env") or {})
                return subprocess.CompletedProcess(argv, 0, "host %s\n" % self.ed[0], "")
            self.assertNotEqual(argv[0], "ssh-keyscan")
            return self.ssh(argv, **kw)
        with mock.patch.dict(os.environ, KIWI_SSH_JUMP="lab"):
            adopt.run(self.host, self.login, runner=through, password="", fingerprint=self.ed[1])
        self.assertIn("ProxyJump=lab", self.calls[0][0])
        self.assertIn(self.ed[0], self.pin)

    def test_bad_address_is_not_a_keyscan_list(self):
        for addr in ("-f", "192.168.1.0/24", "host,alias", "a\nb"):
            with self.subTest(addr=addr), self.assertRaises(util.KiwiError):
                self.login = "root@" + addr
                self.take()
        self.assertFalse(self.calls)

    def test_arm64_console_after_a_restart(self):
        script = Path(server.ROOT, "tests", "drills", "arm64-vm.sh").read_text()
        read = script.split("# The VM prints", 1)[1].split("\n", 1)[1].split('"$ROOT/bin/kiwi-server" adopt', 1)[0]
        for output in ("256 %s root@board (ED25519)\n" % self.ed[1], ""):
            (Path(self.tmp) / "console.log").write_text(output)
            fp = subprocess.check_output(["bash", "-euo", "pipefail", "-c", read + 'echo "$fp"'], cwd=self.tmp, text=True, timeout=3)
            self.assertEqual(fp.strip(), self.ed[1])

    def test_a_drill_supplies_the_vm_key(self):
        drills = Path(server.ROOT, "tests", "drills")
        import yaml
        seed = Path(self.tmp) / "user-data"
        seed.write_text("#cloud-config\n")
        subprocess.run(["bash", "-e", str(drills / "seed-host-key.sh")], cwd=self.tmp, check=True)
        keys = yaml.safe_load(seed.read_text())["ssh_keys"]
        public = subprocess.check_output(["ssh-keygen", "-y", "-f", self.tmp + "/host"], text=True).strip()
        self.assertEqual(keys["ed25519_public"].split()[:2], public.split()[:2])
        fp = subprocess.check_output(["ssh-keygen", "-lf", "-"], input=public + "\n", text=True).split()[1]
        self.assertEqual(fp, (Path(self.tmp) / "fingerprint").read_text().strip())
        compile((drills / "first-use.py").read_text(), "first-use.py", "exec")
        for script in drills.glob("*.sh"):
            for line in script.read_text().splitlines():
                if (" adopt " in line and " --as " in line or " --take-over " in line) and not line.strip().startswith("#"):
                    self.assertIn("--fingerprint", line, script.name)
        self.assertIn('"fingerprint":', (drills / "first-use.py").read_text())
