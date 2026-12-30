"""One way to look first: --dry-run only says, on every command that has it, and wins over --yes; --yes and --dry-run
stand on the same commands. Each command is run with both against stand-ins that record what would have changed."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

from kiwi_test import own_network

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import backup, cli, controlsync, front, install, remote, util  # noqa: E402
from test_kiwiserver import Base, FakeNetcup, write  # noqa: E402

PARSER = cli.build_parser()
SUBS = {name: sub for name, sub in front._subs(PARSER).items() if sub.prog.split()[-1] == name}
F = "/home/anna/kiwi/fleet.yaml"
# every command that takes --dry-run, as somebody types it with --yes too
BOTH = {
    "disks": ["disks", F, "papaya", "ata-A", "--use"],
    "delete-network": ["delete-network", F], "remove": ["remove", F, "papaya"], "next": ["next", F], "vps": ["vps", "install", F, "sorbet"],
    "runbook": ["runbook", F], "apply": ["apply", F, "papaya"], "update": ["update", F],
    "accounts": ["accounts", F, "erase", "anna"], "switchover": ["switchover", F, "vault"],
    "move": ["move", F, "vault", "papaya", "fig"], "netboot": ["netboot", F, "papaya"],
    "power": ["power", F, "papaya", "off"], "firmware": ["firmware", F, "papaya"], "prune": ["prune", F],
    "control": ["control", "offboard", F, "carla"], "masters": ["masters", F, "gate-b", "--in-use"],
    "link": ["link", F, "--end", "kiwi2"],
}


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(args))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TestTheSameWordEverywhere(unittest.TestCase):
    def test_yes_and_dry_run_stand_on_the_same_commands(self):
        both = set()
        for name, sub in SUBS.items():
            with self.subTest(name):
                self.assertEqual("--yes" in sub._option_string_actions, "--dry-run" in sub._option_string_actions)
            if "--dry-run" in sub._option_string_actions:
                both.add(name)
        self.assertEqual(both, set(BOTH))

    def test_dry_run_wins_over_yes_before_any_handler_runs(self):
        own_network(self)
        for name, words in BOTH.items():
            seen = []
            fn = SUBS[name].get_default("fn")
            with self.subTest(name), mock.patch.object(sys.modules[fn.__module__], fn.__name__, seen.append), \
                    mock.patch.object(cli, "save_store", lambda args, busy=None: None):
                self.assertEqual(cli.main(words + ["--yes", "--dry-run"]), 0)
                self.assertEqual((seen[0].yes, seen[0].dry_run), (False, True))
                self.assertEqual(cli.main(words + ["--yes"]), 0)                # alone: as before
                self.assertEqual((seen[1].yes, seen[1].dry_run), (True, False))

    def test_with_a_default_network_a_dry_run_reads_and_is_not_asked(self):
        for name, words in BOTH.items():
            given = [w for w in words[1:] if w != F]
            with self.subTest(name):
                self.assertTrue(front.reads(name, given, {"dry_run"}))
                self.assertTrue(front.reads(name, given, {"dry_run", "yes"}))
        for name in ("remove", "apply", "update", "runbook", "prune"):          # without it they change things: asked
            self.assertFalse(front.reads(name, ["papaya"], set()), name)
        self.assertFalse(front.reads("netboot", ["papaya"], {"dry_run", "cancel"}))
        self.assertFalse(front.reads("control", ["offboard", "carla"], {"dry_run", "mark"}))
        self.assertFalse(front.reads("control", ["push"], {"dry_run"}))

    def test_control_takes_a_dry_run_only_where_it_only_lists(self):
        for words in (["push", F], ["offboard", F, "carla", "--mark", "skip=seed"]):
            rc, _out, err = run_cli("control", *words, "--dry-run")
            self.assertNotEqual(rc, 0)
            self.assertIn("nothing is done", err)


class TestNothingIsChanged(Base):
    def setUp(self):
        super().setUp()
        for target, name in ((remote, "run"), (controlsync, "run_api"), (cli, "forward_to_control"),
                             (backup, "prune_timer")):
            p = mock.patch.object(target, name, side_effect=AssertionError("%s was called in a dry run" % name))
            p.start()
            self.addCleanup(p.stop)

    def two(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}, "b": {}}})
        return f, util.read_text(f.path)

    def test_remove_says_and_leaves_the_machine(self):
        f, before = self.two()
        write(os.path.join(os.path.dirname(f.path), "control", "remote"), json.dumps({"url": "https://control.x"}))
        rc, out, err = run_cli("remove", f.path, "b", "--dry-run", "--yes")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("b would leave the network for good", out)
        self.assertIn("Nothing done", out)
        self.assertEqual(util.read_text(f.path), before)
        rc, out, err = run_cli("remove", f.path, "nobody", "--dry-run")        # what stops it is still said
        self.assertEqual(rc, 1)
        self.assertIn("no such machine", err)

    def test_apply_and_update_are_the_preview_of_the_same_machines(self):
        f, before = self.two()
        seen = []
        with mock.patch.object(cli, "cmd_plan", lambda args: seen.append(list(args.hosts))), \
                mock.patch.object(cli, "changed_since_apply", lambda *a, **k: ["b"]), \
                mock.patch.object(cli, "update_argv", lambda path, fleet, hosts=(): ["apply", path, "--update", "a", "b"]):
            self.assertEqual(run_cli("apply", f.path, "a", "--dry-run")[0], 0)
            self.assertEqual(run_cli("apply", f.path, "--changed", "--dry-run")[0], 0)
            self.assertEqual(run_cli("update", f.path, "--dry-run")[0], 0)
            rc, _out, err = run_cli("apply", f.path, "--dry-run")
        self.assertEqual(seen, [["a"], ["b"], ["a", "b"]])
        self.assertEqual(rc, 1)
        self.assertIn("which machine?", err)
        self.assertEqual(util.read_text(f.path), before)

    def test_next_says_the_step_and_does_none(self):
        f, before = self.two()
        with mock.patch.object(cli, "main", wraps=cli.main) as again:
            rc, out, err = run_cli("next", f.path, "--dry-run", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertIn("its next step: ", out)
        self.assertIn("Nothing done", out)
        self.assertEqual(again.call_count, 1)                                   # no command started for the step
        self.assertEqual(util.read_text(f.path), before)

    def test_prune_sets_no_timer(self):
        f, _before = self.two()
        rc, out, err = run_cli("prune", f.path, "--every", "day", "--dry-run")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("would be set to prune every day. Nothing done", out)

    def test_netboot_refuses_what_acts_without_yes(self):
        f, _before = self.two()
        for flag in (["--cancel"], ["--restart"], ["--out", os.path.join(self.tmp, "a.tar")]):
            rc, _out, err = run_cli("netboot", f.path, "a", "--dry-run", *flag)
            self.assertEqual(rc, 1)
            self.assertIn("leave out --cancel, --out and --restart", err)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "a.tar")))

    def test_accounts_erase_lists_and_ends_well(self):
        """`accounts erase NAME --dry-run [--yes]` ended with exit 1 and asked for --yes (the review of #987)."""
        import argparse
        from kiwiserver import erase as erasemod
        found = {"name": "dora", "parts": [{"key": "cloud@a", "keeps": "3 files"}]}
        acc = mock.Mock()
        acc.name = "a"
        f, _before = self.two()
        with mock.patch.object(erasemod, "machine", lambda x, prefix, acc: {"name": x.name}), \
                mock.patch.object(erasemod, "where", lambda machines, accounts, name, ssh=None: found), \
                mock.patch.object(erasemod, "erase", side_effect=AssertionError("erased in a dry run")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.accounts_erase(argparse.Namespace(yes=False, dry_run=True, only=None, ssh=None), f, self.roles, acc,
                                   "erase", ["dora"])                   # (ends well: no error)
            self.assertEqual(json.loads(out.getvalue().splitlines()[0]), found)     # where the person has data
            self.assertIn("nothing was erased", out.getvalue())
            with self.assertRaisesRegex(cli.KiwiError, "needs --yes"), contextlib.redirect_stdout(io.StringIO()):
                cli.accounts_erase(argparse.Namespace(yes=False, dry_run=False, only=None, ssh=None), f, self.roles, acc,
                                   "erase", ["dora"])                   # without --dry-run: as before

    def test_accounts_says_would_be_done_only_of_an_action_it_has(self):
        from kiwiserver import actions
        self.assertEqual(set(cli.ACCOUNT_KNOWN), set(actions.ACTIONS["accounts"]))      # every action, and no other word
        self.assertNotIn("lst", cli.ACCOUNT_KNOWN)
        src = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", "cli.py"))
        self.assertIn('if getattr(args, "dry_run", False) and what in ACCOUNT_KNOWN and what not in ACCOUNT_READS + ("erase", "handover"):', src)

    def test_next_for_a_machine_that_is_set_up_says_what_it_would_do(self):
        """`next MACHINE --dry-run` on a machine with nothing left to do said "its next step: ." (the review of #987)."""
        f, before = self.two()
        with mock.patch.object(cli, "next_step", lambda fleet, roles, host, errors, out: ("applied", "it runs")):
            rc, out, err = run_cli("next", f.path, "a", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("its next step: .", out)
        self.assertIn("a is set up. Named, it is set up again, as after a new install. Nothing done", out)
        self.assertEqual(util.read_text(f.path), before)

    def test_apply_says_what_its_dry_run_leaves_alone(self):
        """The preview renders, so it makes what a render needs on this controller (the network's CA, a certificate that
        is missing), as `preview` does: the words say "on a machine", not "nothing" (the review of #987)."""
        for name in ("apply", "update"):
            text = SUBS[name]._option_string_actions["--dry-run"].help
            self.assertIn("nothing is sent to a machine", text)
        doc = " ".join(util.read_text(os.path.join(ROOT, "docs", "getting-started-reference.md")).split())
        self.assertIn("Nothing is changed on a machine", doc)
        self.assertIn("on this controller", doc)
        f, _before = self.two()                     # and only `apply` itself is its preview: what calls it applies
        seen = []
        with mock.patch.object(cli, "cmd_plan", lambda args: seen.append("plan")):
            self.assertIs(SUBS["apply"].get_default("fn"), cli.cmd_apply_or_preview)
            self.assertNotIn("cmd_plan", __import__("inspect").getsource(cli.cmd_apply))

    def test_accounts_runs_what_reads_and_says_the_rest(self):
        src = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", "cli.py"))
        guard = src.index('if getattr(args, "dry_run", False) and what in ACCOUNT_KNOWN and what not in ACCOUNT_READS + ("erase", "handover"):')
        body = src[src.index("def cmd_accounts(args):"):src.index("def import_rows(")]
        first_act = min(body.index(w) for w in ("accounts_erase(", "accounts_export(", "remote.run("))
        self.assertLess(guard - src.index("def cmd_accounts(args):"), first_act)       # before anything is asked of a machine
        self.assertEqual(set(cli.ACCOUNT_READS), {"factors", "login", "list", "invites", "requests", "groups", "members", "where", "users"})


class TestVpsDryRun(Base):
    def setUp(self):
        super().setUp()
        self.api = FakeNetcup()
        self.addCleanup(self.api.close)
        write(os.path.join(self.tmp, "secrets", "netcup.token"), json.dumps({"refresh_token": "refresh-1"}))
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "x": {"role": "bare", "target": "debian", "disk": "/dev/sda", "vps": {"server": 7}}}})

    def changes(self):
        """What netcup was asked to change (its own "could a snapshot be taken?" asks nothing of the server)."""
        return [c for c in self.api.calls if c[0] != "GET" and not c[1].endswith("snapshots:dryrun")]

    def built(self):
        write(os.path.join(self.tmp, "output", "x", "x.iso"), "ISO" * 100)
        write(os.path.join(self.tmp, "output", "x", "x.iso.bare"), "bare\n")
        write(os.path.join(self.tmp, "output", "x", "x.iso.id"), "0123456789abcdef")
        install.made(self.f.hosts["x"], os.path.join(self.tmp, "output", "x", "x.iso"))

    def test_no_action_changes_the_server(self):
        self.built()
        self.api.snaps.append({"name": "kiwi-1", "creationTime": "2026-12-01T10:00:00Z", "online": True, "description": ""})
        for words in (["install", "x"], ["restart", "x"], ["snapshot", "x"], ["snapshots", "x", "--delete", "kiwi-1"],
                      ["revert", "x", "--name", "kiwi-1"], ["rescue", "x", "--name", "on"], ["rescue", "x", "--name", "off"]):
            with self.subTest(words):
                self.api.calls.clear()
                rc, out, err = run_cli("vps", words[0], self.f.path, *words[1:], "--dry-run", "--yes", "--api", self.api.url)
                self.assertEqual((rc, err), (0, ""))
                if words[0] == "install":       # (it says the question the real one asks, with the server, the media and the disk)
                    self.assertRegex(out, r": Install x on netcup server 7 with install media 0123456789abcdef \(debian\)\? Disk /dev/sda\. .*Nothing done")
                else:
                    self.assertIn("vps %s would be done there (%s). Nothing done" % (words[0], cli.VPS_MEANS[words[0]]), out)
                self.assertEqual(self.changes(), [])
                self.assertFalse(self.api.rescue)
        rc, out, _err = run_cli("vps", "snapshots", self.f.path, "x", "--dry-run", "--api", self.api.url)   # reads: runs
        self.assertEqual(rc, 0)
        self.assertNotIn("would be done", out)

    def test_a_dry_run_refuses_what_the_command_refuses(self):
        """It says "would be done" only where the command would get to doing it (the review of #987)."""
        def both(*words):
            self.api.calls.clear()
            real = run_cli("vps", words[0], self.f.path, *words[1:], "--yes", "--api", self.api.url)
            dry = run_cli("vps", words[0], self.f.path, *words[1:], "--dry-run", "--api", self.api.url)
            self.assertEqual(self.changes(), [], words)                 # (both refused: nothing changed at netcup)
            return real, dry
        with mock.patch.dict(os.environ, {"KIWI_NEVER": "7"}):          # a server nothing may change
            for words in (["restart", "x"], ["snapshot", "x"], ["snapshots", "x", "--delete", "kiwi-1"],
                          ["rescue", "x", "--name", "on"], ["install", "x"]):
                with self.subTest(words):
                    real, dry = both(*words)
                    self.assertEqual((real[0], dry[0]), (1, 1))
                    self.assertIn("KIWI_NEVER", real[2])
                    self.assertEqual(dry[2], real[2])                   # the same refusal, word for word
                    self.assertNotIn("would be done", dry[1])
        for words, why in ((["install", "7"], "needs a machine of the network"),        # a server that is no machine
                           (["install", "x"], "no ISO for x yet"),                      # nothing built for it
                           (["revert", "x"], "which server snapshot?"),
                           (["revert", "x", "--name", "nope"], "has no server snapshot nope"),
                           (["rescue", "x"], "--name on|off")):
            with self.subTest(words):
                real, dry = both(*words)
                self.assertEqual((real[0], dry[0]), (1, 1))
                self.assertIn(why, real[2])
                self.assertEqual(dry[2], real[2])
                self.assertNotIn("would be done", dry[1])
        self.api.snap_problems = ["it has a disk netcup cannot snapshot"]               # netcup says it cannot
        real, dry = both("snapshot", "x")
        self.assertEqual((real[0], dry[0]), (1, 1))
        self.assertEqual(dry[2], real[2])


if __name__ == "__main__":
    unittest.main()
