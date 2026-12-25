"""A job that backs up or restores waits for the backup, the restore or the restore test that runs on the machine, and
says so (kiwi2, 18 Dec 2026: a move failed three times in a row at another one's lock)."""
import contextlib
import io
import os
import subprocess
import time
import unittest
from unittest import mock

import yaml

import test_kiwiserver as tk
import test_moved_data as md
from kiwiserver import cli, partstandby, remote, util
from kiwiserver.util import KiwiError
from test_kiwiserver import Base, have, write


@unittest.skipUnless(have("flock"), "flock not installed")
class TestTheLook(Base):
    """cli.BACKUP_RUNS, as a machine runs it."""
    def setUp(self):
        super().setUp()
        self.dir = os.path.join(self.tmp, "stack", "kiwi", "backup")
        self.env = os.path.join(self.tmp, "stack.env")
        write(self.env, "STACK_DIR=%s\n" % os.path.join(self.tmp, "stack"))
        self.bin = os.path.join(self.tmp, "bin")
        write(os.path.join(self.bin, "systemctl"), "#!/bin/sh\n[ -e %s/timer ]\n" % self.tmp)
        os.chmod(os.path.join(self.bin, "systemctl"), 0o755)

    def look(self, how="-n"):
        script = (cli.BACKUP_RUNS % how).replace("/etc/kiwi-server/stack.env", self.env)
        return subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=True,
                              env=dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"])).stdout.strip()

    def hold(self, seconds):
        lock = os.path.join(self.dir, "lock")
        p = subprocess.Popen(["flock", lock, "sh", "-c", "echo held; exec sleep %s" % seconds], stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.terminate)
        self.assertEqual(p.stdout.readline().strip(), "held")

    def test_no_stack_no_backup_app_and_nothing_running(self):
        self.assertEqual(self.look(), "")                       # (no backup app: no lock)
        os.remove(self.env)
        self.assertEqual(self.look(), "")                       # a machine without a stack
        self.setUp()
        write(os.path.join(self.dir, "lock"), "")
        self.assertEqual(self.look(), "")

    def test_one_that_runs_is_seen_and_waited_for(self):
        write(os.path.join(self.dir, "lock"), "")
        self.hold(1)
        self.assertEqual(self.look(), "runs")
        began = time.monotonic()
        self.assertEqual(self.look("-w 20"), "")
        self.assertLess(time.monotonic() - began, 15)

    def test_one_that_does_not_end_and_a_test_that_gives_way(self):
        write(os.path.join(self.dir, "lock"), "")
        self.hold(30)
        self.assertEqual(self.look("-w 1"), "runs")
        write(os.path.join(self.dir, "test-running"), "")
        self.assertEqual(self.look(), "runs")                   # a restore test somebody started
        write(os.path.join(self.tmp, "timer"), "")
        self.assertEqual(self.look(), "")                       # the timer's: a backup or a restore stops it


class TestJobsWait(Base):
    network = tk.TestRecovery.network
    moved_fleet = md.TestMoveLeavesARecord.moved_fleet

    def setUp(self):
        super().setUp()
        self.restore, self.applied = lambda *a, **k: "", 0
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)

    def job(self, *argv, busy=(), rounds=1):
        """What the command did and said; `busy`: the machines where a backup runs, for `rounds` looks each."""
        did, left = [], dict.fromkeys(["core@" + b for b in busy], rounds)

        def run(tgt, script, data=None, **kw):
            if "echo runs" in script:
                did.append((tgt[5:], "wait" if "flock -w" in script else "look"))
                if left.get(tgt):
                    left[tgt] -= 1
                    return b"runs\n"
            elif ".taken.new" in script:         # (the warm standby takes it)
                return b"kiwi-taken 1700\n"
            elif "echo kiwi-fetches" in script:     # (...and can still fetch from the machine that runs it)
                return b"kiwi-fetches\n"
            elif "stop" in script:
                did.append((tgt[5:], "stop"))
            return b""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {md.partmove.JOB_ENV: "1"}), \
                mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", run), \
                mock.patch.object(remote, "run_stream", lambda tgt, script, **k: did.append((tgt[5:], script)) or 0), \
                mock.patch.object(cli, "restore_from", self.restore), mock.patch.object(cli, "wait_self_apply", lambda *a: True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = cli.build_parser().parse_args(list(argv))
            with mock.patch.object(cli, "main", lambda argv: self.applied):
                try:
                    args.fn(args)
                except KiwiError as e:
                    did.append(str(e))
        return did, out.getvalue()

    def test_a_move_waits_on_both_machines_before_it_stops_the_app(self):
        f = self.moved_fleet()
        did, said = self.job("move", f.path, "vault", "papaya", "quince", "--yes", busy=["quince"])
        first = did.index(("papaya", "stop"))
        self.assertEqual(did[:first], [("papaya", "look"), ("quince", "look"), ("quince", "wait")])
        self.assertIn(("papaya", "kiwi-stack backup"), did[first:])
        self.assertIn(":: quince: a backup or a restore is running there: waiting for it, up to 15 minutes\n", said)
        self.assertNotIn("papaya: a backup or a restore is running", said)

    def pins_after(self, *argv, ready=False):
        """What the pins hold for the app on both machines after the whole command, as if it had a generated password."""
        f, plan = self.moved_fleet(), md.partmove.plan
        if ready:                           # a warm standby on quince
            data = yaml.safe_load(util.read_text(f.path))
            data["hosts"]["papaya"]["keep_ready"] = {"vault": "quince"}
            write(f.path, yaml.safe_dump(data, sort_keys=False))
            f = md.config.Fleet.load(f.path)
        with mock.patch.object(md.partmove, "plan", lambda *a, **k: dict(plan(*a, **k), pins=["db_password"])):
            old = f.derive_secret("papaya.kiwi", "vault", "db_password")
            did, _said = self.job(argv[0], f.path, *argv[1:])
        now = md.config.Fleet.load(f.path)
        return did, {k: v == old for k, v in now.pins().items() if "/vault/" in k}

    def test_a_move_takes_the_apps_passwords_along(self):
        did, pins = self.pins_after("move", "vault", "papaya", "quince", "--yes")
        self.assertIn(("papaya", "kiwi-stack backup"), did)
        self.assertEqual(pins, {"quince.kiwi/vault/db_password": True, ".moved/papaya.kiwi/vault/db_password": True})

    def test_a_switchover_does_too_also_when_its_apply_fails(self):
        both = {"quince.kiwi/vault/db_password": True, ".moved/papaya.kiwi/vault/db_password": True}
        for self.applied in (1, 0):
            write(os.path.join(self.tmp, "secrets", "pins.json"), "{}")
            with mock.patch.object(partstandby, "ages", lambda _t: {"vault": 10}):
                did, pins = self.pins_after("switchover", "vault", "--yes", ready=True)
            self.assertEqual((pins, any("could not be applied" in str(x) for x in did)), (both, bool(self.applied)), did)

    def test_one_that_is_undone_leaves_them(self):
        def broken(*_a, **_k):
            raise KiwiError("no backup there")
        self.restore = broken
        _did, pins = self.pins_after("move", "vault", "papaya", "quince", "--yes")
        self.assertEqual(pins, {".moved/quince.kiwi/vault/db_password": True})

    def test_one_that_does_not_end_stops_the_move_before_anything_changed(self):
        f = self.moved_fleet()
        before = util.read_text(f.path)
        did, _said = self.job("move", f.path, "vault", "papaya", "quince", "--yes", busy=["papaya"], rounds=2)
        self.assertEqual(did, [("papaya", "look"), ("papaya", "wait"),
                               "papaya: a backup or a restore still runs there after 15 minutes: try again when it is done"])
        self.assertEqual(util.read_text(f.path), before)

    def test_a_backup_and_a_restore_by_hand_wait_too(self):
        f = self.moved_fleet()
        did, said = self.job("backups", f.path, "papaya", "--now", busy=["papaya"])
        self.assertEqual(did, [("papaya", "look"), ("papaya", "wait"), ("papaya", "kiwi-stack backup")])
        self.assertIn("waiting for it", said)
        did, _said = self.job("backups", f.path, "papaya", "vault", "--restore", busy=["papaya"])
        self.assertEqual(did, [("papaya", "look"), ("papaya", "wait"), ("papaya", "kiwi-stack restore vault")])

    def test_the_restore_of_a_move_waits(self):
        f = self.moved_fleet()
        ran = []

        def run(tgt, script, data=None, **kw):
            ran.append(script)
            return b"" if "echo runs" in script else b"ok\nkiwi-rc=0\n"
        with mock.patch.object(remote, "run", run):
            cli.restore_from(f, self.roles, cli.modset(f), f.hosts["quince"], f.hosts["papaya"], ["vault"], tgt="core@quince",
                             out_dir=os.path.join(self.tmp, "out"))
        self.assertEqual([("echo runs" in s, "kiwi-stack restore --from papaya.kiwi" in s) for s in ran], [(True, False), (False, True)])


if __name__ == "__main__":
    unittest.main()
