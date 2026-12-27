"""What an update says and keeps when a part of it does not work: a bundle that was not made, an update that waits, a reboot
held back, a save beside a push (a review of the updates, 27 Dec 2026)."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from kiwiserver import careful, control, facts, jobsummary, targets  # noqa: E402


class Update(unittest.TestCase):
    def setUp(self):
        self.d = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def node(self):
        c = control.Control(str(self.d / "fleet.yaml"), run_dir=str(self.d / "run"))
        c.store = mock.Mock()
        c.store.runtime.return_value = str(self.d)
        c.store.is_open.return_value = True
        return c

    def test_partial_render_is_retried(self):
        from kiwiserver import pieces
        c = self.node()
        c._rev = lambda: "rev"
        c._env = lambda: {}
        c._agent_keys = lambda: {"lime": "key"}
        os.makedirs(c.reports_dir)
        Path(c.reports_dir, "lime.txt").write_text("kiwi-engine agent 10\nkiwi-engine runs a b\n")
        # the line that names the machine is not always the last one on stderr
        partial = subprocess.CompletedProcess([], 1, "other c d\n", "error: no bundle for: lime\nwarning: something after it\n")
        ok = subprocess.CompletedProcess([], 0, "lime a b\n", "")
        with mock.patch.object(subprocess, "run", side_effect=[partial, ok]) as make, \
                mock.patch.object(pieces, "read_sums", return_value={"plain": "a", "secret": "b"}):
            c.publish(wait=True)
            first = c.engine()["lime"]
            c._pieces_failed = -1e9
            c.publish(wait=True)
            self.assertEqual(make.call_count, 2)        # the network did not change: made again all the same
            self.assertEqual((first["state"], first["said"]), ("failed", "its bundle could not be made"))
            self.assertEqual(c.engine()["lime"]["state"], "current")

    def test_waiting_update_keeps_its_action(self):
        c = self.node()
        c.fleet_info = lambda: {"hosts": [{"name": "lime"}]}
        os.makedirs(c.jobs_dir, exist_ok=True)
        log = Path(c.jobs_dir, "test.log")
        log.write_text(":: lime is asleep: skipped, nothing changed there\n")
        # a person's update, and the control node's own one of the whole network (its window, a release): an apply that
        # waited becomes the update, and the network's update puts a machine that was asleep into the book
        for user in ("admin", "control"):
            c._write_waiting({"lime": {"action": "apply", "tries": 0, "since": 7}} if user == "admin" else {})
            c._note_applied(dict(id="test", action="update", hosts=["lime"], user=user, network=True))
            self.assertEqual(c.waiting()["lime"]["action"], "update", user)
            self.assertEqual(c.waiting()["lime"]["tries"], 0)
        # an ordinary apply of it does not end the update that waits (its images, its reboot)
        log.write_text(":: lime: applied\n")
        c._note_applied(dict(id="test", action="apply", hosts=["lime"], user="admin"))
        self.assertEqual(c.waiting()["lime"]["action"], "update")
        # the update itself does
        c._note_applied(dict(id="test", action="update", hosts=["lime"], user="admin"))
        self.assertNotIn("lime", c.waiting())

    def test_a_postponed_reboot_is_not_done(self):
        line = ":: lime: its OS update waits for a reboot, but its backup runs (kn-backup.service): not rebooted (its maintenance window reboots it)"
        step = jobsummary.summarize(["lime"], [line], "ok")["steps"][0]
        self.assertEqual(step["state"], "failed")       # as "not rebooted: ..." is: the machine is here, its reboot did not come
        self.assertIn("its backup runs", step["error"])
        step = jobsummary.summarize(["lime"], [":: lime: its OS update waits for a reboot: rebooting it"], "running")["steps"][0]
        self.assertEqual(step["state"], "running")

    def test_release_warning_after_two_misses(self):
        c = self.node()
        c.newest_release = mock.Mock(side_effect=["", "", "1.0.0", "", ""])
        c.newest_major = lambda: ""
        for i, silent in enumerate((False, True, False, False, True)):
            c.release_tick(now=1 + i * c.RELEASE_EVERY)
            self.assertEqual(c.release_state()["silent"], silent, i)

    def test_push_cannot_split_a_save(self):
        import fcntl
        c = self.node()
        with (self.d / ".push.lock").open("a") as push:
            def check():
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(push, fcntl.LOCK_EX | fcntl.LOCK_NB)
            c.save_fleet = check
            c.store.sync.side_effect = check
            c._save()
            self.assertEqual(c.store.sync.call_count, 1)
            fcntl.flock(push, fcntl.LOCK_EX | fcntl.LOCK_NB)        # given back

    def test_a_failed_pull_is_not_called_a_full_disk(self):
        missed = facts.parse("now=100\nupdate_missed=repo/photo\n", local_now=100)
        note = next(p for p in facts.assess(missed)[1] if p["key"] == "update-missed")
        self.assertNotIn("full", note["text"] + note["line"])
        self.assertIn("the pull failed", note["text"])


class RebootHeld(unittest.TestCase):
    """careful.held_from_restart: what holds Update network's reboot of a machine back, as its own window waits for it."""

    def ask(self, blocker):
        with tempfile.TemporaryDirectory() as d:
            bin_ = os.path.join(d, "bin")
            os.makedirs(bin_)
            stand_ins = {
                "systemctl": 'if [ "$1" = list-units ] && [ "$B" = job ]; then echo "kn-backup.service loaded active running"; fi',
                "busctl": "if [ \"$B\" = firmware ]; then echo 'a(ssssuu) 1 \"shutdown\" \"fwupd\" \"writing\" \"block\" 0 1'; fi",
                "flock": '[ "$B" != apply ]'}
            for name, body in stand_ins.items():
                with open(os.path.join(bin_, name), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(bin_, name), 0o755)
            env = dict(os.environ, PATH=bin_ + os.pathsep + os.environ["PATH"], B=blocker)

            def run(_tgt, script):
                script = script.replace(targets.APPLY_LOCK, os.path.join(d, "lock"))
                return subprocess.run(["sh", "-c", script], capture_output=True, env=env, stdin=subprocess.DEVNULL).stdout
            return careful.held_from_restart(None, "core@lime", run=run)

    def test_what_holds_it(self):
        self.assertEqual(self.ask("apply"), "an apply runs there")
        self.assertEqual(self.ask("job"), "its backup runs (kn-backup.service)")
        self.assertEqual(self.ask("firmware"), "a firmware update runs (fwupd (writing))")
        self.assertEqual(self.ask("none"), "")

    def test_a_machine_that_does_not_answer_is_not_rebooted(self):
        from kiwiserver.util import KiwiError

        def run(_tgt, _script):
            raise KiwiError("ssh: connect to host lime port 22: Connection timed out")
        self.assertEqual(careful.held_from_restart(None, "core@lime", run=run), "it could not be asked what runs there")


if __name__ == "__main__":
    unittest.main()
