"""careful.held_from_restart: what holds Update network's reboot of a machine back (a review of the updates, 27 Dec 2026)."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from kiwiserver import careful, targets  # noqa: E402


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
