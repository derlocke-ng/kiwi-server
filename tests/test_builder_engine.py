"""The container runtime a board's image is built with (armbian_build.RUNTIME): the one that runs, the machine's own first."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver.targets.armbian import build as armbian_build      # noqa: E402


class TestTheRuntimeThatRuns(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-builder-engine-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)

    def have(self, name, runs):
        p = os.path.join(self.bin, name)
        with open(p, "w") as f:
            f.write("#!/bin/sh\n[ \"$1\" = info ] && exit %d\necho \"%s $*\"\n" % (0 if runs else 1, name))
        os.chmod(p, 0o755)

    def pick(self, stack=None):
        env = dict(os.environ, PATH=self.bin + os.pathsep + "/usr/bin:/bin", KIWI_STACK_ENV=os.path.join(self.tmp, "stack.env"))
        if stack is not None:
            with open(env["KIWI_STACK_ENV"], "w") as f:
                f.write("STACK_DIR=/var/lib/x\nSTACK_RUNTIME=%s\n" % stack)
        r = subprocess.run(["sh", "-c", armbian_build.RUNTIME + "docker exec"], env=env, capture_output=True, text=True)
        return r.returncode, r.stdout.strip(), r.stderr.strip()

    def test_both_programs_there_and_only_podman_runs(self):
        """26 Dec 2026, the first real board (yuzu, uCore): docker was taken because it is installed, and its daemon does not run."""
        self.have("docker", False)
        self.have("podman", True)
        self.assertEqual(self.pick()[:2], (0, "podman exec"))

    def test_the_machines_own_runtime_first(self):
        self.have("docker", True)
        self.have("podman", True)
        self.assertEqual(self.pick("podman")[:2], (0, "podman exec"))
        self.assertEqual(self.pick("docker")[:2], (0, "docker exec"))
        self.assertEqual(self.pick()[:2], (0, "docker exec"))                  # (not a machine of the fleet: Docker first)

    def test_the_one_named_does_not_answer(self):
        self.have("docker", True)
        self.have("podman", False)
        self.assertEqual(self.pick("podman")[:2], (0, "docker exec"))

    def test_none_runs_is_said(self):
        self.have("docker", False)
        self.have("podman", False)          # (both: a test machine's own podman would answer, as GitHub's runner's did)
        rc, out, err = self.pick()
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("no docker or podman that runs on", err)


if __name__ == "__main__":
    unittest.main()
