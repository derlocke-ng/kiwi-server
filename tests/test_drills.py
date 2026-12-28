"""Drills we can check without a test machine."""
import os
import re
import shutil
import subprocess
import unittest

DRILLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "drills")


class TestDrills(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "bash needed")
    def test_a_failed_ssh_does_not_mean_the_lab_is_gone(self):
        r = subprocess.run(["bash", os.path.join(DRILLS, "test-delete-network-lab-ssh.sh")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("FAIL the VM host does not answer", r.stdout)
        self.assertNotIn("PASS the lab is gone", r.stdout)

    def test_the_lab_commands_are_listed_once(self):
        with open(os.path.join(DRILLS, "README.md")) as f:
            commands = re.findall(r"^\| `(?:bash )?([\w-]+\.(?:sh|py))\b", f.read(), re.M)
        for name in ("control-job.py", "image-timer-systemd.sh", "netboot-vm.sh", "dhcp-pair.sh", "disk-unlock-lab.sh"):
            with self.subTest(name):
                self.assertTrue(os.path.isfile(os.path.join(DRILLS, name)))
                self.assertEqual(commands.count(name), 1)


if __name__ == "__main__":
    unittest.main()
