"""Drills we can check without a test machine."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

DRILLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "drills")


class TestDrills(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "bash needed")
    def test_a_failed_ssh_does_not_mean_the_lab_is_gone(self):
        r = subprocess.run(["bash", os.path.join(DRILLS, "test-delete-network-lab-ssh.sh")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("FAIL the VM host does not answer", r.stdout)
        self.assertNotIn("PASS the lab is gone", r.stdout)

    @unittest.skipUnless(shutil.which("bash"), "bash needed")
    def test_on_demand_uses_the_password_and_checks_the_data_afterwards(self):
        # Exercise the step and its setup and cleanup with stand-ins for the VMs.
        script = r"""
source <(sed '/^# ---- what to do/,$d' "$0")
kiwi() { echo "kiwi $*"; }
always() { return 1; }
unlocked() { :; }
cut() { echo cut; }
waits() { echo waits; }
asked() { [ "$1" = 404 ]; }
tang_asks() { echo "t1 $P-m,"; }
opens() { echo "5 s"; }
now_open() { return 1; }
host() { echo "test image"; }
kpy() {
    python3 -c 'import sys; compile(sys.argv[1], "lab", "exec")' "$1" || return 1
    if [[ $1 == *"unlock.data_disks("* ]]; then echo bound; else echo "$1"; fi
}
on() {
    sh -n -c "$2" || return 1
    case "$2" in
        *luksFormat*)
            [[ "$2" == *"--key-file=- volume.img"* && "$2" == *"test ! -e /dev/mapper/kiwi-data-mnt-data"* ]] || return 1
            echo 00000000-0000-0000-0000-000000000001 ;;
        *"cat > /dev/mapper"*) cat >/dev/null ;;
        *"findmnt -rn"*) echo "$2"; return "$missing" ;;
        *) echo "$2" ;;
    esac
}
step_on_demand
exit "$fails"
"""
        with tempfile.TemporaryDirectory() as tmp:
            for missing in (0, 1):
                r = subprocess.run(["bash", "-c", script, os.path.join(DRILLS, "disk-unlock-lab.sh")],
                                   env=dict(os.environ, KIWI_LAB_DIR=tmp, missing=str(missing)), text=True, capture_output=True, timeout=15)
                self.assertEqual(r.returncode, missing, r.stdout + r.stderr)
                cursor = 0
                for word in ("_opener_lines()", "cut", "--manual", "/mnt/data locked tang", "data_tick()", "/mnt/data/proof", "losetup -d"):
                    cursor = r.stdout.index(word, cursor) + len(word)

    def test_the_lab_commands_are_listed_once(self):
        with open(os.path.join(DRILLS, "README.md")) as f:
            commands = re.findall(r"^\| `(?:bash )?([\w-]+\.(?:sh|py))\b", f.read(), re.M)
        for name in ("control-job.py", "image-timer-systemd.sh", "netboot-vm.sh", "dhcp-pair.sh", "disk-unlock-lab.sh"):
            with self.subTest(name):
                self.assertTrue(os.path.isfile(os.path.join(DRILLS, name)))
                self.assertEqual(commands.count(name), 1)


if __name__ == "__main__":
    unittest.main()
