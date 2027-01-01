"""Which disk a desktop's agent binds and unbinds (clientagent.SCRIPT, luks): the LUKS disk the system starts from, and
once bound the one with its UUID. It took the first one lsblk lists, which may be a stick or a second encrypted disk,
and unbound its slot there (the outside review of 20 Dec 2026, L1). Run for real against stand-ins."""
import os
import re
import subprocess
import tempfile
import unittest

from kiwiserver import clientagent


class TestClientDisk(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        os.makedirs(os.path.join(self.t, "bin"))
        os.makedirs(os.path.join(self.t, "st"))
        os.makedirs(os.path.join(self.t, "by-uuid"))
        fn = re.search(r"^luks\(\) \{.*?^\}$", clientagent.SCRIPT, re.S | re.M).group(0)
        self.fn = fn.replace("/dev/disk/by-uuid/", self.t + "/by-uuid/")
        # a stick first, then the system's disk: lsblk lists the stick's LUKS first
        stubs = {"findmnt": 'case $3 in /sysroot) echo "/dev/mapper/luks-sys" ;; /) echo composefs ;; esac\n',
                 "lsblk": 'case " $* " in *" -s"*" /dev/mapper/luks-sys "*) printf "/dev/mapper/luks-sys btrfs\\n/dev/nvme0n1p3 crypto_LUKS\\n" ;;'
                          ' *) printf "/dev/sda1 crypto_LUKS\\n/dev/nvme0n1p3 crypto_LUKS\\n" ;; esac\n'}
        for n, body in stubs.items():
            p = os.path.join(self.t, "bin", n)
            with open(p, "w") as f:
                f.write("#!/bin/bash\n" + body)
            os.chmod(p, 0o755)

    def luks(self):
        r = subprocess.run(["bash", "-c", 'st=%s/st\n%s\nluks' % (self.t, self.fn)], capture_output=True, text=True,
                           env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]))
        return r.stdout.strip()

    def test_the_system_disk_not_the_first_one_listed(self):
        self.assertEqual(self.luks(), "/dev/nvme0n1p3")

    def test_once_bound_the_disk_with_its_uuid(self):
        with open(os.path.join(self.t, "st", "unlock.uuid"), "w") as f:
            f.write("1234-abcd")
        self.assertEqual(self.luks(), "")                       # that disk is not here (taken out): nothing is unbound
        disk = os.path.join(self.t, "sdb2")
        open(disk, "w").close()
        os.symlink(disk, os.path.join(self.t, "by-uuid", "1234-abcd"))
        self.assertEqual(self.luks(), disk)

    def test_without_a_root_device_only_a_single_luks_disk(self):
        with open(os.path.join(self.t, "bin", "findmnt"), "w") as f:
            f.write("#!/bin/bash\necho overlay\n")
        self.assertEqual(self.luks(), "")                       # two: none is guessed
        with open(os.path.join(self.t, "bin", "lsblk"), "w") as f:
            f.write('#!/bin/bash\nprintf "/dev/vda3 crypto_LUKS\\n"\n')
        self.assertEqual(self.luks(), "/dev/vda3")

    def test_the_bind_keeps_the_uuid_and_a_profile_without_unlock_forgets_it(self):
        self.assertIn('cryptsetup luksUUID "$dev" > "$st/unlock.uuid"', clientagent.SCRIPT)
        self.assertIn('"$st/unlock.sum" "$st/unlock.uuid" "$st/unlock.hold" "$st/unlock.before" "$st/unlock.unproved"; away_boot off; return 0', clientagent.SCRIPT)


if __name__ == "__main__":
    unittest.main()
