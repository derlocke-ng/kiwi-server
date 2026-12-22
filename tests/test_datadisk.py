"""Use for data… (datadisk.py, docs/design/disks.md): everything that formats a disk names it by the name of it that
stays, says what is on it, and refuses a disk with data unless the person typed its name. And the machine erases only
what the person was shown: the role's mount script is run here against stand-ins of the disk tools."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import config, datadisk, facts, roles as rolesmod  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

# a machine's lsblk report: the system disk, an empty disk, one with two partitions, one with one filesystem, a USB
# stick, a data disk that is mounted, and a virtual disk without a serial number
LSBLK = {"blockdevices": [
    {"name": "nvme0n1", "path": "/dev/nvme0n1", "size": 250059350016, "type": "disk", "tran": "nvme", "rm": False,
     "model": "Samsung SSD 980 250GB", "id-link": "nvme-Samsung_SSD_980_250GB_S64DNX0R", "ptuuid": "11111111-aaaa",
     "children": [{"name": "nvme0n1p4", "path": "/dev/nvme0n1p4", "size": 249000000000, "type": "part", "fstype": "xfs",
                   "uuid": "22222222-bbbb", "ptuuid": "11111111-aaaa", "mountpoints": ["/sysroot", "/var"]}]},
    {"name": "sda", "path": "/dev/sda", "size": 2000398934016, "type": "disk", "tran": "sata", "rm": False,
     "model": "WDC WD20EFAX", "id-link": "ata-WDC_WD20EFAX-68B2RN1_WD-WX12D80", "mountpoints": [None]},
    {"name": "sdb", "path": "/dev/sdb", "size": 1000204886016, "type": "disk", "tran": "sata", "rm": False,
     "model": "Samsung SSD 870", "id-link": "ata-Samsung_SSD_870_EVO_1TB_S5Y1NX0R", "ptuuid": "33333333-cccc",
     "children": [{"name": "sdb1", "size": 500000000000, "type": "part", "fstype": "ext4", "label": "home",
                   "uuid": "44444444-dddd", "ptuuid": "33333333-cccc", "mountpoints": [None]},
                  {"name": "sdb2", "size": 500000000000, "type": "part", "fstype": "ntfs", "label": "Windows",
                   "uuid": "55555555EEEE", "ptuuid": "33333333-cccc", "mountpoints": [None]}]},
    {"name": "sdc", "path": "/dev/sdc", "size": 4000787030016, "type": "disk", "tran": "sata", "rm": False,
     "model": "ST4000VN008", "id-link": "ata-ST4000VN008-2DR166_ZDH1ABCD", "fstype": "xfs", "label": "archive",
     "uuid": "66666666-ffff", "mountpoints": [None]},
    {"name": "sdd", "path": "/dev/sdd", "size": 32000000000, "type": "disk", "tran": "usb", "rm": True, "model": "Stick",
     "id-link": "usb-Stick_1", "fstype": "vfat", "uuid": "7777-8888", "mountpoints": [None]},
    {"name": "sde", "path": "/dev/sde", "size": 1000204886016, "type": "disk", "tran": "sata", "rm": False, "model": "Data",
     "id-link": "ata-Data_1", "fstype": "crypto_LUKS", "uuid": "99999999-0000",
     "children": [{"name": "kiwi-data-mnt-data", "type": "crypt", "fstype": "xfs", "uuid": "aaaaaaaa-1111",
                   "size": 1000000000000, "mountpoints": ["/var/mnt/data"]}]},
    {"name": "vdb", "path": "/dev/vdb", "size": 10737418240, "type": "disk", "tran": "virtio", "rm": False, "model": None},
    {"name": "sdf", "path": "/dev/sdf", "size": 500107862016, "type": "disk", "tran": "sata", "rm": False, "model": "Old",
     "id-link": "ata-Old_1", "children": [{"name": "sdf1", "size": 500000000000, "type": "part", "mountpoints": [None]}]},
]}
DRIVES = {d["name"]: d for d in facts.disks_of(json.dumps(LSBLK), {"/dev/vdb": "virtio-pci-0000:04:00.0"})}
SSD = "ata-Samsung_SSD_870_EVO_1TB_S5Y1NX0R"


class TestWhatTheMachineSaid(unittest.TestCase):
    def test_each_disk_with_what_is_on_it_and_its_mark(self):
        self.assertEqual({n: d["is"] for n, d in DRIVES.items()},
                         {"nvme0n1": "system", "sda": "empty", "sdb": "has-data", "sdc": "has-data", "sdd": "usb",
                          "sde": "data", "vdb": "empty", "sdf": "has-data"})
        self.assertEqual(datadisk.what_is_on(DRIVES["sda"]), "empty")
        self.assertEqual(datadisk.what_is_on(DRIVES["sdb"]), '2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB')
        self.assertEqual(datadisk.what_is_on(DRIVES["sdc"]), 'xfs "archive", 4.0 TB')
        self.assertEqual(datadisk.what_is_on(DRIVES["sdf"]), "1 partition")
        self.assertEqual(datadisk.title(DRIVES["sdb"]), "Samsung SSD 870, 1.0 TB")
        self.assertEqual(datadisk.name_of(DRIVES["sdb"]), SSD)
        self.assertEqual(DRIVES["sdb"]["mark"], datadisk.mark_of(["33333333-cccc", "44444444-dddd", "55555555EEEE"]))
        self.assertEqual((DRIVES["sda"]["mark"], DRIVES["sdf"]["mark"]), ("", ""))      # nothing on it that has a UUID
        self.assertRegex(DRIVES["sdb"]["mark"], r"^[0-9a-f]{16}$")
        self.assertNotEqual(DRIVES["sdb"]["mark"], DRIVES["sdc"]["mark"])
        old = facts.disks_of(json.dumps({"blockdevices": [dict(LSBLK["blockdevices"][2], ptuuid=None, children=[
            dict(c, uuid=None, ptuuid=None) for c in LSBLK["blockdevices"][2]["children"]])]}))[0]
        self.assertEqual((old["is"], old["mark"]), ("has-data", ""))                     # a report from before the UUIDs

    def test_the_ways_a_disk_can_become_a_data_disk(self):
        ways = {n: datadisk.ways(d, []) for n, d in DRIVES.items()}
        self.assertEqual(ways["sda"], (["use"], ""))
        self.assertEqual(ways["sdb"], (["erase"], ""))                      # two filesystems: none to keep as it is
        self.assertEqual(ways["sdc"], (["keep", "erase"], ""))
        self.assertEqual(ways["vdb"], (["use"], ""))                        # no serial: by its by-path name
        self.assertEqual(ways["nvme0n1"], ([], "it is the system disk"))
        self.assertEqual(ways["sdd"], ([], "a USB drive is no disk for data"))
        self.assertEqual(ways["sde"], ([], "it is a data disk already"))
        self.assertIn("did not report what is on it in full", ways["sdf"][1])
        self.assertIn("no name that stays", datadisk.ways(dict(DRIVES["sda"], id=""), [])[1])
        # one the fleet file names already, by any of its names
        for named in ("/dev/disk/by-id/ata-ST4000VN008-2DR166_ZDH1ABCD", "UUID=66666666-ffff", "LABEL=archive"):
            self.assertEqual(datadisk.ways(DRIVES["sdc"], [(named, "/mnt/data", "", True)]), ([], "it is a data disk already"))


class TestTheLine(unittest.TestCase):
    def test_an_empty_disk_by_the_name_that_stays_never_by_sdx(self):
        self.assertEqual(datadisk.line(DRIVES["sda"], [], "use"),
                         "/dev/disk/by-id/ata-WDC_WD20EFAX-68B2RN1_WD-WX12D80 /mnt/data xfs")
        self.assertEqual(datadisk.line(DRIVES["vdb"], [], "use", fmt="ext4"),
                         "/dev/disk/by-path/virtio-pci-0000:04:00.0 /mnt/data ext4")
        for d, how, typed in ((DRIVES["sda"], "use", ""), (DRIVES["sdb"], "erase", SSD), (DRIVES["vdb"], "use", "")):
            got = datadisk.line(d, [], how, typed)
            self.assertRegex(got.split()[0], r"^/dev/disk/by-(id|path)/")
            self.assertNotIn(d["path"], got)
            self.assertNotIn("/dev/sd", got)
            config.mounts_of({"mounts": [got]})                             # a line the fleet file takes
        with self.assertRaisesRegex(KiwiError, "no name that stays"):
            datadisk.line(dict(DRIVES["sda"], id=""), [], "use")
        with self.assertRaisesRegex(KiwiError, "no name that stays"):
            datadisk.line(dict(DRIVES["sda"], id="/dev/sda"), [], "use")

    def test_a_second_data_disk_goes_to_data2(self):
        first = datadisk.line(DRIVES["sda"], [], "use")
        mounts = config.mounts_of({"mounts": [first]})
        self.assertEqual(datadisk.place(mounts), "/mnt/data2")
        second = datadisk.line(DRIVES["sdc"], mounts, "keep")
        self.assertEqual(second, "UUID=66666666-ffff /mnt/data2")
        self.assertEqual(datadisk.place(config.mounts_of({"mounts": [first, second]})), "/mnt/data3")
        self.assertEqual(datadisk.place([("LABEL=x", "/mnt/data2", "", True)]), "/mnt/data")
        with self.assertRaisesRegex(KiwiError, "a data disk already"):
            datadisk.line(DRIVES["sda"], mounts, "use")

    def test_a_disk_with_data_is_never_used_as_an_empty_one(self):
        for d in (DRIVES["sdb"], DRIVES["sdc"]):
            with self.assertRaises(KiwiError) as e:
                datadisk.line(d, [], "use")
            self.assertIn("is not empty", str(e.exception))
            self.assertIn(datadisk.what_is_on(d), str(e.exception))         # it says what is on it
        for d in (DRIVES["nvme0n1"], DRIVES["sdd"], DRIVES["sde"], DRIVES["sdf"]):
            for how in datadisk.WAYS:
                with self.assertRaisesRegex(KiwiError, "cannot become a data disk"):
                    datadisk.line(d, [], how, datadisk.name_of(d))

    def test_erasing_needs_the_disks_name_typed(self):
        d = DRIVES["sdb"]
        for typed in ("", "yes", "sdb", "/dev/sdb", "Samsung SSD 870", SSD.lower(), SSD + " ", "/dev/disk/by-id/" + SSD,
                      datadisk.name_of(DRIVES["sdc"])):
            with self.subTest(typed), self.assertRaises(KiwiError) as e:
                datadisk.line(d, [], "erase", typed)
            self.assertIn("Erasing it needs its name typed: " + SSD, str(e.exception))
            self.assertIn('2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB', str(e.exception))
        got = datadisk.line(d, [], "erase", SSD)
        self.assertEqual(got, "/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, d["mark"]))
        self.assertEqual(config.mount_erases({"mounts": [got]}), {"/mnt/data": d["mark"]})
        self.assertEqual(config.mounts_of({"mounts": [got]}), [("/dev/disk/by-id/" + SSD, "/mnt/data", "xfs", True)])
        with self.assertRaisesRegex(KiwiError, "cannot be used this way"):      # two filesystems: nothing to keep
            datadisk.line(d, [], "keep")
        self.assertEqual(datadisk.line(DRIVES["sdc"], [], "keep"), "UUID=66666666-ffff /mnt/data")     # kept: no erase word

    def test_what_is_said_before_names_what_is_lost(self):
        said = datadisk.said(DRIVES["sdb"], [], "erase")
        self.assertIn('is erased: 2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB.', said)
        self.assertIn("encrypted (LUKS, as the system disk)", said)
        self.assertIn("Nothing on it is erased", datadisk.said(DRIVES["sdc"], [], "keep"))
        self.assertIn("is empty", datadisk.said(DRIVES["sda"], [], "use"))

    def test_the_erase_word_only_where_it_can_be_meant(self):
        mark = "0123456789abcdef"
        for bad in ("LABEL=data /mnt/data xfs erase=%s" % mark, "/dev/sdb /mnt/data xfs erase=%s" % mark,
                    "/dev/disk/by-id/x /mnt/data erase=%s" % mark, "/dev/disk/by-id/x /mnt/data xfs erase=yes",
                    "/dev/disk/by-id/x /mnt/data xfs erase", "/dev/disk/by-id/x /mnt/data xfs erase=%s erase=%s" % (mark, mark)):
            with self.subTest(bad), self.assertRaises(KiwiError):
                config.mount_erases({"mounts": [bad]})
                config.mounts_of({"mounts": [bad]})
        self.assertEqual(config.mount_erases({"mounts": ["LABEL=data /mnt/data", "/dev/disk/by-id/x /mnt/b xfs plain erase=%s" % mark]}),
                         {"/mnt/b": mark})
        self.assertEqual(rolesmod.mount_rows([("/dev/disk/by-id/x", "/mnt/b", "xfs", True), ("LABEL=d", "/mnt/d", "", True)],
                                             {"/mnt/b": "S0VZ"}, {"/mnt/b": mark, "/mnt/d": mark}),
                         ["/dev/disk/by-id/x /mnt/b xfs 1 S0VZ %s" % mark, "LABEL=d /mnt/d - 1 - -"])    # none without a format


@unittest.skipUnless(all(shutil.which(t) for t in ("bash", "awk", "sha256sum", "tac", "base64")), "bash, awk or coreutils missing")
class TestOnTheMachine(unittest.TestCase):
    """roles.mount_lines run for real, with lsblk, blkid, wipefs, cryptsetup, mkfs and mount stood in for: what they are
    asked to do is the test."""
    DEV = "/dev/disk/by-id/" + SSD
    UUIDS = "44444444-dddd 33333333-cccc\n55555555EEEE 33333333-cccc\n 33333333-cccc\n"     # as lsblk -rno UUID,PTUUID

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="kiwi-datadisk-test-")
        self.addCleanup(shutil.rmtree, self.t, True)
        for d in ("etc", "bin", "mnt"):
            os.makedirs(os.path.join(self.t, d))
        self.state("uuids", self.UUIDS)
        self.state("held", "disk \npart \npart \n")
        self.state("fstype", "")                # the whole disk has no filesystem of its own: a partition table
        self.state("signatures", "gpt\n")
        stubs = {
            "lsblk": 'case " $* " in *" UUID,PTUUID "*) cat %(t)s/uuids ;; *" TYPE,MOUNTPOINTS "*) cat %(t)s/held; exit $(cat %(t)s/lsblk-rc 2>/dev/null || echo 0) ;;'
                     ' *" NAME "*) printf "%%s\\n" /dev/fake /dev/fake1 /dev/fake2 ;; esac\n',
            "blkid": 'case " $* " in *mapper*) [ -e %(t)s/made ] && echo xfs ;; *" -s TYPE "*) cat %(t)s/fstype ;; *) echo new-uuid ;; esac\n',
            "wipefs": 'echo "wipefs $*" >> %(t)s/said\ncase " $* " in *" -a "*) : > %(t)s/signatures; : > %(t)s/fstype; : > %(t)s/uuids ;; *) cat %(t)s/signatures ;; esac\n',
            "cryptsetup": 'echo "cryptsetup $1" >> %(t)s/said\n[ "$1" = luksFormat ] && echo crypto_LUKS > %(t)s/fstype\nexit 0\n',
            "mkfs.xfs": 'echo "mkfs.xfs $*" >> %(t)s/said\n: > %(t)s/made\n', "mount": 'echo "mount $*" >> %(t)s/said\n',
            "findmnt": "exit 1\n", "findfs": "exit 1\n", "systemctl": "exit 0\n", "udevadm": "exit 0\n",
        }
        for n, body in stubs.items():
            with open(os.path.join(self.t, "bin", n), "w") as f:
                f.write("#!/bin/bash\n" + body % {"t": self.t})
            os.chmod(os.path.join(self.t, "bin", n), 0o755)
        self.at = os.path.join(self.t, "mnt", "data")

    def state(self, name, text):
        with open(os.path.join(self.t, name), "w") as f:
            f.write(text)

    def said(self):
        try:
            with open(os.path.join(self.t, "said")) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def run_mounts(self, dev=None, erase=None, fmt="xfs"):
        rows = [(dev or self.DEV, self.at, fmt, True)]
        lines = rolesmod.mount_lines(rows, {self.at: "S0VZ"}, {self.at: erase} if erase else None)
        # (the disk's by-id name is no device here: -b is true for the test's own stand-in)
        script = ("ks_die() { echo \"died: $*\"; exit 1; }\nks_say() { echo \"say: $*\"; }\n"
                  + "\n".join(lines).replace("-b $dev ]]", "-n $dev ]]") + "\nks_mounts\n")
        env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"], KS_ETC=os.path.join(self.t, "etc"))
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    def mark(self):
        return datadisk.mark_of(self.UUIDS.split())

    def test_the_machine_works_out_the_mark_the_report_gave(self):
        script = rolesmod.DISK_MARK + "\nks_disk_mark /dev/fake\n"
        env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"])
        got = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True).stdout.strip()
        self.assertEqual(got, self.mark())
        self.assertEqual(got, DRIVES["sdb"]["mark"])                            # the same disk, as its report read
        self.state("uuids", "\n \n")
        self.assertEqual(subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True).stdout.strip(), "")

    def test_a_disk_with_data_and_no_confirmed_erase_is_never_formatted(self):
        r = self.run_mounts()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not empty and has no filesystem kiwi-server knows: look at it first", r.stdout)
        self.assertEqual([s for s in self.said() if not s.startswith("wipefs -n")], [])     # nothing erased, nothing made

    def test_the_confirmed_disk_is_erased_once_then_encrypted(self):
        r = self.run_mounts(erase=self.mark())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        said = self.said()
        self.assertEqual(said[:3], ["wipefs -a /dev/fake2", "wipefs -a /dev/fake1", "wipefs -a /dev/fake"])   # what is on it first
        self.assertIn("cryptsetup luksFormat", said)
        self.assertLess(said.index("wipefs -a /dev/fake"), said.index("cryptsetup luksFormat"))
        self.assertIn("say: erasing the disk %s, as confirmed by its name" % self.DEV, r.stdout)
        self.assertTrue(any(s.startswith("mkfs.xfs") for s in said))
        # the next apply: it is the data disk now, its mark another, and the word in the line erases nothing
        open(os.path.join(self.t, "said"), "w").close()
        self.state("uuids", "new-uuid \n")
        r = self.run_mounts(erase=self.mark())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([s for s in self.said() if s.startswith(("wipefs -a", "cryptsetup luksFormat", "mkfs"))], [])

    def test_another_disk_under_the_name_is_not_erased(self):
        self.state("uuids", "0000-other \n")                                    # not what the person was shown
        r = self.run_mounts(erase=self.mark())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("look at it first", r.stdout)
        self.assertEqual([s for s in self.said() if s.startswith("wipefs -a")], [])
        self.state("fstype", "ext4\n")                                          # a filesystem: mounted as it is, kept
        r = self.run_mounts(erase=self.mark())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([s for s in self.said() if s.startswith(("wipefs -a", "cryptsetup luksFormat", "mkfs"))], [])

    def test_a_disk_in_use_is_not_erased(self):
        for held in ("disk \npart /var/mnt/old\n", "disk \npart \nlvm \n", "disk \ncrypt \n", "disk \nraid1 \n"):
            with self.subTest(held):
                self.state("held", held)
                r = self.run_mounts(erase=self.mark())
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("is in use", r.stdout)
                self.assertIn("nothing erased", r.stdout)
                self.assertEqual([s for s in self.said() if s.startswith("wipefs -a")], [])
        self.state("held", "")
        self.state("lsblk-rc", "32")                                            # it could not be looked at: not erased
        r = self.run_mounts(erase=self.mark())
        self.assertIn("could not be looked at: nothing erased", r.stdout)
        self.assertEqual([s for s in self.said() if s.startswith("wipefs -a")], [])

    def test_a_disk_not_named_by_its_stable_name_is_not_erased(self):
        r = self.run_mounts(dev="/dev/sdb", erase=self.mark())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not named by its by-id name: nothing erased", r.stdout)
        self.assertEqual([s for s in self.said() if s.startswith("wipefs -a")], [])


if __name__ == "__main__":
    unittest.main()
