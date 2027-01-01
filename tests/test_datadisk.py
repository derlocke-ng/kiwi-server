"""Use for data… (datadisk.py, docs/design/disks.md): everything that formats a disk names it by the name of it that
stays, says what is on it, and refuses a disk with data unless the person typed its name. Erasing is one act on the
machine, for exactly what the person was shown: its script is run here against stand-ins of the disk tools."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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
     "model": "Samsung SSD 870", "serial": "S5Y1NX0R", "id-link": "ata-Samsung_SSD_870_EVO_1TB_S5Y1NX0R", "ptuuid": "33333333-cccc",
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
    # a partition table and no partition (what `sfdisk` leaves, and a disk half erased)
    {"name": "sdg", "path": "/dev/sdg", "size": 500107862016, "type": "disk", "tran": "sata", "rm": False, "model": "Table",
     "serial": "TBL123", "id-link": "wwn-0x5000c500a1b2c3d4", "ptuuid": "bbbbbbbb-2222"},
]}
# /dev/disk/by-id as the machine has it: (a link's name, its device); the fixture's "id-link" is the one to be picked
BYID_LINKS = [(d["id-link"], d["path"]) for d in LSBLK["blockdevices"] if d.get("id-link")] + [
    ("ata-Samsung_SSD_870_EVO_1TB_S5Y1NX0R-part1", "/dev/sdb1"), ("wwn-0x5002538f00000000000000000000001", "/dev/sdb"),
    ("scsi-SATA_Table_TBL123_a_longer_one", "/dev/sdg")]
BYID = facts.by_id(BYID_LINKS)
for _d in LSBLK["blockdevices"]:
    _d.pop("id-link", None)                 # (lsblk is not asked for it: util-linux before 2.39 has no such column)
# what the look at each disk itself said (datadisk.LOOK_SH): so many signatures, and a sum of what it holds
SIGNS = {d["path"]: "0 -" if d["name"] in ("sda", "vdb") else "2 %016x" % n for n, d in enumerate(LSBLK["blockdevices"])}
DRIVES = {d["name"]: d for d in facts.disks_of(json.dumps(LSBLK), {"/dev/vdb": "virtio-pci-0000:04:00.0"}, SIGNS, BYID)}
SSD = "ata-Samsung_SSD_870_EVO_1TB_S5Y1NX0R"


class TestWhatTheMachineSaid(unittest.TestCase):
    def test_waiters_follow_the_stack_in_both_mount_directions(self):
        from types import SimpleNamespace
        mounts = [("LABEL=data", "/mnt/data", "", False), ("LABEL=extra", "/mnt/data/extra", "", False)]
        check = "/usr/local/bin/kiwi-stack mounted /var/mnt/data"
        services = {
            "web": {"network_mode": "service:proxy"},
            "proxy": {"depends_on": {"api": {"condition": "service_started"}}},
            "api": {"depends_on": ["db", "web"]},
            "db": {"x-kiwi-check": check, "depends_on": ["other"]},
            "other": {"x-kiwi-check": check + "2"},
            "spare": {"profiles": ["ready"], "depends_on": ["db"], "x-kiwi-check": check},
        }
        bundle = SimpleNamespace(compose={"services": services}, module_services={
            "cloud": ["web", "proxy"], "git": ["api", "db"], "unused": ["other", "spare"]})
        for at in ("/mnt/data", "/mnt/data/extra"):
            with self.subTest(at=at):
                self.assertEqual(datadisk.waiters(mounts, bundle).get(at), "cloud,git api,db,proxy,web")

    def test_only_the_mount_check_is_read_as_paths(self):
        from types import SimpleNamespace
        mounts = [("LABEL=data", "/mnt/data", "", False)]
        check = "/usr/local/bin/kiwi-stack mounted "
        body = {}
        bundle = SimpleNamespace(compose={"services": {"files": body}}, module_services={"cloud": ["files"]})
        for command, expected in ((check + "'/var/mnt/data/my files' && test -d /srv # can't start", {"/mnt/data": "cloud files"}),
                                  (check + "'/mnt/data/a && b' && test -d /srv # can't start", {"/mnt/data": "cloud files"}),
                                  (check + "'/mnt/data", {})):
            with self.subTest(command=command):
                body["x-kiwi-check"] = command
                self.assertEqual(datadisk.waiters(mounts, bundle), expected)

    def test_each_disk_with_what_is_on_it_and_its_mark(self):
        self.assertEqual({n: d["is"] for n, d in DRIVES.items()},
                         {"nvme0n1": "system", "sda": "empty", "sdb": "has-data", "sdc": "has-data", "sdd": "usb",
                          "sde": "data", "vdb": "empty", "sdf": "has-data", "sdg": "has-data"})
        self.assertEqual(datadisk.what_is_on(DRIVES["sda"]), "empty")
        self.assertEqual(datadisk.what_is_on(DRIVES["sdb"]), '2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB')
        self.assertEqual(datadisk.what_is_on(DRIVES["sdc"]), 'xfs "archive", 4.0 TB')
        self.assertEqual(datadisk.what_is_on(DRIVES["sdf"]), "1 partition")
        self.assertEqual(datadisk.name_of(DRIVES["sdb"]), SSD)
        self.assertEqual(DRIVES["sdb"]["mark"], datadisk.mark_of(["33333333-cccc", "44444444-dddd", "55555555EEEE"]))
        self.assertEqual(DRIVES["sda"]["mark"], "")
        self.assertEqual(DRIVES["sdf"]["mark"], SIGNS["/dev/sdf"].split()[1])           # nothing on it has a UUID: the sum of what it holds
        self.assertRegex(DRIVES["sdb"]["mark"], r"^[0-9a-f]{16}$")
        self.assertNotEqual(DRIVES["sdb"]["mark"], DRIVES["sdc"]["mark"])

    def test_the_name_that_stays_comes_from_the_directory_not_from_lsblk(self):
        """lsblk's ID-LINK column needs util-linux 2.39: a Debian 12 machine answered with an error and showed no disk at
        all. The report asks for no such column; the name is the shortest link of /dev/disk/by-id, no partition's."""
        self.assertNotIn("ID-LINK", facts.DRIVES_LSBLK)
        self.assertIn("/dev/disk/by-id/*", facts.PROBE)
        self.assertEqual(BYID["/dev/sdb"], SSD)                                 # the shorter of its two links
        self.assertEqual(BYID["/dev/sdg"], "wwn-0x5000c500a1b2c3d4")
        self.assertNotIn("/dev/sdb1", BYID)
        self.assertEqual(DRIVES["sdb"]["id"], "/dev/disk/by-id/" + SSD)
        self.assertEqual(facts.by_id([("b-1", "/dev/sdx"), ("a-1", "/dev/sdx"), ("a-1-part2", "/dev/sdx2")]), {"/dev/sdx": "a-1"})
        report = "blockdevs=%s\nbyid=%s /dev/sdb\nbyid=%s-and-a-longer-name-of-it /dev/sdb\nbypath=pci-1 /dev/sdb\n" % (
            json.dumps({"blockdevices": [LSBLK["blockdevices"][2]]}, separators=(",", ":")), SSD, SSD)
        self.assertEqual(facts.parse(report)["drives"][0]["id"], "/dev/disk/by-id/" + SSD)      # as the agent sends it
        self.assertEqual(facts.disks_of(json.dumps({"blockdevices": [LSBLK["blockdevices"][2]]}))[0]["id"], "")

    def test_a_person_is_shown_model_serial_and_size_beside_the_name(self):
        """The name that stays is lsblk's shortest by-id link, which may be wwn-0x… or nvme-eui.…: nobody knows a
        disk by that. So its model, its size and its serial number stand beside it (the review of #1003, 7)."""
        self.assertEqual(datadisk.title(DRIVES["sdb"]), "Samsung SSD 870, 1.0 TB, serial number S5Y1NX0R")
        self.assertEqual(datadisk.title(DRIVES["sdg"]), "Table, 500 GB, serial number TBL123")
        self.assertEqual(datadisk.name_of(DRIVES["sdg"]), "wwn-0x5000c500a1b2c3d4")
        self.assertEqual(datadisk.title(DRIVES["sda"]), "WDC WD20EFAX, 2.0 TB")         # none reported: none said
        for sentence in (datadisk.said(DRIVES["sdg"], [], "erase"), datadisk.said(DRIVES["sdb"], [], "erase")):
            self.assertIn("serial number", sentence)
        with self.assertRaises(KiwiError) as e:
            datadisk.confirm(DRIVES["sdg"], "", DRIVES["sdg"]["mark"])
        self.assertIn("Table, 500 GB, serial number TBL123", str(e.exception))

    def test_every_partition_is_counted_and_a_long_list_is_cut(self):
        """The report lists at most 32 of a disk's partitions: a disk with 100 was shown as one with 32 (seen on a VM,
        tests/drills/data-disk-vm.py). What is lost is said by the number it has."""
        blk = {"blockdevices": [{"name": "sdz", "path": "/dev/sdz", "size": 10 ** 12, "type": "disk", "ptuuid": "pt-z", "children": [
            {"name": "sdz%d" % i, "type": "part", "fstype": "swap", "size": 8 * 10 ** 6, "uuid": "u-%d" % i} for i in range(1, 101)]}]}
        d = facts.disks_of(json.dumps(blk), {}, None, {"/dev/sdz": "ata-Z"})[0]
        self.assertEqual((d["parts"], len(d["holds"]), d["is"]), (100, 32, "has-data"))
        said = datadisk.what_is_on(d)
        self.assertTrue(said.startswith("100 partitions: swap, 8 MB; "), said)
        self.assertTrue(said.endswith("; and more") and said.count("swap") == datadisk.SAID, said)
        self.assertEqual(d["mark"], datadisk.mark_of(["pt-z"] + ["u-%d" % i for i in range(1, 101)]))     # the mark is of all of them

    def test_a_partition_table_alone_is_not_empty(self):
        """One definition of empty, the role's: no filesystem and nothing for wipefs. A disk with a partition table
        and no partition was offered as empty, and every apply died at it (the review of #1003, 4)."""
        d = DRIVES["sdg"]
        self.assertEqual((d["is"], datadisk.what_is_on(d)), ("has-data", "a partition table, no partition"))
        self.assertEqual(datadisk.ways(d, []), (["erase"], ""))
        with self.assertRaisesRegex(KiwiError, "is not empty"):
            datadisk.line(d, [], "use")
        # and what only wipefs finds (asked on the machine by `disks`): not empty either
        bare, name = {"blockdevices": [{"name": "sdh", "path": "/dev/sdh", "size": 1, "type": "disk"}]}, {"/dev/sdh": "ata-H"}
        self.assertEqual(facts.disks_of(json.dumps(bare), None, None, name)[0]["is"], "empty")
        self.assertEqual(facts.disks_of(json.dumps(bare), None, {"/dev/sdh": "0 -"}, name)[0]["is"], "empty")
        found = facts.disks_of(json.dumps(bare), None, {"/dev/sdh": "2 00112233445566ff"}, name)[0]
        self.assertEqual((found["is"], found["mark"], datadisk.ways(found, [])), ("has-data", "00112233445566ff", (["erase"], "")))

    def test_a_disk_full_of_data_without_a_signature_is_not_empty(self):
        """An encrypted volume without a header (VeraCrypt, plain dm-crypt), a disk whose signatures were wiped: lsblk and
        wipefs find nothing, and the disk was offered as empty. What it holds is looked at."""
        bare, name = {"blockdevices": [{"name": "sdh", "path": "/dev/sdh", "size": 10 ** 12, "type": "disk"}]}, {"/dev/sdh": "ata-H"}
        d = facts.disks_of(json.dumps(bare), None, {"/dev/sdh": "0 00112233445566ff"}, name)[0]
        self.assertEqual((d["is"], d["mark"], datadisk.ways(d, [])), ("has-data", "00112233445566ff", (["erase"], "")))
        self.assertEqual(datadisk.what_is_on(d), "data without a filesystem known here")
        with self.assertRaisesRegex(KiwiError, "is not empty"):
            datadisk.line(d, [], "use")
        # read errors, and a disk nothing was said of while the others were read: never offered
        for signs in ({"/dev/sdh": "unreadable"}, {}, {"/dev/sdh": ""}):
            d = facts.disks_of(json.dumps(bare), None, signs, name)[0]
            self.assertEqual((d["is"], datadisk.ways(d, [])[0]), ("unreadable", []), signs)

    def test_the_ways_a_disk_can_become_a_data_disk(self):
        ways = {n: datadisk.ways(d, []) for n, d in DRIVES.items()}
        self.assertEqual(ways["sda"], (["use"], ""))
        self.assertEqual(ways["sdb"], (["erase"], ""))                      # two filesystems: none to keep as it is
        self.assertEqual(ways["sdc"], (["keep", "erase"], ""))
        self.assertEqual(ways["vdb"], (["use"], ""))                        # no serial: by its by-path name
        self.assertEqual(ways["nvme0n1"], ([], "it is the system disk"))
        self.assertEqual(ways["sdd"], ([], "a USB drive is no disk for data"))
        self.assertEqual(ways["sde"], ([], "it is a data disk already"))
        self.assertEqual(ways["sdf"], (["erase"], ""))                      # nothing on it has a UUID: by the sum of what it holds
        self.assertIn("nothing on it has a UUID", datadisk.ways(dict(DRIVES["sdf"], mark=""), [])[1])
        self.assertIn("no name that stays", datadisk.ways(dict(DRIVES["sda"], id=""), [])[1])
        for named in ("/dev/disk/by-id/ata-ST4000VN008-2DR166_ZDH1ABCD", "UUID=66666666-ffff", "LABEL=archive"):
            self.assertEqual(datadisk.ways(DRIVES["sdc"], [(named, "/mnt/data", "", True)]), ([], "it is a data disk already"))


class TestTheLine(unittest.TestCase):
    def test_an_empty_disk_by_the_name_that_stays_never_by_sdx(self):
        self.assertEqual(datadisk.line(DRIVES["sda"], [], "use"),
                         "/dev/disk/by-id/ata-WDC_WD20EFAX-68B2RN1_WD-WX12D80 /mnt/data xfs")
        self.assertEqual(datadisk.line(DRIVES["vdb"], [], "use", fmt="ext4"),
                         "/dev/disk/by-path/virtio-pci-0000:04:00.0 /mnt/data ext4")
        for d, how in ((DRIVES["sda"], "use"), (DRIVES["sdb"], "erase"), (DRIVES["vdb"], "use")):
            got = datadisk.line(d, [], how)
            self.assertRegex(got.split()[0], r"^/dev/disk/by-(id|path)/")
            self.assertNotIn(d["path"], got)
            self.assertNotIn("/dev/sd", got)
            config.mounts_of({"mounts": [got]})                             # a line the fleet file takes
        for no_name in ("", "/dev/sda"):
            with self.assertRaisesRegex(KiwiError, "no name that stays"):
                datadisk.line(dict(DRIVES["sda"], id=no_name), [], "use")

    def test_one_disk_is_one_data_disk(self):
        """Two Use for data for one disk at the same moment would both find it free: the same disk twice is no setting."""
        line = "/dev/disk/by-id/%s /mnt/data xfs" % SSD
        with self.assertRaisesRegex(KiwiError, "is there twice: one disk is one data disk"):
            config.mounts_of({"mounts": [line, line.replace("/mnt/data", "/mnt/data2")]})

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

    def test_two_names_of_one_folder_are_one_place(self):
        """On CoreOS /mnt is /var/mnt: a data disk at /var/mnt/data and a second one at /mnt/data would lie one over the
        other, and the files of the first be hidden."""
        self.assertEqual(datadisk.place([("LABEL=x", "/var/mnt/data", "", True)]), "/mnt/data2")
        with self.assertRaisesRegex(KiwiError, "two disks at one place: /var/mnt/data and /mnt/data are the same folder"):
            config.mounts_of({"mounts": ["LABEL=x /var/mnt/data", "LABEL=y /mnt/data"]})
        with self.assertRaisesRegex(KiwiError, "two disks at /mnt/data$"):
            config.mounts_of({"mounts": ["LABEL=x /mnt/data", "LABEL=y /mnt/data/"]})
        self.assertEqual([m[1] for m in config.mounts_of({"mounts": ["LABEL=x /var/lib/x", "LABEL=y /mnt/data", "LABEL=z /mnt/data/z"]})],
                         ["/var/lib/x", "/mnt/data", "/mnt/data/z"])

    def test_a_disk_with_data_is_never_used_as_an_empty_one(self):
        for d in (DRIVES["sdb"], DRIVES["sdc"]):
            with self.assertRaises(KiwiError) as e:
                datadisk.line(d, [], "use")
            self.assertIn("is not empty", str(e.exception))
            self.assertIn(datadisk.what_is_on(d), str(e.exception))         # it says what is on it
        for d in (DRIVES["nvme0n1"], DRIVES["sdd"], DRIVES["sde"], dict(DRIVES["sdf"], mark="")):
            for how in datadisk.WAYS:
                with self.assertRaisesRegex(KiwiError, "cannot become a data disk"):
                    datadisk.line(d, [], how)

    def test_erasing_needs_the_disks_name_typed_and_the_mark_that_was_shown(self):
        d = DRIVES["sdb"]
        for typed in ("", "yes", "sdb", "/dev/sdb", "Samsung SSD 870", SSD.lower(), SSD + " ", "/dev/disk/by-id/" + SSD,
                      datadisk.name_of(DRIVES["sdc"])):
            with self.subTest(typed), self.assertRaises(KiwiError) as e:
                datadisk.confirm(d, typed, d["mark"])
            self.assertIn("Erasing it needs its name typed: " + SSD, str(e.exception))
            self.assertIn('2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB', str(e.exception))
        for mark in ("", "yes", d["mark"][:8]):                             # no mark of what was shown: nothing erased
            with self.subTest(mark), self.assertRaisesRegex(KiwiError, "needs the mark of what was shown"):
                datadisk.confirm(d, SSD, mark)
        datadisk.confirm(d, SSD, d["mark"])
        # what is erased is what was shown, not what is there at the click (the review of #1003, 1)
        photos = dict(d, mark=datadisk.mark_of(["photos-uuid"]), holds=[{"type": "part", "fstype": "ext4", "label": "photos", "size": 1e12, "uuid": "photos-uuid", "name": "sdb1"}])
        with self.assertRaises(KiwiError) as e:
            datadisk.confirm(photos, SSD, d["mark"])
        self.assertIn("holds something else now than what was shown", str(e.exception))
        self.assertIn('ext4 "photos"', str(e.exception))
        self.assertIn("Nothing was erased", str(e.exception))

    def test_nothing_of_an_erase_stays_in_the_line(self):
        """An erase is one act. A word left in the line erased again when the disk held the old content again: a
        snapshot reverted, an image written back (the review of #1003, 2). And a word carried to another disk's line
        erased that one (3). There is no such word."""
        got = datadisk.line(DRIVES["sdb"], [], "erase")
        self.assertEqual(got, "/dev/disk/by-id/%s /mnt/data xfs" % SSD)
        self.assertEqual(got, datadisk.line(dict(DRIVES["sdb"], **{"is": "empty", "holds": [], "mark": ""}), [], "use"))
        for line in (got + " erase=0123456789abcdef", "LABEL=x /mnt/x xfs erase=0123456789abcdef", got + " erase"):
            with self.assertRaisesRegex(KiwiError, "not a disk and a place"):
                config.mounts_of({"mounts": [line]})
        role = "\n".join(rolesmod.mount_lines([("/dev/disk/by-id/" + SSD, "/mnt/data", "xfs", True)], {"/mnt/data": "file"}))
        self.assertNotIn("wipefs -a", role)                                 # no apply erases anything
        self.assertIn("wipefs -n", role)                                    # it formats only what is empty

    def test_what_is_said_before_says_how_it_is_kept(self):
        """Encrypted is said only where it will be (the review of #1003, 6 and 8): with encryption off, or on a machine
        whose system disk is not encrypted, the new filesystem is plain, and no key lies on the machine."""
        said = datadisk.said(DRIVES["sdb"], [], "erase")
        self.assertIn('is erased now: 2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB.', said)
        self.assertIn("Then it is encrypted (LUKS: its key on the encrypted system disk)", said)
        self.assertIn("It is encrypted (LUKS", datadisk.said(DRIVES["sda"], [], "use"))
        # a machine that opens with Tang servers: no key file is named, because none is kept (tests/test_datadisk_keys.py)
        bound = datadisk.said(DRIVES["sda"], [], "use", keyed="tang")
        self.assertIn("It is encrypted (LUKS: this machine's Tang servers open it, or its LUKS password), gets a filesystem (xfs)", bound)
        self.assertNotIn("system disk", bound)
        for cfg, system_plain, why in (({"encryption": False}, False, "this machine has encryption off"),
                                       ({}, True, "this machine's system disk is not")):
            plain = datadisk.why_plain(cfg, system_plain)
            self.assertEqual(plain, why)
            for how, d in (("use", DRIVES["sda"]), ("erase", DRIVES["sdb"])):
                text = datadisk.said(d, [], how, plain=plain)
                self.assertNotIn("encrypted (LUKS", text)
                self.assertTrue(text.endswith("Not encrypted: %s." % why), text)
            line = datadisk.line(DRIVES["sda"], [], "use")
            self.assertEqual(config.mounts_of(dict(cfg, mounts=[line]), system_plain=system_plain)[0][3], False)
        self.assertEqual(datadisk.why_plain({}, False), "")
        kept = datadisk.said(DRIVES["sdc"], [], "keep")
        self.assertIn("Nothing on it is erased. It is not encrypted.", kept)

    def test_the_page_and_the_app_say_it_in_a_line(self):
        """Backlog 498: under the disk and what is on it, the page and the app say what a way does in one short line,
        each fact once: never the disk or its partitions again; how it opens, or why it is not encrypted, behind the
        ⓘ. The command line keeps its sentences (said)."""
        from kiwiserver import ui
        at = datadisk.place([("/dev/disk/by-id/x", "/mnt/data", "xfs", True)])
        self.assertEqual(at, "/mnt/data2")
        said = {(how, plain, keyed): datadisk.line_of(how, at, plain, keyed) for how in ("use", "keep", "erase")
                for plain in ("", "this machine's system disk is not", "this machine has encryption off") for keyed in ("file", "tang")}
        self.assertEqual(said[("erase", "", "tang")], {"text": "Erased now. At the next apply: encrypted xfs, mounted at /mnt/data2.",
                                                      "info": "LUKS: this machine's Tang servers open it, or its LUKS password."})
        self.assertEqual(said[("use", "", "file")], {"text": "At the next apply: encrypted xfs, mounted at /mnt/data2.",
                                                    "info": "LUKS: its key on the encrypted system disk."})
        self.assertEqual(said[("use", "this machine's system disk is not", "file")],
                         {"text": "At the next apply: xfs, mounted at /mnt/data2, not encrypted.",
                          "info": "Not encrypted: this machine's system disk is not."})
        self.assertEqual(said[("keep", "", "tang")], {"text": "At the next apply: mounted at /mnt/data2 as it is, not encrypted.", "info": ""})
        for (how, _plain, _keyed), got in said.items():
            self.assertLessEqual(len(got["text"]), ui.TEXT_LIMITS["text"], got)
            self.assertLessEqual(len(got["info"]), ui.TEXT_LIMITS["info"], got)
            self.assertEqual(got["text"].count(at), 1, got)
            self.assertEqual(got["text"].count("rased"), 1 if how == "erase" else 0, got)
            for d in DRIVES.values():
                self.assertNotIn(datadisk.title(d), got["text"] + got["info"])
                self.assertNotIn(datadisk.what_is_on(d), got["text"] + got["info"])
        self.assertLessEqual(len(datadisk.FREE_INFO), ui.TEXT_LIMITS["info"])

    def test_no_key_of_a_data_disk_on_a_system_disk_that_is_not_encrypted(self):
        """The owner's rule: no secret at rest in the clear. A machine whose system disk is not encrypted gets no key
        file and no key in its role script; a disk found in LUKS there ends the script (the review of #1003, 8)."""
        rows = [("/dev/disk/by-id/" + SSD, "/mnt/data", "xfs", False)]
        self.assertEqual(rolesmod.mount_rows(rows, {"/mnt/data": "file"}), ["/dev/disk/by-id/%s /mnt/data xfs 0 -" % SSD])
        self.assertEqual(rolesmod.mount_rows([rows[0][:3] + (True,)], {}), ["/dev/disk/by-id/%s /mnt/data xfs 0 -" % SSD])
        role = "\n".join(rolesmod.mount_lines(rows, {"/mnt/data": "file"}))
        self.assertNotIn("base64 -d", role)                                 # no key travels in a role script, on no machine
        self.assertIn("this machine keeps no key for it", role)


@unittest.skipUnless(all(shutil.which(t) for t in ("sh", "awk", "sha256sum", "sed")), "sh, awk or coreutils missing")
class TestOnTheMachine(unittest.TestCase):
    """datadisk.ERASE_SH run for real (sh), with lsblk, wipefs and udevadm stood in for: what they are asked to do is
    the test. The disk's by-id name is a file of the test's here, so `[ -b ]` is taken out of the script."""
    UUIDS = "44444444-dddd 33333333-cccc\n55555555EEEE 33333333-cccc\n 33333333-cccc\n"     # as lsblk -rno UUID,PTUUID

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="kiwi-datadisk-test-")
        self.addCleanup(shutil.rmtree, self.t, True)
        os.makedirs(os.path.join(self.t, "bin"))
        self.state("uuids", self.UUIDS)
        self.state("held", "disk \npart \npart \n")
        self.state("signatures", "gpt\n")
        self.image()
        stubs = {
            "lsblk": 'case " $* " in *" UUID,PTUUID "*) cat %(t)s/uuids ;; *" TYPE,MOUNTPOINTS "*) cat %(t)s/held; exit $(cat %(t)s/lsblk-rc 2>/dev/null || echo 0) ;;'
                     ' *" NAME "*) printf "%%s\\n" /dev/fake /dev/fake1 /dev/fake2 ;; esac\n',
            "wipefs": 'echo "wipefs $*" >> %(t)s/said\ncase " $* " in *" -a "*) [ -e %(t)s/cut ] && [ "$2" = /dev/fake1 ] && exit 1; : > %(t)s/uuids; [ "$2" = /dev/fake ] && : > %(t)s/signatures; exit 0 ;; *) cat %(t)s/signatures ;; esac\n',
            "udevadm": "exit 0\n",
            "readlink": "echo %(t)s/image\n",
            "blockdev": '[ "$1" != --getsize64 ] || stat -c %%s %(t)s/image\n',
            # (the real dd, on the file that is the disk here)
            "dd": 'rc=$(cat %(t)s/dd-rc 2>/dev/null); [ -z "$rc" ] || exit $rc\nn=$#; for x in "$@"; do case $x in if=/dev/disk/*) x=if=%(t)s/image ;; of=/dev/disk/*) x=of=%(t)s/image ;; '
                  'iflag=direct) x=iflag=fullblock ;; conv=fsync) x=conv=notrunc ;; esac; set -- "$@" "$x"; done; shift $n; exec /usr/bin/dd "$@"\n',
        }
        if shutil.which("gnudd"):           # (Ubuntu 26.04 has GNU's dd by that name)
            stubs["gnudd"] = 'exec dd "$@"\n'
        for n, body in stubs.items():
            with open(os.path.join(self.t, "bin", n), "w") as f:
                f.write("#!/bin/sh\n" + body % {"t": self.t})
            os.chmod(os.path.join(self.t, "bin", n), 0o755)
        self.drive = dict(DRIVES["sdb"])

    def state(self, name, text):
        with open(os.path.join(self.t, name), "w") as f:
            f.write(text)

    def said(self):
        try:
            with open(os.path.join(self.t, "said")) as f:
                return [ln for ln in f.read().splitlines() if ln.startswith("wipefs -a")]
        except OSError:
            return []

    def run_erase(self, drive=None):
        def run(tgt, script):
            env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"])
            return subprocess.run(["sh", "-c", script.replace('[ -b "$dev" ]', '[ -n "$dev" ]').replace("/run/kiwi-erase.lock", self.t + "/lock")], env=env, capture_output=True).stdout
        return datadisk.erase(run, "core@x", drive or self.drive)

    def image(self, *parts, size=14 * 1048576 + 4096):
        """The disk itself, a file here: (offset, bytes) written into zeros. (Its size: no whole number of megabytes, as real ones.)"""
        with open(os.path.join(self.t, "image"), "wb") as f:
            f.truncate(size)
            for at, what in parts:
                f.seek(at)
                f.write(what)

    def look(self):
        r = subprocess.run(["sh", "-c", datadisk.LOOK_SH + "kiwi_look /dev/disk/by-id/x"], capture_output=True, text=True,
                           env=dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"]))
        return r.stdout.strip()

    def test_the_look_at_a_disk_reads_its_beginning_and_its_end(self):
        self.state("signatures", "")
        end = 14 * 1048576 + 4096
        for parts, size in (((), end), (((0, b"\xff" * end),), end), ((), 3 * 1048576)):      # zeros, ones, a small disk
            self.image(*parts, size=size)
            self.assertEqual(self.look(), "0 -")
        seen = set()
        for parts in ((0, b"x"), (8 * 1048576 - 1, b"x"), (end - 1, b"x"), (end - 4 * 1048576, b"x")):     # one byte is enough
            self.image(parts)
            self.assertRegex(self.look(), r"^0 [0-9a-f]{16}$")
            seen.add(self.look())
        self.assertEqual(len(seen), 4)                                          # other content, another mark
        self.state("signatures", "DEVICE OFFSET\nsdh 0x438\n")
        self.assertRegex(self.look(), r"^2 [0-9a-f]{16}$")
        self.state("dd-rc", "0")                                                # a read that gives nothing and calls that no error
        self.assertEqual(self.look(), "unreadable")
        self.state("dd-rc", "1")                                                # a read error
        self.assertEqual(self.look(), "unreadable")

    def test_an_erased_disk_is_an_empty_one_to_every_look(self):
        """wipefs takes the signatures only: what else is at its beginning and end (a boot loader, GPT entries) goes too."""
        end = 14 * 1048576 + 4096
        self.image((0, b"boot loader"), (1024, b"entries"), (end - 512, b"EFI PART"), (9 * 1048576, b"in the middle"))
        self.run_erase()
        self.assertEqual(self.look(), "0 -")
        with open(os.path.join(self.t, "image"), "rb") as f:
            self.assertEqual(len(f.read()), end)

    def test_data_without_a_signature_is_erased_by_the_mark_of_what_it_holds(self):
        for n in ("uuids", "signatures"):
            self.state(n, "")
        self.state("held", "disk \n")
        self.image((0, b"a volume without a header"))
        d = dict(self.drive, mark=self.look().split()[1])
        self.image((0, b"another one"))
        with self.assertRaisesRegex(KiwiError, "nothing was erased: it holds something else now"):
            self.run_erase(d)
        self.assertEqual(self.said(), [])
        self.run_erase(dict(self.drive, mark=self.look().split()[1]))
        self.assertEqual(self.look(), "0 -")

    def test_the_machine_works_out_the_mark_the_report_gave(self):
        self.assertEqual(datadisk.mark_of(self.UUIDS.split()), DRIVES["sdb"]["mark"])
        self.run_erase()                                                        # the marks agree: it is erased

    def test_what_was_shown_is_erased_once_what_is_on_it_first(self):
        self.run_erase()
        self.assertEqual(self.said(), ["wipefs -a /dev/fake2", "wipefs -a /dev/fake1", "wipefs -a /dev/fake"])
        with self.assertRaisesRegex(KiwiError, "nothing was erased: it holds something else now"):
            self.run_erase()                                                    # the same act again: it is empty now
        self.assertEqual(len(self.said()), 3)

    def test_a_second_erase_while_one_runs_ends_at_once(self):
        """One erase at a time on a machine (a second click, a second command): the lock is held, so nothing is asked
        of the disk at all."""
        if not shutil.which("flock"):
            self.skipTest("flock missing")
        import fcntl
        lock = os.path.join(self.t, "lock")
        with open(lock, "a") as held, mock.patch.dict(os.environ, {"KIWI_ERASE_LOCK": lock}):
            fcntl.flock(held, fcntl.LOCK_EX)                                    # (the first erase, still at it)
            with self.assertRaisesRegex(KiwiError, "a disk of this machine is being erased right now"):
                self.run_erase()
            self.assertEqual(self.said(), [])
            fcntl.flock(held, fcntl.LOCK_UN)
            self.run_erase()                                                    # the first one is done: this one erases
        self.assertEqual(len(self.said()), 3)

    def test_another_content_under_the_name_is_not_erased(self):
        self.state("uuids", "0000-other \n")
        with self.assertRaisesRegex(KiwiError, "nothing was erased: it holds something else now than what was shown"):
            self.run_erase()
        self.assertEqual(self.said(), [])

    def test_a_disk_in_use_is_not_erased(self):
        for held in ("disk \npart /var/mnt/old\n", "disk \npart \nlvm \n", "disk \ncrypt \n", "disk \nraid1 \n", "disk \npart [SWAP]\n"):
            with self.subTest(held):
                self.state("held", held)
                with self.assertRaisesRegex(KiwiError, "nothing was erased: something on it is mounted or in use"):
                    self.run_erase()
                self.assertEqual(self.said(), [])
        self.state("held", "")
        self.state("lsblk-rc", "32")                                            # it could not be looked at
        with self.assertRaisesRegex(KiwiError, "nothing was erased: it could not be looked at"):
            self.run_erase()
        self.assertEqual(self.said(), [])

    def test_a_disk_not_named_by_its_stable_name_is_not_erased(self):
        for bad in ("/dev/sdb", ""):
            with self.assertRaisesRegex(KiwiError, "cannot be erased from here"):
                self.run_erase(dict(self.drive, id=bad))
        with self.assertRaisesRegex(KiwiError, "cannot be erased from here"):
            self.run_erase(dict(self.drive, mark=""))
        self.assertEqual(self.said(), [])
        self.assertIn('case $dev in /dev/disk/by-id/*|/dev/disk/by-path/*) ;; *) echo "kiwi-erase: unnamed"', datadisk.ERASE_SH)

    def test_an_erase_cut_off_in_its_middle_is_done_again_by_its_name(self):
        """A power cut, or a wipefs that fails, half-way: nothing is in the fleet file yet, so no apply is in the way
        (the review of #1003, 5). The disk is shown as what it holds now, a partition table, and is erased again."""
        self.state("cut", "")
        with self.assertRaisesRegex(KiwiError, "was not erased in full .*erase it again by its name"):
            self.run_erase()
        self.assertEqual(self.said(), ["wipefs -a /dev/fake2", "wipefs -a /dev/fake1"])
        left = facts.disks_of(json.dumps({"blockdevices": [dict(LSBLK["blockdevices"][2], children=[
            dict(c, fstype=None, uuid=None, label=None) for c in LSBLK["blockdevices"][2]["children"]])]}), None, None, BYID)[0]
        self.assertEqual((left["is"], datadisk.ways(left, [])), ("has-data", (["erase"], "")))     # offered again
        self.assertNotEqual(left["mark"], DRIVES["sdb"]["mark"])                # with the mark of what is left
        os.remove(os.path.join(self.t, "cut"))
        self.state("uuids", " 33333333-cccc\n")
        self.run_erase(left)
        self.assertEqual(self.said()[-1], "wipefs -a /dev/fake")


if __name__ == "__main__":
    unittest.main()
