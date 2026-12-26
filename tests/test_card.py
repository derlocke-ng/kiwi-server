"""A board's disk image onto its SD card (card.py, backlog 542): the owner's "Just make sure that we don't overwrite stuff
we shouldn't". The drives are real lsblk outputs (tests/lsblk/): a lab VM's USB card reader with a card in it (Generic
SD/MMC), the card as a desktop automounts it, mounted elsewhere, with an open LUKS volume, with swap on it, beside the
VM's system and data disks; and a PC's NVMe disk. Variants of them (another model, a size, a flag) are made here and
say so. The drive written is a file; UDisks2 and the machine's SSH are stand-ins."""
import hashlib
import json
import lzma
import os
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from kiwiserver import card, stick, ui, util  # noqa: E402

LSBLK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lsblk")
CARD = "/dev/disk/by-id/usb-Generic_SD_MMC_C542CARD-0:0"
MB = 1 << 20


def probe(name):
    with open(os.path.join(LSBLK, name + ".txt")) as fh:
        return card.parse_probe(fh.read())


def found(name, **kw):
    return card.drives(*probe(name), **kw)


def changed(name, edit):
    """A real output with one thing changed by `edit(blockdevices)` (a variant, said where it is used)."""
    text, links = probe(name)
    d = json.loads(text)
    edit(d["blockdevices"])
    return json.dumps(d), links


def sda(devs):
    return next(d for d in devs if d["name"] == "sda")


class WhatIsOffered(unittest.TestCase):
    def test_the_card_in_its_reader_is_a_plain_sd_card_and_nothing_else_is_listed(self):
        got = found("vm-plain")
        self.assertEqual([d["name"] for d in got], ["sda"])        # (vda: the system, vdb: a data disk, vdc: the seed: internal)
        d = got[0]
        self.assertEqual((d["id"], d["kind"], d["refused"], d["ask"], d["size_said"], d["model"], d["serial"]),
                         (CARD, "card", "", "", "2.1 GB", "Generic SD/MMC", "C542CARD"))
        self.assertEqual([(p["name"], p["fstype"], p["label"]) for p in d["parts"]], [("sda1", "vfat", "OLDBOOT"), ("sda2", "ext4", "rootfs")])
        self.assertEqual(card.on_it(d), [("sda1 · 268 MB", "vfat · OLDBOOT"), ("sda2 · 1.9 GB", "ext4 · rootfs")])
        self.assertEqual(found("pc-nvme"), [])                     # a PC's own disks: none is offered

    def test_what_is_in_use_or_holds_a_system_is_refused(self):
        self.assertEqual(sda(found("vm-mounted"))["refused"], "Mounted at /srv/x")
        r = ui.card_rows("loquat", "lime", [sda(found("vm-mounted"))])[0]        # (a line names no file: its icon's tooltip says where)
        self.assertEqual((r["sub"], r["go"], r["icon"]), ("Mounted, in use", None, ["process-stop-symbolic", "dim", "Mounted at /srv/x"]))
        self.assertEqual(sda(found("vm-luks-open"))["refused"], "A LUKS volume on it is open")
        self.assertEqual(sda(found("vm-swap"))["refused"], "Swap in use on it")
        for at in ("/", "/boot", "/boot/efi", "/var", "/sysroot/ostree/deploy/default/var", "/var/home"):
            def mount(devs, at=at):
                sda(devs)["children"][1]["mountpoints"] = [at]
            self.assertEqual(sda(card.drives(*changed("vm-plain", mount)))["refused"], "The system runs from it", at)
        for fstype, why in (("LVM2_member", "Holds LVM volumes"), ("linux_raid_member", "A RAID member")):
            def member(devs, fstype=fstype):
                sda(devs)["children"][1]["fstype"] = fstype
            self.assertEqual(sda(card.drives(*changed("vm-plain", member)))["refused"], why)

    def test_a_desktops_automount_of_the_card_is_unmounted_not_refused(self):
        d = sda(found("vm-automount"))
        self.assertEqual((d["refused"], d["unmount"]), ("", ["/media/lab/OLDBOOT"]))
        self.assertEqual(card.on_it(d)[0][1], "vfat · OLDBOOT · unmounted first")
        for at in ("/media/backup", "/mnt/backup", "/run/media"):           # (variant: fstab's mount, not a desktop's)
            def mount(devs, at=at):
                sda(devs)["children"][0]["mountpoints"] = [at]
            self.assertEqual(sda(card.drives(*changed("vm-plain", mount)))["refused"], "Mounted at %s" % at)

    def test_a_hot_swap_bays_disk_is_internal_and_not_listed(self):
        def bay(devs):                      # (variant: the same drive on SATA in a hot-swap bay)
            sda(devs).update(tran="sata", rm=False, hotplug=True, vendor="ATA", model="WDC WD40EFRX")
        self.assertEqual(card.drives(*changed("vm-plain", bay)), [])

    def test_write_protected_too_small_or_without_a_name_that_stays_is_refused(self):
        def ro(devs):
            sda(devs)["ro"] = True
        self.assertEqual(sda(card.drives(*changed("vm-plain", ro)))["refused"], "Write-protected: its lock switch")
        self.assertEqual(sda(found("vm-plain", need=3 * 10 ** 9))["refused"], "Holds 2.1 GB, the image needs 3 GB")
        def nameless(devs):                 # (variant: an lsblk without ID-LINK, and no by-id link for it)
            sda(devs)["id-link"] = None
        text, _links = changed("vm-plain", nameless)
        self.assertEqual(sda(card.drives(text, {}))["refused"], "Has no name that stays (by-id)")

    def test_a_disk_the_network_knows_is_refused(self):
        data = {"defaults": {}, "hosts": {"lime": {"mounts": ["LABEL=rootfs /mnt/data"]}}}
        self.assertEqual(sda(found("vm-plain", known=card.known_names(data)))["refused"], "A disk of the network (lime)")
        data = {"defaults": {}, "hosts": {"fig": {"mounts": [{"device": CARD, "at": "/mnt/backup"}]}}}
        self.assertEqual(sda(found("vm-plain", known=card.known_names(data)))["refused"], "A disk of the network (fig)")
        said = {"pear": {"drives": [{"id": CARD, "is": "data"}]}}               # as another machine reported it
        self.assertEqual(sda(found("vm-plain", known=card.known_names({}, said)))["refused"], "A disk of the network (pear)")
        said = {"pear": {"drives": [{"id": CARD, "is": "usb"}]}}                # a card it saw once is none of the network's
        self.assertEqual(sda(found("vm-plain", known=card.known_names({}, said)))["refused"], "")

    def test_what_is_not_plainly_an_sd_card_asks_for_its_name(self):
        def stick_(devs):                   # (variant: the same drive calling itself a QEMU disk, as a USB stick does)
            d = sda(devs)
            d["vendor"], d["model"], d["id-link"] = "QEMU", "QEMU HARDDISK", "usb-QEMU_QEMU_HARDDISK_C542CARD-0:0"
        text, links = changed("vm-plain", stick_)
        links["/dev/sda"] = ["usb-QEMU_QEMU_HARDDISK_C542CARD-0:0"]
        self.assertEqual(sda(card.drives(text, links))["ask"], "Not an SD card: a USB drive")

        def disk(devs):                     # (variant: ...and not removable: a USB disk)
            stick_(devs)
            sda(devs)["rm"] = False
        text, _l = changed("vm-plain", disk)
        self.assertEqual(sda(card.drives(text, links))["ask"], "Not removable: a USB disk")

        def big(devs):                      # (variant: 512 GB)
            sda(devs)["size"] = 512 * 10 ** 9
        self.assertEqual(sda(card.drives(*changed("vm-plain", big)))["ask"], "Bigger than 256 GB")

    def test_an_sd_card_in_the_boards_own_slot_is_one_its_emmc_is_not_listed(self):
        def slot(devs):                     # (variant: the card as mmcblk1 on an SD host, as a board has it)
            d = sda(devs)
            d.update(name="mmcblk1", path="/dev/mmcblk1", tran=None, rm=False, vendor=None, model=None)
        text, links = changed("vm-plain", slot)
        links = {"/dev/mmcblk1": ["mmc-SD32G_0x1234abcd"]}
        got = card.drives(text, links)
        m = next(d for d in got if d["name"] == "mmcblk1")
        self.assertEqual((m["kind"], m["refused"], m["ask"], m["id"]), ("card", "", "", "/dev/disk/by-id/mmc-SD32G_0x1234abcd"))

        def emmc(devs):
            slot(devs)
            devs.append(dict(next(d for d in devs if d["name"] == "mmcblk1"), name="mmcblk1boot0", children=[]))
        self.assertEqual([d["name"] for d in card.drives(*changed("vm-plain", emmc)) if d["name"].startswith("mmc")], [])

    def test_the_mark_of_what_was_shown_changes_with_what_is_on_it(self):
        a, b = sda(found("vm-plain")), sda(found("vm-swap"))
        self.assertNotEqual(a["seen"], b["seen"])
        self.assertEqual(a["seen"], sda(found("vm-plain"))["seen"])
        self.assertRegex(a["seen"], card.SEEN.pattern)

    def test_allowed_as_asked_only(self):
        d = sda(found("vm-plain"))
        card.allowed(d, d["seen"])
        with self.assertRaisesRegex(util.KiwiError, "not as it was shown"):
            card.allowed(d, "0" * 16)
        with self.assertRaisesRegex(util.KiwiError, "Swap in use on it. Nothing was written"):
            card.allowed(sda(found("vm-swap")))
        asks = dict(d, ask="Not an SD card: a USB drive")
        with self.assertRaisesRegex(util.KiwiError, "type its name, sda, to write it"):
            card.allowed(asks, d["seen"])
        with self.assertRaisesRegex(util.KiwiError, "type its name"):
            card.allowed(asks, d["seen"], "sdb")
        card.allowed(asks, d["seen"], "sda")


def image(folder, size=3 * MB + 4096, xz=True, name="loquat"):
    """A made-up disk image: (its path, its bytes unpacked)."""
    raw = os.urandom(size)
    path = os.path.join(folder, name + (".img.xz" if xz else ".img"))
    with open(path, "wb") as fh:
        if xz:          # two xz streams, padding between them, as a parallel xz can write
            fh.write(lzma.compress(raw[:MB], format=lzma.FORMAT_XZ) + b"\0" * 8 + lzma.compress(raw[MB:], format=lzma.FORMAT_XZ))
        else:
            fh.write(raw)
    return path, raw


class TheImage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-card-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_its_unpacked_size_from_the_xz_index_and_its_check(self):
        path, raw = image(self.tmp)
        self.assertEqual(card.unpacked_size(path), len(raw))
        total, got = card.check_image(path)
        self.assertEqual((total, got), (len(raw), hashlib.sha256(open(path, "rb").read()).hexdigest()))
        with self.assertRaisesRegex(util.KiwiError, "not the file its build made"):
            card.check_image(path, "ab" * 32)
        bad = os.path.join(self.tmp, "x.img")
        with open(bad, "wb") as fh:
            fh.write(b"x" * 1000)
        with self.assertRaisesRegex(util.KiwiError, "no disk image"):
            card.check_image(bad)


class Drive:
    """A file as the drive: (its descriptor, its path), filled with what an old card had."""

    def __init__(self, folder, size=6 * MB):
        self.path = os.path.join(folder, "drive")
        with open(self.path, "wb") as fh:
            fh.write(b"\xa5" * size)
        self.size = size

    def bytes(self):
        with open(self.path, "rb") as fh:
            return fh.read()


class WrittenHere(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-card-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_unpacked_written_its_first_mib_last_and_read_back(self):
        path, raw = image(self.tmp)
        drive = Drive(self.tmp)
        writes, real = [], card._pwrite
        fd = os.open(drive.path, os.O_RDWR)
        with mock.patch.object(card, "_pwrite", lambda f, data, at: (writes.append((at, len(data))), real(f, data, at))):
            got = card.write_fd(fd, path, len(raw), drive.size)
        os.close(fd)
        self.assertEqual(got, hashlib.sha256(raw).hexdigest())
        on = drive.bytes()
        self.assertEqual(on[:len(raw)], raw)                                # unpacked: written as it is, an .img.xz is no card
        self.assertEqual(on[-MB:], bytes(MB))                               # its last MiB zeroed (an old card's backup GPT)
        self.assertEqual(writes[:2], [(0, MB), (drive.size - MB, MB)])      # the old partition table gone first
        self.assertEqual(writes[-1], (0, MB))                               # the image's own first MiB last
        self.assertTrue(all(at >= MB for at, _n in writes[2:-1]))

    def test_a_write_cut_off_leaves_no_partition_table(self):
        path, raw = image(self.tmp, xz=False)
        drive = Drive(self.tmp)
        fd = os.open(drive.path, os.O_RDWR)

        def cut(_path, _total):
            yield raw[:2 * MB]
            raise util.KiwiError("the card was pulled")
        with mock.patch.object(card, "image_chunks", cut):
            with self.assertRaises(util.KiwiError):
                card.write_fd(fd, path, len(raw), drive.size)
        os.close(fd)
        self.assertEqual(drive.bytes()[:MB], bytes(MB))                     # nothing that reads as a written card

    def test_one_that_does_not_read_back_is_said_and_cleared(self):
        path, raw = image(self.tmp)
        drive = Drive(self.tmp)
        fd = os.open(drive.path, os.O_RDWR)
        with mock.patch.object(card, "read_back", lambda f, n: "0" * 64):
            with self.assertRaisesRegex(util.KiwiError, "does not read back as written .* its partition table was cleared"):
                card.write_fd(fd, path, len(raw), drive.size)
        os.close(fd)
        self.assertEqual(drive.bytes()[:MB], bytes(MB))
        self.assertEqual(drive.bytes()[MB:len(raw)], raw[MB:])


class Bus:
    """A stand-in for UDisks2 with the lab's card reader (sda, its OLDBOOT automounted) and the VM's system disk."""

    B = "/org/freedesktop/UDisks2/block_devices/"
    D = "/org/freedesktop/UDisks2/drives/"

    def __init__(self, target, size):
        B, D = self.B, self.D
        self.target, self.unmounted, self.opened = target, [], []
        self.tree = {
            B + "sda": {stick.BLOCK: {"Device": b"/dev/sda\0", "Drive": D + "card", "Size": size, "HintSystem": False,
                                      "Symlinks": [(CARD + "\0").encode()]}},
            B + "sda1": {stick.BLOCK: {"Device": b"/dev/sda1\0", "Drive": D + "card"}, stick.PART: {},
                         stick.FS: {"MountPoints": [b"/media/lab/OLDBOOT\0"]}},
            D + "card": {stick.DRIVE: {"ConnectionBus": "usb", "Removable": True, "Serial": "C542CARD"}},
            B + "vda": {stick.BLOCK: {"Device": b"/dev/vda\0", "Drive": D + "disk", "Size": 8 << 30, "HintSystem": True}},
        }

    def objects(self):
        return self.tree

    def unmount(self, path):
        self.unmounted.append(path)

    def open_for_writing(self, path, mode="w"):
        self.opened.append((path, mode))
        if getattr(self, "at_the_dialog", None):
            self.at_the_dialog()
        return os.open(self.target, os.O_RDWR)


class WriteCommand(unittest.TestCase):
    """card.write: looked at again, then written here (UDisks2) or in a machine (its SSH)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-card-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path, self.raw = image(self.tmp)
        self.drive = Drive(self.tmp)

    def look(self, name="vm-automount", size=None):
        """The lab's lsblk, its card as big as the file drive."""
        def edit(devs):
            sda(devs)["size"] = size or self.drive.size
        return changed(name, edit)

    def test_here_after_the_desktops_automount_is_unmounted(self):
        bus = Bus(self.drive.path, self.drive.size)
        shown = sda(card.drives(*self.look()))
        done = card.write(self.path, CARD, seen_as=shown["seen"], bus=bus, probe=self.look)
        self.assertEqual(done["raw"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(self.drive.bytes()[:len(self.raw)], self.raw)
        self.assertEqual(bus.unmounted, [Bus.B + "sda1"])
        self.assertEqual(bus.opened, [(Bus.B + "sda", "rw")])

    def test_never_one_that_is_refused_or_not_as_shown(self):
        bus = Bus(self.drive.path, self.drive.size)
        before = self.drive.bytes()
        with self.assertRaisesRegex(util.KiwiError, "Swap in use"):
            card.write(self.path, CARD, bus=bus, probe=lambda: self.look("vm-swap"))
        with self.assertRaisesRegex(util.KiwiError, "not as it was shown"):
            card.write(self.path, CARD, seen_as="0" * 16, bus=bus, probe=self.look)
        with self.assertRaisesRegex(util.KiwiError, "not the file its build made"):
            card.write(self.path, CARD, sha256="ab" * 32, bus=bus, probe=self.look)
        self.assertEqual((bus.opened, self.drive.bytes()), ([], before))

    def test_another_card_put_in_while_the_password_dialog_was_open_is_not_written(self):
        bus = Bus(self.drive.path, self.drive.size)
        shown = sda(card.drives(*self.look()))
        other = sda(json.loads(probe("vm-luks-open")[0])["blockdevices"])["children"][1]["uuid"]

        def another(devs):      # (after the dialog: another card of the same size and serial, a LUKS volume on its second partition)
            sda(devs)["size"] = self.drive.size
            sda(devs)["children"][1].update(fstype="crypto_LUKS", label=None, uuid=other)
        looks = [self.look(), changed("vm-plain", another)]
        before = self.drive.bytes()
        with self.assertRaisesRegex(util.KiwiError, "Nothing was written|not as it was shown"):
            card.write(self.path, CARD, seen_as=shown["seen"], bus=bus, probe=lambda: looks.pop(0))
        self.assertEqual(self.drive.bytes(), before)
        bus = Bus(self.drive.path, self.drive.size)

        def swapped():          # (UDisks2 names another drive under the same block device now)
            bus.tree[Bus.B + "sda"][stick.BLOCK]["Drive"] = Bus.D + "other"
        bus.at_the_dialog = swapped
        with self.assertRaisesRegex(util.KiwiError, "another drive now"):
            card.write(self.path, CARD, seen_as=shown["seen"], bus=bus, probe=self.look)
        self.assertEqual(self.drive.bytes(), before)

    def test_a_card_other_than_the_one_its_size_and_serial_said(self):
        bus = Bus(self.drive.path, self.drive.size)
        bus.tree[Bus.D + "card"][stick.DRIVE]["Serial"] = "OTHER1"
        shown = sda(card.drives(*self.look()))
        with self.assertRaisesRegex(util.KiwiError, "another drive now"):
            card.write(self.path, CARD, seen_as=shown["seen"], bus=bus, probe=self.look)
        self.assertEqual(bus.opened, [])


class Machine:
    """A stand-in for `ssh MACHINE sudo sh -c WRITE_ON`: the drive a file; what the script does with stdin, done here as it
    says (the rest of the image from its second MiB on, then its first MiB), its lines as it prints them. `fail`: exit
    status and line of a check that fails before the first byte."""

    def __init__(self, drive, fail=None, lie=False):
        self.drive, self.fail, self.lie, self.argv, self.script = drive, fail, lie, None, ""

    def __call__(self, argv, stdin=None, stdout=None, stderr=None):
        import io
        import shlex
        self.argv = argv
        self.script = shlex.split(argv[-1])[-1]
        machine = self

        class Pipe:
            """What the script prints, read as ssh's pipe is: once the script has ended."""
            def __init__(self):
                self.done, self.data = threading.Event(), b""

            def read(self):
                self.done.wait(10)
                return self.data

        class P:
            def __init__(self):
                self.got, self.stdin, self.stdout, self.stderr, self.rc = io.BytesIO(), self, Pipe(), Pipe(), None

            def write(self, b):
                if machine.fail:
                    raise BrokenPipeError()
                self.got.write(b)

            def close(self):
                if machine.fail:
                    self.rc, line = machine.fail
                    self.stderr.data = line.encode()
                else:
                    data = self.got.getvalue()
                    head, rest = data[-card.HEAD:], data[:-card.HEAD]
                    with open(machine.drive.path, "r+b") as fh:
                        fh.write(bytes(card.HEAD))
                        fh.seek(card.HEAD)
                        fh.write(rest)
                        fh.seek(0)
                        fh.write(head)
                        fh.seek(0)
                        back = hashlib.sha256(fh.read(len(data))).hexdigest()
                    self.stdout.data = ("kiwi-card start\nkiwi-card back %s\n" % ("0" * 64 if machine.lie else back)).encode()
                    self.rc = 0
                self.stdout.done.set()
                self.stderr.done.set()

            def wait(self):
                if self.rc is None:
                    self.close()
                return self.rc

            def kill(self):
                pass
        return P()


class WrittenInAMachine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-card-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path, self.raw = image(self.tmp)
        self.drive = Drive(self.tmp)
        self.look = lambda: probe("vm-plain")

    def test_sent_over_its_ssh_rest_first_then_its_first_mib_and_read_back_there(self):
        m = Machine(self.drive)
        d = sda(card.drives(*self.look()))
        done = card.write(self.path, CARD, tgt="admin@lime", where="lime", seen_as=d["seen"], probe=self.look, popen=m)
        self.assertEqual(done["raw"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(self.drive.bytes()[:len(self.raw)], self.raw)
        self.assertEqual(m.argv[-2], "admin@lime")
        for said in ("id=%s;" % CARD, "size=%d" % d["size"], "serial=C542CARD", "total=%d" % len(self.raw)):
            self.assertIn(said, m.script)

    def test_a_check_there_that_fails_writes_nothing_and_says_why(self):
        m = Machine(self.drive, fail=(21, "kiwi-card: /dev/sda has another size now: another card\n"))
        d = sda(card.drives(*self.look()))
        before = self.drive.bytes()
        with self.assertRaisesRegex(util.KiwiError, "another size now: another card: nothing was written"):
            card.write(self.path, CARD, tgt="admin@lime", where="lime", seen_as=d["seen"], probe=self.look, popen=m)
        self.assertEqual(self.drive.bytes(), before)

    def test_a_refusal_there_before_the_first_byte_clears_nothing(self):
        m = Machine(self.drive, fail=(1, "umount: /media/lab/OLDBOOT: target is busy.\n"))
        d = sda(card.drives(*self.look()))
        cleared = []
        with mock.patch("kiwiserver.remote.run", lambda tgt, script, **kw: cleared.append(script) or b""):
            with self.assertRaisesRegex(util.KiwiError, "target is busy.: nothing was written"):
                card.write(self.path, CARD, tgt="admin@lime", where="lime", seen_as=d["seen"], probe=self.look, popen=m)
        self.assertEqual(cleared, [])

    def test_one_that_does_not_read_back_there_is_said_and_cleared(self):
        m = Machine(self.drive, lie=True)
        d = sda(card.drives(*self.look()))
        cleared = []
        with mock.patch("kiwiserver.remote.run", lambda tgt, script, **kw: cleared.append(script) or b""):
            with self.assertRaisesRegex(util.KiwiError, "does not read back as written"):
                card.write(self.path, CARD, tgt="admin@lime", where="lime", seen_as=d["seen"], probe=self.look, popen=m)
        self.assertTrue(cleared and "count=1" in cleared[0] and CARD in cleared[0])

    def test_the_script_checks_before_its_first_byte(self):
        s = card.WRITE_ON
        first = s.index('echo "kiwi-card start"')
        for check in ("blockdev --getsize64", "lsblk -dno SERIAL", "findmnt", "/proc/swaps", "holders", "/ro"):
            self.assertLess(s.index(check), first, check)
        self.assertLess(s.index("count=$((total - head))"), s.index('count="$head"'))       # its first MiB last
        self.assertIn("iflag=direct", s)                                                    # read back from the card


if __name__ == "__main__":
    unittest.main()
