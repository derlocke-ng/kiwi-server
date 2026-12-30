"""A board's disk image onto its SD card (card.py, backlog 542): the owner's "Just make sure that we don't overwrite stuff
we shouldn't". The drives are real lsblk outputs (tests/lsblk/): a lab VM's USB card reader with a card in it (Generic
SD/MMC), the card as a desktop automounts it, mounted elsewhere, with an open LUKS volume, with swap on it, beside the
VM's system and data disks; and a PC's NVMe disk. Variants of them (another model, a size, a flag) are made here and
say so. The drive written is a file; UDisks2 and the machine's SSH are stand-ins."""
import hashlib
import json
import lzma
import os
import shlex
import shutil
import sys
import tempfile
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
                         (CARD, "card", "", "Not empty: 2 partitions", "2.1 GB", "Generic SD/MMC", "C542CARD"))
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
            part = {"name": "sda1", "type": "part", "fstype": fstype}
            self.assertEqual(card.in_use([{"name": "sda", "type": "disk"}, part], [])[0], why)
            # a USB stick that was one once: nothing has it open, so there is nothing to stop, and it could never be written
            self.assertEqual(card.in_use([{"name": "sda", "type": "disk"}, part], [], members=False), ("", ""))
        for kind, why in (("lvm", "Holds LVM volumes"), ("raid1", "A RAID member"), ("crypt", "A LUKS volume on it is open")):
            for members in (True, False):   # (open now: refused in both)
                self.assertEqual(card.in_use([{"name": "sda", "type": "disk"}, {"name": "x", "type": kind}], [], members=members)[0], why)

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
            d.update(name="mmcblk1", path="/dev/mmcblk1", media="SD", tran=None, rm=False, vendor=None, model=None)
        text, links = changed("vm-plain", slot)
        links = {"/dev/mmcblk1": ["mmc-SD32G_0x1234abcd"]}
        got = card.drives(text, links)
        m = next(d for d in got if d["name"] == "mmcblk1")
        self.assertEqual((m["kind"], m["refused"], m["ask"], m["id"]),
                         ("card", "", "Not empty: 2 partitions", "/dev/disk/by-id/mmc-SD32G_0x1234abcd"))

        def emmc(devs):
            slot(devs)
            devs.append(dict(next(d for d in devs if d["name"] == "mmcblk1"), name="mmcblk1boot0", children=[]))
        self.assertEqual([d["name"] for d in card.drives(*changed("vm-plain", emmc)) if d["name"].startswith("mmc")], [])

    def test_the_mark_of_what_was_shown_changes_with_what_is_on_it(self):
        a, b = sda(found("vm-plain")), sda(found("vm-swap"))
        self.assertNotEqual(a["seen"], b["seen"])
        self.assertEqual(a["seen"], sda(found("vm-plain"))["seen"])
        self.assertRegex(a["seen"], card.SEEN.pattern)

    def test_each_change_requires_another_look(self):
        plain = sda(found("vm-plain"))
        for field, value in (("diskseq", "81"), ("boot_id", "boot"), ("maj:min", "8:0"), ("ptuuid", "abc"), ("pttype", "gpt"),
                             ("rm", False), ("tran", "sata"), ("ro", True), ("serial", "other"), ("model", "Other")):
            with self.subTest(field=field):
                self.assertNotEqual(plain["seen"], sda(card.drives(*changed("vm-plain", lambda ds: sda(ds).update({field: value}))))["seen"])
        for field, value in (("start", 4096), ("partuuid", "abc"), ("partlabel", "other"), ("mountpoints", ["/media/lab/OLDBOOT"]),
                             ("size", 4096), ("label", "data"), ("uuid", "def"), ("fstype", "swap"), ("name", "sda3")):
            with self.subTest(field=field):
                def edit(ds):
                    sda(ds)["children"][0][field] = value
                self.assertNotEqual(plain["seen"], sda(card.drives(*changed("vm-plain", edit)))["seen"])

    def test_other_names_of_a_network_disk(self):
        def edit(ds):
            sda(ds)["children"][0].update(partuuid="p-1", partlabel="first")
        text, links = changed("vm-plain", edit)
        links["/dev/sda"].append("wwn-other")
        for name in ("PARTUUID=p-1", "/dev/disk/by-partuuid/p-1", "PARTLABEL=first", "/dev/disk/by-partlabel/first",
                     "/dev/disk/by-id/wwn-other", CARD + "-part2", "PARTUUID=E801-6E4F", "PARTLABEL=OLDBOOT"):
            with self.subTest(name=name):
                self.assertIn("network", sda(card.drives(text, links, card.known_names({"disk": name})))["refused"])
        for disk in ({"serial": "C542CARD"}, {"holds": [{"uuid": "E801-6E4F"}]}, {"aliases": ["partuuid=p-1"]},
                     {"aliases": ["/dev/disk/by-id/wwn-other"]}, {"aliases": [CARD + "-part2"]}):
            with self.subTest(disk=disk):
                known = card.known_names({}, {"fig": {"drives": [dict(disk, **{"is": "data"})]}})
                self.assertIn("network", sda(card.drives(text, links, known))["refused"])
        # what a machine says of what is ON its disks names no card: a board's image is its Armbian's, the same labels and
        # UUIDs in every card written from it, and its own card is the one written anew (a data disk's UUIDs do count)
        for disk in ({"is": "data", "holds": [{"label": "rootfs"}]}, {"is": "system", "holds": [{"uuid": "E801-6E4F"}]}):
            with self.subTest(disk=disk):
                self.assertEqual(sda(card.drives(text, links, card.known_names({}, {"fig": {"drives": [disk]}})))["refused"], "")
        self.assertEqual(card.report_aliases("system", {"name": "sda", "path": "/dev/sda", "uuid": "u-1", "children": [
            {"name": "sda1", "path": "/dev/sda1", "partuuid": "p-1"}]}, {"/dev/sda1": ["usb-x-part1"]}), ["/dev/disk/by-id/usb-x-part1"])
        self.assertIn("partuuid=p-1", card.report_aliases("data", {"name": "sda", "children": [{"name": "sda1", "partuuid": "p-1"}]}, {}))

    def test_a_short_serial_is_no_disks_name(self):
        def edit(ds):
            sda(ds)["serial"] = "0"         # (variant: a reader that calls itself "0")
        text, links = changed("vm-plain", edit)
        known = card.known_names({"hosts": {"fig": {"mounts": [{"device": "/dev/disk/by-id/usb-Other_Disk_10-0:0"}]}}})
        self.assertEqual(sda(card.drives(text, links, known))["refused"], "")
        known = card.known_names({"hosts": {"fig": {"mounts": [{"device": "/dev/disk/by-id/usb-Other_C542CARD-0:0"}]}}})
        self.assertIn("network", sda(card.drives(*probe("vm-plain"), known))["refused"])

    def test_runs_of_spaces_do_not_change_the_mark(self):
        def edit(ds):
            sda(ds)["model"] = "SD/MMC  Reader"
        def squeezed(ds):
            sda(ds)["model"] = "SD/MMC Reader"
        self.assertEqual(sda(card.drives(*changed("vm-plain", edit)))["seen"], sda(card.drives(*changed("vm-plain", squeezed)))["seen"])

    def test_the_report_and_probe_agree(self):
        from kiwiserver import facts
        text, links = probe("vm-plain")
        report = "blockdevs=%s\n" % json.dumps(json.loads(text))
        report += "".join("byid=%s %s\n" % (name, dev) for dev in links for name in links[dev])
        report += "cardseq=sda boot 123 SD\nbyid=wwn-extra /dev/vdb\n"
        got = facts.parse(report)
        self.assertIn("/dev/disk/by-id/wwn-extra", card.known_names({}, {"fig": got}))
        self.assertEqual(got["cards"][0]["diskseq"], "123")
        self.assertEqual(got["cards"][0]["seen"], card.drives(*card.parse_probe(text + "--- by-id\n" +
                         "".join("%s %s\n" % (dev, name) for dev in links for name in links[dev]) + "cardseq=sda boot 123 SD\n"))[0]["seen"])

    def test_only_a_machine_with_python_offers_its_reader(self):
        import subprocess
        from kiwiserver import facts, remote
        text, links = probe("vm-plain")
        report = "blockdevs=%s\n" % json.dumps(json.loads(text))
        report += "".join("byid=%s %s\n" % (name, dev) for dev in links for name in links[dev])
        body = util.read_text(os.path.join(LSBLK, "vm-plain.txt"))
        why = "This machine cannot write SD cards without python3."

        def answer(script):
            check = next((line for line in script.splitlines() if "card_python=" in line), "")
            return subprocess.check_output(["/bin/sh", "-c", check], env={"PATH": path}, text=True)

        def ssh(tgt, script, **kw):
            return (body + "\n" + answer(script)).encode()

        old = facts.parse(report)["cards"]
        self.assertFalse(old[0]["refused"])    # reports from before the check
        for path, reason in (("/nonexistent", why), (os.path.dirname(sys.executable), "")):
            with self.subTest(path=path), mock.patch.object(remote, "run", ssh):
                cards = facts.parse(report + answer(facts.PROBE))["cards"]
                self.assertEqual(cards[0]["refused"], reason)
                self.assertEqual(card.drives(*card.probe_on("core@lime")), cards)
                self.assertEqual(cards[0]["seen"], old[0]["seen"])
                for here in (False, old):     # page and app
                    place = ui.card_place("loquat", {"total": MB}, here, {"lime": cards})
                    rows = {g["title"]: g["rows"][0] for g in place["parts"] if g["kind"] == "group"}
                    self.assertEqual(bool(rows["lime"]["go"]), not reason)
                    if reason:
                        self.assertEqual(rows["lime"]["sub"], reason)
                        detail = ui.card_drive_place("loquat", "lime", cards[0], {})
                        self.assertEqual(detail["parts"][-1]["text"], reason)
                    if here:
                        self.assertTrue(rows["This computer"]["go"])

    def test_mmc_type_is_checked_even_without_boot_partitions(self):
        for media in ("MMC", "unknown", ""):
            def slot(devs):
                sda(devs).update(name="mmcblk1", path="/dev/mmcblk1", tran="mmc", media=media)
            self.assertEqual(card.drives(*changed("vm-plain", slot)), [])

    def test_allowed_as_asked_only(self):
        def empty(devs):                    # (variant: a new card, nothing on it)
            sda(devs)["children"] = []
        d = sda(card.drives(*changed("vm-plain", empty)))
        self.assertEqual((d["kind"], d["ask"]), ("card", ""))
        card.allowed(d, d["seen"])
        with self.assertRaisesRegex(util.KiwiError, "not as it was shown"):
            card.allowed(d, "0" * 16)
        with self.assertRaisesRegex(util.KiwiError, "Swap in use on it. Nothing was written"):
            card.allowed(sda(found("vm-swap")))
        asks = sda(found("vm-plain"))       # (the same card with two partitions on it)
        with self.assertRaisesRegex(util.KiwiError, "sda: Not empty: 2 partitions. Type its name, sda, to write it"):
            card.allowed(asks, asks["seen"])
        with self.assertRaisesRegex(util.KiwiError, "Type its name"):
            card.allowed(asks, asks["seen"], "sdb")
        card.allowed(asks, asks["seen"], "sda")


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
        with open(path, "rb") as fh:
            self.assertEqual((total, got), (len(raw), hashlib.sha256(fh.read()).hexdigest()))
        with self.assertRaisesRegex(util.KiwiError, "not the file its build made"):
            card.check_image(path, "ab" * 32)
        bad = os.path.join(self.tmp, "x.img")
        with open(bad, "wb") as fh:
            fh.write(b"x" * 1000)
        with self.assertRaisesRegex(util.KiwiError, "no disk image"):
            card.check_image(bad)

    def test_large_first_stream_padding_and_truncation(self):
        path = os.path.join(self.tmp, "board.img.xz")
        first, last = b"a" * (5 * MB), b"b" * MB
        data = lzma.compress(first) + bytes(8) + lzma.compress(last)
        with open(path, "wb") as fh:
            fh.write(data)
        self.assertEqual(b"".join(card.image_chunks(path, card.unpacked_size(path))), first + last)
        for bad in (data[:-1], data[:12], data[:1], data[:-12] + bytes(4) + data[-8:], data[:-8] + b"\xff" * 4 + data[-4:]):
            with open(path, "wb") as fh:
                fh.write(bad)
            with self.assertRaises(util.KiwiError):
                card.check_image(path)

    def test_with_the_builds_sum_the_image_is_not_unpacked_before_the_write(self):
        path, raw = image(self.tmp)
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        with mock.patch.object(card, "_unpacked", wraps=card._unpacked) as unpacked:
            card.check_image(path, digest)
            self.assertEqual(unpacked.call_count, 0)        # (summed only: the file is the one the build made)
            card.check_image(path)
            self.assertEqual(unpacked.call_count, 1)        # (no build's sum: unpacked once before the card is touched)

    def test_no_chunk_past_the_declared_end(self):
        path, raw = image(self.tmp, size=6 * MB, xz=False)
        got = []
        with self.assertRaises(util.KiwiError):
            for chunk in card.image_chunks(path, 3 * MB):
                got.append(len(chunk))
        self.assertLessEqual(sum(got), 3 * MB)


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
        with mock.patch.object(card, "_pwrite", lambda f, data, at, check: (writes.append((at, len(data))), real(f, data, at, check))):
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
        self.assertTrue(drive.bytes()[:MB] == bytes(MB))                     # nothing that reads as a written card

    def test_one_that_does_not_read_back_is_said_and_cleared(self):
        path, raw = image(self.tmp)
        drive = Drive(self.tmp)
        fd = os.open(drive.path, os.O_RDWR)
        with mock.patch.object(card, "read_back", lambda f, n: "0" * 64):
            with self.assertRaisesRegex(util.KiwiError, "does not read back as written .* its partition table was cleared"):
                card.write_fd(fd, path, len(raw), drive.size)
        os.close(fd)
        self.assertTrue(drive.bytes()[:MB] == bytes(MB))
        self.assertEqual(drive.bytes()[MB:len(raw)], raw[MB:])

    def test_zero_progress_is_an_error(self):
        with mock.patch.object(os, "pwrite", side_effect=[0, 1]), self.assertRaises(OSError):
            card._pwrite(9, b"x", 0)

    def test_failures_during_commit_and_verification_clear_both_ends(self):
        path, raw = image(self.tmp, size=6 * MB, xz=False)
        for stage in ("short", "read", "sync", "header", "mismatch", "cleanup"):
            with self.subTest(stage=stage):
                drive = Drive(self.tmp)
                real = os.pwrite
                def write(fd, data, at):
                    if at == 0 and bytes(data[:32]) == raw[:32] and stage == "header":
                        real(fd, data[:512], at)
                        raise OSError("header")
                    return real(fd, data, at)
                with open(drive.path, "r+b") as fh, mock.patch.object(os, "pwrite", write), \
                        mock.patch.object(os, "fsync", side_effect=[None, None, OSError("sync"), None] if stage == "sync" else None), \
                        mock.patch.object(os, "pread", side_effect={"short": [b""], "read": [OSError("read")],
                                          "cleanup": OSError("read")}.get(stage), wraps=os.pread), \
                        mock.patch.object(card, "read_back", return_value="0" * 64, wraps=card.read_back) as read:
                    if stage not in ("mismatch", "cleanup"):
                        read.return_value = mock.DEFAULT
                    with self.assertRaises(util.KiwiError) as error:
                        card.write_fd(fh.fileno(), path, len(raw), drive.size)
                self.assertTrue(drive.bytes()[:MB] == bytes(MB))
                self.assertTrue(drive.bytes()[-MB:] == bytes(MB))
                if stage == "cleanup":
                    self.assertIn("may", str(error.exception))

    def test_backup_gpt_before_the_end_of_a_larger_card(self):
        path, raw = image(self.tmp, size=3 * MB, xz=False)
        with open(path, "r+b") as fh:
            fh.seek(-512, os.SEEK_END)
            fh.write(b"EFI PART")
        drive = Drive(self.tmp)
        with open(drive.path, "r+b") as fh, mock.patch.object(card, "read_back", side_effect=OSError("read")), \
                self.assertRaisesRegex(util.KiwiError, "partition table was cleared"):
            card.write_fd(fh.fileno(), path, len(raw), drive.size)
        self.assertEqual(drive.bytes()[len(raw) - 512:len(raw)], bytes(512))

    def test_lost_identity_cannot_start_cleanup(self):
        path, raw = image(self.tmp, xz=False)
        drive = Drive(self.tmp)
        before = drive.bytes()
        calls = []
        def check():
            calls.append(1)
            if len(calls) == 2:
                raise util.KiwiError("cannot identify the card")
        with open(drive.path, "r+b") as fh, self.assertRaises(util.KiwiError):
            card.write_fd(fh.fileno(), path, len(raw), drive.size, check=check)
        self.assertTrue(before == drive.bytes())

    def test_failed_direct_read_cannot_use_cached_bytes(self):
        import stat
        drive = Drive(self.tmp)
        with open(drive.path, "r+b") as fh, mock.patch.object(os, "fstat", return_value=mock.Mock(st_mode=stat.S_IFBLK)), \
                mock.patch.object(os, "preadv", side_effect=OSError("read")), self.assertRaises(OSError):
            card.read_back(fh.fileno(), drive.size)

    def test_a_second_writer_cannot_start(self):
        import fcntl
        path, raw = image(self.tmp, xz=False)
        drive = Drive(self.tmp)
        before = drive.bytes()
        with open(drive.path, "r+b") as first, open(drive.path, "r+b") as second:
            fcntl.flock(first, fcntl.LOCK_EX)
            with self.assertRaisesRegex(util.KiwiError, "another write of it runs: nothing was written"):
                card.write_fd(second.fileno(), path, len(raw), drive.size)
        self.assertEqual(before, drive.bytes())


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
            B + "sda1": {stick.BLOCK: {"Device": b"/dev/sda1\0", "DeviceNumber": os.makedev(8, 1), "Drive": D + "card"}, stick.PART: {},
                         stick.FS: {"MountPoints": [b"/media/lab/OLDBOOT\0"]}},
            D + "card": {stick.DRIVE: {"ConnectionBus": "usb", "Removable": True, "Serial": "C542CARD"}},
            B + "vda": {stick.BLOCK: {"Device": b"/dev/vda\0", "Drive": D + "disk", "Size": 8 << 30, "HintSystem": True}},
        }

    def objects(self):
        return self.tree

    def unmount(self, path):
        self.unmounted.append(path)
        self.tree[path][stick.FS]["MountPoints"] = []

    def open_for_writing(self, path, mode="w"):
        self.opened.append((path, mode))
        if getattr(self, "at_the_dialog", None):
            self.at_the_dialog()
        return os.open(self.target, os.O_RDWR)


def sample(size, name="vm-plain"):
    def edit(devs):
        d = sda(devs)
        d.update(size=size, diskseq="42", boot_id="boot")
        for i, x in enumerate([d] + d["children"]):
            x["maj:min"] = "8:%d" % i
            x.update(ptuuid="table", pttype="dos", partuuid=None, partlabel=None, start=i * 2048, wwn=None)
    return changed(name, edit)


class WriteCommand(unittest.TestCase):
    """card.write: looked at again, then written here (UDisks2) or in a machine (its SSH)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-card-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path, self.raw = image(self.tmp)
        self.drive = Drive(self.tmp)

    def look(self, name="vm-automount", size=None):
        """The lab's lsblk, its card as big as the file drive."""
        return sample(size or self.drive.size, name)

    def test_here_after_the_desktops_automount_is_unmounted(self):
        bus = Bus(self.drive.path, self.drive.size)
        shown = sda(card.drives(*self.look()))
        with mock.patch.object(card, "_check_fd"):
            done = card.write(self.path, CARD, typed="sda", seen_as=shown["seen"], bus=bus, probe=lambda: self.look("vm-plain" if bus.opened else "vm-automount"))
        self.assertEqual(done["raw"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(self.drive.bytes()[:len(self.raw)], self.raw)
        self.assertEqual(bus.unmounted, [Bus.B + "sda1"])
        self.assertEqual(bus.opened, [(Bus.B + "sda", "rw")])

    def test_never_one_that_is_refused_or_not_as_shown(self):
        bus = Bus(self.drive.path, self.drive.size)
        before = self.drive.bytes()
        with self.assertRaisesRegex(util.KiwiError, "Swap in use"):
            card.write(self.path, CARD, typed="sda", bus=bus, probe=lambda: self.look("vm-swap"))
        with self.assertRaisesRegex(util.KiwiError, "not as it was shown"):
            card.write(self.path, CARD, typed="sda", seen_as="0" * 16, bus=bus, probe=self.look)
        with self.assertRaisesRegex(util.KiwiError, "not the file its build made"):
            card.write(self.path, CARD, typed="sda", sha256="ab" * 32, bus=bus, probe=self.look)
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
            card.write(self.path, CARD, typed="sda", seen_as=shown["seen"], bus=bus, probe=lambda: looks.pop(0))
        self.assertEqual(self.drive.bytes(), before)
        bus = Bus(self.drive.path, self.drive.size)

        def swapped():          # (UDisks2 names another drive under the same block device now)
            bus.tree[Bus.B + "sda"][stick.BLOCK]["Drive"] = Bus.D + "other"
        bus.at_the_dialog = swapped
        with self.assertRaisesRegex(util.KiwiError, "another drive now"):
            card.write(self.path, CARD, typed="sda", seen_as=shown["seen"], bus=bus, probe=self.look)
        self.assertEqual(self.drive.bytes(), before)

    def test_a_card_other_than_the_one_its_size_and_serial_said(self):
        bus = Bus(self.drive.path, self.drive.size)
        bus.tree[Bus.D + "card"][stick.DRIVE]["Serial"] = "OTHER1"
        shown = sda(card.drives(*self.look()))
        with self.assertRaisesRegex(util.KiwiError, "another drive now"):
            card.write(self.path, CARD, typed="sda", seen_as=shown["seen"], bus=bus, probe=self.look)
        self.assertEqual(bus.opened, [])

    def test_the_mount_must_still_belong_to_that_partition(self):
        bus = Bus(self.drive.path, self.drive.size)
        bus.tree[Bus.B + "sda1"][stick.BLOCK]["DeviceNumber"] = os.makedev(8, 2)
        with self.assertRaises(util.KiwiError):
            card.write(self.path, CARD, typed="sda", bus=bus, probe=self.look)
        self.assertEqual(bus.unmounted, [])

    def test_wrong_descriptor_or_remount_never_writes(self):
        for fault in ("wrong", "remount", "unmount"):
            bus = Bus(self.drive.path, self.drive.size)
            if fault == "unmount":
                bus.unmount = mock.Mock(side_effect=util.KiwiError("busy"))
            if fault == "remount":
                bus.at_the_dialog = lambda: bus.tree[Bus.B + "sda1"][stick.FS].update(MountPoints=[b"/media/lab/OLDBOOT\0"])
            before = self.drive.bytes()
            shown = sda(card.drives(*self.look()))
            with self.subTest(fault=fault), self.assertRaises(util.KiwiError):
                card.write(self.path, CARD, typed="sda", seen_as=shown["seen"], bus=bus, probe=lambda: self.look("vm-plain" if bus.opened else "vm-automount"))
            self.assertTrue(before == self.drive.bytes())

    def test_changed_in_place_is_stopped_before_the_header(self):
        path, raw = image(self.tmp, xz=False)
        bus = Bus(self.drive.path, self.drive.size)
        def change():
            with open(path, "r+b") as fh:
                fh.write(b"changed")
        bus.at_the_dialog = change
        with mock.patch.object(card, "_check_fd"), self.assertRaisesRegex(util.KiwiError, "image changed"):
            card.write(path, CARD, typed="sda", bus=bus, probe=lambda: self.look("vm-plain" if bus.opened else "vm-automount"))
        self.assertTrue(self.drive.bytes()[:MB] == bytes(MB))

    def test_replacing_the_image_after_its_check_cannot_change_the_bytes(self):
        bus = Bus(self.drive.path, self.drive.size)
        other, _ = image(self.tmp, size=len(self.raw), xz=False, name="other")
        shown = sda(card.drives(*self.look()))
        bus.at_the_dialog = lambda: os.replace(other, self.path)
        with mock.patch.object(card, "_check_fd"):
            done = card.write(self.path, CARD, typed="sda", seen_as=shown["seen"], bus=bus, probe=lambda: self.look("vm-plain" if bus.opened else "vm-automount"))
        self.assertEqual(done["raw"], hashlib.sha256(self.raw).hexdigest())


class Machine:
    """Run the actual receiver as a child. Only the kernel, lsblk and /dev are stood in for. Never run a shell or open a device."""
    def __init__(self, drive, look, change=""):
        self.drive, self.look, self.change = drive, look, change

    def __call__(self, argv, **kw):
        import shlex
        import subprocess
        self.argv = argv
        command = shlex.split(argv[-1])
        assert command[:4] == ["sudo", "sh", "-c", card.PYTHON] and command[4] == "sh" and len(command) == 6
        script = command[5]
        setup = """
import types
sample, target, change = %r, %r, %r
real_open, real_stat, real_fstat = os.open, os.stat, os.fstat
opened = []
def open_card(name, flags):
    assert name == %r and flags & os.O_EXCL and not opened
    fd = real_open(target, os.O_RDWR)
    opened.append(fd)
    return fd
os.open = open_card
os.stat = lambda name: types.SimpleNamespace(st_rdev=os.makedev(8, 0), st_mode=stat.S_IFBLK)
os.fstat = lambda fd: types.SimpleNamespace(st_rdev=os.makedev(8, int(change == 'different')), st_mode=stat.S_IFBLK)
def ioctl(fd, code, *args):
    if code == BLKGETDISKSEQ:
        return struct.pack('=Q', 99 if change == 'generation' or (change == 'replaced' and os.pread(fd, 1, 0) == b'\\0') else 42)
    if code == BLKGETSIZE64:
        return struct.pack('=Q', real_fstat(fd).st_size)
    return bytes(4)
fcntl.ioctl = ioctl
def files(name):
    if change == 'inspection':
        raise OSError('cannot list holders')
    if name == '/proc':
        return ['99999'] if change == 'raw' else []
    if name.endswith('/fd'):
        return ['3']
    if name.endswith('/holders'):
        return ['dm-1'] if change == 'holder' else []
    return ['sda1', 'sda2'] + (['sda3'] if change == 'missing' else [])
os.listdir = files
def contents(name):
    if name == '/proc/swaps':
        if change == 'swap':
            return 'Filename Type Size Used Priority\\n/dev/sda1 partition 1 1 1'
        return 'Filename Type Size Used Priority\\n'
    if name == '/proc/self/mountinfo':
        return '1 2 8:1 / /srv rw - ext4 /dev/sda1 rw' if change == 'mount' else '1 2 9:0 / / rw - ext4 /dev/root rw'
    if name.endswith('/ro'):
        return '1' if change == 'ro' else '0'
    if name.endswith('/dev'):
        return '8:' + (name.split('/')[-2][-1] if name.split('/')[-2][-1].isdigit() else '0')
    raise AssertionError(name)
_contents = contents
_target_probe = lambda: sample
def output(cmd, **kw):
    if cmd[0] == "findmnt":
        return "8:1 /dev/sda1" if change == "findmnt" else "9:0 /dev/root"
    if cmd[0] == "lsblk":
        return "C542CARD"
    raise AssertionError(cmd)
subprocess.check_output = output
if change == 'lie':
    read_back = lambda fd, total: '0' * 64
if change in ('after body', 'during header', 'during reread'):
    import signal
    sync, put, read = os.fsync, os.pwrite, os.preadv
    syncs = []
    def interrupt():
        global change
        change = ''
        signal.raise_signal(signal.SIGHUP)
    def syncing(fd):
        sync(fd)
        syncs.append(fd)
        if change == 'after body' and len(syncs) == 2:
            interrupt()
    def writing(fd, data, at):
        if change == 'during header' and at == 0 and len(syncs) == 2:
            put(fd, data[:512], at)
            interrupt()
        return put(fd, data, at)
    def reading(fd, views, at):
        if change == 'during reread':
            interrupt()
        return read(fd, views, at)
    os.fsync, os.pwrite, os.preadv = syncing, writing, reading
""" % (self.look, self.drive.path, self.change, CARD)
        source, call = script.rsplit("\n_receive()", 1)
        return subprocess.Popen([sys.executable, "-c", source + setup + "\n_receive()" + call], **kw)


class WrittenInAMachine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-card-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path, self.raw = image(self.tmp, xz=False)
        self.drive = Drive(self.tmp)
        self.look = sample(self.drive.size)
        self.d = sda(card.drives(*self.look))

    def send(self, m, **kw):
        return card.write(self.path, CARD, typed="sda", tgt="admin@lime", where="lime", seen_as=self.d["seen"], probe=lambda: self.look, popen=m, **kw)

    def test_sent_over_its_ssh_rest_first_then_its_first_mib_and_read_back_there(self):
        m = Machine(self.drive, self.look)
        done = self.send(m)
        self.assertEqual(done["raw"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(self.drive.bytes()[:len(self.raw)], self.raw)
        self.assertEqual(m.argv[-2], "admin@lime")

    def test_final_checks_leave_the_drive_untouched(self):
        before = self.drive.bytes()
        for change in ("different", "generation", "holder", "inspection", "ro", "mount", "missing", "internal", "size", "serial", "partition", "raw", "swap", "findmnt"):
            with self.subTest(change=change):
                text, links = self.look
                data = json.loads(text)
                d = sda(data["blockdevices"])
                if change == "internal":
                    d.update(tran="sata", rm=False)
                if change == "size":
                    d["size"] += MB
                if change == "serial":
                    d["serial"] = "changed"
                if change == "partition":
                    d["children"][0]["partuuid"] = "different"
                m = Machine(self.drive, (json.dumps(data), links), change)
                with mock.patch("kiwiserver.remote.run") as recovery, self.assertRaisesRegex(util.KiwiError, "[Nn]othing was written"):
                    self.send(m)
                recovery.assert_not_called()
                self.assertEqual(before, self.drive.bytes())

    def test_cleanup_never_reopens_a_name(self):
        with mock.patch("kiwiserver.remote.run") as recovery:
            with self.assertRaisesRegex(util.KiwiError, "does not read back as written"):
                self.send(Machine(self.drive, self.look, "lie"))
            recovery.assert_not_called()
        self.assertEqual(self.drive.bytes()[:MB], bytes(MB))

    def test_media_change_stops_even_cleanup(self):
        with mock.patch("kiwiserver.remote.run") as recovery, self.assertRaisesRegex(util.KiwiError, "may"):
            self.send(Machine(self.drive, self.look, "replaced"))
        recovery.assert_not_called()
        self.assertTrue(self.drive.bytes()[MB:] == b"\xa5" * (5 * MB))

    def test_receiver_checks_network_ownership_and_framing(self):
        before = self.drive.bytes()
        with self.assertRaisesRegex(util.KiwiError, "network"):
            card.write_on("lime", self.d, self.path, len(self.raw), known={CARD: "fig"}, popen=Machine(self.drive, self.look))
        self.assertTrue(before == self.drive.bytes())
        for fault in ("short", "extra", "digest"):
            with self.subTest(fault=fault):
                def source():
                    yield self.raw[:-512] if fault == "short" else self.raw
                    return ("1" * 64 if fault == "digest" else hashlib.sha256(self.raw).hexdigest()) + ("x" if fault == "extra" else "")
                with self.assertRaises(util.KiwiError):
                    card.write_on("lime", self.d, source(), len(self.raw), typed="sda", popen=Machine(self.drive, self.look))
                self.assertTrue(self.drive.bytes()[:MB] == bytes(MB))

    def test_hangup_after_body_during_header_and_during_reread(self):
        for stage in ("after body", "during header", "during reread"):
            with self.subTest(stage=stage):
                self.drive = Drive(self.tmp)
                with mock.patch("kiwiserver.remote.run") as recovery, self.assertRaises(util.KiwiError):
                    self.send(Machine(self.drive, self.look, stage))
                recovery.assert_not_called()
                self.assertTrue(self.drive.bytes()[:MB] == bytes(MB))
                self.assertTrue(self.drive.bytes()[-MB:] == bytes(MB))

    def test_a_machine_without_python3_writes_nothing_and_says_so(self):
        import subprocess
        before = self.drive.bytes()
        def popen(argv, **kw):          # (the machine's sh, with no python3 on its PATH)
            self.assertIn(shlex.quote(card.PYTHON), argv[-1])
            return subprocess.Popen(["/bin/sh", "-c", card.PYTHON, "sh", "x"], env={"PATH": "/nonexistent"}, **kw)
        with self.assertRaises(util.KiwiError) as said:
            self.send(popen)
        self.assertEqual(str(said.exception), "python3 is not installed there: nothing was written")
        self.assertTrue(before == self.drive.bytes())

    def test_a_refusal_there_says_nothing_was_written_once(self):
        before = self.drive.bytes()
        with self.assertRaises(util.KiwiError) as said:
            card.write_on("lime", dict(self.d, seen="0" * 16), self.path, len(self.raw), popen=Machine(self.drive, self.look))
        self.assertIn("is not as it was shown", str(said.exception))
        self.assertEqual(str(said.exception).lower().count("nothing was written"), 1)
        self.assertTrue(before == self.drive.bytes())

    def test_a_mount_is_the_partitions_by_the_mount_table(self):
        part = {"name": "sda1", "number": "8:1"}
        table = ("36 25 0:45 / /media/lab/MY\\040CARD rw - btrfs /dev/sda1 rw\n"      # (Btrfs: its own device number)
                 "37 25 8:1 / /media/lab/OLDBOOT rw - vfat /dev/sda1 rw\n"
                 "38 25 8:2 / /media/lab/OTHER rw - vfat /dev/sda2 rw\n")
        with mock.patch.object(card, "_contents", return_value=table):
            self.assertTrue(card._mounted_from("/media/lab/MY CARD", part))
            self.assertTrue(card._mounted_from("/media/lab/OLDBOOT", part))
            self.assertFalse(card._mounted_from("/media/lab/OTHER", part))
            self.assertFalse(card._mounted_from("/media/lab/GONE", part))

    def test_a_lost_connection_does_not_authorize_recovery(self):
        import io
        p = mock.Mock(stdin=io.BytesIO(), stdout=io.BytesIO(b"kiwi-card start\n"), stderr=io.BytesIO())
        p.wait.return_value = 255
        with mock.patch("kiwiserver.remote.run") as recovery, self.assertRaisesRegex(util.KiwiError, "may be half written"):
            self.send(lambda *a, **k: p)
        recovery.assert_not_called()

    def test_source_error_closes_the_pipe_before_waiting(self):
        import io
        p = mock.Mock(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        def wait(timeout=None):
            self.assertTrue(p.stdin.closed)
            self.assertIsNotNone(timeout)
            return 1
        p.wait.side_effect = wait
        with mock.patch.object(card, "image_chunks", side_effect=OSError("read")), self.assertRaises(util.KiwiError):
            card.write_on("lime", self.d, self.path, len(self.raw), popen=lambda *a, **k: p)
        p.wait.assert_called_once()

    def test_a_stuck_receiver_is_killed_after_a_source_error(self):
        import io
        import subprocess
        p = mock.Mock(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        p.wait.side_effect = [subprocess.TimeoutExpired("ssh", 60), 1]
        with mock.patch.object(card, "image_chunks", side_effect=OSError("read")), self.assertRaisesRegex(util.KiwiError, "may be half written"):
            card.write_on("lime", self.d, self.path, len(self.raw), popen=lambda *a, **k: p)
        self.assertTrue(p.stdin.closed)
        self.assertEqual(p.wait.call_args_list, [mock.call(timeout=60), mock.call(timeout=10)])
        p.kill.assert_called_once()


if __name__ == "__main__":
    unittest.main()
