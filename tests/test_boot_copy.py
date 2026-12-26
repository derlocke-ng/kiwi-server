"""The network backup on each machine's boot partition (backlog 365, piece 3; docs/design/emergency-recovery.md): the same
file as the offsite host gets, one copy, only where /boot is a partition of its own and keeps room for the system's updates,
a read-only /boot written in a mount namespace of its own. The machine side runs here against a folder that stands in for
/boot, with findmnt, unshare and mount stood in for; tests/drills/boot-copy-vm.sh proves it on Fedora CoreOS and Debian."""
import os
import shutil
import subprocess
import unittest
from unittest import mock

import yaml

from kiwiserver import backup, cli, config, emergency, remote, store as storemod
from test_kiwiserver import StoreBase, have, write

AGE = have("age") and have("age-keygen")
NAME = "20261226T030000Z.age"
STUBS = {
    "findmnt": '#!/bin/sh\n[ -n "${FAKE_MNT:-}" ] && echo "$FAKE_MNT"\nexit 0\n',
    "unshare": '#!/bin/sh\necho "unshare $1 $2 $3" >> "$FAKE_LOG"\nshift 3\nexec "$@"\n',
    "mount": '#!/bin/sh\necho "mount $*" >> "$FAKE_LOG"\n[ -z "${FAKE_RO:-}" ]\n',
}


class Machine:
    """A machine as backup.store_boot meets it: the script with sh, here, against a folder in place of /boot."""
    def __init__(self, tmp, mnt="ext4 rw,relatime", ro=False, sent=None):
        self.boot, self.work, self.bin, self.log = (os.path.join(tmp, d) for d in ("boot", "work", "stubs", "log"))
        for d in (self.boot, self.work, self.bin):
            os.makedirs(d, exist_ok=True)
        for name, text in STUBS.items():
            write(os.path.join(self.bin, name), text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], FAKE_MNT=mnt, FAKE_LOG=self.log,
                        FAKE_RO="1" if ro else "")
        self.sent, self.scripts = sent, []

    def __call__(self, tgt, script, data, runner, timeout=None):
        self.scripts.append((tgt, timeout))
        r = subprocess.run(["sh", "-c", script], input=self.sent if self.sent is not None else data, env=self.env,
                           capture_output=True, timeout=60)
        self.err = r.stderr.decode(errors="replace")
        if r.returncode:
            raise backup.KiwiError("exit %d: %s" % (r.returncode, self.err))
        return r.stdout

    def store(self, data, name=NAME, **over):
        with mock.patch.object(backup, "BOOT", self.boot), mock.patch.object(backup, "BOOT_WORK", self.work), \
                mock.patch.object(remote, "run", self), mock.patch.multiple(backup, **over) if over else _nothing():
            return backup.store_boot(data, "core@192.0.2.5", name)

    def folder(self):
        d = os.path.join(self.boot, backup.BOOT_FOLDER)
        return sorted(os.listdir(d)) if os.path.isdir(d) else None

    def said(self):
        return open(self.log).read() if os.path.exists(self.log) else ""


class _nothing:
    def __enter__(self):
        return None

    def __exit__(self, *_a):
        return False


class TestOnTheMachine(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="kiwi-boot-copy-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_one_copy_the_newest_root_only_and_nothing_half_written_left(self):
        m = Machine(self.tmp)
        self.assertEqual(m.store(b"first", "20261224T030000Z.age"), ("kept", "20261224T030000Z.age"))
        write(os.path.join(m.boot, backup.BOOT_FOLDER, ".incoming.Ab12Cd"), "cut off by a power cut")
        self.assertEqual(m.store(b"second"), ("kept", NAME))
        self.assertEqual(m.folder(), [NAME])
        d = os.path.join(m.boot, backup.BOOT_FOLDER)
        self.assertEqual(open(os.path.join(d, NAME), "rb").read(), b"second")
        self.assertEqual((oct(os.stat(d).st_mode & 0o777), oct(os.stat(os.path.join(d, NAME)).st_mode & 0o777)), ("0o700", "0o600"))
        self.assertEqual(m.scripts[-1], ("core@192.0.2.5", backup.BOOT_TIMEOUT))
        self.assertEqual(os.listdir(m.work), ["kiwi-boot-copy.lock"])           # (what waited in /run is gone)
        # an older one that comes late does not replace the newer one
        self.assertEqual(m.store(b"late", "20261225T030000Z.age"), ("kept", NAME))
        self.assertEqual(m.folder(), [NAME])
        self.assertEqual(m.said(), "")                                          # (a writable /boot: no namespace, no remount)

    def test_no_boot_partition_of_its_own_nothing_is_written(self):
        for mnt in ("", "tmpfs rw,nosuid", "overlay rw", "btrfs rw,subvol=/root"):
            m = Machine(os.path.join(self.tmp, str(len(mnt))), mnt)
            self.assertEqual(m.store(b"x"), ("none", ""), mnt)
            self.assertIsNone(m.folder())

    def test_the_system_keeps_its_room_and_ours_goes_first(self):
        m = Machine(self.tmp)
        m.store(b"old", "20261224T030000Z.age")
        self.assertEqual(m.store(b"new", BOOT_ROOM=1 << 60), ("full", ""))
        self.assertEqual(m.folder(), [])                                        # the old one too: the room is the system's
        m.store(b"old", "20261224T030000Z.age")
        with open(os.path.join(m.boot, "initramfs.img"), "wb") as f:           # the biggest file of the system counts
            f.truncate(1 << 40)
        self.assertEqual(m.store(b"new"), ("full", ""))
        self.assertEqual(m.folder(), [])

    def test_on_ostrees_boot_partition_its_rollback_is_its_room(self):
        m = Machine(self.tmp)
        os.makedirs(os.path.join(m.boot, "ostree", "fedora-coreos-0a1b"))
        os.makedirs(os.path.join(m.boot, "loader.1", "entries"))
        os.symlink("loader.1", os.path.join(m.boot, "loader"))
        with open(os.path.join(m.boot, "ostree", "fedora-coreos-0a1b", "initramfs.img"), "wb") as f:
            f.truncate(1 << 40)                                                 # (not counted: ostree drops its rollback's)
        self.assertEqual(m.store(b"x"), ("kept", NAME))
        self.assertEqual(m.store(b"x", BOOT_ROOM_OSTREE=1 << 60), ("full", ""))
        self.assertEqual(m.folder(), [])

    def test_a_read_only_boot_partition_is_written_in_a_namespace_of_its_own(self):
        m = Machine(self.tmp, "ext4 ro,seclabel,relatime")
        self.assertEqual(m.store(b"x"), ("kept", NAME))
        self.assertEqual(m.said().splitlines(), ["unshare -m --propagation private", "mount -o remount,rw " + m.boot])
        m = Machine(os.path.join(self.tmp, "2"), "ext4 ro,relatime", ro=True)  # it cannot be written: nothing is
        self.assertEqual(m.store(b"x"), ("read-only", ""))
        self.assertIsNone(m.folder())

    def test_what_came_cut_short_or_changed_is_not_written(self):
        m = Machine(self.tmp, sent=b"y")
        self.assertEqual(m.store(b"x"), ("changed", ""))
        self.assertIsNone(m.folder())

    def test_too_large_goes_nowhere_and_a_name_is_a_time(self):
        m = Machine(self.tmp)
        self.assertEqual(m.store(b"x" * 9, BOOT_MOST=8), ("too-large", ""))
        self.assertEqual(m.scripts, [])
        with self.assertRaises(backup.KiwiError):
            m.store(b"x", "../../etc/passwd")
        self.assertEqual(m.scripts, [])

    def test_the_stick_finds_the_newest(self):
        d = os.path.join(self.tmp, "mnt", backup.BOOT_FOLDER)
        self.assertIsNone(backup.boot_newest(os.path.join(self.tmp, "mnt")))
        for n in ("20261224T030000Z.age", "20261225T030000Z.age", "notes.txt", ".incoming.Ab12Cd"):
            write(os.path.join(d, n), "x")
        write(os.path.join(d, "20261226T030000Z.age"), "")                     # (empty: a write cut off)
        self.assertEqual(backup.boot_newest(os.path.join(self.tmp, "mnt")), os.path.join(d, "20261225T030000Z.age"))
        os.symlink(os.path.join(d, "20261224T030000Z.age"), os.path.join(d, "20261227T030000Z.age"))
        self.assertEqual(backup.boot_newest(os.path.join(self.tmp, "mnt")), os.path.join(d, "20261225T030000Z.age"))


@unittest.skipUnless(AGE, "age not installed")
class TestFromTheController(StoreBase):
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        raw = yaml.safe_load(open(self.f.path))
        raw["hosts"] = {"a": {}, "b": {}, "c": {}}
        with open(self.f.path, "w") as f:
            yaml.safe_dump(raw, f)
        self.fleet = config.Fleet.load(self.f.path)

    def backup_to(self, *hosts, reach=None, boot=None):
        stored, booted = [], []

        def store_remote(data, tgt, name, keep=10):
            if reach and tgt not in reach:
                raise backup.KiwiError("ssh: connect to host %s: No route to host" % tgt)
            stored.append(tgt)
            return [name]

        def store_boot(data, tgt, name):
            booted.append((tgt, name, data))
            return (boot or {}).get(tgt, ("kept", name))
        with mock.patch.object(backup, "store_remote", store_remote), mock.patch.object(backup, "store_boot", store_boot), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name), \
                mock.patch.object(cli, "copy_login", lambda *_a: None), mock.patch.object(cli, "offsite_copies", lambda *_a: []):
            rc, out, err = self.run_cli("backup", self.f.path, *hosts)
        return rc, out, err, stored, booted

    def test_every_machine_that_got_it_gets_it_on_its_boot_partition_encrypted_whole(self):
        rc, out, err, stored, booted = self.backup_to("a", "b", "c", reach={"a", "c"})
        self.assertEqual(rc, 1, out + err)                                     # (b was not reached: that one fails as before)
        self.assertEqual(stored, ["a", "c"])
        self.assertEqual([t for t, _n, _d in booted], ["a", "c"])              # never one that did not get the network backup
        self.assertEqual(len({d for _t, _n, d in booted}), 1)                  # (encrypted once, the same file for each)
        tgt, name, wrapped = booted[0]
        self.assertTrue(backup.OFFSITE_NAME.fullmatch(name))
        for seen in (b"MANIFEST", b"secrets.recipients", b"kiwi-server", b"fleet.yaml"):
            self.assertNotIn(seen, wrapped)
        inner = backup.from_offsite(wrapped, self.recovery)
        self.assertEqual(backup.read_copy(inner)[0]["fleet"], "fleet.yaml")
        self.assertIn("a: the network backup on its boot partition too (%s)" % name, out)
        state = cli.fleet_state(self.fleet)
        self.assertEqual([cli.boot_copy_of(state, n) for n in "abc"], [name, "", name])     # (noted: a machine that leaves keeps it)

    def test_what_did_not_work_there_is_a_warning_and_no_boot_partition_says_nothing(self):
        first = self.backup_to("a", "b", "c")[4][0][1]
        rc, out, err, stored, booted = self.backup_to("a", "b", "c", boot={"a": ("full", ""), "b": ("none", ""), "c": ("failed", "")})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(stored, ["a", "b", "c"])
        self.assertIn("a: the network backup is not on its boot partition: its boot partition has too little room left", err)
        self.assertIn("c: the network backup is not on its boot partition: it could not be written there", err)
        self.assertNotIn("b: the network backup on its boot", out + err)
        # full: none kept there now; none: no boot partition (any more); failed: what it held before, as far as anyone knows
        self.assertEqual([cli.boot_copy_of(cli.fleet_state(self.fleet), n) for n in "abc"], ["", "", first])
        self.assertNotIn("b: the network backup is not on its boot", out + err)
        with mock.patch.object(backup, "store_boot", side_effect=backup.KiwiError("core@b did not answer within 120 s")), \
                mock.patch.object(backup, "store_remote", lambda *_a, **_k: ["x"]), mock.patch.object(cli, "copy_login", lambda *_a: None), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name), mock.patch.object(cli, "offsite_copies", lambda *_a: []):
            rc, out, err = self.run_cli("backup", self.f.path, "a")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("a: the network backup is not on its boot partition: it could not be written there: core@b did not answer", err)

    def test_the_two_parts_open_it(self):
        st = storemod.Store.for_fleet(self.f.path)
        made = emergency.make(st.pq())
        st.take_emergency(made.public, made.copy_key)
        _rc, _out, _err, _stored, booted = self.backup_to("a")
        identity = emergency.from_parts(made.parts[1:], made.pq)
        inner = backup.from_offsite(booted[0][2], identity)
        backup.open_copy(inner, identity, emergency=True)                      # (its second signature checked)

    def test_after_a_render_too_where_backup_hosts_names_them(self):
        raw = yaml.safe_load(open(self.f.path))
        raw["defaults"]["backup"] = {"hosts": ["a", "b"]}
        with open(self.f.path, "w") as f:
            yaml.safe_dump(raw, f)
        booted = []
        with mock.patch.object(backup, "store_remote", lambda *_a, **_k: ["x"]), \
                mock.patch.object(backup, "store_boot", lambda data, tgt, name: booted.append(tgt) or ("kept", name)), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name), \
                mock.patch.object(cli, "copy_login", lambda *_a: None), mock.patch.object(cli, "offsite_copies", lambda *_a: []):
            cli.auto_backup(config.Fleet.load(self.f.path))
        self.assertEqual(booted, ["a", "b"])


if __name__ == "__main__":
    unittest.main()
