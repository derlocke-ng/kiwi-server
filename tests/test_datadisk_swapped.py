"""Data disks when something is not as it was (docs/design/disks.md): another disk at the same place or in the same port, a
disk taken out of the settings and put back, a rotation, install media. No disk is written that nobody named, and no key or
LUKS password goes while a disk may need it. The scripts run for real against the stand-ins of test_datadisk_keys.py; on real
disks: tests/drills/data-disk-vm.py."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import fake_token
import test_datadisk_keys as keys
import test_kiwiserver
from test_kiwiserver import write
from kiwiserver import atrest, cli, config, datadisk, luks, remote, roles as rolesmod, tangkeys, unlock, util
from kiwiserver.targets.debian import install as debian
from kiwiserver.util import KiwiError

PW, OLD, URL, TREE = keys.PW, keys.OLD, keys.URL, keys.TREE


class Machine(keys.OnTheMachine):
    def setUp(self):
        super().setUp()
        self.at = self.p("data")
        os.makedirs(os.path.join(self.t, "port"))

    def set(self, **more):
        s = json.loads(util.read_text(self.state))
        s.update(more)
        write(self.state, json.dumps(s))

    def restart(self, *there):
        """The machine starts with these disks in it (none named: all of them)."""
        for f in os.listdir(os.path.join(self.t, "mapper")):
            os.remove(os.path.join(self.t, "mapper", f))
        s = json.loads(util.read_text(self.state))
        for dev, d in s["disks"].items():
            d.update(open=None, mounted=None, gone=bool(there) and os.path.basename(dev) not in there)
        write(self.state, json.dumps(s))

    def role(self, name, way="tang", at=None, dev=None):
        at = at or self.at
        return self.run_role([(dev or self.dev(name), at, "xfs", bool(way))], {at: way} if way else {})

    def port(self, name):
        """A name of a port (by-path), and the disk that is in it now."""
        path = os.path.join(self.t, "port", "ata-1")
        if os.path.islink(path):
            os.unlink(path)
        os.symlink(self.dev(name), path)
        return path

    def none(self):
        """An apply after the last data disk was taken out of the settings."""
        script = "set -euo pipefail\n" + "\n".join(rolesmod.no_mount_lines()).replace("$etc/kiwi-server/disks", os.path.join(self.t, "keys")) + "\nks_data_mounts\n"
        r = subprocess.run(["bash", "-c", script], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def untouched(self, name, was):
        self.assertEqual({k: v for k, v in self.disk(name).items() if k not in ("open", "mounted", "gone")},
                         {k: v for k, v in was.items() if k not in ("open", "mounted", "gone")})


class TestWhichDiskItWas(Machine):
    """An apply notes which disk each data disk is, so that an erase tells a copy of it from it (backlog 516)."""

    def devices(self):
        path = os.path.join(self.t, "keys", "devices")
        return util.read_text(path) if os.path.exists(path) else None

    def hardware(self, **ids):
        """What lsblk says of each disk: its serial number, its WWN and its partition's id. The one that is open at the mount point stands on `opened`."""
        opened = ids.pop("opened", None)
        rows = "".join("  %s) echo 'NAME=\"x1\" TYPE=\"part\" SERIAL=\"\" WWN=\"\" PARTUUID=\"%s\"'; echo 'NAME=\"x\" TYPE=\"disk\" SERIAL=\"%s\" WWN=\"%s\" PARTUUID=\"\"' ;;\n" % (
            "*/mapper/*" if n == "mapper" else self.dev(n), x[2] if len(x) > 2 else "p1", x[0], x[1]) for n, x in (dict(ids, mapper=ids[opened]) if opened else ids).items())
        write(os.path.join(self.t, "bin", "lsblk"), "#!/bin/bash\ncase ${!#} in\n%s  *) exit 1 ;;\nesac\n" % rows)
        os.chmod(os.path.join(self.t, "bin", "lsblk"), 0o755)

    def noted(self):
        name, uuid, which = self.devices().split()
        self.assertEqual((name, uuid), ("kiwi-data" + self.at.replace("/", "-"), self.disk("a")["uuid"]))
        return which

    def test_its_wwn_else_its_serial_number_and_its_partition(self):
        """No two of these are one disk, however alike what they say of themselves is."""
        self.put(a={})
        self.hardware(a=("", ""), opened="a")                   # (one that never said a number has no line)
        self.assertEqual((self.role("a").returncode, self.devices()), (0, None))
        seen = []
        for ids in (("WD 1/2", "0x5000c500"), ("WD 1/2", ""), ("WD_1_2", ""), ("0x5000c500", ""), ("WD 1/2", "0x5000c500", "p2")):
            self.hardware(a=ids, opened="a")
            r = self.role("a")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            seen.append(self.noted())
        self.assertEqual(len(set(seen)), 5, seen)
        self.hardware(a=("another serial number", "0x5000c500"), opened="a")
        self.assertEqual(self.role("a").returncode, 0)
        self.assertEqual(self.noted(), seen[0])                 # (its WWN says it)

    def test_a_disk_that_does_not_say_it_now_keeps_its_line(self):
        self.put(a={})
        self.hardware(a=("S1", ""), opened="a")
        self.assertEqual(self.role("a").returncode, 0)
        was = self.noted()
        for now in ({}, {"a": ("", ""), "opened": "a"}):        # (lsblk fails; it answers without a number)
            self.hardware(**now)
            r = self.role("a")
            self.assertEqual((r.returncode, self.devices() and self.noted()), (0, was), r.stdout + r.stderr)
        self.none()
        self.assertIsNone(self.devices())

    def test_the_disk_that_is_open_is_noted_not_a_copy_that_came_since(self):
        self.put(a={})
        self.hardware(a=("S1", ""), opened="a")
        self.assertEqual(self.role("a").returncode, 0)
        was = self.noted()
        self.hardware(a=("the copy", ""), old=("S1", ""), opened="old")      # (its LUKS id leads to the copy by now)
        self.assertEqual(self.role("a").returncode, 0)
        self.assertEqual(self.noted(), was)

    def test_a_disk_without_encryption_has_no_line(self):
        self.put(a={}, b={"fs": "ext4"})
        self.hardware(a=("S1", ""), b=("S2", ""), opened="a")
        other = self.at + "-b"
        r = self.run_role([(self.dev("a"), self.at, "xfs", True), (self.dev("b"), other, "ext4", False)], {self.at: "tang"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.noted())                           # (one line, the encrypted one's)


class TestTheKeyOfTheRightDisk(Machine):
    """With Tang servers the machine makes a new disk's key itself, and until the control node has seen the disk it is the only one."""

    def test_an_empty_disk_in_the_place_of_a_bound_one(self):
        self.put(a={}, b={})
        self.assertEqual(self.role("a").returncode, 0)
        self.assertEqual(self.run_slots([(self.at, "tang", "-")])[self.at][-1], "bound")
        self.restart("b")
        r = self.role("b")
        self.assertEqual((r.returncode, self.disk("b")["mounted"]), (0, self.at), r.stdout)
        self.assertTrue(self.opens("b", util.read_bytes(self.key_file(self.at))))
        for f in os.listdir(os.path.join(self.t, "keys")):                      # and it is no other disk's
            if f == self.disk("a")["uuid"] + ".key":
                self.assertFalse(self.opens("b", util.read_bytes(os.path.join(self.t, "keys", f))))
        self.restart("b")
        self.assertEqual(self.role("b").returncode, 0)

    def test_the_key_of_a_disk_that_was_taken_out_of_the_settings_stays_its_own(self):
        self.put(a={}, b={})
        self.assertEqual(self.role("a").returncode, 0)                          # (the control node never came to it)
        self.none()
        self.restart("b")
        self.assertEqual(self.role("b").returncode, 0)
        self.assertEqual(self.run_slots([(self.at, "tang", "-")])[self.at][-1], "bound")      # the other one's key goes, with its key slot
        self.restart("a")
        r = self.role("a")
        self.assertEqual((r.returncode, self.disk("a")["mounted"]), (0, self.at), r.stdout)

    def test_the_key_of_a_disk_that_no_table_ever_named(self):
        """The apply ended at the disk after it, before the table was written."""
        self.put(a={}, b={}, c={"content": "a volume without a header"})
        two = self.p("data2")
        r = self.run_role([(self.dev("a"), self.at, "xfs", True), (self.dev("c"), two, "xfs", True)], {self.at: "tang", two: "tang"})
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.disk("a")["mounted"], self.at)
        self.restart("b")
        self.assertEqual(self.role("b").returncode, 0)
        self.assertEqual(self.run_slots([(self.at, "tang", "-")])[self.at][-1], "bound")
        self.restart("a")
        r = self.role("a")
        self.assertEqual((r.returncode, self.disk("a")["mounted"]), (0, self.at), r.stdout)

    def test_nothing_of_a_key_is_left_once_the_disk_is_bound(self):
        self.put(a={})
        self.assertEqual(self.role("a").returncode, 0)
        self.assertEqual(self.run_slots([(self.at, "tang", "-")])[self.at][-1], "bound")
        self.assertEqual(sorted(os.listdir(os.path.join(self.t, "keys"))), ["details", "table"])


class TestAnotherDiskAtThePlace(Machine):
    def test_another_disk_is_still_in_use_there(self):
        """The settings name another disk at the place of one that is open and mounted: its volume passed for the new disk's,
        and the new one, just encrypted, never got its filesystem."""
        for name, new in (("empty", {}), ("with a filesystem", {"fs": "xfs", "fs_uuid": "1-2"}), ("in LUKS", {"slots": [PW]})):
            with self.subTest(name):
                self.set(disks={}, busy=False)
                self.put(a={}, b=new)
                for f in os.listdir(os.path.join(self.t, "mapper")) + [os.path.join(self.t, "keys", x) for x in os.listdir(os.path.join(self.t, "keys"))]:
                    os.remove(os.path.join(self.t, "mapper", f))
                self.assertEqual(self.role("a").returncode, 0)
                table = util.read_text(os.path.join(self.t, "keys", "table"))
                self.set(busy=True)
                was, a = self.disk("b"), self.disk("a")
                r = self.role("b")
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("another disk is still in use at %s" % self.at, r.stdout)
                self.assertEqual((self.disk("b"), self.disk("a")), (was, a))
                self.assertEqual(util.read_text(os.path.join(self.t, "keys", "table")), table)

    def test_another_disk_that_nothing_uses_gives_way(self):
        self.put(a={}, b={})
        self.assertEqual(self.role("a").returncode, 0)
        was = self.disk("a")
        r = self.role("b")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((self.disk("b")["fs"], self.disk("b")["mounted"], self.disk("a")["mounted"]), ("xfs", self.at, None))
        self.untouched("a", was)

    def test_another_disk_in_the_port(self):
        """A disk without a serial number is named by its port. Another one there at a later apply is not that disk."""
        for way in ("tang", "file", ""):
            for new in ({}, {"fs": "xfs", "fs_uuid": "9-9"}, {"slots": [PW]}):
                with self.subTest(way=way, new=new):
                    self.set(disks={})
                    for d in ("mapper", "keys"):
                        shutil.rmtree(os.path.join(self.t, d))
                        os.mkdir(os.path.join(self.t, d))
                    self.put(a={}, b=dict(new))
                    if way == "file":
                        self.key_file(self.at, "key-from-the-seed")
                    self.assertEqual(self.role("a", way, dev=self.port("a")).returncode, 0)
                    self.restart("b")
                    was = self.disk("b")
                    r = self.role("b", way, dev=self.port("b"))
                    self.assertNotEqual(r.returncode, 0, r.stdout)
                    self.assertIn("is another disk now", r.stdout)
                    self.assertEqual(self.disk("b"), was)
                    self.restart("a")
                    self.assertEqual(self.role("a", way, dev=self.port("a")).returncode, 0)        # the right one again
                    self.assertEqual(self.disk("a")["mounted"], self.at)

    def test_a_disk_in_a_port_is_mounted_at_boot_by_what_is_on_it(self):
        self.put(a={}, b={})
        dev = self.port("a")
        self.assertEqual(self.role("a", "", dev=dev).returncode, 0)
        self.assertNotIn(dev, self.etc("fstab"))
        self.assertIn("UUID=%s %s auto" % (self.disk("a")["fs_uuid"], self.at), self.etc("fstab"))
        self.assertEqual(self.role("b", "", at=self.p("data2")).returncode, 0)
        self.assertIn("%s %s auto" % (self.dev("b"), self.p("data2")), self.etc("fstab"))      # one named by its serial number: by that

    def test_two_disks_with_one_uuid(self):
        self.put(a={"fs": "ext4", "fs_uuid": "1-2"}, b={"fs": "ext4", "fs_uuid": "1-2"})
        write(os.path.join(self.t, "bin", "findfs"), "#!/bin/sh\necho %s\n" % self.dev("a"))
        r = self.run_role([("UUID=1-2", self.at, "", False)], {})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("two disks have UUID=1-2", r.stdout)
        self.assertIsNone(self.disk("a")["mounted"])


class TestAPlace(Machine):
    def test_what_a_killed_apply_left_there_does_not_stop_the_next(self):
        """ks_place: a bind mount of its own was left; rmdir failed then, and every apply after it."""
        self.put(a={})
        seen = os.path.join(self.t, "place")
        os.makedirs(seen)
        s = json.loads(util.read_text(self.state))
        s["left"] = [seen]
        write(self.state, json.dumps(s))
        r = self.role("a")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(util.read_text(self.state))["left"], [])

    def test_a_folder_right_under_the_root(self):
        """Its parent is /, not nothing: the files on the system disk below it were hidden, and it was not protected."""
        lines = "\n".join(rolesmod.PLACE_LINES)
        for at, up in (("/data", "/"), ("/mnt/data", "/mnt")):
            r = subprocess.run(["bash", "-c", "findmnt() { return 1; }; install() { :; }; mkdir() { :; }; mount() { echo \"$2 on $3\"; return 1; }; rmdir() { :; }\n"
                                "f() {\n%s\n[[ -d ${1%%/*}/ ]]; ks_place +i $1 x; }; f %s" % (lines.replace("[[ -d $2 ]]", "true"), at)], env=self.env, capture_output=True, text=True)
            self.assertEqual(r.stdout.split(" on ")[0], up, r.stderr)

    def test_a_dot_in_a_place_is_a_dot(self):
        """`grep "^… /mnt/data.1 "` found /mnt/dataX1 too: the folder of a disk that left stayed closed, and a locked disk was passed over."""
        one, two = self.p("data.1"), self.p("dataX1")
        self.put(a={}, b={"slots": [PW]})
        self.table((two, "uuid-other", "tang"))
        r = subprocess.run(["sh", "-c", self.here(unlock.OPEN_DATA_SCRIPT)], input="%s\n0\n%s %s\n" % (PW, one, self.dev("b")), env=self.env, capture_output=True, text=True)
        self.assertIn("data %s opened 0" % one, r.stdout, r.stderr)


class TestTheWayChanges(Machine):
    def test_from_tang_servers_to_a_key_file_before_the_disk_has_the_key(self):
        """The machine's pieces bring the key file and nothing puts the key on the disk before an apply over SSH: the file opened
        nothing, and /etc/crypttab named it."""
        self.put(a={"slots": [PW]})
        self.table((self.at, "uuid-a", "tang"))
        self.assertEqual(self.run_slots([(self.at, "tang", "-")])[self.at][-1], "bound")
        s = json.loads(util.read_text(self.state))
        s["disks"][self.dev("a")]["fs"] = "xfs"
        write(self.state, json.dumps(s))
        bundle = os.path.join(self.t, "pieces")
        write(os.path.join(bundle, "kiwi", "disks", unlock.data_name(self.at) + ".key"), "key-from-the-seed")
        r = self.run_role([(self.dev("a"), self.at, "xfs", True)], {self.at: "file"}, bundle=bundle)
        self.assertEqual((r.returncode, self.disk("a")["mounted"]), (0, self.at), r.stdout)
        self.assertNotIn("kiwi-data", self.etc("crypttab"))
        self.assertFalse(os.path.exists(self.key_file(self.at)))
        self.assertIn(" tang\n", util.read_text(os.path.join(self.t, "keys", "table")))
        said = self.run_slots([(self.at, "file", util.b64("key-from-the-seed"))], tree=None)
        self.assertEqual(said[self.at][-1], "file")
        r = self.run_role([(self.dev("a"), self.at, "xfs", True)], {self.at: "file"}, bundle=bundle)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("kiwi-data", self.etc("crypttab"))
        self.assertIn(" file\n", util.read_text(os.path.join(self.t, "keys", "table")))


class TestWhatIsFormattedAgain(Machine):
    def note(self, *lines):
        write(os.path.join(self.t, "keys", unlock.data_name(self.at) + ".making"), "".join(x + "\n" for x in lines))

    def test_a_cut_encryption_leaves_nothing_behind_the_first_megabytes(self):
        """The note of an encryption that was cut off, and data where that never writes: somebody used the disk since."""
        for where, again in (("3", True), ("50", False)):
            with self.subTest(where):
                self.put(a={"size": 100, "blocks": {where: "words of somebody"}})
                self.note("luks 0000-1", "on %d %s" % (100 * 1048576, self.dev("a")))
                was = self.disk("a")
                r = self.role("a")
                self.assertEqual(r.returncode == 0, again, r.stdout)
                if not again:
                    self.assertIn("is not empty and has no filesystem kiwi-server knows: nothing was done to it", r.stdout)
                    self.assertEqual(self.disk("a"), was)

    def test_the_note_goes_when_the_disk_leaves_the_settings(self):
        """Its formatting was cut off, it was taken out of the settings, and somebody wrote to it: that is nothing half-made."""
        def other():
            r = self.role("b", at=self.p("other"))
            self.assertEqual(r.returncode, 0, r.stdout)
        for words, leave in (("the last one", self.none), ("another one stays", other)):
            with self.subTest(words):
                self.put(a={"size": 100}, b={})
                self.cut_at("wipe")
                self.assertNotEqual(self.role("a").returncode, 0)
                leave()
                self.assertEqual([f for f in os.listdir(os.path.join(self.t, "keys")) if "making" in f], [])
                self.put(a={"size": 100, "blocks": {"3": "words of somebody"}}, b={})
                was = self.disk("a")
                r = self.role("a")
                self.assertIn("is not empty and has no filesystem kiwi-server knows: nothing was done to it", r.stdout)
                self.untouched("a", was)

    def test_a_header_that_cannot_be_read_is_not_an_unfinished_one(self):
        self.put(a={"slots": ["made-here"], "dump_fails": True})
        self.note("luks uuid-a", "on 1048576 " + self.dev("a"))
        self.key_file(self.at, "another")
        r = self.role("a")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse([c for c in self.calls("cryptsetup") if "luksFormat" in c])
        self.assertTrue(self.opens("a", "made-here"))


class TestTheAgentsBinding(keys.TestTheAgent):
    def test_a_data_disk_is_not_the_system_disk_and_follows_its_tree(self):
        """(its own test: test_datadisk_keys.py)"""

    def test_a_binding_goes_only_when_the_new_one_gave_the_key(self):
        a, b = "http://10.0.0.1:7500", "http://203.0.113.5:7612"

        def bound(url, n):
            return {"slots": [PW, "clevis-key-%d" % n], "clevis": {"1": {"cfg": json.dumps({"t": 1, "pins": {"tang": [{"url": url}]}}, separators=(",", ":")),
                                                                         "key": "clevis-key-%d" % n}}}
        self.put(system=bound(a, 1), data=bound(a, 2))
        self.system("system")
        self.table((self.p("data"), "uuid-data", "tang"))
        s = json.loads(util.read_text(self.state))
        s["dead"] = [b]
        write(self.state, json.dumps(s))
        was = self.disk("system"), self.disk("data")
        for _run in (1, 2):
            self.assertIn("waits", self.rings([b]))
            self.assertEqual((self.disk("system"), self.disk("data")), was)
        os.remove(os.path.join(self.t, "engine", "rings.tried"))                # (it waits 15 minutes between two tries)
        s["dead"] = [a]                                                         # (the machine cannot ask its old ones: another way round)
        s["disks"][self.dev("system")]["clevis"]["2"] = dict(bound(b, 3)["clevis"]["1"], key="clevis-key-1")
        write(self.state, json.dumps(s))
        self.assertTrue(self.rings([b]).startswith("waits "))
        self.assertEqual((self.urls("system"), self.urls("data")), ([b], [a]))


class TestTheLook(unittest.TestCase):
    """datadisk.LOOK_SH and ERASE_SH on a disk that is a file."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="kiwi-look-")
        self.addCleanup(shutil.rmtree, self.t, True)
        os.makedirs(os.path.join(self.t, "bin"))
        self.name = os.path.join(self.t, "by-id")
        self.stub("lsblk", 'case " $* " in *" UUID,PTUUID "*) ;; *" TYPE,MOUNTPOINTS "*) echo "disk " ;; *" NAME "*) [ ! -e %s/no-names ] || exit 32; readlink -f "$3"; esac' % self.t)
        self.stub("wipefs", 'case " $* " in *" -a "*) echo "wipefs $*" >> %(t)s/said; [ ! -e %(t)s/swap ] || ln -sfn "$(cat %(t)s/swap)" %(t)s/by-id ;; esac' % {"t": self.t})
        self.stub("udevadm", "exit 0")
        self.stub("blockdev", '[ "$1" != --getsize64 ] || stat -L -c %s "$2"')
        self.stub("dd", 'n=$#; for x in "$@"; do case $x in iflag=direct) x=iflag=fullblock ;; conv=fsync) x=conv=notrunc ;; esac; set -- "$@" "$x"; done; shift $n; exec /usr/bin/dd "$@"')
        if shutil.which("gnudd"):           # (Ubuntu 26.04 has GNU's dd by that name)
            self.stub("gnudd", 'exec dd "$@"')

    def stub(self, name, body):
        write(os.path.join(self.t, "bin", name), "#!/bin/sh\n" + body + "\n")
        os.chmod(os.path.join(self.t, "bin", name), 0o755)

    def disk(self, name, mb, *parts):
        path = os.path.join(self.t, name)
        with open(path, "wb") as f:
            f.truncate(mb * 1048576 + 4096)
            for at, what in parts:
                f.seek(at)
                f.write(what)
        return path

    def sh(self, script, **env):
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"],
                                                                                         KIWI_ERASE_LOCK=os.path.join(self.t, "lock"), **env))
        return r.stdout.strip().splitlines()[-1:]

    def look(self, path):
        return self.sh(datadisk.LOOK_SH + 'kiwi_look "%s"' % path)[0]

    def erase(self, mark, **env):
        script = datadisk.ERASE_SH % (self.name, mark)
        for v in ("dev", "real"):
            script = script.replace('[ -b "$%s" ]' % v, '[ -e "$%s" ]' % v)
        return self.sh(script.replace("/dev/disk/by-id/*|", self.t + "/*|"), **env)

    def test_a_disk_with_data_only_in_its_middle(self):
        """Its tables and its first and last megabytes are gone, and its data is there: not an empty disk."""
        mb = 1048576
        self.assertEqual(self.look(self.disk("a", 400)), "0 -")
        self.assertEqual(self.look(self.disk("a", 400, (0, b"\xff" * (400 * mb + 4096)))), "0 -")          # (a flash disk after a discard)
        for at in (9 * mb, 100 * mb, 200 * mb + 77, 390 * mb):
            self.assertRegex(self.look(self.disk("a", 400, (at, b"family" * (8 * mb // 6)))), r"^0 [0-9a-f]{16}$", at // mb)
        for at in (64 * mb + 65536, 128 * mb + 1024, 129 * mb + 1024):          # (a copy of a superblock, alone: btrfs, ext4 on the disk or in its first partition)
            self.assertRegex(self.look(self.disk("a", 400, (at, b"\x53\xef"))), r"^0 [0-9a-f]{16}$", at // mb)
        self.assertRegex(self.look(self.disk("a", 400, (0, b"\x00\xff" * (mb // 2)))), r"^0 [0-9a-f]{16}$")      # zeros and ones, mixed: data

    def test_an_erased_disk_is_empty_to_that_look(self):
        a = self.disk("a", 400, *[(i * 1048576, b"family" * 10) for i in range(400)])
        os.symlink(a, self.name)
        self.assertEqual(self.erase(self.look(a).split()[1]), ["kiwi-erase: done"])
        self.assertEqual(self.look(a), "0 -")
        self.assertEqual(os.path.getsize(a), 400 * 1048576 + 4096)

    def test_another_disk_takes_the_name_in_the_middle_of_an_erase(self):
        a, b = self.disk("a", 40, (0, b"what was shown")), self.disk("b", 40, (0, b"another disk"), (39 * 1048576, b"its end"))
        os.symlink(a, self.name)
        write(os.path.join(self.t, "swap"), b)
        mark, was = self.look(a).split()[1], util.read_bytes(b)
        self.assertRegex(self.erase(mark)[0], "^kiwi-erase: failed")
        self.assertEqual(util.read_bytes(b), was)

    def test_an_erase_that_cannot_list_the_partitions_or_lock_writes_nothing(self):
        a = self.disk("a", 40, (0, b"what was shown"))
        os.symlink(a, self.name)
        mark, was = self.look(a).split()[1], util.read_bytes(a)
        write(os.path.join(self.t, "no-names"), "")
        self.assertEqual(self.erase(mark), ["kiwi-erase: unreadable"])
        self.assertEqual(util.read_bytes(a), was)
        os.remove(os.path.join(self.t, "no-names"))
        script = datadisk.ERASE_SH % (self.name, mark)
        self.assertNotIn("done", self.sh(script.replace("/dev/disk/by-id/*|", self.t + "/*|").replace('[ -b "$dev" ]', "true").replace('[ -b "$real" ]', "true")
                                         .replace("${KIWI_ERASE_LOCK:-/run/kiwi-erase.lock}", self.t + "/no-such-folder/lock"))[0])
        self.assertEqual(util.read_bytes(a), was)
        self.assertFalse(os.path.exists(os.path.join(self.t, "said")))


class TestTheSettings(unittest.TestCase):
    def test_places_that_are_none(self):
        for bad in ("/etc/.", "/mnt/./data", "/mnt//data", "/."):
            with self.assertRaises(KiwiError, msg=bad):
                config.mounts_of({"mounts": ["/dev/disk/by-id/ata-A %s xfs" % bad]})

    def test_two_places_with_one_name_on_the_machine(self):
        for a, b in (("/mnt/a-b", "/mnt/a/b"), ("/var/mnt/a/b", "/mnt/a-b")):
            with self.assertRaisesRegex(KiwiError, "one name"):
                config.mounts_of({"mounts": ["/dev/disk/by-id/ata-A %s xfs" % a, "/dev/disk/by-id/ata-B %s xfs" % b]})
        self.assertEqual(len(config.mounts_of({"mounts": ["/dev/disk/by-id/ata-A /mnt/a xfs", "/dev/disk/by-id/ata-B /mnt/a/b xfs"]})), 2)

    def test_a_disk_whose_list_was_cut_is_not_kept(self):
        """The report names 32 of its parts: one filesystem among those says nothing about the rest."""
        d = {"id": "/dev/disk/by-id/ata-A", "is": "has-data", "mark": "0123456789abcdef", "parts": 40, "size": 1,
             "holds": [{"name": "sda1", "type": "part", "fstype": "ext4", "uuid": "1-2", "size": 1}]
             + [{"name": "sda%d" % i, "type": "part", "fstype": "", "uuid": "", "size": 1} for i in range(2, 33)]}
        self.assertEqual(datadisk.ways(d, []), (["erase"], ""))
        self.assertEqual(datadisk.ways(dict(d, parts=1, holds=d["holds"][:1]), []), (["keep", "erase"], ""))


class TestPasswordsThatADiskMayNeed(test_kiwiserver.Base):
    def host(self, *mounts, **more):
        return self.fleet({"defaults": self.base_defaults(), "hosts": {"x": dict({
            "role": "bare", "target": "debian", "debian": {"encrypt": True}, "mounts": list(mounts)}, **more)}}).hosts["x"]

    IN_A_DRAWER = "0b5fd1f2-1111-4222-8333-444455556666"

    def had_one(self, **more):
        """Its data disk got the LUKS password at an apply; then it was taken out of the machine, and out of its settings."""
        line = "/dev/disk/by-id/ata-A /mnt/data xfs"
        h = self.host(line, **more)
        write(luks.key_file(h), OLD)
        with mock.patch.object(remote, "run", lambda *a, **kw: ("data /mnt/data password added\ndata /mnt/data opens %s\ndata /mnt/data file\n" % self.IN_A_DRAWER).encode()):
            self.assertEqual(unlock.data_disks(h, "core@x"), {"/mnt/data": "file"})
        h.cfg["mounts"] = []
        return h

    def on_record(self, h):
        return luks.earlier_keys(h) + luks.aside_keys(h)

    def test_a_data_disk_that_was_taken_out_of_the_settings_can_be_opened_after_a_rotation(self):
        h = self.had_one()
        with mock.patch.object(remote, "run", lambda *a, **kw: b"swapped /dev/sda3\n"):
            luks.renew(h, "core@x")
        self.assertNotEqual(luks.current_key(h), OLD)
        self.assertIn(OLD, self.on_record(h))

    def test_and_after_the_machine_was_installed_anew(self):
        h = self.had_one()
        once = luks.install_key(h)
        self.assertTrue(once)
        with mock.patch.object(remote, "run", lambda *a, **kw: b"swapped /dev/sda3\n"), mock.patch.object(luks, "wants_reencrypt", lambda _h: False), \
                mock.patch.object(luks, "_disks", lambda _t: ["d1"]):
            luks.swap(h, "core@x")
        self.assertIn(OLD, [luks.current_key(h)] + self.on_record(h))

    def test_a_password_of_a_machine_that_never_had_a_data_disk_goes(self):
        h = self.host()
        write(luks.key_file(h), OLD)
        with mock.patch.object(remote, "run", lambda *a, **kw: b"swapped /dev/sda3\n"):
            luks.renew(h, "core@x")
        self.assertEqual(self.on_record(h), [])

    def test_a_disk_that_was_erased_needs_none_any_more(self):
        h = self.had_one()
        luks.note_data(h, ["0b5fd1f2-7777-4222-8333-444455556666"])
        self.assertEqual(len(luks.data_ids(h)), 2)
        luks.note_data(h, (), gone=[self.IN_A_DRAWER, "0b5fd1f2-7777-4222-8333-444455556666"])
        self.assertEqual((luks.data_ids(h), os.path.exists(luks._path(h.fleet, h.name, "data"))), ([], False))

    def test_a_tang_server_that_is_away_costs_no_password(self):
        """An apply while the Tang servers are away: a new data disk has only the key that the machine made, in a file on
        its system disk. It gets the LUKS password at once all the same."""
        h = self.host("/dev/disk/by-id/ata-A /mnt/data xfs", unlock={"rings": ["home"]})
        asked = []
        with mock.patch.object(unlock, "rings_bound", lambda *_a: ["2"]), mock.patch.object(cli, "renew_boot_ssh", lambda *_a: None), \
                mock.patch.object(unlock, "data_disks", lambda _h, _t, *a, **kw: asked.append(kw) or {}), mock.patch.object(cli.util, "warn", lambda *_a: None):
            cli.tang_away(h, "t", {}, KiwiError("papaya: timed out"))
        self.assertEqual(asked, [{"password_only": True}])

    def test_no_key_of_a_data_disk_goes_to_a_system_disk_that_says_it_is_not_encrypted(self):
        for more in ({}, {"unlock": {"rings": ["home"]}}):
            h = self.host("/dev/disk/by-id/ata-A /mnt/data xfs", quiet=["disk-plain"], **more)
            with mock.patch.object(atrest, "measured", lambda _t: "none"), self.assertRaisesRegex(KiwiError, "the key of its data disk at /mnt/data does not go there"):
                atrest.check(h, "core@x")
            for state in ("luks", "ram", ""):
                with mock.patch.object(atrest, "measured", lambda _t, state=state: state):
                    atrest.check(h, "core@x")
        for ok in (self.host(quiet=["disk-plain"]), self.host("/dev/disk/by-id/ata-A /mnt/data xfs plain", quiet=["disk-plain"])):
            with mock.patch.object(atrest, "measured", lambda _t: "none"):
                atrest.check(ok, "core@x")

    def test_a_new_coreos_machine_is_encrypted_before_its_password_is_on_record(self):
        """Its first role took its system disk for a plain one, and made the data disk without encryption, for good."""
        line = "/dev/disk/by-id/ata-A /mnt/data xfs"
        for target in ("coreos", "ucore"):
            h = self.host(line, target=target, debian={})
            self.assertFalse(os.path.exists(luks.key_file(h)))
            self.assertEqual((unlock.plain_system(h), unlock.data_rows(h)), (False, [("/mnt/data", "file")]))
            for more in ({"encryption": False}, {"quiet": ["disk-plain"]}):     # (a plain disk that a person accepted)
                h = self.host(line, target=target, debian={}, **more)
                self.assertEqual((unlock.plain_system(h), unlock.data_rows(h)), (True, []))

    def test_on_demand_keeps_the_data_disks_bound(self):
        """At boot On demand changes no disk: its Tang servers are silent for the machine (tangkeys.py), and its data disks keep
        their binding to its own keys as the system disk does (docs/design/unlock.md)."""
        h = self.host("/dev/disk/by-id/ata-A /mnt/data xfs", unlock={"rings": ["home"], "at_boot": "on-demand"})
        self.assertEqual(unlock.data_rows(h), [("/mnt/data", "tang")])

    def rotation(self, said):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "x": {"role": "bare", "target": "debian", "debian": {"encrypt": True}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"], "unlock": {"rings": ["home"]}},
            "y": {"role": "bare", "target": "debian", "debian": {"encrypt": True}, "unlock": {"rings": ["home"]}}}})
        for h in f.hosts.values():
            write(luks.key_file(h), PW)
        ran, why = [], {}

        def run(tgt, script, data=None, **kw):
            ran.append((tgt, script, (data or b"").decode()))
            return said.encode() if script == unlock.DATA_SCRIPT else b""
        from kiwiserver import rotate

        def ring(fleet, name, servers, rebind, *a):
            for n in ("x", "y"):
                try:
                    rebind(fleet.hosts[n])
                except KiwiError as e:
                    why[n] = str(e)
            return []
        with mock.patch.object(rotate, "ring", ring), mock.patch.object(remote, "run", run), mock.patch.object(remote, "reach", lambda h, *a: h.name), \
                mock.patch.object(unlock, "tree", lambda *_a: TREE), mock.patch.object(unlock, "_rebind", lambda *_a, **_k: True), \
                mock.patch.object(unlock, "ring_servers", lambda *_a: {"home": (f.hosts["y"], 7500)}), \
                mock.patch.object(unlock, "_initramfs_ssh", lambda *_a: None), mock.patch.object(tangkeys, "lend", lambda *_a, **_k: None), \
                mock.patch.object(tangkeys, "unlend", lambda *_a, **_k: {}), mock.patch.object(util, "say", lambda *_a: None):
            cli.main(["rotate", f.path, "ring", "home"])
        return ran, why

    def test_new_tang_keys_reach_the_data_disks(self):
        """`rotate ring` bound the system disk alone to the new Tang keys; the old ones went, and with them the data disk's binding."""
        ran, why = self.rotation("data /mnt/data bound now\ndata /mnt/data bound\n")
        self.assertEqual(why, {})
        sent = [(t, d) for t, s, d in ran if s == unlock.DATA_SCRIPT]
        self.assertEqual([t for t, _d in sent], ["x"])                                  # (y has no data disk)
        self.assertIn("\nanew\n", sent[0][1])                                            # bound again, even where it opens

    def test_a_machine_whose_data_disk_did_not_take_the_new_keys_stays_in_the_rotation(self):
        """Its keys before must not go: the data disk would wait for its LUKS password after the next restart."""
        ran, why = self.rotation("data /mnt/data waits its new Tang servers do not give its key from this machine now\n")
        self.assertEqual(list(why), ["x"])
        self.assertIn("its data disk at /mnt/data is still bound to the old Tang keys: waits its new Tang servers", why["x"])

    def test_new_keys_do_not_wait_for_a_disk_that_is_not_there(self):
        """The second backup disk lies in a drawer: its LUKS password opens it once it is back, and it is bound again then."""
        ran, why = self.rotation("data /mnt/data missing\n")
        self.assertEqual(why, {})


class TestNewTangKeys(Machine):
    def test_a_binding_that_still_opens_is_made_anew_when_told(self):
        self.put(a={"slots": [PW]})
        self.table((self.at, "uuid-a", "tang"))
        self.assertEqual(self.run_slots([(self.at, "tang", "-")])[self.at], ["bound now", "bound"])
        h = mock.Mock()
        h.name = "x"
        sent = []
        with mock.patch.object(unlock, "data_rows", lambda _h: [(self.at, "tang")]), mock.patch.object(luks, "current_key", lambda _h: PW), \
                mock.patch.object(luks, "earlier_keys", lambda _h: []), mock.patch.object(luks, "note_data", lambda *_a: None), \
                mock.patch.object(remote, "run", lambda _t, s, data=None, **kw: sent.append((s, data.decode())) or b""):
            unlock.data_disks(h, "core@x", TREE, anew=True)
        data = [d for s, d in sent if s == unlock.DATA_SCRIPT][0]
        r = subprocess.run(["sh", "-c", self.here(unlock.DATA_SCRIPT)], input=data, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertIn("data %s bound now\n" % self.at, r.stdout)
        self.assertEqual(len(self.disk("a")["clevis"]), 1)
        self.assertTrue(self.opens("a", PW))


def adv(x):
    """A Tang advertisement whose exchange key is `x`: the machine's own key on that Tang server (tangkeys.py)."""
    import base64
    payload = {"keys": [{"alg": "ES512", "key_ops": ["verify"], "x": "s"}, {"alg": "ECMR", "crv": "P-521", "key_ops": ["deriveKey"], "x": x, "y": "y"}]}
    return {"payload": base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("="), "protected": "p", "signature": "s"}


def keyed(x):
    return {"t": 1, "pins": {"tang": [{"url": URL, "adv": adv(x)}]}}


class TestSilentForTheMachine(Machine):
    """The Tang server answers, but not for this machine: its own key is out while its At boot says so (On demand, Planned
    restarts, the pause; tangkeys.py). Its data disks are bound to its own keys as its system disk is. Whether a disk is bound
    to the keys wanted is what its Clevis token says; a binding made anew is proven while its keys answer for minutes
    (tangkeys.lend, as unlock._rebind does), and only then."""

    def setUp(self):
        super().setUp()
        self.put(a={"slots": [PW]})
        self.table((self.at, "uuid-a", "tang"))
        self.assertEqual(self.run_slots([(self.at, "tang", "-")], tree=keyed("before"))[self.at], ["bound now", "bound"])
        self.set(silent=True)
        self.h = mock.Mock()
        self.h.name, self.h.cfg = "x", {"unlock": {"rings": ["home"]}}
        self.let_for = []

    def apply(self, tree, servers=None, anew=False):
        def let(fleet, servers, names, minutes):
            self.let_for.append((names, minutes))
            self.set(silent=False)

        def shut(fleet, servers, names):
            self.set(silent=True)
            return {}

        def run(_t, script, data=None, **kw):
            r = subprocess.run(["sh", "-c", self.here(script)], input=data.decode(), env=self.env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout.encode()
        with mock.patch.object(unlock, "data_rows", lambda _h: [(self.at, "tang")]), mock.patch.object(luks, "current_key", lambda _h: PW), \
                mock.patch.object(luks, "earlier_keys", lambda _h: []), mock.patch.object(luks, "note_data", lambda *_a: None), \
                mock.patch.object(remote, "run", run), mock.patch.object(tangkeys, "lend", let), mock.patch.object(tangkeys, "unlend", shut), \
                mock.patch.object(util, "say", lambda *_a: None), mock.patch.object(util, "warn", lambda *_a: None):
            return unlock.data_disks(self.h, "core@x", tree, servers=servers, anew=anew)

    def bound_to(self):
        return [unlock._exchange(p["adv"]) for c in self.disk("a")["clevis"].values() for p in c["tree"]["pins"]["tang"]]

    def binds(self):
        return [c for c in self.calls("clevis") if "luks bind" in c]

    def test_an_apply_leaves_a_disk_bound_to_its_keys_alone(self):
        """Its key gave nothing, the Tang server answered: taken for a binding to keys that are gone, it was bound anew and
        unbound again at every apply."""
        had = len(self.binds())
        self.assertEqual(self.apply(keyed("before"), servers={}), {self.at: "bound"})
        self.assertEqual((len(self.binds()), self.let_for), (had, []))
        self.assertEqual(self.bound_to(), [unlock._exchange(adv("before"))])

    def test_its_agent_leaves_what_an_apply_bound_alone(self):
        """A new binding and one that was right already: each has the note with which its agent knows it (unlock.bound_note), and asks no Tang server."""
        import hashlib
        self.env["KIWI_AGENT_ENGINE"] = eng = os.path.join(self.t, "engine")
        os.makedirs(eng)
        want = keyed("after")
        self.put(system={"slots": [PW, "its"], "clevis": {"1": {"tree": want, "cfg": json.dumps(fake_token.shown(want), separators=(",", ":")), "key": "its"}}})
        self.system("system")
        write(os.path.join(eng, "rings.sum"), hashlib.sha256(unlock.tree_text(want).encode()).hexdigest()[:32] + "\n")
        summed = os.path.join(eng, "rings.uuid-a.sum")
        self.set(silent=True)
        for key, anew, right in (("after", True, True), ("after", False, True), ("before", True, False)):
            self.apply(keyed(key), servers={}, anew=anew)
            self.assertRegex(util.read_text(os.path.join(eng, "rings.uuid-a.bound")), "^[0-9a-f]{32} [0-9a-f]{32}\n$")
            write(summed, "the keys before\n")
            had = len(self.binds())
            said = keys.TestTheAgent.rings(self, [], want)
            self.assertEqual((said == "ok", len(self.binds())), (right, had), (key, said))

    def test_a_rotation_binds_the_data_disk_to_the_new_keys(self):
        self.assertEqual(self.apply(keyed("after"), servers={}, anew=True), {self.at: "bound"})
        self.assertEqual(self.bound_to(), [unlock._exchange(adv("after"))])
        self.assertTrue(self.opens("a", PW))
        self.assertEqual(self.let_for, [(["x"], 2)])                                     # (a proof's: never its emergency key)
        self.assertTrue(json.loads(util.read_text(self.state))["silent"])               # silent again after it

    def test_a_disk_that_missed_a_rotation_is_bound_to_the_keys_of_now(self):
        """It was not plugged in while the keys were rotated: its binding is to keys that are gone."""
        self.assertEqual(self.apply(keyed("after"), servers={}), {self.at: "bound"})
        self.assertEqual(self.bound_to(), [unlock._exchange(adv("after"))])

    def test_where_nothing_can_open_its_keys_the_binding_it_has_stays(self):
        """No Tang server to ask (a controller's own, one through a tunnel): the new binding is not proven, so the one it had
        stays, and the rotation keeps the machine."""
        said = self.apply(keyed("after"), servers=None, anew=True)
        self.assertEqual(said[self.at], "waits its new Tang servers do not give its key from this machine now")
        self.assertEqual(self.bound_to(), [unlock._exchange(adv("before"))])
        self.assertTrue(self.opens("a", PW))


class TestTheMedia(keys.TestTheInstallMedia):
    def test_the_disk_to_install_on_is_none_of_the_data_disks(self):
        """(its own test: test_datadisk_keys.py)"""

    def test_both_installers_ask_it_first(self):
        """(its own test: test_datadisk_keys.py)"""

    def test_a_port_says_nothing_about_the_disk_in_it(self):
        """A data disk named by its port: the disks changed places, and the installer left the wrong one out."""
        os.makedirs(os.path.join(self.t, "dev/disk/by-path"))
        self.link("by-path/ata-1", "sda")
        self.link("by-path/ata-2", "sdb")
        self.link("by-id/ata-SYSTEM", "sdb")
        for disk in ("auto", "/dev/sdb", "/dev/disk/by-path/ata-2"):
            self.assertIn("cannot be told from it", self.ask(disk, "/dev/disk/by-path/ata-1 /mnt/data xfs"))
        self.assertTrue(self.ask("/dev/disk/by-id/ata-SYSTEM", "/dev/disk/by-path/ata-1 /mnt/data xfs").startswith("ok"))
        self.link("by-id/ata-SYSTEM", "sda")                                    # (that very disk is in the port of the data disk)
        self.assertIn("is a data disk of this machine now", self.ask("/dev/disk/by-id/ata-SYSTEM", "/dev/disk/by-path/ata-1 /mnt/data xfs"))
        # and a port as the disk to install on, when a data disk is not found
        self.assertIn("is not found here", self.ask("/dev/disk/by-path/ata-2", "/dev/disk/by-id/ata-GONE /mnt/data xfs"))

    def test_a_data_disk_on_lvm_or_raid_is_every_disk_under_it(self):
        """Its filesystem is on a volume, and the volume on two disks: none of them is one to install on."""
        write(os.path.join(self.t, "dev", "dm-0"), "")
        write(os.path.join(self.t, "dev", "sdc"), "")
        under = os.path.join(self.t, "sys/devices/virtual/dm-0/slaves")
        os.makedirs(under)
        os.makedirs(os.path.join(self.t, "sys/devices/sdc"))
        for x, to in (("dm-0", "../../devices/virtual/dm-0"), ("sdc", "../../devices/sdc")):
            os.symlink(to, os.path.join(self.t, "sys/class/block", x))
        for x, to in (("sda1", "../../../sda/sda1"), ("sdb", "../../../sdb")):
            os.symlink(to, os.path.join(under, x))
        self.link("by-uuid/9-9", "dm-0")
        self.assertEqual(self.ask("auto", "UUID=9-9 /mnt/data"), "ok /dev/sda /dev/sdb")
        for disk in ("/dev/sda", "/dev/sdb"):
            self.assertIn("is a data disk of this machine now", self.ask(disk, "UUID=9-9 /mnt/data"))
        self.assertEqual(self.ask("/dev/sdc", "UUID=9-9 /mnt/data"), "ok /dev/sda /dev/sdb")

    def test_a_data_disk_in_a_partition_of_a_raid_is_every_disk_under_it(self):
        """md0p1 on sda and sdb: its members were not named, so an install on one of them erased it without a word."""
        write(os.path.join(self.t, "dev", "md0p1"), "")
        array = os.path.join(self.t, "sys/devices/virtual/block/md0")
        os.makedirs(os.path.join(array, "slaves"))
        write(os.path.join(array, "md0p1", "partition"), "1")
        for x, to in (("md0", "../../devices/virtual/block/md0"), ("md0p1", "../../devices/virtual/block/md0/md0p1")):
            os.symlink(to, os.path.join(self.t, "sys/class/block", x))
        for x, to in (("sda1", "../../../../sda/sda1"), ("sdb", "../../../../sdb")):
            os.symlink(to, os.path.join(array, "slaves", x))
        self.link("by-uuid/7-7", "md0p1")
        self.assertEqual(self.ask("auto", "UUID=7-7 /mnt/data"), "ok /dev/sda /dev/sdb")
        for disk in ("/dev/sda", "/dev/sdb"):
            self.assertIn("is a data disk of this machine now", self.ask(disk, "UUID=7-7 /mnt/data"))

    def test_debians_installer_goes_on_only_when_the_check_said_yes(self):
        host = mock.Mock(cfg={"mounts": ["/dev/disk/by-id/ata-DATA /mnt/data xfs"]})
        host.name = "papaya"
        for name, body in (("list-devices", "cat %s/there" % self.t), ("debconf-set", 'echo "$*" >> %s/set' % self.t), ("sleep", "kill -9 $PPID"), ("poweroff", "exit 0"), ("logger", "exit 0")):
            write(os.path.join(self.t, "bin", name), "#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(self.t, "bin", name), 0o755)
        write(os.path.join(self.t, "guard.sh"), "exit 0\n")
        both, own, mine = "/dev/kwa\n/dev/kwb\n", "/dev/kwa\n", "echo ' /dev/kwa '"
        write(os.path.join(self.t, "kwb"), "")
        os.makedirs(os.path.join(self.t, "names"))
        os.symlink("../kwb", os.path.join(self.t, "names", "ata-SYSTEM"))
        for disk, data, there, check, goes_on in (
                ("auto", True, both, mine, "/dev/kwb"), ("/dev/kwb", True, both, mine, True),
                *[(d, True, both, c, False) for d in ("auto", "/dev/kwb") for c in ("exit 1", mine + "; exit 3", None)],
                ("auto", True, both, "exit 0", False),                          # (it says yes and names none)
                ("auto", True, own, mine, False),                               # the data disk is the only one: the system disk failed
                ("auto", True, both + "/dev/kwc\n", mine, False),               # it would ask, the data disk among them
                ("auto", False, own, None, "/dev/kwa"), ("auto", False, "", None, False), ("auto", False, both, None, True),      # no data disks: asked at the console
                # by a name that stays: the partitioner gets the disk it leads to
                ("/dev/disk/by-id/ata-SYSTEM", False, both, None, os.path.realpath(os.path.join(self.t, "kwb"))), ("/dev/disk/by-id/ata-SYSTEM", True, both, mine, os.path.realpath(os.path.join(self.t, "kwb"))),
                ("/dev/disk/by-id/ata-SYSTEM", True, both, "exit 1", False), ("/dev/disk/by-id/ata-GONE", False, both, None, False)):
            line = debian.install_disk_command(disk, data).replace("/dev/disk/by-id/", self.t + "/names/").replace('[ -b "$D" ]', '[ -e "$D" ]') + "; "
            write(os.path.join(self.t, "there"), there)
            if os.path.exists(os.path.join(self.t, "set")):
                os.remove(os.path.join(self.t, "set"))
            if True:
                with self.subTest(disk=disk, data=data, there=there, check=check):
                    path = os.path.join(self.t, "data-disks.sh")
                    if os.path.exists(path):
                        os.remove(path)
                    if check:
                        write(path, check + "\n")
                    r = subprocess.run(["sh", "-c", line.replace(debian.CDROM_DIR, self.t) + "echo went on"], capture_output=True, text=True, timeout=30,
                                       env=dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"]))
                    self.assertEqual("went on" in r.stdout, bool(goes_on), r.stderr)
                    took = os.path.join(self.t, "set")
                    self.assertEqual(util.read_text(took).split() if os.path.exists(took) else [], ["partman-auto/disk", goes_on, "grub-installer/bootdev", goes_on]
                                     if isinstance(goes_on, str) else [])


if __name__ == "__main__":
    unittest.main()
