"""A network backup and what goes to the spare control node have every file, whole, while other processes write there
(util.names, util.whole; spare.py, takeover.py, backup.py)."""
import contextlib
import io
import os
import socket
import stat
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import backup, config, spare, takeover, util  # noqa: E402
from test_kiwiserver import StoreBase, have, write  # noqa: E402


@contextlib.contextmanager
def missed(folder, name):
    """The first look at `folder` does not show the file `name`: it was replaced in that moment."""
    left, listdir, scandir = [1], os.listdir, os.scandir

    def shown(d, entries, of):
        if os.path.realpath(d) == os.path.realpath(folder) and left:
            left.pop()
            return [e for e in entries if of(e) != name]
        return entries

    @contextlib.contextmanager
    def scan(d="."):
        with scandir(d) as it:
            yield iter(shown(d, list(it), lambda e: e.name))
    with mock.patch.object(os, "listdir", lambda d=".": shown(d, listdir(d), str)), mock.patch.object(os, "scandir", scan):
        yield


@contextlib.contextmanager
def moved(folder, was, now, after):
    """`was` in `folder` becomes `now` right after look number `after` at it."""
    listdir, looks = os.listdir, []

    def look(d="."):
        got = listdir(d)
        if os.path.realpath(d) == os.path.realpath(folder):
            looks.append(d)
            if len(looks) == after:
                os.rename(os.path.join(folder, was), os.path.join(folder, now))
        return got
    with mock.patch.object(os, "listdir", look):
        yield


class Case(StoreBase):
    def setUp(self):
        super().setUp()
        self.dir = os.path.dirname(self.f.path)
        self.control = os.path.join(self.dir, "control")
        for name in ("ack.json", "desks/1.json", "desks/2.json", "store.new", "synced"):      # (the last two stay here)
            write(os.path.join(self.control, name), name)
        write(os.path.join(self.dir, "notes", "a.txt"), "a")
        write(os.path.join(self.dir, "notes", "b.txt"), "b")

    def network(self):
        fleet = config.Fleet.load(self.f.path)
        fleet.defaults.setdefault("backup", {})["extra"] = ["notes"]
        return fleet


class TestToTheSpare(Case):
    ALL = ["control/ack.json", "control/desks/1.json", "control/desks/2.json"]

    def here(self, got):
        return sorted(n for n in got if n.startswith("control/"))

    def test_what_is_replaced_in_that_moment_goes_along(self):
        self.assertEqual(spare.state_files(self.dir)["control/desks/1.json"], b"desks/1.json")
        for read in (spare.state_names, spare.state_files, takeover.laid):
            for folder, name in ((self.control, "ack.json"), (os.path.join(self.control, "desks"), "1.json")):
                with self.subTest(read.__name__, name=name), missed(folder, name):
                    self.assertEqual(self.here(read(self.dir)), self.ALL)

    def test_what_is_renamed_meanwhile_goes_along(self):
        desks = os.path.join(self.control, "desks")
        for after in (1, 2, 3):
            with self.subTest(after=after):
                with moved(desks, "2.json", "3.json", after):
                    self.assertEqual(self.here(spare.state_files(self.dir)), self.ALL[:2] + ["control/desks/3.json"])
                os.rename(os.path.join(desks, "3.json"), os.path.join(desks, "2.json"))

    def test_a_folder_that_goes_away_each_time_is_an_error_and_a_network_without_one_is_not(self):
        read = util.read_bytes
        with mock.patch.object(util, "read_bytes", lambda p: read(p + ".gone" if p.endswith("2.json") else p)), mock.patch("time.sleep"):
            self.assertRaises(FileNotFoundError, spare.state_files, self.dir)
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        self.assertEqual((spare.state_names(empty), spare.state_files(empty)), ([], {}))


def plain(fleet):
    """{name: bytes} of the network backup of a network without a secret store."""
    with mock.patch.object(backup, "encrypt", lambda data, _passphrase: data):
        with tarfile.open(fileobj=io.BytesIO(backup.create(fleet, "x"))) as tar:
            return {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}


class TestNetworkBackup(Case):
    def test_build_output_and_unfinished_files_in_an_extra_folder_stay_here(self):
        for name in ("output/build", ".work/log", ".git/config", "__pycache__/x.pyc", "boot.iso", "one.tmp", "two.part"):
            write(os.path.join(self.dir, "notes", name), "left here")
        self.assertEqual(sorted(n for n in plain(self.network()) if n.startswith("notes/")), ["notes/a.txt", "notes/b.txt"])

    def test_an_extra_from_elsewhere_has_a_name_inside_the_archive(self):
        with tempfile.TemporaryDirectory() as other:
            path = os.path.join(other, "router.txt")
            write(path, "settings")
            fleet = self.network()
            fleet.defaults["backup"]["extra"] = [path]
            files = plain(fleet)
            self.assertEqual(files["outside/" + path.lstrip("/")], b"settings")
            self.assertFalse(any(n.startswith("/") or ".." in n.split("/") for n in files))

    def test_what_is_replaced_or_renamed_in_that_moment_is_in_it(self):
        secrets, notes = os.path.join(self.dir, "secrets"), os.path.join(self.dir, "notes")
        write(os.path.join(secrets, "seed"), "a seed")
        fleet = self.network()
        whole = plain(fleet)
        self.assertEqual((whole["secrets/seed"], whole["notes/a.txt"]), (b"a seed", b"a"))
        for folder, name in ((secrets, "seed"), (notes, "a.txt")):
            with self.subTest(name), missed(folder, name):
                self.assertEqual(plain(fleet), whole)
        for after in (1, 2, 3):
            with self.subTest(after=after):
                with moved(notes, "b.txt", "c.txt", after):
                    self.assertEqual(sorted(n for n in plain(fleet) if n.startswith("notes/")), ["notes/a.txt", "notes/c.txt"])
                os.rename(os.path.join(notes, "c.txt"), os.path.join(notes, "b.txt"))

    def test_a_file_written_without_a_pause_is_whole_in_each(self):
        pins, sizes, stop = os.path.join(self.dir, "secrets", "pins.json"), (b"s" * 9, b"l" * 70000), threading.Event()
        util.write_bytes(pins, sizes[0], 0o600)
        fleet = self.network()

        def writes():
            while not stop.is_set():
                for data in sizes:
                    util.write_bytes(pins, data, 0o600)
        t = threading.Thread(target=writes)
        t.start()
        try:
            for _ in range(150):
                self.assertIn(plain(fleet).get("secrets/pins.json"), sizes)
        finally:
            stop.set()
            t.join(30)

    LEFT = ["notes/dated", "notes/in", "notes/loop", "notes/out", "notes/pipe", "notes/socket"]

    def odd(self):
        """What is no file, in the folder of backup.extra, and what looks like it and is one."""
        notes, other = os.path.join(self.dir, "notes"), os.path.join(self.tmp, "other")
        write(os.path.join(other, "c.txt"), "c")
        write(os.path.join(other, "deep", "d.txt"), "d")
        os.mkfifo(os.path.join(notes, "pipe"))
        os.symlink("nowhere", os.path.join(notes, "dated"))
        os.symlink("loop", os.path.join(notes, "loop"))
        os.symlink("pipe", os.path.join(notes, "in"))
        os.symlink(os.path.join(other, "deep"), os.path.join(notes, "out"))
        os.symlink("../notes", os.path.join(notes, "self"))         # (taken by its own name)
        os.symlink(os.path.join(other, "c.txt"), os.path.join(notes, "c.txt"))
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        here = os.getcwd()
        os.chdir(notes)             # (a socket's path is short)
        try:
            s.bind("socket")
        finally:
            os.chdir(here)

    def without(self, fleet, data):
        said = [x for x in backup.shortfalls(fleet, data) if "not a file" in x]
        self.assertEqual(len(said), 1)
        self.assertTrue(said[0].startswith("it is without %s: " % ", ".join(self.LEFT)), said)

    def test_what_is_no_file_is_left_out_and_named(self):
        self.odd()
        fleet = self.network()
        self.assertEqual({n: d for n, d in plain(fleet).items() if n.startswith("notes/")}, {"notes/a.txt": b"a", "notes/b.txt": b"b", "notes/c.txt": b"c"})
        self.without(fleet, b"")
        # named itself
        fleet.defaults["backup"]["extra"] = ["notes/pipe", "notes/dated"]
        self.assertFalse([n for n in plain(fleet) if n.startswith("notes/")])
        self.assertEqual((backup.missing(fleet), backup.left_out(fleet)), (["notes/dated"], ["notes/pipe"]))

    def test_a_spares_copies_stay_out_and_the_reports_beside_them_do_not(self):
        """A machine may be called open: reports/open.json is its report, not the opening file of a copy."""
        for name in ("reports/open.json", "0a1b/control/open.json", "0a1b/control/auto.key", "0a1b/control/audit.log"):
            write(os.path.join(self.dir, "spare", name), "x")
        fleet = self.network()
        fleet.defaults["backup"]["extra"] = ["spare"]
        self.assertEqual({n for n in plain(fleet) if n.startswith("spare/")}, {"spare/reports/open.json", "spare/0a1b/control/audit.log"})

    def test_a_folder_below_that_cannot_be_read_is_left_out_and_named(self):
        shut, access = os.path.join(self.dir, "notes", "lost+found"), os.access
        write(os.path.join(shut, "x"), "x")
        with mock.patch.object(os, "access", lambda p, *a, **k: p != shut and access(p, *a, **k)):      # (the tests run as root)
            fleet = self.network()
            self.assertEqual([n for n in plain(fleet) if n.startswith("notes/")], ["notes/a.txt", "notes/b.txt"])
            self.assertEqual(backup.left_out(fleet), ["notes/lost+found"])

    def test_a_file_that_becomes_a_pipe_while_it_is_read_holds_nothing_up(self):
        path, real = os.path.join(self.dir, "notes", "b.txt"), os.open

        def swapped(p, *a, **k):
            if p == path and not stat.S_ISFIFO(os.stat(p).st_mode):
                os.remove(p)
                os.mkfifo(p)
            return real(p, *a, **k)
        fleet = self.network()
        with mock.patch.object(os, "open", swapped):
            self.assertEqual([n for n in plain(fleet) if n.startswith("notes/")], ["notes/a.txt"])

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_a_script_runs_after_the_restore_and_a_secret_is_the_users_alone(self):
        notes, into = os.path.join(self.dir, "notes"), os.path.join(self.tmp, "back")
        for path, mode in ((os.path.join(notes, "a.sh"), 0o4775), (os.path.join(notes, "b.txt"), 0o644), (os.path.join(self.dir, "secrets", "hook"), 0o755)):
            write(path, "#!/bin/sh\n")
            os.chmod(path, mode)
            os.utime(path, (1700000000, 1700000000))
        backup.restore(backup.create(self.network(), "pw"), "pw", into)

        def now(name):
            got = os.stat(os.path.join(into, name))
            return oct(stat.S_IMODE(got.st_mode)), int(got.st_mtime)
        self.assertEqual([now(n) for n in ("notes/a.sh", "notes/b.txt", "secrets/hook")],
                         [("0o700", 1700000000), ("0o600", 1700000000), ("0o600", 1700000000)])
        self.assertEqual(oct(stat.S_IMODE(os.stat(os.path.join(into, "notes")).st_mode)), "0o700")

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_the_one_a_recovery_key_opens_without_what_is_no_file(self):
        self.init()
        self.odd()
        fleet = self.network()
        data = backup.create_copy(fleet)
        manifest, files = backup.read_copy(data)
        self.assertEqual(sorted(n for n in files if n.startswith("notes/")), ["notes/a.txt.age", "notes/b.txt.age", "notes/c.txt.age"])
        self.assertEqual(manifest["without"], self.LEFT)
        self.without(fleet, data)

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_the_one_a_recovery_key_opens(self):
        self.init()
        fleet, notes = self.network(), os.path.join(self.dir, "notes")

        def names():
            return sorted(n for n in backup.read_copy(backup.create_copy(fleet))[1] if n.startswith("notes/"))
        with missed(notes, "a.txt"):
            self.assertEqual(names(), ["notes/a.txt.age", "notes/b.txt.age"])
        with moved(notes, "b.txt", "c.txt", 3):
            self.assertEqual(names(), ["notes/a.txt.age", "notes/c.txt.age"])


if __name__ == "__main__":
    unittest.main()
