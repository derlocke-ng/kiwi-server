"""What a controller notes of a sync is what both sides had then, also after a power cut in the middle and when something was written
here meanwhile (controlsync._set_stamp, _save_base)."""
import os
import shutil
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import controlsync, merge, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
import test_storemove  # noqa: E402
from test_kiwiserver import write  # noqa: E402


class Record:
    """`self.pc`: the controller's copy, `self.pc_store` its store, `self.way` with what it syncs."""

    def base(self):
        return os.path.join(self.pc, controlsync._base(self.way))

    def noted(self, gone):
        """The record of the last sync is this copy as it is now, for the keys that are listed now, and nothing is left over."""
        key = store.keyring_key(self.pc_store.store_id())
        self.assertFalse(os.path.exists(os.path.join(self.pc, self.way + controlsync.UNFINISHED)))
        self.assertEqual(merge.load_base(self.pc, key, controlsync._base(self.way)), controlsync._tree(self.pc, "fleet.yaml", key))
        with self.assertRaises(KiwiError):
            store.decrypt_file(gone, self.base())

    def test_a_cut_at_each_write_after_somebody_was_removed(self):
        for n in range(1, 40):
            gone, public = store.keygen(self.pc_store.pq())
            self.pc_store.add("old", public)
            self.sync("push")
            store.decrypt_file(gone, self.base())
            self.pc_store.remove("old")
            with self.cut(n) as seen:
                self.syncs()
            with self.subTest(cut=n):
                if n % 2:
                    self.dark(self.pc_store)
                self.sync("push")
                self.sync("pull")
                self.noted(gone)
                self.assertNotIn("old", dict(self.pc_store.ways()))
            if self.pc_store.locked():
                self.pc_store.unlock(store.keyring_key(self.pc_store.store_id()))
            if seen[0] < n:
                self.assertGreater(n, 5)
                return
        self.fail("more writes than expected")

    def test_the_next_sync_ends_it_when_nothing_is_new(self):
        for step in ("pull", "push"):
            with self.subTest(step):
                gone, public = store.keygen(self.pc_store.pq())
                self.pc_store.add("old", public)
                self.sync("push")
                self.pc_store.remove("old")
                with mock.patch.object(merge, "save_base", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    self.syncs()
                store.decrypt_file(gone, self.base())
                self.sync(step)
                self.noted(gone)


@unittest.skipUnless(test_storemove.have("age") and test_storemove.have("age-keygen"), "age not installed")
class TestWithAControlNode(Record, test_storemove.TestListOfKeys):
    way = controlsync.STAMP

    def syncs(self):
        return controlsync.push_api(self.pc, "fleet.yaml")

    def sync(self, step):
        self.cli_ok("control", step, self.pc_fleet)

    def while_it_asks(self, method, path, then):
        """`then()` once, after the control node's answer to that request."""
        call, left = controlsync.Api.call, [1]

        def slow(api, m, p, body=None, timeout=None):
            out = call(api, m, p, body, timeout)
            if (m, p) == (method, path) and left:
                left.pop()
                then()
            return out
        return mock.patch.object(controlsync.Api, "call", slow)

    def there(self):
        self.c.reload_if_pushed()
        return controlsync._there_tree(self.tmp, {n: util.read_bytes(os.path.join(self.tmp, n)) for n in controlsync.ON_NODE if os.path.isfile(
            os.path.join(self.tmp, n))}, self.held)

    def test_what_is_written_here_during_a_sync_goes_with_the_next_one(self):
        mine = os.path.join(self.pc, "secrets", "mine.conf")

        def saved(text):
            write(mine, text)
            self.pc_store.sync()
        for n, (step, method) in enumerate((("push", "PUT"), ("pull", "GET"), ("push", "PUT"))):
            with self.subTest(step, n=n):
                self.sync("push")
                if step == "push":
                    self.changed("a setting %d" % n)
                else:               # something new comes from there
                    self.join("tablet-%d" % n)
                with self.while_it_asks(method, "/api/fleet", lambda: saved("text %d" % n)):
                    self.sync(step)
                self.assertEqual(util.read_text(mine), "text %d" % n)
                self.sync("push")
                self.assertEqual(self.there()["secrets/mine.conf"], b"text %d" % n)
                self.noted(store.keygen(False)[0])
        # and it is no removal of the other side's, when both change something next
        self.changed("here")
        self.join("tablet-again")
        self.sync("push")
        self.assertEqual(util.read_text(mine), "text 2")


@unittest.skipUnless(test_storemove.have("age") and test_storemove.have("age-keygen"), "age not installed")
class TestWithASyncedFolder(Record, test_storemove.Cuts, test_storemove.StoreBase):
    way = controlsync.FOLDER_STAMP

    def setUp(self):
        super().setUp()
        self.init()
        self.pc, self.pc_store = os.path.dirname(self.f.path), store.Store.for_fleet(self.f.path)
        self.folder = os.path.join(self.tmp, "Nextcloud", "kiwi")

    def syncs(self):
        return controlsync.push_dir(self.pc, "fleet.yaml", self.folder)

    def test_what_is_written_here_during_a_sync_goes_with_the_next_one(self):
        mine, key = os.path.join(self.secrets, "mine.conf"), store.keyring_key(self.pc_store.store_id())
        self.sync("push")
        other = os.path.join(self.tmp, "other")             # another controller's copy, its store closed
        os.makedirs(os.path.join(other, "control"))
        for name in ("fleet.yaml", store.FILE, store.RECIPIENTS):
            shutil.copy2(os.path.join(self.pc, name), os.path.join(other, name))
        for n, (step, asked) in enumerate((("push", "_blobs"), ("pull", "_folder_files"), ("push", "_blobs"))):
            with self.subTest(step, n=n):
                if step == "pull":
                    controlsync.pull_dir(other, "fleet.yaml", self.folder, key=key)
                    with open(os.path.join(other, "fleet.yaml"), "a") as f:
                        f.write("# from the other one\n")
                    controlsync.push_dir(other, "fleet.yaml", self.folder, key=key)
                real, left = getattr(controlsync, asked), [1]

                def slow(*a):
                    out = real(*a)
                    if left:
                        left.pop()
                        write(mine, "text %d" % n)
                        self.pc_store.sync()
                    return out
                with mock.patch.object(controlsync, asked, slow):
                    self.sync(step)
                self.assertEqual(util.read_text(mine), "text %d" % n)
                self.sync("push")
                self.assertEqual(merge.store_tree(util.read_bytes(os.path.join(self.folder, store.FILE)), key)["secrets/mine.conf"], b"text %d" % n)
                self.assertEqual("# from the other one" in util.read_text(self.f.path), n > 0)
                self.noted(store.keygen(False)[0])

    def sync(self, step):
        rc, out, err = self.run_cli("control", step, self.f.path, "--dir", self.folder)
        self.assertEqual(rc, 0, out + err)


for c in (TestWithAControlNode,):
    for name in dir(c):
        if name.startswith("test_") and name not in vars(c) and name not in vars(Record):
            setattr(c, name, None)


if __name__ == "__main__":
    unittest.main()
