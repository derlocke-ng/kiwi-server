"""Restores and the network's keys after the recovery review of 27 Dec 2026: a prune's word to the offsite copy, the keyring
of a controller that restores a network backup, and a store opened while another controller saves it. What the machines'
scripts do about it is tested in kiwi-modules (tests/test_backup_runs.py, tests/test_offsite_runs.py)."""
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_kiwiserver as tk  # noqa: E402
from kiwiserver import backup, cli, remote, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class TestPruneTellsTheOffsiteCopyAfterItsForget(tk.Base):
    def prune(self, restic, told):
        def run(tgt, script, *args, **kw):
            if "forget --json" in script:
                return b"[]"
            r = subprocess.run(["sh", "-c", script], capture_output=True)
            if r.returncode:
                raise KiwiError("failed")
            return r.stdout
        with mock.patch.object(remote, "run", run), mock.patch.object(backup, "_restic", return_value=restic), \
                mock.patch.object(backup, "outlived", return_value=["a" * 64]):
            return backup.prune_repository("t", "podman", self.tmp, "image", "pw", moved=[{}], fewer="touch " + told)

    def test_a_forget_that_failed_says_nothing(self):
        """Said before the forget, the word stayed when it failed: a later loss of that repository passed as on purpose."""
        told = os.path.join(self.tmp, "told")
        with self.assertRaises(KiwiError):
            self.prune('restic() { [ "$1" != forget ]; }; restic', told)
        self.assertFalse(os.path.exists(told))
        self.prune("restic() { :; }; restic", told)
        self.assertTrue(os.path.exists(told))


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class TestTheKeyringOfARestore(tk.StoreBase):
    """`restore` gives this controller a key of its own in its keyring (keyring_way). One that is there already is never written
    over: one with a password lost its password, and one of another copy of the network no longer opened that copy."""
    def setUp(self):
        super().setUp()
        self.init()
        self.st = store.Store.for_fleet(self.f.path)
        self.sid = self.st.store_id()
        self.addCleanup(setattr, store.Store, "password_given", None)

    def test_a_key_with_a_password_keeps_it(self):
        raw = store.keyring_get(self.sid)
        mine = next(n for n, k in self.st.ways() if k == store.public_of(raw))
        wrapped = store.wrap(raw, "a password")
        store.keyring_put(self.sid, wrapped)
        store.Store.password_given = "a password"
        self.assertEqual(cli.keyring_way(self.st, "here"), mine)
        self.assertEqual(store.keyring_get(self.sid), wrapped)

    def test_a_wrong_password_changes_nothing(self):
        wrapped = store.wrap(store.keyring_get(self.sid), "a password")
        store.keyring_put(self.sid, wrapped)
        ways = self.st.ways()
        store.Store.password_given = "another one"
        self.assertIsNone(cli.keyring_way(self.st, "here"))
        self.assertEqual((store.keyring_get(self.sid), self.st.ways()), (wrapped, ways))

    def test_a_key_the_backup_does_not_know_is_kept_and_opens_it_too(self):
        other, public = store.keygen(self.st.pq())
        store.keyring_put(self.sid, other)
        self.assertEqual(cli.keyring_way(self.st, "here"), "here")
        self.assertEqual(store.keyring_get(self.sid), other)
        self.assertEqual(dict(self.st.ways())["here"], public)

    def test_a_new_key_that_the_store_did_not_take_leaves_the_keyring(self):
        os.remove(os.path.join(self.keyring, "item"))
        cleared = []
        with mock.patch.object(self.st, "add", side_effect=KiwiError("full")), \
                mock.patch.object(store, "keyring_clear", lambda sid: cleared.append(sid) or True):
            with self.assertRaises(KiwiError):
                cli.keyring_way(self.st, "here")
        self.assertEqual(cleared, [self.sid])


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class TestAStoreSavedWhileItIsOpened(tk.StoreBase):
    def test_the_next_save_does_not_go_over_it(self):
        """unlock() noted the file as it was after it was decrypted and unpacked: another controller's save in between was
        taken for the one opened, and the next save here put the older secrets over it."""
        key = self.init()
        st = store.Store.for_fleet(self.f.path)
        st.lock()
        newer = store.encrypt_bytes(st.recipients, store.decrypt_file(key, st.file))
        extract = store.extract

        def meanwhile(data, path):
            extract(data, path)
            util.write_bytes(st.file, newer, 0o600)
        with mock.patch.object(store, "extract", meanwhile):
            st.unlock(key)
        tk.write(os.path.join(self.secrets, "mine"), "new here")
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.sync()
        self.assertEqual(util.read_bytes(st.file), newer)


if __name__ == "__main__":
    unittest.main()
