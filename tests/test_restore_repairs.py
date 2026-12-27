"""Restores and the network's keys after the recovery review of 27 Dec 2026: a prune's word to the offsite copy, the keyring
of a controller that restores a network backup, and a store opened while another controller saves it. What the machines'
scripts do about it is tested in kiwi-modules (tests/test_backup_runs.py, tests/test_offsite_runs.py)."""
import contextlib
import hashlib
import io
import os
import subprocess
import sys
import types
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
        self.recovery = self.init()
        self.st = store.Store.for_fleet(self.f.path)
        self.sid = self.st.store_id()
        self.addCleanup(setattr, store.Store, "password_given", None)

    def test_a_key_with_a_password_keeps_it(self):
        raw = store.keyring_get(self.sid)
        mine = next(n for n, k in self.st.ways() if k == store.public_of(raw))
        wrapped = store.wrap(raw, "a password")
        store.keyring_put(self.sid, wrapped)
        store.Store.password_given = "a password"
        self.assertEqual(cli.keyring_way(self.st, "here"), (mine, None))
        self.assertEqual(store.keyring_get(self.sid), wrapped)

    def test_a_wrong_password_changes_nothing(self):
        wrapped = store.wrap(store.keyring_get(self.sid), "a password")
        store.keyring_put(self.sid, wrapped)
        ways = self.st.ways()
        store.Store.password_given = "another one"
        self.assertIsNone(cli.keyring_way(self.st, "here")[0])
        self.assertEqual((store.keyring_get(self.sid), self.st.ways()), (wrapped, ways))

    def test_a_key_the_backup_does_not_know_is_kept_and_opens_it_too(self):
        other, public = store.keygen(self.st.pq())
        store.keyring_put(self.sid, other)
        self.assertEqual(cli.keyring_way(self.st, "here"), ("here", None))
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

    def test_a_keyring_that_gives_no_key_the_second_time_changes_nothing(self):
        """keyring_key() read the keyring again and could get nothing: public_of(None) was a TypeError."""
        held, ways = store.keyring_get(self.sid), self.st.ways()
        with mock.patch.object(store, "keyring_key", return_value=None):
            way, why = cli.keyring_way(self.st, "here")
        self.assertIsNone(way)
        self.assertIn("the keyring did not give this controller's key: nothing was put in it", why)
        self.assertEqual((store.keyring_get(self.sid), self.st.ways()), (held, ways))

    def keyring_that_does_not_answer(self):
        """secret-tool as it is when it cannot ask the keyring (no keyring running, one it was not let into): its lookup ends
        with 1, as for nothing there, and says why on stderr. Its store still goes through."""
        tk.write(os.path.join(self.tmp, "bin", "secret-tool"), '#!/bin/sh\ncase $1 in\n  store) cat > "$FAKE_KEYRING/item" ;;\n'
                 '  lookup) echo "secret-tool: Cannot create an item in a locked collection" >&2; exit 1 ;;\nesac\n')
        os.chmod(os.path.join(self.tmp, "bin", "secret-tool"), 0o755)

    def test_a_keyring_that_did_not_answer_is_not_written_over(self):
        """A lookup that failed was taken for nothing there: a new key went over the one the keyring held."""
        item = os.path.join(self.keyring, "item")
        tk.write(item, store.wrap(store.keyring_get(self.sid), "a password"))
        held, ways = util.read_text(item), self.st.ways()
        self.keyring_that_does_not_answer()
        way, why = cli.keyring_way(self.st, "here")
        self.assertIsNone(way)
        self.assertIn("the keyring did not answer: nothing was put in it", why)
        self.assertEqual((util.read_text(item), self.st.ways()), (held, ways))

    def test_what_is_no_key_is_kept(self):
        """Something under this store's name that is no controller key was replaced: the keyring is the person's."""
        item = os.path.join(self.keyring, "item")
        tk.write(item, "not a key at all")
        ways = self.st.ways()
        way, why = cli.keyring_way(self.st, "here")
        self.assertIsNone(way)
        self.assertIn("is not a controller key: it is kept as it is", why)
        self.assertIn("Passwords and Keys", why)
        self.assertEqual((util.read_text(item), self.st.ways()), ("not a key at all", ways))

    def test_a_cleanup_that_failed_is_said(self):
        os.remove(os.path.join(self.keyring, "item"))
        err = io.StringIO()
        with mock.patch.object(self.st, "add", side_effect=KiwiError("full")), \
                mock.patch.object(store, "keyring_clear", lambda sid: False), contextlib.redirect_stderr(err):
            with self.assertRaises(KiwiError):
                cli.keyring_way(self.st, "here")
        self.assertIn("is still in this controller's keyring and opens nothing", err.getvalue())

    def test_a_computer_named_emergency_takes_another_name(self):
        """`emergency` is the emergency key's name: Store.add refused it, after the restored store was open."""
        os.remove(os.path.join(self.keyring, "item"))
        self.assertEqual(cli.keyring_way(self.st, "emergency"), ("emergency-2", None))

    def test_a_key_kept_that_opens_nothing_says_to_give_the_recovery_key(self):
        """Store.identity takes the keyring's key as it is: one of the other kind, or no key, is no fallback to the recovery
        key. "Opening will ask for the recovery key" was not true there."""
        other, public = store.keygen(self.st.pq())
        store.keyring_put(self.sid, other)
        kind_error = store.kind_error
        with mock.patch.object(store, "kind_error", lambda k, pq: "the other kind" if k == public else kind_error(k, pq)):
            why = cli.keyring_way(self.st, "here")[1]
        self.assertIn("Open the secret store with the recovery key (--identity FILE)", why)
        self.assertNotIn("will ask for the recovery key", why)
        self.st.lock()
        with self.assertRaisesRegex(KiwiError, "does not open"):        # (what the sentence is about)
            self.st.unlock(self.st.identity())

    def test_a_key_the_store_refused_does_not_end_the_restore(self):
        """The network is back and its store open: no key of its own for this controller is said, the restore ends as it
        does (an SFTP offsite host's confirmed key is kept after it)."""
        os.remove(os.path.join(self.keyring, "item"))
        with mock.patch.object(store.Store, "add", side_effect=KiwiError("the list of keys could not be written")):
            said = self.restore()
        self.assertIn("this controller got no key of its own for the secret store: the list of keys could not be written", said)

    def restore(self):
        """cli.restore_copy on this store as a network backup brought it back: what it said (stderr)."""
        recovery = self.recovery
        self.st.lock()
        err = io.StringIO()
        with mock.patch.object(backup, "restore_copy", lambda *a: (os.path.basename(self.f.path), [])), \
                mock.patch.object(backup, "made_at", lambda _d: None), mock.patch.object(backup, "roles_restored", lambda *a: None), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.restore_copy(types.SimpleNamespace(identity=recovery), "x.tar", b"", os.path.dirname(self.f.path)),
                             self.f.path)
        return err.getvalue()

    def test_a_key_of_the_other_kind_stays_and_the_restore_goes_on(self):
        """A classic key in the keyring and a hybrid store (or the other way round): st.add's KindError ended the restore after
        the store was open, before the offsite copy's host key was kept."""
        other, public = store.keygen(self.st.pq())
        store.keyring_put(self.sid, other)
        ways = self.st.ways()
        kind_error = store.kind_error
        with mock.patch.object(store, "kind_error", lambda k, pq: "the other kind" if k == public else kind_error(k, pq)):
            said = self.restore()
        self.assertIn("this controller's key in its keyring is %s and this secret store's keys are %s: the key is kept as it is and "
                      "does not open this store" % (("hybrid", "classic") if store.is_pq(public) else ("classic", "hybrid")), said)
        self.assertNotIn("no keyring took", said)
        self.assertEqual((store.keyring_get(self.sid), self.st.ways()), (other, ways))
        self.assertTrue(self.st.is_open())

    def test_a_key_with_a_password_is_not_said_to_open_nothing(self):
        """Without its password nothing tells whether the backup lists it: it was said not to open the store."""
        store.keyring_put(self.sid, store.wrap(store.keyring_get(self.sid), "a password"))
        store.Store.password_given = "another one"
        said = self.restore()
        self.assertNotIn("does not open", said)
        self.assertIn("Opening the secret store asks for that password, and opens with it if this network backup lists the key; "
                      "else: open the secret store with the recovery key", said)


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

    def test_a_private_save_does_not_vouch_for_the_open_tree(self):
        """save_private wrote the open store's note of the file: the open tree, older, then saved over the private one's change."""
        key = self.init()
        st = store.Store.for_fleet(self.f.path)
        st.lock()
        copy = st.private_copy(key)
        st.unlock(key)
        tk.write(os.path.join(copy["tree"], "mine"), "the private one's")
        self.assertTrue(st.save_private(copy))
        saved = util.read_bytes(st.file)
        tk.write(os.path.join(self.secrets, "mine"), "the open tree's")
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.sync()
        self.assertEqual(util.read_bytes(st.file), saved)

    def test_an_open_whose_sum_could_not_be_read_does_not_read_the_file_again(self):
        """A failed sum before the decrypt fell back to reading the file after it: a save in between was taken for this one."""
        key = self.init()
        st = store.Store.for_fleet(self.f.path)
        st.lock()
        newer = store.encrypt_bytes(st.recipients, store.decrypt_file(key, st.file))
        extract, sums = store.extract, util.sha256_file

        def meanwhile(data, path):
            extract(data, path)
            with open(st.file, "wb") as fh:
                fh.write(newer)

        def once(path, _failed=[]):
            if path == st.file and not _failed:
                _failed.append(1)
                raise OSError(5, "Input/output error")
            return sums(path)
        with mock.patch.object(store, "extract", meanwhile), mock.patch.object(util, "sha256_file", once):
            st.unlock(key)
        tk.write(os.path.join(self.secrets, "mine"), "new here")
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.sync()
        self.assertEqual(util.read_bytes(st.file), newer)

    def test_new_keys_note_the_file_they_swapped_in(self):
        key = self.init()
        st = store.Store.for_fleet(self.f.path)
        st.lock()
        st.unlock(key)
        swap, other = st.swap, b"another controller's save"

        def meanwhile(files):
            swap(files)
            with open(st.file, "wb") as fh:
                fh.write(other)
        secret, public = store.keygen(st.pq())
        ways = [(n, public if n == "recovery" else k) for n, k in st.ways()]
        with mock.patch.object(st, "swap", meanwhile):
            st.new_ways(ways, store.copy_key_from(secret), secret)
        self.assertNotEqual(st.written(), hashlib.sha256(other).hexdigest())

    def test_a_save_notes_what_it_wrote(self):
        """_encrypt noted the file as it read it again after the write: another controller's save in between was taken for this
        one's."""
        key = self.init()
        st = store.Store.for_fleet(self.f.path)
        st.lock()
        st.unlock(key)
        settle, other = util.settle, b"another controller's save"

        def meanwhile(tmp, path, *a, **k):
            settle(tmp, path, *a, **k)
            if path == st.file:
                with open(path, "wb") as fh:
                    fh.write(other)
        tk.write(os.path.join(self.secrets, "mine"), "new here")
        with mock.patch.object(util, "settle", meanwhile):
            st.sync()
        self.assertNotEqual(st.written(), hashlib.sha256(other).hexdigest())
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            tk.write(os.path.join(self.secrets, "mine"), "newer here")
            st.sync()


if __name__ == "__main__":
    unittest.main()
