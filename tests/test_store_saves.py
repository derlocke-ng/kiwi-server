"""One store opened or saved twice, including a controller that has another copy of the network open."""
import contextlib
import fcntl
import io
import json
import os
import tempfile
import types
import unittest
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import backup, cli, controlsync, store, util
from kiwiserver.util import KiwiError


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class TestSaves(tk.StoreBase):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.tmp)
        self.key = self.init()
        self.path = os.path.join(self.st.link, "mine")

    def test_open_again_here(self):
        tk.write(self.path, "new")
        self.st.unlock(self.key)
        self.assertEqual(util.read_text(self.path), "new")
        self.assertFalse(self.st.changed())
        self.st.lock()
        self.st.unlock(self.key)
        self.assertEqual(util.read_text(self.path), "new")

    def test_open_in_another_session_reads_the_save(self):
        tk.write(self.path, "new")
        with mock.patch.dict(os.environ, XDG_RUNTIME_DIR=os.path.join(self.tmp, "other")):
            self.st.unlock(self.key)
            self.assertEqual(util.read_text(self.path), "new")
            self.assertEqual(self.st.written(), util.sha256_file(self.st.file))
            tk.write(self.path, "newer")
            self.assertTrue(self.st.sync())

    def test_a_failed_save_leaves_the_open_folder(self):
        tk.write(self.path, "new")
        before = util.read_bytes(self.st.file)
        with mock.patch.object(self.st, "_encrypt", side_effect=OSError("full")), self.assertRaises(OSError):
            self.st.unlock(self.key)
        self.assertEqual(util.read_text(self.path), "new")
        self.assertEqual(util.read_bytes(self.st.file), before)

    def test_opening_or_closing_a_second_folder_keeps_the_first(self):
        st = self.st
        other = store.Store(os.path.join(self.tmp, "second"))
        for path, target in ((st.file, other.file), (st.recipients, other.recipients)):
            util.write_bytes(target, util.read_bytes(path))
        tk.write(self.path, "new")
        with self.assertRaises(KiwiError):
            other.unlock(self.key)
        other.lock()
        self.assertEqual(util.read_text(self.path), "new")
        self.assertTrue(st.sync())

    def test_no_readable_note_no_save(self):
        st = self.st
        before = util.read_bytes(st.file)
        tk.write(self.path, "new")
        for note in (b"", b"\xff"):
            with self.subTest(note=note):
                util.write_bytes(st._file_digest_path(), note)
                with self.assertRaisesRegex(KiwiError, "changed on disk") as why:
                    st.sync()
                self.assertIn(st._tree(), str(why.exception))
                self.assertEqual(util.read_bytes(st.file), before)
                self.assertEqual(util.read_text(self.path), "new")

    def test_old_opening_cannot_write_over_an_unrelated_store(self):
        st = self.st
        os.remove(st._file_digest_path())
        other = store.encrypt_bytes(st.recipients, store.with_files(store.snapshot(st.link), {"other": b"elsewhere"}))
        util.write_bytes(st.file, other, 0o600)
        tk.write(self.path, "mine")
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.sync()
        self.assertEqual(util.read_bytes(st.file), other)
        self.assertEqual(util.read_text(self.path), "mine")
        self.assertIsNone(st.written())

    def test_save_without_a_note_keeps_the_unidentified_revision(self):
        st = self.st
        os.remove(st._file_digest_path())
        other = store.encrypt_bytes(st.recipients, store.snapshot(st.link))
        util.write_bytes(st.file, other, 0o600)
        tk.write(self.path, "new")
        with mock.patch.object(util, "warn") as warning:
            self.assertTrue(st.sync())
        folder, = [os.path.join(st.dir, n) for n in os.listdir(st.dir) if n.startswith("before-save-")]
        self.assertIn(folder, str(warning.call_args))
        self.assertEqual(util.read_bytes(os.path.join(folder, store.FILE)), other)
        self.assertEqual(store.decrypt_file(self.key, st.file), store.snapshot(st.link))

    def test_a_failed_note_keeps_the_last_whole_one(self):
        st = self.st
        old = st.written()
        with mock.patch.object(os, "replace", side_effect=OSError("full")), self.assertRaises(OSError):
            st._remember_file("a" * 64)
        self.assertEqual(st.written(), old)

    def test_open_can_be_tried_again_after_a_full_ram_folder(self):
        st = self.st
        st.lock()
        with mock.patch.object(st, "_remember_file", side_effect=OSError("full")), self.assertRaises(OSError):
            st.unlock(self.key)
        self.assertFalse(os.path.exists(st.runtime()))
        st.unlock(self.key)
        self.assertEqual(st.written(), util.sha256_file(st.file))

    def test_a_failed_note_after_a_save_keeps_the_new_keys(self):
        st = self.st
        key, public = store.keygen(st.pq())
        with mock.patch.object(st, "_remember_file", side_effect=OSError("full")), mock.patch.object(util, "warn") as warning:
            st.add("second", public)
        self.assertTrue(warning.called)
        self.assertIn(("second", public), st.ways())
        self.assertEqual(store.decrypt_file(key, st.file), store.snapshot(st.link))
        tk.write(self.path, "new")      # (what the save itself noted before says that the file is this controller's)
        self.assertTrue(st.sync())
        self.assertEqual(store.decrypt_file(key, st.file), store.snapshot(st.link))

    def test_a_save_elsewhere_is_said_even_without_edits(self):
        st = self.st
        newer = store.encrypt_bytes(st.recipients, store.snapshot(st.link))
        util.write_bytes(st.file, newer, 0o600)
        with mock.patch.object(util, "warn") as warning:
            self.assertFalse(st.sync())
        self.assertIn("changed on disk", str(warning.call_args))
        self.assertEqual(util.read_bytes(st.file), newer)
        st.lock()
        self.assertFalse(st.is_open())

    def test_a_missing_file_cannot_take_the_open_folder_with_it(self):
        st = self.st
        tk.write(self.path, "new")
        os.rename(st.file, st.file + ".away")
        with self.assertRaises(KiwiError):
            st.lock()
        self.assertEqual(util.read_text(self.path), "new")
        self.assertFalse(os.path.exists(st.file))
        os.rename(st.file + ".away", st.file)
        self.assertTrue(st.sync())

    def test_a_conflict_never_publishes_the_wrong_list(self):
        st = self.st
        newer = store.encrypt_bytes(st.recipients, store.snapshot(st.link))
        util.write_bytes(st.file, newer, 0o600)
        with open(st.recipients) as old:
            with self.assertRaisesRegex(KiwiError, "changed on disk"):
                st.remove("desktop")
            self.assertTrue(os.path.samestat(os.fstat(old.fileno()), os.stat(st.recipients)))
        self.assertFalse(os.path.exists(st.changing))

    def test_a_rollback_cannot_put_back_an_older_list(self):
        st = self.st
        newer = st.ways() + [("other", store.keygen(st.pq())[1])]

        def meanwhile():
            st._write_ways(newer, st.store_id())
            util.write_bytes(st.file, store.encrypt_bytes(st.recipients, store.snapshot(st.link)), 0o600)
            st._unchanged_on_disk()
        with mock.patch.object(st, "_reencrypt", meanwhile), self.assertRaises(KiwiError):
            st.remove("desktop")
        self.assertEqual(st.ways(), newer)

    def test_a_save_from_outside_kiwi_during_encryption_stays(self):
        st, encrypt = self.st, store.encrypt_bytes
        other = encrypt(st.recipients, store.snapshot(st.link))

        def meanwhile(*a):
            util.write_bytes(st.file, other, 0o600)
            return encrypt(*a)
        tk.write(self.path, "new")
        with mock.patch.object(store, "encrypt_bytes", meanwhile), self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.sync()
        self.assertEqual(util.read_bytes(st.file), other)
        self.assertEqual(util.read_text(self.path), "new")

    def test_a_push_waits_until_the_save_is_in_place(self):
        st, settle, wrote = self.st, util.settle, []

        def install(tmp, path):
            if path in (st.file, st.recipients):
                with open(os.path.join(st.dir, ".push.lock"), "a") as other, self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                wrote.append(path)
            settle(tmp, path)
        with mock.patch.object(util, "settle", install):
            tk.write(self.path, "mine")
            st.sync()
            st.remove("desktop")
            st.seal()
        self.assertEqual(wrote, [st.file, st.recipients, st.file, st.file])

    def test_changes_to_the_list_wait_before_reading_it(self):
        st, ways = self.st, self.st.ways

        def read():
            with open(os.path.join(st.dir, ".push.lock"), "a") as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return ways()
        key = store.keygen(st.pq())[1]
        with mock.patch.object(st, "ways", read):
            st.add("second", key)
            st.replace("second", key)
            st.remove("second")

    def test_a_private_save_also_waits_for_a_push_while_closed(self):
        st = self.st
        st.lock()
        copy = st.private_copy(self.key)
        tk.write(os.path.join(copy["tree"], "mine"), "new")
        encrypt = st._encrypt

        def saving(*a, **k):
            with open(os.path.join(st.dir, ".push.lock"), "a") as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return encrypt(*a, **k)
        with mock.patch.object(st, "_encrypt", saving):
            self.assertTrue(st.save_private(copy))
        self.assertFalse(st.is_open())

    def test_a_private_copy_opens_the_bytes_it_counted(self):
        st, decrypt = self.st, store._decrypt
        st.lock()
        old = util.sha256_file(st.file)

        def meanwhile(identity, path):
            util.write_bytes(st.file, b"saved meanwhile", 0o600)
            return decrypt(identity, path)
        with mock.patch.object(store, "_decrypt", meanwhile):
            copy = st.private_copy(self.key)
        self.assertEqual(copy["file"], old)
        self.assertEqual(util.read_text(os.path.join(copy["tree"], "deep", "key")), "private")
        self.assertFalse(st.save_private(copy))
        self.assertEqual(util.read_bytes(st.file), b"saved meanwhile")

    def test_restoring_a_second_copy_checks_it_and_leaves_the_first_open(self):
        st = self.st
        extra = store.keygen(st.pq())[1]
        st._write_ways(st.ways() + [("desktop", extra)], st.store_id())
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "also")
            tk.write(path, "extra")
            self.f.defaults["backup"] = {"extra": [path]}
            data = backup.create_copy(self.f)
        before = util.read_bytes(st.file), st.ways(), os.readlink(st.link), store.keyring_get(st.store_id())
        tk.write(self.path, "only here")
        second = store.Store(os.path.join(self.tmp, "second"))
        said = io.StringIO()
        with mock.patch.object(backup, "_with_accounts", return_value=True), contextlib.redirect_stderr(said), contextlib.redirect_stdout(said):
            cli.restore_copy(types.SimpleNamespace(identity=self.key), "copy", data, second.dir)
        self.assertIn("two keys for desktop", said.getvalue())
        self.assertIn("network password", said.getvalue())
        self.assertIn("stays closed", said.getvalue())
        self.assertIn(second.dir + "/outside", said.getvalue())
        self.assertEqual(util.read_text(os.path.join(second.dir, "outside", path.lstrip("/"))), "extra")
        self.assertFalse(os.path.lexists(second.link))
        self.assertEqual(second.ways(), st.ways()[:-1])
        self.assertEqual(before, (util.read_bytes(st.file), st.ways(), os.readlink(st.link), store.keyring_get(st.store_id())))
        self.assertEqual(util.read_text(self.path), "only here")
        st.lock()
        second.unlock(self.key)
        self.assertTrue(json.loads(util.read_text(os.path.join(second.link, backup.WHOSE)))["roles"])
        self.assertFalse(os.path.exists(os.path.join(second.link, "mine")))

    def test_the_first_copy_opens_during_restore(self):
        data, st, rename = backup.create_copy(self.f), self.st, os.rename
        st.lock()
        second = store.Store(os.path.join(self.tmp, "second"))

        def meanwhile(a, b, *args, **kw):
            if b == st._home_runtime() and not st.is_open():
                with mock.patch.object(os, "rename", rename):
                    st.unlock(self.key)
                    tk.write(self.path, "mine")
            return rename(a, b, *args, **kw)
        with mock.patch.object(os, "rename", meanwhile), contextlib.redirect_stdout(io.StringIO()):
            cli.restore_copy(types.SimpleNamespace(identity=self.key), "copy", data, second.dir)
        self.assertTrue(st.is_open())
        self.assertEqual(util.read_text(self.path), "mine")
        self.assertFalse(os.path.lexists(second.link))
        self.assertTrue(store.decrypt_file(self.key, second.file))


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class TestMakingAStore(tk.StoreBase):
    def test_an_edit_during_the_first_check_keeps_the_secrets_folder(self):
        st, decrypt = store.Store(self.tmp), store._decrypt
        path = os.path.join(st.link, "deep", "key")

        def meanwhile(identity, source):
            tk.write(path, "added meanwhile")
            return decrypt(identity, source)
        with mock.patch.object(store, "_decrypt", meanwhile), self.assertRaisesRegex(KiwiError, "changed"):
            st.init()
        self.assertFalse(os.path.islink(st.link))
        self.assertEqual(util.read_text(path), "added meanwhile")
        self.assertFalse(os.path.exists(st.file))

    def test_a_file_that_arrives_during_init_stays(self):
        st, encrypt = store.Store(self.tmp), store.encrypt_bytes

        def meanwhile(*a):
            tk.write(st.file, "someone else's")
            return encrypt(*a)
        with mock.patch.object(store, "encrypt_bytes", meanwhile), self.assertRaises(FileExistsError):
            st.init()
        self.assertEqual(util.read_text(st.file), "someone else's")
        self.assertEqual(util.read_text(os.path.join(st.link, "deep", "key")), "private")

    def test_a_failed_check_leaves_another_writers_files(self):
        st, decrypt = store.Store(self.tmp), store._decrypt

        def meanwhile(identity, path):
            for name in (st.file, st.recipients):
                tk.write(name, "someone else's")
            return decrypt(identity, path)
        with mock.patch.object(store, "_decrypt", meanwhile), self.assertRaises(KiwiError):
            st.init()
        self.assertFalse(os.path.islink(st.link))
        self.assertEqual(util.read_text(os.path.join(st.link, "deep", "key")), "private")
        for name in (st.file, st.recipients):
            self.assertEqual(util.read_text(name), "someone else's")

    def test_init_leaves_an_existing_keyring_item(self):
        tk.write(os.path.join(self.keyring, "item"), "already here")
        st = store.Store(self.tmp)
        recovery, saved = st.init()
        self.assertFalse(saved)
        self.assertEqual(store.keyring_get(st.store_id()), "already here")
        st.lock()
        st.unlock(recovery)
        self.assertEqual(util.read_text(os.path.join(st.link, "deep", "key")), "private")

    def test_undo_never_clears_another_key(self):
        def full(*a):
            tk.write(os.path.join(self.keyring, "item"), "someone else's")
            raise OSError("full")
        st = store.Store(self.tmp)
        with mock.patch.object(st, "_open", full), self.assertRaises(OSError):
            st.init()
        self.assertEqual(util.read_text(os.path.join(self.keyring, "item")), "someone else's")


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class TestOneKeyAtATime(tk.StoreBase):
    def test_a_folder_join_keeps_a_key_put_in_meanwhile(self):
        self.init()
        folder = os.path.join(self.tmp, "shared")
        controlsync.push_dir(self.tmp, "fleet.yaml", folder)
        sid = store.Store(self.tmp).store_id()
        store.keyring_clear(sid)
        other, make = store.keygen()[0], store.keygen

        def meanwhile(pq):
            store.keyring_put(sid, other)
            return make(pq)
        with mock.patch.object(store, "keygen", meanwhile):
            with self.assertRaises(KiwiError):
                controlsync.request_join(os.path.join(self.tmp, "new"), folder, "here")
        self.assertEqual(store.keyring_get(sid), other)
        self.assertFalse(controlsync.requests(folder))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "new", store.RECIPIENTS)))       # (alone it would keep every first pull out)

    def test_two_joins_cannot_replace_each_others_key(self):
        import concurrent.futures
        import threading
        self.init()
        st = store.Store(self.tmp)
        store.keyring_clear(st.store_id())
        both, make = threading.Barrier(2), store.keygen

        def together(pq):
            key = make(pq)
            both.wait(5)       # each has seen an empty keyring
            return key

        def join():
            try:
                return st.join()
            except KiwiError:
                return None
        with mock.patch.object(store, "keygen", together), concurrent.futures.ThreadPoolExecutor(2) as pool:
            keys = list(pool.map(lambda _i: join(), range(2)))
        self.assertCountEqual(keys, [None, store.public_of(store.keyring_get(st.store_id()))])

    def test_a_password_change_cannot_replace_a_new_key(self):
        self.init()
        st = store.Store(self.tmp)
        other, wrap = store.keygen(st.pq())[0], store.wrap

        def meanwhile(*args):
            store.keyring_put(st.store_id(), other)
            return wrap(*args)
        with mock.patch.object(store, "wrap", meanwhile), mock.patch("sys.stdin", io.StringIO("long password\n" * 2)):
            rc, _out, _err = self.run_cli("secrets", "password", self.f.path, "--password-stdin")
        self.assertNotEqual(rc, 0)
        self.assertEqual(store.keyring_get(st.store_id()), other)
