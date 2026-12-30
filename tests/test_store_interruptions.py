"""One change interrupted by another. These run with classic age too, including the keyring part of a rekey."""
import contextlib
import errno
import fcntl
import json
import os
import select
import shutil
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest import mock

import test_kiwiserver as tk
import test_storemove as moves
from kiwiserver import cli, controlsync, merge, store, util
from kiwiserver.util import KiwiError

LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib")


class Making(tk.StoreBase):
    def test_no_lease(self):
        st = store.Store(self.tmp)
        with mock.patch.object(fcntl, "fcntl", side_effect=OSError(errno.EOPNOTSUPP, "no leases")):
            key, _ = st.init()
            self.assertFalse(os.path.exists(st.link + ".replaced"))
            st.lock()
            self.assertFalse(any(n.startswith(".closing-") for n in os.listdir(self.run_dir)))
            self.assertIn(b"private", store.decrypt_file(key, st.file))

    def test_the_signing_key_is_made_in_memory(self):
        st, found = store.Store(self.tmp), []
        encrypt = store.encrypt_bytes

        def see(*args):
            found.extend(os.listdir(st.link))
            return encrypt(*args)
        with mock.patch.object(store, "encrypt_bytes", see):
            key, _ = st.init()
        self.assertNotIn(store.COPY_KEY, found)
        self.assertEqual(util.read_text(os.path.join(st.link, store.COPY_KEY)).strip(), store.copy_key_from(key))

    def test_no_keyring_says_which_key_to_keep(self):
        with mock.patch.object(store, "keyring_read", return_value=(None, False)):
            rc, out, err = self.run_cli("secrets", "init", self.f.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("recovery key", err)
        key, = [word for word in out.split() if store.is_identity(word)]
        self.assertIn(b"private", store.decrypt_file(key, store.Store(self.tmp).file))

    def test_close_without_a_folder(self):
        missing = store.Store(os.path.join(self.tmp, "missing"))
        missing.lock()
        self.assertFalse(os.path.exists(missing.dir))

    def test_a_cut_on_a_mount_with_neither_kind_of_link(self):
        # Stop just after reserving the name. No except or finally runs.
        code = """from kiwiserver import store, util
import errno, os, sys
st = store.Store(sys.argv[1])
opened, sync, noted = os.open, os.fsync, []
def remember(fd):
    sync(fd)
    if os.path.samefile(fd, st.dir) and os.path.isfile(st.file + ".starting/copy"):
        noted.append(True)
def reserve(path, flags, *args, **kw):
    fd = opened(path, flags, *args, **kw)
    if path == st.file and flags & os.O_CREAT:
        os._exit(17 if noted else 16)
    return fd
def unsupported(*args):
    raise OSError(errno.EOPNOTSUPP, "no links")
os.open, os.fsync, os.link, util._rename_new = reserve, remember, unsupported, lambda *a: False
st.init()
"""
        child = subprocess.run([sys.executable, "-c", code, self.tmp], env=dict(os.environ, PYTHONPATH=LIB), timeout=10)
        self.assertEqual(child.returncode, 17)
        st = store.Store(self.tmp)
        with self.assertRaisesRegex(KiwiError, "starting"):
            st.exists()
        self.assertEqual(util.read_text(os.path.join(st.link, "deep/key")), "private")
        self.assertTrue(util.read_bytes(os.path.join(st.file + ".starting", "copy")))

    def test_the_first_copy_stops_before_fdopen(self):
        st, opened = store.Store(self.tmp), os.fdopen

        def stop(fd, *args, **kw):
            if os.readlink("/proc/self/fd/%s" % fd) == st.file:
                os.close(fd)
                raise KeyboardInterrupt
            return opened(fd, *args, **kw)
        with mock.patch.object(os, "link", side_effect=OSError(errno.EOPNOTSUPP, "no links")), \
                mock.patch.object(util, "_rename_new", return_value=False, create=True), mock.patch.object(os, "fdopen", stop), \
                self.assertRaises(KeyboardInterrupt):
            st.init()
        self.assertFalse(os.path.lexists(st.file))
        self.assertIn(b"private", store.decrypt_file(st.init()[0], st.file))

    def test_a_mount_that_refuses_both_link_and_rename(self):
        st = store.Store(self.tmp)
        with mock.patch.object(os, "link", side_effect=PermissionError(errno.EPERM, "no links")), \
                mock.patch("ctypes.CDLL") as libc, mock.patch("ctypes.get_errno", return_value=errno.EPERM):
            libc.return_value.renameat2.return_value = -1
            key, _ = st.init()
        self.assertIn(b"private", store.decrypt_file(key, st.file))
        self.assertFalse(os.path.exists(st.file + ".starting"))

    def test_an_exclusive_copy_that_lost_the_name_has_nothing_to_undo(self):
        st = store.Store(self.tmp)

        def meanwhile(tmp, path):
            tk.write(path, "someone else's")
            return False
        with mock.patch.object(os, "link", side_effect=OSError(errno.EOPNOTSUPP, "no links")), \
                mock.patch.object(util, "_rename_new", meanwhile), self.assertRaises(FileExistsError):
            st.init()
        self.assertEqual(util.read_text(st.file), "someone else's")
        self.assertFalse(st.left)

    def test_keyring_lock_is_private(self):
        with mock.patch.object(util, "dir_lock", wraps=util.dir_lock) as lock:
            with store.keyring_lock():
                folder = lock.call_args.args[0]
                self.assertNotIn(folder, ("/dev/shm", "/run/user/%d" % os.getuid()))
                self.assertEqual(os.lstat(folder).st_uid, os.getuid())
                self.assertFalse(os.lstat(folder).st_mode & 0o077)
                self.assertFalse(os.path.islink(folder))

    def test_a_close_cannot_take_a_folder_that_is_still_opening(self):
        st = store.Store(self.tmp)
        link = os.symlink

        def publish(source, target):
            if target == st.link:
                # The folder already has an owner. Closing it before its link exists would take the opening away.
                code = """from kiwiserver import store, util
import sys
util.LOCK_WAIT = 0
try:
    store.Store(sys.argv[1]).lock()
except util.LockBusy:
    print("busy")
"""
                result = subprocess.check_output([sys.executable, "-c", code, st.dir], env=dict(os.environ, PYTHONPATH=LIB), text=True, timeout=3)
                self.assertEqual(result.strip(), "busy")
            return link(source, target)
        with mock.patch.object(os, "symlink", publish):
            st.init()
        self.assertTrue(st.is_open())

    def test_only_the_store_needs_ram(self):
        st = store.Store(self.tmp)
        with mock.patch.dict(os.environ, KIWI_STORE_RAM=self.run_dir), mock.patch.object(util, "ram_dir", return_value="/dev/null/no"), \
                mock.patch.object(store, "keyring_lock", side_effect=AssertionError("no keyring to lock")), \
                mock.patch.object(store, "keyring_read", return_value=(None, False)):
            recovery, saved = st.init()
            self.assertFalse(saved)
            st.lock()
            st.unlock(recovery)
            self.assertTrue(st.is_open())

    def test_a_missing_keyring_cannot_stop_cleanup(self):
        st = store.Store(self.tmp)

        def full(data):
            self.enterContext(mock.patch.object(store, "keyring_lock", side_effect=OSError("no keyring")))
            raise OSError("no room for the store")
        with mock.patch.object(st, "_open", full), self.assertRaisesRegex(OSError, "no room for the store"):
            st.init()
        self.assertFalse(os.path.exists(st.file) or os.path.exists(st.recipients))
        self.assertEqual(util.read_text(os.path.join(st.link, "deep", "key")), "private")
        self.assertIn("keyring", str(st.left))

    def test_a_writer_still_has_the_old_file(self):
        st = store.Store(self.tmp)
        with open(os.path.join(st.link, "deep", "key"), "a") as editor:
            with self.assertRaisesRegex(KiwiError, "plain text"):
                st.init()
            editor.write(" after the rename")
        self.assertFalse(os.path.exists(st.link + ".replaced"))
        self.assertFalse(st.exists())
        self.assertEqual(util.read_text(os.path.join(st.link, "deep", "key")), "private after the rename")
        self.assertIn(b"private after the rename", store.decrypt_file(st.init()[0], st.file))

    def test_a_failed_last_look_keeps_the_original(self):
        st, snapshot, looks = store.Store(self.tmp), store.snapshot, []

        def fail(folder):
            if folder == st.link + ".replaced":
                looks.append(os.path.islink(st.link))
                if len(looks) == 2:
                    raise OSError("read failed")
            return snapshot(folder)
        with mock.patch.object(store, "snapshot", fail), self.assertRaisesRegex(KiwiError, "plain text"):
            st.init()
        self.assertFalse(any(looks))         # nothing can be written through a link that is about to go
        self.assertFalse(st.exists())
        self.assertEqual(util.read_text(os.path.join(st.link, "deep", "key")), "private")

    def test_no_hard_links(self):
        st, opened = store.Store(self.tmp), os.open

        def see(path, flags, *args, **kw):
            fd = opened(path, flags, *args, **kw)
            if path == st.file and flags & os.O_CREAT:
                os.close(fd)
                self.fail("the name was published before its contents")
            return fd
        with mock.patch.object(os, "link", side_effect=OSError(errno.EOPNOTSUPP, "no links")) as link, mock.patch.object(os, "open", see):
            key, _ = st.init()
            link.assert_called_once()
            self.assertIn(b"private", store.decrypt_file(key, st.file))

    def test_break_after_publication(self):
        st, link = store.Store(self.tmp), os.link

        def stop(*args):
            link(*args)
            raise KeyboardInterrupt
        with mock.patch.object(os, "link", stop), self.assertRaises(KeyboardInterrupt):
            st.init()
        self.assertFalse(st.exists())
        self.assertTrue(st.init())


class Open(moves.Moves, tk.StoreBase):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.tmp)
        self.key = self.init()
        self.sid = self.st.store_id()
        self.mine = os.path.join(self.st.link, "mine")

    def test_retry_without_the_link(self):
        st = self.st
        tk.write(self.mine, "mine")
        os.remove(st.link)          # opening just before making it, or closing just after removing it
        with mock.patch.object(util, "warn") as warning:
            st.unlock(self.key)
        saved, = [os.path.join(self.run_dir, n) for n in os.listdir(self.run_dir) if n.startswith(".closing-")]
        self.assertIn(saved, str(warning.call_args))
        self.assertEqual(util.read_text(os.path.join(saved, "secrets/mine")), "mine")
        self.assertEqual(util.read_text(os.path.join(st.runtime(), "fleet-dir")), st.dir)
        self.assertTrue(st.is_open())
        os.remove(st.link)
        st.lock()
        self.assertFalse(os.path.isdir(st.runtime()))

    def test_nothing_is_made_in_memory_after_the_close(self):
        home = self.st.runtime()
        self.st.lock()
        for path in ("output/.rendered-prints.json", "secrets/mine", "fleet/fleet.yaml", "answers.json"):
            with self.subTest(path=path), self.assertRaises(util.NamedError) as e:
                util.write_text(os.path.join(home, path), "late")
            self.assertEqual(e.exception.name, "store-locked")
            self.assertFalse(os.path.lexists(home))

    def test_another_copy_that_opened_in_between_keeps_its_store(self):
        """Two copies of the network find the same leftover. The other one takes the place while this one unpacks: it holds the lock then."""
        st, home, real, held = self.st, self.st.runtime(), store.extract, threading.Event()
        st.lock()
        os.makedirs(os.path.join(home, "output"))
        other = os.path.join(self.tmp, "another")
        os.mkdir(other)

        def opens():
            with util.dir_lock(os.path.join(self.run_dir, ".place-" + os.path.basename(home)), None):
                held.set()
                time.sleep(0.3)
                shutil.rmtree(home)
                tk.write(os.path.join(home, "secrets/mine"), "theirs")
                tk.write(os.path.join(home, "digest"), "x")
                tk.write(os.path.join(home, "fleet-dir"), other)
                os.symlink(os.path.join(home, "secrets"), os.path.join(other, "secrets"))
        thread = threading.Thread(target=opens)

        def extract(data, tree):
            thread.start()
            held.wait(10)
            return real(data, tree)
        with mock.patch.object(store, "extract", extract), self.assertRaises(util.NamedError) as e:
            st.unlock(self.key)
        thread.join()
        self.assertEqual(e.exception.name, "store-in-use")
        self.assertEqual(util.read_text(os.path.join(home, "secrets/mine")), "theirs")
        self.assertEqual([n for n in os.listdir(self.run_dir) if n.startswith((".left-", ".opening-"))], [])
        shutil.rmtree(home)
        st.unlock(self.key)

    def test_no_rendering_makes_the_folder_of_a_closed_store(self):
        home = self.st.runtime()
        self.st.lock()
        r = types.SimpleNamespace(out_dir=os.path.join(home, "output"), media_dir=None)
        o = types.SimpleNamespace(stack=os.path.join(home, "output/fig/fig.stack"))
        for what in (lambda: cli.Renderer._render(r, types.SimpleNamespace(name="fig", target="debian")), lambda: cli.Renderer.write_stack(r, o, None, None, None)):
            with self.assertRaises(util.NamedError) as e:
                what()
            self.assertEqual(e.exception.name, "store-locked")
            self.assertFalse(os.path.lexists(home))

    def test_a_folder_left_in_memory_keeps_no_key_out(self):
        """kiwi2, 30 Dec 2026: a file written right after the close made this folder anew, with no owner in it."""
        st, home = self.st, self.st.runtime()
        for more in ("", "fleet/fleet.yaml", "secrets/mine"):
            with self.subTest(more=more):
                st.lock()
                os.makedirs(os.path.join(home, "output"))
                open(os.path.join(home, ".kiwi-lock"), "w").close()
                tk.write(os.path.join(home, "output", ".rendered-prints.json"), "{}")
                if more:
                    tk.write(os.path.join(home, more), "written late")
                st.lock()               # closing it once more says nothing either
                with mock.patch.object(util, "warn") as warning:
                    st.unlock(self.key)
                self.assertTrue(st.is_open())
                self.assertFalse(os.path.lexists(self.mine))        # (what lay there is not taken for the store's)
                left = [os.path.join(self.run_dir, n) for n in os.listdir(self.run_dir) if n.startswith(".left-")]
                self.assertEqual(len(left), bool(more))
                if more:
                    self.assertIn(left[0], str(warning.call_args))
                    self.assertEqual(util.read_text(os.path.join(left[0], more)), "written late")
                    self.assertFalse(os.path.lexists(os.path.join(left[0], "output")))
                    shutil.rmtree(left[0])

    def test_another_copys_folder_in_memory_stays(self):
        st, home = self.st, self.st.runtime()
        os.remove(os.path.join(home, "fleet-dir"))      # its own, open, the note of its owner gone: nothing is taken out from under it
        with self.assertRaisesRegex(KiwiError, "Cannot tell which network"):
            st.lock()
        self.assertTrue(os.path.isfile(os.path.join(home, "secrets", "seed")) or os.listdir(os.path.join(home, "secrets")))
        other = store.Store(os.path.join(self.tmp, "other"))        # and a second copy does not take it for a leftover
        os.mkdir(other.dir)
        shutil.copy(st.file, other.dir)
        shutil.copy(st.recipients, other.dir)
        with self.assertRaisesRegex(KiwiError, "Cannot tell which network"):
            other.unlock(self.key)
        self.assertTrue(os.listdir(os.path.join(home, "secrets")))

    def test_a_writer_can_finish_after_close(self):
        st = self.st
        path = os.path.join("deep", "key")
        with open(os.path.join(st.link, path), "a") as out, mock.patch.object(util, "warn") as warning:
            st.lock()
            out.write(" late")
        folder, = [os.path.join(self.run_dir, d) for d in os.listdir(self.run_dir) if d.startswith(".closing-")]
        self.assertIn(folder, str(warning.call_args))
        self.assertEqual(util.read_text(os.path.join(folder, "secrets", path)), "private late")
        st.unlock(self.key)
        self.assertTrue(st.is_open())

    def test_copied_link(self):
        st = self.st
        other = store.Store(os.path.join(self.tmp, "other"))
        os.mkdir(other.dir)
        for path in (st.file, st.recipients, st.link):
            shutil.copy(path, other.dir, follow_symlinks=False)
        tk.write(self.mine, "mine")
        self.assertNotIn("secrets/mine", merge.local_tree(other.dir, "", (), self.key))
        merge.put_tree(other.dir, "", (), {"secrets/another": b"only there"}, st=other)
        self.assertFalse(os.path.exists(os.path.join(st.link, "another")))
        self.assertIn(b"only there", store.decrypt_file(self.key, other.file))
        before = util.read_bytes(other.file)
        other.lock()
        self.assertEqual(util.read_text(self.mine), "mine")
        self.assertEqual(util.read_bytes(other.file), before)
        if not os.path.lexists(other.link):
            os.symlink(os.readlink(st.link), other.link)
        with self.assertRaises(KiwiError):
            other.unlock(self.key)
        self.assertTrue(st.sync())

    def test_a_marker_left_after_the_save(self):
        st, remove = self.st, os.remove
        secret, public = store.keygen()

        def full(path):
            if path == st.changing:
                raise OSError("full")
            remove(path)
        with mock.patch.object(os, "remove", full), contextlib.suppress(OSError, KiwiError):
            st.add("another", public)
        self.assertIn(("another", public), st.ways())
        st.sync()
        self.assertEqual(store.decrypt_file(secret, st.file), store.snapshot(st.link))

    def test_closed_reads_make_no_files(self):
        st = self.st
        st.lock()
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(self.tmp, ".push.lock"))
        with mock.patch.dict(os.environ, XDG_RUNTIME_DIR="/dev/null/no"), mock.patch.object(util, "ram_dir", return_value="/dev/null/no"):
            with st.settled():
                self.assertTrue(st.ways())
            self.assertFalse(os.path.exists(os.path.join(self.tmp, ".push.lock")))
            self.assertTrue(controlsync._signing_keys(self.tmp, st, self.key)[1])

    def test_open_before_the_update(self):
        st = self.st
        os.remove(st._file_digest_path())
        os.remove(os.path.join(st.runtime(), store.RECIPIENTS))
        before = store.encrypt_bytes(st.recipients, store.snapshot(st.link))
        util.write_bytes(st.file, before)
        tk.write(self.mine, "new")
        st.lock()
        st.unlock(self.key)
        self.assertEqual(util.read_text(self.mine), "new")
        saved, = [n for n in os.listdir(st.dir) if n.startswith("before-save-")]
        self.assertEqual(util.read_bytes(os.path.join(st.dir, saved, store.FILE)), before)

    def test_an_edit_back_to_the_old_value(self):
        st = self.st
        tk.write(self.mine, "B")
        with mock.patch.object(st, "_remember_tree", side_effect=OSError("full")):
            self.assertTrue(st.sync())
            self.assertFalse(st.changed())
            self.assertFalse(st.sync())
        os.remove(self.mine)
        self.assertTrue(st.changed())
        st.lock()
        st.unlock(self.key)
        self.assertFalse(os.path.exists(self.mine))

    def test_an_edit_back_before_a_push(self):
        st = self.st
        tk.write(self.mine, "B")
        with mock.patch.object(st, "_remember_tree", side_effect=OSError("full")):
            self.assertTrue(st.sync())
        os.remove(self.mine)
        util.write_bytes(st.file, store.encrypt_bytes(st.recipients, b"another copy"))
        self.assertTrue(st.changed())
        with self.assertRaises(KiwiError):
            st.lock()
        self.assertTrue(st.is_open())

    def test_the_owner_cannot_be_read(self):
        st, read = self.st, util.read_text
        path = os.path.join(st.runtime(), "fleet-dir")
        tk.write(self.mine, "mine")

        def fail(name):
            if name == path:
                raise OSError("not readable")
            return read(name)
        for action in (st.sync, st.lock):
            with self.subTest(action=action), mock.patch.object(util, "read_text", fail), self.assertRaises(KiwiError):
                action()
            self.assertEqual(util.read_text(self.mine), "mine")
        self.assertTrue(st.sync())

    def test_restore_with_its_own_ram(self):
        st = self.st
        st.lock()
        other = store.Store(self.tmp, ram=self.run_dir)
        with mock.patch.dict(os.environ, KIWI_STORE_RAM="/dev/null/nowhere"):
            other.unlock(self.key)
            self.assertEqual(util.read_text(os.path.join(other.link, "deep/key")), "private")

    def test_a_failed_rename_leaves_no_empty_folder(self):
        st, replace = self.st, os.replace
        data = store.snapshot(st.link)

        def full(a, b):
            if os.path.basename(b).startswith((".before-keys-", ".closing-")):
                raise OSError("full")
            replace(a, b)
        with mock.patch.object(os, "replace", full):
            with self.assertRaises(OSError):
                st._refresh(data, data, util.read_bytes(st.file))
            with self.assertRaises(OSError):
                st.lock()
        self.assertFalse([n for n in os.listdir(self.run_dir) if n.startswith((".before-keys-", ".closing-"))])
        self.assertEqual(store.snapshot(st._tree()), data)

    def test_an_edit_while_the_next_store_is_unpacked(self):
        st, extract = self.st, store.extract
        tk.write(self.mine, "mine")
        kept = store.snapshot(st.link)

        def meanwhile(data, tree):
            extract(data, tree)
            self.assertEqual(util.read_text(self.mine), "mine")
            tk.write(self.mine, "later")
        with mock.patch.object(store, "extract", meanwhile), self.assertRaisesRegex(KiwiError, "changed again"):
            st.unlock(self.key, kept=kept)
        self.assertEqual(util.read_text(self.mine), "later")
        self.assertTrue(st.changed())
        self.assertFalse(any(n.startswith(".opening-") for n in os.listdir(self.run_dir)))

    def test_full_at_the_first_note(self):
        st, replace = self.st, os.replace
        note = st._digest_file()
        tk.write(self.mine, "new")

        def full(a, b):
            if b == note:
                raise OSError("full")
            replace(a, b)
        with mock.patch.object(os, "replace", full), mock.patch.object(util, "warn") as warning:
            st.sync()
        self.assertTrue(warning.called)
        st.lock()
        st.unlock(self.key)
        self.assertEqual(util.read_text(self.mine), "new")

    def test_a_cut_right_after_the_save_is_still_its_own_file(self):
        """The new secrets.age was in place and nothing had noted it: the open store took its own save for another controller's,
        and refused every change of its keys from then on."""
        st, replace = self.st, os.replace

        class Cut(BaseException):
            pass

        def cut(a, b):
            if b == st._file_digest_path():
                raise Cut()
            replace(a, b)
        tk.write(self.mine, "new")
        with mock.patch.object(os, "replace", cut):
            self.assertRaises(Cut, st.sync)
        self.assertEqual(st.written(), util.sha256_file(st.file))
        st.add("phone", store.keygen(st.pq())[1])
        self.assertIn("phone", dict(st.ways()))
        st.lock()
        st.unlock(self.key)
        self.assertEqual(util.read_text(self.mine), "new")
        # another controller's save stays one that is not written over
        with mock.patch.object(os, "replace", cut):
            tk.write(self.mine, "newer")
            self.assertRaises(Cut, st.sync)
        with open(st.file, "ab") as f:
            f.write(b"x")
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.add("tablet", store.keygen(st.pq())[1])

    def test_both_notes_fail_after_the_save(self):
        st, replace = self.st, os.replace
        notes = (st._digest_file(), st._file_digest_path())
        tk.write(self.mine, "mine")

        def full(a, b):
            if b in notes:
                raise OSError("full")
            replace(a, b)
        with mock.patch.object(os, "replace", full), mock.patch.object(util, "warn") as warning:
            st.sync()
        self.assertEqual(warning.call_count, 2)
        st.lock()
        st.unlock(self.key)
        self.assertEqual(util.read_text(self.mine), "mine")

    def test_only_the_list_changed(self):
        st, encrypt = self.st, store.encrypt_bytes
        before = util.read_bytes(st.file)

        def meanwhile(*args):
            data = encrypt(*args)
            st._write_ways(st.ways()[1:], self.sid)
            return data
        tk.write(self.mine, "new")
        with mock.patch.object(store, "encrypt_bytes", meanwhile), self.assertRaises(KiwiError):
            st.sync()
        self.assertEqual(util.read_bytes(st.file), before)
        self.assertEqual(util.read_text(self.mine), "new")

    def test_the_private_copy_can_be_rescued(self):
        st = self.st
        copy = st.private_copy(self.key)
        path = os.path.join(copy["tree"], "mine")
        tk.write(path, "private")
        tk.write(self.mine, "public")
        st.sync()
        with mock.patch.object(util, "warn") as warning, self.assertRaises(KiwiError) as why:
            st.save_private(copy)
        self.assertIn(copy["tree"], str(why.exception) + str(warning.call_args))
        self.assertEqual(util.read_text(path), "private")

    def test_two_restores_using_one_key(self):
        st = self.st
        other = store.Store(os.path.join(self.tmp, "other"), ram=os.path.join(self.tmp, "apart"))
        os.mkdir(other.dir)
        for path in (st.file, st.recipients):
            shutil.copy(path, other.dir)
        other.unlock(self.key)
        store.keyring_clear(self.sid)

        def meanwhile(*args):
            self.assertEqual(cli.keyring_way(other, "there"), ("there", None))
            raise OSError("full")
        with mock.patch.object(st, "add", meanwhile), self.assertRaises(OSError):
            cli.keyring_way(st, "here")
        key = store.keyring_get(self.sid)
        self.assertTrue(key)
        self.assertEqual(store.decrypt_file(key, other.file), store.snapshot(other.link))

    def test_pull_after_the_last_check(self):
        st = self.st
        before = util.read_bytes(self.f.path)
        got = controlsync._blobs(self.tmp, "fleet.yaml", st)
        got["fleet.yaml.age"] = store.encrypt_bytes(st.recipients, b"new fleet")

        def late(*args):
            tk.write(self.mine, "new")
            return False
        with mock.patch.object(controlsync, "_written", late), self.assertRaises(KiwiError):
            controlsync._take(self.tmp, "fleet.yaml", st, got, self.key)
        self.assertEqual(util.read_bytes(self.f.path), before)
        self.assertEqual(util.read_text(self.mine), "new")
        self.assertTrue(st.sync())

    def test_force_keeps_the_open_change(self):
        st = self.st
        os.remove(os.path.join(st.runtime(), store.RECIPIENTS))       # the previous release left just the file sum
        got = controlsync._blobs(self.tmp, "fleet.yaml", st)
        got["secrets.age"] = store.encrypt_bytes(st.recipients, store.snapshot(st.link))
        tk.write(self.mine, "new")
        data = store.snapshot(st.link)
        with mock.patch.object(util, "warn") as warning:
            controlsync._take(self.tmp, "fleet.yaml", st, got, self.key, force=True)
        kept, = [os.path.join(self.tmp, "control", p) for p in os.listdir(os.path.join(self.tmp, "control")) if p.startswith("secrets.age.unsaved-")]
        self.assertIn(kept, str(warning.call_args))
        self.assertEqual(store.decrypt_file(self.key, kept), data)
        self.assertFalse(os.path.exists(self.mine))

    def test_edit_settings_during_a_pull(self):
        st = self.st
        got = controlsync._blobs(self.tmp, "fleet.yaml", st)
        was = util.read_bytes(st.file)

        def late(*args):
            tk.write(self.f.path, "mine")
            return False
        with mock.patch.object(controlsync, "_written", late), self.assertRaises(KiwiError):
            controlsync._take(self.tmp, "fleet.yaml", st, got, self.key)
        self.assertEqual(util.read_text(self.f.path), "mine")
        self.assertEqual(util.read_bytes(st.file), was)
        self.assertTrue(st.is_open())

    def test_recover_under_the_push_lock(self):
        st = self.st
        control = os.path.join(self.tmp, "control")
        order, lock, seen = [], util.dir_lock, set()

        @contextlib.contextmanager
        def see(folder, name=".kiwi-lock", **kw):
            key = os.path.realpath(folder), name
            if key not in getattr(util._held, "dirs", set()):
                rank = {control: 1, self.tmp: 2, st.runtime(): 3}.get(key[0], 4)
                self.assertEqual(order + [rank], sorted(order + [rank]))
                order.append(rank)
                seen.add(tuple(dict.fromkeys(order)))
                try:
                    with lock(folder, name, **kw):
                        yield
                finally:
                    order.pop()
            else:
                yield
        st._write_journal({"phase": "staging", "files": []})
        with mock.patch.object(util, "dir_lock", see):
            controlsync._signing_keys(self.tmp, st, self.key, first=True)
            st.seal()
            st.lock()
            st.unlock(self.key)
            with controlsync.one_sync(self.tmp):
                controlsync._take(self.tmp, "fleet.yaml", st, controlsync._blobs(self.tmp, "fleet.yaml", st), self.key, force=True)
            new, recovery = self.hybrid()
            st.move_pq({"desktop": new}, recovery, keyring=new, held=store.keyring_get(self.sid))
        self.assertIn((1, 2, 3, 4), seen)
        self.assertFalse(os.path.isfile(os.path.join(st.dir, store.JOURNAL)))

    def test_keyring_lock_across_sessions(self):
        with store.keyring_lock():
            env = dict(os.environ, XDG_RUNTIME_DIR=os.path.join(self.tmp, "elsewhere"), PYTHONPATH=LIB)
            code = """from kiwiserver import store, util
real = util.dir_lock
util.dir_lock = lambda *a: real(*a, timeout=0)
try:
    with store.keyring_lock():
        print('free')
except util.LockBusy as e:
    print(e)
"""
            out = subprocess.check_output([sys.executable, "-c", code], env=env, text=True, timeout=5)
        self.assertIn(str(os.getpid()), out)

    def test_bounded_wait(self):
        path = os.path.join(self.tmp, ".push.lock")
        with open(path, "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            code = """from kiwiserver import store, util
import sys
from unittest import mock
with mock.patch.object(util.time, 'monotonic', side_effect=[0, 60]):
    try:
        with store.Store(sys.argv[1]).alone():
            print('free')
    except util.LockBusy as e:
        print(e)
"""
            out = subprocess.check_output([sys.executable, "-c", code, self.tmp], env=dict(os.environ, PYTHONPATH=LIB), text=True, timeout=2)
        self.assertIn(str(os.getpid()), out)
        self.assertIn("60", out)

    def api(self):
        api = mock.Mock()
        api.call.return_value = (400, {"error": "refused"})
        self.enterContext(mock.patch.object(controlsync, "remote_of", return_value={"store": self.sid}))
        self.enterContext(mock.patch.object(controlsync, "push_api"))
        self.enterContext(mock.patch.object(controlsync, "api_for", return_value=(api, None)))
        self.enterContext(mock.patch.object(store, "keygen", return_value=store.keygen()))
        return api

    def test_pending_note_full(self):
        api = self.api()
        held = store.keyring_get(self.sid)
        with mock.patch.object(util, "write_text", side_effect=OSError("full")), self.assertRaises(OSError):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        self.assertEqual((store.keyring_get(self.sid), store.keyring_get(self.sid + store.BEFORE)), (held, None))
        api.call.assert_not_called()
        with self.assertRaisesRegex(KiwiError, "refused"):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        api.call.assert_called_once()
        self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))

    def test_undo_needs_answers_and_the_exact_key(self):
        api = self.api()
        api.call.side_effect = KeyboardInterrupt
        before = store.keyring_get(self.sid)
        with self.assertRaises(KeyboardInterrupt):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        new, pending = store.keyring_get(self.sid), controlsync.move_pending(self.tmp)
        backup = self.sid + store.BEFORE
        for local in (False, True):
            path = os.path.join(self.tmp, store.JOURNAL if local else controlsync.MOVE_PENDING)
            for missing, value in (([backup], new), ([self.sid], new), ([backup, self.sid], new),
                                   ([], store.wrap(new, "another password")), ([], self.key)):
                with self.subTest(local=local, missing=missing, changed=value != new):
                    store.keyring_put(backup, before)
                    store.keyring_put(self.sid, value)
                    note = dict(pending, phase="staged", files=[], keyring=True, store=self.sid)
                    util.write_text(path, json.dumps(note), 0o600)
                    get, read = store.keyring_get, store.keyring_read
                    with mock.patch.object(store, "keyring_read", lambda k: (None, False) if k in missing else read(k)), \
                            mock.patch.object(store, "keyring_get", lambda k: None if k in missing else get(k)), contextlib.suppress(KiwiError):
                        if local:
                            self.st.recover_move()
                        else:
                            controlsync._not_moved(self.tmp, self.sid)
                    self.assertTrue(os.path.isfile(path))
                    self.assertEqual((get(self.sid), get(backup)), (value, before))
            store.keyring_put(self.sid, new)
            store.keyring_put(backup, before)
            if local:
                self.st.recover_move()
            else:
                controlsync._not_moved(self.tmp, self.sid)
            self.assertEqual((get(self.sid), get(backup)), (before, None))
            self.assertFalse(os.path.exists(path))

    def hybrid(self):
        new, recovery = store.keygen()[0], store.keygen()[0]
        self.enterContext(mock.patch.object(store, "makes_pq", return_value=True))
        self.enterContext(mock.patch.object(store, "is_pq", lambda k: k in (new, recovery)))
        return new, recovery

    def test_keyring_changes_before_staging_ends(self):
        new, recovery = self.hybrid()

        def fail(*args):
            store.keyring_put(self.sid, self.key)
            raise KiwiError("full")
        with mock.patch.object(store, "encrypt_bytes", fail), self.assertRaises(KiwiError):
            self.st.move_pq({"desktop": new}, recovery, keyring=new)
        self.assertEqual(store.keyring_get(self.sid), self.key)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.JOURNAL)))

    def test_the_move_notes_before_the_update(self):
        old, backup = store.keyring_get(self.sid), self.sid + store.BEFORE
        new, recovery = self.hybrid()
        for path in (store.JOURNAL, controlsync.MOVE_PENDING):
            with self.subTest(path=path):
                store.keyring_put(backup, old)
                store.keyring_put(self.sid, new)
                note = ({"store": self.sid, "phase": "staged", "keyring": True, "files": []} if path == store.JOURNAL else
                        {"id": "aa" * 16, "key": store.public_of(new), "time": 1})
                util.write_text(os.path.join(self.tmp, path), json.dumps(note))
                if path == store.JOURNAL:
                    self.st.recover_move()
                else:
                    controlsync._not_moved(self.tmp, self.sid)
                self.assertEqual((store.keyring_get(self.sid), store.keyring_get(backup)), (old, None))
                self.assertFalse(os.path.exists(os.path.join(self.tmp, path)))
                self.assertTrue(store.decrypt_file(store.keyring_get(self.sid), self.st.file))
        store.keyring_put(self.sid, old)
        store.keyring_clear(backup)
        self.st.move_pq({"desktop": new}, recovery, keyring=new, keep_before=True)
        util.write_text(os.path.join(self.tmp, store.PUSH_WAITS), json.dumps({"store": self.sid, "keyring": True}))
        self.assertTrue(self.st.drop_before())
        self.assertEqual((store.keyring_get(self.sid), store.keyring_get(backup)), (new, None))

    def test_a_move_note_without_the_store_name(self):
        old, backup = store.keyring_get(self.sid), self.sid + store.BEFORE
        new, recovery = self.hybrid()
        store.keyring_put(backup, old)
        store.keyring_put(self.sid, new)
        note = dict(store.move_items(old, new), phase="staged", keyring=True, files=[])
        util.write_text(os.path.join(self.tmp, store.JOURNAL), json.dumps(note))
        self.assertEqual(self.st.recover_move(), "undone")
        self.assertEqual((store.keyring_get(self.sid), store.keyring_get(backup)), (old, None))
        self.st.move_pq({"desktop": new}, recovery, keyring=new, keep_before=True)
        path = os.path.join(self.tmp, store.PUSH_WAITS)
        note = json.loads(util.read_text(path))
        del note["store"]
        util.write_text(path, json.dumps(note))
        self.assertTrue(self.st.drop_before())
        self.assertEqual((store.keyring_get(self.sid), store.keyring_get(backup)), (new, None))

    def test_cleanup_does_not_close_the_new_opening(self):
        new, recovery = self.hybrid()
        st = self.st
        with mock.patch.object(store, "keyring_clear", return_value=False):
            st.move_pq({"desktop": new}, recovery, keyring=new)
            st.lock()
            st.unlock(recovery)
            st.sync()
            self.assertTrue(st.is_open())
            self.assertTrue(os.path.isfile(os.path.join(self.tmp, store.JOURNAL)))
        st.sync()
        self.assertTrue(st.is_open())
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.JOURNAL)))

    def test_open_while_a_remote_move_waits(self):
        old = store.keyring_get(self.sid)
        new, recovery = self.hybrid()
        note = dict(store.move_items(old, new), id="aa" * 16, key=store.public_of(new))
        path = os.path.join(self.tmp, controlsync.MOVE_PENDING)
        self.st.lock()
        for stage in ("preparing", "sent", "installed"):
            if stage == "sent":
                store.keyring_put(self.sid + store.BEFORE, old)
                store.keyring_put(self.sid, new)
            if stage == "installed":
                self.st.unlock(old)
                self.st.move_pq({"desktop": new}, recovery)
                self.st.lock()
            util.write_text(path, json.dumps(dict(note, preparing=stage == "preparing")))
            with self.subTest(stage=stage), mock.patch.object(controlsync, "settle_move", side_effect=KiwiError("no answer")):
                rc, _out, err = self.run_cli("secrets", "open", self.f.path)
                self.assertEqual(rc, 0, err)
                self.assertTrue(self.st.is_open())
                self.assertTrue(os.path.exists(path))
            self.st.lock()

    def test_first_pull_leaves_another_fleet_alone(self):
        folder, dest = [os.path.join(self.tmp, n) for n in ("shared", "other")]
        controlsync.push_dir(self.tmp, "fleet.yaml", folder)
        self.st.lock()
        path = os.path.join(dest, "fleet.yaml")
        tk.write(path, "mine")
        with self.assertRaises(KiwiError):
            controlsync.pull_dir(dest, "fleet.yaml", folder, key=self.key)
        self.assertEqual(util.read_text(path), "mine")
        self.assertFalse(os.path.exists(os.path.join(dest, store.RECIPIENTS)))

    def test_only_a_wrong_key_is_not_accepted(self):
        folder, dest = [os.path.join(self.tmp, n) for n in ("shared", "other")]
        controlsync.push_dir(self.tmp, "fleet.yaml", folder)
        with self.assertRaises(util.NamedError) as why:
            controlsync.pull_dir(dest, "fleet.yaml", folder, key=store.keygen()[0])
        self.assertEqual(why.exception.name, "join-not-accepted")
        for error in (KiwiError("the new files could not be written"), KiwiError("A previous change is still being saved"),
                      store.AgeTooOld("age is too old")):
            with self.subTest(error=error), mock.patch.object(store.Store, "swap", side_effect=error):
                with self.assertRaises(KiwiError) as why:
                    controlsync.pull_dir(dest, "fleet.yaml", folder, key=self.key)
                self.assertIs(why.exception, error)
                self.assertFalse(os.path.exists(os.path.join(dest, store.FILE)))

    def test_a_broken_store_when_the_list_changed_or_both_copies_changed(self):
        got = controlsync._blobs(self.tmp, "fleet.yaml", self.st)
        got[store.FILE] = store.encrypt_bytes(self.st.recipients, b"broken tar")
        got[store.RECIPIENTS] = self.st._ways_text([("desktop", dict(self.st.ways())["desktop"])], self.sid).encode()
        with mock.patch.object(controlsync, "_from_folder", return_value=(got, "another", [], True)):
            for force in (True, False):
                with self.subTest(force=force), self.assertRaisesRegex(KiwiError, "Cannot read the files"):
                    controlsync.pull_dir(self.tmp, "fleet.yaml", os.path.join(self.tmp, "shared"), key=self.key, force=force)

    def test_signing_keys_in_a_broken_store(self):
        self.st.lock()
        util.write_bytes(self.st.file, store.encrypt_bytes(self.st.recipients, b"broken tar"))
        with self.assertRaisesRegex(KiwiError, "Cannot read the files"):
            controlsync._signing_keys(self.tmp, self.st, self.key)
        self.assertFalse(self.st.is_open())

    def test_broken_list_from_a_folder(self):
        folder, dest = [os.path.join(self.tmp, n) for n in ("shared", "other")]
        got = controlsync._blobs(self.tmp, "fleet.yaml", self.st)
        for bad in (None, b"", b"# store: no keys", b"not a key", b"\\xff"):
            if bad is None:
                del got[store.RECIPIENTS]
            else:
                got[store.RECIPIENTS] = bad
            with self.subTest(bad=bad), mock.patch.object(controlsync, "_in_folder", return_value=({}, got, "a revision")), \
                    mock.patch.object(store, "keyring_key", side_effect=AssertionError("looked up an unchecked list")), self.assertRaises(KiwiError):
                controlsync.pull_dir(dest, "fleet.yaml", folder)
            self.assertFalse(os.path.exists(os.path.join(dest, store.RECIPIENTS)))

    def test_broken_copy_from_another_computer(self):
        api = mock.Mock()
        for reply in ([], {"revision": ["bad"]}):
            api.call.return_value = (200, reply)
            with self.subTest(reply=reply), self.assertRaises(KiwiError):
                controlsync._revision(api, "last")
        for reply in ([], {"files": ["bad"]}, {"revision": "new", "files": {"secrets.age": "a"}}):
            api.call.return_value = (200, reply)
            with self.subTest(reply=reply), mock.patch.object(controlsync, "api_for", return_value=(api, self.key)), self.assertRaises(KiwiError):
                controlsync._pull_api(self.tmp, "fleet.yaml", force=True)
        got = controlsync._blobs(self.tmp, "fleet.yaml", self.st)
        got[store.FILE] = store.encrypt_bytes(self.st.recipients, b"not a tar")
        with self.assertRaises(KiwiError):
            controlsync._take(self.tmp, "fleet.yaml", self.st, got, self.key, force=True)
        with mock.patch.object(controlsync.remote, "run", return_value=b"not an archive"), self.assertRaises(KiwiError):
            controlsync._fetch("node", "folder")
        self.st.lock()
        util.write_bytes(self.st.file, got[store.FILE])
        with self.assertRaises(KiwiError):
            self.st.unlock(self.key)

    def test_broken_answers_during_a_sync(self):
        tk.write(os.path.join(self.tmp, "control", "salt"), "salt")
        api = mock.Mock()
        for reply in ([], {"revision": "new", "spare": 1}):
            api.call.side_effect = [(200, {"revision": "old"}), (200, reply)]
            with self.subTest(push=reply), self.assertRaises(KiwiError):
                controlsync._push_api(self.tmp, "fleet.yaml", force=True, key=self.key, api=api, spare={})
        self.assertFalse(os.path.exists(os.path.join(self.tmp, controlsync.STAMP)))
        old = store.keyring_get(self.sid)
        api = self.api()
        api.call.return_value = (200, [])
        with self.subTest("rekey"), self.assertRaises(KiwiError):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        api.call.return_value = (200, {"state": "done", "dropped": 1})
        with self.subTest("retry"), self.assertRaises(KiwiError):
            controlsync.settle_move(self.tmp, "fleet.yaml", wait=0)
        self.assertEqual(store.keyring_get(self.sid + store.BEFORE), old)
        self.assertTrue(controlsync.move_pending(self.tmp))

    def test_broken_requests_and_join_replies(self):
        folder = os.path.join(self.tmp, "shared")
        tk.write(os.path.join(folder, controlsync.REQUESTS, "1.json"), json.dumps({"name": 1, "key": "bad"}))
        with self.subTest("requests"):
            self.assertEqual(controlsync.requests(folder), [])
        api = mock.Mock()
        for reply in ([], {"ca": 1, "store": self.sid}):
            api.call.return_value = (200, reply)
            with self.subTest(reply=reply), mock.patch.object(controlsync, "parse_invite", return_value=("https://control", "code")), \
                    mock.patch.object(controlsync, "invite_mark", return_value="mark"), mock.patch.object(controlsync, "Api", return_value=api), \
                    self.assertRaises(KiwiError):
                controlsync.join(os.path.join(self.tmp, "other"), "invite", "new")

    def test_a_save_during_merge(self):
        st, combine = self.st, merge.merge
        got = controlsync._blobs(self.tmp, "fleet.yaml", st)
        got["fleet.yaml.age"] = store.encrypt_bytes(st.recipients, util.read_bytes(self.f.path) + b"# theirs\n")

        def meanwhile(*args, **kw):
            result = combine(*args, **kw)
            tk.write(self.mine, "mine")
            st.sync()
            return result
        with mock.patch.object(merge, "merge", meanwhile), self.assertRaisesRegex(KiwiError, "changed"):
            controlsync._reconcile(self.tmp, "fleet.yaml", st, got, self.key, "there", keep="there")
        self.assertEqual(util.read_text(self.mine), "mine")
        self.assertIn(b"mine", store.decrypt_file(self.key, st.file))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, controlsync.STAMP + controlsync.UNFINISHED)))

    def test_a_second_swap_leaves_the_first_one_to_finish(self):
        path = self.f.path
        with mock.patch.object(self.st, "_swap_in", side_effect=OSError("full")), self.assertRaises(KiwiError):
            self.st.swap({path: (b"first", 0o600)})
        with self.assertRaises(KiwiError):
            self.st.swap({path: (b"second", 0o600)})
        self.st.finish_swap()
        self.assertEqual(util.read_bytes(path), b"first")

    def test_a_swap_cut_off_by_the_release_before_goes_on(self):
        """Its list had only the path and the mode. An update between the cut and the next opening must not lock anybody out."""
        path = os.path.join(self.st.dir, "fleet.yaml")
        util.write_text(path, "before", 0o600)
        with mock.patch.object(self.st, "_swap_in", side_effect=OSError("full")), self.assertRaises(KiwiError):
            self.st.swap({path: (b"after", 0o600)})
        listed = os.path.join(self.st.dir, store.SWAP, "list")
        util.write_text(listed, json.dumps([entry[:2] for entry in json.loads(util.read_text(listed))]), 0o600)
        self.st.finish_swap()
        self.assertEqual(util.read_bytes(path), b"after")
        self.assertFalse(os.path.lexists(os.path.dirname(listed)))

    def test_cleanup_of_a_remote_move_takes_no_second_copy(self):
        old = store.keyring_get(self.sid)
        new, recovery = self.hybrid()
        self.st.move_pq({"desktop": new}, recovery, keyring=new, keep_before=True)
        note = dict(store.move_items(old, new), id="aa" * 16, key=store.public_of(new))
        path = os.path.join(self.tmp, controlsync.MOVE_PENDING)
        util.write_text(path, json.dumps(note))
        tk.write(self.mine, "mine")
        self.st.sync()
        with mock.patch.object(controlsync, "_pull_api", side_effect=AssertionError("a second pull")):
            controlsync._moved(self.tmp, "fleet.yaml", self.sid, new, [])
        self.assertFalse(os.path.exists(path))
        self.assertEqual(util.read_text(self.mine), "mine")
        self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))

    def test_settle_before_the_request(self):
        api = self.api()
        held = store.keyring_get(self.sid)
        note = dict(store.move_items(held, self.key), id="aa" * 16, key=store.public_of(self.key), preparing=True)
        util.write_text(os.path.join(self.tmp, controlsync.MOVE_PENDING), json.dumps(note))
        self.assertFalse(controlsync.settle_move(self.tmp, "fleet.yaml", wait=0)["moved"])
        self.assertIsNone(controlsync.move_pending(self.tmp))
        self.assertEqual(store.keyring_get(self.sid), held)
        api.call.assert_not_called()

    def test_recovery_keeps_an_edit_to_a_shared_key_file(self):
        path = os.path.join(self.tmp, "identity")
        for phase in ("swapping", "undoing"):
            with self.subTest(phase=phase):
                tk.write(path, "another line")
                tk.write(path + store.KEPT, "original")
                if phase == "swapping":
                    tk.write(path + store.NEW, "replacement")
                else:
                    os.remove(path + store.NEW)
                self.st._write_journal(dict(phase=phase, keyfile=path, original=store._item("original"),
                                            replacement=store._item("replacement"), renamed=True))
                with mock.patch.object(util, "warn") as warning:
                    self.st.recover_move()
                self.assertTrue(warning.called)
                self.assertEqual(util.read_text(path), "another line")
                self.assertEqual(util.read_text(path + store.KEPT), "original")

    def test_a_timeout_is_not_followed_by_another_save(self):
        """The store's own lock is not waited for twice, and what only memory has is said."""
        own = util.LockBusy("busy", path=os.path.join(self.tmp, ".push.lock"))
        for changed in (False, True):
            if changed:
                tk.write(self.mine, "mine")
            with mock.patch.object(store.Store, "lock", side_effect=own), mock.patch.object(store.Store, "sync") as save:
                rc, _out, err = self.run_cli("secrets", "close", self.f.path)
            self.assertEqual(rc, 1, err)
            self.assertIn("busy", err)
            save.assert_not_called()
            self.assertEqual("only in memory" in err, changed, err)

    def test_a_timeout_of_another_lock_still_saves(self):
        tk.write(self.mine, "mine")
        with mock.patch.object(store.Store, "lock", side_effect=util.LockBusy("busy", path=os.path.join(self.tmp, "output", ".kiwi-lock"))):
            rc, _out, err = self.run_cli("secrets", "close", self.f.path)
        self.assertEqual(rc, 1, err)
        self.assertIn(b"mine", store.decrypt_file(self.key, self.st.file))

    def test_the_folder_is_renamed_or_gone_while_the_store_is_open(self):
        for gone in (False, True):
            with self.subTest(gone=gone):
                net, moved = os.path.join(self.tmp, "net%d" % gone), os.path.join(self.tmp, "moved%d" % gone)
                tk.write(os.path.join(net, "secrets", "seed"), "S" * 32)
                st = store.Store(net)
                key, _ = st.init()
                tk.write(os.path.join(st.link, "mine"), "written since")
                if gone:            # restored somewhere else from its files, and the first folder deleted
                    os.makedirs(moved)
                    for n in (store.FILE, store.RECIPIENTS):
                        shutil.copy(os.path.join(net, n), moved)
                    self.assertEqual(self.refused(store.Store(moved).unlock, key), "store-in-use")
                    shutil.rmtree(net)
                    store.Store(moved).unlock(key)
                else:
                    os.rename(net, moved)
                    self.assertNotIn(net, store.lock_all())
                    self.assertTrue(store.Store(moved).is_open())
                    self.assertIn(moved, store.open_stores())
                store.Store(moved).lock()
                self.assertFalse(store.Store(moved).is_open())
                self.assertEqual(b"written since" in store.decrypt_file(key, os.path.join(moved, store.FILE)), not gone)

    def refused(self, fn, *args):
        with self.assertRaises(util.NamedError) as e:
            fn(*args)
        return e.exception.name

    def test_another_password_while_a_rekey_waits_for_its_end(self):
        api = self.api()
        before = store.keyring_get(self.sid)
        for moved in (False, True):
            with self.subTest(moved=moved):
                store.keyring_put(self.sid, before)
                api.call.side_effect = KeyboardInterrupt
                with self.assertRaises(KeyboardInterrupt):
                    controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
                new = store.keyring_get(self.sid)
                for words, more in (("long password\nlong password\n", ()), ("long password\n", ("--off",)), ("another one\nanother one\n", ())):
                    rc, _out, err = self.cli_in(words, "secrets", "password", self.f.path, "--password-stdin", *more)
                    self.assertEqual(rc, 0, err)
                note = controlsync.move_pending(self.tmp)
                with store.keyring_lock():
                    store.finish_items(self.sid, note, undo=not moved)
                os.remove(os.path.join(self.tmp, controlsync.MOVE_PENDING))
                self.assertEqual(store.unwrap(store.keyring_get(self.sid), "another one"), new if moved else before)
                self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))

    def test_a_file_that_changed_after_a_cut_swap_is_kept_and_the_new_one_counts(self):
        path = os.path.join(self.st.dir, "fleet.yaml")
        util.write_text(path, "before", 0o600)
        with mock.patch.object(self.st, "_swap_in", side_effect=OSError("full")), self.assertRaises(KiwiError):
            self.st.swap({path: (b"after", 0o600)})
        util.write_text(path, "pushed since", 0o600)
        self.assertTrue(self.st.finish_swap())
        self.assertEqual(util.read_bytes(path), b"after")
        kept, = [d for d in os.listdir(self.st.dir) if d.startswith("before-save-")]
        self.assertEqual(util.read_text(os.path.join(self.st.dir, kept, "fleet.yaml")), "pushed since")

    def test_password_off_keeps_another_key(self):
        other, unwrap = store.keygen()[0], store.unwrap
        store.keyring_put(self.sid, store.wrap(store.keyring_get(self.sid), "long password"))

        def meanwhile(*args):
            store.keyring_put(self.sid, other)
            return unwrap(*args)
        with mock.patch.object(store, "unwrap", meanwhile):
            rc, _out, _err = self.cli_in("long password\n", "secrets", "password", self.f.path, "--off", "--password-stdin")
        self.assertEqual(rc, 1)
        self.assertEqual(store.keyring_get(self.sid), other)

    def test_a_join_through_the_node_keeps_another_key(self):
        other = store.keygen()[0]
        store.keyring_clear(self.sid)
        api = mock.Mock()

        def call(method, path, *args):
            if path == "/api/ca":
                return 200, {"ca": "ca", "store": self.sid}
            store.keyring_put(self.sid, other)
            return 200, {"name": "new"}
        api.call.side_effect = call
        with mock.patch.object(controlsync, "parse_invite", return_value=("https://control", "code")), \
                mock.patch.object(controlsync, "invite_mark", return_value=store._item("ca")[:16]), \
                mock.patch.object(controlsync, "Api", return_value=api), self.assertRaisesRegex(KiwiError, "joined as new"):
            controlsync.join(os.path.join(self.tmp, "other"), "invite", "new")
        self.assertEqual(store.keyring_get(self.sid), other)

    def test_the_restore_on_the_node_checks_a_second_copy_apart(self):
        from kiwiserver import backup, setup
        data, c = backup.create_copy(self.f), self.control()
        older = backup.create(self.f, "the passphrase")
        tk.write(self.mine, "mine")

        def see(folder, other, *args, **kw):
            self.assertTrue(other.is_open())
            self.assertNotEqual(other.runtime(), self.st.runtime())
            self.assertEqual(os.path.dirname(other.runtime()), folder)
            self.assertFalse(os.path.exists(os.path.join(other.link, "mine")))
        with mock.patch.object(c, "_keep_restored", side_effect=see) as check, mock.patch.object(setup, "store_keys_default", return_value="classic"):
            c._restore_copy(data, self.key, "a password", "here", False)
            c._restore_older(older, "the passphrase", "a password", "here")
        self.assertEqual(check.call_count, 2)
        self.assertEqual(util.read_text(self.mine), "mine")

    def test_pull_of_settings_open_in_memory(self):
        st, write = self.st, util.write_bytes
        got = controlsync._blobs(self.tmp, "fleet.yaml", st)
        target = os.path.join(st.runtime(), "fleet", "fleet.yaml")
        os.rename(self.f.path, self.f.path + ".old")
        tk.write(target, "open")
        os.symlink(target, self.f.path)
        write(self.f.path + ".age", got["fleet.yaml.age"])
        got["fleet.yaml.age"] = store.encrypt_bytes(st.recipients, b"private settings")
        got["federation.yaml.age"] = store.encrypt_bytes(st.recipients, b"more private settings")

        def see(path, data, *args):
            if store.SWAP in path.split(os.sep):
                self.assertNotIn(b"private settings", data)
            write(path, data, *args)
        with mock.patch.object(util, "write_bytes", see):
            controlsync._take(self.tmp, "fleet.yaml", st, got, self.key, force=True)
        self.assertTrue(os.path.islink(self.f.path))
        self.assertEqual(util.read_bytes(self.f.path), b"private settings")
        self.assertEqual(store.decrypt_file(self.key, self.f.path + ".age"), b"private settings")
        other = os.path.join(self.tmp, "federation.yaml")
        self.assertTrue(os.path.islink(other))
        self.assertEqual(util.read_bytes(other), b"more private settings")
        self.assertEqual(store.decrypt_file(self.key, other + ".age"), b"more private settings")

    def test_edit_before_replaying_a_pull(self):
        st, replace = self.st, os.replace
        got = controlsync._blobs(self.tmp, "fleet.yaml", st)
        got["fleet.yaml.age"] = store.encrypt_bytes(st.recipients, b"new fleet")

        def full(a, b):
            if b == self.f.path:
                raise OSError("full")
            replace(a, b)
        with mock.patch.object(os, "replace", full), self.assertRaises(KiwiError):
            controlsync._take(self.tmp, "fleet.yaml", st, got, self.key, force=True)
        self.assertTrue(st.swap_begun())
        tk.write(self.f.path, "mine")
        with mock.patch.object(util, "warn") as warning:        # (nobody is shut out until they tidy up by hand: the edit is kept and said)
            store.Store(self.tmp).finish_swap()
        kept, = [d for d in os.listdir(self.tmp) if d.startswith("before-save-")]
        self.assertIn(kept, warning.call_args[0][0])
        self.assertEqual((util.read_text(self.f.path), util.read_text(os.path.join(self.tmp, kept, "fleet.yaml"))), ("new fleet", "mine"))
        self.assertFalse(st.swap_begun())

    def test_a_first_pull_into_a_used_folder_makes_nothing_there(self):
        got = controlsync._blobs(self.tmp, "fleet.yaml", self.st)
        for mine in ("fleet.yaml", "secrets"):
            there = os.path.join(self.tmp, "another-" + mine)
            os.makedirs(there)
            tk.write(os.path.join(there, mine), "of another network")
            with self.assertRaisesRegex(KiwiError, "already here"):
                controlsync._take(there, "fleet.yaml", store.Store(there), got, self.key)
            self.assertEqual(os.listdir(there), [mine])

    def test_a_change_kept_on_a_full_disk_leaves_no_empty_file(self):
        with mock.patch.object(util, "write_bytes", side_effect=OSError("No space left on device")), self.assertRaises(OSError):
            self.st.keep("secrets", b"mine")
        folder = os.path.join(self.tmp, "control")
        self.assertFalse([f for f in (os.listdir(folder) if os.path.isdir(folder) else []) if "unsaved" in f])

    def test_another_password_touches_only_a_note_that_names_the_key(self):
        note = os.path.join(self.tmp, store.JOURNAL)
        os.makedirs(os.path.dirname(note), exist_ok=True)
        for text in ('{"before": "1", "after": "2"}', "[]", "1"):
            util.write_text(note, text)
            store.rewrapped(self.tmp, {"held": "again"})
            self.assertEqual(util.read_text(note), text)

    def test_ssh_lock_when_the_holder_is_gone(self):
        host = types.SimpleNamespace(role_settings={"docker_dir": "-data"})
        os.makedirs(os.path.join(self.tmp, "-data", "kn-control"))
        tk.write(os.path.join(self.tmp, "control", "salt"), "salt")

        def run(_target, script, data=None, **kw):
            script = 'flock() { test "$2" != 60; }; lslocks() { echo unavailable >&2; return 1; }; ' + script
            result = subprocess.run(["sh", "-c", script], cwd=self.tmp, input=data, capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"60 seconds", result.stderr)
            self.assertNotIn(b"unavailable", result.stderr)
            self.assertNotIn(b"grep:", result.stderr)
            self.assertNotIn(b"held by \n", result.stderr)
            raise util.LockBusy("busy")
        with mock.patch.object(controlsync, "remote_state", return_value=("", False)), mock.patch.object(controlsync.remote, "run", run), \
                self.assertRaises(util.LockBusy):
            controlsync.push(self.f, host, "local")

    def test_an_ssh_push_to_a_folder_starting_with_a_dash(self):
        host = types.SimpleNamespace(role_settings={"docker_dir": "-data"})
        tk.write(os.path.join(self.tmp, "control", "salt"), "salt")

        def run(_target, script, data=None):
            return subprocess.run(["sh", "-c", script], cwd=self.tmp, input=data, capture_output=True, check=True).stdout
        with mock.patch.object(controlsync.remote, "run", run):
            self.assertTrue(controlsync.push(self.f, host, "local"))
            self.assertEqual(controlsync.remote_state("local", controlsync.remote_dir(host))[0], controlsync._stamp(self.tmp)[1])
        self.assertEqual(util.read_bytes(os.path.join(self.tmp, "-data", "kn-control", store.FILE)), util.read_bytes(self.st.file))

    def test_identity_file_changes_during_rekey(self):
        old = store.keyring_get(self.sid)
        new, recovery = self.hybrid()
        path = os.path.join(self.tmp, "identity")
        tk.write(path, old + "\n")
        other = store.keygen()[0]
        encrypt = store.encrypt_bytes

        def meanwhile(*args):
            with open(path, "a") as out:
                out.write(other + "\n")
            return encrypt(*args)
        with mock.patch.object(store, "encrypt_bytes", meanwhile), contextlib.suppress(KiwiError):
            self.st.move_pq({"desktop": new}, recovery, keyfile=(path, new, old))
        self.assertIn(other, util.read_text(path))

    def test_empty_slot_gets_a_key_during_rekey(self):
        store.keyring_clear(self.sid)
        other = store.keygen()[0]
        new, recovery = self.hybrid()
        public = store.public_of

        def meanwhile(key):
            store.keyring_put(self.sid, other)
            return public(key)
        with mock.patch.object(store, "public_of", meanwhile), self.assertRaisesRegex(KiwiError, "keyring"):
            self.st.move_pq({"desktop": new}, recovery, keyring=new)
        self.assertEqual(store.keyring_get(self.sid), other)

    def test_a_controller_joins_during_rekey(self):
        st = self.st
        _new, recovery = self.hybrid()
        generate = store.public_of
        other = store.keygen()[1]

        def meanwhile(key):
            st.add("another", other)
            return generate(key)
        with mock.patch.object(store, "public_of", meanwhile), self.assertRaisesRegex(KiwiError, "changed"):
            st.move_pq({}, recovery)
        self.assertIn(("another", other), st.ways())
        self.assertEqual(store.decrypt_file(self.key, st.file), store.snapshot(st.link))

    def test_pull_breaks_at_each_install(self):
        st = self.st
        st.lock()
        old = {p: util.read_bytes(p) for p in (self.f.path, st.file, st.recipients)}
        key, public = store.keygen()
        listed = st._ways_text([("recovery", public)], self.sid).encode()
        got = {"secrets.age": store.encrypt_to(public, store.decrypt_file(self.key, st.file)), "secrets.recipients": listed,
               "fleet.yaml.age": store.encrypt_to(public, b"new fleet")}
        new = {self.f.path: b"new fleet", st.file: got["secrets.age"], st.recipients: listed}
        replace = os.replace
        for n in range(1, 5):
            for path, data in old.items():
                util.write_bytes(path, data, 0o600)
            seen = []

            def interrupted(a, b):
                if b in old:
                    seen.append(b)
                    if len(seen) == n:
                        raise OSError("full")
                replace(a, b)
            with self.subTest(n=n):
                with mock.patch.object(os, "replace", interrupted), contextlib.suppress(KiwiError, OSError):
                    controlsync._take(self.tmp, "fleet.yaml", st, got, key, force=True)
                store.Store(self.tmp).recover_move()
                now = {p: util.read_bytes(p) for p in old}
                self.assertTrue(now == old or now == new)
                self.assertTrue(store.decrypt_file(self.key if now == old else key, st.file))
                controlsync._take(self.tmp, "fleet.yaml", st, got, key, force=True)
                self.assertEqual({p: util.read_bytes(p) for p in old}, new)
                self.assertFalse(st.is_open())

    def test_move_waiting_for_a_save_does_not_block_recovery(self):
        # The control lock is held, and the other process cannot enter the push lock until this save ends.
        code = """from kiwiserver import store, controlsync
import sys
st = store.Store(sys.argv[1])
with controlsync.one_sync(st.dir):
    print("ready", flush=True)
    with st.alone():
        print("done")
"""
        st = self.st
        st._write_journal({"phase": "staging", "files": []})
        with st.alone():
            other = subprocess.Popen([sys.executable, "-c", code, st.dir], env=dict(os.environ, PYTHONPATH=LIB), stdout=subprocess.PIPE, text=True)
            self.addCleanup(other.kill)
            self.assertTrue(select.select([other.stdout], [], [], 5)[0], "the other process did not start")
            self.assertEqual(os.read(other.stdout.fileno(), 6), b"ready\n")
            with mock.patch.object(util, "LOCK_WAIT", 1):
                self.assertEqual(st.recover_move(), "undone")
        self.assertEqual(other.communicate(timeout=5)[0], "done\n")

    def test_a_base_changed_while_it_opened(self):
        old = store.keyring_get(self.sid)
        new, recovery = self.hybrid()
        path = os.path.join(self.tmp, merge.BASE)
        util.write_bytes(path, store.encrypt_bytes(self.st.recipients, b"old"))
        decrypt = store.decrypt_file
        other = store.encrypt_bytes(self.st.recipients, b"new")

        def meanwhile(key, target):
            data = decrypt(key, target)
            if path == target:
                util.write_bytes(path, other)
            return data
        with mock.patch.object(store, "decrypt_file", meanwhile), mock.patch.object(store, "keygen", return_value=(new, store.public_of(new))), \
                self.assertRaisesRegex(KiwiError, "changed"):
            cli.move_here(self.f.path, self.st, None, None, recovery, old)
        self.assertEqual(util.read_bytes(path), other)

    def test_failed_pending_and_failed_clear_can_be_retried(self):
        api = self.api()
        backup, held = self.sid + store.BEFORE, store.keyring_get(self.sid)
        write = util.write_text

        def full(path, *args):
            if path.endswith(controlsync.MOVE_PENDING) and os.path.exists(path):
                raise OSError("full")
            write(path, *args)
        with mock.patch.object(util, "write_text", full), self.assertRaises(OSError):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        api.call.assert_not_called()
        with mock.patch.object(store, "keyring_clear", return_value=False), self.assertRaises(KiwiError):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        self.assertEqual(store.keyring_get(backup), held)
        self.assertTrue(controlsync.move_pending(self.tmp))
        with self.assertRaisesRegex(KiwiError, "refused"):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        api.call.assert_called_once()
        self.assertEqual((store.keyring_get(self.sid), store.keyring_get(backup)), (held, None))
        self.assertIsNone(controlsync.move_pending(self.tmp))

    def test_an_unrelated_backup_slot_stays(self):
        self.api()
        backup = self.sid + store.BEFORE
        store.keyring_put(backup, self.key)
        with self.assertRaises(KiwiError):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
        self.assertEqual(store.keyring_get(backup), self.key)
        self.assertIsNone(controlsync.move_pending(self.tmp))

    def test_open_folder_without_a_lock_file_on_a_full_disk(self):
        st = self.st
        for d, name in ((st.dir, ".push.lock"), (st.runtime(), ".kiwi-lock")):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(d, name))
        opened = os.open

        def full(path, flags, *a, **k):
            if flags & os.O_CREAT:
                raise OSError(errno.ENOSPC, "full")
            return opened(path, flags, *a, **k)
        with mock.patch.object(os, "open", full):
            self.assertFalse(st.sync())
            self.assertTrue(controlsync._signing_keys(self.tmp, st, self.key)[1])
            st.lock()
        self.assertFalse(st.is_open())

    def test_the_first_ssh_push_waits_for_a_reader(self):
        host = types.SimpleNamespace(role_settings={"docker_dir": self.tmp})
        node = controlsync.remote_dir(host)
        os.mkdir(node)
        tk.write(os.path.join(self.tmp, "control", "salt"), "salt")

        def run(_target, script, data=None, **kw):
            try:
                return subprocess.run(["sh", "-c", script], input=data, capture_output=True, timeout=1, check=True).stdout
            except subprocess.TimeoutExpired:
                raise util.LockBusy("busy")
        with mock.patch.object(controlsync.remote, "run", run):
            with store.Store(node).alone(read=True), self.assertRaises(util.LockBusy):
                controlsync.push(self.f, host, "local")
            self.assertFalse(os.path.exists(os.path.join(node, "secrets.age")))
            self.assertTrue(controlsync.push(self.f, host, "local"))

    def test_a_change_waits_for_a_job_however_long_it_takes(self):
        """LOCK_WAIT is for the locks between processes. A job can take half an hour: what waits behind it goes on after it."""
        from kiwiserver import control
        gate, done, began = control.Gate(), [], threading.Event()

        def job():
            with gate.machines(["apple"]):
                began.set()
                time.sleep(0.4)
                done.append("job")
        with mock.patch.object(util, "LOCK_WAIT", 0.02):
            first = threading.Thread(target=job)
            first.start()
            began.wait(5)
            behind = threading.Thread(target=lambda: [gate.machines(["apple"]).__enter__(), done.append("the next job")])
            behind.start()
            behind.join(5)
            first.join(5)
        self.assertEqual(done, ["job", "the next job"])
