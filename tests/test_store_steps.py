"""Fail one file operation at a time. A fresh Store has only the files and the keys the person kept."""
import builtins
import contextlib
import errno
import gc
import io
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import controlsync, store, util
from kiwiserver.util import KiwiError


@contextlib.contextmanager
def fail_at(n):
    """Only this thread's operations count, and none of the garbage collector: the os functions are the whole process's, and a server
    or a temporary file that another test left behind made a run one longer than the next."""
    steps, mine = [], threading.get_ident()

    def step(name):
        if threading.get_ident() != mine:
            return
        steps.append(name)
        if len(steps) == n:
            raise OSError(errno.ENOSPC, "full at " + name)

    def intercept(fn, name):
        def run(*a, **kw):
            step(name)
            return fn(*a, **kw)
        return run

    def files(fn):
        def opened(*a, **kw):
            if not isinstance(a[0], int):
                step("open")
            f = fn(*a, **kw)
            if "w" in f.mode:
                f.write = intercept(f.write, "write")
            elif "r" in f.mode:
                f.read = intercept(f.read, "read")
            return f
        return opened

    with contextlib.ExitStack() as stack:
        for name in ("open", "mkdir", "chmod", "replace", "link", "symlink", "fsync", "rename", "remove", "unlink", "rmdir", "listdir", "readlink"):
            stack.enter_context(mock.patch.object(os, name, intercept(getattr(os, name), name)))
        stack.enter_context(mock.patch.object(os, "fdopen", files(os.fdopen)))
        stack.enter_context(mock.patch.object(builtins, "open", files(open)))
        gc.collect()
        steps.clear()
        on = gc.isenabled()
        gc.disable()
        try:
            yield steps
        finally:
            if on:
                gc.enable()


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class Steps(tk.StoreBase):
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.tmp)
        self.old = self.init()
        self.st.lock()
        self.new, self.public = store.keygen()
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def test_what_others_do_meanwhile_does_not_count(self):
        class Left:             # (as a temporary file nobody closed: found by the garbage collector only, for it holds itself)
            def __init__(self, path):
                self.path, self.me = path, self

            def __del__(self):
                os.remove(self.path)
        path = os.path.join(self.tmp, "left")
        tk.write(path, "x")
        Left(path)
        done, go = threading.Event(), threading.Event()
        other = threading.Thread(target=lambda: (go.wait(20), os.listdir(self.tmp), done.set()))
        other.start()
        with fail_at(2) as steps:
            os.listdir(self.tmp)
            go.set()
            self.assertTrue(done.wait(20))
            self.assertEqual(steps, ["listdir"])
            with self.assertRaises(OSError):
                os.listdir(self.tmp)
        other.join()
        self.assertFalse(os.path.exists(path))

    def each(self, prepare, run, check):
        # Count on an uninterrupted run. Start with a new copy every time, including the open folder and its notes.
        n = 0
        while True:
            with tempfile.TemporaryDirectory(dir=self.tmp) as folder:
                st = store.Store(folder, ram=folder)
                prepare(st)
                with fail_at(n) as steps:
                    try:
                        run(st)
                    except (KiwiError, OSError):
                        if not n:
                            raise
                if n == 0:
                    full = steps
                with self.subTest(n=n, operation=full[n - 1] if n else "all"):
                    self.assertGreaterEqual(len(steps), n)
                    check(store.Store(folder, ram=folder), st)
            if n == len(full):
                break
            n += 1

    def closed(self, st):
        for path in (self.st.file, self.st.recipients, self.f.path):
            shutil.copy(path, st.dir)

    def opened(self, st):
        self.closed(st)
        st.unlock(self.old)

    def test_open_and_close(self):
        def again(st, _first):
            if os.path.isdir(st.link):
                self.assertEqual(util.read_text(os.path.join(st.runtime(), "fleet-dir")), st.dir)
                self.assertEqual(util.read_text(os.path.join(st.link, "deep/key")), "private")
            st.unlock(self.old)
            self.assertEqual(util.read_text(os.path.join(st.link, "deep/key")), "private")
            st.lock()
            self.assertFalse(os.path.lexists(st.link) or os.path.exists(st.runtime()))
        self.each(self.closed, lambda st: st.unlock(self.old), again)
        self.each(self.opened, lambda st: st.lock(), again)

    def test_init(self):
        def start(st):
            tk.write(os.path.join(st.link, "mine"), "mine")

        def again(st, first):
            self.assertEqual(util.read_text(os.path.join(st.link, "mine")), "mine")
            if not first.made:
                self.assertFalse(os.path.lexists(st.file) or os.path.lexists(st.recipients))
                self.assertFalse(os.path.islink(st.link))
                self.assertFalse(os.path.lexists(os.path.join(st.link, store.COPY_KEY)))
            key, _ = first.made or st.init()
            self.assertTrue(store.decrypt_file(key, st.file))
            st.lock()
            st.unlock(key)
            self.assertEqual(util.read_text(os.path.join(st.link, "mine")), "mine")
        with mock.patch.object(store, "keyring_read", return_value=(None, False)):
            self.each(start, lambda st: st.init(), again)

    def test_change_keys(self):
        self.new, self.public = store.keygen(store.is_pq(store.public_of(self.old)))       # (of the store's kind)

        def again(st, _first):
            self.assertTrue(store.decrypt_file(self.old, st.file))
            st.sync()
            if "second" not in dict(st.ways()):
                st.add("second", self.public)
            st.lock()
            st.unlock(self.new)
            self.assertFalse(os.path.exists(st.changing))
        self.each(self.opened, lambda st: st.add("second", self.public), again)

    def test_save(self):
        def edit(st):
            self.opened(st)
            tk.write(os.path.join(st.link, "mine"), "mine")

        def again(st, _first):
            self.assertEqual(util.read_text(os.path.join(st.link, "mine")), "mine")
            self.assertTrue(store.decrypt_file(self.old, st.file))
            st.lock()
            st.unlock(self.old)
            self.assertEqual(util.read_text(os.path.join(st.link, "mine")), "mine")
        self.each(edit, lambda st: st.sync(), again)

    def test_replace_keys(self):
        def replace(st):
            st.new_ways([("recovery", self.public)], store.copy_key_from(self.new), self.new, inside={"new": b"also changed"})

        def again(st, _first):
            if not st.swap_begun():
                after = dict(st.ways())["recovery"] == self.public
                contents = store.decrypt_file(self.new if after else self.old, st.file)
                self.assertEqual(b"also changed" in contents, after)
            st.recover_move()
            after = dict(st.ways())["recovery"] == self.public
            st.unlock(self.new if after else self.old)
            if not after:
                replace(st)
            st.lock()
            st.unlock(self.new)
            self.assertEqual(util.read_text(os.path.join(st.link, "new")), "also changed")
        self.each(self.opened, replace, again)

    def test_pull(self):
        got = {"secrets.age": store.encrypt_to(self.public, store.decrypt_file(self.old, self.st.file)),
               "secrets.recipients": self.st._ways_text([("recovery", self.public)], self.st.store_id()).encode(),
               "fleet.yaml.age": store.encrypt_to(self.public, b"after")}

        def pull(st):
            controlsync._take(st.dir, "fleet.yaml", st, got, self.new, force=True, came=b"from the folder")

        def again(st, _first):
            st.recover_move()
            after = dict(st.ways())["recovery"] == self.public
            self.assertEqual(util.read_bytes(os.path.join(st.dir, "fleet.yaml")), b"after" if after else util.read_bytes(self.f.path))
            self.assertEqual(os.path.isfile(os.path.join(st.dir, controlsync.FOLDER_CAME)), after)
            st.unlock(self.new if after else self.old)
            pull(st)
            self.assertEqual(util.read_bytes(st.file), got["secrets.age"])
            self.assertTrue(st.is_open())
        self.each(self.opened, pull, again)

    def test_rekey(self):
        # The file transaction is the same on age 1.2. Only the kind check needs a stand-in.
        def move(st):
            st.move_pq({}, recovery=self.new)

        def again(st, _first):
            if not os.path.isfile(os.path.join(st.dir, store.JOURNAL)):
                after = dict(st.ways())["recovery"] == self.public
                self.assertIn(b"private", store.decrypt_file(self.new if after else self.old, st.file))
            st.recover_move()
            after = dict(st.ways())["recovery"] == self.public
            st.unlock(self.new if after else self.old)
            if not after:
                move(st)
            self.assertTrue(store.decrypt_file(self.new, st.file))
            self.assertFalse(os.path.exists(os.path.join(st.dir, store.JOURNAL)))
        with mock.patch.object(store, "makes_pq", return_value=True), mock.patch.object(store, "is_pq", lambda k: k == self.new):
            self.each(self.opened, move, again)
