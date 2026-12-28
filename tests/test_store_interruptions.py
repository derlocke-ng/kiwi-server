"""One change interrupted by another. These run with classic age too, including the keyring part of a rekey."""
import contextlib
import errno
import fcntl
import json
import os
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
        with open(os.path.join(st.link, "deep", "key"), "a") as editor, mock.patch.object(util, "warn") as warning:
            st.init()
            editor.write(" after the rename")
        path = st.link + ".replaced"
        self.assertIn(path, str(warning.call_args))
        self.assertEqual(util.read_text(os.path.join(path, "deep", "key")), "private after the rename")

    def test_a_failed_last_look_names_the_plain_copy(self):
        st, snapshot = store.Store(self.tmp), store.snapshot

        def fail(folder):
            if st.made:
                raise OSError("read failed")
            return snapshot(folder)
        with mock.patch.object(store, "snapshot", fail), mock.patch.object(util, "warn") as warning:
            secret, _ = st.init()
        self.assertIn(st.link + ".replaced", str(warning.call_args))
        self.assertIn(b"private", store.decrypt_file(secret, st.file))

    def test_no_hard_links(self):
        with mock.patch.object(os, "link", side_effect=OSError(errno.EOPNOTSUPP, "no links")):
            st = store.Store(self.tmp)
            key, _ = st.init()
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
        os.remove(st.link)          # opening just before making it, or closing just after removing it
        st.unlock(self.key)
        self.assertTrue(st.is_open())
        os.remove(st.link)
        st.lock()
        self.assertFalse(os.path.isdir(st.runtime()))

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
        tk.write(self.mine, "new")
        st.lock()
        st.unlock(self.key)
        self.assertEqual(util.read_text(self.mine), "new")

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
        with mock.patch.object(util, "write_text", side_effect=OSError("full")), self.assertRaises(OSError):
            controlsync.move_api(self.tmp, "fleet.yaml", "", self.key)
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
            self.assertEqual(other.stdout.readline().strip(), "ready")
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
