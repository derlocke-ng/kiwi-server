"""A classic secret store moved to combined keys (classic and post-quantum together): a choice a person
makes per network (`secrets move-pq`, the control page's Controllers, the app's Locking). Every way in gets
a new key, the copy key comes from the new recovery key, other computers join again, and a failure on the
way leaves the old store as it was; a move cut off by a crash is finished or undone at the next open; a
computer that asks the control node and gets no answer keeps both keys until the node says how it ended
(docs/security.md, docs/control-reference.md)."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, WebBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import cli, config, control as controlmod, controlsync, merge, remote, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PW = "a long enough password"
KEYRING = ('#!/bin/sh\n[ -e "$FAKE_KEYRING/broken" ] && exit 1\neval "id=\\${$#}"\ncase $1 in\n'
           '  store) [ -e "$FAKE_KEYRING/refuse" ] && exit 1; cat > "$FAKE_KEYRING/item-$id" ;;\n'
           '  lookup) [ -f "$FAKE_KEYRING/item-$id" ] && cat "$FAKE_KEYRING/item-$id" ;;\n'
           '  clear) rm -f "$FAKE_KEYRING/item-$id" ;;\nesac\n')


class Crash(BaseException):
    """The process dying at that point: nothing after it runs, no undo either."""


class Moves:
    def needs_pq(self):
        if not store.makes_pq():
            if os.environ.get("KIWI_TEST_PQ") == "must":        # CI's run in the control image: a skip is a failure
                self.fail("this age (%s) makes no combined keys: the move was not tested" % store.age_version())
            self.skipTest("this age makes no combined keys (before 1.3)")

    def init(self):
        """A classic store, however new stores are made by default; a keyring that keeps one item per
        name (this computer's key and, during a move, its key of before)."""
        util.write_text(os.path.join(self.tmp, "bin", "secret-tool"), KEYRING, 0o755)
        with mock.patch.object(store, "makes_pq", lambda: False):
            recovery = super().init()
        self.assertFalse(store.is_pq(recovery))
        return recovery

    def control(self, path=None):
        return controlmod.Control(path or self.f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))

    def cli_in(self, text, *args):
        with mock.patch.object(sys, "stdin", io.StringIO(text)):
            return self.run_cli(*args)


class Cuts:
    """The power goes at each write of a new recovery key (the test's own thread, `me`; `everywhere`: the control node's too)."""

    @contextlib.contextmanager
    def cut(self, n, everywhere=False):
        """A list with how many writes there were; from the n-th on none is made."""
        seen, replace, me = [0], os.replace, threading.current_thread()

        def moved(a, b):
            if everywhere or threading.current_thread() is me:
                seen[0] += 1
                if seen[0] >= n:
                    raise KeyboardInterrupt if threading.current_thread() is me else OSError("the power is gone")
            return replace(a, b)
        with mock.patch("os.replace", moved), contextlib.suppress(KeyboardInterrupt):
            yield seen

    @staticmethod
    def dark(st):
        """What was in memory is gone."""
        if os.path.islink(st.link):
            shutil.rmtree(os.path.realpath(st.link), ignore_errors=True)
            shutil.rmtree(st.runtime(), ignore_errors=True)
            os.remove(st.link)

    def one_key_opens_all(self, old, new, when, reset=True):
        """The control node is back and its password logs in once. Then, the password forgotten: the recovery key that is listed
        opens the store and the settings and sets a password, the other one opens neither. The one that counts."""
        self.assertTrue(self.c.login(PW), when)
        self.c.lock_store()
        listed = dict(self.c.store.ways())["recovery"]
        works, gone = (new, old) if listed == store.public_of(new) else (old, new)
        self.assertEqual(listed, store.public_of(works), when)
        for name in ("secrets.age", "fleet.yaml.age"):
            store.decrypt_file(works, os.path.join(self.tmp, name))
            with self.assertRaises(KiwiError, msg="%s: %s" % (when, name)):
                store.decrypt_file(gone, os.path.join(self.tmp, name))
        self.assertFalse(os.path.exists(self.c.store.changing) or os.path.exists(self.c._keys_note), when)
        if reset:
            self.assertTrue(self.c.reset_password(works, PW + " again"), when)
            self.c.change_password(PW + " again", PW)
        return works


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestStoreMove(Moves, StoreBase):
    def copy_key(self, st):
        return util.read_text(os.path.join(st._tree(), store.COPY_KEY)).strip()

    def test_a_rekey_leaves_a_key_put_in_while_making_the_new_one(self):
        self.init()
        st = store.Store(self.tmp)
        sid = st.store_id()
        old, other = store.keyring_get(sid), store.keygen()[0]
        before, new, recovery = util.read_bytes(st.file), store.keygen(), store.keygen()[0]

        def meanwhile(pq):
            store.keyring_put(sid, other)
            return new
        # Only the keyring matters here. Use two keys this computer's age can make, also with age before 1.3.
        with mock.patch.object(store, "keygen", meanwhile), mock.patch.object(store, "makes_pq", return_value=True), \
                mock.patch.object(store, "is_pq", lambda k: k in (new[0], recovery)), self.assertRaisesRegex(KiwiError, "keyring"):
            cli.move_here(self.f.path, st, None, None, recovery, old)
        self.assertEqual(store.keyring_get(sid), other)
        self.assertEqual(util.read_bytes(st.file), before)

    def test_every_way_opens_it_with_its_new_key_and_the_old_ones_no_longer(self):
        self.needs_pq()
        self.addCleanup(setattr, store.Store, "password_given", None)
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        laptop = store.keygen()
        st.add("laptop", laptop[1])
        self.control().set_password(PW)
        rc, _out, err = self.cli_in("pw-of-this-pc\npw-of-this-pc\n", "secrets", "password", self.f.path, "--password-stdin")
        self.assertEqual(rc, 0, err)
        old_desktop = store.unwrap(store.keyring_get(sid), "pw-of-this-pc")
        old_copy_key = self.copy_key(st)
        self.assertEqual(old_copy_key, store.copy_key_from(old_recovery))
        # what the app reads first
        rc, out, err = self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")
        self.assertEqual(rc, 0, err)
        plan = json.loads(out)
        self.assertEqual({k: plan[k] for k in ("keys", "can", "through", "this", "join_again", "control_password",
                                               "key_password", "sync", "pending")},
                         {"keys": "classic", "can": True, "through": "here", "this": "desktop", "join_again": ["laptop"],
                          "control_password": True, "key_password": True, "sync": None, "pending": False})
        new_recovery = store.keygen(True)[0]
        noted = (merge.BASE, merge.FOLDER_BASE, controlsync.FOLDER_CAME)         # (a sync's notes, encrypted for the same keys)
        for name in noted:
            merge.save_base(self.tmp, st, {"x": b"1"}, name)
        before = {p: util.read_bytes(p) for p in (st.file, st.recipients)}
        for given, why in (("wrong wrong wrong\npw-of-this-pc\n", "not the network password"),
                           (PW + "\nnot this one\n", "does not open this controller's key")):
            rc, out, err = self.cli_in(new_recovery + "\n" + given, "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
            self.assertEqual(rc, 1)
            self.assertIn(why, err)
            self.assertEqual({p: util.read_bytes(p) for p in before}, before)       # nothing changed
        rc, out, err = self.cli_in(new_recovery + "\n" + PW + "\npw-of-this-pc\n",
                                   "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
        self.assertEqual(rc, 0, err)
        self.assertNotIn(new_recovery, out + err)
        self.assertIn("join again with a controller invite: laptop", out)
        self.assertIn("Its secret store closes then, and opens again when you log in on its page", out)
        self.assertIn("keys are hybrid now", out.strip().splitlines()[-1])
        self.assertNotIn("kiwi-server ", out)                     # the app shows these lines
        # every way in is combined, the store keeps its id, the laptop is gone
        self.assertTrue(st.pq())
        self.assertEqual(sorted(n for n, _k in st.ways()), ["control", "desktop", "recovery"])
        self.assertTrue(all(store.is_pq(k) for _n, k in st.ways()))
        self.assertEqual(st.store_id(), sid)
        data = store.snapshot(st._tree())
        held = store.keyring_get(sid)
        self.assertTrue(store.is_wrapped(held))                   # its password still guards it
        new_desktop = store.unwrap(held, "pw-of-this-pc")
        self.assertTrue(store.is_pq(new_desktop) and store.held_pq(held))
        self.assertIsNone(store.keyring_get(sid + store.BEFORE))  # the key of before: gone with the move's end
        self.assertEqual(store.keyring_key(sid), new_desktop)     # the open store's copy of it too
        for key in (new_desktop, new_recovery):
            self.assertEqual(store.decrypt_file(key, st.file), data)
        self.assertEqual([merge.load_base(self.tmp, new_desktop, name) for name in noted], [{"x": b"1"}] * 3)
        for key in (old_recovery, old_desktop, laptop[0]):
            with self.assertRaisesRegex(KiwiError, "does not open"):
                store.decrypt_file(key, st.file)
        self.assertEqual(self.copy_key(st), store.copy_key_from(new_recovery))
        self.assertNotEqual(self.copy_key(st), old_copy_key)
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith(store.NEW) or f == store.JOURNAL])
        # the store as it was, beside it until deleted: it opens with the old keys only
        status = json.loads(self.run_cli("secrets", "status", self.f.path, "--porcelain")[1])
        self.assertEqual((status["keys"], status["move_pending"], status["joined"]), ("post-quantum", False, False))
        self.assertEqual(status["old"], [n + ".classic" for n in ("secrets.age", *noted, "secrets.recipients", "control/salt")])
        self.assertTrue(store.decrypt_file(old_recovery, st.file + store.OLD))
        # the network password is the same, its key combined
        st.lock()
        c = self.control()
        self.assertTrue(c.login(PW))
        self.assertTrue(store.is_pq(dict(st.ways())["control"]))
        c.lock_store()
        # once is enough
        plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])
        self.assertEqual((plan["can"], plan["why"]), (False, "this secret store's keys are hybrid already"))
        rc, out, err = self.run_cli("secrets", "move-pq", self.f.path, "--delete-old")
        self.assertEqual(rc, 0, err)
        self.assertEqual(st.old_files(), [])
        self.assertFalse(any(os.path.exists(os.path.join(self.tmp, p)) for p in status["old"]))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.OLD_LIST)))

    def test_a_computer_that_keeps_its_key_in_a_file_gets_the_new_one_there(self):
        """--identity FILE and nothing in the keyring: the new key goes into that file, in its mode, else
        this computer would keep a way whose key is nowhere."""
        self.needs_pq()
        self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        secret, public = store.keygen()
        st.add("laptop", public)
        target = os.path.join(self.tmp, "keys", "laptop.txt")
        os.makedirs(os.path.dirname(target))
        other = store.keygen()[0]
        util.write_text(target, "# laptop\n" + secret + "\n# another network's key, which stays:\n" + other + "\n", 0o640)
        keyfile = os.path.join(self.tmp, "laptop.key")
        os.symlink(target, keyfile)             # a link to where the keys are kept: written there, the link stays
        before = util.read_text(target)
        store.keyring_clear(sid)                    # a computer without a keyring
        plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--identity", keyfile, "--porcelain")[1])
        self.assertEqual((plan["this"], plan["join_again"]), ("laptop", ["desktop"]))     # it keeps its way
        st.lock()
        rec = store.keygen(True)[0]
        rc, out, err = self.cli_in(rec + "\n", "secrets", "move-pq", self.f.path, "--identity", keyfile, "--key-stdin",
                                   "--password-stdin")
        self.assertEqual(rc, 0, err)
        self.assertIn("join again with a controller invite: desktop", out)
        self.assertIn("its old one stays there too: remove that line by hand once nothing else needs it", out)
        text = util.read_text(target)
        self.assertTrue(text.startswith(before))    # every line of before stays, the old key's too (sops, say)
        new = text.strip().splitlines()[-1]
        self.assertTrue(store.is_pq(new))
        self.assertTrue(os.path.islink(keyfile))
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o640)
        self.assertEqual(dict(st.ways())["laptop"], store.public_of(new))
        self.assertEqual(store.decrypt_file(new, st.file), store.snapshot(st._tree()))
        self.assertIsNone(store.keyring_get(sid))
        self.assertFalse([f for f in os.listdir(os.path.dirname(target)) if f != "laptop.txt"])
        self.assertEqual(store.key_in_file(keyfile, True), new)        # the file opens the store again
        with mock.patch("sys.stdin", io.StringIO("\n%s\n" % new)):           # "-": from stdin (Kiwi Server's recovery key)
            self.assertEqual(store.key_in_file("-"), new)
        with mock.patch("sys.stdin", io.StringIO("nothing\n")), self.assertRaisesRegex(KiwiError, "stdin holds no age secret key"):
            store.key_in_file("-")
        st.lock()
        rc, out, err = self.run_cli("secrets", "unlock", self.f.path, "--identity", keyfile)
        self.assertEqual(rc, 0, err)

    def test_a_failure_in_the_middle_leaves_the_old_store_as_it_was(self):
        self.needs_pq()
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        c = self.control()
        c.set_password(PW)
        files = {p: util.read_bytes(p) for p in (st.file, st.recipients, c.salt_file)}
        held, copy_key = store.keyring_get(sid), self.copy_key(st)
        new = store.keygen(True)[0]
        stay = {"desktop": new, "control": store.password_identity(PW, "11" * 16, pq=True)}
        real = util.settle

        def full(tmp, path):
            if path == st.recipients:           # the store is replaced already: it goes back too
                raise OSError(28, "No space left on device")
            return real(tmp, path)
        with mock.patch.object(util, "settle", full):
            with self.assertRaisesRegex(OSError, "No space left"):
                st.move_pq(stay, keyring=new, writes={c.salt_file: b"11" * 16 + b"\n"})
        util.write_text(os.path.join(self.keyring, "refuse"), "", 0o600)     # a keyring that does not take the new key
        with self.assertRaisesRegex(KiwiError, "keyring"):
            st.move_pq(stay, keyring=new)
        os.remove(os.path.join(self.keyring, "refuse"))
        self.assertEqual({p: util.read_bytes(p) for p in files}, files)
        self.assertEqual((store.keyring_get(sid), self.copy_key(st)), (held, copy_key))
        self.assertIsNone(store.keyring_get(sid + store.BEFORE))
        self.assertFalse(st.pq())
        self.assertEqual(st.old_files(), [])
        self.assertFalse([f for d in (self.tmp, c.dir) for f in os.listdir(d)
                          if f.endswith((store.OLD, store.NEW)) or f in (store.JOURNAL, store.OLD_LIST)])
        # it works on as before: a change is saved, and the old keys open it
        util.write_text(os.path.join(self.secrets, "new-secret"), "x", 0o600)
        self.assertTrue(st.sync())
        self.assertEqual(store.decrypt_file(old_recovery, st.file), store.snapshot(st._tree()))
        st.lock()
        self.assertTrue(self.control().login(PW))

    def crash(self, st, at, **kw):
        """The move, the process gone at `at` (a function of the store module that raises Crash)."""
        with mock.patch.object(store.Store, "_move_undo", lambda self, j: None), at:
            with self.assertRaises(Crash):
                st.move_pq(**kw)
        return json.loads(util.read_text(os.path.join(self.tmp, store.JOURNAL)))

    def test_a_move_cut_off_before_its_files_moved_is_undone_at_the_next_open(self):
        self.needs_pq()
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        held, before = store.keyring_get(sid), util.read_bytes(st.file)
        new = store.keygen(True)[0]
        real, calls = store.keyring_put, []

        def put(store_id, value):
            calls.append(store_id)
            if len(calls) == 2:                 # the key of before is kept, the new one not yet in place
                raise Crash()
            return real(store_id, value)
        j = self.crash(st, mock.patch.object(store, "keyring_put", put), stay={"desktop": new}, keyring=new)
        self.assertEqual(j["phase"], "staged")
        self.assertTrue(os.path.exists(st.file + store.NEW) and os.path.exists(st.file + store.OLD))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, store.OLD_LIST)))    # written before anything moved
        self.assertEqual(util.read_bytes(st.file), before)
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertEqual(st.recover_move(), "undone")
        self.assertIn("it is undone, and the secret store keeps its classic keys", said.getvalue())
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith((store.OLD, store.NEW))
                          or f in (store.JOURNAL, store.OLD_LIST)])
        self.assertEqual((util.read_bytes(st.file), store.keyring_get(sid)), (before, held))
        self.assertIsNone(store.keyring_get(sid + store.BEFORE))
        self.assertFalse(st.pq())
        self.assertTrue(store.decrypt_file(old_recovery, st.file))
        self.assertIsNone(st.recover_move())        # once

    def test_a_move_cut_off_while_its_files_moved_is_finished_at_the_next_open(self):
        self.needs_pq()
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        c = self.control()
        c.set_password(PW)
        new, rec = store.keygen(True)[0], store.keygen(True)[0]
        real, calls = util.settle, []

        def settle(tmp, path):
            if tmp.endswith(store.NEW):
                calls.append(path)
                if len(calls) == 2:             # the store is replaced, the list of its keys not yet
                    raise Crash()
            return real(tmp, path)
        j = self.crash(st, mock.patch.object(util, "settle", settle), stay={"desktop": new, "control": store.password_identity(
            PW, "22" * 16, pq=True)}, recovery=rec, keyring=new, writes={c.salt_file: b"22" * 16 + b"\n"})
        self.assertEqual(j["phase"], "swapping")
        self.assertFalse(st.pq())                   # the list of keys is the old one still
        self.assertEqual((store.keyring_get(sid), store.held_pq(store.keyring_get(sid + store.BEFORE))), (new, False))
        self.assertTrue(st.is_open())
        with contextlib.redirect_stderr(io.StringIO()) as said:
            st.sync()                               # any command: the move is finished first
        self.assertIn("it is finished now", said.getvalue())
        self.assertTrue(st.pq())
        self.assertFalse(st.is_open())              # the open tree held the store as it was: closed
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.JOURNAL)))
        self.assertIsNone(store.keyring_get(sid + store.BEFORE))
        self.assertEqual(util.read_text(c.salt_file).strip(), "22" * 16)
        st.unlock(store.keyring_get(sid))           # with the new key
        self.assertEqual(self.copy_key(st), store.copy_key_from(rec))
        self.assertEqual(store.decrypt_file(rec, st.file), store.snapshot(st._tree()))
        self.assertTrue(store.decrypt_file(old_recovery, st.file + store.OLD))
        self.assertIn("control/salt.classic", st.old_files())
        st.lock()
        self.assertTrue(self.control().login(PW))   # the same password, its key from the new salt

    def test_an_undo_cut_off_is_undone_further_never_finished(self):
        self.needs_pq()
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        held, before = store.keyring_get(sid), util.read_bytes(st.file)
        new = store.keygen(True)[0]
        real_settle, real_write = util.settle, util.write_bytes

        def settle(tmp, path):
            if path == st.recipients:           # the store is replaced, then the disk is full: undone
                raise OSError(28, "No space left on device")
            return real_settle(tmp, path)

        def write(path, data, mode=0o644):
            if path == st.file:                 # and the power goes while the old store is put back
                raise Crash()
            return real_write(path, data, mode)
        with mock.patch.object(util, "settle", settle), mock.patch.object(util, "write_bytes", write):
            with self.assertRaises(Crash):
                st.move_pq({"desktop": new}, keyring=new)
        j = json.loads(util.read_text(os.path.join(self.tmp, store.JOURNAL)))
        self.assertEqual((j["phase"], j["renamed"]), ("undoing", True))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(st.recover_move(), "undone")
        self.assertEqual((util.read_bytes(st.file), store.keyring_get(sid)), (before, held))
        self.assertFalse(st.pq())
        self.assertTrue(store.decrypt_file(old_recovery, st.file))
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith((store.OLD, store.NEW)) or f == store.JOURNAL])

    def test_a_key_of_before_not_put_back_keeps_both_until_it_can_be(self):
        self.needs_pq()
        self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        held = store.keyring_get(sid)
        new = store.keygen(True)[0]
        real = util.settle
        refuse = os.path.join(self.keyring, "refuse")

        def settle(tmp, path):
            if path == st.recipients:
                util.write_text(refuse, "", 0o600)          # the keyring goes away just then
                raise OSError(28, "No space left on device")
            return real(tmp, path)
        with mock.patch.object(util, "settle", settle):
            with self.assertRaisesRegex(KiwiError, "could not be put back in the keyring.*both keys are kept"):
                st.move_pq({"desktop": new}, keyring=new)
        self.assertEqual((store.keyring_get(sid), store.keyring_get(sid + store.BEFORE)), (new, held))    # both kept
        self.assertEqual(json.loads(util.read_text(os.path.join(self.tmp, store.JOURNAL)))["phase"], "undoing")
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertEqual(st.recover_move(), "undoing")          # still no keyring: tried again later
        self.assertIn("both keys are kept", said.getvalue())
        os.remove(refuse)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(st.recover_move(), "undone")
        self.assertEqual(store.keyring_get(sid), held)
        self.assertIsNone(store.keyring_get(sid + store.BEFORE))
        self.assertFalse(st.pq())
        # the same on a joined computer whose node said no: the note and the key of before stay until it is back
        util.write_text(os.path.join(self.tmp, controlsync.MOVE_PENDING), json.dumps(dict(store.move_items(held, new), id="ab" * 16, key="k")), 0o600)
        store.keyring_put(sid + store.BEFORE, held)
        store.keyring_put(sid, new)
        util.write_text(refuse, "", 0o600)
        with self.assertRaisesRegex(KiwiError, "both keys are kept"):
            controlsync._not_moved(self.tmp, sid)
        self.assertEqual((store.keyring_get(sid), store.keyring_get(sid + store.BEFORE)), (new, held))
        self.assertIsNotNone(controlsync.move_pending(self.tmp))
        os.remove(refuse)
        controlsync._not_moved(self.tmp, sid)
        self.assertEqual((store.keyring_get(sid), store.keyring_get(sid + store.BEFORE)), (held, None))
        self.assertIsNone(controlsync.move_pending(self.tmp))

    def test_locking_waits_for_a_move_under_way(self):
        # In order, by events and no sleep: the move holds the store's lock and stops; locking comes to that
        # lock and finds it held; only then the move goes on. Locking returns once the move ended (its thread
        # may still be on its way out then: it is joined, not asked whether it is alive).
        self.needs_pq()
        self.init()
        st = store.Store.for_fleet(self.f.path)
        other = store.Store.for_fleet(self.f.path)          # the screen's, say
        ram, me, journal = os.path.realpath(st.runtime()), threading.get_ident(), os.path.join(st.dir, store.JOURNAL)
        inside, locking, done, saw = threading.Event(), threading.Event(), [], []
        real_encrypt, real_dir_lock = store.encrypt_bytes, util.dir_lock
        self.addCleanup(locking.set)                        # (a failure below never leaves the move waiting)

        def encrypt(*a, **kw):          # the move, inside the store's lock: goes on once locking came to that lock
            inside.set()
            if not locking.wait(30):
                raise AssertionError("locking never came to the store's lock")
            return real_encrypt(*a, **kw)

        def dir_lock(d, name=".kiwi-lock", **kw):      # closing waits at the disk lock, before reaching the open folder
            if threading.get_ident() == me and name == ".push.lock" and not locking.is_set():
                fd = os.open(os.path.join(ram, ".kiwi-lock"), os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    saw.append("free")
                except BlockingIOError:
                    saw.append("held")
                finally:
                    os.close(fd)
                locking.set()
            return real_dir_lock(d, name, **kw)

        def move():
            try:
                done.append(st.move_pq({"desktop": store.keygen(True)[0]}))
            except BaseException as e:      # noqa: B036 (said in the test's failure)
                done.append(e)
        with mock.patch.object(store, "encrypt_bytes", encrypt), mock.patch.object(util, "dir_lock", dir_lock):
            t = threading.Thread(target=move)
            t.start()
            self.assertTrue(inside.wait(30))
            other.lock()                                    # the screen locks: it waits for the move's end
            ended = (st.pq(), os.path.exists(journal))      # as locking left it
            locking.set()                                   # (had it not waited: the checks below fail)
            t.join(30)
        self.assertFalse(t.is_alive())
        self.assertIsInstance(done[0], dict, done)
        self.assertEqual(saw, ["held"])                     # locking found the move holding the lock ...
        self.assertEqual(ended, (True, False))              # ... and went on only after the move's end
        self.assertFalse(st.is_open())

    def test_an_age_before_1_3_is_refused_and_nothing_changes(self):
        self.init()
        st = store.Store.for_fleet(self.f.path)
        with mock.patch.object(store, "makes_pq", lambda: False), mock.patch.object(store, "_container", lambda: None), \
                mock.patch.object(store, "age_version", lambda: "v1.2.1"):
            plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])
            self.assertFalse(plan["can"])
            self.assertIn("hybrid keys need age 1.3 or later, and this controller's age (v1.2.1)", plan["why"])
            for args in ((), ("--make",)):
                rc, out, err = self.cli_in("", "secrets", "move-pq", self.f.path, *args)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn("need age 1.3 or later", err)
                self.assertIn(store.TOOLCHAIN_BUILD, err)        # the app shows its button in place of it
            with self.assertRaises(store.AgeTooOld):
                st.move_pq({"desktop": "AGE-SECRET-KEY-PQ-1X"})
            c = self.control()
            c.set_password(PW)
            self.assertIn("bring its kiwi-server up to date", c.keys_move_plan()["why"])     # no command on the page
        self.assertFalse(st.pq())
        self.assertEqual(st.old_files(), [])

    def test_a_key_from_before_the_move_is_replaced_when_the_computer_joins_again(self):
        self.needs_pq()
        classic, pq = store.keygen()[0], store.keygen(True)[0]
        self.assertEqual([store.held_pq(x) for x in (classic, pq, store.wrap(classic, "pw123456"), store.wrap(pq, "pw123456"))],
                         [False, True, False, True])
        self.init()
        st = store.Store.for_fleet(self.f.path)
        got = st.move_pq({})                        # only the recovery key opens it now
        self.assertEqual((got["dropped"], [n for n, _k in st.ways()]), (["desktop"], ["recovery"]))
        self.assertTrue(store.is_pq(got["recovery"]))
        self.assertFalse(store.held_pq(store.keyring_get(st.store_id())))      # the key of before, opening nothing
        public = st.join()                          # replaced by one of the store's kind
        self.assertTrue(store.is_pq(public) and store.held_pq(store.keyring_get(st.store_id())))
        with self.assertRaisesRegex(KiwiError, "already holds a controller key for this secret store"):
            st.join()

    # ---- a move here starts from the newest copy (a synced folder, the control node over SSH) ----

    def test_with_a_synced_folder_its_newer_copy_is_taken_first(self):
        self.needs_pq()
        self.init()
        st = store.Store.for_fleet(self.f.path)
        folder = os.path.join(self.tmp, "Nextcloud", "kiwi")
        os.makedirs(folder)
        controlsync.push_dir(self.tmp, "fleet.yaml", folder)
        changed = util.read_bytes(self.f.path) + b"# changed on another computer\n"    # saved there since
        keys, _copy = controlsync._signing_keys(self.tmp, st, None)         # (which it has too)

        def save_there(name, data):
            had = controlsync.folder_state(folder)
            util.write_bytes(os.path.join(folder, name), data, 0o600)
            got = controlsync._folder_files(folder)
            says = {"revision": controlsync.blobs_digest(got), "before": [had], "files": {n: hashlib.sha256(b).hexdigest() for n, b in got.items()}}
            util.write_text(os.path.join(folder, controlsync.MANIFEST), json.dumps(dict(says, signed={
                n: controlsync._signature(k, says) for n, k in keys.items()})), 0o644)
        save_there("fleet.yaml.age", store.encrypt_bytes(st.recipients, changed))
        self.assertEqual(json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])["sync"], "folder")
        rec = store.keygen(True)[0]
        manifest = os.path.join(folder, controlsync.MANIFEST)
        good = util.read_bytes(manifest)
        util.write_text(manifest, "{", 0o644)       # the folder caught while it syncs: nothing changes
        rc, out, err = self.cli_in(rec + "\n", "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
        self.assertEqual(rc, 1)
        self.assertIn("what is newer in the synced folder could not be taken first, so nothing changed", err)
        self.assertFalse(st.pq())
        util.write_bytes(manifest, good, 0o644)
        real_push = controlsync.push_dir

        def read_only(*a, **kw):
            raise OSError(30, "Read-only file system")
        with mock.patch.object(controlsync, "push_dir", read_only):
            rc, out, err = self.cli_in(rec + "\n", "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
        self.assertEqual(rc, 0, err)
        self.assertEqual(util.read_bytes(self.f.path), changed)
        self.assertIn("the rekey is done here, but the synced folder still has the network data with the classic keys", out)
        self.assertIn("Read-only file system", out)
        self.assertTrue(st.pq() and st.before_kept())
        # meanwhile another computer saves there, in the classic copy: it does not know of the rekey, so a person says that its
        # changes count, and the sync reads them with the key of before
        there = util.read_bytes(self.f.path) + b"# and once more there\n"
        classic = os.path.join(folder, "secrets.recipients")
        save_there("fleet.yaml.age", store.encrypt_bytes(classic, there))
        with self.assertRaisesRegex(KiwiError, "who can open the secret store"):
            real_push(self.tmp, "fleet.yaml", folder)
        self.assertGreater(real_push(self.tmp, "fleet.yaml", folder, keep="there"), 0)
        self.assertEqual(util.read_bytes(self.f.path), there)
        self.assertTrue(st.pq())
        self.assertTrue(store.is_pq(util.read_text(os.path.join(folder, "secrets.recipients")).splitlines()[-1]))
        self.assertEqual(store.decrypt_file(rec, os.path.join(folder, "secrets.age")), store.snapshot(st._tree()))
        self.assertIsNone(store.keyring_get(st.store_id() + store.BEFORE))     # dropped once the folder had it
        self.assertFalse(st.before_kept())
        self.assertEqual(store.decrypt_file(store.keyring_get(st.store_id()), os.path.join(folder, "fleet.yaml.age")), there)

    def test_over_ssh_the_control_node_is_asked_first(self):
        """A computer that syncs with its control node over SSH: what changed there is taken before the move,
        from the node's files themselves (its scripts run here, in a folder that stands in for the node)."""
        self.needs_pq()
        self.init()
        c = self.control()
        c.set_password(PW)
        st = store.Store.for_fleet(self.f.path)
        node = os.path.join(self.tmp, "node")
        host = types.SimpleNamespace(name="papaya", hostname="papaya.kiwi", role_settings={})
        down, push_down = [], []

        def run(tgt, script, data=None, **kw):
            if down or (push_down and data is not None):
                raise KiwiError("ssh: connect to host papaya.kiwi port 22: No route to host")
            r = subprocess.run(["sh", "-c", script], input=data, capture_output=True)
            if r.returncode != 0:
                raise KiwiError("papaya: %s" % r.stderr.decode(errors="replace")[-300:])
            return r.stdout
        with mock.patch.object(remote, "run", run), mock.patch.object(controlsync, "remote_dir", lambda h: node), \
                mock.patch.object(cli, "ssh_node", lambda args: (config.Fleet.load(self.f.path), host, "core@papaya.kiwi")):
            controlsync.push(config.Fleet.load(self.f.path), host, "core@papaya.kiwi", identity=store.keyring_get(st.store_id()))
            changed = util.read_bytes(self.f.path) + b"# changed on the control node\n"
            util.write_bytes(os.path.join(node, "fleet.yaml.age"), store.encrypt_bytes(st.recipients, changed), 0o600)
            plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])
            self.assertEqual(plan["sync"], "control node")
            rec = store.keygen(True)[0]
            down.append(True)
            rc, out, err = self.cli_in(rec + "\n" + PW + "\n", "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
            self.assertEqual(rc, 1)
            self.assertIn("what is newer on the control node could not be taken first, so nothing changed", err)
            self.assertIn("No route to host", err)
            self.assertFalse(st.pq())
            down.clear()
            push_down.append(True)              # it answers the pull, then is gone for the push
            held = store.keyring_get(st.store_id())
            rc, out, err = self.cli_in(rec + "\n" + PW + "\n", "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
            self.assertEqual(rc, 0, err)
            self.assertEqual(util.read_bytes(self.f.path), changed)
            self.assertTrue(st.pq())
            self.assertIn("the control node still has the network data with the classic keys", out)
            self.assertEqual(store.keyring_get(st.store_id() + store.BEFORE), held)    # kept until the node has it
            self.assertTrue(st.before_kept())
            self.assertFalse(store.is_pq(util.read_text(os.path.join(node, "secrets.recipients")).splitlines()[-1]))
            push_down.clear()
            controlsync.push(config.Fleet.load(self.f.path), host, "core@papaya.kiwi",     # the next sync
                             identity=store.keyring_key(st.store_id()))
        self.assertTrue(store.is_pq(util.read_text(os.path.join(node, "secrets.recipients")).splitlines()[-1]))
        self.assertIsNone(store.keyring_get(st.store_id() + store.BEFORE))
        self.assertFalse(st.before_kept())


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestMoveThroughTheNode(Cuts, Moves, StoreBase):
    """A computer joined to a control node, against a real one: the node's Control and pages over a socket,
    its files as a node keeps them (fleet.yaml.age), the computer's own folder beside it."""

    def setUp(self):
        super().setUp()
        from kiwiserver import web
        # two machines, two memories: the control node's open store lies in another folder than the controller's
        home, node = store.Store._home_runtime, os.path.realpath(self.tmp)
        patch = mock.patch.object(store.Store, "_home_runtime",
                                  lambda st: home(st) + ("-node" if os.path.realpath(st.dir) == node else ""))
        patch.start()
        self.addCleanup(patch.stop)
        self.recovery = self.init()                         # "desktop": the computer, its key in the keyring
        self.control().set_password(PW)
        st = store.Store.for_fleet(self.f.path)
        st.add("laptop", store.keygen()[1])                 # another computer, which joins again afterwards
        self.sid = st.store_id()
        self.pc = os.path.join(self.tmp, "pc")
        os.makedirs(os.path.join(self.pc, "control"))
        for name in ("secrets.age", "secrets.recipients", os.path.join("control", "salt")):
            shutil.copyfile(os.path.join(self.tmp, name), os.path.join(self.pc, name))
        shutil.copyfile(self.f.path, os.path.join(self.pc, "fleet.yaml"))
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(st.recipients, util.read_bytes(self.f.path)), 0o600)
        os.remove(self.f.path)                              # a node keeps its fleet file encrypted
        st.lock()
        self.c = self.control()
        self.server, port = serve_app(self, web.make_app(self.c), log_level="critical")
        self.url = "http://127.0.0.1:%d" % port
        self.assertTrue(self.server.started)
        self.assertTrue(self.c.login(PW))
        util.write_text(os.path.join(self.pc, controlsync.REMOTE), json.dumps(
            {"url": self.url, "name": "desktop", "store": self.sid}), 0o600)
        controlsync._set_stamp(self.pc, controlsync.here_digest(self.pc, "fleet.yaml"), controlsync.node_digest(self.tmp))
        controlsync.note_known(self.tmp, controlsync.node_digest(self.tmp))     # (that sync, as the control node remembers it)
        self.pc_fleet = os.path.join(self.pc, "fleet.yaml")
        self.held = store.keyring_get(self.sid)
        # the node's move, held by the test (hold_node): begun, let go, ended; requests whose answer was lost
        self.node_in, self.node_go, self.node_out, self.lost = threading.Event(), threading.Event(), threading.Event(), []
        for name, value in (("MOVE_EVERY", 0.1),):
            patch = mock.patch.object(controlsync, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self):
        self.node_go.set()                          # a node's move still held goes on, and a lost answer comes
        for t in self.lost:
            t.join(60)
        try:
            self.c.lock_store()                     # its RAM folder goes before the test's folder does
        except (KiwiError, OSError):
            pass
        super().tearDown()

    def move(self, rec):
        with contextlib.redirect_stderr(io.StringIO()) as err:      # (the node's own log of a failure)
            rc, out, said = self.cli_in(rec + "\n" + PW + "\n", "secrets", "move-pq", self.pc_fleet, "--key-stdin",
                                        "--password-stdin")
        return rc, out, said + err.getvalue()

    def test_a_new_recovery_key_made_on_a_controller_is_the_control_nodes_at_once(self):
        """Kiwi Server and the command line: the old one opened the control node until the next change was sent there."""
        key = store.keygen(False)[0]
        rc, out, err = self.cli_in(key + "\n" + PW + "\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
        self.assertEqual(rc, 0, out + err)
        self.c.reload_if_pushed()
        self.assertFalse(self.c.locked())
        for name in ("secrets.age", "fleet.yaml.age"):
            store.decrypt_file(key, os.path.join(self.tmp, name))
            with self.assertRaises(KiwiError):
                store.decrypt_file(self.recovery, os.path.join(self.tmp, name))
        self.c.lock_store()
        self.assertIsNone(self.c.reset_password(self.recovery, "a password after the reset"))
        self.assertTrue(self.c.reset_password(key, "a password after the reset"))

    def synced_after(self, change, before=lambda: None):
        """Both copies change: the list of keys at the control node (`change`), a setting at the controller, whose store is closed
        in one round and open in the other; then the controller syncs. After each: the files both have now, read by (`way`)."""
        def cli_ok(*args):
            rc, out, err = self.cli_in("", *args)
            self.assertEqual(rc, 0, out + err)
        before()
        for way in ("lock", "open"):
            cli_ok("control", "pull", self.pc_fleet)
            with open(self.pc_fleet, "a") as f:
                f.write("# before: %s\n" % way)
            cli_ok("control", "push", self.pc_fleet)            # (what both have now is what they compare with next)
            self.c.reload_if_pushed()
            self.assertTrue(self.c.login(PW))
            change(way)
            cli_ok("secrets", way, self.pc_fleet)
            with open(self.pc_fleet, "a") as f:
                f.write("# after: %s\n" % way)
            cli_ok("control", "push", self.pc_fleet)
            pc = store.Store.for_fleet(self.pc_fleet)
            self.assertEqual((pc.is_open(), os.path.exists(pc.changing)), (way == "open", False))
            files = [os.path.join(self.tmp, "secrets.age"), os.path.join(self.tmp, "fleet.yaml.age"), pc.file]
            for f in files:
                store.decrypt_file(self.held, f)
            self.assertIn(b"# after: %s" % way.encode(), store.decrypt_file(self.held, files[1]))
            self.assertEqual(util.read_bytes(pc.recipients), util.read_bytes(self.c.store.recipients))
            self.c.reload_if_pushed()
            self.assertFalse(self.c.locked())
            yield way, files

    def opens(self, key, files):
        out = []
        for f in files:
            with contextlib.suppress(KiwiError):
                store.decrypt_file(key, f)
                out.append(f)
        return out

    def test_a_sync_encrypts_for_the_merged_list_a_new_recovery_key(self):
        keys = [self.recovery]

        def change(_way):
            keys.append(self.c.recovery_key())
            self.assertTrue(self.c.recovery_set(PW, typed=keys[-1][-8:]))
        for way, files in self.synced_after(change):
            with self.subTest(way):
                self.assertEqual((self.opens(keys[-1], files), self.opens(keys[-2], files)), (files, []))

    def test_a_sync_encrypts_for_the_merged_list_a_controller_that_is_removed(self):
        keys = {way: store.keygen(False) for way in ("lock", "open")}

        def before():
            for way, (_secret, public) in keys.items():
                self.c.store.add("was-" + way, public)
            self.c._for_the_keys_now()
        for way, files in self.synced_after(lambda way: self.c.remove("was-" + way), before):
            with self.subTest(way):
                self.assertEqual(self.opens(keys[way][0], files), [])

    def test_a_sync_encrypts_for_the_merged_list_a_person_who_is_offboarded(self):
        from kiwiserver import offboard
        keys = {way: store.keygen(False) for way in ("lock", "open")}
        people = [{"name": [n], "displayname": [n], "memberof": ["admins@id.x"]} for n in ("anna", "carla-lock", "carla-open")]
        self.c.has_accounts, self.c.accounts_read = (lambda: True), (lambda *a: people if a == ("list",) else [])
        self.c.accounts, self.c.set_unlock_key = (lambda *a, **k: None), (lambda *a, **k: None)

        def before():
            self.c.set_person("desktop", "anna")            # (the roles count from here on: the one that syncs is an admin's)
            for way, (_secret, public) in keys.items():
                self.c.store.add("pc-" + way, public)
                self.c.set_person("pc-" + way, "carla-" + way)
            self.c._for_the_keys_now()

        def change(way):
            o = offboard.Offboarding(self.c)
            o.begin("carla-" + way, [])
            o.tick()
            self.assertNotIn("pc-" + way, dict(self.c.controllers()))
        for way, files in self.synced_after(change, before):
            with self.subTest(way):
                self.assertEqual(self.opens(keys[way][0], files), [])

    def test_a_sync_encrypts_for_the_merged_list_a_controller_that_joined(self):
        keys = {way: store.keygen(False) for way in ("lock", "open")}

        def change(way):
            code = self.c.new_invite("https://control.p.example", "admin").split("#join=")[1]
            self.assertEqual(self.c.join(code, "new-" + way, keys[way][1]), "new-" + way)
        for way, files in self.synced_after(change):
            with self.subTest(way):
                self.assertEqual(self.opens(keys[way][0], files), files)

    def test_a_new_recovery_key_made_while_the_control_node_does_not_answer(self):
        """Its answer does not come (it may have taken the key), or the fetch after it fails: both keys are to be kept, and one
        of them opens all of it."""
        real = controlsync.Api.call

        def silent(api, method, path, body=None, timeout=None):
            out = real(api, method, path, body, timeout)
            if path == "/api/store/recovery":
                raise util.NamedError("control-node-silent", "no answer")
            return out
        for what, value, said in (("call", silent, "did not say whether it took the new one (no answer)"),
                                  ("pull_api", mock.Mock(side_effect=KiwiError("no answer")), "until a sync with it has gone through (no answer)")):
            old, new = self.recovery, store.keygen(False)[0]
            self.assertTrue(self.c.login(PW))
            with mock.patch.object(controlsync.Api if what == "call" else controlsync, what, value):
                rc, out, err = self.cli_in(new + "\n" + PW + "\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
            self.assertEqual(rc, 1)
            self.assertIn("keep both recovery keys: ", out + err)
            self.assertIn(said, out + err)
            self.recovery = self.one_key_opens_all(old, new, what, reset=False)
            self.assertEqual(self.recovery, new)
        rc, out, err = self.cli_in("", "control", "pull", self.pc_fleet)
        self.assertEqual(rc, 0, out + err)
        store.decrypt_file(new, os.path.join(self.pc, "secrets.age"))

    def test_a_wrong_password_changes_no_recovery_key(self):
        new = store.keygen(False)[0]
        rc, out, err = self.cli_in(new + "\n" + "not the password\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
        self.assertEqual(rc, 1)
        self.assertIn("the old recovery key is still the one", out + err)
        self.assertEqual(self.one_key_opens_all(self.recovery, new, "refused", reset=False), self.recovery)

    def test_a_proxys_error_after_a_new_recovery_key_keeps_both(self):
        """Only a clear no of the control node says that the old recovery key is still the one (a review, 25 Dec 2026)."""
        real = controlsync.Api.call

        def proxy(api, method, path, body=None, timeout=None):
            out = real(api, method, path, body, timeout)
            return (502, {}) if path == "/api/store/recovery" else out
        old, new = self.recovery, store.keygen(False)[0]
        with mock.patch.object(controlsync.Api, "call", proxy):
            rc, out, err = self.cli_in(new + "\n" + PW + "\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
        self.assertEqual(rc, 1)
        self.assertIn("keep both recovery keys: ", out + err)
        self.assertNotIn("the old recovery key is still the one", out + err)
        self.recovery = self.one_key_opens_all(old, new, "proxy", reset=False)
        self.assertEqual(self.recovery, new)

    def test_only_the_control_nodes_yes_is_a_new_recovery_key(self):
        """A 200 without its yes (a portal, a proxy) changes nothing and is not taken for one."""
        real = controlsync.Api.call
        for answer in ({}, {"error": "not completed"}):
            def portal(api, method, path, body=None, timeout=None):
                return (200, dict(answer)) if path == "/api/store/recovery" else real(api, method, path, body, timeout)
            old, new = self.recovery, store.keygen(False)[0]
            with mock.patch.object(controlsync.Api, "call", portal):
                rc, out, err = self.cli_in(new + "\n" + PW + "\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
            self.assertEqual(rc, 1, answer)
            self.assertIn("keep both recovery keys: ", out + err)
            self.assertEqual(self.one_key_opens_all(old, new, "portal", reset=False), old)

    def test_a_fault_on_the_control_node_after_its_new_recovery_key_keeps_both(self):
        """It took the new one, then failed on the way: both are kept, and the old one is not called the one."""
        real = self.c.audit

        def full(user, what, *a, **kw):
            if what == "a new recovery key":
                raise KiwiError("the audit log cannot be written")
            return real(user, what, *a, **kw)
        self.c.audit = full
        old, new = self.recovery, store.keygen(False)[0]
        rc, out, err = self.cli_in(new + "\n" + PW + "\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
        self.assertEqual(rc, 1)
        self.assertIn("keep both recovery keys", out + err)
        self.assertNotIn("the old recovery key is still the one", out + err)
        self.assertEqual(self.one_key_opens_all(old, new, "audit", reset=False), new)

    def test_the_power_cut_at_every_write_on_the_control_nodes_command_line(self):
        old, took = self.recovery, set()
        for n in range(1, 30):
            new = store.keygen(False)[0]
            with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "node"}), self.cut(n) as seen:
                self.cli_in(new + "\n", "secrets", "recovery", self.c.fleet_path, "--key-stdin")
            self.dark(self.c.store)
            self.c = self.control()
            works = self.one_key_opens_all(old, new, "cut at write %d" % n)
            took.add(works == new)
            old = works
            if seen[0] < n:
                break
        self.assertGreater(n, 4)
        self.assertEqual((took, works), ({True, False}, new))

    def test_the_power_cut_at_every_write_on_a_controller(self):
        """The controller's power, or both: whatever the control node has then, one recovery key opens all of it; and once the
        controller's secret store is open again and it has synced, the same one counts on both."""
        old = self.recovery
        rc, out, err = self.cli_in("", "control", "pull", self.pc_fleet, "--force")
        self.assertEqual(rc, 0, out + err)
        for everywhere in (False, True):
            for n in range(1, 40):
                new, when = store.keygen(False)[0], "cut at write %d%s" % (n, " on both" if everywhere else "")
                self.assertTrue(self.c.login(PW), when)
                with self.cut(n, everywhere) as seen:
                    self.cli_in(new + "\n" + PW + "\n", "secrets", "recovery", self.pc_fleet, "--key-stdin")
                st = store.Store.for_fleet(self.pc_fleet)
                self.dark(st)
                if everywhere:
                    self.dark(self.c.store)
                self.one_key_opens_all(old, new, when, reset=False)
                rc, out, err = self.cli_in("", "secrets", "open", self.pc_fleet)
                self.assertEqual(rc, 0, when + out + err)
                rc, out, err = self.cli_in("", "control", "push", self.pc_fleet)
                self.assertEqual(rc, 0, when + out + err)
                old = self.one_key_opens_all(old, new, when + ", after a sync")
                self.assertEqual(dict(st.ways())["recovery"], store.public_of(old), when)
                store.decrypt_file(old, st.file)
                rc, out, err = self.cli_in("", "control", "pull", self.pc_fleet)
                self.assertEqual(rc, 0, when + out + err)
                if seen[0] < n:
                    break
            self.assertGreater(n, 5)
            self.assertEqual(old, new)

    def test_a_new_recovery_key_made_on_the_control_node_itself(self):
        key = store.keygen(False)[0]
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "node"}):
            rc, out, err = self.cli_in(key + "\n", "secrets", "recovery", self.c.fleet_path, "--key-stdin")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.c.reload_if_pushed(), "reloaded")
        store.decrypt_file(key, os.path.join(self.tmp, "fleet.yaml.age"))
        self.c.lock_store()
        self.assertTrue(self.c.reset_password(key, "a password after the reset"))

    def hold_node(self, fail=None):
        """The node's move, held once begun (the computer's id noted, the node's lock taken) until the test
        sets node_go; then it moves, or fails on the way (`fail`). node_out: the node has said how it ended.
        Events, no clock: a node slower than the computer's patience, however loaded the machine is."""
        real_move, real_keys_move = self.c.store.move_pq, self.c.keys_move

        def move_pq(*a, **kw):
            self.node_in.set()
            if not self.node_go.wait(60):
                raise AssertionError("the test never let the node's move go on")
            if fail:
                raise fail
            return real_move(*a, **kw)

        def keys_move(*a, **kw):
            try:
                return real_keys_move(*a, **kw)
            finally:
                self.node_out.set()
        self.c.store.move_pq, self.c.keys_move = move_pq, keys_move

    def lose_answer(self, go=False):
        """The answer to the computer's request to move is lost: once the node has begun that move, the
        computer is told the node does not answer, as after its timeout; the answer goes nowhere when it
        comes. `go`: the node's move goes on then (else the test lets it go)."""
        real = controlsync.Api.call

        def call(api, method, path, body=None, timeout=None):
            if (method, path) != ("POST", "/api/store/move"):
                return real(api, method, path, body, timeout)
            t = threading.Thread(target=real, args=(api, method, path, body, 300), daemon=True)
            self.lost.append(t)
            t.start()
            if not self.node_in.wait(60):
                raise AssertionError("the node never began the move")
            if go:
                self.node_go.set()
            raise util.NamedError("control-node-silent", "the control node at %s does not answer: timed out" % api.u.netloc)
        patch = mock.patch.object(controlsync.Api, "call", call)
        patch.start()
        self.addCleanup(patch.stop)

    def assert_not_moved(self):
        self.assertFalse(self.c.store.pq())
        self.assertEqual(store.keyring_get(self.sid), self.held)        # its key of before, in place again
        self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))
        self.assertIsNone(controlsync.move_pending(self.pc))

    def assert_moved(self, rec):
        self.assertTrue(self.c.store.pq())
        new = store.keyring_get(self.sid)
        self.assertTrue(store.is_pq(new))
        self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))
        self.assertIsNone(controlsync.move_pending(self.pc))
        self.assertEqual(dict(self.c.store.ways())["desktop"], store.public_of(new))
        self.assertEqual(sorted(n for n, _k in self.c.store.ways()), ["control", "desktop", "recovery"])
        pc = store.Store(self.pc)                   # this computer's copy: the node's, opened by both new keys
        self.assertTrue(pc.pq())
        self.assertEqual(store.decrypt_file(new, pc.file), store.decrypt_file(rec, pc.file))

    def test_the_node_moves_it_and_the_computer_keeps_its_way(self):
        self.needs_pq()
        rec = store.keygen(True)[0]
        rc, out, err = self.move(rec)
        self.assertEqual(rc, 0, err)
        self.assertIn("join again with a controller invite: laptop", out)
        self.assert_moved(rec)
        self.assertNotIn(rec, json.dumps(self.c._moves))           # the node never saw the recovery key
        self.assertEqual(util.read_text(os.path.join(self.c.store.runtime(), "secrets", store.COPY_KEY)).strip(),
                         store.copy_key_from(rec))
        # the store as it was is on the node: the app offers to delete it there
        plan = json.loads(self.run_cli("secrets", "move-pq", self.pc_fleet, "--porcelain")[1])
        self.assertIn("secrets.age.classic", plan["old_there"])
        self.assertIn("fleet.yaml.age.classic", plan["old_there"])
        rc, out, err = self.run_cli("secrets", "move-pq", self.pc_fleet, "--delete-old")
        self.assertEqual(rc, 0, err)
        self.assertIn("secrets.age.classic on the control node", out)
        self.assertEqual(self.c.store.old_files(), [])

    def test_a_busy_node_says_so_and_nothing_changes(self):
        self.needs_pq()
        held, holding = threading.Event(), threading.Event()
        real = self.c.keys_move_begin

        def begin(*a):                              # a task starts on the node just then, and runs on
            real(*a)

            def task():
                self.c.lock.acquire()
                held.set()
                holding.wait(60)
                self.c.lock.release()
            threading.Thread(target=task, daemon=True).start()
            if not held.wait(60):
                raise AssertionError("the task never took the node's lock")
        self.c.keys_move_begin = begin
        self.c.MOVE_WAIT = 0.3
        try:
            rc, out, err = self.move(store.keygen(True)[0])
        finally:
            holding.set()
        self.assertEqual(rc, 1)
        self.assertIn("a job is running on the control node", err)
        self.assert_not_moved()

    def test_an_answer_that_does_not_come_is_asked_for_and_the_new_key_kept(self):
        """The request's answer lost (the computer's patience ended first): it asks by the move's id
        until the node says, and keeps the key the node moved with."""
        self.needs_pq()
        self.hold_node()
        self.lose_answer(go=True)
        rec = store.keygen(True)[0]
        rc, out, err = self.move(rec)
        self.assertEqual(rc, 0, err)
        self.assert_moved(rec)

    def test_a_node_that_fails_on_the_way_leaves_the_old_key(self):
        self.needs_pq()
        self.hold_node(OSError(28, "No space left on device"))
        self.node_go.set()
        rc, out, err = self.move(store.keygen(True)[0])
        self.assertEqual(rc, 1)
        self.assertIn("the control node failed on the way: nothing changed", err)
        self.assert_not_moved()

    def test_no_answer_at_all_keeps_both_keys_until_the_node_says(self):
        self.needs_pq()
        self.hold_node()
        self.lose_answer()
        rec = store.keygen(True)[0]
        with mock.patch.object(controlsync, "MOVE_WAIT", 0.5):          # it asks, the node's move held meanwhile
            rc, out, err = self.move(rec)
        self.assertEqual(rc, 1)
        self.assertIn("is not known yet", err)
        self.assertIn("Keep the new recovery key", err)
        self.assertTrue(store.is_pq(store.keyring_get(self.sid)))                  # both keys kept
        self.assertEqual(store.keyring_get(self.sid + store.BEFORE), self.held)
        status = json.loads(self.run_cli("secrets", "status", self.pc_fleet, "--porcelain")[1])
        self.assertTrue(status["move_pending"])
        plan = json.loads(self.run_cli("secrets", "move-pq", self.pc_fleet, "--porcelain")[1])
        self.assertEqual((plan["pending"], plan["can"]), (True, False))
        self.node_go.set()
        self.assertTrue(self.node_out.wait(60))
        self.assertTrue(self.c.store.pq())
        with contextlib.redirect_stderr(io.StringIO()):
            rc, out, err = self.run_cli("control", "pull", self.pc_fleet)     # the next sync settles it by itself
        self.assertEqual(rc, 0, err)
        self.assert_moved(rec)

    def test_asking_again_settles_a_move_whose_answer_did_not_come(self):
        self.needs_pq()
        self.hold_node()
        self.lose_answer()
        rec = store.keygen(True)[0]
        with mock.patch.object(controlsync, "MOVE_WAIT", 0.3):
            self.assertEqual(self.move(rec)[0], 1)
        self.node_go.set()
        self.assertTrue(self.node_out.wait(60))
        self.assertTrue(self.c.store.pq())
        rc, out, err = self.run_cli("secrets", "move-pq", self.pc_fleet)          # Ask the control node again
        self.assertEqual(rc, 0, err)
        self.assertIn("the control node rekeyed the secret store", out)
        self.assert_moved(rec)

    def test_a_failure_after_the_move_does_not_turn_it_into_failed(self):
        """The audit's line on a full disk, after the store moved: the move is done, and the computer keeps
        the key the node moved with (it would be locked out if it took its old one back)."""
        self.needs_pq()
        real = self.c.audit

        def audit(user, what, **more):
            if what.startswith("rekeyed the secret store"):
                raise OSError(28, "No space left on device")
            return real(user, what, **more)
        self.c.audit = audit
        rec = store.keygen(True)[0]
        rc, out, err = self.move(rec)
        self.assertEqual(rc, 0, err)
        self.assert_moved(rec)

    def test_a_move_whose_fetch_fails_keeps_the_key_of_before_until_it_comes(self):
        """The key of before stays until this copy is the node's (a review, 25 Dec 2026)."""
        self.needs_pq()
        real, left = controlsync._pull_api, [1]

        def once(*a, **kw):
            if (a[2] if len(a) > 2 else kw.get("force")) and left:
                left.pop()
                raise KiwiError("no answer")
            return real(*a, **kw)
        rec, clear, held = store.keygen(True)[0], store.keyring_clear, []

        def clearing(name):                     # (the key of before goes while this copy's sync lock is held)
            if name == self.sid + store.BEFORE:
                held.append((os.path.realpath(os.path.join(self.pc, "control")), ".kiwi-lock") in (getattr(util._held, "dirs", None) or ()))
            return clear(name)
        with mock.patch.object(controlsync, "_pull_api", once), mock.patch.object(store, "keyring_clear", clearing):
            rc, out, err = self.move(rec)
            self.assertEqual(rc, 0, err)
            self.assertEqual(store.keyring_get(self.sid + store.BEFORE), self.held)
            self.assertTrue(controlsync.move_pending(self.pc))
            with contextlib.redirect_stderr(io.StringIO()):
                rc, out, err = self.run_cli("control", "pull", self.pc_fleet)       # the next sync ends it
            self.assertEqual(rc, 0, err)
        self.assertEqual(left, [])
        self.assertEqual(held, [True])
        self.assert_moved(rec)

    def test_asking_how_a_move_ended_needs_the_computer_and_survives_a_restart(self):
        self.needs_pq()
        move_id, public = "ab" * 16, store.keygen(True)[1]
        api = controlsync.Api(self.url)
        self.assertEqual(api.call("GET", "/api/store/move/" + move_id)[0], 401)
        self.assertEqual(api.call("POST", "/api/store/move/%s/cancel" % move_id, {"key": public})[0], 401)
        self.assertIsNone(self.c._moves.get(move_id) if hasattr(self.c, "_moves") else None)
        api.token = "tok"
        running = "cd" * 16
        self.c.keys_move_begin(running, "desktop")
        with mock.patch.object(self.c, "controller", lambda t: "desktop" if t == "tok" else None):
            self.assertEqual(api.call("POST", "/api/store/move/%s/cancel" % move_id, {"key": public})[1]["state"], "cancelled")
            for n in range(60):                 # many given up: the one under way is not pushed out
                api.call("POST", "/api/store/move/%032x/cancel" % n, {"key": public})
            self.assertEqual(api.call("GET", "/api/store/move/" + running)[1]["state"], "running")
        with mock.patch.object(self.c, "controller", lambda t: "laptop" if t == "tok" else None):
            self.assertEqual(api.call("GET", "/api/store/move/" + running)[0], 404)     # another computer's
        fresh = self.control(self.f.path)       # restarted: what was given up stays given up
        with self.assertRaisesRegex(KiwiError, "asked before"):
            fresh.keys_move_begin(move_id)
        self.assertEqual(fresh.keys_move_state(move_id)["state"], "cancelled")
        self.assertNotIn(PW, util.read_text(os.path.join(self.c.dir, controlmod.Control.MOVES_KEPT)))

    def test_a_page_move_overlapped_by_a_computers_move_is_not_taken_for_done(self):
        """The store moved meanwhile with another move's keys: this one's recovery key is not among them,
        so it failed, and the page shows no recovery key that does not open the store."""
        self.needs_pq()
        shown = self.c.keys_move_key()
        other_rec, laptop = store.keygen(True)[0], store.keygen(True)[1]
        real = self.c._keys_move

        def overlapped(*a):
            real(PW, "desktop", "?", None, store.public_of(other_rec), store.copy_key_from(other_rec), {"desktop": laptop})
            raise OSError(5, "Input/output error")
        self.c._keys_move = overlapped
        with self.assertRaises(OSError):
            self.c.keys_move(PW, typed=shown[-8:])
        self.assertTrue(self.c.store.pq())
        with self.assertRaisesRegex(KiwiError, "does not open"):
            store.decrypt_file(shown, self.c.store.file)

    def test_whose_a_controller_is_goes_with_it_to_its_new_key(self):
        """The one that asked keeps its person with its new key; those that join again are asked about anew."""
        self.needs_pq()
        self.c.has_accounts, self.c.accounts_read = (lambda: True), (lambda *a: [{"name": ["anna"], "memberof": ["admins"]}])
        self.c.store.add("lime", store.keygen(False)[1])
        for name in ("desktop", "lime"):
            self.c.set_person(name, "anna")
        rec, new = store.keygen(True)[0], store.keygen(True)[1]
        self.c._keys_move(PW, "desktop", "?", None, store.public_of(rec), store.copy_key_from(rec), {"desktop": new})
        self.assertEqual(self.c.controller_persons(), {"desktop": "anna"})
        self.c.store.add("lime", store.keygen(True)[1])
        self.assertEqual([self.c.role_of(n, controller=True) for n in ("desktop", "lime")], ["admin", ""])

    def test_a_key_with_its_own_password_settles_at_the_next_unlock(self):
        """A background sync cannot open the new key without its password: the next unlock asks it, and
        then asks the node."""
        self.needs_pq()
        self.addCleanup(setattr, store.Store, "password_given", None)
        store.keyring_put(self.sid, store.wrap(self.held, "pw-of-this-pc"))
        self.held = store.keyring_get(self.sid)
        self.hold_node()
        self.lose_answer()
        rec = store.keygen(True)[0]
        with mock.patch.object(controlsync, "MOVE_WAIT", 0.3), contextlib.redirect_stderr(io.StringIO()):
            rc, _out, err = self.cli_in(rec + "\n" + PW + "\npw-of-this-pc\n", "secrets", "move-pq", self.pc_fleet,
                                        "--key-stdin", "--password-stdin")
        self.assertEqual(rc, 1)
        self.assertIn("is not known yet", err)
        self.node_go.set()
        self.assertTrue(self.node_out.wait(60))
        self.assertTrue(self.c.store.pq())
        store.Store.password_given = None
        rc, _out, err = self.run_cli("control", "pull", self.pc_fleet)             # in the background: not yet
        self.assertEqual(rc, 1)
        self.assertIn("is not known yet", err)
        ram = os.path.join(self.tmp, "pc-ram")              # (this computer's RAM: not the node's, which shares the id)
        os.makedirs(ram)
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": ram}):
            rc, out, err = self.cli_in("pw-of-this-pc\n", "secrets", "unlock", self.pc_fleet, "--password-stdin")
            self.assertEqual(rc, 0, err)
            pc = store.Store(self.pc)
            self.assertTrue(pc.is_open() and pc.pq())
            pc.lock()
        self.assertIsNone(controlsync.move_pending(self.pc))
        self.assertTrue(store.held_pq(store.keyring_get(self.sid)))
        self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))

    def test_a_move_settled_without_the_new_keys_password_keeps_the_key_of_before(self):
        """Done on the node, heard here without the password of the new key: until a sync with it brings the node's copy, the
        note and the key of before stay, and the store here opens with that key, the node away or not (a review, 25 Dec 2026)."""
        self.needs_pq()
        self.addCleanup(setattr, store.Store, "password_given", None)
        store.keyring_put(self.sid, store.wrap(self.held, "pw-of-this-pc"))
        self.held = store.keyring_get(self.sid)
        self.hold_node()
        self.lose_answer()
        rec = store.keygen(True)[0]
        with mock.patch.object(controlsync, "MOVE_WAIT", 0.3), contextlib.redirect_stderr(io.StringIO()):
            rc, _out, err = self.cli_in(rec + "\n" + PW + "\npw-of-this-pc\n", "secrets", "move-pq", self.pc_fleet,
                                        "--key-stdin", "--password-stdin")
        self.assertEqual(rc, 1)
        self.node_go.set()
        self.assertTrue(self.node_out.wait(60))
        store.Store.password_given = None
        old = store.unwrap(store.keyring_get(self.sid + store.BEFORE), "pw-of-this-pc")
        pc_store = os.path.join(self.pc, "secrets.age")
        with contextlib.redirect_stderr(io.StringIO()) as said:
            api = controlsync.api_for(self.pc, store.unwrap(store.keyring_get(self.sid), "pw-of-this-pc"))[0]       # (logged in before)
            got = controlsync.settle_move(self.pc, "fleet.yaml", old=old, api=api, wait=0)      # heard, without the new key's password
        self.assertTrue(got["moved"])
        self.assertEqual(store.keyring_get(self.sid + store.BEFORE), self.held)
        self.assertTrue(controlsync.move_pending(self.pc))
        self.assertIn("keeps its controller key of before", said.getvalue())
        remote = os.path.join(self.pc, controlsync.REMOTE)
        util.write_text(remote, util.read_text(remote).replace(self.url, "http://127.0.0.1:9"), 0o600)    # the node away
        store.decrypt_file(old, pc_store)
        with self.assertRaises(KiwiError):
            controlsync.settle_pending(self.pc, "fleet.yaml")
        self.assertTrue(controlsync.move_pending(self.pc))
        util.write_text(remote, util.read_text(remote).replace("http://127.0.0.1:9", self.url), 0o600)
        store.Store.password_given = "pw-of-this-pc"                    # the next sync with the password settles it
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(controlsync.settle_pending(self.pc, "fleet.yaml"))
        self.assertIsNone(controlsync.move_pending(self.pc))
        self.assertIsNone(store.keyring_get(self.sid + store.BEFORE))
        store.decrypt_file(store.unwrap(store.keyring_get(self.sid), "pw-of-this-pc"), pc_store)

    def test_a_request_and_its_cancel_take_one_lock(self):
        held, release, asking, went = threading.Event(), threading.Event(), threading.Event(), []
        real = self.c._moves_lock

        class Watched:                              # the lock, saying when the request comes to it
            def __enter__(self):
                asking.set()
                return real.__enter__()

            def __exit__(self, *a):
                return real.__exit__(*a)

        def hold():                                 # a cancel under way
            with real:
                held.set()
                release.wait(60)
        t = threading.Thread(target=hold)
        t.start()
        self.addCleanup(release.set)
        self.assertTrue(held.wait(30))
        self.c._moves_lock = Watched()
        self.addCleanup(setattr, self.c, "_moves_lock", real)
        begun = threading.Thread(target=lambda: went.append(self.c.keys_move_begin("ab" * 16, "desktop")))
        begun.start()
        self.assertTrue(asking.wait(30))
        self.assertEqual(went, [])                  # it waits while a cancel holds the lock
        release.set()
        t.join(30)
        begun.join(30)
        self.assertEqual(went, [None])

    def test_a_rekey_whose_end_cannot_be_read_now_is_asked_about_again(self):
        """It counted as running until the control node started anew, and the computer asked for nothing."""
        self.needs_pq()
        move_id, secret = "ab" * 16, store.keygen(True)[0]
        public = store.public_of(secret)
        self.c.keys_move_begin(move_id, "desktop")
        with mock.patch.object(self.c, "_keys_move", side_effect=KiwiError("the disk failed")), \
                mock.patch.object(self.c, "_moved_with", side_effect=KiwiError("Cannot read the list of controller keys. Try again")), \
                self.assertRaisesRegex(KiwiError, "the disk failed"):
            self.c.keys_move(PW, "desktop", recovery=store.keygen(True)[1], stay={"desktop": public}, move_id=move_id)
        self.assertIsNone(self.c.keys_move_state(move_id))
        self.assertEqual(self.c.keys_move_state(move_id, public)["state"], "cancelled")     # (read again: it did not happen)

    def test_a_late_request_changes_nothing_once_its_id_was_given_up(self):
        self.needs_pq()
        move_id, public = "ab" * 16, store.keygen(True)[1]
        self.assertIsNone(self.c.keys_move_state(move_id))
        self.assertEqual(self.c.keys_move_state(move_id, public)["state"], "cancelled")
        with self.assertRaisesRegex(KiwiError, "asked before"):
            self.c.keys_move_begin(move_id)
        api = controlsync.Api(self.url)
        api.token = "tok"
        with mock.patch.object(self.c, "controller", lambda t: "desktop" if t == "tok" else None):
            status, out = api.call("POST", "/api/store/move", {"id": move_id, "password": PW, "key": public})
        self.assertEqual(status, 409)
        self.assertFalse(self.c.store.pq())
        # a node that restarted after the move knows no id: the store itself says it moved with that key
        rc, _out, err = self.move(store.keygen(True)[0])
        self.assertEqual(rc, 0, err)
        mine = dict(self.c.store.ways())["desktop"]
        fresh = self.control(self.f.path)
        self.assertEqual(fresh.keys_move_state("cd" * 16, mine)["state"], "done")
        self.assertEqual(fresh.keys_move_state("ef" * 16, store.keygen(True)[1])["state"], "cancelled")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestListOfKeys(TestMoveThroughTheNode):
    """Both copies' lists of the store's keys changed since the last sync, at the control node and on a controller: merge.merge_ways."""

    def setUp(self):
        super().setUp()
        # the controller's open store lies in a folder of its own, as on another machine (the control node's is open already)
        home, node = store.Store._home_runtime, os.path.realpath(self.tmp)
        patch = mock.patch.object(store.Store, "_home_runtime", lambda st: home(st) + ("" if os.path.realpath(st.dir) == node else "-pc"))
        patch.start()
        self.addCleanup(patch.stop)
        self.pc_store = store.Store.for_fleet(self.pc_fleet)
        self.changed("a first change")
        self.push()                             # (what both have now is what they compare with next)
        self.cli_ok("secrets", "open", self.pc_fleet)

    def cli_ok(self, *args):
        rc, out, err = self.cli_in("", *args)
        self.assertEqual(rc, 0, out + err)

    def changed(self, what):
        with open(self.pc_fleet, "a") as f:
            f.write("# %s\n" % what)

    def push(self, *more):
        self.cli_ok("control", "push", self.pc_fleet, *more)
        self.c.reload_if_pushed()

    def join(self, name, public=None):
        public = public or store.keygen(False)[1]
        self.c.store.add(name, public)
        self.c._for_the_keys_now()
        return public

    def listed(self):
        self.assertEqual(self.pc_store.ways(), self.c.store.ways())
        return sorted(n for n, _k in self.c.store.ways())

    def opens_with(self, *passwords):
        self.c.lock_store()
        self.c.failures.clear()             # (the tries before are no guesses)
        return [p for p in passwords if self.c.login(p)]

    def test_rotation_waits_to_send_to_both_nodes(self):
        self.c.has_accounts = lambda: True
        self.c._roles_put({"anna": ["admins"]})
        self.c.set_person("desktop", "anna")
        self.cli_ok("control", "pull", self.pc_fleet)
        self.c.lock_store()
        self.c.spare_knows = mock.Mock(return_value={"machine": "spare", "why": ""})
        before = controlsync._stamp(self.pc)
        path = os.path.join(self.pc_store.link, "deep", "key")
        util.write_text(path, "new secret", 0o600)
        self.changed("send this too")
        with self.assertRaises(util.NamedError) as refused:
            cli.spread(self.pc_fleet)
        self.assertEqual(util.error_name(refused.exception), "push-closed")
        self.c.spare_knows.assert_not_called()
        self.assertEqual(controlsync._stamp(self.pc), before)
        self.assertEqual(self.c.revision(), before[1])
        self.assertIsNone(controlsync.pull_api(self.pc, "fleet.yaml"))
        with mock.patch.dict(os.environ, KIWI_NAMES="1"):     # the app's Sync now runs pull, then push
            rc, out, err = self.cli_in("", "control", "push", self.pc_fleet)
            self.assertEqual(rc, 1, out + err)
            self.assertTrue(util.told(err, err, "push-closed"), err)
            self.assertIn("send", str(util.said(err)))
        self.assertEqual(controlsync._stamp(self.pc), before)
        self.assertEqual(util.read_text(path), "new secret")
        self.assertIn("send this too", util.read_text(self.pc_fleet))
        self.assertTrue(self.c.login(PW))
        self.assertTrue(cli.spread(self.pc_fleet))
        self.c.spare_knows.assert_called_once()
        self.assertEqual(util.read_text(os.path.join(self.c.store.link, "deep", "key")), "new secret")
        self.assertIn("send this too", util.read_text(self.c.fleet_path))
        self.assertEqual(controlsync._stamp(self.pc), (controlsync.here_digest(self.pc, "fleet.yaml"), self.c.revision()))

    def test_a_replacement_key_with_no_person(self):
        secret, public = store.keygen(False)
        self.pc_store.replace("desktop", public)
        self.push()                                   # the old controller key still opens the challenge
        self.assertTrue(store.keyring_put(self.sid, secret))
        self.changed("with the new controller key")
        self.push()
        self.assertIn("with the new controller key", util.read_text(self.c.fleet_path))
        self.assertEqual(dict(self.c.controllers())["desktop"], public)

    def test_join_again_after_losing_a_keyring(self):
        self.assertTrue(store.keyring_clear(self.sid))
        public = self.pc_store.join()
        self.assertTrue(store.keyring_put(self.sid, self.held))
        self.pc_store.remove("laptop")
        self.pc_store.add("laptop", public)
        self.push()
        self.assertEqual(dict(self.c.controllers())["laptop"], public)
        self.assertTrue(self.c.challenge("laptop"))

    def test_a_fresh_invite_after_losing_a_keyring(self):
        self.pc_store.lock()
        self.assertTrue(store.keyring_clear(self.sid))
        here = os.path.join(self.tmp, "joined")
        with mock.patch.object(self.c, "ca_pem", return_value="the network's CA"):
            self.assertEqual(controlsync.join(here, self.c.new_invite(self.url), "desktop"), "desktop-2")
        self.assertEqual(dict(self.c.controllers())["desktop"], store.public_of(self.held))
        self.assertEqual(dict(self.c.controllers())["desktop-2"], store.public_of(store.keyring_get(self.sid)))
        with open(os.path.join(here, "fleet.yaml"), "a") as f:
            f.write("# after joining again\n")
        self.assertGreater(controlsync.push_api(here, "fleet.yaml"), 0)
        self.assertIn("after joining again", util.read_text(self.c.fleet_path))

    def test_a_restored_controller_pushes_with_the_recovery_key(self):
        self.assertTrue(store.keyring_clear(self.sid))
        self.pc_store.lock()
        self.pc_store.unlock(self.recovery)
        name, why = cli.keyring_way(self.pc_store, "desktop")
        self.assertEqual((name, why), ("desktop-2", None))
        before = dict(self.c.controllers())["desktop"]
        api = controlsync.Api(self.url)
        api.login("recovery", self.recovery, self.pc)
        controlsync._push_api(self.pc, "fleet.yaml", False, self.recovery, None, api=api)
        self.assertEqual(dict(self.c.controllers())["desktop"], before)
        self.assertEqual(dict(self.c.controllers())[name], store.public_of(store.keyring_get(self.sid)))
        self.assertTrue(store.decrypt_file(self.recovery, self.c.store.file))

    def test_push_before_and_after_a_hybrid_rekey(self):
        self.needs_pq()
        self.c.has_accounts = lambda: True
        self.c._roles_put({"anna": ["admins"]})
        self.c.set_person("desktop", "anna")
        self.cli_ok("control", "pull", self.pc_fleet)
        self.changed("before rekey")
        rc, out, err = self.move(store.keygen(True)[0])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("before rekey", util.read_text(self.c.fleet_path))
        self.assertTrue(store.is_pq(dict(self.c.controllers())["desktop"]))
        self.changed("after rekey")
        self.push()
        self.assertIn("after rekey", util.read_text(self.c.fleet_path))
        self.assertEqual(self.c.controller_persons()["desktop"], "anna")

    def test_removed_after_a_sync_whose_answer_was_lost(self):
        call = controlsync.Api.call

        def lost(api, method, path, body=None, timeout=None):
            out = call(api, method, path, body, timeout)
            if method == "PUT" and path == "/api/fleet":
                raise KiwiError("the control node did not answer")
            return out
        for again in (False, True):
            with self.subTest(joined_again=again):
                public = self.join("tablet")
                self.changed("a setting, tablet %s" % again)
                with mock.patch.object(controlsync.Api, "call", lost):
                    self.assertEqual(self.cli_in("", "control", "push", self.pc_fleet)[0], 1)
                self.c.reload_if_pushed()
                self.assertIn("tablet", dict(self.pc_store.ways()))
                self.c.remove("tablet")
                if again:
                    self.join("tablet", public)
                self.push()
                self.assertEqual(self.listed(), ["control", "desktop", "laptop", "recovery"] + ["tablet"] * again)

    def test_a_controller_removed_there_and_another_added_here(self):
        for keep in ((), ("--keep", "here"), ("--keep", "there")):
            with self.subTest(keep):
                self.join("old")
                self.cli_ok("control", "pull", self.pc_fleet)
                self.c.remove("old")
                self.pc_store.add("new", store.keygen(False)[1])
                self.push(*keep)
                self.assertEqual(self.listed(), ["control", "desktop", "laptop", "new", "recovery"])
                self.assertEqual(self.opens_with(PW), [PW])
                self.c.remove("new")
                self.cli_ok("control", "pull", self.pc_fleet)

    def test_one_removed_there_that_has_a_new_key_here_is_named(self):
        for way in ("lock", "open"):
            with self.subTest(way):
                self.join("tablet")
                self.cli_ok("control", "pull", self.pc_fleet)
                self.c.remove("tablet")
                self.cli_ok("secrets", "open", self.pc_fleet)
                self.pc_store.replace("tablet", store.keygen(False)[1])
                self.cli_ok("secrets", way, self.pc_fleet)
                rc, out, err = self.cli_in("", "control", "push", self.pc_fleet)
                self.assertEqual(rc, 0, out + err)
                self.assertIn("Removed on one side, and a controller again: tablet. Remove again who should not be", out + err)
                self.c.reload_if_pushed()
                self.assertEqual(self.listed(), ["control", "desktop", "laptop", "recovery", "tablet"])
                self.c.remove("tablet")
                rc, out, err = self.cli_in("", "control", "pull", self.pc_fleet)
                self.assertEqual((rc, "again" in out + err), (0, False), out + err)

    def test_a_new_password_there_and_a_controller_here(self):
        now = PW
        for keep in ((), ("--keep", "here"), ("--keep", "there")):
            with self.subTest(keep):
                new = "a password, %s" % ("".join(keep) or "none")
                self.c.change_password(now, new)
                self.pc_store.add("tablet", store.keygen(False)[1])
                self.push(*keep)
                self.assertEqual(self.opens_with(now, new), [new])
                self.assertEqual(self.listed(), ["control", "desktop", "laptop", "recovery", "tablet"])
                now = new
                self.c.remove("tablet")
                self.cli_ok("control", "pull", self.pc_fleet)

    def test_another_password_on_each_side(self):
        """The network password is changed on the control page only: the question names it, and a push of another is refused."""
        self.c.change_password(PW, "the network password")
        self.control(self.pc_fleet).set_password("the controller's password")
        rc, out, err = self.cli_in("", "control", "push", self.pc_fleet)
        self.assertEqual(rc, 1)
        self.assertIn("changed on both sides since the last sync: the network password. Which counts", out + err)
        self.push("--keep", "there")
        self.assertEqual(self.opens_with("the network password", "the controller's password"), ["the network password"])
        self.control(self.pc_fleet).set_password("the controller's password")
        self.join("tablet")
        rc, out, err = self.cli_in("", "control", "push", self.pc_fleet)
        self.assertEqual(rc, 1)
        self.assertIn("another key for the control node: nothing was taken", out + err)
        self.assertEqual(self.opens_with("the network password", "the controller's password"), ["the network password"])

    def test_a_second_network_password_is_not_made_here(self):
        """serve --set-password at a controller that joined: the control node would refuse everything from here on (backlog 699)."""
        before = {n: util.read_bytes(os.path.join(self.pc, n)) for n in controlsync.AS_IS}
        rc, out, err = self.cli_in("the controller's password\n", "serve", self.pc_fleet, "--set-password")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("The control node has a network password already. Change it on the control page", err)
        self.assertEqual({n: util.read_bytes(os.path.join(self.pc, n)) for n in controlsync.AS_IS}, before)
        self.assertFalse(os.path.exists(os.path.join(self.pc, "control", "salt.next")))
        self.changed("sent as before")
        self.push()
        self.assertIn("sent as before", util.read_text(self.c.fleet_path))

    def test_the_control_nodes_keys_taken_after_another_password_here(self):
        """The refused push names its way back, and that loses no other change of this controller, nor decides one."""
        tablet = store.keygen(False)[1]
        self.control(self.pc_fleet).set_password("the controller's password")
        self.pc_store.add("tablet", tablet)
        self.changed("made here")
        rc, out, err = self.cli_in("", "control", "push", self.pc_fleet)
        self.assertEqual(rc, 1)
        self.assertIn("nothing was taken", err)
        self.assertIn("kiwi-server control push fleet.yaml --take-keys", err)
        self.assertNotIn("made here", util.read_text(self.c.fleet_path))
        self.push("--take-keys")
        self.assertIn("made here", util.read_text(self.c.fleet_path))
        self.assertIn("made here", util.read_text(self.pc_fleet))
        self.assertEqual(dict(self.c.store.ways())["tablet"], tablet)
        self.assertEqual(self.listed(), ["control", "desktop", "laptop", "recovery", "tablet"])
        self.assertEqual(util.read_text(os.path.join(self.pc, "control", "salt")), util.read_text(self.c.salt_file))
        self.assertEqual(self.opens_with(PW, "the controller's password"), [PW])

    def test_taking_the_keys_answers_no_other_question(self):
        self.control(self.pc_fleet).set_password("the controller's password")
        for path, value in ((self.pc_store.link, "from here"), (self.c.store.link, "from there")):
            util.write_text(os.path.join(path, "both"), value, 0o600)
        self.c.store.sync()
        rc, _out, err = self.cli_in("", "control", "push", self.pc_fleet, "--take-keys")
        self.assertEqual(rc, 1)
        self.assertIn("changed on both sides since the last sync: secrets/both. Which counts", err)
        rc, _out, err = self.cli_in("", "control", "push", self.pc_fleet, "--keep", "here")
        self.assertIn("--take-keys --keep here", err)       # (that answer alone does not bring it there)
        self.push("--take-keys", "--keep", "here")
        self.assertEqual(util.read_text(os.path.join(self.c.store.link, "both")), "from here")
        self.assertEqual(self.opens_with(PW, "the controller's password"), [PW])

    def test_keys_of_another_kind_are_not_taken_one_by_one(self):
        """Classic here and hybrid there (or the other way round): it said nothing, and the push was refused for the same again and again."""
        self.control(self.pc_fleet).set_password("the controller's password")
        here = dict(self.pc_store.ways())["control"]
        with mock.patch.object(controlsync.storemod, "is_pq", lambda k: k == here):
            rc, _out, err = self.cli_in("", "control", "push", self.pc_fleet, "--take-keys")
        self.assertEqual(rc, 1)
        self.assertIn("kiwi-server control pull fleet.yaml --force", err)
        self.assertEqual(dict(self.pc_store.ways())["control"], here)

    def test_the_keys_only_with_a_key_on_the_list(self):
        """Who was taken out gets no list from there."""
        self.control(self.pc_fleet).set_password("the controller's password")
        self.c.remove("desktop")
        rc, _out, err = self.cli_in("", "control", "push", self.pc_fleet, "--take-keys")
        self.assertEqual(rc, 1)
        self.assertIn("does not know a controller", err)
        self.assertNotEqual(dict(self.pc_store.ways())["control"], dict(self.c.store.ways())["control"])

    def test_an_older_copy_put_back(self):
        """In a synced folder and at the control node, with a change here and without: merged, never taken whole."""
        folder, old = os.path.join(self.tmp, "shared"), os.path.join(self.tmp, "older")
        for own in (False, True):
            with self.subTest(folder=True, own_change=own):
                self.pc_store.add("old", store.keygen(False)[1])
                self.cli_ok("control", "push", self.pc_fleet, "--dir", folder)
                shutil.rmtree(old, ignore_errors=True)
                shutil.copytree(folder, old)
                rc, out, err = self.cli_in("", "secrets", "remove", self.pc_fleet, "old")
                self.assertEqual(rc, 0, out + err)
                self.assertIn("take away its access to that folder", out + err)
                self.cli_ok("control", "push", self.pc_fleet, "--dir", folder)
                shutil.rmtree(folder)
                shutil.copytree(old, folder)
                if own:
                    self.changed("a setting here")
                self.cli_ok("control", "pull", self.pc_fleet, "--dir", folder)
                self.assertNotIn("old", dict(self.pc_store.ways()))
                self.assertNotIn("# old (", util.read_text(os.path.join(folder, "secrets.recipients")))
        self.push()
        with self.subTest("the control node"):
            self.join("old")
            self.cli_ok("control", "pull", self.pc_fleet)
            kept = {n: util.read_bytes(os.path.join(self.tmp, n)) for n in ("secrets.age", "secrets.recipients", "fleet.yaml.age")}
            self.c.remove("old")
            self.cli_ok("control", "pull", self.pc_fleet)
            for n, data in kept.items():
                util.write_bytes(os.path.join(self.tmp, n), data, 0o600)
            self.c.reload_if_pushed()
            self.assertIn("old", dict(self.c.store.ways()))
            self.cli_ok("control", "pull", self.pc_fleet)
            self.c.reload_if_pushed()
            self.assertEqual(self.listed(), ["control", "desktop", "laptop", "recovery"])

    def test_the_command_line_keeps_the_two_keys_nobody_replaces(self):
        for name, words in (("control", "a new password replaces it"), ("recovery", "make a new one, which replaces it")):
            rc, out, err = self.cli_in("", "secrets", "remove", self.pc_fleet, name)
            self.assertEqual(rc, 1)
            self.assertIn(words, out + err)
        self.assertEqual(self.listed(), ["control", "desktop", "laptop", "recovery"])
        # without a control node the password's key is no way into anything: it may go
        with mock.patch.object(cli, "has_control_node", lambda path: False):
            self.cli_ok("secrets", "remove", self.pc_fleet, "control")
        self.assertTrue(cli.has_control_node(self.pc_fleet))

    def test_a_backup_and_a_rekey_with_a_removed_one(self):
        self.needs_pq()
        from kiwiserver import backup
        self.join("old")
        self.c.remove("old")
        gone = store.list_removed(util.read_text(self.c.store.recipients))
        self.assertIn(False, gone.values())
        self.cli_ok("control", "pull", self.pc_fleet)
        _said, files = backup.read_copy(backup.create_copy(config.Fleet.load(self.pc_fleet)))
        self.assertEqual(store.list_removed(files["secrets.recipients"].decode()), gone)
        rec = store.keygen(True)[0]
        rc, out, err = self.move(rec)
        self.assertEqual(rc, 0, out + err)
        now = store.list_removed(util.read_text(self.c.store.recipients))
        self.assertLessEqual(set(gone), set(now))
        self.assertIs(dict((k, b) for (k, _t), b in now.items())[store.key_sum(store.public_of(self.held))], False)      # (its key of before)
        self.assertEqual(self.listed(), ["control", "desktop", "recovery"])


# (the class above borrows the two machines, not the tests of the rekey)
for _name in [n for n in dir(TestMoveThroughTheNode) if n.startswith("test_")]:
    setattr(TestListOfKeys, _name, None)


class TestStoreMovePage(Cuts, Moves, WebBase):
    def api(self, method, path, token=None, body=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def test_the_page_shows_the_key_first_and_moves_with_the_password(self):
        self.needs_pq()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        st = self.c.store
        st.add("laptop", store.keygen()[1])
        old_recovery_public = dict(st.ways())["recovery"]
        body = self.ask("/controllers")[1]
        self.assertIn("<b>Controller keys</b><small>Classic</small>", body)
        self.assertIn('href="/controllers/move"', body)
        self.assertNotIn("recommended", body.lower())
        tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', body).group(1)
        body = self.ask("/controllers/move")[1]
        self.assertIn("<strong>desktop, laptop</strong>", body)          # they join again
        self.assertIn("Show recovery key", body)
        body = self.ask("/controllers/move-key", {"csrf": tok})[1]
        key = re.search(r"AGE-SECRET-KEY-PQ-1[0-9A-Z]+", body).group(0)
        self.assertFalse(st.pq())                                          # shown: nothing changed yet
        for form, why in (({"typed": "AAAAAAAA", "password": self.PW}, "not the last 8 characters"),
                          ({"typed": key[-8:], "password": "wrong wrong wrong"}, "the password is not right")):
            body = self.ask("/controllers/move", dict(form, csrf=tok))[1]
            self.assertIn(why, body)
            self.assertIn(key, body)                                        # the same key, still to be kept
            self.assertFalse(st.pq())
        body = self.ask("/controllers/move", {"csrf": tok, "typed": key[-8:].lower(), "password": self.PW})[1]
        self.assertIn("The keys are hybrid now", body)
        self.assertIn("<strong>desktop, laptop</strong>", body)
        self.assertNotIn(key, body)                                         # shown once, before
        after = self.ask("/controllers/move")[1]
        self.assertIn("The secret store's keys are hybrid", after)
        self.assertNotIn("Show recovery key", after)
        for page_body in (body, after):
            self.assertNotIn("kiwi-server ", page_body)
        self.assertTrue(st.pq())
        self.assertEqual(sorted(n for n, _k in st.ways()), ["control", "recovery"])
        self.assertNotEqual(dict(st.ways())["recovery"], old_recovery_public)
        self.assertEqual(store.decrypt_file(key, st.file), store.snapshot(st._tree()))
        self.assertEqual(util.read_text(os.path.join(st._tree(), store.COPY_KEY)).strip(), store.copy_key_from(key))
        self.assertIn("rekeyed the secret store to hybrid keys", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        self.assertIsNone(self.c.keys_pending_key())
        self.c.lock_store()                                                 # the same password opens it
        self.assertIsNotNone(self.c.login(self.PW))
        body = self.ask("/controllers")[1]
        self.assertIn("<b>Controller keys</b><small>Hybrid: classical and post-quantum combined</small>", body)
        self.assertIn("<b>Secret store before the rekey</b>", body)
        status, where = self.ask("/controllers/delete-old", {"csrf": tok})
        self.assertEqual((status, where.partition("?answer=")[0]), (303, "/controllers"))
        self.assertEqual(st.old_files(), [])
        self.assertNotIn("Pre-rekey store", self.ask("/controllers")[1])

    def encrypted(self):
        """The network's file as it lies on a control node: encrypted beside the store, not in the clear."""
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.f.path)), 0o600)
        os.remove(self.f.path)

    def test_a_new_recovery_key_on_the_page(self):
        """The research of 13 Dec 2026 (D2), the owner's yes: a new recovery key only in Kiwi Server; a network started
        with a phone had none. Shown, typed back with the network password, then in place; the old one opens the old
        backups only."""
        self.encrypted()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        st = self.c.store
        before = self.c.recovery_key()                      # (the one it has now: its secret is known here)
        self.assertTrue(self.c.recovery_set(self.PW, typed=before[-8:]))
        old = dict(st.ways())["recovery"]
        body = self.ask("/controllers?look=shared")[1]
        self.assertIn('href="/controllers/recovery"', body)
        got = json.loads(self.ask("/controllers?format=json")[1])                # Kiwi leaves the row out
        self.assertIsNone(got["acts"].get("/controllers/recovery", "missing"))
        tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', body).group(1)
        self.assertIn("Show recovery key", self.ask("/controllers/recovery")[1])
        body = self.ask("/controllers/recovery-key", {"csrf": tok})[1]
        key = re.search(r"AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+", body).group(0)
        self.assertEqual(dict(st.ways())["recovery"], old)                     # shown: nothing changed yet
        for form, why in (({"typed": "AAAAAAAA", "password": self.PW}, "not the last 8 characters"),
                          ({"typed": key[-8:], "password": "wrong wrong wrong"}, "the password is not right")):
            body = self.ask("/controllers/recovery", dict(form, csrf=tok))[1]
            self.assertIn(why, body)
            self.assertIn(key, body)                                            # the same key, still to be kept
            self.assertEqual(dict(st.ways())["recovery"], old)
        body = self.ask("/controllers/recovery", {"csrf": tok, "typed": key[-8:].lower(), "password": self.PW})[1]
        self.assertIn("opens with the new recovery key", body)
        self.assertNotIn(key, body)
        self.assertEqual(dict(st.ways())["recovery"], store.public_of(key))
        self.assertEqual(store.decrypt_file(key, st.file), store.snapshot(st._tree()))
        self.assertIn("a new recovery key", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        self.assertIsNone(self.c.recovery_pending())
        self.only_the_new_one_opens(key, before, self.c)

    def only_the_new_one_opens(self, key, old, c):
        """Every encrypted file on the control node's disk, what goes to its spare, and a network backup made now; then the
        control node starts again and the password is forgotten."""
        from kiwiserver import backup, spare
        folder, work = c.fleet_dir, os.path.join(self.tmp, "to-the-spare")
        spare.stage(folder, work)
        copy = os.path.join(self.tmp, "copy.tar")
        data = backup.create_copy(config.Fleet.load(c.fleet_path))
        util.write_bytes(copy, data, 0o600)
        with tarfile.open(copy) as tar:
            tar.extractall(os.path.join(self.tmp, "copy"), filter="data")
            manifest = json.loads(tar.extractfile(backup.MANIFEST).read())
        self.assertIsNone(backup.check_signature(manifest, key))
        found = [os.path.join(folder, n) for n in ("secrets.age", "fleet.yaml.age")] + [
            os.path.join(base, f) for d in (work, os.path.join(self.tmp, "copy")) for base, _d, fs in os.walk(d) for f in fs if f.endswith(".age")]
        self.assertGreaterEqual(len(found), 6)
        for path in found:
            store.decrypt_file(key, path)
            with self.assertRaises(KiwiError, msg=path):
                store.decrypt_file(old, path)
        c.lock_store()
        self.assertIsNone(c.reset_password(old, "a password after the reset"))
        self.assertTrue(c.reset_password(key, "a password after the reset"))

    def test_a_new_recovery_key_and_the_power_goes_before_the_settings_are_encrypted_for_it(self):
        self.encrypted()
        self.assertTrue(self.c.login(self.PW))
        key = self.c.recovery_key()
        with mock.patch.object(store.Store, "_swap_in", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.c.recovery_set(self.PW, typed=key[-8:])
        self.c.store.lock()
        self.c = self.control()
        self.assertTrue(self.c.login(self.PW))                                  # (the next login finishes it)
        self.c.lock_store()
        self.assertTrue(self.c.reset_password(key, "a password after the reset"))

    def test_the_power_cut_at_every_write_of_a_new_recovery_key(self):
        self.encrypted()
        self.assertTrue(self.c.login(self.PW))
        old = self.c.recovery_key()
        self.assertTrue(self.c.recovery_set(self.PW, typed=old[-8:]))
        took = set()
        for n in range(1, 30):
            new = self.c.recovery_key()
            with self.cut(n) as seen:
                self.c.recovery_set(self.PW, typed=new[-8:])
            self.dark(self.c.store)
            self.c = self.control()
            works = self.one_key_opens_all(old, new, "cut at write %d" % n)
            took.add(works == new)
            old = works
            if seen[0] < n:
                break
        self.assertGreater(n, 5)
        self.assertEqual((took, works), ({True, False}, new))

    def test_a_change_of_the_password_cut_off_leaves_one_that_works(self):
        """The power goes at each write: a password that opens the store logs in again and can be changed. (Between the store's
        two writes none opens it: the recovery key sets one.)"""
        self.encrypted()
        self.assertTrue(self.c.login(self.PW))
        key = self.c.recovery_key()
        self.c.recovery_set(self.PW, typed=key[-8:])
        now, replace, n, seen = self.PW, os.replace, 0, [1]
        while seen[0] >= n:
            n, seen, new = n + 1, [0], "another long password %d" % (n + 1)

            def moved(a, b):
                seen[0] += 1
                if seen[0] >= n:
                    raise KeyboardInterrupt
                return replace(a, b)
            with mock.patch("os.replace", moved), mock.patch.object(self.c, "arm_auto"), contextlib.suppress(KeyboardInterrupt):
                self.c.change_password(now, new)
            self.c.store.lock()
            self.c = self.control()
            works = next((p for p in (now, new) if self.c.login(p)), None)
            if works is None:
                works = new
                self.assertTrue(self.c.reset_password(key, new), n)
            self.assertTrue(self.c.login(works), n)                             # open now: the same password counts
            self.assertTrue(os.path.isfile(os.path.join(self.c.fleet_dir, "fleet.yaml")), n)     # ... and the network's settings with it
            now = works
            self.assertLess(n, 40)
        self.assertEqual(now, new)
        self.assertGreater(n, 5)

    def with_a_recovery_key(self):
        """The control node open, with a recovery key this test knows."""
        self.encrypted()
        self.assertTrue(self.c.login(self.PW))
        key = self.c.recovery_key()
        self.assertTrue(self.c.recovery_set(self.PW, typed=key[-8:]))
        return key

    @contextlib.contextmanager
    def another_command_ends(self):
        """Another kiwi-server process saves the store as every command does at its end, while this one puts its new files in place."""
        swap_in, others = store.Store._swap_in, []

        def slow(st, folder):
            if not others:
                others.append(subprocess.Popen([sys.executable, "-c", "import sys; from kiwiserver import store; store.Store(sys.argv[1]).sync()", st.dir],
                                               env=dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(store.__file__)))))
                with contextlib.suppress(subprocess.TimeoutExpired):        # (it waits for this change to end)
                    others[0].wait(3)
            return swap_in(st, folder)
        with mock.patch.object(store.Store, "_swap_in", slow):
            yield others
        self.assertEqual([p.wait(60) for p in others], [0])

    def test_another_command_that_ends_meanwhile_does_not_break_a_new_recovery_key(self):
        old, new = self.with_a_recovery_key(), self.c.recovery_key()
        with self.another_command_ends():
            self.assertTrue(self.c.recovery_set(self.PW, typed=new[-8:]))
        self.assertEqual(self.one_key_opens_all(old, new, "another command", reset=False), new)
        self.assertTrue(self.c.login(self.PW))
        self.assertEqual(util.read_text(os.path.join(self.c.store.link, store.COPY_KEY)).strip(), store.copy_key_from(new))

    def test_a_push_is_taken_when_its_notes_are_gone_already(self):
        self.with_a_recovery_key()
        self.c.store.add("laptop", store.keygen(self.c.store.pq())[1])
        self.c._for_the_keys_now()
        files = {n: util.read_bytes(os.path.join(self.tmp, n)) for n in controlsync.ON_NODE if os.path.isfile(os.path.join(self.tmp, n))}
        self.c.store.remove("laptop")
        self.c._for_the_keys_now()
        write, gone = util.write_bytes, []

        def written(path, *a, **kw):
            write(path, *a, **kw)
            for note in (self.c.store.changing, self.c._keys_note):
                if os.path.exists(note) and path.endswith(".age"):
                    os.remove(note)
                    gone.append(note)
        with mock.patch.object(util, "write_bytes", written), mock.patch.object(self.c, "reload_if_pushed") as reload:
            self.assertTrue(self.c.replace(controlsync.node_digest(self.tmp), files, "laptop"))
        self.assertEqual(len(gone), 2)
        reload.assert_called_once_with()
        self.assertIn("laptop", dict(self.c.store.ways()))

    def test_a_network_backup_after_a_cut_is_whole_for_the_new_key(self):
        """It finishes the change first: never the store for one recovery key and the settings for the other."""
        from kiwiserver import backup
        old, new = self.with_a_recovery_key(), self.c.recovery_key()
        with mock.patch.object(store.Store, "_swap_in", side_effect=KeyboardInterrupt), contextlib.suppress(KeyboardInterrupt):
            self.c.recovery_set(self.PW, typed=new[-8:])
        self.dark(self.c.store)
        # a controller's folder after the same cut: the settings as they are, the store closed
        text = store.decrypt_file(old, self.f.path + ".age")
        os.remove(self.f.path)
        util.write_bytes(self.f.path, text, 0o600)
        self.assertTrue(self.c.store.swap_begun())
        data = backup.create_copy(config.Fleet.load(self.f.path))
        self.assertFalse(self.c.store.swap_begun())
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            files = [m.name for m in tar.getmembers() if m.name.endswith(".age")]
            self.assertGreaterEqual(len(files), 2)
            for name in files:
                made = os.path.join(self.tmp, "from-the-backup")
                util.write_bytes(made, tar.extractfile(name).read(), 0o600)
                store.decrypt_file(new, made)
        os.remove(self.f.path)
        self.c = self.control()
        self.assertEqual(self.one_key_opens_all(old, new, "after the backup", reset=False), new)
        self.assertTrue(self.c.login(self.PW))
        self.assertTrue(backup.create_copy(config.Fleet.load(self.f.path)))

    def test_a_full_disk_keeps_the_old_recovery_key(self):
        old, new = self.with_a_recovery_key(), self.c.recovery_key()
        write = util.write_bytes

        def full(path, *a, **kw):
            if os.path.basename(os.path.dirname(path)) == store.SWAP:
                raise OSError(28, "No space left on device")
            return write(path, *a, **kw)
        with mock.patch.object(util, "write_bytes", full), self.assertRaisesRegex(KiwiError, "nothing changed"):
            self.c.recovery_set(self.PW, typed=new[-8:])
        self.assertEqual(self.c.recovery_pending(), new)                        # (still to be tried again)
        self.dark(self.c.store)
        self.c = self.control()
        self.assertEqual(self.one_key_opens_all(old, new, "a full disk", reset=False), old)

    def test_a_store_that_could_not_be_written_leaves_nothing_behind(self):
        """A disk that is really full fails in the middle of the file: its half would keep the old list of keys from being
        written back."""
        self.assertTrue(self.c.login(self.PW))
        st, before = self.c.store, util.read_bytes(self.c.store.file)
        for where in ("settle", "fdopen"):
            wrong = OSError(28, "No space left on device")
            with (mock.patch.object(store.util, "settle", side_effect=wrong) if where == "settle" else
                  mock.patch.object(store.os, "fdopen", side_effect=wrong)), self.assertRaisesRegex(OSError, "No space left"):
                st._encrypt(b"new")
            self.assertEqual([n for n in os.listdir(os.path.dirname(st.file)) if n.endswith(".tmp")], [], where)
            self.assertEqual(util.read_bytes(st.file), before)

    def test_a_full_disk_after_the_store_says_to_keep_both_recovery_keys(self):
        old, new = self.with_a_recovery_key(), self.c.recovery_key()
        settle = util.settle

        def full(tmp, path):
            if path == self.f.path + ".age":
                raise OSError(28, "No space left on device")
            return settle(tmp, path)
        with mock.patch.object(util, "settle", full), self.assertRaisesRegex(KiwiError, "keep both recovery keys"):
            self.c.recovery_set(self.PW, typed=new[-8:])
        self.assertIsNone(self.c.recovery_pending())
        self.dark(self.c.store)
        self.c = self.control()
        self.assertEqual(self.one_key_opens_all(old, new, "room again", reset=False), new)

    def test_the_key_page_is_kept_by_no_cache_and_the_key_not_kept_past_its_time(self):
        self.needs_pq()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', self.ask("/controllers")[1]).group(1)
        req = urllib.request.Request(self.url + "/controllers/move-key", data=urllib.parse.urlencode({"csrf": tok}).encode(),
                                     headers={"Cookie": self.cookie, "Origin": "null"})
        with urllib.request.urlopen(req) as r:
            self.assertEqual(r.headers.get("Cache-Control"), "no-store")
            key = re.search(r"AGE-SECRET-KEY-PQ-1[0-9A-Z]+", r.read().decode()).group(0)
        self.assertEqual(self.c.keys_pending_key(), key)
        real = self.c.clock
        self.c.clock = lambda: real() + self.c.MOVE_KEY_MINUTES * 60 + 5
        try:
            self.assertIsNone(self.c.keys_pending_key())
            self.assertIsNone(self.c._move_key)                    # dropped, not only refused
        finally:
            self.c.clock = real
        self.c.MOVE_KEY_MINUTES = 0.005                            # and by itself once its time is up
        timers, real_timer = [], threading.Timer

        def timer(*a, **kw):
            t = real_timer(*a, **kw)
            if a[1:2] == (self.c._drop_move_key,):            # (not another thread's timer)
                timers.append(t)
            return t
        with mock.patch.object(controlmod.threading, "Timer", timer):
            self.c.keys_move_key()
        self.assertEqual(len(timers), 1)
        timers[0].join(60)
        self.assertIsNone(self.c._move_key)

    def test_a_computer_moves_it_through_the_api_and_keeps_its_way(self):
        self.needs_pq()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        st = self.c.store
        st.add("laptop", store.keygen()[1])
        secret, public = store.keygen(True)
        rec = store.keygen(True)[0]
        body = {"password": self.PW, "key": public, "recovery": store.public_of(rec), "copy_key": store.copy_key_from(rec)}
        self.assertEqual(self.api("POST", "/api/store/move", body=body)[0], 401)
        with mock.patch.object(self.c, "controller", lambda t: "laptop" if t == "tok" else None):
            code, out = self.api("POST", "/api/store/move", "tok", dict(body, password="wrong wrong wrong"))
            self.assertEqual((code, out["error"]), (400, "the password is not right: nothing changed"))
            self.assertEqual(self.api("POST", "/api/store/move", "tok", dict(body, key=store.keygen()[1]))[0], 400)
            self.assertFalse(st.pq())
            self.assertEqual(self.api("POST", "/api/store/move", "tok", body), (200, {"dropped": ["desktop"]}))
        self.assertTrue(st.pq())
        self.assertEqual(dict(st.ways())["laptop"], public)
        self.assertEqual(sorted(n for n, _k in st.ways()), ["control", "laptop", "recovery"])
        data = store.snapshot(st._tree())
        for key in (secret, rec):
            self.assertEqual(store.decrypt_file(key, st.file), data)
        self.assertEqual(util.read_text(os.path.join(st._tree(), store.COPY_KEY)).strip(), store.copy_key_from(rec))


class TestRekeyFiles(StoreBase):
    """Files left by an interrupted move. Deciding what to restore needs no new hybrid key."""
    def setUp(self):
        super().setUp()
        self.st = store.Store(self.tmp)
        self.manifest = os.path.join(self.tmp, store.OLD_LIST)
        self.journal = os.path.join(self.tmp, store.JOURNAL)
        self.key = os.path.join(self.tmp, "controller.key")

    def test_a_journal_records_an_external_file_by_its_absolute_name(self):
        path = os.path.abspath(os.path.join(self.tmp, "..", "external.key"))
        self.assertEqual(self.st._rel(path), path)
        self.assertEqual(self.st._journal_files({"files": [{"path": path, "had": True}]}), [(path, True)])

    def test_bad_metadata_cannot_start_a_move_or_delete_a_key(self):
        push = os.path.join(self.tmp, store.PUSH_WAITS)
        for path in (push, self.journal, self.manifest):
            util.write_text(path, "{")
        self.assertIsNone(self.st.recover_move())
        self.assertEqual(self.st.delete_old(), [])
        self.assertIsNone(self.st.key_before())
        self.assertFalse(self.st.drop_before())
        self.assertTrue(os.path.isfile(push))
        util.write_text(self.manifest, "[]")
        self.assertEqual(self.st.old_files(), [])

    def test_the_pending_push_does_not_use_an_empty_identity_file(self):
        util.write_text(self.key, "# no keys")
        util.write_text(os.path.join(self.tmp, store.PUSH_WAITS), json.dumps({"keyfile": self.key}))
        self.assertIsNone(self.st.key_before())

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_recovery_keeps_the_open_tree_if_its_digest_is_lost(self):
        self.init()
        os.remove(self.st._digest_file())
        self.st._write_journal({"phase": "done"})
        with mock.patch.object(util, "warn") as warned:
            self.assertEqual(self.st.recover_move(), "finished")
        warned.assert_called_once()
        self.assertTrue(self.st.is_open())

    def test_only_listed_classic_files_under_the_fleet_are_deleted(self):
        other = os.path.join(self.tmp, "other.classic")
        for path in ("saved.classic", "current", "other.classic", "unlisted.classic"):
            util.write_text(os.path.join(self.tmp, path), "keep")
        names = ["saved.classic", "current", other, "secrets/../unlisted.classic", "missing.classic", None]
        util.write_text(self.manifest, json.dumps({"files": names}))
        self.assertEqual(self.st.old_files(), ["saved.classic"])
        self.assertEqual(self.st.delete_old(), ["saved.classic"])
        self.assertFalse(os.path.exists(self.manifest))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "saved.classic")))
        self.assertEqual(self.st.delete_old(), [])
        for name in ("current", "other.classic", "unlisted.classic"):
            self.assertEqual(util.read_text(os.path.join(self.tmp, name)), "keep")

    def test_journal_skips_empty_and_parent_relative_names(self):
        j = {"files": [{"path": p} for p in ("", "control/../settings", "settings")]}
        self.assertEqual(self.st._journal_files(j), [(os.path.join(self.tmp, "settings"), False)])

    def test_a_list_is_not_a_move_journal(self):
        util.write_text(self.journal, "[]")
        self.assertIsNone(self.st.recover_move())
        self.assertTrue(os.path.isfile(self.journal))

    def test_undo_is_recorded_before_the_first_file_is_restored(self):
        j = {"phase": "swapping", "files": [{"path": "settings", "had": True}]}
        self.st._write_journal(j)
        path = os.path.join(self.tmp, "settings")
        util.write_text(path + store.OLD, "before")
        with mock.patch.object(util, "write_bytes", side_effect=Crash), self.assertRaises(Crash):
            self.st._move_undo(j)
        saved = json.loads(util.read_text(self.journal))
        self.assertEqual(saved["phase"], "undoing")
        self.assertTrue(saved["renamed"])

    def test_undo_restores_replaced_files_and_removes_only_new_ones(self):
        j = {"phase": "swapping", "keyfile": self.key,
             "files": [{"path": "settings", "had": True}, {"path": "new"}, {"path": "untouched", "had": True}]}
        self.st._write_journal(j)
        util.write_text(self.manifest, "{}")
        for path, data in (("settings", "after"), ("settings.classic", "before"), ("new", "added"),
                           ("untouched", "latest"), ("untouched.classic", "old"), ("untouched.pq-new", "staged")):
            util.write_text(os.path.join(self.tmp, path), data)
        util.write_text(self.key, "after")
        util.write_text(self.key + store.KEPT, "before")
        self.st._move_undo(j)
        self.assertEqual(util.read_text(os.path.join(self.tmp, "settings")), "before")
        self.assertEqual(util.read_text(os.path.join(self.tmp, "untouched")), "latest")
        self.assertEqual(util.read_text(self.key), "before")
        for path in ("new", "settings.classic", "untouched.classic", "untouched.pq-new", self.key + store.KEPT,
                     self.journal, self.manifest):
            self.assertFalse(os.path.exists(os.path.join(self.tmp, path)), path)

    def test_an_unstarted_swap_does_not_undo_files_it_never_replaced(self):
        self.st._write_journal({"phase": "staging", "files": [{"path": "settings"}], "keyfile": self.key})
        path = os.path.join(self.tmp, "settings")
        util.write_text(path, "appeared since")
        util.write_text(self.key, "original")
        util.write_text(self.key + store.NEW, "partial")
        self.assertEqual(self.st.recover_move(), "undone")
        self.assertEqual(util.read_text(path), "appeared since")
        self.assertEqual(util.read_text(self.key), "original")
        self.assertFalse(os.path.exists(self.key + store.NEW))

    def test_recovery_finishes_the_remaining_renames_and_keeps_the_old_key_for_push(self):
        self.st._write_journal({"phase": "swapping", "keyfile": self.key, "keep_before": True,
                                "files": [{"path": "settings", "had": True}]})
        path = os.path.join(self.tmp, "settings")
        for name in (path, self.key):
            util.write_text(name, "before")
            util.write_text(name + store.NEW, "after")
        util.write_text(self.key + store.KEPT, "before")
        self.assertEqual(self.st.recover_move(), "finished")
        self.assertEqual(util.read_text(path), "after")
        self.assertEqual(util.read_text(self.key), "after")
        self.assertTrue(self.st.before_kept())
        self.assertEqual(util.read_text(self.key + store.KEPT), "before")
        self.assertTrue(self.st.drop_before())
        self.assertFalse(os.path.exists(self.key + store.KEPT))

    def test_a_missing_new_key_keeps_the_previous_key_even_after_push(self):
        j = {"phase": "done", "keyring": True, "store": "absent"}
        self.st._write_journal(j)
        with mock.patch.object(util, "warn") as warned:
            self.st._move_ended(j)
        warned.assert_called_once()
        util.write_text(os.path.join(self.tmp, store.PUSH_WAITS), json.dumps(j))
        self.assertFalse(self.st.drop_before())
        self.assertTrue(self.st.before_kept())

    def test_an_active_move_is_left_to_its_writer(self):
        self.st._write_journal({"phase": "staging"})
        folder = os.path.join(self.tmp, store.SWAP)
        os.mkdir(folder)
        store._MOVING.add(self.st.dir)
        self.addCleanup(store._MOVING.discard, self.st.dir)
        self.assertIsNone(self.st.recover_move())
        self.assertTrue(os.path.isdir(folder))
        self.assertTrue(os.path.isfile(self.journal))

    def test_an_unwritten_swap_list_leaves_no_staging_directory(self):
        with mock.patch.object(util, "write_text", side_effect=OSError("disk full")), self.assertRaisesRegex(KiwiError, "nothing changed"):
            self.st.swap({self.key: (b"new", 0o600)})
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.SWAP)))
        self.assertFalse(os.path.exists(self.key))

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_a_move_requires_an_existing_open_classic_store(self):
        with self.assertRaisesRegex(KiwiError, "no secret store"):
            self.st.move_pq({})
        recovery = self.init()
        self.st.lock()
        with self.assertRaisesRegex(KiwiError, "closed"):
            self.st.move_pq({})
        self.st.unlock(recovery)
        self.st._write_ways([("recovery", "age1pq1" + "q" * 1952)], self.st.store_id())
        with self.assertRaisesRegex(KiwiError, "hybrid already"):
            self.st.move_pq({})
        self.assertFalse(os.path.exists(self.journal))

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_the_pending_push_reads_the_classic_identity_from_its_file(self):
        secret = store.keygen()[0]
        util.write_text(self.key, secret + "\n", 0o600)
        util.write_text(os.path.join(self.tmp, store.PUSH_WAITS), json.dumps({"keyfile": self.key}))
        self.assertEqual(self.st.key_before(), secret)

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_recovery_keeps_unsaved_edits_and_an_undone_moves_tree(self):
        self.init()
        self.st._write_journal({"phase": "staging"})
        self.assertEqual(self.st.recover_move(), "undone")
        self.assertTrue(self.st.is_open())
        path = os.path.join(self.st.link, "new")
        util.write_text(path, "changed")
        self.st._write_journal({"phase": "done"})
        with mock.patch.object(util, "warn") as warned:
            self.assertEqual(self.st.recover_move(), "finished")
        warned.assert_called_once()
        self.assertEqual(util.read_text(path), "changed")

    @unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
    def test_an_old_age_stops_the_move_before_it_considers_replacements(self):
        if store.pq_possible():
            self.skipTest("hybrid keys are available here")
        self.init()
        before = util.read_bytes(self.st.file)
        with self.assertRaisesRegex(store.AgeTooOld, "hybrid keys need"):
            self.st.move_pq({"desktop": "invalid"})
        self.assertEqual(util.read_bytes(self.st.file), before)


if __name__ == "__main__":
    unittest.main()
