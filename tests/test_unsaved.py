"""Nothing on the control node is said as done that is not saved (24 Dec 2026): a device added while a controller's push waited
to be opened stood in the audit log, and was gone after the next login. The restart of the page with the store open, a
takeover, a sync and a change in that state, and a job's own changes."""
import base64
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_push_keys  # noqa: E402
import test_takeover  # noqa: E402
from test_kiwiserver import StoreBase, WebBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import cli, config, control as controlmod, leaving, merge, store as storemod, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

# a command of kiwi-server's that adds a device, as `enroll` does: its config into the open store, and a mark that it ran
ENROLL = """import os, sys
a = sys.argv[1:]
if a[:1] == ["enroll"]:
    open(%(ran)r, "a").write("enroll\\n")
    d = os.path.join(os.path.dirname(a[1]), "secrets", "devices")
    os.makedirs(d, exist_ok=True)
    if "--remove" in a:     # (its own save fails after it: what cli.main ends with then)
        os.remove(os.path.join(d, a[2] + ".conf"))
        sys.exit(0 if os.environ.get("KIWI_PARENT_SAVES") else 1)
    open(os.path.join(d, a[2] + ".conf"), "w").write("[Interface]\\n")
"""


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class PlaceOfTheLink(WebBase):
    """A write at the moment of closing made a plain secrets/ where the store's link had been, and no key opened the store
    any more, the recovery key included (found in Kiwi's trial, 29 Dec 2026: 2 of 7 runs)."""

    def setUp(self):
        super().setUp()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.link = os.path.join(self.c.fleet_dir, "secrets")

    def left(self):
        return sorted(n for n in os.listdir(self.c.fleet_dir) if n.startswith("secrets.left-"))

    def kept(self):
        return sorted(n for n in os.listdir(os.path.join(self.c.fleet_dir, "control")) if n.startswith("secrets.age.unsaved-"))

    def stray(self, **files):
        """What such a write left, in the place of the closed store."""
        self.c.lock_store()
        self.assertFalse(os.path.lexists(self.link))
        os.makedirs(os.path.join(self.link, "ca"))
        for name, data in files.items():
            util.write_bytes(os.path.join(self.link, name), data, 0o600)

    def test_a_store_that_closes_between_the_look_and_the_write(self):
        """The guard finds the store open, and it closes before the folder is made: at whichever step of the way."""
        makes = {"a file": lambda: util.write_text(os.path.join(self.link, "luks", "new", "x.key"), "k", 0o600),
                 "a lock": lambda: util.dir_lock(os.path.join(self.link, "luks", "new")).__enter__(),
                 "a key": lambda: util.ssh_key(os.path.join(self.link, "luks", "new", "id"), "x"),
                 "a folder": lambda: util.make_folder(os.path.join(self.link, "luks", "new"))}
        real = os.mkdir
        for what, make in makes.items():
            for at in (0, 1):
                with self.subTest(what, at=at):
                    self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
                    shutil.rmtree(os.path.join(self.link, "luks"), ignore_errors=True)
                    calls = []

                    def mkdir(path, *a, **kw):
                        if self.link in str(path):
                            calls.append(path)
                            if len(calls) == at + 1:
                                with mock.patch.object(os, "mkdir", real):
                                    self.c.lock_store()
                        return real(path, *a, **kw)
                    with mock.patch.object(os, "mkdir", mkdir), self.assertRaisesRegex(KiwiError, "closed"):
                        make()
                    self.assertTrue(calls and self.c.locked())
                    self.assertFalse(os.path.lexists(self.link))
                # closed right after the first look, before any folder is asked for
                with self.subTest(what, at="look"):
                    self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
                    shutil.rmtree(os.path.join(self.link, "luks"), ignore_errors=True)
                    look, looked = util.guard_store_dir, []

                    def guard(d):
                        look(d)
                        if not looked:
                            looked.append(d)
                            self.c.lock_store()
                    with mock.patch.object(util, "guard_store_dir", guard), self.assertRaisesRegex(KiwiError, "closed"):
                        make()
                    self.assertTrue(looked and self.c.locked())
                    self.assertFalse(os.path.lexists(self.link))
        # the seed's own look at the store comes earlier still
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        fleet = config.Fleet.load(self.c.fleet_path)
        self.c.lock_store()
        with mock.patch.object(storemod.Store, "is_open", return_value=True), self.assertRaisesRegex(KiwiError, "closed"):
            fleet.seed()
        self.assertFalse(os.path.lexists(self.link))

    def test_a_plain_folder_there_keeps_no_key_out(self):
        secret, public = storemod.keygen(self.c.store.pq())
        self.c.store.add("lime", public)
        before = storemod.snapshot(self.link)
        for n, how in enumerate(("password", "another key"), 1):
            with self.subTest(how):
                self.stray(seed=b"%d" % n * 32)
                self.assertTrue(self.c.login(self.PW, "10.0.0.9")) if how == "password" else self.c._open(secret)
                self.assertTrue(os.path.islink(self.link))
                self.assertEqual(storemod.snapshot(self.link), before)      # nothing of it came into the store
                self.assertEqual(self.left(), [])                           # nor stays in the clear
                self.assertEqual(len(self.kept()), n)
                what = next(e["what"] for e in self.c.audit_tail(9) if "files stood where" in e["what"])
                path = what.rsplit(" ", 1)[1]
                into = os.path.join(self.tmp, "kept-%d" % n)
                storemod.extract(storemod.decrypt_file(secret, path), into)
                self.assertEqual(util.read_bytes(os.path.join(into, "seed")), b"%d" % n * 32)

    def test_what_is_not_in_the_copy_stays(self):
        """Half-written files are in no snapshot, somebody may still write, a disk may be full: then the folder stays, named."""
        def full(*_a, **_kw):
            raise OSError(28, "No space left on device")
        mkdtemp = tempfile.mkdtemp
        no_room = mock.patch.object(storemod.tempfile, "mkdtemp", lambda *a, **kw: (full if kw.get("dir") == self.c.fleet_dir else mkdtemp)(*a, **kw))
        no_room.start()                     # (a new folder has no place on a full disk either)
        self.addCleanup(no_room.stop)
        for what, name, patch in (("half", "key.123-123456789.tmp", contextlib.nullcontext()),
                                  ("written", "seed", mock.patch.object(storemod, "_unused", return_value=False)),
                                  ("full", "seed", mock.patch.object(storemod.Store, "keep", full))):
            with self.subTest(what):
                self.stray(**{name: b"mine"})
                had = self.left()
                with patch:
                    self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
                now, = [n for n in self.left() if n not in had]
                self.assertEqual(util.read_bytes(os.path.join(self.c.fleet_dir, now, name)), b"mine")
                self.assertIn("kept, not encrypted, in ", " ".join(e["what"] for e in self.c.audit_tail(9)))

    def test_a_store_that_cannot_be_read_is_said_and_no_error_page(self):
        self.stray(seed=b"mine")
        with mock.patch.object(storemod, "decrypt_file", side_effect=OSError(5, "Input/output error")), \
                self.assertRaisesRegex(KiwiError, "could not be read: .*Input/output error"):
            self.c._stray_aside(self.c._password_key(self.PW))
        self.assertEqual(util.read_bytes(os.path.join(self.link, "seed")), b"mine")

    def test_a_cut_on_the_way_is_made_good_at_the_next_opening(self):
        """Moved, and the power went before it was encrypted: until the next opening only."""
        self.stray(seed=b"mine" * 8)
        with mock.patch.object(storemod, "_encrypt_aside", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.c._open(self.c._password_key(self.PW))
        self.assertEqual((len(self.left()), self.kept()), (1, []))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual((self.left(), len(self.kept())), ([], 1))
        self.assertIn("kept encrypted in ", " ".join(e["what"] for e in self.c.audit_tail(9)))
        # a sync takes a plain folder beside the store for no open store, and writes nothing into it
        self.stray(seed=b"mine" * 8)
        with self.assertRaisesRegex(KiwiError, "closed"):
            merge.local_tree(self.c.fleet_dir, "fleet.yaml", [])
        with self.assertRaisesRegex(KiwiError, "closed"):
            merge.put_tree(self.c.fleet_dir, "fleet.yaml", [], {"secrets/seed": b"theirs"})
        self.assertEqual(util.read_bytes(os.path.join(self.link, "seed")), b"mine" * 8)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        # links are in no copy: it stays, and is named once
        self.stray()
        os.symlink("/etc", os.path.join(self.link, "ca", "elsewhere"))
        for _ in range(2):
            self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
            self.c.lock_store()
        self.assertEqual((len(self.left()), len(self.kept())), (1, 2))
        self.assertTrue(os.path.islink(os.path.join(self.c.fleet_dir, self.left()[0], "ca", "elsewhere")))
        self.assertEqual(sum("kept, not encrypted, in" in e["what"] for e in self.c.audit_tail(20)), 1)

    def test_only_for_a_key_that_opens_the_store(self):
        self.stray(seed=b"mine" * 8)
        self.assertFalse(self.c.login("not the password", "10.0.0.9"))
        with self.assertRaises(KiwiError):
            self.c._open(storemod.keygen(self.c.store.pq())[0])
        self.assertTrue(os.path.isdir(self.link) and not os.path.islink(self.link))
        self.assertEqual((self.left(), self.kept()), ([], []))

    def test_a_folder_through_a_link_and_back(self):
        """As os.makedirs: `..` behind a link is where the link leads, not where the words do."""
        at = os.path.join(self.tmp, "data", "net")
        os.makedirs(at)
        os.symlink(at, os.path.join(self.tmp, "net"))
        util.write_text(os.path.join(self.tmp, "net", "..", "shared", "ca.pem"), "x")
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "data", "shared", "ca.pem")))
        os.makedirs(os.path.join(self.tmp, "a"))
        util.make_folder(os.path.join(self.tmp, "a", "b", ".", "c") + "/")
        self.assertEqual([os.stat(os.path.join(self.tmp, "a", *p)).st_mode & 0o077 for p in (("b", "c"),)], [0])

    def test_nothing_else_is_touched(self):
        os.makedirs(os.path.join(self.c.fleet_dir, "secrets.left-notes"))
        self.stray()                                    # (folders without a file: they just go)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual((self.left(), self.kept()), (["secrets.left-notes"], []))
        self.c.lock_store()
        util.write_text(self.link, "a file of somebody's\n")
        with self.assertRaisesRegex(KiwiError, "not the secret store's link"):
            self.c._open(self.c._password_key(self.PW))
        self.assertEqual(util.read_text(self.link), "a file of somebody's\n")
        os.remove(self.link)
        self.stray(seed=b"n" * 32)                      # an audit log that cannot be written keeps nobody out either
        with mock.patch.object(self.c, "audit", side_effect=OSError(28, "No space left on device")):
            self.c._open(self.c._password_key(self.PW))
        self.assertTrue(os.path.islink(self.link) and os.path.islink(self.c.fleet_path) or not os.path.isfile(self.c.fleet_path + ".age"))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class Restarted(WebBase):
    """The control node's page started anew, its store open in memory, on a disk that is not encrypted."""
    call, push, said = (getattr(test_push_keys.PushKeysTest, n) for n in ("call", "push", "said"))

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.secret, mine = storemod.keygen(self.c.store.pq())
        self.c.store.add("lime", mine)
        self.c.look = lambda *a, **kw: None
        self.c.lock_store()                     # (the fleet file rests encrypted, as on a node)
        util.write_bytes(self.c.fleet_path + ".age", storemod.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.c.fleet_path)), 0o600)
        os.remove(self.c.fleet_path)
        self.ran = os.path.join(self.tmp, "enrolled")
        self.clear = self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False, create=True))
        self.enterContext(mock.patch.object(controlmod.Control, "_disk_encrypted", lambda self: False))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))

    def restart(self, key=True):
        """`key`: the machine keeps it in memory; False: its memory can land on a disk that is not encrypted."""
        from kiwiserver import web
        if not key and hasattr(self.c, "_ram_key") and os.path.exists(self.c._ram_key()):
            os.remove(self.c._ram_key())
        self.clear.return_value = not key
        self.c = controlmod.Control(self.c.fleet_path, run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", ENROLL % {"ran": self.ran}])
        self.c.look = lambda *a, **kw: None
        self.assertFalse(self.c.locked())
        _server, port = serve_app(self, web.make_app(self.c), port=0, log_level="error")
        self.url = "http://127.0.0.1:%d" % port

    def pushed_over_ssh(self, name="pushed.conf"):
        """What `control push` over SSH leaves: another secrets.age on the disk, taken in by nobody yet."""
        st = self.c.store
        tree = tempfile.mkdtemp(dir=self.tmp)
        storemod.extract(storemod.snapshot(os.path.join(st.runtime(), "secrets")), tree)
        util.write_text(os.path.join(tree, name), "pushed")
        util.write_bytes(st.file, storemod.encrypt_bytes(st.recipients, storemod.snapshot(tree)), 0o600)

    def has(self, name):
        return os.path.isfile(os.path.join(self.c.fleet_dir, "secrets", name))

    def test_a_sync_is_opened_at_once_and_what_is_added_after_it_stays(self):
        self.restart()
        status, got = self.push(lambda t: t, store=lambda tree: util.write_text(os.path.join(tree, "note.txt"), "from lime"))
        self.assertEqual(status, 200, got)
        status, got = self.call("POST", "/api/devices", {"name": "probe-eight"})
        self.assertEqual(status, 200, got)
        self.c.reload_if_pushed()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c.reload_if_pushed()
        self.assertTrue(self.has("note.txt"))
        self.assertTrue(self.has("devices/probe-eight.conf"))
        self.c.lock_store()                         # and it is on the disk, not in memory alone
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("devices/probe-eight.conf"))

    def test_the_key_stays_after_a_sync_and_the_next_restart(self):
        """The lab, 25 Dec 2026: each opening makes the folder in memory anew, and the key was gone with the first sync."""
        for n in ("one.txt", "two.txt", "three.txt"):
            self.restart()
            status, got = self.push(lambda t: t, store=lambda tree, n=n: util.write_text(os.path.join(tree, n), "from lime"))
            self.assertEqual(status, 200, got)
            self.assertTrue(self.has(n), n)
            self.assertTrue(os.path.isfile(self.c._ram_key()))

    def test_no_other_key_that_opened_it_is_kept(self):
        """A credential reset opens a closed store with the asking controller's own key."""
        self.c.lock_store()
        self.c._identity = None
        self.c._open(self.secret)
        self.assertFalse(os.path.exists(self.c._ram_key()))
        self.assertIsNone(self.c._key())

    def test_a_sync_that_cannot_be_opened_is_refused(self):
        self.restart(key=False)
        before = self.c.export()[0]
        status, got = self.push(lambda t: t, store=lambda tree: util.write_text(os.path.join(tree, "note.txt"), "from lime"))
        self.assertEqual(status, 400, got)
        self.assertIn("log in", got["error"])
        self.assertEqual(self.c.export()[0], before)
        self.assertFalse([w for w in self.said() if "network data" in w and "push" in w])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual(self.push(lambda t: t, store=lambda tree: util.write_text(os.path.join(tree, "note.txt"), "x"))[0], 200)

    def test_a_device_added_while_a_push_waits_is_refused_before_a_master_hears_of_it(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        status, got = self.call("POST", "/api/devices", {"name": "probe-eight"})
        self.assertNotEqual(status, 200)
        self.assertIn("log in", got["error"])
        self.assertFalse(os.path.exists(self.ran))
        self.assertFalse([w for w in self.said() if "probe-eight" in w])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("pushed.conf"))
        self.assertEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)
        self.c.lock_store()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("devices/probe-eight.conf") and self.has("pushed.conf"))

    def test_a_joining_controller_is_told_and_its_code_counts_on(self):
        """No login: it hears the refusal, and nothing of the server's own errors (test_the_join_api_says_why…)."""
        self.restart(key=False)
        code = self.c.new_invite("https://control.example", "admin").split("#join=")[1]
        joins = dict(self.c._joins)
        self.pushed_over_ssh()
        key = storemod.keygen(self.c.store.pq())[1]
        body = {"code": code, "name": "fig", "key": key}
        status, got = self.call("POST", "/api/join", body)
        self.assertEqual((status, got), (409, {"error": self.c.LOGIN_FIRST}))
        self.assertEqual(self.c._joins, joins)
        self.assertNotIn("fig", dict(self.c.controllers()))
        self.assertFalse([w for w in self.said() if "joined" in w])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual(self.call("POST", "/api/join", body)[0], 200)

    def test_a_setting_saved_while_a_push_waits_is_refused(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        before = util.read_text(self.c.fleet_path)
        with self.assertRaisesRegex(util.KiwiError, "log in"):
            self.c.save_settings(None, {"timezone": "Europe/Paris"})
        self.assertEqual(util.read_text(self.c.fleet_path), before)
        self.assertFalse([w for w in self.said() if "settings" in w])

    def test_a_disk_is_not_erased_while_a_push_waits(self):
        """Use for data (#1003) erases on the machine first and writes the settings after it: it said "Nothing was changed" of an erased disk."""
        from test_datadisk_surfaces import MARK, SSD, canned
        self.restart(key=False)
        self.pushed_over_ssh()
        self.c.kiwi = [sys.executable, "-c", "open(%r, 'a').write('erased')" % self.ran]
        with mock.patch.object(self.c, "disks", lambda name: canned([])), self.assertRaisesRegex(util.Unsaved, "log in.*Nothing was changed"):
            self.c.use_disk("a", SSD, "erase", typed=SSD, mark=MARK)
        self.assertFalse(os.path.exists(self.ran))
        self.assertFalse([w for w in self.said() if "disk erased" in w])

    def test_a_job_that_waits_for_the_key_says_so(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        jid = self.c.start("apply", ["a"], user="admin", wait=True)
        self.assertEqual(self.c.job(jid)["state"], "failed")
        self.assertIn("log in", self.c.log(jid)[0])

    def test_a_job_that_times_out_on_a_process_lock(self):
        self.restart()
        self.pushed_over_ssh()
        why = "After 60 seconds another process still holds the lock"
        with mock.patch.object(self.c, "_reload", side_effect=util.LockBusy(why)):
            jid = self.c.start("apply", ["a"], user="admin", wait=True)
        job = self.c.job(jid)
        self.assertEqual(job["state"], "failed")
        self.assertIn(why, job["error"])
        self.assertTrue(job["ended"] and job["rc"])
        self.assertFalse(self.c._queue or self.c._going)

    def test_the_job_stops_before_its_turn(self):
        c = self.c
        meta = dict(id="test", action="apply", hosts=["a"], state="waiting", ended=None, user="admin")
        c._enqueue(meta)
        with mock.patch.object(c, "_pushed", side_effect=util.LockBusy("another process holds the lock")):
            c._run(meta, [])
        self.assertEqual(c.job("test")["state"], "failed")
        self.assertIn("another process", c.job("test")["error"])
        self.assertTrue(meta["ended"] and meta["rc"])
        self.assertFalse(c._queue or c._going)

    def test_a_job_that_times_out_saving(self):
        why = "After 60 seconds another process still holds the lock"
        with mock.patch.object(self.c, "_save", side_effect=util.LockBusy(why)):
            job = self.c.job(self.c.start("apply", ["a"], user="admin", wait=True))
        self.assertEqual((job["state"], job["error"]), ("failed", why))
        self.assertTrue(job["ended"] and job["rc"])
        self.assertFalse(self.c._queue or self.c._going)

    def test_the_node_holds_both_locks_before_rekeying(self):
        import fcntl
        c = self.c

        def check():
            for path in (os.path.join(c.dir, ".kiwi-lock"), os.path.join(c.fleet_dir, ".push.lock")):
                with open(path, "a") as f, self.assertRaises(BlockingIOError):
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise util.KiwiError("checked")
        with mock.patch.object(c, "_password_key", return_value=self.secret), mock.patch.object(c, "_control_key", return_value=storemod.public_of(self.secret)), \
                mock.patch.object(storemod, "password_identity", return_value=self.secret), mock.patch.object(c, "save_fleet", check), \
                self.assertRaisesRegex(util.KiwiError, "checked"):
            c._keys_move(self.PW, "admin", "here", None, self.secret, None, {})

    def test_no_answer_about_a_rekey_until_the_list_can_be_read(self):
        c, request = self.c, "aa" * 16
        public = storemod.public_of(self.secret)
        with mock.patch.object(util, "dir_lock", side_effect=util.LockBusy("wait")), self.assertRaises(util.LockBusy):
            c.keys_move_state(request, public)
        self.assertNotIn(request, c._given_up())
        with mock.patch.object(storemod, "is_pq", return_value=True):
            self.assertEqual(c.keys_move_state(request, public)["state"], "done")

    def test_the_page_beside_a_push_over_ssh_that_stalled(self):
        """The push holds .push.lock and does not go on: each request is answered, with what is so."""
        import fcntl
        self.restart()
        self.c.PUSH_WAIT = self.c.EXPORT_WAIT = self.c.PUSHED_WAIT = 0.3
        with open(os.path.join(self.c.fleet_dir, ".push.lock"), "a") as push:
            fcntl.flock(push, fcntl.LOCK_EX)
            self.assertEqual(self.call("GET", "/api/fleet"),
                             (503, {"error": "the network data is being written just now: ask again in a moment"}))
            files = {n: base64.b64encode(util.read_bytes(os.path.join(self.c.fleet_dir, n))).decode()
                     for n in ("secrets.age", "secrets.recipients", "fleet.yaml.age")}
            self.assertEqual(self.call("PUT", "/api/fleet", {"base": self.c.revision(), "files": files}), (503, {
                "error": "not saved on the control node's disk: a controller's sync is not finished. Try again in a moment"}))
            status, got = self.call("POST", "/api/devices", {"name": "probe-eight"})
            self.assertNotEqual(status, 200)
            self.assertIn("a controller's sync is not finished", got["error"])
            self.assertFalse([w for w in self.said() if "added the device" in w])
            self.assertIn("a controller's sync is not finished", self.call("GET", "/api/status")[1]["unsaved"]["text"])
        self.c.save_again()
        self.assertIsNone(self.c.unsaved())
        self.assertEqual(self.call("GET", "/api/fleet")[0], 200)
        self.pushed_over_ssh()                  # (its files are in, and it still holds the lock)
        with open(os.path.join(self.c.fleet_dir, ".push.lock"), "a") as push:
            fcntl.flock(push, fcntl.LOCK_EX)
            jid = self.c.start("apply", ["a"], user="admin", wait=True)     # never on the older data
            self.assertEqual(self.c.job(jid)["state"], "failed")
            self.assertIn("a controller's sync is not finished: try again in a moment", self.c.log(jid)[0])
            self.assertEqual(self.c.job(self.c.start("unlock", ["a"], user="admin", wait=True))["state"], "ok")
        self.assertEqual(self.c.job(self.c.start("apply", ["a"], user="admin", wait=True))["state"], "ok")
        self.assertTrue(self.has("pushed.conf"))

    def test_lock_beside_a_push_over_ssh_that_stalled(self):
        self.locks_beside_a_push(True)

    def test_lock_beside_a_stalled_push_with_nothing_to_keep(self):
        self.locks_beside_a_push(False)

    def locks_beside_a_push(self, changed):
        """The store closes, nothing is written over the network data, and what was never saved is kept beside it, encrypted."""
        import fcntl
        self.restart()
        folder, control = self.c.fleet_dir, os.path.join(self.c.fleet_dir, "control")
        had = set(os.listdir(control))
        if changed:
            util.write_text(os.path.join(folder, "secrets", "never-saved.conf"), "never saved")
            path = os.path.realpath(self.c.fleet_path)
            util.write_text(path, util.read_text(path) + "# never saved\n")
        before = [util.read_bytes(os.path.join(folder, n)) for n in ("secrets.age", "fleet.yaml.age")]
        with open(os.path.join(folder, ".push.lock"), "a") as push, mock.patch.object(storemod.Store, "CLOSE_WAIT", 0.3):
            fcntl.flock(push, fcntl.LOCK_EX)
            began = time.monotonic()
            self.c.lock_store()
            self.assertLess(time.monotonic() - began, 30)
            self.assertTrue(self.c.locked())
        self.assertFalse(os.path.lexists(os.path.join(folder, "secrets")))
        self.assertEqual([util.read_bytes(os.path.join(folder, n)) for n in ("secrets.age", "fleet.yaml.age")], before)
        kept = sorted(n for n in set(os.listdir(control)) - had if ".unsaved-" in n)
        self.assertEqual([n.split(".age")[0] for n in kept], ["fleet.yaml", "secrets"] if changed else [])
        for n in kept:
            self.assertIn(b"never saved", storemod.decrypt_file(self.secret, os.path.join(control, n)))
            self.assertNotIn(b"never saved", util.read_bytes(os.path.join(control, n)))

    def test_what_a_job_changed_and_could_not_be_saved_is_said(self):
        self.restart()
        real = self.c._wait

        def wait(proc, meta, log):
            rc = real(proc, meta, log)
            util.write_text(os.path.join(self.c.fleet_dir, "secrets", "made-by-the-job"), "x")
            self.pushed_over_ssh()
            return rc
        with mock.patch.object(self.c, "_wait", wait):
            jid = self.c.start("apply", ["a"], user="admin", wait=True)
        job = self.c.job(jid)
        self.assertEqual(job["state"], "failed", job)
        self.assertIn("not saved", job["error"])

    def test_the_key_lies_in_memory_only_while_the_store_is_open(self):
        path = self.c._ram_key()
        self.assertTrue(path.startswith(self.run_dir + os.sep))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        key = util.read_text(path).strip()
        _name, copy = self.c.network_copy()
        places = {"what is synced": b"".join(self.c.export()[1].values()), "the network backup": copy,
                  "the commands' environment": json.dumps(self.c._env()).encode()}
        for d, dirs, files in os.walk(self.c.fleet_dir):
            dirs[:] = [n for n in dirs if os.path.join(d, n) != self.run_dir]       # (memory: here it lies below the network's folder)
            places.update({os.path.join(d, n): util.read_bytes(os.path.join(d, n)) for n in files})
        # (the key itself is never in what a failure prints)
        self.assertEqual([n for n, data in places.items() if key.encode() in data or base64.b64encode(key.encode())[:40] in data], [])
        self.c.lock_store()
        self.assertFalse(os.path.exists(path))

    def test_no_key_in_memory_that_can_land_on_a_plain_disk(self):
        self.clear.return_value = True
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertFalse(os.path.exists(self.c._ram_key()))

    def test_a_password_for_emergencies_brings_the_key_and_no_session(self):
        self.c.set_password_emergency(True)
        self.restart(key=False)
        self.pushed_over_ssh()
        with mock.patch.multiple(self.c, admin_accounts=lambda: ["anna"], accounts_answer=lambda: True, _admin_now=lambda: True,
                                 accounts_been=lambda: {"anna"}):
            self.assertIsNone(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("pushed.conf"))
        self.assertEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)

    # ---- the two reviews of 25 Dec 2026 --------------------------------------------------------------------------------
    def test_unlock_disk_waits_for_nobodys_login(self):
        """Right after a power cut a push may wait and the key be gone: a job that changes nothing here runs on what is open."""
        self.restart(key=False)
        self.pushed_over_ssh()
        states = {}
        for action in ("unlock", "wake", "apply"):
            jid = self.c.start(action, ["a"], user="admin", wait=True)
            states[action] = self.c.job(jid)["state"]
        self.assertEqual(states, {"unlock": "ok", "wake": "ok", "apply": "failed"})
        self.assertFalse(self.has("pushed.conf"))

    def test_unlock_disk_waits_for_no_job_either(self):
        self.restart()
        self.pushed_over_ssh()
        self.c.PUSHED_WAIT = 30
        with self.c.lock.anyway():                  # an update that waits for that very machine holds the network's data
            begun = time.monotonic()
            jid = self.c.start("unlock", ["a"], user="admin", wait=True)
        self.assertEqual(self.c.job(jid)["state"], "ok")
        self.assertLess(time.monotonic() - begun, 20)

    def test_a_push_with_another_password_closes_before_an_enrolment_goes_on(self):
        self.restart()
        used = []
        with mock.patch.object(self.c, "_invites_path", lambda: used.append(1)):
            for change in (lambda: self.c.client_join("a-code-of-a-desktop-1234"), lambda: self.c.client_enrol("fig", "p", "s"),
                           lambda: self.c._remove_place("fig-join")):
                self.assertTrue(self.c.store.is_open() or self.c.login(self.PW, "10.0.0.9"))
                with mock.patch.object(self.c, "reload_if_pushed", lambda **k: self.c._close() or "locked"):
                    try:
                        said = change()
                    except util.Unsaved as e:
                        said = str(e)
                self.assertIn("log in", str(said) if said != "it could not be enrolled now" else "log in")
        self.assertEqual(used, [])                  # (the code is not spent)
        self.assertFalse(os.path.exists(self.ran))  # (and no master was asked)

    def test_a_one_time_place_stays_on_the_master_while_changes_are_refused(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        with self.assertRaisesRegex(util.Unsaved, "log in"):
            self.c._remove_place("fig-join")
        self.assertFalse(os.path.exists(self.ran))

    def full_disk(self):
        return mock.patch.object(self.c.store, "sync", side_effect=OSError(28, "No space left on device"))

    def test_what_the_disk_did_not_take_is_saved_again_and_home_says_so_until_then(self):
        self.restart()
        with self.full_disk():
            status, got = self.call("POST", "/api/devices", {"name": "probe-eight"})
            self.assertNotEqual(status, 200)
            self.assertIn("No space left on device", got["error"])
            self.assertFalse([w for w in self.said() if "added the device" in w])
            self.c.save_again()                     # (still full)
            self.assertIn("No space left", self.call("GET", "/api/status")[1]["unsaved"]["text"])
            self.ask("/login", {"password": self.PW})
            with mock.patch.dict(os.environ, {"KIWI_UI": "shared"}):
                self.assertIn("Changes not saved", self.ask("/")[1])
        self.c.save_again()                         # each round of the loop
        self.assertIsNone(self.call("GET", "/api/status")[1]["unsaved"])
        self.assertIn("the changes that were not saved are saved now", self.said())
        self.c.lock_store()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("devices/probe-eight.conf"))

    def test_an_unchanged_older_opening_can_be_locked_by_hand(self):
        st = self.c.store
        os.remove(st._file_digest_path())
        os.remove(os.path.join(st.runtime(), storemod.RECIPIENTS))
        self.c.lock_store()
        self.assertTrue(self.c.locked())

    def test_a_password_change_needs_no_copy_of_unchanged_files(self):
        st = self.c.store
        _, public = storemod.keygen(st.pq())
        util.write_bytes(st.file, storemod.encrypt_to(public, storemod.snapshot(st.link)), 0o600)
        # Even a stale recipients file cannot turn an unmatched identity into a damaged archive.
        with self.assertRaises(storemod.WrongKey):
            st.unlock(self.c._identity)
        util.write_text(st.recipients, st._ways_text([("control", public)], st.store_id()))
        with mock.patch.object(st, "keep", side_effect=OSError("full")):
            self.assertEqual(self.c.reload_if_pushed(), "locked")
        self.assertTrue(self.c.locked())

    def test_a_failed_age_command_leaves_the_store_open(self):
        st = self.c.store
        self.pushed_over_ssh()
        real = storemod._decrypt
        for file in ("fleet", "secrets"):
            def fail(key, path):
                if ("kiwi-blob-" in path) == (file == "secrets"):
                    return mock.Mock(returncode=125, stderr=b"container not running")
                return real(key, path)
            with self.subTest(file=file), mock.patch.object(storemod, "_decrypt", fail), self.assertRaises(util.KiwiError):
                self.c.reload_if_pushed()
            self.assertTrue(st.is_open() and os.path.exists(self.c.fleet_path))

    def test_spare_cleanup_preserves_a_replaced_store_during_a_push(self):
        from kiwiserver import takeover
        st = self.c.store
        data = storemod.snapshot(st.link)
        util.write_bytes(st.file, util.read_bytes(st.file)[:-1], 0o600)
        with mock.patch.object(storemod.Store, "closing", return_value=contextlib.nullcontext(False)):
            takeover.tidy(st.dir)
        saved, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)), data)

    def test_an_older_opening_with_local_edits_and_a_store_only_push(self):
        st = self.c.store
        os.remove(st._file_digest_path())
        pushed = storemod.encrypt_bytes(st.recipients, storemod.with_files(storemod.snapshot(st.link), {"other": b"remote"}))
        util.write_bytes(st.file, pushed, 0o600)
        util.write_text(os.path.join(st.link, "mine"), "mine")
        self.restart()
        self.assertEqual(util.read_bytes(st.file), pushed)
        self.assertTrue(self.has("other"))
        kept, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        self.assertIn(b"mine", storemod.decrypt_file(self.secret, os.path.join(self.c.dir, kept)))

    def test_open_when_the_control_node_updated(self):
        st = self.c.store
        os.remove(st._file_digest_path())
        os.remove(os.path.join(st.runtime(), storemod.RECIPIENTS))
        util.write_text(os.path.join(st.link, "mine"), "mine")
        self.restart()
        self.assertFalse(self.c._pushed())
        self.c.lock_store()
        self.assertTrue(self.c.login(self.PW))
        self.assertTrue(self.has("mine"))
        self.assertFalse(self.c._pushed())

    def test_idle_at_the_update_without_a_key(self):
        st = self.c.store
        before = util.read_bytes(st.file)
        os.remove(st._file_digest_path())
        os.remove(os.path.join(st.runtime(), storemod.RECIPIENTS))
        self.assertFalse(self.c._changed_here())
        self.restart(key=False)
        self.assertIsNone(self.c._key())
        self.assertEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)
        self.assertIn(b"devices/probe-eight.conf", storemod.decrypt_file(self.secret, st.file))
        self.assertEqual(self.c.job(self.c.start("apply", ["a"], user="admin", wait=True))["state"], "ok")
        folder, = [n for n in os.listdir(st.dir) if n.startswith("before-save-")]
        self.assertEqual(util.read_bytes(os.path.join(st.dir, folder, storemod.FILE)), before)
        self.assertEqual(util.read_bytes(os.path.join(st.dir, folder, storemod.RECIPIENTS)), util.read_bytes(st.recipients))

    def test_the_previous_opening_had_only_the_file_sum(self):
        st = self.c.store
        listed = os.path.join(st.runtime(), storemod.RECIPIENTS)
        os.remove(listed)
        self.assertEqual(st.written(), util.sha256_file(st.file))
        self.restart()
        self.assertEqual(util.read_bytes(listed), util.read_bytes(st.recipients))
        self.pushed_over_ssh()
        util.write_text(os.path.join(st.link, "mine"), "mine")
        self.assertEqual(self.c.reload_if_pushed(), "reloaded")
        saved, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        self.assertIn(b"mine", storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)))

    def test_a_push_already_here_at_the_update(self):
        st, identity = self.c.store, self.c._identity
        os.remove(os.path.join(st.runtime(), storemod.RECIPIENTS))
        self.pushed_over_ssh()
        util.write_text(os.path.join(st.link, "mine"), "mine")
        new, public = storemod.keygen()
        util.write_text(st.recipients, st._ways_text(st.ways() + [("new", public)], st.store_id()))
        self.restart()
        saved, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        path = os.path.join(self.c.dir, saved)
        self.assertIn(b"mine", storemod.decrypt_file(identity, path))
        with self.assertRaises(util.KiwiError):
            storemod.decrypt_file(new, path)
        self.assertTrue(self.has("pushed.conf"))

    def test_close_after_a_push_keeps_the_open_settings(self):
        from kiwiserver import auditwords
        self.pushed_over_ssh()
        util.write_text(self.c.fleet_path, "changed")
        util.write_text(os.path.join(self.c.store.link, "mine"), "mine")
        self.c.lock_store()
        self.assertTrue(self.c.locked())
        for name, data in (("fleet.yaml", b"changed"), ("secrets", b"mine")):
            saved, = [f for f in os.listdir(self.c.dir) if f.startswith(name + ".age.unsaved-")]
            self.assertIn(data, storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)))
            sentence, = [line for line in self.said() if saved in line]
            row = auditwords.said({"what": sentence})
            self.assertNotIn(saved, row["title"] + row["line"])
            self.assertIn(saved, row["info"])

    def test_reload_holds_the_open_store_until_the_new_one_opens(self):
        self.pushed_over_ssh()
        util.write_text(self.c.fleet_path, "changed")
        st = self.c.store

        def fail(*args, **kw):
            import fcntl
            with open(os.path.join(st.runtime(), ".kiwi-lock"), "a") as fh, self.assertRaises(BlockingIOError):
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise util.KiwiError("cannot read")
        with mock.patch.object(self.c, "_open", fail), self.assertRaisesRegex(util.KiwiError, "cannot read"):
            self.c.reload_if_pushed()
        self.assertEqual(util.read_text(self.c.fleet_path), "changed")
        self.assertTrue(st.is_open())

    def test_a_push_that_cannot_be_unpacked_closes_and_keeps_both_files(self):
        st = self.c.store
        _, good = self.c.export()
        util.write_bytes(st.file, storemod.encrypt_bytes(st.recipients, b"broken tar"), 0o600)
        util.write_text(self.c.fleet_path, "changed")
        util.write_text(os.path.join(st.link, "mine"), "mine")
        before = storemod.snapshot(st.link)
        with self.assertRaisesRegex(util.KiwiError, "Cannot read the files"):
            self.c.reload_if_pushed()
        self.assertTrue(self.c.locked())
        self.assertFalse(os.path.lexists(self.c.fleet_path) or os.path.lexists(st.link))
        for name, data in (("fleet.yaml", b"changed"), ("secrets", before)):
            saved, = [f for f in os.listdir(self.c.dir) if f.startswith(name + ".age.unsaved-")]
            self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)), data)
        self.assertTrue(any("closed" in line and "Cannot read the files" in line for line in self.said()))
        self.assertFalse(any(n.startswith(".opening-") for n in os.listdir(self.run_dir)))
        self.assertTrue(self.c.replace(self.c.export()[0], good, "lime"))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))

    def test_a_broken_push_keeps_even_an_unchanged_store(self):
        st = self.c.store
        before = storemod.snapshot(st.link)
        with tarfile.open(fileobj=io.BytesIO(before)) as tar:
            cut = tar.getmembers()[1].offset
        util.write_bytes(st.file, storemod.encrypt_bytes(st.recipients, before[:cut]), 0o600)
        with mock.patch.object(st, "keep", side_effect=OSError("full")), self.assertRaisesRegex(OSError, "full"):
            self.c.reload_if_pushed()
        self.assertEqual(storemod.snapshot(st.link), before)
        with self.assertRaisesRegex(util.KiwiError, "Cannot read the files"):
            self.c.reload_if_pushed()
        self.assertTrue(self.c.locked())
        saved, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)), before)

    def test_a_cut_store_is_kept_before_closing_even_by_hand(self):
        st = self.c.store
        before = storemod.snapshot(st.link)
        util.write_bytes(st.file, util.read_bytes(st.file)[:-1], 0o600)
        with mock.patch.object(st, "keep", side_effect=OSError("full")):
            for close in (self.c.reload_if_pushed, self.c.lock_store, st.lock):
                with self.subTest(close=close), self.assertRaisesRegex(OSError, "full"):
                    close()
                self.assertTrue(st.is_open())
                self.assertEqual(storemod.snapshot(st.link), before)
            with mock.patch.object(st, "closing", return_value=contextlib.nullcontext(False)), self.assertRaisesRegex(OSError, "full"):
                self.c.lock_store()
            self.assertTrue(st.is_open())
        self.c.lock_store()
        self.assertTrue(self.c.locked())
        saved, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)), before)

    def test_damage_is_no_change_of_password(self):
        st = self.c.store
        before = storemod.snapshot(st.link)
        other = storemod.encrypt_to(storemod.keygen()[1], before)
        for data in (util.read_bytes(st.file)[:-8], other[:60]):
            with self.subTest(size=len(data)):
                util.write_bytes(st.file, data, 0o600)
                if data == other[:60]:         # even with another list, the header has to open
                    util.write_text(st.recipients, st._ways_text([("control", storemod.keygen()[1])], st.store_id()))
                with self.assertRaises(storemod.BrokenArchive):
                    st.unlock(self.c._identity)
                with mock.patch.object(st, "keep", side_effect=OSError("full")), self.assertRaisesRegex(OSError, "full"):
                    self.c.reload_if_pushed()
                self.assertTrue(st.is_open())
        with self.assertRaises(storemod.BrokenArchive):
            self.c.reload_if_pushed()
        self.assertTrue(self.c.locked())
        saved, = [f for f in os.listdir(self.c.dir) if f.startswith("secrets.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)), before)

    def test_the_push_opens_only_the_secret_store(self):
        c, st = self.c, self.c.store
        self.pushed_over_ssh()
        pushed = util.read_bytes(st.file)
        fleet = util.read_bytes(c.fleet_path + ".age")
        util.write_bytes(c.fleet_path + ".age", storemod.encrypt_to(storemod.public_of(self.secret), b"other"), 0o600)
        util.write_text(c.fleet_path, "changed")
        util.write_text(os.path.join(st.link, "mine"), "mine")
        mine = storemod.snapshot(st.link)
        self.assertEqual(c.reload_if_pushed(), "locked")
        self.assertTrue(c.locked())
        self.assertFalse(os.path.lexists(c.fleet_path) or os.path.lexists(st.link))
        self.assertEqual(util.read_bytes(st.file), pushed)
        for name, data in (("fleet.yaml", b"changed"), ("secrets", mine)):
            saved, = [f for f in os.listdir(c.dir) if f.startswith(name + ".age.unsaved-")]
            self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(c.dir, saved)), data)
        self.assertEqual(self.ask("/login")[0], 200)
        util.write_bytes(c.fleet_path + ".age", fleet, 0o600)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.assertTrue(self.has("pushed.conf"))

    def test_a_damaged_archive_does_not_count_as_a_password_attempt(self):
        self.c.lock_store()
        with mock.patch.object(self.c, "_open", side_effect=storemod.BrokenArchive("damaged")):
            for _ in range(5):
                self.assertIsNone(self.c.login(self.PW, "192.168.1.7"))
        self.assertIn("damaged", self.c.login_why)
        self.assertTrue(self.c.login(self.PW, "192.168.1.7"))

    def test_a_failure_of_age_is_no_wrong_password(self):
        self.c.lock_store()
        with mock.patch.object(self.c, "_open", side_effect=util.NamedError("age-failed", "The age program could not open the file.")):
            for _ in range(6):
                self.assertIsNone(self.c.login(self.PW, "192.168.1.7"))
        self.assertIn("age program", self.c.login_why)
        self.assertTrue(self.c.login(self.PW, "192.168.1.7"))

    def test_a_busy_store_is_no_wrong_password(self):
        """Six logins while another process held the store locked the person out for ten minutes."""
        c = self.c
        c._close()
        with mock.patch.object(c, "_open", side_effect=util.NamedError("store-in-use", "in use")):
            for _ in range(6):
                self.assertIsNone(c.login(self.PW, "192.168.1.7"))
        self.assertIn("busy", c._login_why.get())
        self.assertFalse(c.failures.get("192.168.1.7"))
        self.assertTrue(c.login(self.PW, "192.168.1.7"))

    def test_a_pushed_settings_file_that_does_not_open_leaves_no_half_open_network(self):
        """The new store was open, fleet.yaml led to a file in RAM that was gone: every job found no network, and the next look
        called the file removed."""
        from kiwiserver import auditwords
        c, st = self.c, self.c.store
        self.pushed_over_ssh()
        fleet = util.read_bytes(c.fleet_path + ".age")
        util.write_bytes(c.fleet_path + ".age", fleet[:-9], 0o600)          # cut on its way
        util.write_text(c.fleet_path, "changed")
        with self.assertRaises(storemod.BrokenArchive):
            c.reload_if_pushed()
        self.assertTrue(c.locked())
        self.assertFalse(os.path.lexists(c.fleet_path) or os.path.lexists(st.link))
        saved, = [f for f in os.listdir(c.dir) if f.startswith("fleet.yaml.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(c.dir, saved)), b"changed")
        sentence, = [line for line in self.said() if line.startswith("closed: the network data that came in")]
        self.assertEqual(auditwords.said({"what": sentence})["title"], "Store closed")
        self.assertFalse(any("was removed here" in line for line in self.said()))
        util.write_bytes(c.fleet_path + ".age", fleet, 0o600)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.assertTrue(self.has("pushed.conf"))

    def test_push_of_another_list_and_a_new_file(self):
        st = self.c.store
        old = storemod.snapshot(st.link)
        util.write_text(os.path.join(st.link, "mine"), "mine")
        changed = storemod.snapshot(st.link)
        path = self.c._fleet_file("federation.yaml")
        util.write_bytes(path, b"new", 0o600)
        os.remove(self.c.fleet_path)
        new, public = storemod.keygen()
        util.write_text(st.recipients, st._ways_text([("control", public)], st.store_id()))
        util.write_bytes(st.file, storemod.encrypt_to(public, old), 0o600)
        with mock.patch.object(self.c, "_open", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.c.reload_if_pushed()
        self.assertTrue(st.changed())
        self.assertEqual(self.c.reload_if_pushed(), "locked")
        for name, data in (("secrets", changed), ("federation.yaml", b"new")):
            saved = [os.path.join(self.c.dir, f) for f in os.listdir(self.c.dir) if f.startswith(name + ".age.unsaved-")]
            self.assertTrue(saved)
            self.assertEqual(storemod.decrypt_file(self.secret, saved[0]), data)
            with self.assertRaises(util.KiwiError):
                storemod.decrypt_file(new, saved[0])
        self.assertTrue(any("fleet.yaml" in line and "removed" in line for line in self.said()))

    def test_a_push_that_replaces_what_was_never_saved_is_said(self):
        """Overview had said that saving is tried again: the push wins, and that is said too, on every surface."""
        from kiwiserver import auditwords
        gone = "a controller's network data replaced changes here. See Activity for the files kept on the control node"
        self.restart()
        path = self.c.store.file
        mine = util.read_bytes(path)
        self.pushed_over_ssh()                  # (made before the change here, and in only after it)
        theirs = util.read_bytes(path)
        util.write_bytes(path, mine, 0o600)
        with self.full_disk():
            self.assertNotEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)
        unsaved = storemod.snapshot(self.c.store.link)
        settings = util.read_bytes(self.c.fleet_path) + b"# changed here\n"
        util.write_bytes(self.c.fleet_path, settings, 0o600)
        util.write_bytes(path, theirs, 0o600)
        with mock.patch.object(storemod, "encrypt_bytes", side_effect=OSError("full")), self.assertRaises(OSError):
            self.c.reload_if_pushed()
        self.assertEqual(storemod.snapshot(self.c.store.link), unsaved)
        self.assertEqual(util.read_bytes(path), theirs)
        self.assertEqual(self.c.reload_if_pushed(), "reloaded")
        saved, = [name for name in os.listdir(self.c.dir) if name.startswith("fleet.yaml.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, saved)), settings)
        kept, = [name for name in os.listdir(self.c.dir) if name.startswith("secrets.age.unsaved-")]
        self.assertEqual(storemod.decrypt_file(self.secret, os.path.join(self.c.dir, kept)), unsaved)
        self.assertTrue(any(kept in line for line in self.said()))
        self.assertTrue(self.has("pushed.conf"))
        self.assertFalse(self.has("devices/probe-eight.conf"))
        self.assertIn(gone, self.said())
        self.assertEqual(auditwords.said({"what": gone})["title"], "Changes not saved")
        self.assertEqual(self.call("GET", "/api/status")[1]["unsaved"],         # (Kiwi Server and phones read it there)
                         {"title": "Changes not saved", "text": "A controller's network data replaced them. See Activity for the files kept on the control node."})
        self.ask("/login", {"password": self.PW})
        with mock.patch.dict(os.environ, {"KIWI_UI": "shared"}):
            self.assertIn("network data replaced them", self.ask("/")[1])
        now = self.c.clock()
        with mock.patch.object(self.c, "clock", lambda: now + self.c.REPLACED_SAID + 60):
            self.assertIsNone(self.c.unsaved())

    def test_a_push_beside_a_failed_save_of_nothing_loses_nothing(self):
        self.restart()
        self.c._unsaved = "a controller's sync is not finished"         # (a save that waited for it, with nothing to save)
        self.pushed_over_ssh()
        self.assertEqual(self.c.reload_if_pushed(), "reloaded")
        self.assertFalse([w for w in self.said() if "are gone" in w])
        self.assertIsNone(self.c.unsaved())

    def test_the_loop_saves_again(self):
        self.restart()
        self.c._unsaved = "No space left on device"
        stop, did = threading.Event(), []
        with mock.patch.object(self.c, "save_again", lambda: did.append(1) or stop.set()), \
                mock.patch.object(self.c.charge, "holds", lambda: "for this test"), mock.patch.object(self.c, "refresh_status", lambda: None), \
                mock.patch.object(self.c, "tell", lambda: None), mock.patch.object(self.c, "netboot_sweep", lambda: None):
            self.c.loop(stop)
        self.assertEqual(did, [1])

    def test_home_says_that_a_push_waits_for_a_login(self):
        self.restart(key=False)
        self.assertIsNone(self.c.unsaved())
        self.pushed_over_ssh()
        self.assertEqual(self.c.unsaved()["title"], "Network data waits")
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertIsNone(self.c.unsaved())

    def test_the_same_invite_and_key_after_a_save_that_failed_is_the_same_controller(self):
        self.restart()
        code = self.c.new_invite("https://control.example", "admin").split("#join=")[1]
        (_s, key), (_t, other) = storemod.keygen(self.c.store.pq()), storemod.keygen(self.c.store.pq())
        with self.full_disk():
            self.assertNotEqual(self.call("POST", "/api/join", {"code": code, "name": "fig", "key": key})[0], 200)
        self.assertEqual(self.call("POST", "/api/join", {"code": code, "name": "fig", "key": other})[0], 403)
        status, got = self.call("POST", "/api/join", {"code": code, "name": "fig", "key": key})
        self.assertEqual((status, got.get("name")), (200, "fig"))
        self.assertEqual([n for n, _k in self.c.controllers() if n.startswith("fig")], ["fig"])
        # used now: the same key once more gets its answer again (one that did not reach it: backlog 547), and nothing else
        self.assertEqual(self.call("POST", "/api/join", {"code": code, "name": "fig", "key": key})[1], {"name": "fig"})
        self.assertEqual(self.call("POST", "/api/join", {"code": code, "name": "fig", "key": other})[0], 403)
        self.assertEqual([n for n, _k in self.c.controllers() if n.startswith("fig")], ["fig"])

    def test_a_login_that_comes_in_while_the_store_closes_brings_no_key_back(self):
        """Lock, between the check of the password and the place of its key."""
        with mock.patch.object(self.c, "_key", lambda: self.c.lock_store() or None):
            self.assertIsNone(self.c.login(self.PW, "10.0.0.9"))
        self.assertIn("closed meanwhile", self.c.login_why)
        self.assertTrue(self.c.locked() and self.c._held_closed)
        self.assertIsNone(self.c._ident)
        self.assertFalse(os.path.exists(self.c._ram_key()))

    def test_a_push_in_the_moment_of_a_save_is_not_written_over(self):
        self.restart()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path) + "# changed here\n")
        there, real = self.c.fleet_path + ".age", storemod.encrypt_bytes
        theirs = real(self.c.store.recipients, b"# from another controller\n")

        def encrypt(*a, **k):
            blob = real(*a, **k)
            util.write_bytes(there, theirs, 0o600)      # (while age ran)
            return blob
        with mock.patch.object(storemod, "encrypt_bytes", encrypt), self.assertRaisesRegex(util.Unsaved, "came in between"):
            self.c.save_fleet()
        self.assertEqual(util.read_bytes(there), theirs)
        self.assertTrue(self.c._pushed())
        self.assertFalse([n for n in os.listdir(self.c.fleet_dir) if n.startswith("fleet.yaml.age.")])

    def test_a_push_right_after_a_save_is_not_taken_for_its_own(self):
        self.restart()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path) + "# changed here\n")
        there, real = self.c.fleet_path + ".age", util.settle
        theirs = storemod.encrypt_bytes(self.c.store.recipients, b"# from another controller\n")

        def settle(tmp, to):
            real(tmp, to)
            if to == there:
                with open(there, "wb") as fh:
                    fh.write(theirs)
        with mock.patch.object(util, "settle", settle):
            self.c.save_fleet()
        self.assertTrue(self.c._pushed())

    def test_what_a_command_did_stands_and_the_page_judges_its_save(self):
        """`enroll --remove` whose own save failed: the device is off, and the page keeps its books: no "failed", no second try."""
        self.restart()
        self.assertEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)
        kept = []
        with mock.patch.object(self.c, "_own_put", lambda name, **k: kept.append((name, k))):
            self.c.remove_device("probe-eight")
        self.assertEqual(kept, [("probe-eight", {"key": None, "until": 0})])
        self.assertIn("removed the device probe-eight", self.said())
        self.assertEqual(self.c._env().get("KIWI_PARENT_SAVES"), "1")       # (a job's command as well)
        self.assertNotIn("KIWI_PARENT_SAVES", os.environ)

    MARK = ".again/desktop/office-pc"

    def net(self):
        return config.Fleet.load(self.c.fleet_path)

    def taken_out(self):
        """The page's command took a desktop out: what it did to the pins by then."""
        path = os.path.realpath(self.c.fleet_path)
        without = util.read_text(path)
        util.write_text(path, without + "clients:\n  office-pc: {}\n", 0o600)
        self.c._save()
        with mock.patch.dict(os.environ, KIWI_PARENT_SAVES="1"):
            leaving.take_out(self.net(), "desktop/office-pc", {"kept": {}}, without)
        self.assertNotIn(self.MARK, self.net().pins())
        self.assertTrue(leaving.waits(self.c.fleet_dir))

    def test_a_removed_desktops_keys_go_once_the_page_saved_the_file(self):
        """Backlog 722: the command saves the store, the page the fleet file after it. Cut off in between, the desktop was still in the
        network and its keys were gone."""
        self.restart()
        self.taken_out()
        # a failure there does not stop the save, and the loop tries again
        with mock.patch.object(config.Fleet, "name_is_free", side_effect=OSError("full")):
            self.c._save()
        self.assertTrue(leaving.waits(self.c.fleet_dir))
        self.c.save_again()
        self.assertIn(self.MARK, self.net().pins())
        self.assertFalse(leaving.waits(self.c.fleet_dir))
        self.c.lock_store()                     # (on the disk, both)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertIn(self.MARK, self.net().pins())
        self.assertNotIn("clients", self.net().raw)

    def test_the_power_goes_before_the_page_saved_the_file(self):
        self.restart()
        self.taken_out()
        shutil.rmtree(self.c.store.runtime())       # (what was in memory)
        for name in ("secrets", "fleet.yaml"):
            os.remove(os.path.join(self.c.fleet_dir, name))
        self.c = controlmod.Control(self.c.fleet_path, run_dir=os.path.join(self.tmp, "ram"), kiwi_cmd=self.c.kiwi)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        with self.c.lock:                       # (whatever is changed next)
            pass
        self.assertIn("office-pc", self.net().raw["clients"])
        self.assertNotIn(self.MARK, self.net().pins())
        self.assertFalse(leaving.waits(self.c.fleet_dir))       # (the removal did not happen: Remove… again)


class Command(StoreBase):
    """What a command answers when the store could not be saved after it."""
    def ends(self, does, **env):
        class Out(io.StringIO):
            def fileno(self):
                return 1
        with mock.patch.dict(os.environ, env), mock.patch.object(cli, "save_store", lambda args, busy=None: False), \
                mock.patch.object(cli, "cmd_list", does), mock.patch.object(os, "dup2", lambda *a: None), \
                contextlib.redirect_stdout(Out()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(["list", self.f.path])

    def test_not_saved_is_not_done(self):
        def pipe(_args):
            raise BrokenPipeError()

        def fails(_args):
            raise util.KiwiError("no")
        self.assertEqual(self.ends(lambda a: None), 1)
        self.assertEqual(self.ends(pipe), 1)                    # (its reader went away: `| head`)
        self.assertEqual(self.ends(fails), 1)
        self.assertEqual(self.ends(lambda a: None, KIWI_PARENT_SAVES="1"), 0)      # (the page saves and judges)
        self.assertEqual(self.ends(fails, KIWI_PARENT_SAVES="1"), 1)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TakenOver(test_takeover.Two):
    def after(self, encrypted):
        self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False, create=True))
        self.enterContext(mock.patch.object(controlmod.Control, "_disk_encrypted", lambda self: encrypted))
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        c._adopt_open()
        self.assertFalse(c.locked())
        return c

    def test_the_new_control_node_opens_what_a_controller_syncs(self):
        c = self.after(False)
        self.assertEqual(storemod.public_of(c._key() or ""), c._control_key())
        self.assertFalse(os.path.exists(c.disk_key_file))

    def test_its_own_encrypted_disk_opens_it_after_a_restart(self):
        c = self.after(True)
        self.assertEqual(util.read_text(c.disk_key_file).strip(), c._key())


class Swap(unittest.TestCase):
    """What a machine has under its swap, as a made-up /sys: {name: (its dm uuid or None, [what is under it])}."""
    def swaps(self, rows, under=None, zram=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        util.write_text(os.path.join(d, "swaps"), "Filename Type Size Used Priority\n" + "".join(r + "\n" for r in rows))
        under = under or {}
        number = {n: "253:%d" % i for i, n in enumerate(under)}
        for n, (uuid, slaves) in under.items():
            os.makedirs(os.path.join(d, "class", "block", n))
            util.write_text(os.path.join(d, "class", "block", n, "dev"), number[n] + "\n")
            here = os.path.join(d, "dev", "block", number[n])
            os.makedirs(os.path.join(here, "slaves"))
            if uuid:
                os.makedirs(os.path.join(here, "dm"))
                util.write_text(os.path.join(here, "dm", "uuid"), uuid + "\n")
            for x in slaves:
                os.makedirs(os.path.join(here, "slaves", x))
                util.write_text(os.path.join(here, "slaves", x, "dev"), number[x] + "\n")
        if zram is not None:
            os.makedirs(os.path.join(d, "class", "block", "zram0"))
            util.write_text(os.path.join(d, "class", "block", "zram0", "backing_dev"), zram + "\n")
        return util.swaps_in_clear(os.path.join(d, "swaps"), d)

    def test_memory_and_encrypted_disks_count(self):
        self.assertFalse(self.swaps([]))
        self.assertFalse(self.swaps(["/dev/dm-0 partition 1 0 -2"], {"dm-0": ("CRYPT-LUKS2-1", ["vda3"]), "vda3": (None, [])}))

    def test_lvm_counts_as_what_is_under_it(self):
        """Debian's encrypted install swaps to an LVM volume inside LUKS."""
        lvm = lambda below: {"dm-2": ("LVM-1", ["dm-0"]), "dm-0": below, "vda3": (None, [])}       # noqa: E731
        self.assertFalse(self.swaps(["/dev/dm-2 partition 1 0 -2"], lvm(("CRYPT-LUKS2-1", ["vda3"]))))
        self.assertTrue(self.swaps(["/dev/dm-1 partition 1 0 -2"], {"dm-1": ("LVM-1", ["vda3"]), "vda3": (None, [])}))
        self.assertTrue(self.swaps(["/dev/dm-1 partition 1 0 -2"],          # (a volume over two disks, one of them plain)
                                   {"dm-1": ("LVM-1", ["dm-0", "vdb1"]), "dm-0": ("CRYPT-LUKS2-1", []), "vdb1": (None, [])}))

    def test_zram_counts_only_without_a_disk_behind_it(self):
        row = ["/dev/zram0 partition 1 0 100"]
        self.assertFalse(self.swaps(row, zram="none"))
        self.assertFalse(self.swaps(row))                                   # (a kernel that cannot write it to a disk)
        self.assertTrue(self.swaps(row, zram="/dev/vda4"))

    def test_what_cannot_be_told_does_not_count(self):
        self.assertTrue(self.swaps(["/dev/vda3 partition 1 0 -2"], {"vda3": (None, [])}))
        self.assertTrue(self.swaps(["/dev/zram0 partition 1 0 100", "/dev/vda3 partition 1 0 -2"], {"vda3": (None, [])}))
        self.assertTrue(self.swaps(["/swapfile file 1 0 -2"]))
        self.assertTrue(self.swaps(["/dev/dm-7 partition 1 0 -2"]))
        self.assertTrue(util.swaps_in_clear("/nowhere", "/nowhere"))


if __name__ == "__main__":
    unittest.main()
