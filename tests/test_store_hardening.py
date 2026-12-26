"""The secret store and what carries its secrets, hardened (26 Dec 2026): what a store holds stays inside it, a copy and an
opening leave nothing behind when they fail, a change of keys that is cut off is finished at the next opening, a password's
salt survives a power cut, one LUKS run at a time, and secrets reach a machine in no environment and in no file that others
may read."""
import contextlib
import errno
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import Base, StoreBase, WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import backup, control as controlmod, copylogin, luks, remote, rotate, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

AGE = have("age") and have("age-keygen")
NEW = "another long password"


class Cut(BaseException):
    """The power goes."""


def tar_of(*members):
    """A store's tar: (name, None) a folder, (name, "->target") a link, (name, text) a file."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, what in members:
            info = tarfile.TarInfo(name)
            if what is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o700
                tar.addfile(info)
            elif what.startswith("->"):
                info.type, info.linkname = tarfile.SYMTYPE, what[2:]
                tar.addfile(info)
            else:
                info.size, info.mode = len(what), 0o600
                tar.addfile(info, io.BytesIO(what.encode()))
    return buf.getvalue()


def left_in(d, prefix):
    return [n for n in os.listdir(d) if n.startswith(prefix)]


class TestWhatAStoreHolds(unittest.TestCase):
    def test_a_link_out_of_the_store_is_left_out_and_the_store_opens(self):
        """A store is encrypted for public keys: what is in it stays inside it. A link that points out of it is not made
        (util._write follows links), the rest opens, and it is said; one to a place inside it is kept."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "elsewhere"))
        for i, link in enumerate(("/etc/passwd", os.path.join(d, "elsewhere"), "../../elsewhere", "../ca/../../x")):
            tree = os.path.join(d, "t%d" % i)
            with mock.patch.object(util, "warn") as warned:
                store.extract(tar_of(("ca", None), ("ca/key", "k"), ("same", "->ca/key"), ("ca/up", "->../same"),
                                     ("ca/out", "->" + link), ("seed", "S")), tree)
            self.assertFalse(os.path.lexists(os.path.join(tree, "ca", "out")))
            self.assertEqual(os.readlink(os.path.join(tree, "same")), "ca/key")
            self.assertEqual(util.read_text(os.path.join(tree, "seed")), "S")
            self.assertEqual([c.args[0] for c in warned.call_args_list], ["ca/out: a link that leaves the secret store was left out"])
        self.assertEqual(os.listdir(os.path.join(d, "elsewhere")), [])

    def test_what_would_be_written_through_such_a_link_is_refused(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "elsewhere"))
        out = "->" + os.path.join(d, "elsewhere")
        for i, members in enumerate(((("ca", out), ("ca/planted", "x")), (("seed", out), ("seed", "x")),
                                     (("ca", out), ("ca/deeper", None), ("ca/deeper/planted", "x")))):
            with mock.patch.object(util, "warn"), self.assertRaisesRegex(KiwiError, "through a link"):
                store.extract(tar_of(*members), os.path.join(d, "t%d" % i))
        self.assertEqual(os.listdir(os.path.join(d, "elsewhere")), [])


@unittest.skipUnless(AGE, "age not installed")
class TestTheStore(StoreBase):
    def opened(self):
        recovery = self.init()
        return store.Store.for_fleet(self.f.path), recovery

    def test_an_empty_recovery_key_from_the_app_changes_nothing(self):
        """The app hands its new recovery key back on stdin: an empty line is no key, and no other one is made in its place."""
        st, _recovery = self.opened()
        before = util.read_text(st.recipients)
        with self.assertRaisesRegex(KiwiError, "not an age secret key"):
            st.new_recovery(secret="")
        self.assertEqual(util.read_text(st.recipients), before)

    def test_a_copy_whose_store_was_saved_meanwhile_is_not_saved_over_it(self):
        """The watcher's own copy: another writer saved the store between its reading and its decrypting. The newer one stays."""
        st, recovery = self.opened()
        st.lock()
        real, newer = st._decrypt, []

        def decrypt(identity):
            data = real(identity)
            tree = tempfile.mkdtemp(dir=self.tmp)
            store.extract(data, tree)
            write(os.path.join(tree, "seed"), "N" * 32)
            newer.append(store.encrypt_bytes(st.recipients, store.snapshot(tree)))
            util.write_bytes(st.file, newer[0], 0o600)          # another controller's save, just then
            return data
        with mock.patch.object(st, "_decrypt", decrypt):
            copy = st.private_copy(recovery)
        write(os.path.join(copy["tree"], "deep", "key"), "changed here")
        with self.assertRaisesRegex(KiwiError, "changed on disk meanwhile"):
            st.save_private(copy)
        self.assertEqual(util.read_bytes(st.file), newer[0])

    def test_a_copy_that_fails_leaves_nothing_in_memory(self):
        st, recovery = self.opened()
        st.lock()
        real = store.extract

        def full(data, target):
            real(data, target)
            raise OSError(errno.ENOSPC, "No space left on device")
        with mock.patch.object(store, "extract", full), self.assertRaises(OSError):
            st.private_copy(recovery)
        self.assertEqual(left_in(self.run_dir, "kiwi-private-"), [])

    def test_a_store_that_cannot_be_linked_is_not_decrypted(self):
        """A plain secrets/ where its link goes: refused before any secret is in memory."""
        st, recovery = self.opened()
        st.lock()
        os.makedirs(st.link)
        with self.assertRaisesRegex(KiwiError, "not the secret store's link"):
            st.unlock(recovery)
        self.assertEqual(left_in(self.run_dir, "kiwi-server-"), [])

    def test_an_opening_that_fails_halfway_leaves_nothing_in_memory(self):
        st, recovery = self.opened()
        st.lock()
        real = store.extract

        def full(data, target):
            real(data, target)
            raise OSError(errno.ENOSPC, "No space left on device")
        with mock.patch.object(store, "extract", full), self.assertRaises(OSError):
            st.unlock(recovery)
        self.assertEqual(left_in(self.run_dir, "kiwi-server-"), [])
        self.assertFalse(st.is_open())

    def test_new_keys_in_one_step_make_a_new_signing_key_for_the_folder(self):
        """A key that leaves (a credential reset replaces the recovery key) knows no folder signing key made after it left."""
        st, _recovery = self.opened()
        st._folder_keys(st._tree(), util.read_text(st.recipients), first=True)
        st.sync()
        path = os.path.join(st._tree(), store.FOLDER_KEYS)
        had = store.folder_keys_in(util.read_bytes(path))
        secret, public = store.keygen(st.pq())
        ways = [(n, public if n == "recovery" else k) for n, k in st.ways()]
        st.new_ways(ways, store.copy_key_from(secret), secret)
        now = store.folder_keys_in(util.read_bytes(path))
        self.assertEqual(len(now), len(had) + 1)
        self.assertTrue(set(had) < set(now))
        opened = tempfile.mkdtemp(dir=self.tmp)
        store.extract(store.decrypt_file(secret, st.file), opened)          # the file on the disk has it too
        self.assertEqual(util.read_bytes(os.path.join(opened, store.FOLDER_KEYS)), util.read_bytes(path))


@unittest.skipUnless(AGE, "age not installed")
class TestTheControlNode(StoreBase):
    PW = "a long enough password"

    def control(self):
        fake = [sys.executable, "-c", "import sys; print('ran', *sys.argv[1:])"]
        return controlmod.Control(self.f.path, kiwi_cmd=fake, run_dir=os.path.join(self.tmp, "ram"))

    def made(self):
        self.recovery = self.init()
        c = self.control()
        c.set_password(self.PW)
        return c

    def full(self, *_a, **_k):
        raise OSError(errno.ENOSPC, "No space left on device")

    def test_a_removed_controller_whose_files_cannot_follow_leaves_a_note(self):
        """Its key left the store, the fleet files could not be encrypted anew (a full disk): the next opening does it."""
        c = self.made()
        st = store.Store.for_fleet(self.f.path)
        st.add("laptop", store.keygen(st.pq())[1])
        with mock.patch.object(c, "save_fleet", self.full), self.assertRaises(OSError):
            c.remove("laptop")
        self.assertNotIn("laptop", dict(st.ways()))
        self.assertTrue(os.path.exists(c._keys_note))

    def test_a_password_change_whose_files_cannot_follow_leaves_a_note(self):
        c = self.made()
        with mock.patch.object(c, "save_fleet", self.full), self.assertRaises(OSError):
            c.change_password(self.PW, NEW)
        self.assertTrue(os.path.exists(c._keys_note))

    def test_a_cut_after_the_store_took_the_new_password_keeps_its_salt(self):
        c = self.made()
        real = util.settle

        def cut(tmp, path):
            if path == c.salt_file:
                raise Cut()
            return real(tmp, path)
        with mock.patch.object(util, "settle", cut), self.assertRaises(Cut):
            c.set_password(NEW)
        store.Store.for_fleet(self.f.path).lock()
        again = self.control()
        self.assertTrue(again.login(NEW, "10.0.0.1"))
        self.assertFalse(os.path.exists(c.salt_file + ".next"))
        again.lock_store()
        self.assertTrue(self.control().login(NEW, "10.0.0.2"))

    def test_a_cut_before_the_store_took_it_keeps_the_old_one(self):
        c = self.made()
        with mock.patch.object(c.store, "replace", lambda *_a: (_ for _ in ()).throw(Cut())), self.assertRaises(Cut):
            c.set_password(NEW)
        store.Store.for_fleet(self.f.path).lock()
        again = self.control()
        self.assertTrue(again.login(self.PW, "10.0.0.1"))
        self.assertFalse(os.path.exists(c.salt_file + ".next"))

    def test_a_login_that_fails_halfway_leaves_the_store_closed(self):
        c = self.made()
        st = store.Store.for_fleet(self.f.path)
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(st.recipients, util.read_bytes(self.f.path)), 0o600)
        st.lock()
        again, real = self.control(), util.write_bytes

        def ram_full(path, data, mode=0o644):
            if os.path.basename(os.path.dirname(path)) == "fleet":
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, data, mode)
        with mock.patch.object(util, "write_bytes", ram_full), contextlib.suppress(OSError, KiwiError):
            again.login(self.PW, "10.0.0.1")
        self.assertTrue(again.locked())
        self.assertEqual(left_in(self.run_dir, "kiwi-server-"), [])
        del c

    def test_a_new_recovery_key_brings_the_key_that_fetches_backups(self):
        """That key comes from the recovery key's copy key and the network password: a new recovery key makes it anew."""
        c = self.made()
        st = store.Store.for_fleet(self.f.path)
        secret, public = store.keygen(st.pq())
        c.recovery_take(self.PW, public, store.copy_key_from(secret))
        self.assertEqual(copylogin.read(st.link)["key"], copylogin.pair(store.copy_key_from(secret), self.PW)[1])


class TestOneLuksRunAtATime(Base):
    def test_two_runs_for_one_machine_take_turns(self):
        """The second waits for the first: the one on record is the one the disk took."""
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"d": {"role": "bare", "target": "debian", "debian": {"encrypt": True}}}})
        h = next(iter(f.hosts.values()))
        write(luks.key_file(h), "old-one\n")
        disk, inside, go, overlapped, calls, errors = ["old-one"], threading.Event(), threading.Event(), [], [], []

        def run(tgt, script, data=None, **kw):
            old, new = data.decode().split("\n")[:2]
            if inside.is_set():
                overlapped.append(new)
            inside.set()
            calls.append(new)
            if len(calls) == 1:
                go.wait(10)
            try:
                if old == disk[0]:
                    disk[0] = new
                    return b"swapped /dev/vda3\n"
                return b"none\n"
            finally:
                inside.clear()

        def renew():
            try:
                luks.renew(h, "root@d")
            except KiwiError as e:
                errors.append(str(e))
        with mock.patch.object(remote, "run", run):
            first = threading.Thread(target=renew)
            first.start()
            self.assertTrue(inside.wait(10))
            second = threading.Thread(target=renew)
            second.start()
            time.sleep(0.5)
            go.set()
            first.join(20)
            second.join(20)
        self.assertEqual((overlapped, errors), ([], []))
        self.assertEqual(len(calls), 2)
        self.assertEqual(luks.current_key(h), disk[0])
        self.assertNotIn(disk[0], ("old-one", calls[0]))


class TestOnTheMachines(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin, self.modes = os.path.join(self.d, "bin"), os.path.join(self.d, "modes")
        os.makedirs(self.bin)
        for name, body in (("chmod", 'stat -c %%a "${@: -1}" >> %s\nexec %s "$@"' % (self.modes, shutil.which("chmod"))),
                           ("systemctl", "exit 0"), ("docker", "exit 0")):
            write(os.path.join(self.bin, name), "#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(self.bin, name), 0o755)

    def on_machine(self, tgt, script, data=None, runner=None, **kw):
        """The script as root would run it there, with the usual umask; chmod notes the mode each file had before it."""
        r = subprocess.run(["bash", "-c", script], input=data or b"", capture_output=True, preexec_fn=lambda: os.umask(0o022),
                           env=dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get("PATH", "")))
        return r.stdout

    def before_chmod(self):
        return util.read_text(self.modes).split()

    def test_a_file_put_onto_a_machine_is_never_readable_by_others(self):
        path = os.path.join(self.d, "var", "role.sh")
        os.makedirs(os.path.dirname(path), mode=0o755)
        with mock.patch.object(remote, "run", self.on_machine):
            remote.put("root@m", b"secret", path)
        self.assertEqual(self.before_chmod(), ["600"])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_the_vpn_servers_keys_are_written_for_root_only(self):
        host = types.SimpleNamespace(name="m", role_settings={"docker_dir": self.d})
        f = backup._wireguard_file(host)
        os.makedirs(os.path.dirname(f), mode=0o755)
        state = {"clients": {"c1": {"publicKey": "old", "enabled": True}}}
        with mock.patch.object(remote, "run", self.on_machine):
            backup._put_keys(host, "root@m", state, {"c1": ("private", "public")}, None)
            self.assertEqual(self.before_chmod()[:1], ["600"])
            os.remove(self.modes)
            with mock.patch("kiwiserver.wgplain.plain", lambda h: False), \
                    mock.patch.object(backup, "wireguard_state", lambda *a: {"server": {}}):
                rotate._master_put(host, "root@m", "private", "public", None)
        self.assertEqual(self.before_chmod()[:1], ["600"])
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_the_backup_passphrase_is_on_no_command_line_and_in_no_environment(self):
        passphrase, real, seen = os.urandom(12).hex(), subprocess.run, []

        def watched(argv, **kw):
            seen.append((argv, kw.get("env") or {}))
            return real(argv, **kw)
        with mock.patch.object(backup.subprocess, "run", watched):
            sealed = backup.encrypt(b"the network" * 50, passphrase)
            self.assertEqual(backup.decrypt(sealed, passphrase), b"the network" * 50)
        self.assertEqual(len(seen), 2)
        for argv, env in seen:
            self.assertFalse(any(passphrase in a for a in argv))
            self.assertFalse(any(passphrase in str(v) for v in env.values()))
        for bad in ("two\nlines", "x" * 1001):
            with self.assertRaises(KiwiError):
                backup.encrypt(b"x", bad)


@unittest.skipUnless(AGE and _have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(WebBase):
    def test_a_devices_configuration_seen_on_the_page_is_in_the_audit_log(self):
        self.ask("/login", {"password": self.PW})
        tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', self.ask("/")[1]).group(1)
        write(os.path.join(self.c.fleet_dir, "secrets", "devices", "annas-phone.conf"), "[Interface]\nPrivateKey = abc\n")
        self.assertIn("annas-phone", self.ask("/devices/show", {"name": "annas-phone", "csrf": tok})[1])
        self.assertEqual(self.ask("/devices/download", {"name": "annas-phone", "csrf": tok})[0], 200)
        log = [e for e in self.c.audit_tail(20) if "VPN configuration shown" in json.dumps(e)]
        self.assertEqual(len(log), 2, self.c.audit_tail(5))
        self.assertIn("annas-phone", json.dumps(log))


if __name__ == "__main__":
    unittest.main()
