"""The secret store and what carries its secrets, hardened (26 Dec 2026): what a store holds stays inside it, a copy and an
opening leave nothing behind when they fail, a change of keys that is cut off is finished at the next opening, a password's
salt survives a power cut, one LUKS run at a time, and secrets reach a machine in no environment and in no file that others
may read."""
import contextlib
import errno
import io
import glob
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
from kiwiserver import backup, control as controlmod, copylogin, luks, remote, store, util, wgplain  # noqa: E402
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
    def test_short_records_and_compressed_stores(self):
        import bz2
        import gzip
        import lzma
        data = tar_of(("one", "first"), ("two", "second"))
        for raw in (data[:3072], gzip.compress(data), bz2.compress(data), lzma.compress(data)):
            with self.subTest(size=len(raw)), tempfile.TemporaryDirectory() as tree:
                store.extract(raw, tree)
                self.assertEqual(util.read_text(os.path.join(tree, "two")), "second")
                with self.assertRaises(store.BrokenArchive):
                    store.extract(raw[:-1], tree)

    def test_late_bad_paths_types_and_long_name_padding_precede_writes(self):
        long_name = tar_of(("x" * 120, "text"))
        fifo = tarfile.TarInfo("pipe")
        fifo.type = tarfile.FIFOTYPE
        for data in (tar_of(("one", "ok"), ("../outside", "bad")),
                     tar_of(("one", "ok"))[:1024] + fifo.tobuf() + bytes(8704),
                     long_name[:800] + b"!" + long_name[801:]):
            with self.subTest(size=len(data)), tempfile.TemporaryDirectory() as tree:
                with self.assertRaises(store.BrokenArchive):
                    store.extract(data, tree)
                self.assertFalse(os.listdir(tree))

    def test_a_bad_second_header_or_a_cut_between_files_loses_neither(self):
        data = tar_of(("one", "first"), ("two", "second"))
        for damaged in (data[:1024] + b"!" + data[1025:], data[:1024], data[:1600], data[:2048], data[:2560],
                        data[:-1], data[:-1] + b"!", data[:1023] + b"!" + data[1024:], data[:1024] + bytes(512) + data[1536:]):
            with self.subTest(size=len(damaged)), tempfile.TemporaryDirectory() as tree:
                with self.assertRaises(store.BrokenArchive):
                    store.extract(damaged, tree)
                self.assertFalse(os.listdir(tree))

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

        def decrypt(identity, blob):
            data = real(identity, blob)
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

    def test_what_age_says_of_a_file_is_told_apart(self):
        """Every line age 1.3.2 gave for some 700 files that were cut, changed or empty, both kinds of keys (29 Dec 2026)."""
        damaged = ("failed to decrypt and authenticate payload chunk, file may be corrupted or tampered with", "bad header MAC", "unexpected EOF",
                   "failed to read header: failed to parse header: failed to read line: EOF", "failed to read nonce: unexpected EOF",
                   "failed to read header: failed to read header: EOF", "failed to read header: parsing age header: file is empty",
                   'failed to read header: parsing age header: unexpected intro: "x"', "failed to read header: failed to parse header: malformed stanza: \"x\"",
                   "failed to parse X25519 recipient: illegal base64 data at input byte 4",
                   "failed to parse mlkem768x25519 recipient: illegal base64 data at input byte 4")
        for kind, lines in ((store.BrokenArchive, damaged), (store.WrongKey, ("no identity matched any of the recipients", "malformed secret key: x")),
                            (util.NamedError, ("failed to open input file \"x\": open x: permission denied", "failed to read header: read x: input/output error"))):
            for line in lines:
                with self.subTest(line=line), self.assertRaises(KiwiError) as e:
                    store._decrypted(types.SimpleNamespace(returncode=1, stdout=b"", stderr=("age: error: %s\n" % line).encode()), "this secret store")
                self.assertIs(type(e.exception), kind, line)

    def test_a_store_that_cannot_be_linked_stays_closed(self):
        """Its link cannot be made (a full disk, say): no secret stays in memory, and what stood there stays."""
        st, recovery = self.opened()
        st.lock()
        os.remove(st.link)
        os.makedirs(st.link)
        util.write_text(os.path.join(st.link, "mine"), "kept", 0o600)
        with mock.patch.object(st, "_point", side_effect=OSError(28, "No space left on device")), self.assertRaises(OSError):
            st.unlock(recovery)
        self.assertEqual(left_in(self.run_dir, "kiwi-server-"), [])
        self.assertFalse(st.is_open())
        st.unlock(recovery)                 # the next time: open, and the file is in the store
        self.assertEqual([util.read_text(p) for p in glob.glob(st.link + "/left-*/mine")], ["kept"])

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
        fleet = types.SimpleNamespace(dir=self.d, resolve_path=lambda path: os.path.join(self.d, path), standbys=lambda name: [])
        host = types.SimpleNamespace(name="m", fleet=fleet, module_settings={"vpn-server": {"server_ip": "10.8.0.1"}},
                                     role_settings={"docker_dir": self.d})
        with mock.patch.object(remote, "run", self.on_machine):
            peers = wgplain.Peers(fleet, host)
            peers.save()
            os.makedirs(os.path.dirname(wgplain._conf_on(host)))        # (its apply made it)
            wgplain.push(host, "root@m", state=dict(peers.state, server=dict(peers.state["server"], **wgplain.server_key(wgplain.new_key()[0], 1))))
        for path in (wgplain.state_path(fleet, "m"), wgplain.conf_path(fleet, "m"), wgplain._conf_on(host)):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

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


class TestArchiveMembers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tree = os.path.join(self.tmp, "secrets")
        os.mkdir(self.tree)

    def test_an_existing_link_cannot_put_a_file_outside_the_store(self):
        os.symlink(self.tmp, os.path.join(self.tree, "ca"))
        with self.assertRaisesRegex(KiwiError, "through a link"):
            store.extract(tar_of(("ca/key", "secret")), self.tree)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "key")))

    def test_a_file_cannot_overwrite_an_earlier_link_even_inside(self):
        with self.assertRaisesRegex(KiwiError, "through a link"):
            store.extract(tar_of(("key", "original"), ("alias", "->key"), ("alias", "replacement")), self.tree)
        self.assertEqual(util.read_text(os.path.join(self.tree, "key")), "original")

    def member(self, kind, mode):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("key")
            info.type, info.mode = kind, mode
            tar.addfile(info)
        return buf.getvalue()

    def test_no_special_files_in_the_store(self):
        with self.assertRaisesRegex(KiwiError, "not a file"):
            store.extract(self.member(tarfile.FIFOTYPE, 0o600), self.tree)

    def test_only_permission_bits_are_restored(self):
        store.extract(self.member(tarfile.REGTYPE, 0o6750), self.tree)
        self.assertEqual(os.stat(os.path.join(self.tree, "key")).st_mode & 0o7777, 0o750)


@unittest.skipUnless(AGE, "age not installed")
class TestChangingWhoCanOpen(StoreBase):
    def setUp(self):
        super().setUp()
        self.st = store.Store.for_fleet(self.f.path)

    def other_kind(self):
        """A public key of the other kind than the store's: a hybrid one in its form only, as age before 1.3 makes none."""
        return store.keygen()[1] if self.st.pq() else "age1pq1" + "q" * 1952

    def test_init_checks_the_second_key_before_removing_plaintext(self):
        decrypt = self.st._decrypt
        opened = []

        def read_back(key, blob):
            opened.append(key)
            data = decrypt(key, blob)
            return data if len(opened) == 1 else data[:-1]

        with mock.patch.object(self.st, "_decrypt", read_back), self.assertRaisesRegex(KiwiError, "nothing was removed"):
            self.st.init()
        self.assertEqual(len(set(opened)), 2)
        self.assertFalse(os.path.islink(self.secrets))
        self.assertEqual(util.read_text(os.path.join(self.secrets, "deep", "key")), "private")
        self.assertFalse(self.st.exists())

    def test_init_refuses_a_link_to_plaintext(self):
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.rename(self.secrets, elsewhere)
        os.symlink(elsewhere, self.secrets)
        with self.assertRaisesRegex(KiwiError, "no secrets/ directory"):
            self.st.init()
        self.assertFalse(os.path.exists(self.st.recipients))
        self.assertEqual(os.readlink(self.secrets), elsewhere)

    def test_init_leaves_an_existing_recipients_file_alone(self):
        write(self.st.recipients, "previous list")
        with self.assertRaises(FileExistsError):
            self.st.init()
        self.assertEqual(util.read_text(self.st.recipients), "previous list")
        self.assertFalse(self.st.exists())

    def test_an_unlisted_key_does_not_finish_a_change_on_unlock(self):
        recovery = self.init()
        st = self.st
        st.lock()
        before = util.read_bytes(st.file)
        st._write_ways([st.ways()[0]], st.store_id())
        write(st.changing, "")
        st.unlock(recovery)
        self.assertTrue(st.is_open())
        self.assertTrue(os.path.exists(st.changing))
        self.assertEqual(util.read_bytes(st.file), before)

    def test_the_last_way_in_cannot_be_removed(self):
        self.init()
        st = self.st
        st.remove("desktop")
        before = util.read_bytes(st.file), st.ways()
        with self.assertRaisesRegex(KiwiError, "last key"):
            st.remove("recovery")
        with self.assertRaisesRegex(KiwiError, "nothing would open"):
            st.set_ways([])
        self.assertEqual((util.read_bytes(st.file), st.ways()), before)

    def test_no_swap_unless_the_new_key_opens_the_staged_store(self):
        original = self.init()
        st = self.st
        secret, public = store.keygen(self.st.pq())
        before = util.read_bytes(st.file), st.ways()
        with self.assertRaisesRegex(KiwiError, "did not open with its new keys"):
            st.new_ways([("recovery", public)], store.copy_key_from(secret), original)
        self.assertEqual((util.read_bytes(st.file), st.ways()), before)
        self.assertFalse(st.swap_begun())

    def test_the_new_recovery_key_must_give_back_the_open_tree(self):
        old = self.init()
        st = self.st
        decrypt, new = st._decrypt, store.keygen(st.pq())[0]
        with mock.patch.object(st, "_decrypt", lambda key: decrypt(key)[:-1]), self.assertRaisesRegex(util.NamedError, "new recovery key.*both") as why:
            st.new_recovery(secret=new)
        self.assertEqual(util.error_name(why.exception), "recovery-not-sent")
        self.assertEqual(decrypt(new), store.snapshot(st.link))
        with self.assertRaises(KiwiError):
            decrypt(old)

    def test_recovery_checks_for_a_closed_store_before_and_after_keeping_the_key(self):
        recovery = self.init()
        st = self.st
        before = st.ways()
        st.lock()
        with self.assertRaisesRegex(KiwiError, "closed"):
            st.new_recovery(keep=lambda key: self.fail("offered a key while locked"))
        st.unlock(recovery)

        def keep(key):
            st.lock()
            return True

        with self.assertRaisesRegex(KiwiError, "closed.*old recovery key"):
            st.new_recovery(keep=keep)
        self.assertEqual(st.ways(), before)
        self.assertFalse(os.path.exists(st.runtime()))

    def test_the_recovery_secret_must_be_new_and_of_this_kind(self):
        recovery = self.init()
        with self.assertRaisesRegex(KiwiError, "recovery key already"):
            self.st.new_recovery(secret=recovery)
        other = store.password_identity("a long password", "ab" * 16, pq=not self.st.pq())
        with self.assertRaisesRegex(KiwiError, "recovery key must be"):
            self.st.new_recovery(secret=other)

    def test_each_replacement_needs_a_public_key_and_a_whole_signing_key(self):
        self.init()
        public = store.keygen(self.st.pq())[1]
        before = self.st.ways()
        for take in (self.st.take_recovery, self.st.take_emergency):
            for key, copy in ((public, "a" * 63), ("age1short", "a" * 64)):
                with self.subTest(take=take.__name__, key=key), self.assertRaisesRegex(KiwiError, "public half"):
                    take(key, copy)
        self.assertEqual(self.st.ways(), before)

    def test_no_controller_key_or_other_kind_as_recovery(self):
        self.init()
        st = self.st
        with self.assertRaisesRegex(KiwiError, "opens the secret store already"):
            st.take_recovery(dict(st.ways())["desktop"], "0" * 64)
        with self.assertRaises(store.KindError):
            st.take_recovery(self.other_kind(), "0" * 64)

    def test_join_never_offers_a_key_that_was_not_kept(self):
        self.init()
        write(os.path.join(self.keyring, "broken"), "")
        with self.assertRaisesRegex(KiwiError, "no keyring took"):
            self.st.join()

    def test_controller_name_and_key_are_checked_before_writing(self):
        self.init()
        st = self.st
        before = util.read_bytes(st.file), st.ways()
        with self.assertRaisesRegex(KiwiError, "lowercase"):
            st.add("Desk top", store.keygen(self.st.pq())[1])
        with self.assertRaisesRegex(KiwiError, "not an age public key"):
            st.add("desk", "age1short")
        with self.assertRaises(store.KindError):
            st.add("desk", self.other_kind())
        self.assertEqual((util.read_bytes(st.file), st.ways()), before)

    def test_a_controller_cannot_reuse_a_name_or_key(self):
        self.init()
        st = self.st
        before = st.ways()
        with self.assertRaisesRegex(KiwiError, "desktop can open"):
            st.add("desktop", store.keygen(self.st.pq())[1])
        with self.assertRaisesRegex(KiwiError, "already, as desktop"):
            st.add("other", dict(before)["desktop"])
        self.assertEqual(st.ways(), before)


class TestKeysAndSnapshots(unittest.TestCase):
    def test_only_a_wrapped_hybrid_identity_confirms_the_move(self):
        secret = store.password_identity("password", "00" * 16, pq=True)
        self.assertTrue(store.held_pq(store.wrap(secret, "long enough")))

    def test_the_first_key_not_its_description_identifies_an_old_store(self):
        self.assertEqual(store.list_id("# desktop\nage1first\n"), store.list_id("# laptop\nage1first\n"))
        self.assertNotEqual(store.list_id("# desktop\nage1first\n"), store.list_id("# desktop\nage1second\n"))

    def test_an_outstanding_removal_is_recorded_just_once(self):
        removed = {(store.key_sum("age1old"), "ffff0000"): False}
        self.assertEqual(store.list_removals([("old", "age1old")], [], removed), removed)

    def test_a_missing_keyring_utility_cannot_save_return_or_clear_a_key(self):
        if have("secret-tool"):
            self.skipTest("secret-tool is present")
        self.assertFalse(store.keyring_put("unavailable", "sample"))
        self.assertIsNone(store.keyring_get("unavailable"))
        self.assertFalse(store.keyring_clear("unavailable"))

    def test_no_container_image_is_probed_without_a_runtime(self):
        from kiwiserver import toolchain
        if toolchain.Toolchain().runtime():
            self.skipTest("a container runtime is available")
        with mock.patch.object(store, "_IMAGE_AGE", {}):
            self.assertIsNone(store._container())
            self.assertEqual(store._IMAGE_AGE, {})

    def test_only_age_public_lines_are_forwarded_to_the_image(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "recipients")
            key = "age1" + "q" * 58
            write(path, "# this controller\n" + key + "\n\n# removed: 1234\n")
            self.assertEqual(store._listed(path), [key])

    def test_damaged_and_short_wrapped_keys_cannot_confirm_a_move(self):
        self.assertFalse(store.held_pq(store.WRAPPED + "a"))
        self.assertFalse(store.held_pq(store.wrap("short", "password")))

    def test_a_comment_in_a_key_file_is_no_identity(self):
        with mock.patch.object(sys, "stdin", io.StringIO("# created yesterday\nAGE-SECRET-KEY-1ABC\n")):
            self.assertEqual(store.key_in_file("-"), "AGE-SECRET-KEY-1ABC")

    def test_damaged_folder_key_files_have_no_signing_keys(self):
        for data in (b"{", b"[]"):
            self.assertEqual(store.folder_keys_in(data), {})

    def test_extraction_never_follows_a_link_created_just_before_open(self):
        with tempfile.TemporaryDirectory() as d:
            tree, other = os.path.join(d, "tree"), os.path.join(d, "other")
            write(other, "keep")
            real = os.open

            def changed(path, flags, mode):
                os.symlink(other, path)
                return real(path, flags, mode)

            with mock.patch.object(os, "open", changed), self.assertRaises(OSError) as exc:
                store.extract(tar_of(("key", "changed")), tree)
            self.assertEqual(exc.exception.errno, errno.ELOOP)
            self.assertEqual(util.read_text(other), "keep")

    def test_broken_settings_keep_lock_defaults_and_unknown_options_are_ignored(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": d}):
            write(store._autolock_file(), "{")
            self.assertEqual(store.autolock(), store.AUTOLOCK_DEFAULT)
            write(store._autolock_file(), '{"other": false, "idle": "5m"}')
            self.assertEqual(store.autolock(), {"idle": "5m", "screen": True})

    def test_a_command_that_runs_starts_the_timer_anew_well_before_it_ends(self):
        """At 300 s it raced with an idle time of 5 minutes, and an apply lost its secrets halfway."""
        import inspect
        every = inspect.signature(store.keep_open).parameters["every"].default
        self.assertEqual(store.AUTOLOCK_DEFAULT["idle"], "5m")
        self.assertLessEqual(2 * every + 60, 300)           # (one round missed, and systemd's timers are up to a minute off)

    def test_a_time_a_person_named_is_not_shortened_by_the_next_command(self):
        """`secrets open --for 8h`, then any command: it closed after the idle time all the same."""
        with tempfile.TemporaryDirectory() as d:
            at = os.path.join(d, "locks_at")
            st = mock.Mock(_locks_at_file=lambda: at, is_open=lambda: True, store_id=lambda: "x")
            for said, idle, stays in (("%d asked" % (time.time() + 8 * 3600), "5m", True), ("0 asked", "5m", True),
                                      ("%d asked" % (time.time() + 60), "5m", False), ("%d" % (time.time() + 8 * 3600), "5m", False),
                                      ("", "5m", False), ("%d asked" % (time.time() + 60), "0", True)):
                with open(at, "w") as f:
                    f.write(said)
                with mock.patch.object(store, "autolock", lambda: {"idle": idle, "screen": True}), \
                        mock.patch.object(store, "schedule_lock") as timer:
                    store.touch(st, "fleet.yaml")
                self.assertEqual(timer.called, not stays, said)

    def test_a_command_that_starts_shortly_before_the_store_closes_keeps_it_open(self):
        for left, most in ((20, 10), (250, 100), (None, 100)):
            slept, st = [], mock.Mock(locks_at=lambda: left and time.time() + left)

            def sleep(s):
                slept.append(s)
                raise SystemExit            # (ends the thread)
            with mock.patch.object(store, "_KEEPER", []) as keeper, mock.patch.object(store, "autolock", lambda: {"idle": "5m"}), \
                    mock.patch.object(time, "sleep", sleep):
                store.keep_open(st, "fleet.yaml")
                keeper[0].join(5)
            self.assertTrue(slept and most - 1 < slept[0] <= most, (left, slept))

    def test_an_edited_idle_time_that_is_none_is_the_default(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(store, "_autolock_file", lambda: os.path.join(d, "a.json")):
            for idle in ("", "soon", None, "5 m"):
                write(os.path.join(d, "a.json"), json.dumps({"idle": idle}))
                self.assertEqual(store.autolock()["idle"], "5m")

    def test_keep_open_starts_only_one_timer_thread(self):
        with mock.patch.object(store, "_KEEPER", []), mock.patch.object(threading, "Thread") as thread:
            store.keep_open(None, "fleet.yaml")
            store.keep_open(None, "fleet.yaml")
            thread.return_value.start.assert_called_once_with()

    def test_only_whole_public_keys_count(self):
        for key in ("", "age1short", "age1" + "a" * 59, "age1" + "a" * 58 + "\n# other"):
            self.assertFalse(store.is_public(key))

    def test_a_missing_tool_is_named(self):
        with self.assertRaisesRegex(KiwiError, "kiwi-missing-age-tool is not installed"):
            store._tool("kiwi-missing-age-tool")

    def test_a_key_file_must_have_a_secret_of_its_own(self):
        classic, combined = [store.password_identity("password", "00" * 16, pq) for pq in (False, True)]
        with mock.patch.object(sys, "stdin", io.StringIO("# no keys\n")), self.assertRaisesRegex(KiwiError, "holds no age"):
            store.key_in_file("-")
        with mock.patch.object(sys, "stdin", io.StringIO(classic + "\n" + combined)):
            self.assertEqual(store.key_in_file("-", True), combined)

    def test_a_copy_key_without_its_tag_still_signs(self):
        self.assertFalse(store.copy_key_names_another(None, ""))
        self.assertTrue(store.copy_key_names_another(b"\n", ""))

    def test_a_rejoin_is_not_undone_by_an_older_removal_line(self):
        key, tag = "d" * 32, "f" * 8
        line = "# removed: %s %s" % (key, tag)
        self.assertEqual(store.list_removed(line + " back\n" + line), {(key, tag): True})

    def test_only_whole_folder_signing_keys_are_kept(self):
        key = "a" * 64
        data = json.dumps({"a": {"key": key}, "b": {"key": "xyz"}, "c": 1})
        self.assertEqual(store.folder_keys_in(data), {store.key_sum(key): {"key": key, "out": ""}})

    def test_folder_keys_are_not_created_or_rotated_without_cause(self):
        with tempfile.TemporaryDirectory() as tree:
            path = os.path.join(tree, store.FOLDER_KEYS)
            store.Store._folder_keys(tree, "")
            self.assertFalse(os.path.exists(path))
            store.Store._folder_keys(tree, "", first=True)
            data = util.read_bytes(path)
            store.Store._folder_keys(tree, "")
            self.assertEqual(util.read_bytes(path), data)

    def test_the_lock_stays_out_and_both_names_of_a_file_open(self):
        with tempfile.TemporaryDirectory() as tree, tempfile.TemporaryDirectory() as opened:
            write(os.path.join(tree, "one"), "private")
            os.link(os.path.join(tree, "one"), os.path.join(tree, "two"))
            with util.dir_lock(tree):
                store.extract(store.snapshot(tree), opened)
            self.assertEqual(sorted(os.listdir(opened)), ["one", "two"])
            for name in ("one", "two"):
                self.assertEqual(util.read_text(os.path.join(opened, name)), "private")


@unittest.skipUnless(AGE, "age not installed")
class TestAgeRefusals(unittest.TestCase):
    def test_file_and_blob_distinguish_bad_keys_damage_and_tool_errors(self):
        identity, public = store.keygen()
        blob = store.encrypt_to(public, b"secret")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "file.age")
            for key, data, error in ((identity[:-2], blob, store.WrongKey), (store.keygen()[0], blob, store.WrongKey),
                                     (identity, blob[:-1], store.BrokenArchive), (identity, blob[:60], store.BrokenArchive)):
                util.write_bytes(path, data, 0o600)
                for read, args in ((store.decrypt_file, (key, path)), (store._decrypt_blob, (key, data, d))):
                    with self.subTest(error=error, read=read), self.assertRaises(error):
                        read(*args)
                    for message in (b"", b"podman: cannot start container", b"podman: unexpected EOF",
                                    b'age: error: failed to read identity file "/dev/fd/3": unexpected EOF'):
                        with mock.patch.object(store, "_decrypt", return_value=subprocess.CompletedProcess([], 125, b"", message)):
                            with self.assertRaises(KiwiError) as failed:
                                read(*args)
                            self.assertTrue(util.named(failed.exception, "age-failed"))

    def test_hybrid_commands_never_go_to_an_incapable_binary(self):
        if store.pq_possible():
            self.skipTest("hybrid keys are available here")
        with self.assertRaises(store.AgeTooOld):
            store._age(["age-keygen", "-pq"], True)

    def test_an_age_without_hybrid_keys_and_no_image_says_so(self):
        if store.pq_possible():
            self.skipTest("hybrid keys are available here")
        with self.assertRaises(store.AgeTooOld):
            store.keygen(pq=True)

    def test_failure_of_the_classic_fallback_stops_key_generation(self):
        run = subprocess.run

        def failing(args, **kw):
            return run([args[0], "-invalid-kiwi-option"], **kw)

        with mock.patch.object(store.subprocess, "run", failing), self.assertRaises(subprocess.CalledProcessError):
            store.keygen()

    def test_age_refusing_a_secret_is_not_an_empty_public_key(self):
        with self.assertRaises(store.NotAKey):
            store.public_of("AGE-SECRET-KEY-1INVALID")

    def test_neither_encryption_returns_bytes_when_age_refuses_a_key(self):
        with tempfile.TemporaryDirectory() as d:
            recipients = os.path.join(d, "recipients")
            write(recipients, "age1invalid\n")
            with self.assertRaisesRegex(KiwiError, "could not encrypt"):
                store.encrypt_bytes(recipients, b"secret")
            with self.assertRaisesRegex(KiwiError, "could not encrypt"):
                store.encrypt_to("age1invalid", b"secret")


@unittest.skipUnless(AGE, "age not installed")
class TestFailedStoreWrites(StoreBase):
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        self.st = store.Store.for_fleet(self.f.path)

    def test_a_missing_emergency_signing_file_signs_nothing(self):
        self.st.take_emergency(store.keygen(self.st.pq())[1], "a" * 64)
        os.remove(os.path.join(self.st.link, store.EMERGENCY_COPY_KEY))
        self.assertIsNone(self.st.emergency_signs())

    def test_a_cancelled_swap_stops_before_committing_anything(self):
        before = util.read_bytes(self.st.file)
        with mock.patch.object(util, "write_text", side_effect=Cut), self.assertRaises(Cut):
            self.st.swap({self.st.file: (b"new", 0o600)})
        self.assertFalse(self.st.swap_begun())
        self.assertEqual(util.read_bytes(self.st.file), before)

    def test_a_link_without_a_readable_store_id_does_not_identify_a_runtime(self):
        os.remove(self.st.recipients)
        self.assertIsNone(self.st._linked_runtime())

    def test_a_blank_fleet_marker_is_never_a_lock_target(self):
        write(os.path.join(self.st.runtime(), "fleet-dir"), "\n")
        self.assertEqual(store.open_stores(), [])

    def test_lock_all_reports_an_unsaved_store_and_leaves_it_open(self):
        st = self.st
        write(os.path.join(st.link, "new"), "keep this")
        util.write_bytes(st.file, store.encrypt_bytes(st.recipients, store.snapshot(st._tree())), 0o600)
        with mock.patch.object(util, "warn") as warned:
            self.assertEqual(store.lock_all(), [])
        self.assertIn("not closed", warned.call_args.args[0])
        self.assertTrue(st.is_open())

    def test_a_failed_signing_key_write_is_reported_after_cleanup(self):
        path = os.path.join(self.st.link, store.COPY_KEY)
        before = util.read_bytes(path)
        with mock.patch.object(util, "settle", side_effect=OSError(errno.ENOSPC, "full")), self.assertRaisesRegex(OSError, "full"):
            self.st._write_copy_key(path, b"new")
        self.assertEqual(util.read_bytes(path), before)
        self.assertFalse(os.path.exists(path + ".new"))

    def test_a_failed_open_propagates_the_original_archive_refusal(self):
        self.st.lock()
        with self.assertRaisesRegex(KiwiError, "not allowed"):
            self.st._open(tar_of(("../outside", "secret")))
        self.assertFalse(os.path.exists(self.st.runtime()))

    def test_a_failed_keyring_operation_neither_saves_nor_returns_a_secret(self):
        sid = self.st.store_id()
        write(os.path.join(self.keyring, "broken"), "")
        self.assertFalse(store.keyring_put(sid, "new"))
        self.assertIsNone(store.keyring_get(sid))

    def test_recipient_metadata_does_not_name_a_controller(self):
        key = dict(self.st.ways())["desktop"]
        for comment in ("# store: abc", "# who can open secrets.age", "# removed: abc def"):
            self.assertEqual(store.list_ways(comment + "\n" + key), [("unnamed", key)])

    def test_an_open_store_holds_the_runtime_lock_during_a_change(self):
        import fcntl
        with self.st.alone(), open(os.path.join(self.st.runtime(), ".kiwi-lock"), "a") as other:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_duplicates_keep_the_chosen_key_or_the_first_one(self):
        st = self.st
        before = util.read_bytes(st.file)
        self.assertEqual(st.one_key_each(), [])
        self.assertEqual(util.read_bytes(st.file), before)
        original = dict(st.ways())
        other = store.keygen(self.st.pq())[1]
        st._write_ways(st.ways() + [("desktop", other), ("recovery", store.keygen(self.st.pq())[1])], st.store_id())
        self.assertEqual(st.one_key_each(desktop=other), ["desktop", "recovery"])
        self.assertEqual(dict(st.ways()), {"desktop": other, "recovery": original["recovery"]})

    def test_settled_finishes_the_open_stores_recipient_change_first(self):
        st = self.st
        write(st.changing, "")
        with st.settled():
            self.assertFalse(os.path.exists(st.changing))

    def test_a_swap_that_cannot_be_staged_leaves_the_store_untouched(self):
        st = self.st
        before = util.read_bytes(st.file)
        with mock.patch.object(util, "write_bytes", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaisesRegex(KiwiError, "nothing changed"):
                st.swap({st.file: (b"new", 0o600)})
        self.assertEqual(util.read_bytes(st.file), before)
        self.assertFalse(st.swap_begun())

    def test_a_swap_without_a_list_never_closes_the_open_store(self):
        st = self.st
        path = os.path.join(st.dir, store.SWAP)
        write(os.path.join(path, "0"), "unfinished")
        self.assertFalse(st.finish_swap())
        self.assertTrue(st.is_open())
        self.assertFalse(os.path.exists(path))

    def test_unlock_replaces_a_dangling_store_link(self):
        st = self.st
        st.lock()
        os.remove(st.link)
        os.symlink(st._tree(), st.link)     # (as a restart of the machine leaves it)
        st.unlock(self.recovery)
        self.assertTrue(st.is_open())

    def test_sync_and_seal_finish_an_interrupted_change_even_without_edits(self):
        st = self.st
        for save in (st.sync, st.seal):
            with self.subTest(save=save.__name__):
                before = util.read_bytes(st.file)
                write(st.changing, "")
                save()
                self.assertFalse(os.path.exists(st.changing))
                self.assertNotEqual(util.read_bytes(st.file), before)

    def test_sync_skips_a_tree_that_did_not_change(self):
        before = util.read_bytes(self.st.file)
        self.assertFalse(self.st.sync())
        self.assertEqual(util.read_bytes(self.st.file), before)

    def test_seal_refuses_a_closed_store(self):
        self.st.lock()
        with self.assertRaisesRegex(KiwiError, "closed"):
            self.st.seal()

    def test_seal_and_new_ways_cannot_overwrite_a_newer_file(self):
        st = self.st
        newer = store.encrypt_bytes(st.recipients, store.snapshot(st._tree()))
        util.write_bytes(st.file, newer, 0o600)
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.seal()
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.new_ways(st.ways(), store.copy_key_from(self.recovery), self.recovery)
        self.assertEqual(util.read_bytes(st.file), newer)

    def test_a_failed_change_of_all_keys_has_already_saved_local_edits(self):
        st = self.st
        write(os.path.join(st.link, "new"), "keep this")
        with self.assertRaisesRegex(KiwiError, "did not open"):
            st.new_ways(st.ways(), store.copy_key_from(self.recovery), store.keygen(self.st.pq())[0])
        with tempfile.TemporaryDirectory() as tree:
            store.extract(st._decrypt(self.recovery), tree)
            self.assertEqual(util.read_text(os.path.join(tree, "new")), "keep this")

    def test_lock_after_ram_is_lost_leaves_a_link_that_leads_nowhere(self):
        st = self.st
        shutil.rmtree(st.runtime())
        with mock.patch.object(st, "sync", side_effect=AssertionError("no open tree to save")):
            st.lock()
        self.assertEqual(os.readlink(st.link), store.CLOSED)
        self.assertFalse(os.path.exists(st.link))

    def test_a_runtime_must_name_this_store_and_its_secrets(self):
        st = self.st
        real = st.runtime()
        st.lock()
        os.remove(st.link)
        for folder, leaf in ((os.path.basename(real), "other"), ("kiwi-server-another", "secrets")):
            target = os.path.join(self.tmp, "other-run", folder, leaf)
            os.makedirs(target)
            os.symlink(target, st.link)
            self.assertEqual(st.runtime(), real)
            os.remove(st.link)

    def test_the_last_written_digest_is_private_to_the_open_store(self):
        self.assertTrue(self.st.written())
        os.remove(self.st.link)
        self.assertIsNone(self.st.written())

    def test_replace_changes_one_recipient_and_keeps_each_name_once(self):
        st = self.st
        public = store.keygen(self.st.pq())[1]
        recovery = dict(st.ways())["recovery"]
        st.replace("desktop", public)
        self.assertCountEqual(st.ways(), [("desktop", public), ("recovery", recovery)])

    def test_an_empty_answer_is_no_recovery_key(self):
        write(os.path.join(self.keyring, "broken"), "")
        with mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch.object(store.getpass, "getpass", return_value="  "):
            with self.assertRaisesRegex(KiwiError, "no key given"):
                self.st.identity()

    def test_a_plain_controller_key_never_uses_an_old_cached_key(self):
        sid = self.st.store_id()
        store.remember_key(sid, "old")
        self.assertEqual(store.keyring_key(sid), store.keyring_get(sid))

    def test_remembering_a_key_cannot_recreate_a_closed_runtime(self):
        st = self.st
        st.lock()
        store.remember_key(st.store_id(), "private")
        self.assertFalse(os.path.exists(st.runtime()))

    def test_no_emergency_signing_from_a_detached_tree(self):
        st = self.st
        st.take_emergency(store.keygen(self.st.pq())[1], "a" * 64)
        self.assertEqual(st.emergency_signs(), "a" * 64)
        os.remove(st.link)
        self.assertIsNone(st.emergency_signs())

    def test_a_failed_first_emergency_key_leaves_no_signing_key(self):
        st = self.st
        with mock.patch.object(st, "_reencrypt", side_effect=KiwiError("refused")), self.assertRaisesRegex(KiwiError, "refused"):
            st.take_emergency(store.keygen(self.st.pq())[1], "a" * 64)
        self.assertFalse(os.path.exists(os.path.join(st.link, store.EMERGENCY_COPY_KEY)))

    def test_a_failed_upgrade_does_not_leave_a_copy_key_tag(self):
        st = self.st
        tag = os.path.join(st.link, store.COPY_KEY_FOR)
        os.remove(tag)
        with mock.patch.object(st, "_reencrypt", side_effect=KiwiError("refused")), self.assertRaisesRegex(KiwiError, "refused"):
            st.new_recovery()
        self.assertFalse(os.path.exists(tag))

    def test_failed_recovery_does_not_introduce_missing_signing_files(self):
        st = self.st
        paths = [os.path.join(st.link, n) for n in (store.COPY_KEY, store.COPY_KEY_FOR)]
        for path in paths:
            os.remove(path)
        with mock.patch.object(st, "_set_ways", side_effect=KiwiError("refused")), self.assertRaisesRegex(KiwiError, "refused"):
            st.new_recovery()
        self.assertFalse(any(os.path.exists(path) for path in paths))

    def test_only_the_new_recovery_key_is_on_the_list(self):
        new = self.st.new_recovery()
        self.assertEqual([k for n, k in self.st.ways() if n == "recovery"], [store.public_of(new)])

    def test_disk_failure_keeps_the_change_marker_and_restores_the_list(self):
        st = self.st
        before = st.ways()
        with mock.patch.object(st, "_encrypt", side_effect=OSError(errno.ENOSPC, "full")), self.assertRaisesRegex(KiwiError, "full"):
            st.remove("desktop")
        self.assertEqual(st.ways(), before)
        self.assertTrue(os.path.isfile(st.changing))
        self.assertFalse(os.path.exists(os.path.join(st.link, store.FOLDER_KEYS)))

    def test_a_closed_store_cannot_be_encrypted_for_other_keys(self):
        self.st.lock()
        with self.assertRaisesRegex(KiwiError, "closed"):
            self.st.remove("desktop")

    def test_a_recipient_change_does_not_overwrite_another_save(self):
        st = self.st
        before = st.ways()
        newer = store.encrypt_bytes(st.recipients, store.snapshot(st.link))
        util.write_bytes(st.file, newer, 0o600)
        with self.assertRaisesRegex(KiwiError, "changed on disk"):
            st.remove("desktop")
        self.assertEqual(st.ways(), before)
        self.assertEqual(util.read_bytes(st.file), newer)

    def test_an_unchanged_private_copy_is_discarded_without_writing(self):
        st = self.st
        before = util.read_bytes(st.file)
        copy = st.private_copy(self.recovery)
        self.assertFalse(st.save_private(copy))
        self.assertEqual(util.read_bytes(st.file), before)
        self.assertFalse(os.path.exists(copy["dir"]))

    def test_reopening_elsewhere_saves_the_first_session_before_removing_it(self):
        st = self.st
        old = st.runtime()
        write(os.path.join(st.link, "new"), "still here")
        with tempfile.TemporaryDirectory() as other, mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": other}):
            st.unlock(self.recovery)
            self.assertFalse(os.path.exists(old))
            st.lock()
        st.unlock(self.recovery)
        self.assertEqual(util.read_text(os.path.join(st.link, "new")), "still here")


class TestLockTimer(unittest.TestCase):
    def test_a_missing_old_timer_leaves_one_replacement(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        st = store.Store(d)
        write(st.recipients, "# store: timer\n")
        path = os.path.join(d, "locks_at")
        self.enterContext(mock.patch.object(st, "_locks_at_file", return_value=path))
        self.enterContext(mock.patch.object(util, "host_which", return_value=True))
        active = set()

        def run(argv, **kw):
            if "systemd-run" in argv:
                active.add(argv[argv.index("--unit") + 1] + ".timer")
            elif argv[-1] in active:
                active.remove(argv[-1])
            else:
                return subprocess.CompletedProcess(argv, 5)
            return subprocess.CompletedProcess(argv, 0)
        write(path, "12345 asked")
        with mock.patch.object(subprocess, "run", run):
            for after in ("5m", "1h"):
                self.assertTrue(store.schedule_lock(st, "fleet.yaml", after, asked=True))
                self.assertEqual(len(active), 1)
                self.assertGreater(st.locks_at(), 12345)

    def test_an_earlier_timer_that_will_not_stop_keeps_its_deadline(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        st = store.Store(d)
        write(st.recipients, "# store: timer\n")
        path = os.path.join(d, "locks_at")
        self.enterContext(mock.patch.object(st, "_locks_at_file", return_value=path))
        self.enterContext(mock.patch.object(util, "host_which", return_value=True))
        old = "kiwi-lock-timer-next.timer"
        active = {old}
        write(path, "12345 asked next")

        def run(argv, **kw):
            if "systemd-run" in argv:
                active.add(argv[argv.index("--unit") + 1] + ".timer")
            elif old in argv:
                if missing:
                    raise OSError("no systemctl")
                return subprocess.CompletedProcess(argv, 1)
            else:
                active.remove(argv[-1])
            return subprocess.CompletedProcess(argv, 0)
        for missing in (False, True):
            with mock.patch.object(subprocess, "run", run), mock.patch.object(util, "warn") as warn:
                self.assertFalse(store.schedule_lock(st, "fleet.yaml", "6h", asked=True))
            self.assertIn("earlier timer", str(warn.call_args))
            self.assertEqual(active, {old})
            self.assertEqual(util.read_text(path), "12345 asked next")

    def test_a_failed_replacement_keeps_the_timer_and_its_deadline(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        st = store.Store(d)
        write(st.recipients, "# store: timer\n")
        self.enterContext(mock.patch.object(st, "_locks_at_file", return_value=os.path.join(d, "locks_at")))
        self.enterContext(mock.patch.object(util, "host_which", return_value=True))
        fleet, active = os.path.join(d, "fleet.yaml"), set()

        def run(argv, **kw):
            if "systemd-run" in argv:
                unit = argv[argv.index("--unit") + 1] + ".timer"
                if unit in active or "1m" in argv:
                    return subprocess.CompletedProcess(argv, 1)
                active.add(unit)
            else:
                active.difference_update(argv[argv.index("stop") + 1:])
            return subprocess.CompletedProcess(argv, 0)
        self.enterContext(mock.patch.object(subprocess, "run", run))
        for after in ("5m", "6m", "7m"):
            self.assertTrue(store.schedule_lock(st, fleet, after, asked=True))
            self.assertEqual(len(active), 1)
            before, deadline = active.copy(), st.locks_at()
            self.assertFalse(store.schedule_lock(st, fleet, "1m"))
            self.assertEqual((active, st.locks_at()), (before, deadline))
            with mock.patch.object(util, "write_text", side_effect=OSError(errno.ENOSPC, "full")), self.assertRaises(OSError):
                store.schedule_lock(st, fleet, "2m")
            self.assertEqual((active, st.locks_at()), (before, deadline))
            self.assertTrue(store._asked_for(st, "1m"))
        store.schedule_lock(st, fleet, "0", asked=True)
        self.assertFalse(active)
        self.assertIsNone(st.locks_at())
        self.assertTrue(store._asked_for(st, "5m"))

    def test_a_bad_duration_does_not_cancel_the_existing_timer(self):
        with mock.patch.object(store, "cancel_lock") as cancel, self.assertRaisesRegex(KiwiError, "--for takes"):
            store.schedule_lock(None, "fleet.yaml", "later")
        cancel.assert_not_called()

    @unittest.skipUnless(have("systemd-run"), "systemd-run not installed")
    def test_zero_disables_the_timer_and_a_failed_timer_has_no_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            st = store.Store(d)
            write(st.recipients, "# store: timer\n")
            deadline = os.path.join(d, "locks_at")
            with mock.patch.object(st, "_locks_at_file", return_value=deadline), mock.patch.object(store, "cancel_lock"), \
                    mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
                self.assertFalse(store.schedule_lock(st, "fleet.yaml", "0m"))
                run.assert_not_called()
                self.assertFalse(store.schedule_lock(st, "fleet.yaml", "5m"))
                run.assert_called_once()
            self.assertFalse(os.path.exists(deadline))


if __name__ == "__main__":
    unittest.main()
