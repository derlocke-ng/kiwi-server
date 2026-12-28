"""A network backup of the older kind (fleet-….tar.enc: the fleet file and secrets/ in the clear, encrypted with a
backup passphrase) restored on a new control node's first page, as one with a secret store is: unpacked in RAM, its
secrets/ made a secret store, a new recovery key shown once, nothing in the clear on the disk (Control.restore_run,
/setup/restore). A copy with its store comes back as before."""
import contextlib
import errno
import io
import json
import os
import re
import shutil
import socket
import sys
import tarfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import backup, config, control as controlmod, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PASSPHRASE = "correct horse battery 7"
NEW = "the new node's password"


def disk_of(folder):
    """Every file under `folder` that is not a link into memory, with its bytes."""
    found = {}
    for root, _dirs, files in os.walk(folder):
        for f in files:
            path = os.path.join(root, f)
            if not os.path.islink(path):
                with contextlib.suppress(FileNotFoundError), open(path, "rb") as fh:     # (the control node's look renames its own meanwhile)
                    found[os.path.relpath(path, folder)] = fh.read()
    return found


@unittest.skipUnless(have("age") and have("age-keygen") and have("openssl"), "age or openssl not installed")
class OlderKindBase(StoreBase):
    def tearDown(self):
        for t in threading.enumerate():         # a login looks for a ring in the background: before the folder goes
            if "arm_auto" in t.name:
                t.join(20)
        super().tearDown()

    def older_copy(self, hosts=None):
        """A network without a secret store, its network backup of the older kind: (the bytes, the fleet file's bytes)."""
        write(os.path.join(self.tmp, "notes", "router.txt"), "192.168.1.1\n")        # backup.extra: no place on a node
        f = self.fleet({"defaults": self.base_defaults(backup={"extra": ["notes"]}), "hosts": hosts or {"a": {}}})
        self.assertFalse(backup.has_store(f))
        data = backup.create(f, PASSPHRASE)
        self.assertEqual(backup.kind(data), "passphrase")
        return data, util.read_bytes(f.path)

    def node(self, name="node"):
        folder = os.path.join(self.tmp, name)
        c = controlmod.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, name + "-ram"),
                               kiwi_cmd=[sys.executable, "-c", "print('ran')"])
        return c, folder

    def plain_left(self, needles):
        """Each file outside the RAM of the open store (and the network's own plain files it was made from) that holds
        one of `needles`."""
        skip = (self.secrets + os.sep, self.run_dir + os.sep, os.path.join(self.tmp, "notes") + os.sep)
        found = []
        for name, blob in disk_of(self.tmp).items():
            path = os.path.join(self.tmp, name)
            if path.startswith(skip):
                continue
            found += ["%s: %r" % (name, n[:12]) for n in needles if n in blob]
        return found


class TestOlderKindOnThePage(OlderKindBase):
    def test_whether_the_accounts_app_is_there(self):
        def there(hosts):
            return backup._with_accounts(self.fleet({"defaults": self.base_defaults(), "hosts": hosts}).path)
        self.assertFalse(there({"a": {}}))
        self.assertTrue(there({"a": {}, "b": {"role": "node", "node": {"modules": ["accounts"]}}}))
        self.assertTrue(there({"a": {"role": "node", "node": {"modules": ["no-such-module"]}}}))      # not known: as if it were there
        write(os.path.join(self.tmp, "cut.yaml"), "hosts: {a: [")
        self.assertTrue(backup._with_accounts(os.path.join(self.tmp, "cut.yaml")))
        write(os.path.join(self.tmp, "none.yaml"), "hosts: {}\n")
        self.assertFalse(backup._with_accounts(os.path.join(self.tmp, "none.yaml")))

    def test_an_unknown_module_does_not_hide_the_accounts_app_on_the_next_machine(self):
        hosts = {"a": {"role": "node", "node": {"modules": ["no-such-module"]}},
                 "b": {"role": "node", "node": {"modules": ["accounts"]}}}
        fleet = self.fleet({"defaults": self.base_defaults(), "hosts": hosts})
        with mock.patch.object(util, "warn") as warned:
            self.assertTrue(backup._with_accounts(fleet.path))
        warned.assert_not_called()

    def test_a_fleet_file_that_is_no_yaml_is_not_quoted(self):
        """A fleet file that is no YAML is named by its line, never quoted (a review, 25 Dec 2026)."""
        write(os.path.join(self.tmp, "cut.yaml"), "hosts: {a: [\npassword: SENTINEL-not-a-secret {\n")
        with mock.patch.object(util, "warn") as warned:
            self.assertTrue(backup._with_accounts(os.path.join(self.tmp, "cut.yaml")))
        self.assertNotIn("SENTINEL", str(warned.call_args))
        self.assertIn("line", str(warned.call_args))

    def test_with_the_accounts_app_no_controller_is_an_admin_by_it(self):
        """No record of whose the controllers are in it: roles count after the restore, and the persons are set again."""
        data, _fleet_file = self.older_copy({"a": {"role": "node", "node": {"modules": ["accounts"]}}})
        c, _folder = self.node()
        c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.9")
        self.assertIn("knows no controller's person: set them again", json.dumps(c.audit_tail(20)))
        self.assertTrue(c.roles_on())
        c.store.add("lime", store.keygen(c.store.pq())[1])
        self.assertEqual((c.role_of("lime", controller=True), c.role_of("control", controller=True)), ("", "admin"))
        self.assertTrue(c.persons_gone())
        c.lock_store()
        self.assertEqual(c.role_of("lime", controller=True), "")
        self.assertTrue(c.login(NEW, "10.0.0.10"))
        self.assertTrue(c.roles_on())

    def test_a_passphrase_copy_comes_back_with_a_new_store_and_a_new_recovery_key(self):
        data, fleet_file = self.older_copy()
        c, folder = self.node()

        def nothing_there():
            self.assertTrue(c.fresh())
            self.assertEqual([n for n in os.listdir(folder) if n != "control"] if os.path.isdir(folder) else [], [])
            self.assertFalse(os.path.exists(c.salt_file))
            self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))
            self.assertEqual([d for d in os.listdir(self.run_dir) if d.startswith("kiwi-")], [])    # nothing open in memory
        # a wrong backup passphrase: refused, and counted as a wrong password is
        with self.assertRaisesRegex(KiwiError, "that backup passphrase does not open this network backup"):
            c.restore_run(c.setup_code(), NEW, data, "not the passphrase", address="10.0.0.5")
        self.assertEqual(len(c.failures["10.0.0.5"]), 1)
        self.assertIn("the backup passphrase does not open it", json.dumps(c.audit_tail(3)))
        nothing_there()
        # a recovery key where the backup passphrase belongs, or nothing: said, not counted (no guess was tried)
        for typed, why in ((store.keygen()[0], "its backup passphrase opens it, not the recovery key"),
                           ("   ", "type its backup passphrase")):
            with self.assertRaisesRegex(KiwiError, why):
                c.restore_run(c.setup_code(), NEW, data, typed, address="10.0.0.6")
            self.assertEqual(c.failures.get("10.0.0.6", []), [])
            nothing_there()
        # five wrong tries from one address: the setup code waits, as at the login
        for _ in range(4):
            with self.assertRaises(KiwiError):
                c.restore_run(c.setup_code(), NEW, data, "still wrong", address="10.0.0.5")
        with self.assertRaisesRegex(KiwiError, "not the setup code"):
            c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.5")
        nothing_there()
        # the right one, as a person types it (spaces around it)
        recovery, token = c.restore_run(c.setup_code(), NEW, data, "  %s " % PASSPHRASE, address="10.0.0.9")
        self.assertTrue(store.is_identity(recovery))
        self.assertTrue(token)
        self.assertFalse(c.fresh())
        self.assertFalse(c.locked())
        self.assertIsNotNone(c.restored())                  # nothing reaches the machines until a person publishes it
        # at rest: the encrypted files only, as after a first run or a copy with its store
        self.assertEqual(sorted(disk_of(folder)), [".push.lock", "control/audit.jsonl", "control/controller-persons.json", "control/data-shape", "control/restored.json", "control/salt",
                                                   "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))
        self.assertEqual(self.plain_left([b"private", b"S" * 32, b"PrivateKey=x", PASSPHRASE.encode(), NEW.encode(),
                                          recovery.encode(), b"192.168.1.1"]), [])
        # the store: what secrets/ held, the network password and the new recovery key open it; no keyring's way
        self.assertEqual([n for n, _k in c.store.ways()], ["recovery", "control"])
        with open(os.path.join(folder, "secrets", "deep", "key")) as fh:
            self.assertEqual(fh.read(), "private")
        with open(os.path.join(folder, "secrets", "seed")) as fh:
            self.assertEqual(fh.read(), "S" * 32)
        self.assertTrue(os.path.isfile(os.path.join(folder, "secrets", store.COPY_KEY)))     # its network backups are signed
        with open(os.path.join(folder, "fleet.yaml"), "rb") as fh:
            self.assertEqual(fh.read(), fleet_file)
        self.assertEqual(sorted(config.Fleet.load(os.path.join(folder, "fleet.yaml")).hosts), ["a"])
        said = json.dumps(c.audit_tail(20))
        self.assertIn("of the older kind", said)
        self.assertNotIn("knows no controller's person", said)          # (no accounts app: nothing gives a role)
        self.assertIn("1 of its files have no place on a control node", said)      # notes/router.txt
        for secret in (PASSPHRASE, NEW, recovery, "not the passphrase"):
            self.assertNotIn(secret, said)
        with self.assertRaisesRegex(KiwiError, "has a network already"):
            c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)
        # the network backup this node gives now is of the store's kind, signed, and the new recovery key opens it
        name, again = c.network_copy()
        self.assertRegex(name, r"\.tar$")
        fleet_name, plain, _kept = backup.open_copy(again, recovery)
        self.assertEqual((fleet_name, plain["fleet.yaml"]), ("fleet.yaml", fleet_file))
        # closed, the new password opens it again
        c.lock_store()
        self.assertTrue(c.locked())
        self.assertTrue(c.login(NEW, "10.0.0.10"))

    def test_a_copy_with_its_store_comes_back_as_before(self):
        recovery = self.init()
        f = config.Fleet.load(self.f.path)
        copy = backup.create_copy(f)
        store.Store.for_fleet(f.path).lock()
        c, folder = self.node()
        with self.assertRaisesRegex(KiwiError, "opens with the recovery key: it starts with AGE-SECRET-KEY-"):
            c.restore_run(c.setup_code(), NEW, copy, PASSPHRASE)          # a backup passphrase for a copy with a store
        self.assertTrue(c.fresh())
        got, token = c.restore_run(c.setup_code(), NEW, copy, recovery)
        self.assertIsNone(got)                              # its recovery key stays the one: no new one to show
        self.assertTrue(token)
        self.assertEqual([n for n, _k in c.store.ways()], ["recovery", "control"])
        self.assertEqual(sorted(disk_of(folder)), [".push.lock", "control/audit.jsonl", "control/controller-persons.json", "control/data-shape", "control/restored.json", "control/salt",
                                                   "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        self.assertNotIn("older kind", json.dumps(c.audit_tail(5)))

    def test_what_has_no_fleet_file_is_refused_and_leaves_nothing(self):
        data = older_kind([("secrets/x", b"top secret")])
        c, folder = self.node()
        with self.assertRaisesRegex(KiwiError, "holds no fleet file"):
            c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)
        self.assertTrue(c.fresh())
        self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))
        self.assertEqual(self.plain_left([b"top secret"]), [])
        with mock_most(c, 4):                               # more than a node unpacks in RAM: refused before
            with self.assertRaisesRegex(KiwiError, "unpacks to more than"):
                c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)
        self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))


    def test_what_would_fill_the_ram_is_refused_early(self):
        """The security review of #747: a gzip of a great many empty files, and a large YAML file, stop before they
        cost memory; what is refused so is not a wrong try."""
        c, _folder = self.node()
        many = older_kind([("e%d" % i, b"") for i in range(backup.MEMBERS_MOST + 1)])
        t = time.time()
        with self.assertRaisesRegex(KiwiError, r"or %d files: too large here" % backup.MEMBERS_MOST):
            c.restore_run(c.setup_code(), NEW, many, PASSPHRASE, address="10.0.0.7")
        self.assertLess(time.time() - t, 30)
        with mock.patch.object(c, "FLEET_FILE_MAX", 1000):
            for name in ("fleet.yaml", "home.yaml", "federation.yaml"):
                big = older_kind([("fleet.yaml", b"hosts: {}\n"), (name, b"- a\n" * 400), ("secrets/x", b"top secret")])
                with self.assertRaisesRegex(KiwiError, "%s is larger than such a file can be" % name):
                    c.restore_run(c.setup_code(), NEW, big, PASSPHRASE, address="10.0.0.7")
        self.assertEqual(c.failures.get("10.0.0.7", []), [])
        self.assertTrue(c.fresh())
        self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))
        self.assertLessEqual(controlmod.Control.UNPACKED_MAX, 32 << 20)

    def test_a_fleet_file_of_another_name_is_found_by_its_keys(self):
        data = older_kind([("home.yaml", b"defaults:\n  domain: kiwi\nhosts:\n  a: {}\n"), ("notes.yaml", b"- not a fleet\n"),
                           ("secrets/x", b"top secret")])
        c, folder = self.node()
        recovery, token = c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)
        self.assertTrue(recovery and token)
        with open(os.path.join(folder, "fleet.yaml"), "rb") as fh:
            self.assertIn(b"domain: kiwi", fh.read())
        self.assertIn("1 of its files have no place", json.dumps(c.audit_tail(5)))     # notes.yaml

    def test_what_cannot_be_unpacked_is_said_and_not_counted(self):
        c, _folder = self.node()
        clash = older_kind([("fleet.yaml", b"hosts: {}\n"), ("secrets", None), ("secrets", b"a file where a folder was")])
        with self.assertRaisesRegex(KiwiError, "could not be unpacked"):
            c.restore_run(c.setup_code(), NEW, clash, PASSPHRASE, address="10.0.0.8")
        with self.assertRaisesRegex(KiwiError, "holds no NUL"):
            c.restore_run(c.setup_code(), NEW, older_kind([("fleet.yaml", b"hosts: {}\n")]), "pass\0phrase", address="10.0.0.8")
        self.assertEqual(c.failures.get("10.0.0.8", []), [])
        self.assertTrue(c.fresh())
        self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))

    def test_a_restore_that_stops_half_way_leaves_the_node_fresh(self):
        """Recheck of #747 (halfway.py): a full disk at any write of the restore, or a move into place that fails: all of
        it goes again, the node is fresh and takes the network backup again. Only when that undoing fails too does what
        is left stay paused (fails closed)."""
        data, _fleet_file = self.older_copy()
        c, folder = self.node()
        real_copy, real_write, real_replace, real_remove = shutil.copyfile, util.write_bytes, os.replace, os.remove
        full = OSError(errno.ENOSPC, "No space left on device")

        def failing(what):
            def copyfile(src, dst, *a, **kw):
                if what in dst:
                    raise full
                return real_copy(src, dst, *a, **kw)

            def write_bytes(path, blob, mode=0o644):
                if what in path:
                    raise full
                return real_write(path, blob, mode)
            return mock.patch.object(shutil, "copyfile", copyfile), mock.patch.object(util, "write_bytes", write_bytes)

        def fresh_again():
            self.assertTrue(c.fresh())
            self.assertIsNone(c.restored())
            self.assertEqual(sorted(n for n in disk_of(folder) if n != "control/audit.jsonl"), ["control/data-shape"])
            self.assertEqual(sorted(os.listdir(folder)), ["control"])
            self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))
            self.assertEqual([d for d in os.listdir(self.run_dir) if d.startswith("kiwi-")], [])
        for what in ("fleet.yaml.age", "/salt", "secrets.age", "secrets.recipients"):
            copy, write = failing(what)
            with copy, write, self.assertRaisesRegex(KiwiError, "was not restored: No space left on device"):
                c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.12")
            fresh_again()
        # set_password fails (in RAM, before the disk)
        with mock.patch.object(controlmod.Control, "set_password", mock.Mock(side_effect=full)), \
                self.assertRaisesRegex(KiwiError, "was not restored"):
            c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.12")
        fresh_again()
        # the last move into place (the store) fails: what was moved before goes again
        last = os.path.join(folder, store.FILE)

        def replace(src, dst, *a, **kw):
            if os.path.abspath(dst) == last:
                raise full
            return real_replace(src, dst, *a, **kw)
        with mock.patch.object(os, "replace", replace), self.assertRaisesRegex(KiwiError, "was not restored"):
            c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.12")
        fresh_again()
        self.assertEqual(c.failures.get("10.0.0.12", []), [])          # none of these is a wrong try
        # ... and when the undoing fails too: what is left stays paused, nothing of it reaches the machines
        moved = os.path.join(folder, "fleet.yaml.age")

        def remove(path, *a, **kw):
            if os.path.abspath(path) == moved:
                raise full
            return real_remove(path, *a, **kw)
        with mock.patch.object(os, "replace", replace), mock.patch.object(os, "remove", remove), \
                self.assertRaisesRegex(KiwiError, "was not restored"):
            c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.12")
        self.assertFalse(c.fresh())
        self.assertIsNotNone(c.restored())
        os.remove(moved)
        os.remove(os.path.join(c.dir, c.RESTORED))
        # the network backup is taken again, whole
        fresh_again()
        recovery, token = c.restore_run(c.setup_code(), NEW, data, PASSPHRASE, address="10.0.0.12")
        self.assertTrue(recovery and token)
        self.assertEqual(sorted(disk_of(folder)), [".push.lock", "control/audit.jsonl", "control/controller-persons.json", "control/data-shape", "control/restored.json", "control/salt",
                                                   "fleet.yaml.age", "secrets.age", "secrets.recipients"])

    def test_a_power_cut_while_the_files_move_in_is_undone_at_the_next_start(self):
        """Third look at #747 (halfway3.py): a power cut between the moves into place leaves part of the network on the
        disk and the store in the staging folder: neither a login nor a restore works there. The next start (a new
        Control on the folder) moves out what that restore moved in, by the list it wrote first, and the node is fresh."""
        data, _fleet_file = self.older_copy()

        class PowerCut(BaseException):
            pass
        real_settle, real_remove = util.settle, os.remove
        for k in range(5):                  # moves done before the power goes: salt, fleet.yaml.age, recipients, store; all
            c, folder = self.node("cut%d" % k)
            done = [0]

            def settle(tmp, path, k=k, **kw):
                if os.path.basename(os.path.dirname(tmp)) == controlmod.Control.STAGING and \
                        os.path.basename(os.path.dirname(path)) != controlmod.Control.STAGING:
                    if done[0] == k:
                        raise PowerCut()
                    done[0] += 1
                return real_settle(tmp, path, **kw)

            def remove(path, *a, **kw):         # (all four moved, the list not yet gone)
                if str(path).endswith(controlmod.Control.MOVING):
                    raise PowerCut()
                return real_remove(path, *a, **kw)
            with mock.patch.object(util, "settle", settle), mock.patch.object(os, "remove", remove), \
                    mock.patch.object(controlmod.Control, "_staging_left", lambda self: False), self.assertRaises(PowerCut):
                c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)    # (the cut: nothing of the undoing runs)
            self.assertTrue(os.path.isdir(os.path.join(folder, controlmod.Control.STAGING)))
            if k >= 2:                      # (the salt alone leaves it fresh; from the fleet file on, not)
                self.assertFalse(c.fresh())
            started = controlmod.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, "cut%d-ram2" % k),
                                         kiwi_cmd=[sys.executable, "-c", "print('ran')"])
            self.assertTrue(started.fresh(), k)
            self.assertIsNone(started.restored())
            self.assertEqual(sorted(os.listdir(folder)), ["control"])
            self.assertEqual(sorted(n for n in disk_of(folder) if n != "control/audit.jsonl"), ["control/data-shape"])
            recovery, token = started.restore_run(started.setup_code(), NEW, data, PASSPHRASE)
            self.assertTrue(recovery and token)
        # the cut after the last move, before the staging folder went: the restore is whole, and stays (paused)
        c, folder = self.node("whole")
        real_rmdir = os.rmdir
        with mock.patch.object(os, "rmdir", lambda p, *a, **kw: None if p.endswith(controlmod.Control.STAGING) else real_rmdir(p, *a, **kw)):
            recovery, token = c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)
        self.assertTrue(os.path.isdir(os.path.join(folder, controlmod.Control.STAGING)))
        started = controlmod.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, "whole-ram2"),
                                     kiwi_cmd=[sys.executable, "-c", "print('ran')"])
        self.assertFalse(started.fresh())
        self.assertIsNotNone(started.restored())
        self.assertNotIn(controlmod.Control.STAGING, os.listdir(folder))
        self.assertTrue(started.login(NEW, "10.0.0.14"))
        # a list that names a file which is not the one that restore moved there: that file stays
        c, folder = self.node("other")
        staging = os.path.join(folder, controlmod.Control.STAGING)
        os.makedirs(staging)
        write(os.path.join(folder, "secrets.recipients"), "# not this restore's\n")
        write(os.path.join(staging, controlmod.Control.MOVING), json.dumps(
            {"moves": [{"place": "secrets.recipients", "sha256": "0" * 64}, {"place": "../outside", "sha256": "0" * 64}]}))
        controlmod.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, "other-ram2"),
                           kiwi_cmd=[sys.executable, "-c", "print('ran')"])
        self.assertEqual(util.read_text(os.path.join(folder, "secrets.recipients")), "# not this restore's\n")
        self.assertFalse(os.path.exists(staging))

    def test_long_names_and_pax_headers_count_against_the_cap(self):
        """Recheck of #747 (bomb2.py): a GNU long name or a PAX header is read whole by tarfile, and is neither a
        member's size nor a member: what is unpacked is capped before tarfile sees it."""
        c, _folder = self.node()
        big = "a" * (4 << 20)
        for fmt, info in ((tarfile.GNU_FORMAT, tarfile.TarInfo(big)),
                          (tarfile.PAX_FORMAT, (lambda t: (setattr(t, "pax_headers", {"comment": big}), t)[1])(tarfile.TarInfo("x")))):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz", format=fmt) as tar:
                tar.addfile(info, io.BytesIO(b""))
            self.assertLess(len(buf.getvalue()), 64 << 10)           # (a small upload)
            with mock_most(c, 1 << 20), self.assertRaisesRegex(KiwiError, "unpacks to more than 1 MB"):
                c.restore_run(c.setup_code(), NEW, backup.encrypt(buf.getvalue(), PASSPHRASE), PASSPHRASE, address="10.0.0.13")
        with self.assertRaisesRegex(KiwiError, "a name longer than 4096"):
            c.restore_run(c.setup_code(), NEW, older_kind([("fleet.yaml", b"hosts: {}\n"), ("b" * 5000, b"x")]), PASSPHRASE,
                          address="10.0.0.13")
        self.assertEqual(c.failures.get("10.0.0.13", []), [])
        self.assertTrue(c.fresh())

    def test_the_state_and_fleet_files_kept_are_capped(self):
        """Recheck of #747: .kiwi-state.json is read on every look at the fleet's state, a fleet file on every load. A
        copy with its store: refused over FLEET_FILE_MAX. The older kind never carried a state file: one in it is left out."""
        recovery = self.init()
        write(os.path.join(self.tmp, ".kiwi-state.json"), json.dumps({"applied": {"a": 1}, "pad": "x" * 2000}))
        copy = backup.create_copy(config.Fleet.load(self.f.path))
        store.Store.for_fleet(self.f.path).lock()
        c, folder = self.node()
        with mock.patch.object(c, "FLEET_FILE_MAX", 1000), self.assertRaisesRegex(KiwiError, ".kiwi-state.json is larger than"):
            c.restore_run(c.setup_code(), NEW, copy, recovery)
        self.assertTrue(c.fresh())
        with mock.patch.object(c, "FLEET_FILE_MAX", 100), self.assertRaisesRegex(KiwiError, "fleet.yaml is larger than"):
            c.restore_run(c.setup_code(), NEW, copy, recovery)
        self.assertTrue(c.fresh())
        older = older_kind([("fleet.yaml", b"hosts: {}\n"), (".kiwi-state.json", b'{"applied": {}}'), ("secrets/x", b"top secret")])
        c2, folder2 = self.node("node2")
        self.assertTrue(c2.restore_run(c2.setup_code(), NEW, older, PASSPHRASE)[1])
        self.assertNotIn(".kiwi-state.json", os.listdir(folder2))
        self.assertIn("1 of its files have no place", json.dumps(c2.audit_tail(5)))

    def test_the_new_recovery_key_goes_back_when_the_audit_log_fails(self):
        data, _fleet_file = self.older_copy()
        c, folder = self.node()
        audit = c.audit

        def full(user, what, **kw):
            if what.startswith("the network was restored"):
                raise OSError(errno.ENOSPC, "No space left on device")
            return audit(user, what, **kw)
        with mock.patch.object(c, "audit", full):
            recovery, token = c.restore_run(c.setup_code(), NEW, data, PASSPHRASE)
        self.assertIsNone(token)                            # (logging in on the page works later)
        self.assertTrue(store.decrypt_file(recovery, os.path.join(folder, store.FILE)))
        self.assertTrue(c.login(NEW, "10.0.0.11"))


def older_kind(files, passphrase=PASSPHRASE):
    """A network backup of the older kind from [(name, bytes)]: bytes None is a folder."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for name, blob in files:
            info = tarfile.TarInfo(name)
            if blob is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o700
                tar.addfile(info)
            else:
                info.size = len(blob)
                tar.addfile(info, io.BytesIO(blob))
    return backup.encrypt(buf.getvalue(), passphrase)


def mock_most(c, most):
    return mock.patch.object(c, "UNPACKED_MAX", most)


@unittest.skipUnless(_have_web(), "fastapi or uvicorn not installed")
class TestOlderKindThroughTheForm(OlderKindBase):
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.c, self.folder = self.node()
        _server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port

    def send(self, fields, files):
        """The restore form as a browser sends it: (status, body or Location, its headers, the session cookie it set)."""
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        mark = "----kiwi" + os.urandom(8).hex()
        body = b""
        for name, value in fields.items():
            body += ('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (mark, name, value)).encode()
        for name, (filename, data) in files.items():
            body += ('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\n'
                     'Content-Type: application/octet-stream\r\n\r\n' % (mark, name, filename)).encode() + data + b"\r\n"
        body += ("--%s--\r\n" % mark).encode()
        req = urllib.request.Request(self.url + "/setup/restore", data=body,
                                     headers={"Content-Type": "multipart/form-data; boundary=" + mark})
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, r.read().decode(), r.headers, (r.headers.get("set-cookie") or "").split(";")[0]
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or e.read().decode(), e.headers, ""

    def test_the_form_takes_the_older_kind_and_shows_the_new_recovery_key_once(self):
        with urllib.request.urlopen(self.url + "/setup") as r:
            form = r.read().decode()
        self.assertIn("fleet-….tar.enc", form)
        self.assertIn('id="b-key-l">Recovery key<', form)       # by the file's first bytes, the field asks for the passphrase
        self.assertIn("Salted__", form)
        data, _fleet_file = self.older_copy()
        fields = {"recovery": PASSPHRASE, "code": self.c.setup_code(), "password": NEW, "again": NEW}
        copy = {"copy": ("fleet-fleet-20261201T000000Z.tar.enc", data)}
        for wrong, says in ((dict(fields, recovery="not it at all"), "That backup passphrase does not open this network backup."),
                            (dict(fields, recovery=store.keygen()[0]), "its backup passphrase opens it, not the recovery key.")):
            status, body, _h, cookie = self.send(wrong, copy)
            self.assertEqual(status, 200)
            self.assertIn(says, body)
            self.assertIn('<details class="card" open>', body)
            self.assertEqual(cookie, "")
            self.assertTrue(self.c.fresh())
            self.assertEqual(sorted(n for n in disk_of(self.folder) if n != "control/audit.jsonl"), ["control/data-shape"])
        self.assertEqual(len(self.c.failures["127.0.0.1"]), 1)     # the wrong passphrase; the mix-up is not a guess
        status, body, headers, cookie = self.send(fields, copy)
        self.assertEqual(status, 200)
        self.assertIn("Your network is restored", body)
        self.assertIn("New recovery key", body)
        recovery = re.search(r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]+", body).group(0)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertTrue(cookie.startswith("kiwi_session="))
        self.assertFalse(self.c.fresh())
        # the recovery key on the page opens the store that is on the disk now
        self.assertTrue(store.decrypt_file(recovery, os.path.join(self.folder, store.FILE)))
        self.assertEqual(sorted(disk_of(self.folder)), [".push.lock", "control/audit.jsonl", "control/controller-persons.json", "control/data-shape", "control/restored.json", "control/salt",
                                                        "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        self.assertEqual(self.plain_left([b"private", b"S" * 32, PASSPHRASE.encode(), NEW.encode(), recovery.encode()]), [])
        req = urllib.request.Request(self.url + "/", headers={"Cookie": cookie})
        with urllib.request.urlopen(req) as r:          # logged in: the first page of the network
            self.assertEqual(r.status, 200)
            self.assertNotIn("Restore network…", r.read().decode())

    def test_an_upload_that_breaks_off_at_once_is_a_wrong_try(self):
        """Recheck of #747: an upload that breaks off counts, so that five lock its address out, as wrong setup codes
        do (one that held the one place a while locks it out at once: the test below)."""
        from kiwiserver import web
        self.assertLessEqual(web.RESTORE_SEND_MAX, 180)
        req = urllib.request.Request(self.url + "/setup/restore", data=b"code=x", method="POST")   # no file part: broken
        with urllib.request.urlopen(req) as r:
            self.assertIn("did not arrive whole", r.read().decode())
        self.assertEqual(len(self.c.failures["127.0.0.1"]), 1)
        self.assertIsNone(self.c.setup_code_locked("127.0.0.1"))

    def test_who_holds_the_one_upload_place_until_it_times_out_waits_ten_minutes(self):
        """Third look at #747: with 180 s per timed-out upload and ten minutes for five tries, one address could hold the
        one place for ever. An upload that timed out, or held the place a while and then broke off, locks its address
        out at once (the others' count of guesses is not touched); a file said to be too large never takes the place."""
        from kiwiserver import web
        data, _fleet_file = self.older_copy()
        fields = {"recovery": PASSPHRASE, "code": self.c.setup_code(), "password": NEW, "again": NEW}
        copy = {"copy": ("fleet-fleet.tar.enc", data)}
        port = int(self.url.rsplit(":", 1)[1])
        head = (b"POST /setup/restore HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\n"
                b"Content-Type: multipart/form-data; boundary=x\r\n\r\n--x\r\n")

        def slow(length=1000000):
            sock = socket.create_connection(("127.0.0.1", port))
            sock.sendall(head % length)
            sock.settimeout(20)
            return sock
        with mock.patch.object(web, "RESTORE_SEND_MAX", 1):
            sock = slow()
            try:
                self.assertIn(b" 408 ", sock.recv(4096))
            finally:
                sock.close()
        status, body, _h, _cookie = self.send(fields, copy)
        self.assertEqual(status, 429)
        self.assertIn("After five wrong tries, wait ten minutes.", body)
        self.assertLessEqual(len(self.c.failures.get("127.0.0.1", [])), 1)       # (not five guesses: the cap over all stays)
        self.c._held_out.clear()
        self.c.failures.clear()
        # held a while, then broken off: the same
        with mock.patch.object(web, "RESTORE_HELD_LONG", 0.3):
            sock = slow()
            time.sleep(1)
            sock.close()
            for _ in range(50):
                if self.c.setup_code_locked("127.0.0.1"):
                    break
                time.sleep(0.1)
        self.assertIsNotNone(self.c.setup_code_locked("127.0.0.1"))
        self.c._held_out.clear()
        self.c.failures.clear()
        # a file said to be too large is refused before it takes the place: not a 429 while another one arrives
        holder = slow()
        try:
            time.sleep(0.5)
            with mock.patch.object(web, "COPY_MAX", 1000):
                big = socket.create_connection(("127.0.0.1", port))
                try:
                    big.sendall(head % 200000 + b"x" * (200000 - 5))
                    big.settimeout(20)
                    self.assertIn(b" 413 ", big.recv(4096))
                finally:
                    big.close()
        finally:
            holder.close()

    def test_one_network_backup_is_sent_at_a_time_and_a_locked_out_address_sends_none(self):
        """The security review of #747: the setup code is in the form, so each body is read before it is checked. One
        at a time, then, and none from an address after five wrong tries."""
        data, _fleet_file = self.older_copy()
        fields = {"recovery": PASSPHRASE, "code": self.c.setup_code(), "password": NEW, "again": NEW}
        copy = {"copy": ("fleet-fleet.tar.enc", data)}
        port = int(self.url.rsplit(":", 1)[1])

        def sending():                                              # one that is sending, slowly
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(b"POST /setup/restore HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1000000\r\n"
                      b"Content-Type: multipart/form-data; boundary=x\r\n\r\n--x\r\n")
            return s
        # it has the one place once it was asked whether its address is locked out: nothing waits between the two, so the next
        # request finds the place taken. Seen there, not guessed from the answers to others (one was taken, 23 Dec 2026)
        asked, locked = threading.Event(), self.c.setup_code_locked

        def noted(where):
            asked.set()
            return locked(where)
        self.c.setup_code_locked = noted
        self.addCleanup(setattr, self.c, "setup_code_locked", locked)
        slow = sending()
        try:
            self.assertTrue(asked.wait(60))
            status, body, _h, cookie = self.send(fields, copy)
            self.assertEqual(status, 429)
            self.assertIn("Another network backup is being sent to this machine", body)
            self.assertEqual(cookie, "")
            self.assertTrue(self.c.fresh())
        finally:
            slow.close()
        # five wrong tries from this address: what it sends next is dropped unread, whatever code it carries
        self.c.failures["127.0.0.1"] = [time.time()] * 5
        status, body, _h, _cookie = self.send(fields, copy)
        self.assertEqual(status, 429)
        self.assertIn("That is not the setup code. After five wrong tries, wait ten minutes.", body)
        self.assertTrue(self.c.fresh())
        self.c.failures.clear()
        for _ in range(50):                                 # the slow one has gone: the next is taken
            status, body, _h, cookie = self.send(fields, copy)
            if status != 429:
                break
            time.sleep(0.1)
        self.assertEqual(status, 200, body[:300])
        self.assertTrue(cookie.startswith("kiwi_session="))


if __name__ == "__main__":
    unittest.main()
