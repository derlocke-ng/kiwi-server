"""A secret file that cannot be read, or is empty, is not a missing one: no new key takes its place; and a key rotation whose
start was cut off never loses the old key (18 Dec 2026, after the same fault in the Kiwi app)."""
import errno
import os
import shutil
import tempfile
import types
import unittest
from unittest import mock

from kiwiserver import certs, clientagent, config, lease, luks, partstandby, rotate, sshca, unlock, util
from kiwiserver.util import KiwiError

PLACES = {                              # file -> what makes it when there is none
    "secrets/unlock_ed25519": unlock._unlock_key,
    "secrets/openers/a_ed25519": lambda f: unlock.opener_key(f, "a"),
    "secrets/lease/a_ed25519": lambda f: lease.key_path(f, "a"),
    "secrets/standby/a_ed25519": lambda f: partstandby.key_path(f, "a"),
    "secrets/luks/a.once": lambda f: luks.install_key(types.SimpleNamespace(fleet=f, name="a", target="coreos", cfg={})),
    "secrets/ca/kiwiCA.key": lambda f: certs._ensure_ca(f.resolve_path("secrets/ca")),
    "secrets/seed": lambda f: config.Fleet.seed(f),
    "secrets/pins.json": lambda f: config.Fleet.pins(f),
    "secrets/rotation.json": rotate.load,
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fleet = types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.tmp, p), path=os.path.join(self.tmp, "fleet.yaml"),
                                           defaults={"admin": {"ssh_keys": ["secrets/admin_ed25519.pub"]}}, hosts={}, has_seed=lambda: True,
                                           pins=lambda: {})

    def write(self, rel, data):
        p = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def read(self, rel):
        with open(os.path.join(self.tmp, rel), "rb") as f:
            return f.read()


class TestThere(Base):
    def test_an_empty_file_gets_no_new_key(self):
        for rel, make in PLACES.items():
            with self.subTest(rel):
                self.write(rel, b"")
                with self.assertRaisesRegex(KiwiError, "empty"):
                    make(self.fleet)
                self.assertEqual(self.read(rel), b"")

    def test_an_unreadable_file_gets_no_new_key(self):
        def refuse(path):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        for rel, make in PLACES.items():
            with self.subTest(rel):
                self.write(rel, b"the one the machines know")
                with mock.patch.object(util, "read_bytes", refuse), self.assertRaisesRegex(KiwiError, "cannot be read"):
                    make(self.fleet)
                self.assertEqual(self.read(rel), b"the one the machines know")

    def test_a_closed_store_gets_no_key_beside_it(self):
        self.write("secrets.age", b"closed")
        for rel in [r for r in PLACES if r.endswith("_ed25519")]:
            with self.subTest(rel), self.assertRaisesRegex(KiwiError, "closed"):
                PLACES[rel](self.fleet)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "secrets")))

    def test_a_missing_one_is_made_once(self):
        for rel in [r for r in PLACES if r.endswith("_ed25519")]:
            with self.subTest(rel):
                PLACES[rel](self.fleet)
                first = self.read(rel)
                PLACES[rel](self.fleet)
                self.assertTrue(first and self.read(rel) == first)


class Cut(Exception):
    """The power goes out."""


class TestRotationCutOff(Base):
    def cut_at(self, n, what):
        """what() with the n-th change of a file name cut off; True when it got that far."""
        real, seen = os.replace, [0]

        def replace(a, b):
            seen[0] += 1
            if seen[0] == n:
                raise Cut()
            return real(a, b)
        with mock.patch("os.replace", replace):
            try:
                what()
            except Cut:
                return True
        return False

    def test_the_old_ssh_key_survives_a_start_cut_off_anywhere(self):
        for n in range(1, 30):
            shutil.rmtree(os.path.join(self.tmp, "secrets"), True)
            util.ssh_key(os.path.join(self.tmp, "secrets/admin_ed25519"), "kiwi admin")
            old, pub = self.read("secrets/admin_ed25519"), self.read("secrets/admin_ed25519.pub")
            if not self.cut_at(n, lambda: rotate.begin(self.fleet)):
                break
            rotate.begin(self.fleet)
            self.assertEqual(self.read("secrets/admin_ed25519.old"), old, "cut at %d" % n)
            self.assertEqual(self.read("secrets/admin_ed25519.old.pub"), pub, "cut at %d" % n)
            self.assertNotEqual(self.read("secrets/admin_ed25519"), old)
        self.assertGreater(n, 4)

    def test_a_retry_restores_admin_and_ca_before_generating_another_key(self):
        admin = "secrets/admin_ed25519"
        util.ssh_key(self.fleet.resolve_path(admin), "kiwi admin")
        sshca.init(self.fleet)
        originals = {p: self.read(p) for key in (admin, sshca.CA) for p in (key, key + ".pub")}
        with mock.patch.object(rotate, "_save", side_effect=OSError(errno.ENOSPC, "full")), self.assertRaises(OSError):
            rotate.begin(self.fleet)
        self.assertNotIn("ssh", rotate.load(self.fleet))
        # Stop the next attempt just after _put_back, before the next pair can replace the originals.
        with mock.patch.object(rotate, "_keygen", side_effect=KiwiError("keygen stopped")), self.assertRaisesRegex(KiwiError, "keygen stopped"):
            rotate.begin(self.fleet)
        for path, data in originals.items():
            self.assertEqual(self.read(path), data, path)
        self.assertFalse([p for p in os.listdir(self.fleet.resolve_path("secrets")) if p.endswith((".old", ".old.pub"))])

    def test_the_old_seed_survives_a_start_cut_off_anywhere(self):
        ms = types.SimpleNamespace()
        fleet = config.Fleet.load(self.write("fleet.yaml", b"defaults: {}\nhosts: {fig: {}}\nclients: {desk: {}}\n"))
        for n in range(1, 30):
            shutil.rmtree(os.path.join(self.tmp, "secrets"), True)
            self.write("secrets/seed", b"o" * 32)
            if not self.cut_at(n, lambda: rotate.seed_begin(fleet, ms)):
                break
            self.assertTrue(os.path.isfile(os.path.join(self.tmp, "secrets/seed")), "no seed after a cut at %d" % n)
            rotate.seed_begin(fleet, ms)
            self.assertEqual(clientagent.disk_step(fleet, "desk"), 1, "cut at %d" % n)      # one step, however often it began
            self.assertEqual(fleet.pins()[".luks/dots/desk"], "1")
            self.assertRegex(clientagent.disk_password(fleet, "desk"), r"^%s\Z" % util.TYPED_PASSWORD)
            self.assertEqual(self.read("secrets/seed.old"), b"o" * 32, "cut at %d" % n)
            self.assertNotEqual(self.read("secrets/seed"), b"o" * 32)
        self.assertGreater(n, 3)


if __name__ == "__main__":
    unittest.main()
