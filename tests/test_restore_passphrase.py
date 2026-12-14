"""A network backup of the older kind (fleet-….tar.enc: the fleet file and secrets/ in the clear, encrypted with a
backup passphrase) restored on a new control node's first page, as one with a secret store is: unpacked in RAM, its
secrets/ made a secret store, a new recovery key shown once, nothing in the clear on the disk (Control.restore_run,
/setup/restore). A copy with its store comes back as before."""
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.request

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
                with open(path, "rb") as fh:
                    found[os.path.relpath(path, folder)] = fh.read()
    return found


@unittest.skipUnless(have("age") and have("age-keygen") and have("openssl"), "age or openssl not installed")
class OlderKindBase(StoreBase):
    def older_copy(self):
        """A network without a secret store, its network backup of the older kind: (the bytes, the fleet file's bytes)."""
        write(os.path.join(self.tmp, "notes", "router.txt"), "192.168.1.1\n")        # backup.extra: no place on a node
        f = self.fleet({"defaults": self.base_defaults(backup={"extra": ["notes"]}), "hosts": {"a": {}}})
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
        self.assertEqual(sorted(disk_of(folder)), ["control/audit.jsonl", "control/restored.json", "control/salt",
                                                   "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        self.assertFalse(os.path.exists(os.path.join(c.run, "restore-run")))
        self.assertEqual(self.plain_left([b"private", b"S" * 32, b"PrivateKey=x", PASSPHRASE.encode(), NEW.encode(),
                                          recovery.encode(), b"192.168.1.1"]), [])
        # the store: what secrets/ held, the page's password and the new recovery key open it; no keyring's way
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
        self.assertEqual(sorted(disk_of(folder)), ["control/audit.jsonl", "control/restored.json", "control/salt",
                                                   "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        self.assertNotIn("older kind", json.dumps(c.audit_tail(5)))

    def test_what_has_no_fleet_file_is_refused_and_leaves_nothing(self):
        import io
        import tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            blob = b"top secret"
            info = tarfile.TarInfo("secrets/x")
            info.size = len(blob)
            tar.addfile(info, io.BytesIO(blob))
        data = backup.encrypt(buf.getvalue(), PASSPHRASE)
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


def mock_most(c, most):
    from unittest import mock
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
            self.assertEqual(sorted(n for n in disk_of(self.folder) if n != "control/audit.jsonl"), [])
        self.assertEqual(len(self.c.failures["127.0.0.1"]), 1)     # the wrong passphrase; the mix-up is not a guess
        status, body, headers, cookie = self.send(fields, copy)
        self.assertEqual(status, 200)
        self.assertIn("Your network is restored", body)
        self.assertIn("Your new recovery key", body)
        recovery = re.search(r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]+", body).group(0)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertTrue(cookie.startswith("kiwi_session="))
        self.assertFalse(self.c.fresh())
        # the recovery key on the page opens the store that is on the disk now
        self.assertTrue(store.decrypt_file(recovery, os.path.join(self.folder, store.FILE)))
        self.assertEqual(sorted(disk_of(self.folder)), ["control/audit.jsonl", "control/restored.json", "control/salt",
                                                        "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        self.assertEqual(self.plain_left([b"private", b"S" * 32, PASSPHRASE.encode(), NEW.encode(), recovery.encode()]), [])
        req = urllib.request.Request(self.url + "/", headers={"Cookie": cookie})
        with urllib.request.urlopen(req) as r:          # logged in: the first page of the network
            self.assertEqual(r.status, 200)
            self.assertNotIn("Restore network…", r.read().decode())


if __name__ == "__main__":
    unittest.main()
