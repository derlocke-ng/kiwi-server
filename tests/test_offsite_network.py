"""The network backups at a backup server's offsite host, and a network back from there with its login and the recovery key
alone (backlog 473)."""
import io
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

import yaml

from kiwiserver import backup, cli, config, offsite, util
from kiwiserver.util import KiwiError
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")
URL = "https://dav.example.org/kiwi"


class Dav:
    """A WebDAV folder as offsite._open meets it: {name: bytes} in kiwi/network, one user."""
    def __init__(self, files, user="me", password="pw"):
        self.files, self.login, self.asked = files, (user, password), []

    def __call__(self, req, _ctx):
        import base64
        self.asked.append((req.get_method(), req.full_url))
        if req.get_header("Authorization") != "Basic " + base64.b64encode(("%s:%s" % self.login).encode()).decode():
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)
        if req.get_method() == "PROPFIND":
            if req.full_url != URL + "/network/":
                raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
            body = "".join("<d:response><d:href>/kiwi/network/%s</d:href></d:response>" % n for n in [""] + sorted(self.files))
            return io.BytesIO(('<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">%s</d:multistatus>' % body).encode())
        name = req.full_url.rsplit("/", 1)[-1]
        if req.full_url != URL + "/network/" + name or name not in self.files:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
        return io.BytesIO(self.files[name])


@unittest.skipUnless(AGE, "age not installed")
class TestOffsiteNetwork(StoreBase):
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        self.fleet = config.Fleet.load(self.f.path)
        self.data = backup.create_copy(self.fleet)

    def test_it_is_encrypted_whole_and_opens_with_the_recovery_key(self):
        """Its list names the network, its controllers and its version: none of it is readable at the offsite host."""
        wrapped = backup.for_offsite(self.fleet, self.data)
        for seen in (b"MANIFEST", b"secrets.recipients", b"kiwi-server", os.path.basename(self.f.path).encode()):
            self.assertNotIn(seen, wrapped)
        self.assertEqual(backup.from_offsite(wrapped, self.recovery), self.data)
        other = [ln for ln in subprocess.run(["age-keygen"], capture_output=True, text=True).stdout.splitlines() if ln.startswith("AGE-")][0]
        with self.assertRaises(KiwiError) as e:
            backup.from_offsite(wrapped, other)
        self.assertTrue(util.named(e.exception, "copy-key-wrong"))
        stranger = backup.storemod.encrypt_to(backup.storemod.public_of(self.recovery), b"not a network backup")
        with self.assertRaises(KiwiError) as e:
            backup.from_offsite(stranger, self.recovery)
        self.assertTrue(util.named(e.exception, "copy"))

    def test_its_name_says_when_and_nothing_else(self):
        self.assertEqual(backup.offsite_name(0), "19700101T000000Z.age")
        self.assertTrue(backup.OFFSITE_NAME.fullmatch(backup.offsite_name()))

    def test_the_backup_server_keeps_the_newest_three(self):
        here = os.path.join(self.tmp, "remote")
        with mock.patch.object(backup, "REMOTE_DIR", here), mock.patch.object(backup, "OFFSITE_DIR", here + "/offsite"), \
                mock.patch.object(backup, "_ssh", lambda _t, script, data, _r: subprocess.run(["bash", "-c", script], input=data,
                                                                                              capture_output=True, check=True).stdout):
            for day in range(1, 6):
                kept = backup.store_offsite(b"x%d" % day, "t", "2026122%dT030000Z.age" % day)
            os.makedirs(here + "/offsite/elsewhere")
            self.assertEqual(kept, ["2026122%dT030000Z.age" % d for d in (3, 4, 5)])
            self.assertEqual(oct(os.stat(here + "/offsite").st_mode & 0o777), "0o700")
            with self.assertRaises(KiwiError):
                backup.store_offsite(b"x", "t", "../fleet.tar")

    def test_every_backup_server_with_an_offsite_copy_gets_it_whatever_backup_hosts_says(self):
        raw = yaml.safe_load(open(self.f.path))
        raw["hosts"] = {"a": {"role": "node", "node": {"modules": ["backup-server"], "backup-server": {"offsite_url": URL, "offsite_user": "me"}}},
                        "b": {"role": "node", "node": {"modules": ["backup-server"]}}}
        with open(self.f.path, "w") as f:
            yaml.safe_dump(raw, f)
        fleet = config.Fleet.load(self.f.path)
        sent = []
        with mock.patch.object(cli, "fleet_state", lambda _f: {"applied": {"a": 1, "b": 1}}), \
                mock.patch.object(cli.rolesmod, "resolve_settings", self.resolved), \
                mock.patch.object(backup, "store_offsite", lambda data, tgt, name: sent.append((tgt, name, data)) or [name]):
            self.assertEqual(cli.offsite_copies(fleet, self.data, 0, {"a": "core@192.0.2.5"}), [])
        self.assertEqual([(t, n) for t, n, _d in sent], [("core@192.0.2.5", "19700101T000000Z.age")])
        self.assertEqual(backup.from_offsite(sent[0][2], self.recovery), self.data)
        with mock.patch.object(cli, "fleet_state", lambda _f: {"applied": {"b": 1}}):          # (not set up yet: nothing to send to)
            self.assertEqual(cli.offsite_copies(fleet, self.data, 0), [])

    @staticmethod
    def resolved(_role, h, _ms):
        raw = h.role_settings_raw or {}
        h.modules = list(raw.get("modules") or [])
        h.module_settings = {"backup-server": dict(raw.get("backup-server") or {})}

    def test_a_network_back_from_the_offsite_host_alone(self):
        dav = Dav({"20261224T030000Z.age": b"older", "20261225T030000Z.age": backup.for_offsite(self.fleet, self.data), "notes.txt": b"x"})
        into = os.path.join(self.tmp, "back")
        env = {"KIWI_RECOVERY_KEY": self.recovery, "KIWI_OFFSITE_PASSWORD": "pw"}
        with mock.patch.object(offsite, "_open", dav), mock.patch.dict(os.environ, env), mock.patch("sys.stdin", io.StringIO("")):
            rc, out, err = self.run_cli("restore", "--offsite", URL, "--offsite-user", "me", "--list")
            self.assertEqual((rc, out.split()), (0, ["20261225T030000Z.age", "20261224T030000Z.age"]), err)
            rc, out, err = self.run_cli("restore", "--offsite", URL + "/", "--offsite-user", "me", "--into", into)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("fetched the network backup of 20261225T030000Z from the offsite host", out)
        self.assertEqual(util.read_text(os.path.join(into, "fleet.yaml")), util.read_text(self.f.path))
        self.assertIn(("GET", URL + "/network/20261225T030000Z.age"), dav.asked)

    def test_what_the_offsite_host_says_is_said(self):
        for dav, user, key in ((Dav({}), "me", "offsite-none"), (Dav({"x": b""}), "you", "offsite-login")):
            with mock.patch.object(offsite, "_open", dav), self.assertRaises(KiwiError) as e:
                offsite.fetch(URL, user, "pw")
            self.assertTrue(util.named(e.exception, key), e.exception)
        with mock.patch.object(offsite, "_open", Dav({})), self.assertRaises(KiwiError) as e:
            offsite.fetch(URL.replace("/kiwi", "/other"), "me", "pw")
        self.assertTrue(util.named(e.exception, "offsite-none"))
        for bad in ("http://dav.example.org/kiwi", "ftp://x/y", "https:///kiwi", "dav.example.org/kiwi", "sftp://u1:pw@box.example:23/kiwi",
                    "sftp://-oProxyCommand=x/kiwi", "sftp://-f/kiwi", "https://dav.example.org/ki wi", "sftp://box.example/kiwi\nx"):
            with self.assertRaises(KiwiError):
                offsite.where(bad)


class Sftp:
    """ssh-keyscan, ssh-keygen and sftp as offsite.py runs them, against one SFTP account."""
    KEY = "[sftp.example.org]:23 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

    def __init__(self, files, key=KEY):
        self.files, self.key, self.calls = files, key, []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if argv[0] == "ssh-keyscan":
            return subprocess.CompletedProcess(argv, 0, self.key + "\n", "")
        if argv[0] == "ssh-keygen":
            fp = "SHA256:right" if kw["input"].split()[-1] == self.KEY.split()[-1] else "SHA256:other"
            kind = "RSA" if " ssh-rsa " in kw["input"] else "ED25519"
            return subprocess.CompletedProcess(argv, 0, "256 %s [sftp.example.org]:23 (%s)\n" % (fp, kind), "")
        known = next(a.split("=", 1)[1] for a in argv if a.startswith("UserKnownHostsFile="))
        if open(known).read().split()[-1] != self.key.split()[-1]:
            return subprocess.CompletedProcess(argv, 255, "", "Host key verification failed.\n")
        out = []
        for line in kw["input"].splitlines():
            word, *rest = line.split(" ", 1)
            if word == "ls":
                out += ["sftp> " + line] + ["kiwi/network/" + n for n in sorted(self.files)]
            elif word == "get":
                src, dst = [x.strip('"') for x in rest[0].split('" "')]
                with open(dst, "wb") as f:
                    f.write(self.files[src.rsplit("/", 1)[-1]])
        return subprocess.CompletedProcess(argv, 0, "\n".join(out) + "\n", "")


class TestOffsiteSftp(unittest.TestCase):
    URL = "sftp://sftp.example.org:23/kiwi"

    def test_its_host_key_is_shown_and_only_the_confirmed_one_is_taken(self):
        place = Sftp({"20261225T030000Z.age": b"wrapped"})
        self.assertEqual(offsite.host_keys(self.URL, place), [(Sftp.KEY, "SHA256:right (ED25519)")])
        both = Sftp({}, key="[sftp.example.org]:23 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n" + Sftp.KEY)
        self.assertEqual([fp for _l, fp in offsite.host_keys(self.URL, both)][0], "SHA256:right (ED25519)")    # (ED25519 first)
        self.assertEqual(cli.offsite_host_key(self.URL, "SHA256:right", place), Sftp.KEY)
        with self.assertRaises(KiwiError) as e:
            cli.offsite_host_key(self.URL, "SHA256:wrong", place)
        self.assertTrue(util.named(e.exception, "offsite-host-key"))
        self.assertEqual(offsite.fetch(self.URL, "u1", "secret pw", host_key=Sftp.KEY, runner=place), ("20261225T030000Z.age", b"wrapped"))
        argv, kw = place.calls[-1]
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertNotIn("secret pw", " ".join(argv) + kw["input"])           # (only askpass has it, from a file of its own)
        self.assertEqual(argv[-2:], ["--", "u1@sftp.example.org"])
        self.assertEqual(place.calls[0][0][-2:], ["--", "sftp.example.org"])     # (ssh-keyscan: the host is no option)
        for bad in ("-oProxyCommand=x", "-F", "u 1", "u1\nx", ""):            # (a user name that sftp would read as an option)
            asked = len(place.calls)
            with self.assertRaises(KiwiError) as e:
                offsite.fetch(self.URL, bad, "pw", host_key=Sftp.KEY, runner=place)
            self.assertTrue(util.named(e.exception, "offsite-user"), bad)
            self.assertEqual(len(place.calls), asked, bad)                       # (nothing run)
        other = Sftp({"20261225T030000Z.age": b"x"}, key=Sftp.KEY[:-4] + "AAAA")
        with self.assertRaises(KiwiError) as e:
            offsite.fetch(self.URL, "u1", "pw", host_key=Sftp.KEY, runner=other)
        self.assertTrue(util.named(e.exception, "offsite-host-key"))
        with self.assertRaises(KiwiError):
            offsite.fetch(self.URL, "u1", "pw", runner=place)                  # (none confirmed: nothing goes there)

    @unittest.skipUnless(shutil.which("sshd") and shutil.which("sftp") and (os.geteuid() or os.path.isdir("/run/sshd")), "no sshd here")
    def test_a_real_server_says_what_is_wrong(self):
        """A wrong password read "sftp: Connection closed" under the address: `sftp -q` keeps ssh's own words back (Kiwi's trial, 31
        Dec 2026), and a changed host key read the same."""
        d = self.enterContext(tempfile.TemporaryDirectory())
        for n in ("hk", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, n)], check=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with open(os.path.join(d, "conf"), "w") as f:
            f.write("HostKey %s/hk\nPidFile none\nListenAddress 127.0.0.1\nPort %d\nStrictModes no\nPasswordAuthentication yes\n"
                    "KbdInteractiveAuthentication no\nUsePAM no\nSubsystem sftp internal-sftp\n" % (d, port))
        server = subprocess.Popen([shutil.which("sshd"), "-D", "-e", "-f", os.path.join(d, "conf")], stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        for _ in range(200):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        self.enterContext(mock.patch.dict(os.environ, KIWI_SERVER_BIN=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                                                   "bin", "kiwi-server")))
        url, key = "sftp://127.0.0.1:%d/kiwi" % port, lambda n: util.read_text(os.path.join(d, n + ".pub"))
        for name, want, said in (("hk", "offsite-login", "user name and password"), ("other", "offsite-host-key", "another host key")):
            with self.subTest(want), self.assertRaises(KiwiError) as e:
                offsite.names(url, "nobody-here", "wrong pw", host_key=" ".join(key(name).split()[:2]))
            self.assertTrue(util.named(e.exception, want), e.exception)
            self.assertIn(said, str(e.exception))
        server.kill()
        server.wait()
        with self.assertRaises(KiwiError) as e:
            offsite.names(url, "nobody-here", "wrong pw", host_key=" ".join(key("hk").split()[:2]))
        self.assertTrue(util.named(e.exception, "offsite-unreachable"))
        self.assertIn("refused", str(e.exception))                                  # (ssh's reason, not sftp's "Connection closed")

    def test_the_confirmed_key_stays_with_the_restored_network(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        path = os.path.join(d, "fleet.yaml")
        with open(path, "w") as f:
            f.write("# mine\nhosts:\n  lychee:\n    node:\n      backup-server:\n        offsite_url: %s\n        offsite_user: u1\n  other: {}\n" % self.URL)
        cli.keep_offsite_host_key(path, self.URL, Sftp.KEY)
        text = open(path).read()
        self.assertTrue(text.startswith("# mine\n"))
        self.assertEqual(yaml.safe_load(text)["hosts"]["lychee"]["node"]["backup-server"]["offsite_host_key"], Sftp.KEY)


if __name__ == "__main__":
    unittest.main()
