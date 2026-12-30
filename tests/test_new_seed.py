"""Rotate the service secrets: a new seed (docs/design/rotate-seed.md). What derives from it and lives where a machine's apply
does not reach: a desktop's LUKS password and what the answers to it are signed with, a data disk's LUKS key, onion addresses,
the virtual IP's password, a game server's password, the audit log's signatures. And a desktop's own signing key, which no
seed gives: it makes that itself when an enrolment code enrols it (docs/design/clients.md). The desktop here is the real agent's
script with the real curl against the real control page; its disk is a stand-in that takes the passwords in a file."""
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import re
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import desktop_keys  # noqa: E402
from test_api_link import KIWI, PW, WITH_MASTER  # noqa: E402
from test_kiwiserver import Base, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import answers, auditchain, cli, clientagent, config, control as controlmod, controlsync, machineagent, onion, roles as rolesmod, rotate, store as storemod, ui, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

NAME = "desk"


def memory_gone(link):
    """What the control node had open in RAM goes in one moment, as its power does: the store and what is open beside it. (Deleted
    file by file, a thread of the control node that still ran put another one in: "Directory not empty", in CI on 25 Dec 2026.)"""
    ram = os.path.dirname(os.path.realpath(link))
    os.rename(ram, ram + ".gone")
    os.remove(link)
    shutil.rmtree(ram + ".gone")


class Cut(BaseException):
    """The power goes out, or the job is killed."""


class Desktop:
    """A desktop as its install media left it: its agent, and the network's LUKS password on its disk. Not enrolled yet."""
    def __init__(self, test, password):
        self.t = tempfile.mkdtemp(dir=test.tmp)
        self.test, self.said = test, ""
        for d in ("agent", "bin", "run", "state", "anchors", "cut"):
            os.makedirs(os.path.join(self.t, d))
        for p, text in (("agent/salt", "s\n"), ("agent/ca.pem", ""), ("agent/facts.sh", clientagent.FACTS % {"version": clientagent.VERSION}),
                        ("boot_id", "boot-1\n"), ("state/disk.key", password), ("keys", "clevis-key\n%s\n" % password)):
            self.w(p, text, 0o600)
        stubs = {
            "nmcli": "exit 1\n", "update-ca-trust": "exit 0\n", "systemd-run": "exit 0\n", "rpm-ostree": "exit 0\n", "timedatectl": "exit 1\n",
            "logger": 'shift 2; echo "$*" >> %(t)s/logged\n', "flock": "exit 0\n", "flatpak": "exit 1\n", "firefox": "exit 1\n",
            "id": '[ "$1" = -u ] && echo 0 || exec /usr/bin/id "$@"\n',
            "sync": "exit 0\n",
            "mv": self.CUT + 'exec /usr/bin/mv "$@"\n', "rm": self.CUT + 'exec /usr/bin/rm "$@"\n',
            "curl": self.CUT + '/usr/bin/curl "$@"; rc=$?\n' + self.CUT + "exit $rc\n"}
        for name, body in stubs.items():
            self.w("bin/" + name, "#!/bin/bash\n" + body.replace("%(t)s", self.t), 0o755)
        desktop_keys.encrypted_disk(self.w, self.t, self.CUT)
        script = clientagent.SCRIPT % {"dir": self.t + "/agent", "version": clientagent.VERSION, "cil": clientagent.CIL}
        for path, to in (("/var/lib/kiwi-client", "state"), ("/etc/pki/ca-trust/source/anchors", "anchors"),
                         ("/usr/local/share/ca-certificates", "no-certificates"), ("/run/kiwi-client", "run/kiwi-client"),
                         ("/run/kiwi-disk", "run/kiwi-disk"), ("/proc/sys/kernel/random/boot_id", "boot_id"), ("/var/lib/flatpak", "sys/flatpak"),
                         ("/usr/local/sbin/kiwi-killswitchd", "bin/kiwi-killswitchd"), ("/etc/", "sys/etc/")):
            script = script.replace(path, "%s/%s" % (self.t, to))
        test.assertNotIn(" /etc/", script)
        self.w("bin/kiwi-client-agent", script, 0o755)
        facts = self.read("agent/facts.sh")
        self.w("agent/facts.sh", facts.replace("/var/lib/kiwi-client", self.t + "/state"), 0o600)

    # the power goes out before the n-th step (or after a report went out, its answer lost): the agent and all it started end
    CUT = 'if [ -s %(t)s/cut/at ]; then echo x >> %(t)s/cut/seen; [ "$(wc -l < %(t)s/cut/seen)" = "$(cat %(t)s/cut/at)" ] && kill -9 0; fi\n'

    def w(self, p, text, mode=0o644):
        path = os.path.join(self.t, p)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def read(self, p):
        try:
            with open(os.path.join(self.t, p)) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def run(self, cut=0):
        """The agent's minute. `cut`: the power goes out at its n-th step; True when it got that far."""
        self.w("agent/conf", "URL=%s\nNAME=%s\n" % (self.test.url, NAME))
        self.w("cut/at", str(cut) if cut else "")
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(self.t, "cut/seen"))
        r = subprocess.run([os.path.join(self.t, "bin/kiwi-client-agent")], capture_output=True, text=True, timeout=60, start_new_session=True,
                           env={"PATH": self.t + "/bin:/usr/bin:/bin:/usr/sbin", "HOME": self.t, "LC_ALL": "C.UTF-8"})
        if r.returncode == -signal.SIGKILL:
            return True
        self.test.assertEqual(r.returncode, 0, r.stderr)
        return False

    def answer(self):
        return self.read("run/kiwi-client-agent.last").strip()

    def installed(self, script, cut=0):
        """The install script an enrolment code gives, up to where it wrote its keys: what comes after are the agent's own files."""
        part = script[:script.index('if [ -n "$key" ] || ! grep')].replace("/etc/kiwi-client", self.t + "/agent")
        self.test.assertRegex(part, r"\nkey='[0-9a-f]{64} [A-Za-z0-9+/]{122}=='\n")
        part = clientagent.unitsh.PRELUDE + part[part.index("key='"):]
        self.w("cut/at", str(cut) if cut else "")
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(self.t, "cut/seen"))
        r = subprocess.run(["sh", "-eu"], input=part, capture_output=True, text=True, timeout=60, start_new_session=True,
                           env={"PATH": self.t + "/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"})
        if r.returncode != -signal.SIGKILL:
            self.test.assertEqual(r.returncode, 0, r.stderr)

    def public(self, which="sign.pem"):
        """The public half of the signing key it has, "" without one."""
        pem = self.read("agent/" + which)
        return base64.b64encode(desktop_keys.openssl("ec", "-pubout", "-outform", "DER", data=pem.encode())).decode() if pem else ""

    def keys(self):
        """The LUKS passwords its disk takes, beside its Clevis key's."""
        return [k for k in self.read("keys").split() if k != "clevis-key"]


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestDesktop(StoreBase):
    def setUp(self):
        super().setUp()
        self.dir, self.n = os.path.join(self.tmp, "node"), 0
        os.makedirs(self.dir)
        self.start()
        with mock.patch("kiwiserver.setup.free_mesh", lambda *a, **k: "10.141.0.0/16"):
            kind = {"store_keys": "classic"} if "classic" in self._testMethodName else {}
            data = urllib.parse.urlencode(dict(WITH_MASTER, password=PW, again=PW, code=self.c.setup_code(), **kind)).encode()
            opener = urllib.request.build_opener(type("Stay", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *_a, **_k: None}))
            with contextlib.suppress(urllib.error.HTTPError):
                opener.open(self.url + "/setup", data).close()
        self.assertFalse(self.c.locked())
        from kiwiserver import fleettext
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {NAME: {}}), 0o600)
        self.c.save_fleet()
        self.c.store.sync()
        self.enterContext(mock.patch.object(machineagent, "url", lambda *_a: "https://control.test"))
        self.desk = Desktop(self, clientagent.disk_password(self.fleet_now(), NAME))
        self.desk.installed(self.script())

    def script(self):
        """An enrolment code used: the install script the control page gives for it."""
        code = self.c.client_invite(NAME, both=True)[2].rsplit("/", 1)[1]
        with urllib.request.urlopen(self.url + "/api/client/join/" + code, timeout=20) as r:
            return r.read().decode()

    def public_kept(self):
        """The public half that the control node checks the desktop's requests with."""
        return self.fleet_now().pins().get(clientagent.SIGNING % NAME) or ""

    def start(self):
        """The control node starts (again), its secret store closed."""
        from kiwiserver import web
        self.n += 1
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram%d" % self.n),
                                    kiwi_cmd=[sys.executable, "-c", KIWI])
        self.at = time.time()
        self.c.clock = lambda: self.at
        _server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port

    def power_cut(self, back=""):
        """The control node's power goes: what it had in memory is gone, the open secret store and the reports with it. `back`: it
        starts with the disk it had when that copy was made."""
        link = self.c.store.link
        with self.c.answers.steady():           # (its threads end with it: none is in the middle of writing, none writes after)
            memory_gone(link)
            if back:
                shutil.rmtree(self.dir)
                shutil.copytree(back, self.dir, ignore=shutil.ignore_patterns(os.path.basename(link)))
        self.start()
        self.assertTrue(self.c.locked())
        self.assertEqual(self.c.answers.held(), {})
        self.assertTrue(self.c.login(PW))

    def fleet_now(self):
        return config.Fleet.load(self.c.fleet_path)

    def rotate(self, cut=0, at_syncs=False):
        """`kiwi-server rotate NETWORK seed`, its applies a stand-in. `cut`: it ends before the n-th step, a file changed in the
        open store or the store written to the disk (`at_syncs`: only those count); True when it got that far."""
        seen, main, replace, sync, me = [0], cli.main, os.replace, controlmod.storemod.Store.sync, threading.current_thread()

        def step():
            if threading.current_thread() is me:
                seen[0] += 1
                if cut and seen[0] >= cut:          # (nor does what cleans up afterwards change or write anything)
                    raise Cut()

        def moved(a, b):
            if not at_syncs:
                step()
            return replace(a, b)

        def synced(st):
            step()
            return sync(st)
        out = io.StringIO()
        with mock.patch.object(cli, "main", lambda argv=None: 0 if argv[0] == "apply" else main(argv)), \
                mock.patch.object(rotate, "in_place", lambda *_a, **_k: []), mock.patch("os.replace", moved), \
                mock.patch.object(controlmod.storemod.Store, "sync", synced), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                main(["rotate", self.c.fleet_path, "seed"])
            except Cut:
                return True
            except SystemExit as e:
                self.assertIn(e.code, (0, 1, None), out.getvalue())
        self.said = out.getvalue()
        return False

    def minute(self, cut=0):
        self.at = time.time()
        self.c._reported_at.clear()
        return self.desk.run(cut)

    def opens(self, when=""):
        """The LUKS password the control page shows opens the desktop's disk."""
        shown = self.c.desk_password(NAME)
        self.assertIn(shown, self.desk.keys(), "the password on the page does not open the disk" + when)

    def settled(self, when="", code=False):
        """The desktop has its LUKS password of now and what its answers are signed with, and nothing from before is kept.
        `code`: an enrolment code may still be open."""
        fleet = self.fleet_now()
        self.assertEqual(self.desk.answer(), "200", when)
        self.assertEqual(self.desk.read("agent/answers.pub"), answers.public(fleet), when)
        self.c._client_keys()
        self.assertEqual(list(self.c.answers.held()), [clientagent.held_sum(answers.public(fleet))], when)
        self.assertEqual((self.desk.public(), self.desk.read("agent/first"), self.desk.read("agent/sign.next")), (self.public_kept(), "", ""), when)
        want = clientagent.disk_password(fleet, NAME)
        self.assertEqual((self.desk.keys(), self.desk.read("state/disk.key")), ([want], want), when)
        self.assertEqual(self.c.desk_luks(NAME), (want, True), when)
        self.assertEqual(self.c.rotation()["seed_desktops"], [], when)
        self.assertEqual([k for k in fleet.pins() if NAME in k and not k.startswith((".luks/", ".again/", ".signing-key/", "removed/", ".had-disk/") + ((".enrol/",) if code else ()))], [], when)
        self.assertEqual(self.desk.read("state/disk.old"), "", when)

    # ---- a desktop that is on ----------------------------------------------------------------------------------
    def test_only_a_signed_reply_can_retire_the_old_password_on_a_personal_disk(self):
        from kiwiserver import fleettext
        self.minute()
        password = self.desk.keys()[0]
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {NAME: {"install": {"disk_key": "own"}}}), 0o600)
        self.rotate()
        other = os.path.join(self.tmp, "other.pem")
        self.desk.w(other, desktop_keys.pair("other")[0])
        self.assertEqual(self.asks(other, "disk")[0], 403)
        sign = self.c._signed_for

        def wrong(key, what, name, body, nonce=""):
            return sign(key, what, name, body, "earlier" if what == "disk" else nonce)

        with mock.patch.object(self.c, "_signed_for", wrong):
            self.minute()
            self.assertEqual(self.desk.keys(), [password])
        self.assertIn(NAME, self.c.rotation()["disk_waits"])
        self.assertNotIn(password.encode(), self.c._client_profile(NAME)[0])
        self.minute()
        self.assertEqual(self.desk.keys(), [])
        self.assertNotIn(NAME, self.c.rotation().get("disk_waits", {}))
        self.assertNotIn(clientagent.HAD_DISK % NAME, self.fleet_now().pins())
        self.assertFalse(any(k.startswith(NAME + "/client-disk/") for k in self.fleet_now().pins()))
        for f in ("logged", "cryptsetup", "state/disk.old", "state/disk.key", "run/kiwi-client/status"):
            self.assertNotIn(password, self.desk.read(f), f)

    def test_the_new_password_must_be_recorded_before_an_old_one_can_go(self):
        self.minute()
        f = self.fleet_now()
        clientagent.disk_renew(f, NAME)
        key = self.desk.t + "/agent/sign.pem"
        body = ("agent %d\ndisk %s\n" % (clientagent.VERSION, clientagent.disk_sum(clientagent.disk_password(f, NAME)))).encode()
        with mock.patch.object(self.c, "_has_new", lambda *args: None):
            self.assertEqual(self.asks(key, body=body)[0], 200)
            self.assertEqual(self.asks(key, "disk")[0], 403)
        self.assertEqual(self.asks(key, body=body)[0], 200)
        self.assertEqual(self.asks(key, "disk")[0], 200)

    def test_only_the_done_report_for_this_rotation_retires_the_pins(self):
        self.minute()
        f = self.fleet_now()
        clientagent.disk_renew(f, NAME)
        self.desk.w("busy", "yes")
        self.minute()
        shown, _ = self.c.desk_luks(NAME)
        self.assertIn(shown, self.desk.keys())
        self.assertEqual(self.c.desks_behind([NAME]), [NAME])
        self.assertEqual(len(self.desk.keys()), 2)
        report = self.c._desk_facts(NAME)
        self.assertTrue(report["retired"].endswith(" busy"))
        stale = report["retired"].split()[0]
        clientagent.disk_renew(f, NAME)
        sent = ("agent %d\ndisk %s\nretired %s done\n" % (clientagent.VERSION, report["disk"], stale)).encode()
        self.assertEqual(self.asks(self.desk.t + "/agent/sign.pem", body=sent)[0], 200)
        self.assertEqual(len([k for k in f.pins() if k.startswith(NAME + "/client-disk/")]), 2)
        os.remove(self.desk.t + "/busy")
        for _ in range(3):
            self.minute()
        self.settled()

    def test_a_desktop_that_is_on_takes_its_new_password_within_one_report(self):
        self.minute()
        self.settled("before")
        key, password, public = self.desk.read("agent/answers.pub"), self.desk.keys()[0], self.desk.public()
        self.rotate()
        self.assertIn("the desktops take their new LUKS passwords while they are on: desk", self.said)
        self.assertEqual(self.c.rotation()["seed_desktops"], [NAME])
        self.assertIn("Keys from before: desk", json.dumps(ui.rotate_keys({"side": "page"}, self.c.rotation())))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(["rotate", self.c.fleet_path])
        self.assertIn("from before the rotation: desk", out.getvalue())
        self.assertEqual(self.c.desk_luks(NAME), (password, False))
        self.minute()
        self.settled("after")
        self.assertEqual(self.fleet_now().pins()[".luks/dots/" + NAME], "1")
        self.assertRegex(self.desk.keys()[0], r"^%s\Z" % util.TYPED_PASSWORD)
        self.assertNotIn("Keys from before", json.dumps(ui.rotate_keys({"side": "page"}, self.c.rotation())))
        self.assertNotEqual(self.desk.read("agent/answers.pub"), key)
        self.assertNotIn(password, self.desk.keys())
        self.assertEqual(self.desk.public(), public)                          # its signing key has nothing to do with the seed
        logged = self.desk.read("logged")
        self.assertIn("its disk has its new LUKS password", logged)
        self.assertNotIn(self.desk.read("agent/answers.pub"), logged)
        self.assertEqual([v for k, v in self.fleet_now().pins().items() if k.startswith("removed/") and "/client-disk/" in k], [password])     # set aside, not gone

    def asks(self, pem, what="report", answers=None, body=b"os Test\n"):
        """(status, text) of a request signed with this private key (a path)."""
        body = body if what == "report" else None
        head = desktop_keys.headers(pem, what, NAME, int(self.at), answers or self.desk.read("agent/answers.pub"), body)
        return self.sent(what, body, head)

    def sent(self, what, body, head):
        req = urllib.request.Request(self.url + "/api/client/" + what, data=body, headers=dict(head, **{"X-Kiwi-Orders": "1"}))
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()

    def test_only_the_desktops_own_signing_key_counts(self):
        """Neither what derives from the seed nor what the control node keeps signs a request; one that is refused changes
        nothing: the LUKS passwords from before are kept."""
        self.minute()
        key, other = self.desk.read("agent/answers.pub"), os.path.join(self.tmp, "other.pem")
        self.desk.w(other, desktop_keys.pair("other")[0])
        self.rotate()
        self.c._client_keys()                       # (the new pair for its answers is made when it hears of a desktop next)
        fleet = self.fleet_now()
        pins, facts = fleet.pins(), self.c._desk_facts(NAME)
        body = ("os Other\ndisk %s\n" % clientagent.disk_sum(clientagent.disk_password(fleet, NAME))).encode()
        for held in (key, answers.public(fleet)):
            for what in ("report", "profile", "agent"):
                code, text = self.asks(other, what, held, body)
                self.assertEqual((code, "the signature is not this client's" in text), (403, True), what)
                head = dict(desktop_keys.headers(other, what, NAME, int(self.at), held, body if what == "report" else None),
                            **{"X-Kiwi-Sign": hashlib.sha256(held.encode()).hexdigest()})
                self.assertEqual(self.sent(what, body if what == "report" else None, head)[0], 403, what)
        self.assertEqual((self.fleet_now().pins(), self.c._desk_facts(NAME)), (pins, facts))
        self.opens()
        self.minute()
        self.settled()
        # its own, but it checks the answers with a key that counts no more: told so, instead of answers it refuses
        code, text = self.asks(os.path.join(self.desk.t, "agent", "sign.pem"), "profile", key)
        self.assertEqual((code, "enrol it again" in text), (403, True))

    def test_a_network_restored_from_before_the_last_rotation_names_the_desktop(self):
        """It checks the answers with a key the network does not have, and its disk takes a LUKS password the network does not know:
        its row says so everywhere, and an enrolment code brings it back."""
        self.minute()
        self.rotate()
        self.minute()
        self.c.store.sync()
        backup = os.path.join(self.tmp, "backup")
        shutil.copytree(self.dir, backup, ignore=shutil.ignore_patterns(os.path.basename(self.c.store.link)))
        self.rotate()
        self.minute()
        self.settled("before the restore")
        self.power_cut(back=backup)
        self.minute()
        self.assertIn("403 ", self.desk.answer())
        (row,) = [r for r in self.c.clients() if r["name"] == NAME]
        self.assertIs(row["enrol"], True)
        self.assertEqual(clientagent.enrol_words(row)[0], "Enrol it again")
        shown, takes = self.c.desk_luks(NAME)
        self.assertEqual((takes, shown in self.desk.keys()), (False, False))
        self.assertIn("may not open its disk", json.dumps(ui.desktop_place({"name": NAME, "report": row, "block": {}, "luks": shown, "luks_waits": True})))
        self.rotate()                                       # a new seed does not reach it either
        self.minute()
        self.assertIs([r for r in self.c.clients() if r["name"] == NAME][0].get("enrol"), True)
        self.desk.installed(self.script())
        self.minute()
        self.minute()
        self.assertNotIn("enrol", [r for r in self.c.clients() if r["name"] == NAME][0])
        self.opens()
        self.settled("after")
        self.assertEqual(self.desk.read("state/disk.old"), "")          # (the network never had it: the desktop's own note was enough)

    def test_a_desktop_removed_counts_no_more_nor_does_its_code(self):
        self.minute()
        self.desk.installed(self.script())
        password = self.desk.keys()[0]
        self.fleet_now().name_is_free("desktop", NAME)              # (what Remove does; one of its name is added again)
        self.minute()
        self.assertIn("403 ", self.desk.answer())
        self.assertIn("not enrolled here", self.desk.answer())
        self.assertIn("its enrolment code is used up or too old", self.desk.read("logged"))
        self.assertEqual(self.public_kept(), "")
        self.assertNotEqual(clientagent.disk_password(self.fleet_now(), NAME), password)

    def test_a_new_seed_ends_the_enrolment_codes_that_are_out(self):
        """A code made before a rotation of the service secrets, on a stick in a drawer say, enrolled a desktop after it."""
        code = self.c.client_invite(NAME, both=True)[2].rsplit("/", 1)[1]
        self.rotate()
        self.assertIsNone(self.c.client_code_ca(clientagent.code_id(code)))
        with self.assertRaises(urllib.error.HTTPError) as got:
            urllib.request.urlopen(self.url + "/api/client/join/" + code, timeout=20).close()
        self.assertEqual(got.exception.code, 410)
        self.assertTrue(self.script())          # (one made after it is good)

    def test_a_desktop_whose_disk_never_had_the_networks_password(self):
        """Encrypted by its person, or not at all: its profile counts as applied, nothing waits."""
        for lsblk, theirs in (("echo '/dev/vda3 crypto_LUKS'\n", "their-own-words"), ("exit 0\n", "")):
            with self.subTest(theirs or "not encrypted"):
                self.desk = Desktop(self, clientagent.disk_password(self.fleet_now(), NAME))
                self.desk.installed(self.script())
                self.desk.w("bin/lsblk", "#!/bin/bash\n" + lsblk, 0o755)
                self.desk.w("keys", theirs + "\n")
                self.minute()
                self.rotate()
                self.minute()
                self.assertEqual(self.desk.answer(), "200")
                self.assertEqual(self.desk.read("agent/answers.pub"), answers.public(self.fleet_now()))
                self.assertEqual(self.desk.read("state/profile.sum").strip(), self.c._client_profile(NAME)[1])
                self.assertEqual(self.desk.keys(), theirs.split())
                self.assertEqual(self.c.rotation()["seed_desktops"], [])

    # ---- its signing key: made by the desktop when an enrolment code enrols it -----------------------------------
    def test_an_enrolment_code_makes_a_new_pair_and_the_one_before_counts_until_then(self):
        self.minute()
        self.settled()
        public, pem = self.desk.public(), os.path.join(self.tmp, "before.pem")
        self.desk.w(pem, self.desk.read("agent/sign.pem"))
        script = self.script()
        one_time = re.search(r"\nkey='([0-9a-f]+) ", script).group(1)
        self.assertNotIn("PRIVATE", script)
        self.assertEqual(self.asks(pem, "profile")[0], 200)                   # nothing changes before the new one is there
        self.desk.installed(script)
        self.minute()
        self.settled()
        self.assertNotEqual(self.desk.public(), public)
        self.assertEqual(self.asks(pem, "profile")[0], 403)
        self.assertIn("the desktop %s is enrolled" % NAME, json.dumps(self.c.audit_log(50)) if hasattr(self.c, "audit_log") else
                      util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        kept = json.dumps(self.fleet_now().pins())
        for private in (one_time, self.desk.read("agent/sign.pem").splitlines()[1]):
            self.assertNotIn(private, kept)                                      # used up; and the private half never left it

        # the one-time key again, with another pair: used up. The pair that counts, again (its answer went missing): fine
        def first(which, sign=one_time):
            return self.sent("first-key", which.encode(), {"X-Kiwi-Client": NAME, "X-Kiwi-Sign": clientagent.first_signature(sign, NAME, which)})
        self.assertEqual(first(desktop_keys.pair("other")[1])[0], 410)
        self.assertEqual(first(self.desk.public())[0], 200)
        self.assertEqual(self.public_kept(), self.desk.public())

    def test_a_one_time_key_that_does_not_count(self):
        def first(name, public, sign):
            return self.sent("first-key", public.encode(), {"X-Kiwi-Client": name, "X-Kiwi-Sign": sign})[0]
        public = desktop_keys.pair("other")[1]
        good = re.search(r"\nkey='([0-9a-f]+) ", self.script()).group(1)           # (it ends the one of setUp)
        sign = clientagent.first_signature(good, NAME, public)
        self.assertEqual(first(NAME, public, clientagent.first_signature("0" * 64, NAME, public)), 410)
        self.assertEqual(first(NAME, desktop_keys.pair("third")[1], sign), 410)             # signed for another pair
        self.assertEqual(first("laptop", public, sign), 410)
        self.assertEqual(first(NAME, "not a key", sign), 400)
        self.at += 25 * 3600                                                         # a day later
        self.assertEqual(first(NAME, public, sign), 410)
        self.at -= 25 * 3600
        self.assertEqual(self.public_kept(), "")
        self.minute()                                                                # its code of setUp is over: said, and why
        self.assertIn("410 this enrolment code is used up", self.desk.answer())
        self.minute()
        self.assertIn("no signing key: this computer needs an enrolment code", self.desk.answer())
        self.assertEqual(first(NAME, public, sign), 200)

    def test_a_new_seed_ends_an_enrolment_that_is_not_through(self):
        self.rotate()
        self.minute()
        self.assertIn("410 ", self.desk.answer())
        self.desk.installed(self.script())
        self.minute()
        self.minute()
        self.assertEqual(self.desk.answer(), "200")
        self.assertEqual(self.desk.public(), self.public_kept())

    def test_the_power_cut_at_every_step_of_an_enrolment(self):
        """The desktop's, the control node's with it now and then: it ends with one pair on both sides, or the one it had."""
        self.minute()
        for n in range(1, 80):
            when, before = " (cut at step %d)" % n, self.desk.public()
            self.desk.installed(self.script())
            if n % 2:
                self.power_cut()                                # (between the code and the first contact)
            cut = self.minute(cut=n)
            self.assertIn(self.public_kept(), (before, self.desk.public("sign.next"), self.desk.public()), when)
            if not cut:
                break
            if n % 3 == 0:
                self.power_cut()
            self.minute()
            self.settled(when)
            self.assertNotEqual(self.desk.public(), before, when)
        self.assertGreater(n, 6)

    def test_the_power_cut_while_the_enrolment_code_is_put_in_place(self):
        self.minute()
        for n in range(1, 10):
            before = self.desk.public()
            script = self.script()
            self.desk.installed(script, cut=n)
            seen = len(self.desk.read("cut/seen").split())
            self.minute()
            self.settled(" (cut at step %d)" % n, code=True)  # with the new pair, or still with the one it had
            if seen < n:
                break
        self.assertGreater(n, 3)
        self.assertNotEqual(self.desk.public(), before)

    # ---- more than one new password --------------------------------------------------------------------------------
    def drops(self, what):
        """The desktop's connection drops: its second report of a minute ("again") or its request for the profile."""
        curl = self.desk.read("bin/curl") if not hasattr(self, "curl") else self.curl
        self.curl = curl
        test = {"again": '[ -n "$KIWI_AGENT_AGAIN" ] && exit 7\n', "profile": 'case "$*" in *api/client/profile*) exit 7 ;; esac\n', "": ""}[what]
        self.desk.w("bin/curl", curl.replace("#!/bin/bash\n", "#!/bin/bash\n" + test, 1), 0o755)

    def test_a_second_new_password_before_the_desktop_said_it_has_the_first(self):
        for again in ("rotation", "New LUKS password"):
            with self.subTest(again):
                self.drops("")
                self.minute()
                self.settled()
                p0 = self.desk.keys()[0]
                self.rotate()
                self.drops("again")
                self.minute()                                   # it takes P1 and cannot say so
                p1 = [k for k in self.desk.keys() if k != p0]
                self.assertEqual(len(p1), 1)
                self.opens()
                if again == "rotation":
                    self.rotate()
                else:
                    clientagent.disk_renew(self.fleet_now(), NAME)
                    self.c.store.sync()
                self.opens()
                self.drops("profile")                           # its report gets through, its new profile does not
                self.minute()
                self.assertEqual(self.desk.keys(), p1)
                self.opens()
                self.power_cut()                                # the control node has no report of it any more
                self.assertEqual(self.c.desk_luks(NAME), (p1[0], False))
                self.drops("")
                self.minute()
                self.settled()

    def test_a_report_between_the_pins_and_the_new_seed(self):
        self.minute()
        save, fired = rotate._save, []

        def saved(fleet, state):
            save(fleet, state)
            if not fired and (state.get("seed") or {}).get("done") == []:
                fired.append(1)
                self.minute()                                   # the desktop's minute falls between the pins and the new seed
        with mock.patch.object(rotate, "_save", saved):
            self.rotate()
        self.assertTrue(fired)
        self.opens()
        self.power_cut()
        self.opens()
        self.minute()
        self.settled()

    def test_the_store_closes_while_a_report_is_on_its_way(self):
        """A person locks the store while a desktop's report makes the pairs ready: no private half stays open in RAM, and no
        folder stands where the store's link belongs."""
        self.minute()
        fleet, answers, link = self.fleet_now(), self.c.answers, self.c.store.link
        put, there, on, closer = answers._put, threading.Event(), threading.Event(), None

        def slowly(*a, **kw):
            there.set()
            on.wait(1)                      # (Lock is pressed here)
            return put(*a, **kw)
        state = answers._state()
        answers._hold(dict(state, before=[os.path.join(self.dir, "control", "none")]))       # (so that ready has something to write)
        report = threading.Thread(target=lambda: answers.ready(fleet), daemon=True)
        with mock.patch.object(answers, "_put", slowly):
            report.start()
            self.assertTrue(there.wait(20))
            closer = threading.Thread(target=self.c.lock_store, daemon=True)
            closer.start()
            closer.join(0.3)
            on.set()
            report.join(20)
            closer.join(20)
        self.assertTrue(self.c.locked())
        self.assertEqual(answers.held(), {})
        self.assertFalse(os.path.lexists(link))
        with self.assertRaises(KiwiError):          # one that comes after it
            answers.ready(fleet)
        self.assertEqual(answers.held(), {})
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(self.c.login(PW))
        self.opens()

    # ---- one that is off ---------------------------------------------------------------------------------------
    def test_a_desktop_that_was_off_for_a_week_and_two_rotations(self):
        self.minute()
        password = self.desk.keys()[0]
        self.rotate()
        self.power_cut()                    # (the control node started since: it has no report of the desktop any more)
        self.rotate()
        self.at += 7 * 86400
        self.assertEqual(self.c.desk_luks(NAME), (password, False))       # what opens its disk meanwhile
        self.assertEqual(self.c.rotation()["seed_desktops"], [NAME])
        self.minute()
        self.settled()

    # ---- a cut at every step -----------------------------------------------------------------------------------
    def all_cuts(self, power=False):
        """The rotation cut at its n-th step, for every n; then the desktop's minute, then the rotation again. Returns the steps."""
        self.minute()
        for n in range(1, 80):
            when = " (cut at step %d)" % n
            cut = self.rotate(cut=n, at_syncs=power)
            if cut and power:
                self.power_cut()
            self.opens(when)
            self.minute()                   # the desktop is on meanwhile
            self.assertEqual(self.desk.answer(), "200", when)
            self.opens(when)
            if not cut:
                break
            self.rotate()
            self.opens(when)
            self.minute()
            self.settled(when)
            self.assertFalse(os.path.exists(self.fleet_now().resolve_path("secrets/seed.old")), when)
        self.settled()
        return n - 1

    def test_the_rotation_killed_at_every_step(self):
        self.assertGreater(self.all_cuts(), 12)

    def test_the_control_nodes_power_cut_at_every_step_of_the_rotation(self):
        """(What it changed in the open store since it wrote that to the disk is gone: only those moments differ.)"""
        self.assertGreater(self.all_cuts(power=True), 3)

    def test_the_control_nodes_power_cut_after_the_desktop_took_what_was_there(self):
        """The rotation killed in the steps up to the store's write to the disk (the pins, the note of the rotation, the old and
        the new seed, the desktops' next passwords), the desktop's minute (its second report is lost), then the power."""
        for n in range(1, 8):
            when = " (cut at step %d)" % n
            self.drops("")
            self.minute()
            self.settled(when)
            cut = self.rotate(cut=n)
            self.drops("again")
            self.minute()
            self.power_cut()
            self.opens(when)
            self.drops("")
            self.minute()
            self.assertEqual(self.desk.answer(), "200", when)
            self.opens(when)
            self.assertTrue(cut, when)
            self.rotate()
            self.opens(when)
            self.minute()

    def test_the_desktops_power_cut_at_every_step_of_its_change(self):
        self.minute()
        for n in range(1, 80):
            when = " (cut at step %d)" % n
            self.rotate()
            cut = self.minute(cut=n)
            self.opens(when)
            self.assertIn(self.desk.read("state/disk.key"), self.desk.keys(), when)
            if not cut:
                break
            self.power_cut() if n % 3 == 0 else None        # (and the control node's with it, now and then)
            self.opens(when)
            self.minute()
            self.opens(when)
            self.minute()
            self.settled(when)
        self.assertGreater(n, 12)

    # ---- the pair that signs the answers to it (answers.py) ----------------------------------------------------------
    def works(self, when=""):
        """The desktop takes a profile and an order: what answers it signs with the pair it knows."""
        with open(os.path.join(self.desk.t, "logged"), "w"):
            pass
        self.desk.w("state/profile.sum", "")
        order = self.c.order(NAME, "profile", user="admin")
        self.minute()
        self.assertEqual(self.desk.answer(), "200", when)
        logged = self.desk.read("logged")
        self.assertIn("its profile is applied", logged, when)
        self.assertIn("order %s from the control node: profile: exit 0" % order["id"], logged, when)
        self.assertNotIn("not signed", logged, when)

    def opens_answers(self, identity):
        """What this key opens of the pairs' files, this node's own and the store's."""
        got = [self.c.answers._read(identity, path) for path in (self.c.answers.own, self.c.answers.file)]
        self.assertEqual(got[0], got[1])
        return sorted(got[0]["keys"]) if got[0] else None

    def starts_again(self, *passwords):
        """The control node's power goes and comes back: the passwords that open it then."""
        memory_gone(self.c.store.link)
        self.start()
        return [p for p in passwords if self.c.login(p)]

    def new_recovery(self):
        """A new recovery key as the page puts it in place."""
        key = self.c.recovery_key()
        self.assertTrue(self.c.recovery_set(PW, typed=key[-8:]))
        return key

    def test_a_controller_carries_the_private_half_and_cannot_use_it(self):
        self.minute()
        secret, public = storemod.keygen(self.c.store.pq())
        self.c.store.add("laptop", public)
        self.works()
        self.c.store.sync()
        self.assertIn(b"answers.age", storemod.decrypt_file(secret, self.c.store.file))         # it opens the store ...
        self.assertIsNone(self.opens_answers(secret))                                           # ... and not this
        now = [clientagent.held_sum(answers.public(self.fleet_now()))]
        self.assertEqual(self.opens_answers(self.c._password_key(PW)), now)
        self.assertNotIn(b"PRIVATE", util.read_bytes(self.c.answers.file) + util.read_bytes(self.c.answers.own)
                         + util.read_bytes(self.fleet_now().resolve_path("secrets/pins.json")))

    def test_the_pair_is_never_written_in_the_clear(self):
        """The store's list of keys is empty (a file cut short): nothing is written, not a file everybody can read."""
        self.minute()
        was = util.read_bytes(self.c.answers.file)
        with mock.patch.object(type(self.c.store), "ways", lambda s: []):
            with self.assertRaisesRegex(util.KiwiError, "nobody could open it"):
                self.c.answers.write_for()
        self.assertEqual(util.read_bytes(self.c.answers.file), was)

    def test_the_pair_from_before_stays_until_the_last_desktop_has_the_new_one(self):
        from kiwiserver import fleettext
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {NAME: {}, "late": {}}), 0o600)
        self.c.save_fleet()
        fleet = self.fleet_now()
        fleet.change_pins(lambda pins: pins.update({clientagent.SIGNING % "late": desktop_keys.pair("late")[1]}))
        self.minute()
        before = answers.public(fleet)
        self.rotate()
        self.minute()
        self.assertNotEqual(answers.public(fleet), before)
        self.assertEqual(self.desk.read("agent/answers.pub"), answers.public(fleet))
        self.assertEqual(self.c.rotation()["seed_desktops"], ["late"])
        self.power_cut()
        self.assertEqual(set(self.c.answers.held()), {clientagent.held_sum(x) for x in (before, answers.public(fleet))})
        fleet.name_is_free("desktop", "late")               # (what Remove does)
        self.works()
        self.c._client_keys()
        self.assertEqual(list(self.c.answers.held()), [clientagent.held_sum(answers.public(fleet))])

    def test_the_power_cut_at_every_step_of_a_new_password_for_the_control_node(self):
        """Whichever password the control node has then: it signs with the pair the desktops know."""
        self.minute()
        now, replace, public = PW, os.replace, answers.public(self.fleet_now())
        recovery = self.new_recovery()
        for n in range(1, 40):
            seen, new, me = [0], "another long password %d" % n, threading.current_thread()

            def moved(a, b):
                if threading.current_thread() is me:
                    seen[0] += 1
                    if seen[0] >= n:
                        raise Cut()
                return replace(a, b)
            with mock.patch("os.replace", moved), mock.patch.object(self.c, "arm_auto"), contextlib.suppress(Cut):
                self.c.change_password(now, new)
            into = self.starts_again(now, new)
            if not into:                        # (between the two writes of the store, as before: the recovery key sets one)
                self.assertTrue(self.c.reset_password(recovery, new))
                into = [new]
            now = into[-1]
            self.works(" (cut at step %d)" % n)
            self.assertEqual(self.desk.read("agent/answers.pub"), public)
            if seen[0] < n:
                break
        self.assertGreater(n, 5)
        self.assertEqual(now, new)

    def test_a_controller_gives_the_control_node_another_password(self):
        """What it cannot open it cannot encrypt for the new password: the control node does, before it closes."""
        self.minute()
        public = answers.public(self.fleet_now())
        for power in (False, True):
            with self.subTest("the power goes before the login" if power else "the login comes at once"):
                secret, other = storemod.keygen(self.c.store.pq())
                self.c.store.add("laptop%d" % power, other)
                self.c.store.sync()
                away, new = os.path.join(self.tmp, "laptop%d" % power), "from the laptop %d" % power
                os.makedirs(os.path.join(away, "control"))
                for f in ("secrets.age", "secrets.recipients"):
                    shutil.copy(os.path.join(self.dir, f), away)
                with mock.patch.dict(os.environ, KIWI_STORE_RAM=os.path.join(self.tmp, "ram-laptop%d" % power)):
                    there = controlmod.Control(os.path.join(away, "fleet.yaml"), run_dir=os.path.join(self.tmp, "run-laptop%d" % power))
                    there.store.unlock(secret)
                    self.assertEqual(there.answers.held(), {})
                    there.set_password(new)
                    there.store.lock()
                for f in ("secrets.age", "secrets.recipients", "control/salt"):
                    shutil.copy(os.path.join(away, f), os.path.join(self.dir, f))
                for f in controlmod.FLEET_FILES:            # (a controller sends them encrypted for the same keys)
                    path = self.c._fleet_file(f)
                    if os.path.isfile(path):
                        util.write_bytes(path + ".age", storemod.encrypt_bytes(self.c.store.recipients, util.read_bytes(path)), 0o600)
                self.assertEqual(self.c.reload_if_pushed(), "locked")
                if power:
                    self.start()
                self.assertTrue(self.c.login(new))
                self.works()
                self.assertEqual(answers.public(self.fleet_now()), public)
                self.assertEqual(self.starts_again(new), [new])
                self.works(" (and after a restart)")

    def test_the_recovery_key_opens_it_and_a_new_recovery_key_too(self):
        self.minute()
        new = self.new_recovery()
        self.assertEqual(self.opens_answers(new), sorted(self.c.answers.held()))
        self.assertEqual(self.starts_again(), [])
        self.assertTrue(self.c.reset_password(new, "a password after the reset"))
        self.works()
        self.assertEqual(self.opens_answers(new), sorted(self.c.answers.held()))

    def test_a_new_password_never_encrypts_the_pair_for_a_controller(self):
        """Between the control node's old key and its new one the store had none for it, and the file was for everybody."""
        self.minute()
        _secret, laptop = storemod.keygen(self.c.store.pq())
        self.c.store.add("laptop", laptop)
        told, encrypt, old, listed = [], storemod.encrypt_to, self.c._password_key(PW), []
        set_ways = storemod.Store._set_ways

        def report(store, ways, *a):                # (a desktop's report after every change of the store's keys)
            got = set_ways(store, ways, *a)
            listed.append([n for n, _k in ways])
            self.c.answers.ready(self.fleet_now())
            return got
        with mock.patch.object(storemod, "encrypt_to", lambda to, data: (told.append(list(to)) if b"PRIVATE" in data else None) or encrypt(to, data)), \
                mock.patch.object(storemod.Store, "_set_ways", report), mock.patch.object(self.c, "arm_auto"):
            self.c.change_password(PW, "another long password")
        self.assertTrue(told and listed)
        self.assertEqual([to for to in told if laptop in to], [])
        self.assertEqual([names for names in listed if "control" not in names], [])
        self.assertIsNotNone(self.opens_answers(self.c._password_key("another long password")))
        self.assertIsNone(self.opens_answers(old))
        self.works()

    def pushed(self, name, change):
        """A controller's push, by the control node's own API: `change(its store, its fleet)` before it."""
        secret, public = storemod.keygen(self.c.store.pq())
        self.c.store.add(name, public)
        self.c._saved = {n: "" for n in self.c._saved}      # (encrypted anew, for this one too)
        self.c.save_fleet()
        self.c.store.sync()
        away = os.path.join(self.tmp, name)
        os.makedirs(os.path.join(away, "control"))
        for f in controlsync.ON_NODE:
            if os.path.isfile(os.path.join(self.dir, f)):
                shutil.copy(os.path.join(self.dir, f), os.path.join(away, f))
        base = controlsync.node_digest(self.dir)
        with mock.patch.dict(os.environ, KIWI_STORE_RAM=os.path.join(self.tmp, "ram-" + name)):
            there = controlmod.Control(os.path.join(away, "fleet.yaml"), run_dir=os.path.join(self.tmp, "run-" + name))
            there._open(secret)
            self.assertEqual(there.answers.held(), {})
            change(there)
            there.save_fleet()
            there.store.sync()
            files = {f: util.read_bytes(os.path.join(away, f)) for f in controlsync.ON_NODE if os.path.isfile(os.path.join(away, f))}
            there._close()
        self.assertTrue(self.c.replace(base, files, name))

    def test_a_controller_cannot_put_its_own_pair_in_place(self):
        """It has the public keys of who can open the file, and writes the store: it made a pair of its own, encrypted it for the
        control node and noted it as the one of now, and could sign for every desktop."""
        self.minute()
        public = answers.public(self.fleet_now())
        pem, half = answers.pair()
        mine = clientagent.held_sum(half)

        def change(there):
            fleet = config.Fleet.load(there.fleet_path)
            ways = dict(there.store.ways())
            data = {"keys": {mine: pem}, "now": "%s %s" % (fleet.seed_id(), half), "for": ""}
            util.write_bytes(there.answers.file, storemod.encrypt_to([ways["control"], ways["recovery"]], json.dumps(data).encode()), 0o600)
            fleet.change_pins(lambda pins: pins.update({answers.PIN: data["now"], answers.OLD % (NAME, mine): mine}))
        self.pushed("laptop", change)
        for when in ("", " (and after a restart)"):
            self.assertNotIn(mine, self.c.answers.held(), when)
            self.assertEqual(answers.public(self.fleet_now()), public, when)
            self.works(when)
            self.assertEqual(self.desk.read("agent/answers.pub"), public, when)
            self.power_cut()
        self.assertEqual(self.opens_answers(self.c._password_key(PW)), [clientagent.held_sum(public)])
        self.assertIn("another key for the answers to desktops: not taken", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))

    def test_a_profile_with_another_pair_is_not_signed(self):
        """The push came between the look at the pairs and the profile."""
        self.minute()
        key = next(iter(self.c.answers.held()))
        body = self.c._client_profile(NAME)[0]
        self.assertTrue(self.c._signed_for(key, "profile", NAME, body)[0])
        other = body.replace(answers.public(self.fleet_now()).encode(), answers.pair()[1].encode())
        self.assertNotEqual(other, body)
        self.assertEqual(self.c._signed_for(key, "profile", NAME, other), (None, "its profile cannot be given out now"))

    def test_the_pair_is_not_lost_with_one_of_its_files(self):
        self.minute()
        public = answers.public(self.fleet_now())
        for gone in ("own", "store"):
            for how in ("missing", "broken"):
                with self.subTest("%s: %s" % (gone, how)):
                    path = {"own": self.c.answers.own, "store": self.c.answers.file}[gone]
                    if how == "missing":
                        os.remove(path)
                    else:
                        util.write_bytes(path, b"age-encryption.org/v1\nnot this\n", 0o600)
                    self.c.store.sync()
                    self.power_cut()
                    self.works()
                    self.assertEqual(answers.public(self.fleet_now()), public)
                    self.assertEqual(self.opens_answers(self.c._password_key(PW)), [clientagent.held_sum(public)])
                    os.remove(self.c.answers.own)               # (both are whole again: either one is enough)
                    self.power_cut()
                    self.works()

    def test_a_file_that_did_not_open_is_tried_again(self):
        """age failed at one login (no memory, say): a new pair is made, and the next login brings the one the desktop knows."""
        self.minute()
        public = answers.public(self.fleet_now())
        with mock.patch.object(answers.Answers, "_read", staticmethod(lambda *_a: None)):
            self.power_cut()
            self.c._client_keys()
        now = answers.public(self.fleet_now())
        self.assertNotEqual(now, public)
        self.minute()
        self.assertNotEqual(self.desk.answer(), "200")          # (it checks the answers with a key that is not here)
        self.power_cut()
        self.works()
        self.assertEqual(self.desk.read("agent/answers.pub"), now)
        self.assertEqual(self.c.answers._before(), [])
        self.c._client_keys()
        self.assertEqual(list(self.c.answers.held()), [clientagent.held_sum(now)])

    def test_a_network_backup_from_before_a_new_seed(self):
        """The store is the one from before, the desktop has the pair of after: this node's own file has both."""
        self.minute()
        self.c.save_fleet()
        self.c.store.sync()
        kept = {f: util.read_bytes(os.path.join(self.dir, f)) for f in controlsync.ON_NODE if os.path.isfile(os.path.join(self.dir, f))}
        self.rotate()
        self.minute()
        after = self.desk.read("agent/answers.pub")
        self.assertEqual(after, answers.public(self.fleet_now()))
        memory_gone(self.c.store.link)
        for f, data in kept.items():
            util.write_bytes(os.path.join(self.dir, f), data, 0o600)
        self.start()
        self.assertTrue(self.c.login(PW))
        self.works()

    @unittest.skipUnless(storemod.pq_possible(), "age 1.3 or later is not here")
    def test_a_classic_store_moved_to_hybrid_keys(self):
        self.minute()
        self.assertFalse(self.c.store.pq())
        public = answers.public(self.fleet_now())
        with mock.patch.object(storemod.Store, "move_pq", side_effect=KiwiError("no")), self.assertRaises(KiwiError):
            self.c.keys_move(PW, typed=self.c.keys_move_key()[-8:])
        self.works(" (after a move that did not work)")
        self.power_cut()
        self.works(" (and after a restart)")
        with mock.patch.object(self.c, "arm_auto"):
            self.c.keys_move(PW, typed=self.c.keys_move_key()[-8:])
        self.works(" (after the move)")
        self.power_cut()
        self.works(" (and after a restart)")
        self.assertEqual(answers.public(self.fleet_now()), public)


class TestMachinesAndTheRest(Base):
    """What else derives from the seed and would be cut off."""
    def test_a_game_servers_password_keeps_its_value(self):
        """One generated secret for each server (generate_each): the people who play there have it."""
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        node = {"modules": ["vpn-client", "games"], "vpn_ip": "10.8.0.25", "vpn-client": {"wireguard_config": "secrets/wg.conf"},
                "games": {"servers": {"abio": {"game": "abiotic-factor"}, "abio2": {"game": "abiotic-factor"}}}}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {"role": "node", "node": node}}})
        ms, roles = cli.modset(f), rolesmod.discover()

        def loaded():                   # (as `kiwi-server rotate` loads it)
            fleet = config.Fleet.load(f.path)
            rolesmod.resolve_settings(roles["node"], fleet.hosts["fig"], ms)
            return fleet

        def passwords():
            return dict(loaded().hosts["fig"].module_settings["games"]["server_passwords"])
        before = passwords()
        self.assertEqual(len(set(before.values())), 2)
        self.assertTrue(all(before.values()))
        with mock.patch.object(rotate, "in_place", lambda *_a, **_k: []):
            rotate.seed(loaded(), ms, lambda n: 0, say=lambda _x: None)
        self.assertEqual(passwords(), before)
        self.assertIn("games.server_passwords", json.dumps(rotate.plan(loaded(), ms=ms)))

    def world(self):
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        node = {"modules": ["vpn-client", "onion"], "vpn_ip": "10.8.0.25", "vpn-client": {"wireguard_config": "secrets/wg.conf"},
                "onion": {"services": {"chat": {"clients": ["annas-phone"]}, "wiki": {"round": 2}}}}
        return self.fleet({"defaults": self.base_defaults(), "hosts": {
            "fig": {"role": "node", "node": node, "mounts": ["LABEL=data /srv/data xfs"]},
            "lime": {"role": "node", "node": dict(node, modules=["vpn-client"], vpn_ip="10.8.0.26", onion={},
                                                  vip={"address": "192.168.1.250/24"})}}})

    def derived(self, f):
        """{what: its value} for everything somebody or something outside a machine's apply holds."""
        f = config.Fleet.load(f.path)
        fig = f.hosts["fig"]
        return {"data disk": f.derive_secret(fig.hostname, "disk", "/srv/data"),
                "virtual IP": f.derive_secret("192.168.1.250", "vip", "password", length=8),
                "salt": clientagent.salt(f),
                "chat's address": onion.service_key(f, "fig", "chat"), "chat's client key": onion.client_key(f, "fig", "chat", "annas-phone"),
                "wiki's address": onion.service_key(f, "fig", "wiki", 2)}

    def ms(self):
        return types.SimpleNamespace(modules={}, get=lambda _n: None)

    def test_what_others_hold_keeps_its_value(self):
        f = self.world()
        before, wiki3 = self.derived(f), onion.service_key(f, "fig", "wiki", 3)
        with mock.patch.object(rotate, "generated", lambda *_a: []):
            for _ in range(2):
                rotate.seed(config.Fleet.load(f.path), self.ms(), lambda n: 0, say=lambda _x: None)
                for what, value in self.derived(f).items():
                    self.assertEqual(value, before[what], what)
        self.assertNotEqual(onion.service_key(config.Fleet.load(f.path), "fig", "wiki", 3), wiki3)     # a new address is new

    def test_a_machine_with_the_key_from_before_is_told_why_and_nothing_of_its_report_is_taken(self):
        f = self.world()
        old = machineagent.key(f, f.hosts["fig"])
        c = controlmod.Control(f.path, run_dir=os.path.join(self.tmp, "ram"))
        body = b"os Test\n"
        sent = iter(range(int(time.time()) - 5, int(time.time()) + 1))     # (two of the same second are one report and its repeat)

        def report(key):
            when = str(next(sent))
            return c.report("fig", when, "boot-1", machineagent.signature(key, "fig", when, "boot-1", body), body)
        with mock.patch.object(controlmod.Control, "locked", lambda _s: False), mock.patch.object(rotate, "generated", lambda *_a: []):
            self.assertIsNone(report(old))
            os.remove(os.path.join(c.reports_dir, "fig.txt"))
            rotate.seed(config.Fleet.load(f.path), self.ms(), lambda n: 1 if n == "fig" else 0, say=lambda _x: None)
            self.assertIn("its report key from before the service secrets were rotated", report(old))
            self.assertFalse(os.path.exists(os.path.join(c.reports_dir, "fig.txt")))
            now = config.Fleet.load(f.path)
            c._reported_at.clear()
            self.assertIsNone(report(machineagent.key(now, now.hosts["fig"])))              # its apply brought the new one
            self.assertEqual(config.Fleet.load(f.path).old_keys("machine", "fig.kiwi"), [])
            self.assertEqual(report(old), "the signature is not this machine's")

    def test_the_audit_log_reads_as_unchanged_after_a_new_seed(self):
        f = self.world()
        log = os.path.join(self.tmp, "audit.log")

        def line(what, key=None):
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(auditchain.entry({"at": "2026-12-22T10:00:00", "user": "admin", "what": what}, auditchain.last_hash(log),
                                          key or auditchain.key_from_seed(self.tmp)) + "\n")
        old = auditchain.key_from_seed(self.tmp)
        line("one")
        with mock.patch.object(rotate, "generated", lambda *_a: []):
            for n in range(2):
                rotate.seed(config.Fleet.load(f.path), self.ms(), lambda n: 0, say=lambda _x: None)
                line("after %d" % n)
        self.assertEqual(auditchain.verify(log, auditchain.keys(self.tmp))["broken"], [])
        line("forged with the key of a seed from before", old)
        self.assertEqual([n for n, _why in auditchain.verify(log, auditchain.keys(self.tmp))["broken"]], [4])


if __name__ == "__main__":
    unittest.main()
