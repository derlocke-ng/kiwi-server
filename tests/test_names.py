"""Errors with names (util.NamedError): the app and the control page decide by a name, not by
searching the sentence, so a sentence may be reworded (the review of 1 Dec 2026: 46 places in the
app searched a sentence, and a reworded message broke a feature without a failing test).

kiwi-server says the names only when asked (KIWI_NAMES=1, which the app sets): a line
"kiwi-error: NAME" after the error, "kiwi-note: NAME" before a line the app acts on. In a terminal
nothing changes.

Every name the app (gui/kiwi-server-gui: told(…)) and the page (util.named / util.told in
lib/kiwiserver) decide by has a test here that makes it happen, test_<name>; a name they use without
one fails test_every_name_used_is_made_to_happen.
"""
import ast
import contextlib
import glob
import http.server
import io
import json
import os
import sys
import tempfile
import shutil
import threading
import types
import unittest
from unittest import mock

import yaml

from kiwi_test import checkout as setUpModule, own_network  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import backup, cli, config, control as controlmod, controlsync, form as formmod, machtable, merge, providers, remote, store, takeover, targets, util  # noqa: E402
from kiwiserver.toolchain import Toolchain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+test+kiwi+server+key+0000000000000000000 test@kiwi"
FLEET = """defaults:
  target: ucore
  role: bare
  domain: kiwi
  timezone: Europe/Berlin
  disk: /dev/sda
  admin: {user: core, password: pw, ssh_keys: ["%s"]}
hosts:
  gate:
    role: master
    network: {dhcp: false, address: 192.168.1.2/24, gateway: 192.168.1.1}
    master:
      vpn-client: {wireguard_private_key: k, wireguard_addresses: 10.66.1.2/32, server_countries: Germany}
      vpn-server: {wg_host: vpn.example.org}
      dns: {pihole_password: p}
  sh3:
    role: node
    node:
      preset: minimal
""" % KEY


def sources():
    """(path, tree) of the app and every module of the library, targets/ included."""
    files = [os.path.join(ROOT, "gui", "kiwi-server-gui")] + sorted(
        glob.glob(os.path.join(ROOT, "lib", "kiwiserver", "**", "*.py"), recursive=True))
    for path in files:
        with open(path, encoding="utf-8") as f:
            yield os.path.relpath(path, ROOT), ast.parse(f.read(), path)


def producers(tree):
    """The calls that give a name: util.NamedError(NAME, …), util.tell(NAME, …), util.say(MSG, NAME),
    util.warn(MSG, NAME), as (call, the argument that is the name)."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Name) and fn.id == "NamedError":
            at = 0
        elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "util":
            at = {"NamedError": 0, "tell": 0, "say": 1, "warn": 1}.get(fn.attr)    # (not a module's own say or warn)
        else:
            continue
        if at is None:
            continue
        arg = node.args[at] if len(node.args) > at else next((k.value for k in node.keywords if k.arg == "name"), None)
        if arg is not None:
            yield node, arg


def names_in(node):
    """The names a constant, a tuple of them or an `a if c else b` holds."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return set().union(*(names_in(x) for x in node.elts)) if node.elts else set()
    if isinstance(node, ast.IfExp):
        return names_in(node.body) | names_in(node.orelse)
    return set()


def given_names():
    """{name: where}: every name kiwi-server gives (lib/kiwiserver, targets/ included)."""
    found = {}
    for path, tree in sources():
        if not path.startswith("lib/"):
            continue
        for node, arg in producers(tree):
            for n in names_in(arg):
                found.setdefault(n, "%s:%d" % (path, node.lineno))
    return found


def used_names():
    """{name: where} of every name the app and the page decide by: any string in their code, wherever it
    stands (told(…), named(…), `name == "…"`, a variable), that is a name kiwi-server gives, outside the
    calls that give it. And {name: where} of the names in told()/named() that kiwi-server never gives."""
    given = given_names()
    used, unknown = {}, {}
    for path, tree in sources():
        if path.endswith("kiwiserver/util.py"):
            continue                # (the protocol's own definitions and examples)
        skip = {id(x) for node, _arg in producers(tree) for x in ast.walk(node)}
        for node in ast.walk(tree):
            if id(node) in skip:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in given:
                used.setdefault(node.value, "%s:%d" % (path, node.lineno))
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
                at = {"told": 2, "named": 1}.get(name)
                if at is not None and len(node.args) > at:
                    for n in names_in(node.args[at]) - set(given):
                        unknown.setdefault(n, "%s:%d" % (path, node.lineno))
    return used, unknown


class TestNames(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-names-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        own_network(self)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        with open(self.path, "w") as f:
            f.write(FLEET)
        os.makedirs(os.path.join(self.tmp, "secrets"))
        # (the hoster's own answer: `next` asks it which server the name means before it asks about an install; `vps login` is a stand-in here)
        self.enterContext(mock.patch("kiwiserver.providers.Netcup.find", lambda _self, word: {"id": "4711", "name": word}))

    def run_cli(self, *args, names=True, main=None):
        """(rc, stdout, stderr as a Said) of `kiwi-server ARGS`, with KIWI_NAMES=1 unless names=False."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ):
            os.environ.pop(util.NAMES_ASKED, None)
            if names:
                os.environ[util.NAMES_ASKED] = "1"
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    rc = (main or cli.main)(list(args))
                except SystemExit as e:
                    rc = e.code
        return rc or 0, out.getvalue(), util.said(err.getvalue())

    def raised(self, fn, *args, **kw):
        """The name of the KiwiError fn(…) raises."""
        with self.assertRaises(KiwiError) as c:
            fn(*args, **kw)
        return util.error_name(c.exception)

    def joins(self):
        """The requests to join by a login, of a control node with nobody in it yet."""
        from kiwiserver import joinlogin
        c = mock.MagicMock(dir=self.tmp, _waiting={})
        c.clock.return_value, c.controllers.return_value = 0.0, []
        return joinlogin.JoinLogins(c)

    def test_too_many(self):
        """A fourth request to join by a login from one address."""
        ones = self.joins()
        with mock.patch.object(store, "is_public", return_value=True), mock.patch.object(store, "kind_error", return_value=""):
            for n in range(3):
                self.assertTrue(ones.begin("pixel", "key%d" % n, "10.9.1.5"))
            self.assertEqual(self.raised(ones.begin, "pixel", "key4", "10.9.1.5"), "too-many")

    def test_not_allowed(self):
        """The computer's own password dialog closed while a stick is written. (A refused join says its reason with the same word.)"""
        from kiwiserver import stick

        class Refused(Exception):
            message = "no"
        disks = stick.Bus.__new__(stick.Bus)
        disks.Gio, disks.GLib, disks.conn = mock.MagicMock(), mock.MagicMock(Error=Refused), mock.MagicMock()
        disks.Gio.DBusError.get_remote_error.return_value = "org.freedesktop.UDisks2.Error.NotAuthorized"
        disks.conn.call_sync.side_effect = Refused()
        self.assertEqual(self.raised(disks.objects), "not-allowed")

    def test_not_complete(self):
        """The recovery key where files of the network are missing: it says nothing about the key."""
        c = mock.MagicMock(**{"_tries.return_value": [], "ready.return_value": False})
        self.assertEqual(self.raised(controlmod.Control.open_with_recovery, c, "KEY"), "not-complete")
        c._failed.assert_not_called()

    def test_no_opening_key(self):
        """A shared controller is known there, and has no key of its own to the store: the recovery key, as for an unknown one."""
        api = controlsync.Api("https://control.test")
        with mock.patch.object(api, "call", return_value=(404, {"error": "no key"})):
            self.assertEqual(self.raised(api.opening, "/api/spare/store", "KEY", "abc"), "no-opening-key")

    def test_host_key_new(self):
        from kiwiserver import adopt
        self.assertEqual(self.raised(adopt._question, [("host " + KEY, "SHA256:abc (ED25519)")], False), "host-key-new")

    def test_fingerprint_missing(self):
        from kiwiserver import joinlogin
        self.assertEqual(self.raised(joinlogin.check_fingerprint, "pixel", "Z57F-NARR-GFIG-QW7R", ""), "fingerprint-missing")

    def test_not_yours(self):
        """Not me for a device that did not join by that person's login."""
        self.assertEqual(self.raised(self.joins().not_me, "pixel", "laptop", True, "mira", False), "not-yours")

    # ---- the protocol --------------------------------------------------------------------------

    def test_every_name_used_is_made_to_happen(self):
        used, unknown = used_names()
        for name in ("host-key-changed", "sign-in-page", "no-such-device", "tools-missing"):
            self.assertIn(name, used)       # (the search finds the app's, its comparisons, and the page's)
        self.assertEqual(unknown, {}, "a name decided by that kiwi-server never gives")
        missing = {n: w for n, w in used.items() if not hasattr(self, "test_" + n.replace("-", "_"))}
        self.assertEqual(missing, {}, "a name the app or the page decides by, with no test here that makes it happen")

    def test_not_the_recovery_key(self):
        """Delete network's step after the network backup is kept (netdelete.open_kept), as `recovery --try` names it: Kiwi Server asks
        for the key again."""
        from kiwiserver import netdelete
        kept = os.path.join(self.tmp, "kept.tar")
        with open(kept, "wb") as fh:
            fh.write(b"a network backup")
        with mock.patch.object(backup, "read_copy", lambda data: ({}, {})):         # (a list of keys without a recovery key)
            self.assertEqual(self.raised(netdelete.open_kept, kept, "AGE-SECRET-KEY-1ANOTHERKEY"), "not-the-recovery-key")

    def test_offsite_host_key(self):
        """restore --offsite at an SFTP server whose host key nobody confirmed yet: its fingerprint, and nothing sent there
        (Kiwi Server shows it and asks)."""
        from test_offsite_network import Sftp
        with mock.patch.object(sys.stdin, "isatty", lambda: False), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.raised(cli.offsite_host_key, "sftp://sftp.example.org:23/kiwi", None, Sftp({})), "offsite-host-key")

    def test_person_missing(self):
        """The name of an emergency login that a controller without a person made (Kiwi asks for it): an empty one."""
        from kiwiserver import emergencylogin
        c = mock.Mock(dir=self.tmp)
        self.assertEqual(self.raised(emergencylogin.EmergencyLogins(c).give_name, "x", " ", "pixel"), "person-missing")

    def test_code(self):
        """The setup code is asked for again when the restore begins: the fifth wrong try can have come meanwhile."""
        from kiwiserver import control
        c = control.Control.__new__(control.Control)
        with mock.patch.multiple(c, create=True, fresh=lambda: True, setup_code_ok=lambda *a: False):
            self.assertEqual(self.raised(c.restore_from, "0000-0000", "a long password", "203.0.113.7", "key"), "code")
            self.assertEqual(self.raised(c.offsite_host_keys, "0000-0000", "sftp://sftp.example.org/kiwi"), "code")
            self.assertEqual(self.raised(c.restore_offsite, "0000-0000", "a long password", "https://dav.example.org/kiwi", "me", "pw", "key"), "code")

    def test_password(self):
        """A password restore still needs the page's password after the backup opens."""
        self.assertEqual(self.raised(controlmod.Control._restore_password, ""), "password")

    def test_offsite_address(self):
        """The Kiwi app's restore from an offsite host gives this name too where urllib refuses the address (web.py, tried)."""
        from kiwiserver import offsite
        self.assertEqual(self.raised(offsite.where, "ftp://dav.example.org/kiwi"), "offsite-address")

    def test_offsite_unreachable(self):
        from kiwiserver import offsite
        silent = mock.Mock(return_value=mock.Mock(stdout="", stderr=""))
        self.assertEqual(self.raised(offsite.host_keys, "sftp://sftp.example.org:23/kiwi", silent), "offsite-unreachable")

    def test_being_written(self):
        """A controller's fetch beside a push over SSH that does not end (GET /api/fleet answers it 503)."""
        import fcntl
        from kiwiserver import control
        c = control.Control(self.path, run_dir=os.path.join(self.tmp, "run"))
        with open(os.path.join(self.tmp, ".push.lock"), "a") as push, mock.patch.object(control.Control, "EXPORT_WAIT", 0.1):
            fcntl.flock(push, fcntl.LOCK_EX)
            self.assertEqual(self.raised(c.export), "being-written")

    def test_offsite_busy(self):
        """A prune while the backup server's offsite copy holds its lock: its turn left out, no failure."""
        def busy(argv, input=None, capture_output=True):
            if "flock" in argv[-1]:
                return types.SimpleNamespace(returncode=75, stdout=b"", stderr=b"%s: the offsite copy of this store runs\n" % backup.BUSY.encode())
            return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        self.assertEqual(self.raised(backup.prune_repository, "c@n", "podman", "/d/x", "r:1", "p", lock="/l", runner=busy), "offsite-busy")

    def test_key_here(self):
        """A computer that has a key for the network joins it by login once more: only when a person says so (JoinDialog, Join again?)."""
        with mock.patch.object(controlsync, "by_address", return_value=("https://control.test", {"ca": "PEM", "store": "abc", "pq": False})), \
                mock.patch.object(store, "keyring_held", return_value="AGE-SECRET-KEY-1ABC"), mock.patch.object(controlsync, "join_login") as asked:
            self.assertEqual(self.raised(controlsync.join_by_login, os.path.join(self.tmp, "new"), "control.test", "desk"), "key-here")
        asked.assert_not_called()

    def test_push_closed(self):
        api = mock.Mock()
        api.call.return_value = (423, {"closed": True, "error": "Open the secret store on the control node and send again."})
        with mock.patch.object(controlsync, "_store_and_key", return_value=(mock.Mock(), None)), \
                mock.patch.object(controlsync, "_revision", return_value=("abc", False)), mock.patch.object(controlsync, "_blobs", return_value={}):
            self.assertEqual(self.raised(controlsync._push_api, self.tmp, "fleet.yaml", True, None, None, api=api), "push-closed")

    def other_key(self, own):
        """A push whose list of keys has another one for `own`, refused by the control node, as the controller says it."""
        c = mock.MagicMock()
        c.store.ways.return_value = [("control", "age1a"), ("recovery", "age1b"), (store.EMERGENCY, "age1c")]
        c.store.ways_checked.return_value = [(n, k + "x" * (n == own)) for n, k in c.store.ways.return_value]
        with self.assertRaises(KiwiError) as refused:
            controlmod.Control._push_checked(c, b"")
        api = mock.Mock()
        api.call.side_effect = [(200, {"revision": "old"}), (400, {"error": str(refused.exception), "why": refused.exception.name})]
        with mock.patch.object(controlsync, "_store_and_key", return_value=(mock.Mock(), "KEY")), \
                mock.patch.object(controlsync, "_blobs", return_value={}):
            return self.raised(controlsync._push_api, self.tmp, "fleet.yaml", True, None, None, api=api)

    def test_push_control_key(self):
        self.assertEqual(self.other_key("control"), "push-control-key")

    def test_push_recovery_key(self):
        self.assertEqual(self.other_key("recovery"), "push-recovery-key")

    def test_push_emergency_key(self):
        self.assertEqual(self.other_key(store.EMERGENCY), "push-emergency-key")
        self.assertEqual(controlsync._stamp(self.tmp), ("", ""))

    def test_reset_closed(self):
        """A credential reset with the store closed takes the controller's own key: it is sent then, and never before."""
        from kiwiserver import credreset
        self.assertEqual(self.raised(credreset.CredentialReset._its_key, "age1its-public-half", ""), "reset-closed")

    def test_master_carries(self):
        """The second master a standby master again, while a machine goes through that one alone."""
        from kiwiserver import masters
        with mock.patch.object(masters, "plan", lambda *a: {"stage": "standby", "waiting": [], "proven": []}), \
                mock.patch.object(masters, "waits", lambda *a: [{"machine": "papaya", "text": "only gate-b hears it", "must": False}]):
            self.assertEqual(self.raised(masters.stand_by, None, None, None, "gate-b"), "master-carries")

    def test_masters_changed(self):
        """The network changed between the masters' answers and the change made by them: the control node asks again."""
        from kiwiserver import config, masters
        self.assertEqual(self.raised(masters.stand_by, config.Fleet.load(self.path), None, None, "gate-b", False, {"of": "x"}), "masters-changed")

    def test_swap_begun(self):
        """The disk fails while the files of a credential reset are put in place: both new ones count, and it is finished later."""
        from kiwiserver import store
        with tempfile.TemporaryDirectory() as d:
            s = store.Store(d)
            real = util.settle
            with mock.patch.object(util, "settle", lambda tmp, path: real(tmp, path) if store.SWAP in path else (_ for _ in ()).throw(OSError(5, "I/O"))):
                self.assertEqual(self.raised(s.swap, {os.path.join(d, "x"): (b"new", 0o600)}), "swap-begun")
            self.assertTrue(s.swap_begun())
            self.assertTrue(s.finish_swap())
            self.assertEqual(util.read_bytes(os.path.join(d, "x")), b"new")

    def test_a_terminal_sees_exactly_what_it_saw(self):
        """Without KIWI_NAMES nothing is added; with it, one line after the error, and the sentence as it was."""
        rc, out, err = self.run_cli("client", "list", self.path, names=False)
        self.assertEqual(rc, 1)
        self.assertEqual(err.names, ())
        self.assertNotIn("kiwi-error:", err)
        self.assertTrue(err.startswith("error: the desktops report to the control node: join it as a controller first"), err)
        rc2, out2, err2 = self.run_cli("client", "list", self.path)
        self.assertEqual((rc2, out2, str(err2)), (rc, out, str(err)))     # the same, once the name line is taken out
        self.assertEqual(err2.names, ("not-joined",))
        raw = io.StringIO()
        with mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), contextlib.redirect_stderr(raw):
            util.error(util.NamedError("x-y", "it broke"))
        self.assertEqual(raw.getvalue(), "error: it broke\nkiwi-error: x-y\n")

    def test_told_by_the_name_or_by_the_sentence(self):
        """Decided = the name is there, or the sentence searched before is: every old decision stays."""
        named = util.said("error: whatever it says now\nkiwi-error: store-locked\n")
        self.assertEqual((str(named), named.names), ("error: whatever it says now\n", ("store-locked",)))
        self.assertTrue(util.told(named, named, "store-locked", "is locked"))          # reworded: the name
        self.assertTrue(util.told(named, named, ("key-has-password", "store-locked")))
        # another name beside an error without one (a job's last lines): its sentence still counts
        other = util.said("error: plum does not answer\nkiwi-error: other\n")
        self.assertTrue(util.told(other, other, "not-answering-yet", "does not answer"))
        self.assertFalse(util.told(other, other, "not-answering-yet", "is locked"))
        # an older kiwi-server: the sentence, as before
        old = util.said("error: the secret store is locked: kiwi-server secrets unlock\n")
        self.assertEqual(old.names, ())
        self.assertTrue(util.told(old, old, "store-locked", "is locked"))
        self.assertFalse(util.told(old, old, "store-locked", "has a password"))
        # a plain string (a Said is one no more after strip, + or replace): its name lines, and the sentence
        self.assertTrue(util.told("error: x already", "error: x already", "source-unchanged", " already"))
        self.assertTrue(util.told("error: reworded\nkiwi-note: source-unchanged\n", "reworded", "source-unchanged", " already"))
        self.assertFalse(util.told("error: reworded", "error: reworded", "source-unchanged", " already"))
        self.assertTrue(util.told(["store-locked"], "", "store-locked"))
        self.assertTrue(util.named(KiwiError("the store is locked"), "store-locked", "is locked"))
        self.assertTrue(util.named(util.NamedError("store-locked", "reworded"), "store-locked", "is locked"))
        self.assertFalse(util.named(util.NamedError("other", "reworded"), "store-locked", "is locked"))
        e = util.NamedError("store-locked", "x")
        self.assertIsInstance(e, KiwiError)
        self.assertEqual((str(e), util.error_name(e), util.error_name(KiwiError("x"))), ("x", "store-locked", None))

    def test_a_job_that_ends_says_its_names_and_its_sentence(self):
        """The app's end of a job (after_spawn) decides by told(): `next --set-up` failing with an error
        without a name ("does not answer") is tried again even when another name is in its last lines."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui"), encoding="utf-8") as f:
            app = f.read()
        end = app.split("    def after_spawn(", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('told(said, said, "not-answering-yet", "does not answer")', end)
        self.assertIn('told(said, said, "tools-missing", "kiwi-server toolchain build")', end)
        said = util.said("error: plum does not answer at 192.168.1.5 yet\nerror: failed: plum\nkiwi-error: store-locked\n")
        self.assertTrue(util.told(said, said, "not-answering-yet", "does not answer"))

    def test_the_agent_gives_names_only_to_who_asks(self):
        """The resident kiwi-server answers every app of the session on one socket: one that did not ask
        for names (an older one) gets no name lines, which it would show as what went wrong."""
        from kiwiserver import agent as agentmod

        def main(argv):
            util.error(util.NamedError("store-locked", "the secret store is locked"))
            return 1
        a = agentmod.Agent()
        a.cli = types.SimpleNamespace(main=main)
        with mock.patch.dict(os.environ):
            os.environ.pop(util.NAMES_ASKED, None)
            plain = a.answer({"argv": ["version"]})
            asked = a.answer({"argv": ["version"], "names": True})
            self.assertNotIn(util.NAMES_ASKED, os.environ)          # (as it was, after)
        self.assertEqual((plain["rc"], plain["err"]), (1, "error: the secret store is locked\n"))
        self.assertEqual(asked["err"], "error: the secret store is locked\nkiwi-error: store-locked\n")
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui"), encoding="utf-8") as f:
            self.assertIn('"names": True', f.read().split("def run_cli(", 1)[1].split("\ndef ", 1)[0])

    def test_the_app_asks_for_names_and_shows_none(self):
        """The app's runners start kiwi-server with KIWI_NAMES=1 and take the name lines out of what they show."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui"), encoding="utf-8") as f:
            app = f.read()
        self.assertIn("env=cli_env()", app.split("def run_cli(", 1)[1].split("\ndef ", 1)[0])
        self.assertIn("env=job_env(args)", app.split("    def spawn(", 1)[1].split("\n    def ", 1)[0])
        self.assertIn("env = cli_env()", app.split("def job_env(", 1)[1].split("\ndef ", 1)[0])
        self.assertIn("if line.startswith(NAME_LINES):", app.split("    def spawn(", 1)[1].split("\n    def ", 1)[0])

    # ---- each name, made to happen -------------------------------------------------------------

    def test_store_locked(self):
        """A write into the secret store's folder while it is locked (the sync waits for the unlock)."""
        with open(os.path.join(self.tmp, "keys.age"), "w") as f:
            f.write("x")
        self.assertEqual(self.raised(util.write_text, os.path.join(self.tmp, "keys", "a.conf"), "x"), "store-locked")
        st = store.Store(self.tmp)
        with mock.patch.object(store.Store, "is_open", lambda self: False):
            self.assertEqual(self.raised(st._reencrypt), "store-locked")

    def test_data_disk_old_password(self):
        """`rotate luks`: the system disk has the new LUKS password, a data disk that is not plugged in still has the old one."""
        from kiwiserver import config, luks
        with open(self.path, "a") as f:
            f.write("  shelf:\n    target: debian\n    debian: {encrypt: true}\n    mounts: [/dev/disk/by-id/ata-A /mnt/data xfs]\n")
        h = config.Fleet.load(self.path).hosts["shelf"]
        util.write_text(luks.key_file(h), "the-one-it-has")
        with mock.patch.object(remote, "run", lambda tgt, script, *a, **k: b"swapped /dev/sda3\n" if script == luks.SWAP_SCRIPT
                               else b"data /mnt/data missing\n"), mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(self.raised(luks.renew, h, "core@shelf"), "data-disk-old-password")

    def test_key_has_password(self):
        with mock.patch.object(store.Store, "password_given", None), mock.patch.object(sys, "stdin", io.StringIO("")):
            self.assertEqual(self.raised(store.Store.password, store.Store(self.tmp)), "key-has-password")

    def test_key_password_wrong(self):
        wrapped = store.wrap("AGE-SECRET-KEY-1XYZ", "right one")
        self.assertEqual(store.unwrap(wrapped, "right one"), "AGE-SECRET-KEY-1XYZ")
        self.assertEqual(self.raised(store.unwrap, wrapped, "wrong one"), "key-password-wrong")

    def test_store_key_missing(self):
        """One of the two reasons for which Kiwi Server offers the recovery key, and no other (31 Dec 2026)."""
        st = store.Store(self.tmp)
        with mock.patch.object(store.Store, "recover_move", lambda s: None), mock.patch.object(store.Store, "store_id", lambda s: "x"), \
                mock.patch.object(store, "keyring_get", lambda i: None), mock.patch.object(sys, "stdin", io.StringIO("")):
            self.assertEqual(self.raised(st.identity), "store-key-missing")

    def test_store_key_wrong(self):
        """The keyring's key is another one: `secrets open` says so by name."""
        path = os.path.join(self.tmp, "fleet.yaml")
        util.write_text(path, "{}")
        util.write_text(os.path.join(self.tmp, store.FILE), "x")
        args = cli.build_parser().parse_args(["secrets", "unlock", path])
        with mock.patch.object(store.Store, "is_open", lambda s: False), mock.patch.object(store.Store, "identity", lambda s, p=None: "KEY"), \
                mock.patch.object(store.Store, "unlock", side_effect=store.WrongKey("that key does not open this secret store")):
            self.assertEqual(self.raised(cli.secrets_store, args), "store-key-wrong")

    def test_changed_both_sides(self):
        with mock.patch("kiwiserver.merge.load_base", lambda d, k, name="": {}), \
                mock.patch.object(controlsync, "_there_tree", lambda d, got, k: {"fleet.yaml": b"b"}), \
                mock.patch.object(controlsync, "_tree", lambda d, n, k: {"fleet.yaml": b"a"}), \
                mock.patch("kiwiserver.merge.merge", lambda *a, **kw: ({}, [], ["fleet.yaml"])):
            self.assertEqual(self.raised(controlsync._reconcile, self.tmp, "fleet.yaml", None, {}, "k", "the control node"),
                             "changed-both-sides")

    def test_what_the_control_node_says_at_home_counts(self):
        """Its name leads nowhere, and at its LAN address the control node refuses: that is said, not only that the name gave no answer."""
        util.make_folder(os.path.join(self.tmp, "control"))
        util.write_text(os.path.join(self.tmp, controlsync.REMOTE), json.dumps({"url": "http://control.home", "name": "lime", "store": "s"}), 0o600)
        silent = util.NamedError("control-node-silent", "the control node at control.home does not answer: no name")
        for refused, name in ((util.NamedError("store-closed", "its store is closed"), "store-closed"), (silent, "control-node-silent"),
                              (KiwiError("something else"), "control-node-silent"), (None, None)):
            def login(api, *a, refused=refused, **kw):
                if api.address is None:
                    raise silent
                if refused is not None:
                    raise refused
            with mock.patch.object(controlsync, "elsewhere", lambda d: ["192.0.2.7"]), mock.patch.object(controlsync.Api, "login", login), \
                    mock.patch.object(controlsync.Api, "call", lambda *a, **kw: (200, {"role": "acting"})), contextlib.redirect_stderr(io.StringIO()):
                if name:
                    self.assertEqual(self.raised(controlsync.api_for, self.tmp, "k"), name, refused)
                else:
                    self.assertEqual(controlsync.api_for(self.tmp, "k")[0].address, "192.0.2.7")

    def test_does_not_fit(self):
        """This computer's copy of two weeks ago had a standby master that is a machine of its own there by now: each copy loads, the two
        joined do not, and every command failed on both sides (31 Dec 2026)."""
        def copy(hosts):
            return {"fleet.yaml": yaml.safe_dump({"defaults": {"domain": "home"}, "hosts": hosts}).encode()}
        old, new = {"plum": {"role": "master", "standby": {"plum-b": {}}}}, {"plum": {"role": "master"}, "plum-b": {"role": "node"}}
        put = mock.Mock()
        for here, there, refused in ((old, new, True), (new, old, True), (new, new, False), ({"plum": {"role": "master"}}, new, False)):
            with mock.patch("kiwiserver.merge.load_base", lambda d, k, name="": None), mock.patch("kiwiserver.merge.put_tree", put), \
                    mock.patch.object(controlsync, "_there_tree", lambda d, got, k, there=there: dict(copy(there), **{"secrets/b.conf": b"b"})), \
                    mock.patch.object(controlsync, "_tree", lambda d, n, k, here=here: copy(here)), contextlib.redirect_stderr(io.StringIO()):
                put.reset_mock()

                def go():
                    controlsync._reconcile(self.tmp, "fleet.yaml", mock.MagicMock(), {}, "k", "the control node's network data", keep="there")
                if refused:
                    self.assertEqual(self.raised(go), "does-not-fit")
                else:
                    go()
            self.assertEqual(put.called, not refused, (here, there))        # (nothing is saved)

    def test_one_sided_kept(self):
        """A sync of a copy with no last sync to go by: what only one side had is in both, and the app says so."""
        err = io.StringIO()
        with mock.patch("kiwiserver.merge.load_base", lambda d, k, name="": None), mock.patch("kiwiserver.merge.put_tree"), \
                mock.patch.object(controlsync, "_there_tree", lambda d, got, k: {}), \
                mock.patch.object(controlsync, "_tree", lambda d, n, k: {"secrets/a.conf": b"a"}), \
                mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), contextlib.redirect_stderr(err):
            controlsync._reconcile(self.tmp, "fleet.yaml", mock.MagicMock(), {}, "k", "the control node's network data")
        self.assertEqual(util.said(err.getvalue()).names, ("one-sided-kept",))
        self.assertIn("Only here: 1 file in the secret store. Remove again", err.getvalue())

    def test_link_unsent(self):
        """A reset link made over SSH: nobody told the person, and the app says so beside the link."""
        with open(self.path, "w") as f:
            f.write(FLEET + "  mango:\n    role: node\n    network: {dhcp: false, address: 192.168.1.30/24, gateway: 192.168.1.1}\n"
                    "    node: {modules: [reverse-proxy, accounts], vpn: false}\n")
        for reply, names in ((b'{"name": "bert", "link": "https://id.home/x"}', ("link-unsent",)), (b"", ())):
            with self.subTest(reply=reply), mock.patch("kiwiserver.remote.reach", return_value="mango"), \
                    mock.patch("kiwiserver.remote.run", return_value=reply):
                rc, out, err = self.run_cli("accounts", self.path, "link", "bert", "--to", "mango")
            self.assertEqual((rc, err.names), (0, names), err)

    def test_controllers_changed(self):
        """What came from the synced folder lets somebody new open the secret store, or left somebody out: the app says so."""
        def said(what, *args):
            err = io.StringIO()
            with mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), contextlib.redirect_stderr(err):
                what(*args)
            return util.said(err.getvalue()).names
        one, two = ({merge.WAYS: ("# desktop (x)\nage1aaa\n" + more).encode()} for more in ("", "# laptop (x)\nage1bbb\n"))
        self.assertEqual(said(controlsync._say_who, self.tmp, two, one), ("controllers-changed",))
        self.assertEqual(said(controlsync._say_who, self.tmp, one, one, two), ("controllers-changed",))
        self.assertEqual(said(controlsync._say_who, self.tmp, one, one, one), ())

    def test_restored_controllers(self):
        """A network backup opened on a computer: whose keys open its store again is said, by name."""
        st = types.SimpleNamespace(ways=lambda: [("recovery", "a"), ("laptop", "b"), ("lost-tablet", "c")], runtime=lambda: self.tmp)
        err = io.StringIO()
        with mock.patch.object(cli, "_check_restored"), mock.patch.object(cli, "keyring_way", return_value=("desk", None)), \
                mock.patch.object(backup, "made_at", lambda _d: 1765300000), \
                mock.patch.object(backup, "restore_copy", lambda *a: ("fleet.yaml", ["fleet.yaml"])), mock.patch.object(store, "Store", lambda d: st), \
                mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            cli.restore_copy(types.SimpleNamespace(identity="k"), "x.tar", b"", self.tmp)
        self.assertEqual(util.said(err.getvalue()).names, ("restored-controllers",))
        self.assertIn("these controllers of the network backup of %s open the secret store again: laptop, lost-tablet. Remove who was removed since: "
                      % util.at(1765300000, "%d %b %Y %H:%M"), err.getvalue())

    def test_unknown_controller(self):
        api = controlsync.Api("https://control.kiwi")
        with mock.patch.object(controlsync.Api, "call", lambda self, method, path, body=None: (403, {})):
            self.assertEqual(self.raised(api.login, "desk", "AGE-SECRET-KEY-1X", self.tmp), "unknown-controller")
        # a push the node refuses: said again with what to do, and still the same name (the app offers the copy over SSH)
        with mock.patch.object(controlsync, "remote_of", lambda d: {"url": "https://control.kiwi"}), \
                mock.patch.object(controlsync, "push_api", lambda *a, **k: api.login("desk", "k", self.tmp)), \
                mock.patch.object(controlsync.Api, "call", lambda self, method, path, body=None: (403, {})), \
                mock.patch.object(store, "keyring_key", lambda *a: "AGE-SECRET-KEY-1X"):
            rc, out, err = self.run_cli("control", "push", self.path)
        self.assertEqual((rc, err.names), (1, ("unknown-controller",)), err)
        self.assertIn("--by-ssh --force", err)

    def refused_login(self, status, body):
        """(name, words) of the error a controller's login ends with when the control node's address answers `status` with `body`."""
        class Answers(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), Answers)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with self.assertRaises(KiwiError) as c:
            controlsync.Api("http://127.0.0.1:%d" % srv.server_address[1]).login("desk", "AGE-SECRET-KEY-1X", self.tmp)
        return util.error_name(c.exception), str(c.exception)

    # (each of these was told "does not know a controller called desk", and Kiwi Server then offered to send its network data: backlog 486)
    def test_store_closed(self):
        for status, said in ((503, b'{"error": "store-closed", "closed": true}'), (403, b'{"error": "the secret store is closed: open it first", "closed": true}')):
            name, words = self.refused_login(status, said)
            self.assertEqual(name, "store-closed")
            self.assertIn("is closed, and only the store says whether desk is a controller", words)

    def test_vpn_only(self):
        page = util.read_text(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules", "reverse-proxy", "nginx.conf.j2"))
        page = next(line for line in page.splitlines() if "vpn-only" in line).strip()[len('default "'):-2]
        name, words = self.refused_login(403, page.encode())
        self.assertEqual(name, "vpn-only")
        self.assertIn("opens on the VPN only: turn the VPN on", words)

    def test_a_login_while_the_control_page_starts(self):
        name, words = self.refused_login(502, b"<html><h1>502 Bad Gateway</h1></html>")
        self.assertEqual(name, "control-node-silent")
        self.assertIn("does not answer (502)", words)
        for status, body in ((502, b"502"), (503, b"[]"), (500, b"null")):       # (JSON, and no object)
            self.assertEqual(self.refused_login(status, body)[0], "control-node-silent")
        self.assertEqual(self.refused_login(404, b'"no"')[0], "unknown-controller")
        self.assertEqual(self.refused_login(404, b'{"error": "unknown"}')[0], "unknown-controller")

    def test_not_joined(self):
        """client list, client invite --code and control order, on a copy that belongs to no control node."""
        self.assertEqual(self.raised(controlsync.api_for, self.tmp), "not-joined")
        self.assertEqual(self.run_cli("client", "list", self.path)[2].names, ("not-joined",))
        rc, out, err = self.run_cli("client", "add", self.path, "desk")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.run_cli("client", "invite", self.path, "desk", "--code")[2].names, ("not-joined",))
        rc, out, err = self.run_cli("control", "order", self.path, "desk", "update")
        self.assertEqual((rc, err.names), (1, ("not-joined",)), err)

    def test_age_failed(self):
        """age itself did not run: the login page says so, and it is no wrong password."""
        broken = types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"age: error: failed to open input file: permission denied\n")
        self.assertEqual(self.raised(store._decrypted, broken, "this secret store"), "age-failed")

    def test_store_in_use(self):
        st = store.Store(self.tmp, ram=self.tmp)
        util.write_text(st.recipients, "age1" + "x" * 58)
        os.mkdir(st.runtime())
        util.write_text(os.path.join(st.runtime(), "fleet-dir"), self.tmp + "/another")
        os.mkdir(self.tmp + "/another")
        os.symlink(os.path.join(st.runtime(), "secrets"), self.tmp + "/another/secrets")
        self.assertEqual(self.raised(st._open, b""), "store-in-use")
        self.assertEqual(util.read_text(os.path.join(st.runtime(), "fleet-dir")), self.tmp + "/another")

    def test_changed_here(self):
        st = store.Store(self.tmp)
        with mock.patch.object(st, "is_open", return_value=True), mock.patch.object(st, "changed", return_value=True):
            self.assertEqual(self.raised(st.close_kept, None), "changed-here")
        self.assertTrue(os.path.isdir(st.link))

    def test_join_not_accepted(self):
        folder = os.path.join(self.tmp, "shared")
        os.makedirs(folder)
        with mock.patch.object(controlsync, "_in_folder", lambda f: ({}, {"secrets.recipients": b"age1" + b"x" * 58, "secrets.age": b"blob", "fleet.yaml.age": b"fleet"}, "a revision")), \
                mock.patch.object(store, "keyring_key", lambda *a: "AGE-SECRET-KEY-1X"), \
                mock.patch.object(store.Store, "store_id", lambda self: "id"), \
                mock.patch.object(merge, "store_tree", mock.Mock(side_effect=store.WrongKey("age: no identity matched"))):
            self.assertEqual(self.raised(controlsync._pull_dir, self.tmp, "fleet.yaml", folder), "join-not-accepted")

    def test_folder_not_complete(self):
        util.write_text(os.path.join(self.tmp, controlsync.MANIFEST), '{"files": {"fleet.yaml.age": "x"}}')
        self.assertEqual(self.raised(controlsync.folder_state, self.tmp), "folder-not-complete")
        util.write_text(os.path.join(self.tmp, controlsync.MANIFEST), "{")
        self.assertEqual(self.raised(controlsync.folder_state, self.tmp), "folder-not-complete")

    def test_removed_here(self):
        """The finished list of keys leaves out the controller that is about to take it."""
        here, there = {merge.WAYS: b"# desktop (x)\nage1aaa\n", "secrets/a": b""}, {merge.WAYS: b"# laptop (x)\nage1bbb\n"}
        with mock.patch.object(controlsync, "_there_tree", lambda *a: there), mock.patch.object(controlsync, "_tree", lambda *a: here), \
                mock.patch.object(merge, "load_base", lambda *a: here), mock.patch.object(store, "public_of", lambda k: "age1aaa"):
            self.assertEqual(self.raised(controlsync._reconcile, self.tmp, "fleet.yaml", mock.MagicMock(), {}, "k", "the folder's network data",
                                         folder=self.tmp), "removed-here")

    def test_folder_not_signed(self):
        folder, tree = os.path.join(self.tmp, "shared"), {merge.FOLDER_KEYS: store.folder_keys(None, "", first=True)}
        os.makedirs(folder)
        with mock.patch.object(controlsync, "_in_folder", lambda f: ({}, {"secrets.recipients": b"age1" + b"x" * 58, "secrets.age": b"blob", "fleet.yaml.age": b"fleet"}, "a revision")), \
                mock.patch.object(store, "keyring_key", lambda *a: "AGE-SECRET-KEY-1X"), \
                mock.patch.object(store.Store, "store_id", lambda self: "id"), \
                mock.patch.object(store, "decrypt_file", return_value=b"fleet"), mock.patch.object(merge, "store_tree", lambda *a: tree):
            self.assertEqual(self.raised(controlsync._pull_dir, self.tmp, "fleet.yaml", folder), "folder-not-signed")

    def test_control_node_silent(self):
        api = controlsync.Api("https://127.0.0.1:9")
        conn = mock.Mock()
        conn.request.side_effect = OSError("connection refused")
        with mock.patch.object(controlsync.Api, "_connection", lambda self: conn):
            self.assertEqual(self.raised(api.call, "GET", "/api/v1/x"), "control-node-silent")

    def test_every_machine_skips(self):
        """The control node's own update of the network, with each machine told "Not this time"."""
        c = controlmod.Control(self.path, kiwi_cmd=["true"], run_dir=self.tmp + "/ram")
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "fleet_info", return_value={"hosts": [{"name": "gate", "phase": "applied"}]}), \
                mock.patch.object(c.skips, "current", return_value={"gate": {}}):
            with self.assertRaises(KiwiError) as e:
                c.start("update", user="control", self_first=False)
            self.assertEqual((str(e.exception), util.error_name(e.exception)), ("Every machine skips this window.", "every-machine-skips"))

    def test_not_in_charge(self):
        """The spare control node, or one that was replaced: it answers, and is not the one to log in to."""
        api = controlsync.Api("https://control.kiwi")
        said = b'{"error":"not-in-charge","charge":"gate","url":"https://control-spare.kiwi"}'
        conn = mock.Mock(getresponse=lambda: mock.Mock(status=409, read=lambda *a: said))
        with mock.patch.object(controlsync.Api, "_connection", lambda self, *a: conn):
            self.assertEqual(self.raised(api.login, "desk", "KEY", self.tmp), "not-in-charge")

    def taker(self):
        """The spare control node's side of taking over (takeover.py), with data that no password opens."""
        t = takeover.Taker(self.path, "sh3")
        for what in (mock.patch.object(takeover, "ram", lambda: self.tmp),
                     mock.patch.object(takeover.spare, "received", lambda folder: {"wrong": "", "dir": self.tmp, "control": "gate"}),
                     mock.patch.object(takeover, "opened", side_effect=KiwiError("no identity matched"))):
            what.start()
            self.addCleanup(what.stop)
        return t

    def test_wrong_password(self):
        self.assertEqual(self.raised(self.taker().start, "x", "10.8.6.2"), "wrong-password")

    def test_too_many_tries(self):
        t = self.taker()
        for _ in range(5):
            self.raised(t.start, "x", "10.8.6.2")
        self.assertEqual(self.raised(t.start, "x", "10.8.6.2"), "too-many-tries")
        self.assertEqual(self.raised(t.start, "x", "10.8.6.3"), "wrong-password")        # (counted per address)

    def test_taking_over(self):
        t = self.taker()
        with t.lock:
            self.assertEqual(self.raised(t.start, "x", "10.8.6.2"), "taking-over")

    def test_move_not_known(self):
        """A move to combined keys asked of the control node, and the node does not say how it ended."""
        util.write_text(os.path.join(self.tmp, controlsync.REMOTE), '{"url": "https://control.kiwi", "name": "desk", '
                        '"store": "0123456789abcdef"}', 0o600)
        util.write_text(os.path.join(self.tmp, controlsync.MOVE_PENDING), '{"id": "%s", "key": "age1pq1x"}' % ("ab" * 16), 0o600)

        def silent(self, method, path, body=None, timeout=None):
            raise util.NamedError("control-node-silent", "the control node does not answer")
        with mock.patch.object(controlsync.Api, "call", silent):
            self.assertEqual(self.raised(controlsync.settle_move, self.tmp, "fleet.yaml", key="k", wait=0), "move-not-known")

    def test_host_key_changed(self):
        r = types.SimpleNamespace(returncode=255, stderr=b"@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\n")
        self.assertEqual(self.raised(remote._fail, "core@192.168.1.5", r), "host-key-changed")
        # an apply says each machine's error itself: the name with it
        with mock.patch.object(cli, "check", lambda *a, **k: None), \
                mock.patch.object(remote, "reach", lambda h, o=None: "core@" + h.name), \
                mock.patch.object(remote, "run", mock.Mock(side_effect=util.NamedError("host-key-changed", "gate: another key"))), \
                mock.patch.object(remote, "run_script", mock.Mock(side_effect=util.NamedError("host-key-changed", "gate: another key")),
                                  create=True):
            rc, out, err = self.run_cli("apply", self.path, "gate")
        self.assertEqual(rc, 1)
        self.assertIn("host-key-changed", err.names, err)

    def test_not_answering_yet(self):
        with mock.patch.object(remote, "_answers", lambda *a, **k: False), \
                mock.patch.object(remote, "speaks_ssh", lambda *a, **k: False):
            rc, out, err = self.run_cli("next", self.path, "gate", "--set-up", "--yes")
        self.assertEqual((rc, err.names), (1, ("not-answering-yet",)), out + err)

    def test_set_up_in_a_minute(self):
        """next: a machine whose disk waits for its media's key gets it, and is set up a minute later."""
        real = cli.main
        with open(self.path) as f:
            text = f.read()
        with open(self.path, "w") as f:
            f.write(text.replace("    role: master\n", "    role: master\n    unlock: {ssh: true}\n", 1))
        with mock.patch.object(cli, "main", lambda argv: 0), \
                mock.patch("kiwiserver.luks.at_first_boot", lambda h: True), \
                mock.patch("kiwiserver.unlock.ssh_port", lambda h: 2222), \
                mock.patch.object(remote, "ssh_port", lambda h: 22), mock.patch.object(cli, "STARTS_IN", 0), \
                mock.patch.object(remote, "speaks_ssh", lambda addr, port: port == 2222):    # its initramfs answers, its system not yet
            rc, out, err = self.run_cli("next", self.path, "gate", "--set-up", "--yes", main=real)
            self.assertEqual((rc, err.names), (0, ("set-up-in-a-minute",)), out + err)
            self.assertIn("Run this again in a minute", out)
            with open(self.path, "w") as f:
                f.write(text.replace("    role: master\n", "    role: master\n    vps: {provider: netcup}\n    unlock: {ssh: true}\n", 1))
            rc, out, err = self.run_cli("next", self.path, "gate", "--set-up", "--yes", "--at", "192.168.1.2", main=real)
        self.assertEqual((rc, err.names), (0, ("set-up-in-a-minute",)), out + err)
        self.assertIn("kiwi-server next %s gate --set-up --at 192.168.1.2" % util.typed_path(self.path), out)

    def test_after_install_the_retry_only_sets_up(self):
        real = cli.main
        with open(self.path, "w") as f:
            f.write(FLEET.replace("    role: master", "    role: master\n    vps: {provider: netcup}"))
        with mock.patch.object(cli, "main", return_value=0) as run, mock.patch.object(remote, "_answers", return_value=False), \
                mock.patch.object(remote, "speaks_ssh", return_value=False):
            rc, out, err = self.run_cli("next", self.path, "gate", "--yes", main=real)
        self.assertEqual((rc, err.names), (0, ("set-up-in-a-minute",)), out + err)
        self.assertEqual(run.call_args.args[0][:2], ["vps", "install"])
        self.assertIn("kiwi-server next %s gate --set-up" % util.typed_path(self.path), out)
        # If login failed and the person uploaded the ISO, plain next could still offer to install again.
        from kiwiserver import install
        fleet = config.Fleet.load(self.path)
        iso = fleet.resolve_path("output/gate/gate.iso")
        util.write_text(iso, "iso")
        util.write_text(iso + ".id", "fresh")
        install.made(fleet.hosts["gate"], iso)
        with mock.patch.object(cli, "main", side_effect=lambda argv: int(argv[:2] == ["vps", "login"])), \
                mock.patch.object(remote, "_answers", return_value=False), mock.patch.object(remote, "speaks_ssh", return_value=False):
            rc, out, err = self.run_cli("next", self.path, "gate", "--yes", main=real)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("upload the file as an ISO", out)
        self.assertIn("kiwi-server next %s gate --set-up" % util.typed_path(self.path), out)
        # Kiwi Server's button for it: Set up beside Install at … once the media are made, as the control page has it
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gui", "kiwi-server-gui")) as f:
            app = f.read()
        offer = app.split("    def beside_button(self, h):", 1)[1].split("\n    def ", 1)[0]
        for part in ('self.phase_of(h) != "install"', 'providersmod.installs_name(', '"Set up", lambda: self.confirm_apply(h)'):
            self.assertIn(part, offer)
        self.assertEqual(app.count("self.beside_button("), 3)       # Setup steps, a machine's Next step, its page

    def test_a_rented_server_installed_once_is_never_installed_again_by_a_plain_next(self):
        """Two reviews of #1296: a plain `next --yes` on a master installed at netcup that was still starting made its
        media again and installed it again; a guard on the media in the folder let rebuilt media or none through.
        "Installed" is the recorded install of the machine: a plain next, with --yes or without, sets it up or says it
        does not answer yet. Installing again is asked by name, and it then installs whatever answers there."""
        real = cli.main
        with open(self.path, "w") as f:
            f.write(FLEET.replace("    role: master", "    role: master\n    vps: {provider: netcup}"))
        iso = os.path.join(self.tmp, "output", "gate", "gate.iso")
        cli.change_state(config.Fleet.load(self.path), lambda st: st.setdefault("installed_media", {}).__setitem__("gate", "m1"))

        def ran(*argv, answers=False):
            with mock.patch.object(cli, "main", return_value=0) as run, \
                    mock.patch.object(remote, "_answers", return_value=answers), \
                    mock.patch.object(remote, "speaks_ssh", return_value=answers):
                rc, out, err = self.run_cli("next", self.path, *argv, main=real)
            return rc, out + err, err.names, [" ".join(c.args[0][:2] if c.args[0][0] == "vps" else c.args[0][:1])
                                              for c in run.call_args_list]
        for media in ("none", "m2"):                    # no media in the folder, then media made again since
            with self.subTest(media):
                if media != "none":
                    os.makedirs(os.path.dirname(iso), exist_ok=True)
                    for name, text in ((iso, "iso"), (iso + ".id", media + "\n")):
                        with open(name, "w") as f:
                            f.write(text)
                    from kiwiserver import install
                    util.write_text(iso + ".bare", "bare")
                    install.made(config.Fleet.load(self.path).hosts["gate"], iso)
                for argv in (("gate", "--yes"), ("gate",), ("--yes",)):
                    rc, said, names, calls = ran(*argv)
                    self.assertEqual((rc, names, calls), (1, ("not-answering-yet",), []), (argv, said))     # nothing built or installed
                    self.assertIn("kiwi-server next %s gate --install-again" % util.typed_path(self.path), said)
        rc, said, names, calls = ran("gate", "--yes", answers=True)
        self.assertEqual((rc, calls), (0, ["apply"]), said)                     # it answers: set up
        rc, said, names, calls = ran("gate", "--yes", "--install-again", answers=True)
        self.assertEqual((rc, calls), (0, ["vps login", "vps install"]), said)  # asked for: installed, also while it answers
        # what it says to do next erases nothing: "Run this again" was the same command, and a second erase
        self.assertIn("kiwi-server next %s gate --set-up" % util.typed_path(self.path), said)
        self.assertNotIn("Run this again", said)
        self.assertEqual(names, ("set-up-in-a-minute",))
        with open(iso + ".id", "w") as f:
            f.write("m1\n")
        self.assertEqual(ran("gate", "--yes", "--install-again")[3], ["vps login", "build", "vps install"])   # media used: anew
        for argv, words in ((("--yes", "--install-again"), "about one machine"), (("gate", "--set-up", "--install-again"), "one of them"),
                            (("gate", "--yes", "--install-again", "--at", "192.0.2.7"), "takes no --address"),
                            (("sh3", "--yes", "--install-again"), "is none")):
            rc, said, _names, calls = ran(*argv)
            self.assertEqual((rc, calls), (1, []), said)
            self.assertIn(words, said)

    def rented(self, vps, state):
        """gate as a rented server, what the network remembers of it, and what `next` runs of its own commands."""
        real = cli.main
        with open(self.path, "w") as f:
            f.write(FLEET.replace("    role: master", "    role: master\n    vps: %s" % vps))
        cli.change_state(config.Fleet.load(self.path), lambda st: st.update(state))

        def ran(*argv, answers=False):
            with mock.patch.object(cli, "main", return_value=0) as run, \
                    mock.patch.object(remote, "_answers", return_value=answers), \
                    mock.patch.object(remote, "speaks_ssh", return_value=answers):
                rc, out, err = self.run_cli("next", self.path, *argv, main=real)
            return rc, out + err, [" ".join(c.args[0][:2] if c.args[0][0] == "vps" else c.args[0][:1]) for c in run.call_args_list]
        return ran

    def test_a_server_set_up_once_is_installed_again_from_new_media(self):
        """A control node drops the media once a machine is set up: a rebuild found none, and `vps install` ended there. Set
        up once is enough for a plain next to leave it alone, also where no install is on record (an ISO sent by hand)."""
        ran = self.rented("{provider: netcup}", {"applied": {"gate": 1}})
        rc, said, calls = ran("gate", "--yes", "--install-again")
        self.assertEqual((rc, calls), (0, ["vps login", "build", "vps install"]), said)
        rc, said, calls = ran("gate", "--yes")
        self.assertEqual((rc, calls), (1, []), said)
        self.assertIn("does not answer", said)

    def test_a_server_named_by_its_number_alone(self):
        """vps.server without vps.provider: the page and the app offer Install at netcup for it, and next refused that. Without
        the word nothing is installed there, as before."""
        ran = self.rented("{server: 7}", {"applied": {"gate": 1}})
        rc, said, calls = ran("gate", "--yes", "--install-again")
        self.assertEqual((rc, calls), (0, ["vps login", "build", "vps install"]), said)
        rc, said, calls = ran("gate", "--yes")
        self.assertEqual((rc, calls), (1, []), said)
        self.assertIn("gate --install-again", said)
        self.assertNotIn("Start it from its install media", said)
        ran = self.rented("{server: 7}", {"applied": {}})
        self.assertEqual(ran("gate", "--yes")[2], ["build"])       # a new one still gets its media alone

    def test_first_install_dry_run(self):
        ran = self.rented("{provider: netcup}", {})
        for made in (False, True):
            if made:
                util.write_text(os.path.join(self.tmp, "output", "gate", "gate.iso"), "iso")
            rc, said, calls = ran("gate", "--dry-run", "--yes")
            self.assertEqual((rc, calls), (0, []), said)
            self.assertEqual("make its install media" in said, not made)
            self.assertIn("install it at netcup", said)
            self.assertIn("EVERYTHING ON THAT SERVER IS ERASED", said)
            self.assertIn("answers", said)
            self.assertNotIn("ERASED", ran("gate", "--set-up", "--dry-run")[1])
        ran = self.rented("{server: 7}", {})
        self.assertNotIn("install it at netcup", ran("gate", "--dry-run")[1])

    def test_install_in_ram_asks_about_the_right_disk(self):
        for scratch in ("", "/dev/vda"):
            self.rented("{provider: netcup, server: 7}\n    target: coreos-ram\n    ram: {scratch_disk: '%s'}" % scratch, {})
            util.write_text(os.path.join(self.tmp, "output", "gate", "gate.iso"), "iso")
            util.write_text(os.path.join(self.tmp, "secrets", "netcup.token"), "{}")
            with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value="n") as ask:
                rc, out, err = self.run_cli("next", self.path, "gate", "--install-again")
            self.assertEqual(rc, 0, out + err)
            question = ask.call_args.args[0]
            self.assertIn("netcup", question)
            self.assertIn("RAM", question)
            self.assertNotIn("EVERYTHING ON THAT SERVER", question)
            self.assertIn("/dev/vda" if scratch else "disk stays as it is", question)
            self.assertEqual("erased" in question.lower(), bool(scratch))
            listed = json.loads(self.run_cli("list", self.path, "--porcelain")[1])["hosts"]
            self.assertEqual(next(h for h in listed if h["name"] == "gate").get("scratch_disk", ""), scratch)

    def test_install_changed(self):
        ran = self.rented("{provider: netcup, server: 7}", {})
        rc, said, calls = ran("gate", "--install-again", "--yes", "--confirmed=old")
        self.assertEqual((rc, calls), (1, []), said)
        self.assertIn("server 7", said)
        self.assertEqual(self.run_cli("next", self.path, "gate", "--install-again", "--yes", "--confirmed=old")[2].names,
                         ("install-changed",))

    def test_installed_by_another_command_meanwhile(self):
        """Two `next` at once on a new server: the second one found the install the first had recorded, and made its media again
        for one more. Without the word it stops, also when the media in the folder are others."""
        real = cli.main
        for media, kept in (("m1", "installed_media"), ("m2", "installed_media"), ("m2", "applied")):      # (or set up meanwhile)
            for during in ("vps login", "build"):
                with self.subTest(media=media, kept=kept, during=during):
                    self.rented("{provider: netcup}", {"installed_media": {}, "applied": {}})
                    iso = os.path.join(self.tmp, "output", "gate", "gate.iso")
                    os.makedirs(os.path.dirname(iso), exist_ok=True)
                    for name, text in ((iso, "iso"), (iso + ".id", media + "\n")):
                        with open(name, "w") as f:
                            f.write(text)
                    if during == "build":
                        os.remove(iso)          # (its media are not here: made first)
                    calls = []

                    def other(argv):
                        calls.append(" ".join(argv[:2] if argv[0] == "vps" else argv[:1]))
                        if calls[-1] == during:
                            cli.change_state(config.Fleet.load(self.path), lambda st: st.setdefault(kept, {}).__setitem__("gate", 1 if kept == "applied" else "m1"))
                        return 0
                    with mock.patch.object(cli, "main", other), mock.patch.object(remote, "_answers", return_value=False), \
                            mock.patch.object(remote, "speaks_ssh", return_value=False):
                        rc, out, err = self.run_cli("next", self.path, "gate", "--yes", main=real)
                    self.assertEqual((rc, err.names), (1, ("not-answering-yet",)), out + err)
                    self.assertNotIn("vps install", calls)
                    self.assertEqual("build" in calls, during == "build")
                    self.assertIn("meanwhile: not installed again", err)
                    self.assertIn("gate --set-up", err)

    def test_connect_to_vpn_never_installs(self):
        """The step's button, pressed on a card drawn before another controller connected the machine: its next step was an
        install by then, and the job made its media and installed it."""
        c = controlmod.Control(self.path, run_dir=os.path.join(self.tmp, "run"))
        ran = self.rented("{provider: netcup}", {"installed_media": {}, "applied": {}})
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as f:
            self.assertIn('{"label": "Connect to VPN", "job": job("setup", only=True)}', f.read())
        args = c.argv("setup", ["gate"], only=True)
        rc, said, calls = ran(*args[args.index(self.path) + 1:])
        self.assertEqual((rc, calls), (1, []), said)
        self.assertIn("does not answer", said)

    def test_install_again_never_ends_well_without_an_install(self):
        """A machine not on the VPN yet was put there, and the job said done."""
        ran = self.rented("{provider: netcup}", {})
        for phase in ("enroll", "bare"):
            with mock.patch.object(cli, "next_step", return_value=(phase, "x")):
                rc, said, calls = ran("gate", "--yes", "--install-again")
            self.assertEqual((rc, calls), (1, []), said)
            self.assertIn("gate is not installed", said)

    def test_installed_and_without_media_its_step_is_the_set_up(self):
        """Its media are gone, or on another controller: the step was "make them", whose one button installs it again."""
        for vps in ("{provider: netcup}", "{server: 7}"):
            ran = self.rented(vps, {"installed_media": {"gate": "m1"}})
            rc, out, err = self.run_cli("list", self.path, "--porcelain")
            gate = next(h for h in json.loads(out)["hosts"] if h["name"] == "gate")
            self.assertEqual((gate["phase"], gate["installed"], gate["provider"]), ("install", True, "netcup"))
            rc, said, calls = ran("gate", "--yes")
            self.assertEqual((rc, calls), (1, []), said)
            self.assertIn("gate --install-again", said)
            cli.change_state(config.Fleet.load(self.path), lambda st: st.pop("installed_media"))
            gate = next(h for h in json.loads(self.run_cli("list", self.path, "--porcelain")[1])["hosts"] if h["name"] == "gate")
            self.assertEqual((gate["phase"], gate["installed"]), ("build", False))

    def test_the_apps_step_of_a_server_installed_and_not_set_up(self):
        """Kiwi Server's Next step of a rented server was Install at … alone, which erases the one that only waits for its
        set-up. Run as they are in its source, with a stand-in for the window and its buttons."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as f:
            window = next(n for n in ast.parse(f.read()).body if isinstance(n, ast.ClassDef) and n.name == "Window")

        class Button:
            def __init__(self, label, valign):
                self.label = label

            def connect(self, _signal, act):
                self.press = act
        ns = {"Gtk": mock.Mock(Button=Button), "providersmod": providers, "systems": targets, "machtable": machtable}
        for name in ("guide_step", "beside_button"):
            node = next(n for n in window.body if isinstance(n, ast.FunctionDef) and n.name == name)
            exec(compile(ast.Module(body=[node], type_ignores=[]), "kiwi-server-gui", "exec"), ns)
        for phase, installed, first, second in (("install", True, "Set up", "Install at netcup…"), ("install", False, "Install at netcup…", "Set up"),
                                                ("build", False, "Install at netcup…", None)):
            app = mock.Mock(status={"gate": {"provider": "netcup", "installed": installed}})
            app.phase_of.return_value, app.group_of.return_value = phase, "Masters"
            does = {"Set up": mock.call.confirm_apply("gate"), "Install at netcup…": mock.call.install_at("gate", "netcup")}
            said, label, act = ns["guide_step"](app, "gate")
            self.assertEqual(label, first)
            app.reset_mock()
            act()
            self.assertEqual(app.mock_calls, [does[first]])
            if installed:
                self.assertEqual(said, "Its installation at netcup was started before. Set up connects to it and erases nothing. "
                                       "Install at netcup… erases it and installs it again.")
            b = ns["beside_button"](app, "gate")
            self.assertEqual(b and b.label, second)
            if b:
                app.reset_mock()
                b.press()
                self.assertEqual(app.mock_calls, [does[second]])
        # at a provider kiwi-server cannot install at: its media are made here, as for any other machine
        app = mock.Mock(status={"gate": {"provider": "elsewhere", "installed": False}})
        app.phase_of.return_value, app.group_of.return_value = "build", "Masters"
        self.assertEqual(ns["guide_step"](app, "gate")[1], "Make install media")
        app.phase_of.return_value = "install"
        self.assertIsNone(ns["beside_button"](app, "gate"))

    def test_a_dry_run_says_what_the_command_would_do(self):
        ran = self.rented("{provider: netcup}", {"applied": {"gate": 1}})
        rc, said, calls = ran("gate", "--yes", "--install-again", "--dry-run")
        self.assertEqual((rc, calls), (0, []), said)
        self.assertIn("install it again at netcup: EVERYTHING ON THAT SERVER IS ERASED. Nothing done", said)
        self.assertNotIn("is set up", said)
        ran = self.rented("{provider: netcup}", {"applied": {}, "installed_media": {"gate": "m1"}})
        rc, said, calls = ran("gate", "--yes", "--dry-run")         # (installed before, its media gone: nothing is made)
        self.assertEqual((rc, calls), (0, []), said)
        self.assertIn("nothing is installed. Nothing done", said)
        ran = self.rented("{provider: netcup}\n    target: coreos-ram", {"applied": {}, "installed_media": {}})
        rc, said, calls = ran("gate", "--yes", "--install-again", "--dry-run")
        self.assertEqual((rc, calls), (0, []), said)
        self.assertIn("its disk stays as it is. Nothing done", said)
        self.assertNotIn("ERASED", said)

    def test_install_at_asks_for_it_by_name_on_every_surface(self):
        """Install at … is the one act that installs a rented server installed before: the page's form and the steps
        API's job carry "again", the control node's setup job passes --install-again, Kiwi Server's two Install
        buttons pass it, its follow-up a minute later never does, and Rebuild's commands name it."""
        from kiwiserver import recovery
        c = controlmod.Control(self.path, run_dir=os.path.join(self.tmp, "run"))
        self.assertEqual(c.argv("setup", ["gate"], again=True)[-5:], ["next", self.path, "gate", "--yes", "--install-again"])
        self.assertNotIn("--install-again", c.argv("setup", ["gate"]))
        self.assertEqual([controlmod.not_taken(*a, **k) != "" for a, k in (
            (("setup", ["gate"]), {"again": True}), (("apply", ["gate"]), {"again": True}),
            (("setup", ["gate"]), {"again": True, "only": True}), (("setup", ["gate", "sh3"]), {"again": True}),
            (("setup", ["gate"]), {"again": True, "at": "192.0.2.7"}))], [False, True, True, True, True])
        for more in ({"at": "192.0.2.7", "again": True}, {"only": True, "again": True}, {"again": "false"}, {"again": 1}):
            with self.assertRaises(util.KiwiError):         # (it was dropped beside an address: a set-up ran instead)
                c.argv("setup", ["gate"], **more)
        # The actual forms, GTK buttons and follow-up are exercised in test_api_steps and test_vps_install.
        h = config.Fleet.load(self.path).hosts["gate"]
        h.cfg["vps"] = {"provider": "netcup"}
        self.assertEqual(recovery.rebuild_commands(h, "~/kiwi/fleet.yaml"), "kiwi-server next ~/kiwi/fleet.yaml gate --install-again")

    def test_tools_missing(self):
        tc = Toolchain()
        with mock.patch.object(util, "which", lambda t: None), mock.patch.object(Toolchain, "runtime", lambda self: "podman"), \
                mock.patch.object(Toolchain, "image_present", lambda self: False):
            tc.mode = "auto"
            self.assertEqual(self.raised(tc.argv_for, ["butane", "x.bu"]), "tools-missing")
        with mock.patch.object(util, "which", lambda t: None), mock.patch.object(Toolchain, "runtime", lambda self: None):
            self.assertIsNone(self.raised(tc.argv_for, ["butane", "x.bu"]))      # no podman: building them would not help

    def test_tools_missing_through_build(self):
        """build of a Debian machine without curl and xorriso here, and no toolchain image: the error each
        machine says carries the name (the app offers to build the tools)."""
        with open(self.path) as f:
            text = f.read()
        with open(self.path, "w") as f:
            f.write(text.replace("  sh3:\n    role: node\n", "  sh3:\n    role: node\n    target: debian\n", 1))
        with mock.patch.object(util, "which", lambda t: None), mock.patch.object(Toolchain, "runtime", lambda self: "podman"), \
                mock.patch.object(Toolchain, "image_present", lambda self: False), \
                mock.patch.dict(os.environ, {"KIWI_SERVER_CACHE": os.path.join(self.tmp, "cache"),
                                             "KIWI_MEDIA_DIR": os.path.join(self.tmp, "media")}):
            rc, out, err = self.run_cli("build", self.path, "sh3")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("tools-missing", err.names, out + err)
        self.assertIn("kiwi-server toolchain build", err)

    def test_unsigned_copy(self):
        self.assertEqual(self.raised(backup.check_signature, {}, "AGE-SECRET-KEY-1X"), "unsigned-copy")

    def test_copy(self):
        self.assertEqual(self.raised(backup.read_copy, b"any other file"), "copy")

    def test_copy_key_wrong(self):
        with mock.patch.object(backup, "read_copy", lambda data: ({"fleet": "fleet.yaml"}, {store.FILE: b"x", store.RECIPIENTS: b"y"})), \
                mock.patch.object(store, "decrypt_file", mock.Mock(side_effect=KiwiError("age: no identity matched"))):
            self.assertEqual(self.raised(backup.open_copy, b"copy", "AGE-SECRET-KEY-1X"), "copy-key-wrong")

    def test_copy_login_refused(self):
        import subprocess
        from kiwiserver import copylogin
        no = lambda argv, **kw: subprocess.CompletedProcess(argv, 255, b"", b"root@h: Permission denied (publickey).\n")       # noqa: E731
        with mock.patch.object(store, "is_identity", lambda k: True):
            self.assertEqual(self.raised(copylogin.fetch, "203.0.113.40", "AGE-SECRET-KEY-1X", "pw", no), "copy-login-refused")

    def test_passphrase_wrong(self):
        with mock.patch.object(backup, "_openssl", mock.Mock(side_effect=KiwiError("openssl: bad decrypt"))):
            self.assertEqual(self.raised(backup.decrypt, b"Salted__x", "not it"), "passphrase-wrong")
        with mock.patch.object(backup, "_openssl", lambda *a: b"noise, no gzip"):     # (once in 256: past openssl's check)
            self.assertEqual(self.raised(backup.restore, b"Salted__x", "not it", "/nonexistent"), "passphrase-wrong")

    def test_not_an_admin(self):
        """The network's data asked for by a controller whose person is no admin."""
        api = types.SimpleNamespace(call=lambda method, path, body=None: (403, {"error": "role", "needs": "admin"}))
        with mock.patch.object(controlsync, "api_for", lambda d, key=None: (api, "key")):
            self.assertEqual(self.raised(controlsync._pull_api, self.tmp, "fleet.yaml"), "not-an-admin")

    def test_not_itself(self):
        """Admin here of a shared controller, asked by that controller."""
        node = types.SimpleNamespace(SHARED="*", controllers=lambda: [("lime", "age1lime")], controller_persons=lambda: {"lime": "*"})
        self.assertEqual(self.raised(controlmod.Control.set_admin_here, node, "lime", True, "lime", asked_by="lime"), "not-itself")

    def test_recovery_not_sent_from_the_app(self):
        """The control node's answer to a new recovery key is missing, or the settings are not encrypted for it yet."""
        key, both = store.keygen(False)[0], (400, {"error": "keep both recovery keys: the new one is in place", "both": True})
        for call in (mock.Mock(side_effect=KiwiError("no answer")), mock.Mock(return_value=both)):
            with mock.patch.object(controlsync, "api_for", lambda *a, _call=call: (types.SimpleNamespace(call=_call), "k")):
                self.assertEqual(self.raised(controlsync.recovery_api, self.tmp, "fleet.yaml", "pw", key), "recovery-not-sent")
        with mock.patch.object(controlsync, "api_for", lambda *a: (types.SimpleNamespace(call=lambda *a: (400, {"error": "wrong"})), "k")):
            self.assertEqual(self.raised(controlsync.recovery_api, self.tmp, "fleet.yaml", "pw", key), None)

    def test_first_person(self):
        """A controller that would be no admin itself once roles count: Controller roles stay as they are with the first person it names."""
        whose = {"controllers": {}}
        node = types.SimpleNamespace(
            SHARED="*", NOBODY="-", _no_ones=set(), _ids={}, lock=contextlib.nullcontext(), _changing_controllers=contextlib.nullcontext,
            controllers=lambda: [("lime", "age1lime"), ("pixel", "age1pixel")],
            accounts_give=lambda: True, roles_on=lambda whose=None: False, _roles_known=lambda: None, _whose=lambda: whose,
            controller_persons=lambda whose=None: {}, account_role={"anna": "admin", "olga": "operator"}.get,
            _key_sums=lambda: {"lime": "1", "pixel": "2"}, _follow_now=lambda: None, _person_said=lambda *a: None, person_of=lambda user: "",
            join_logins=mock.Mock(), role_groups=dict, _key_limited=lambda person, key: False)
        node._stays_admin = types.MethodType(controlmod.Control._stays_admin, node)
        self.assertEqual(self.raised(controlmod.Control.set_roles, node, True, "lime", True), "first-person")
        put = []
        node._whose_put, node.audit = lambda change, approve="": put.append(change), lambda *a, **kw: None

        def last():
            got = {"controllers": {}}
            put[-1](got)
            return got.get("roles"), {n: e["person"] for n, e in got["controllers"].items()}
        for controller, person in (("pixel", "olga"), ("pixel", "anna"), ("pixel", "*")):
            controlmod.Control.set_person(node, controller, person, "lime", True)
            self.assertEqual(last(), (None, {controller: person}))
        self.assertEqual(self.raised(controlmod.Control.set_person, node, "lime", "anna", "lime", True), None)     # (its own: nobody's to say)
        self.assertEqual(len(put), 3)
        controlmod.Control.set_person(node, "lime", "anna", "admin")            # the page's login: taken, and the roles on
        self.assertEqual(last(), (True, {"lime": "anna"}))

    def test_no_such_machine(self):
        doc = formmod.Doc.parse(FLEET)
        self.assertEqual(self.raised(doc.block, "nope"), "no-such-machine")
        node = types.SimpleNamespace(locked=lambda: False)
        self.assertEqual(self.raised(controlmod.Control.settings, node, "Not A Name"), "no-such-machine")

    def test_account_exists(self):
        from kiwiserver import persons
        node = mock.Mock(has_accounts=lambda: True, accounts_wait=lambda: "", accounts_read=lambda *_: [{"name": ["anna"]}])
        self.assertEqual(self.raised(persons.Persons(node).check_new, "anna"), "account-exists")

    def test_device_exists(self):
        node = types.SimpleNamespace(locked=lambda: False, devices=lambda: ["annas-phone"])
        self.assertEqual(self.raised(controlmod.Control.add_device, node, "annas-phone"), "device-exists")

    def test_computer_exists(self):
        node = types.SimpleNamespace(locked=lambda: False, devices=lambda: [], controllers=lambda: [("annas-phone", "age1x")],
                                     join_logins=mock.Mock())
        self.assertEqual(self.raised(controlmod.Control.phone_code, node, "https://control.papaya.home", "annas-phone"),
                         "computer-exists")

    def test_no_such_account(self):
        from kiwiserver import offboard
        control = mock.Mock(accounts_read=lambda *_a: [{"name": ["anna"], "memberof": []}])
        self.assertEqual(self.raised(offboard.Offboarding(control)._person, "carla"), "no-such-account")

    def test_no_such_device(self):
        node = types.SimpleNamespace(locked=lambda: False, devices=lambda: [], left_on=lambda _n: [])
        self.assertEqual(self.raised(controlmod.Control.set_device_split, node, "annas-phone", True), "no-such-device")
        node.lock, node._device_groups = contextlib.nullcontext(), lambda *a: controlmod.Control._device_groups(node, *a)
        self.assertEqual(self.raised(controlmod.Control.set_device_groups, node, "annas-phone", ["family"]), "no-such-device")
        self.assertEqual(self.raised(controlmod.Control.remove_device, node, "annas-phone"), "no-such-device")

    def test_cannot_netboot(self):
        """A reinstall over the network asked for while it cannot be (GET's cant_why), or while one is being made."""
        node = types.SimpleNamespace(netboot_state=lambda name: {"can": False, "cant_why": "no netboot node"}, jobs=lambda n: [])
        self.assertEqual(self.raised(controlmod.Control.netboot_request, node, "fig", "phone"), "cannot-netboot")
        busy = {"action": "netboot", "hosts": ["fig"], "state": "running", "id": "j1"}
        node = types.SimpleNamespace(netboot_state=lambda name: {"can": True, "cant_why": None}, jobs=lambda n: [busy])
        self.assertEqual(self.raised(controlmod.Control.netboot_request, node, "fig", "phone"), "cannot-netboot")

    def test_nothing_waits(self):
        node = types.SimpleNamespace(netboot_state=lambda name: {"state": "none"})
        self.assertEqual(self.raised(controlmod.Control.netboot_cancel, node, "fig", "phone"), "nothing-waits")

    # ---- notes: an outcome the app acts on ----------------------------------------------------

    def test_source_unchanged(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        with open(self.path, "a") as f:
            f.write("module_sources:\n  - {name: extra, url: 'https://example.org/extra.git', commit: %s}\n" % commit)
        with mock.patch("kiwiserver.sources.pin", lambda url, ref=None: (commit, "v1.0")), \
                mock.patch("kiwiserver.sources.write", lambda *a: None):
            rc, out, err = self.run_cli("sources", self.path, "update", "extra")
        self.assertEqual((rc, err.names), (0, ("source-unchanged",)), out + err)
        self.assertIn("extra is at v1.0 already", out)

    def test_vpn_place_kept(self):
        real = cli.main
        self.assertEqual(self.run_cli("client", "add", self.path, "desk")[0], 0)
        os.makedirs(os.path.join(self.tmp, "secrets", "devices"))
        with open(os.path.join(self.tmp, "secrets", "devices", "desk.conf"), "w") as f:
            f.write("[Interface]\n")
        with mock.patch.object(cli, "main", lambda argv: 1):            # the master does not take it off
            rc, out, err = self.run_cli("client", "remove", self.path, "desk", main=real)
        self.assertEqual((rc, err.names), (0, ("vpn-place-kept",)), out + err)
        self.assertIn("desk is still on the VPN", err)

    def test_kept_in_store(self):
        with open(self.path, "a") as f:
            f.write("  box:\n    role: node\n    node:\n      preset: cloud\n      cloud: {admin_password: written-here}\n")
        st = types.SimpleNamespace(is_open=lambda: True, sync=lambda: None)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.secrets_keep(self.path, st)
        self.assertIn("kept-in-store", util.said(err.getvalue()).names, out.getvalue() + err.getvalue())
        self.assertIn("is in the secret store now", out.getvalue())

    def test_recovery_not_sent(self):
        """secrets recovery on a controller, and the control node does not take the push: the old key counts there."""
        asked = []
        st = types.SimpleNamespace(dir=self.tmp, exists=lambda: True, is_open=lambda: True, sync=lambda: False,
                                   new_recovery=lambda *a, **kw: asked.append(kw))
        with mock.patch.object(store.Store, "for_fleet", lambda *a, **kw: st), mock.patch("sys.stdin", io.StringIO("AGE-SECRET-KEY-1X\n")), \
                mock.patch.object(cli, "share", mock.Mock(side_effect=KiwiError("the control node does not answer"))):
            rc, out, err = self.run_cli("secrets", "recovery", self.path, "--key-stdin")
        self.assertEqual((rc, err.names), (1, ("recovery-not-sent",)), out + err)
        self.assertEqual(asked, [{"secret": "AGE-SECRET-KEY-1X"}])
        self.assertIn("keep both recovery keys", err)

    def test_sign_in_page(self):
        """vps login: the line before the page to open (the app opens it: nobody reads a closed output)."""
        with mock.patch("kiwiserver.providers.Netcup.sign_in", side_effect=[{"show": "https://www.servercontrolpanel.de/x", "code": ""}, {}]):
            rc, out, err = self.run_cli("vps", "login", self.path)
        self.assertEqual((rc, err.names), (0, ("sign-in-page",)), out + err)
        self.assertIn("https://www.servercontrolpanel.de/x", out)


if __name__ == "__main__":
    unittest.main()
