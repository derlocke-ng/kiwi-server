"""Rotate the service secrets: a new seed (docs/design/rotate-seed.md). What derives from it and lives where a machine's apply
does not reach: a desktop's report key and LUKS password, a data disk's LUKS key, onion addresses, the virtual IP's password,
the audit log's signatures. The desktop here is the real agent's script with the real curl against the real control page; its
disk is a stand-in that takes the passwords in a file."""
import contextlib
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
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_api_link import KIWI, PW, WITH_MASTER  # noqa: E402
from test_kiwiserver import Base, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import auditchain, cli, clientagent, config, control as controlmod, machineagent, onion, rotate, ui, util  # noqa: E402

NAME = "desk"


class Cut(BaseException):
    """The power goes out, or the job is killed."""


class Desktop:
    """A desktop as its install media left it: the agent with its key, the LUKS password on its disk."""
    def __init__(self, test, key, password):
        self.t = tempfile.mkdtemp(dir=test.tmp)
        self.test, self.said = test, ""
        for d in ("agent", "bin", "run", "state", "anchors", "cut"):
            os.makedirs(os.path.join(self.t, d))
        self.w("agent/key", key, 0o600)
        for p, text in (("agent/salt", "s\n"), ("agent/ca.pem", ""), ("agent/facts.sh", clientagent.FACTS % {"version": clientagent.VERSION}),
                        ("boot_id", "boot-1\n"), ("state/disk.key", password), ("keys", "clevis-key\n%s\n" % password)):
            self.w(p, text, 0o600)
        stubs = {
            "nmcli": "exit 1\n", "update-ca-trust": "exit 0\n", "systemd-run": "exit 0\n", "rpm-ostree": "exit 0\n", "timedatectl": "exit 1\n",
            "logger": 'shift 2; echo "$*" >> %(t)s/logged\n', "flock": "exit 0\n", "flatpak": "exit 1\n", "firefox": "exit 1\n",
            "id": '[ "$1" = -u ] && echo 0 || exec /usr/bin/id "$@"\n',
            "lsblk": "echo '/dev/vda3 crypto_LUKS'\n",
            "sync": "exit 0\n",
            "cryptsetup": self.CUT + 'case "$1" in open) grep -qxF "$(cat "$4")" %(t)s/keys ;;\n'
                          '  luksAddKey) grep -qxF "$(cat "$4")" %(t)s/keys || exit 2; { cat "$6"; echo; } >> %(t)s/keys ;;\n'
                          '  luksRemoveKey) grep -vxF "$(cat "$4")" %(t)s/keys > %(t)s/keys.new; /usr/bin/mv %(t)s/keys.new %(t)s/keys ;; esac\n',
            "mv": self.CUT + 'exec /usr/bin/mv "$@"\n', "rm": self.CUT + 'exec /usr/bin/rm "$@"\n',
            "curl": self.CUT + '/usr/bin/curl "$@"; rc=$?\n' + self.CUT + "exit $rc\n"}
        for name, body in stubs.items():
            self.w("bin/" + name, "#!/bin/bash\n" + body.replace("%(t)s", self.t), 0o755)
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
            data = urllib.parse.urlencode(dict(WITH_MASTER, password=PW, again=PW, code=self.c.setup_code())).encode()
            opener = urllib.request.build_opener(type("Stay", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *_a, **_k: None}))
            with contextlib.suppress(urllib.error.HTTPError):
                opener.open(self.url + "/setup", data).close()
        self.assertFalse(self.c.locked())
        from kiwiserver import fleettext
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {NAME: {}}), 0o600)
        self.c.save_fleet()
        self.c.store.sync()
        fleet = self.fleet_now()
        self.desk = Desktop(self, clientagent.key(fleet, NAME), clientagent.disk_password(fleet, NAME))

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

    def power_cut(self):
        """The control node's power goes: what it had in memory is gone, the open secret store and the reports with it."""
        link = self.c.store.link
        shutil.rmtree(os.path.realpath(link))
        os.remove(link)
        self.start()
        self.assertTrue(self.c.locked())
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
                if seen[0] == cut:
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

    def settled(self, when=""):
        """The desktop has its report key and LUKS password of now, and nothing from before is kept."""
        fleet = self.fleet_now()
        self.assertEqual(self.desk.answer(), "200", when)
        self.assertEqual(self.desk.read("agent/key"), clientagent.key(fleet, NAME), when)
        self.assertEqual(self.desk.read("agent/key.next"), "", when)
        want = clientagent.disk_password(fleet, NAME)
        self.assertEqual((self.desk.keys(), self.desk.read("state/disk.key")), ([want], want), when)
        self.assertEqual(self.c.desk_luks(NAME), (want, True), when)
        self.assertEqual(self.c.rotation()["seed_desktops"], [], when)
        self.assertEqual([k for k in fleet.pins() if NAME in k and not k.startswith((".luks/", ".again/"))], [], when)
        self.assertEqual(self.desk.read("state/disk.old"), "", when)

    # ---- a desktop that is on ----------------------------------------------------------------------------------
    def test_a_desktop_that_is_on_takes_its_new_key_and_password_within_one_report(self):
        self.minute()
        self.settled("before")
        key, password = self.desk.read("agent/key"), self.desk.keys()[0]
        self.rotate()
        self.assertIn("the desktops take their new report keys and LUKS passwords while they are on: desk", self.said)
        self.assertEqual(self.c.rotation()["seed_desktops"], [NAME])
        self.assertIn("Keys from before: desk", json.dumps(ui.rotate_keys({"side": "page"}, self.c.rotation())))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(["rotate", self.c.fleet_path])
        self.assertIn("from before the rotation: desk", out.getvalue())
        self.assertEqual(self.c.desk_luks(NAME), (password, False))
        self.minute()
        self.settled("after")
        self.assertNotIn("Keys from before", json.dumps(ui.rotate_keys({"side": "page"}, self.c.rotation())))
        self.assertNotEqual(self.desk.read("agent/key"), key)
        self.assertNotIn(password, self.desk.keys())
        logged = self.desk.read("logged")
        self.assertIn("it has its new report key", logged)
        self.assertIn("its disk has its new LUKS password", logged)
        self.assertNotIn(self.desk.read("agent/key"), logged)
        # what it had before opens nothing here any more
        self.assertEqual(self.signed_with(key), 403)

    def signed_with(self, key, body=b"os Test\n", path="report"):
        when = str(int(self.at))
        sign = clientagent.signature(key, NAME, when, body) if path == "report" else clientagent.request_signature(key, NAME, when)
        req = urllib.request.Request(self.url + "/api/client/" + path, data=body if path == "report" else None,
                                     headers={"X-Kiwi-Client": NAME, "X-Kiwi-Time": when, "X-Kiwi-Sign": sign, "X-Kiwi-Orders": "1"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status
        except urllib.error.HTTPError as e:
            with e:
                self.refused = e.read().decode()
                return e.code

    def test_the_key_from_before_gets_the_new_one_and_nothing_else(self):
        self.minute()
        key = self.desk.read("agent/key")
        self.rotate()
        seen = self.c._desk_facts(NAME)
        self.assertEqual(self.signed_with(key, b"os Planted\ndisk 0000000000000000\n"), 409)
        self.assertRegex(self.refused, r"^kiwi-key \d+ [0-9a-f]{64} [A-Za-z0-9+/=]+\n$")
        self.assertNotIn(clientagent.key(self.fleet_now(), NAME), self.refused)
        self.assertEqual(self.c._desk_facts(NAME), seen)                    # nothing of that report is taken
        self.assertEqual(self.signed_with(key, path="profile"), 403)          # its LUKS password is in there
        self.assertEqual(self.signed_with("x" * 32), 403)

    def test_a_desktop_removed_after_a_rotation_gets_no_new_key(self):
        self.minute()
        key = self.desk.read("agent/key")
        self.rotate()
        self.fleet_now().name_is_free("desktop", NAME)              # (what Remove does; one of its name is added again)
        self.assertEqual(self.signed_with(key), 403)

    def test_a_desktop_whose_disk_never_had_the_networks_password(self):
        """Encrypted by its person, or not at all: it takes its report key, its profile counts as applied, nothing waits."""
        for lsblk, theirs in (("echo '/dev/vda3 crypto_LUKS'\n", "their-own-words"), ("exit 0\n", "")):
            with self.subTest(theirs or "not encrypted"):
                fleet = self.fleet_now()
                self.desk = Desktop(self, clientagent.key(fleet, NAME), clientagent.disk_password(fleet, NAME))
                self.desk.w("bin/lsblk", "#!/bin/bash\n" + lsblk, 0o755)
                self.desk.w("keys", theirs + "\n")
                self.minute()
                self.rotate()
                self.minute()
                self.assertEqual(self.desk.answer(), "200")
                self.assertEqual(self.desk.read("agent/key"), clientagent.key(self.fleet_now(), NAME))
                self.assertEqual(self.desk.read("state/profile.sum").strip(), self.c._client_profile(NAME)[1])
                self.assertEqual(self.desk.keys(), theirs.split())
                self.assertEqual(self.c.rotation()["seed_desktops"], [])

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


class TestMachinesAndTheRest(Base):
    """What else derives from the seed and would be cut off."""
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

        def report(key):
            when = str(int(time.time()))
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
