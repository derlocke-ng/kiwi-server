"""Disk unlock hardened (the outside review of 26 Dec 2026, backlog 535): each finding found true here, with the test that failed
before its repair. A Tang server switched off on its Settings tab, the control node's own ways of Unlock disk, Self-unlock asked
outside its window, the binding on record before the data disks had it, the proof of a new binding against minutes a person
gave, the window's restart in the middle of an apply, At boot of one machine from Kiwi Server, what the audit log keeps, the
one-time LUKS password of an Armbian build, and Boot SSH turned off: out of the boot system (Debian and Armbian, CoreOS and
uCore), read in a stand-in of the boot system that is made."""
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

import test_tang_keys
import test_unlock_review as ur
import test_unlock_set as us
from kiwiserver import bootrelay, cli, config, control as controlmod, tangkeys, unlock, util
from kiwiserver.targets.armbian import build as armbian_build
from kiwiserver.targets.debian import install as debian


class TestATangServersSwitchOnItsSettingsTab(us.Controls):
    """tang.stopped is its machine's role's setting (node.tang.stopped): saved there, nobody told the Tang servers, and the one
    switched off went on answering until its machine's next report."""

    def test_its_tang_servers_hear_it_at_once(self):
        f = us.network(self)
        c = ur.TestTheBindingStaysUntilItIsBoundAnew.control(self, f)
        self.assertEqual(c.save_settings("papaya", {("node", "tang", "stopped"): ["infra"]}), ["node.tang.stopped"])
        self.assertEqual(self.settled, [1])
        c.save_settings("lychee", {("unlock", "at_boot"): "on-demand"})          # (as before)
        self.assertEqual(self.settled, [1, 1])
        c.save_settings("papaya", {("node", "preset"): "minimal"})               # anything else: nothing to tell them
        self.assertEqual(self.settled, [1, 1])


class TestTheControlNodesOwnWays(unittest.TestCase):
    """Unlock disk's ways around a planned restart (planned, over, no-emergency) were taken from anyone with Unlock disk through
    /run and /api/jobs: "over" ended the minutes of an Unlock disk somebody had pressed before a restart."""

    def test_only_the_control_node_takes_them(self):
        for at in controlmod.INTERNAL_UNLOCK:
            self.assertIn("the control node's own", controlmod.not_taken("unlock", ["quince"], at))
        self.assertEqual(controlmod.not_taken("unlock", ["quince"], ""), "")
        # its own jobs still have them (Control.start is not asked through not_taken)
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        self.assertEqual(controlmod.Control.argv(me, "unlock", ["quince"], "over"), ["kiwi-server", "unlock", "f", "quince", "--over"])

    def test_both_routes_ask_it(self):
        src = util.read_text(os.path.join(ur.ROOT, "lib", "kiwiserver", "web.py"))
        self.assertEqual(src.count("not_taken(action, hosts, at, module, "), 2)      # /run and /api/jobs


class TestAtBootOfOneMachine(unittest.TestCase):
    """Kiwi Server sets At boot of one machine as a job through /api/jobs (control run at-boot HOST --at …): refused, "at-boot is
    not for single machines", and the machine kept what it had."""

    def test_a_machine_or_the_network(self):
        self.assertEqual(controlmod.not_taken("at-boot", ["quince"], "on-demand"), "")
        self.assertEqual(controlmod.not_taken("at-boot", [], "planned"), "")
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        self.assertEqual(controlmod.Control.argv(me, "at-boot", ["quince"], "on-demand"),
                         ["kiwi-server", "unlock", "f", "quince", "--at-boot", "on-demand"])
        gui = util.read_text(os.path.join(ur.ROOT, "gui", "kiwi-server-gui"))
        self.assertIn('["control", "run", self.doc.path, "at-boot"] + ([host] if host else [])', gui)


class TestSelfUnlockOnlyInItsWindow(unittest.TestCase):
    """A machine's report that asked for Self-unlock had it turned on at any time, once in 20 hours: whoever had its agent's key
    had its TPM open the disk at the next start. Its Tang servers answer for a planned restart only within its window."""

    def control(self, now, fleet):
        c = controlmod.Control.__new__(controlmod.Control)
        c.fleet_path, c._self_asked, c.started = "/x/fleet.yaml", {}, []
        c.clock = lambda: now
        c.start = lambda action, hosts, user="", at="": c.started.append((action, hosts[0], at)) or "j1"
        c.audit = lambda *a, **k: None
        c.skips = types.SimpleNamespace(current=lambda now: {})
        return c

    def test_asked_outside_its_window_nothing_is_turned_on(self):
        quince = types.SimpleNamespace(name="quince", cfg={"unlock": {"self": "updates"}, "timezone": "UTC"},
                                       updates=lambda: {"days": ["Sun"], "time": "03:30", "length_minutes": 60})
        fleet = types.SimpleNamespace(hosts={"quince": quince}, defaults={"timezone": "UTC"})
        sunday = datetime.datetime(2026, 12, 27, tzinfo=datetime.timezone.utc).timestamp()
        ask = lambda q: ("self_ask=%s\n" % q).encode()      # noqa: E731
        with mock.patch.object(config.Fleet, "load", lambda path: fleet), mock.patch.object(util, "warn", lambda *a: None):
            c = self.control(sunday + 12 * 3600, fleet)                             # Sunday noon: not its window
            c._self_unlock_seen("quince", ask("a" * 36), "/nowhere")
            self.assertEqual(c.started, [])
            c = self.control(sunday + 3 * 3600 + 40 * 60, fleet)                    # 03:40: within it
            c._self_unlock_seen("quince", ask("b" * 36), "/nowhere")
            self.assertEqual(c.started, [("self-unlock-on", "quince", "update:" + "b" * 36)])


class TestTheBindingOnRecordAfterItsDataDisks(us.Controls):
    """unlock.bind noted the system disk's new binding before its data disks had it: the Tang servers before stopped answering
    for the machine, and a data disk still bound to them stayed locked at its next start."""

    def bind(self, f, data, rows=(("/srv", "tang"),), force=False):
        g = config.Fleet.load(f.path)

        def disks(*_a, **_k):
            if isinstance(data, Exception):
                raise data
            return data
        with mock.patch.object(unlock, "tree", return_value={"pin": "tang"}), \
                mock.patch.object(unlock.luks, "current_key", lambda host: "k"), \
                mock.patch.object(unlock.remote, "run", lambda *a, **k: b""), \
                mock.patch.object(unlock, "_rebind", lambda *a, **k: True), \
                mock.patch.object(unlock, "leash_script", lambda *a: ""), \
                mock.patch.object(unlock, "data_disks", disks), mock.patch.object(unlock, "data_rows", lambda h: list(rows)), \
                mock.patch.object(unlock, "_initramfs_ssh", lambda *a: None), mock.patch.object(util, "warn", lambda *a: None):
            unlock.bind(g.hosts["lychee"], object(), {}, force=force)
        return tangkeys.applied(g).get("lychee")

    def test_the_tang_servers_before_answer_until_every_disk_has_the_new_binding(self):
        f = us.network(self)
        ur.TestTheBindingStaysUntilItIsBoundAnew.control(self, f).save_settings("lychee", {("unlock", "rings"): ["home"]})
        before = {"rings": ["infra"], "threshold": 1}
        self.assertEqual(self.bind(f, {"/srv": "bound to keys its Tang servers no longer have"}), before)
        self.assertEqual(self.bind(f, util.KiwiError("lychee: its data disks did not answer")), before)
        for state in ("missing", "absent"):
            self.assertEqual(self.bind(f, {"/srv": state}), before)
        self.assertEqual(self.bind(f, {"/srv": "bound"}), {"rings": ["home"], "threshold": 1})

    def test_new_tang_keys_wait_for_no_data_disk_without_a_binding(self):
        """`rotate ring` ended with "still bound to the old Tang keys: plain" at a disk that came with a filesystem of its own, or one the
        role has not set up yet. One that its LUKS password alone opens still counts: it has the old binding, or none."""
        f = us.network(self)
        for state in ("bound", "plain", "absent", "missing"):
            self.bind(f, {"/srv": state}, force=True)
        for state in ("password", "locked", "waits its Tang servers were not asked"):
            with self.subTest(state), self.assertRaisesRegex(util.KiwiError, "still bound to the old Tang keys"):
                self.bind(f, {"/srv": state}, force=True)

    def test_without_data_disks_at_once(self):
        f = us.network(self)
        ur.TestTheBindingStaysUntilItIsBoundAnew.control(self, f).save_settings("lychee", {("unlock", "rings"): ["home"]})
        self.assertEqual(self.bind(f, {}, rows=()), {"rings": ["home"], "threshold": 1})


class TestAProofNeverEndsWhatAPersonGave(unittest.TestCase):
    """An apply's proof of a new binding (unlock._rebind, data_disks) opened the machine's keys for two minutes and closed them
    after: Unlock disk pressed before a restart, or a planned restart's minutes, were closed with it, and the machine waited.
    A shorter Unlock disk cut a longer one, in the container and by its timer on the machine."""

    def setUp(self):
        self.s = test_tang_keys.Sandbox(self)
        self.s.t("keys", "quince", "quince.now", "papaya")
        self.up = os.path.join(self.s.root, "uptime")
        self.at(1000)
        self.s.env["KT_UPTIME"] = self.up

    def at(self, seconds):
        with open(self.up, "w") as f:
            f.write("%d.00 1.00\n" % seconds)

    def minutes_end(self, name):
        return int(open(os.path.join(self.s.ram(), name + ".min")).read())

    def test_a_proof_leaves_unlock_disk_as_it_was(self):
        self.s.t("open", "15", "quince")                    # Unlock disk before its restart
        self.s.t("lend", "2", "quince")                     # an apply proves a new binding meanwhile
        self.s.t("unlend", "quince")
        self.assertTrue(self.s.answers("quince"))
        self.assertEqual(self.minutes_end("quince"), 1900)
        # a proof alone: it answers for its minutes, and no longer
        self.s.t("close", "quince")
        self.s.t("lend", "2", "quince")
        self.assertTrue(self.s.answers("quince"))
        self.s.t("unlend", "quince")
        self.assertFalse(self.s.answers("quince"))
        # Unlock disk pressed while a proof runs: the proof's end leaves it
        self.s.t("lend", "2", "quince")
        self.s.t("open", "5", "quince")
        self.s.t("unlend", "quince")
        self.assertTrue(self.s.answers("quince"))
        # one its list keeps is left alone by both
        self.s.t("close", "quince")
        self.s.t("may", "3", "quince")
        self.s.t("lend", "2", "quince")
        self.s.t("unlend", "quince")
        self.assertTrue(self.s.answers("quince"))

    def test_a_shorter_open_never_cuts_a_longer_one(self):
        self.s.t("open", "60", "quince")
        self.s.t("open", "15", "quince")
        self.assertEqual(self.minutes_end("quince"), 1000 + 3600)

    def test_on_the_machine_the_timer_ends_what_has_come_to_its_end(self):
        self.assertEqual(self.s.h("rt", "kn-tang-infra", "60", "open", "quince").returncode, 0)
        self.assertEqual(self.s.h("rt", "kn-tang-infra", "15", "open", "quince").returncode, 0)     # its timer: 15 minutes
        self.at(1000 + 15 * 60)
        self.s.h("rt", "kn-tang-infra", "0", "ends", "quince")                                   # what that timer runs
        self.assertTrue(self.s.answers("quince"))
        self.at(1000 + 3600)
        self.s.h("rt", "kn-tang-infra", "0", "ends", "quince")
        self.assertFalse(self.s.answers("quince"))
        # a proof has a timer of its own, which ends the proof's minutes only
        self.assertEqual(self.s.h("rt", "kn-tang-infra", "2", "lend", "quince").returncode, 0)
        self.assertIn("--unit=kiwi-tang-lent-kn-tang-infra-quince %s rt kn-tang-infra 0 unlend quince" % self.s.host, self.s.units())

    def test_rebind_proves_by_lending(self):
        src = util.read_text(os.path.join(ur.ROOT, "lib", "kiwiserver", "unlock.py"))
        self.assertEqual(src.count("tangkeys.lend(host.fleet, servers, [host.name], 2"), 2)       # _rebind and data_disks
        self.assertNotIn("person=False)", src)


class TestTheOneTimePasswordOfAnArmbianBuild(unittest.TestCase):
    """The build inside the container removed it; one killed there left it in the container's memory until the next build."""

    def test_it_goes_also_when_the_build_was_killed(self):
        d = tempfile.mkdtemp(prefix="armbian-")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "docker"), "w") as f:
            f.write('#!/bin/sh\necho "$*" >> %s/log\ncase "$*" in *compile.sh*) exit 137 ;; esac\nexit 0\n' % d)
        os.chmod(os.path.join(d, "docker"), 0o755)
        os.makedirs(os.path.join(d, "dev"))
        build = armbian_build.BUILD % {"c": armbian_build.CONTAINER, "args": "BOARD=x", "kernel_build": "no"}
        r = subprocess.run(["bash", "-c", build], env=dict(os.environ, PATH=d + ":" + os.environ["PATH"], KIWI_DEV=os.path.join(d, "dev")),
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 137, r.stderr)
        log = open(os.path.join(d, "log")).read().splitlines()
        self.assertIn("exec %s rm -f /secret/pass" % armbian_build.CONTAINER, log)
        self.assertLess(next(i for i, ln in enumerate(log) if "compile.sh" in ln), log.index("exec %s rm -f /secret/pass" % armbian_build.CONTAINER))


class TestWhatTheAuditLogKeeps(us.Controls):
    """At boot, the pause and a Tang server's switch went into the audit log as "at-boot", "unlock-pause", "ring-off": not to what,
    nor which Tang server."""

    def test_what_was_set_for_whom(self):
        f = us.network(self)
        c = controlmod.Control(f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))
        logged = []
        for name, value in (("locked", lambda: False), ("reload_if_pushed", lambda **k: None), ("_run", lambda *a, **k: None),
                            ("audit", lambda user, what, **more: logged.append((what, more)))):
            p = mock.patch.object(c, name, value)
            p.start()
            self.addCleanup(p.stop)
        for action, hosts, at, module in (("at-boot", ["lychee"], "on-demand", ""), ("unlock-pause", [], "on", ""),
                                          ("ring-off", [], "", "infra"), ("unlock", ["lychee"], "", "")):
            c.start(action, hosts, user="admin", at=at, module=module)
        self.assertEqual([(w, {k: v for k, v in m.items() if k != "job"}) for w, m in logged],
                         [("at-boot", {"hosts": ["lychee"], "at": "on-demand"}), ("unlock-pause", {"hosts": [], "at": "on"}),
                          ("ring-off", {"hosts": [], "tang": "infra"}), ("unlock", {"hosts": ["lychee"]})])

    def test_its_row_shows_what_was_set(self):
        """The value was kept in the signed line, and the audit log's row still read "Set At boot: lychee", "Turned a Tang server
        off:" (backlog 535, the manager's of 26 Dec 2026)."""
        from kiwiserver import timeline, ui
        log = [dict({"time": "2026-12-26T10:0%d:00+0100" % i, "user": "admin", "job": "j%d" % i}, **e) for i, e in enumerate((
            {"what": "at-boot", "hosts": ["lychee"], "at": "on-demand"}, {"what": "at-boot", "hosts": [], "at": "planned"},
            {"what": "unlock-pause", "hosts": [], "at": "on"}, {"what": "unlock-pause", "hosts": [], "at": "off"},
            {"what": "ring-off", "hosts": [], "tang": "infra"}, {"what": "rotate-ring", "hosts": [], "tang": "infra"},
            {"what": "reboot", "hosts": ["lychee"], "at": "no-unlock"}, {"what": "unlock", "hosts": ["lychee"]}))]
        rows = sorted((r["title"], r["sub"].split("\n")[1:]) for p in ui.audit_log(timeline.merge(log=log))["parts"]
                      if p["kind"] == "group" and p.get("title") for r in p["rows"])
        self.assertEqual(rows, [("Paused or resumed automatic unlock", ["Paused"]), ("Paused or resumed automatic unlock", ["Resumed"]),
                                ("Rebooted lychee", ["Disk not unlocked"]), ("Rotated the Tang keys of a Tang server", ["Tang server infra"]),
                                ("Set At boot:", ["Planned restarts for the network"]), ("Set At boot: lychee", ["On demand"]),
                                ("Turned a Tang server off: infra", []), ("Unlocked lychee", [])])


# ---- what the lab proof of 2.438.0 found (26 Dec 2026, ~/kiwi-dev/h-458p) ------------------------------------------------
class TestTheLabsFindings(us.Controls):
    def test_a_wrong_host_key_at_its_name_and_its_fixed_address_is_tried(self):
        """Its NAME.home led to `::`, where the VM host's own port 2222 answered with another key: Unlock disk ended there
        ("not on record and there is no one-time LUKS password") without trying its fixed address."""
        f = us.network(self, lychee={"ssh": True})
        h = f.hosts["lychee"]
        sent, said = [], []

        def runner(argv, input=None, capture_output=True, timeout=None):
            sent.append((argv[-2], input))
            if argv[-2] == "lychee.home":
                return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed.\n")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        with mock.patch.object(unlock, "ways_in", lambda *a, **k: [("lychee.home", 2222, None), ("192.168.2.61", 2222, None)]), \
                mock.patch.object(unlock.remote, "_answers", lambda a, p=22, timeout=2: True), \
                mock.patch.object(unlock, "_initramfs_ssh_argv", lambda host, a, opts, cmd, via=None: ["ssh", a, "unlock"]), \
                mock.patch.object(util, "warn", said.append), mock.patch.object(util, "say", lambda *a: None):
            self.assertTrue(unlock.type_key(h, runner=runner, sleep=lambda s: None, clock=lambda: 0.0))
        self.assertEqual(sent, [("lychee.home", b"thediskkey"), ("192.168.2.61", b"thediskkey")])   # (ssh refused the first)
        self.assertEqual(said, ["lychee: at lychee.home an SSH host key that is not on record answers: nothing sent there"])

    def test_on_demand_it_waits_for_a_person_and_unlock_disk_opens_it(self):
        """Its status said "the machines that unlock it are unreachable. Power one of them on", with --manual."""
        f = us.network(self, lychee={"at_boot": "on-demand"})
        h = f.hosts["lychee"]
        self.assertEqual(unlock.locked_advice(h, "fleet.yaml", app=True), "it waits for a person (At boot: On demand): Unlock disk opens it")
        self.assertEqual(unlock.locked_advice(h, "fleet.yaml", app=False),
                         "it waits for a person (At boot: On demand): kiwi-server unlock fleet.yaml lychee opens it")
        f = us.network(self)
        f.defaults["unlock"] = dict(f.defaults.get("unlock") or {}, paused=True)
        self.assertIn("(automatic unlock is paused)", unlock.locked_advice(f.hosts["lychee"], "fleet.yaml", app=True))
        f = us.network(self)
        self.assertIn("unreachable", unlock.locked_advice(f.hosts["lychee"], "fleet.yaml", app=True))     # Automatic: as before

    def test_the_command_is_written_as_it_is_typed(self):
        """Status printed "Kiwi-server unlock … --manual"."""
        f = us.network(self, lychee={"rings": []})
        self.assertTrue(unlock.locked_advice(f.hosts["lychee"], "fleet.yaml", app=False).startswith("kiwi-server unlock fleet.yaml lychee --manual"))
        self.assertTrue(unlock.locked_advice(f.hosts["lychee"], "fleet.yaml", app=True).startswith("Unlock disk sends"))

    def test_a_persons_reboot_opens_as_long_as_a_planned_restart(self):
        """docs/design/unlock.md, Planned restarts: "A restart the control node makes (Reboot, an update)", for the machine's minutes
        but at least 15; "Unlock it too" opened for unlock.minutes (5), and a big server was not back by then."""
        f = us.network(self)
        let = mock.Mock(return_value={"lychee": ["papaya"]})
        with mock.patch.object(tangkeys, "let", let), mock.patch.object(unlock, "waiting_place", lambda h, tunnels=True: None), \
                mock.patch.object(unlock, "ring_servers", lambda fleet, resolve: {}), mock.patch.object(util, "say", lambda *a: None):
            self.assertEqual(cli.unlock_too(f, self.roles, self.ms, [f.hosts["lychee"]]), ["lychee"])
            self.assertEqual((let.call_args.args[3], let.call_args.kwargs["person"]), (cli.PLANNED_MINUTES, True))   # its emergency key too
            cli.unlock_disks(f, {}, ["lychee"])                                                  # Unlock disk: its minutes
            self.assertEqual(let.call_args.args[3], 5)


# ---- Boot SSH turned off: out of the boot system (backlog 535) ------------------------------------------------------------
class BootSystem:
    """A machine's root in a folder, with stand-ins for what makes its boot system. `boot()`: what the boot system of each
    kernel holds (Debian: update-initramfs's images; CoreOS: the next boot's, as rpm-ostree makes it)."""

    def __init__(self, test, tools):
        self.root = tempfile.mkdtemp(prefix="bootsys-")
        test.addCleanup(shutil.rmtree, self.root, True)
        self.bin = os.path.join(self.root, "bin")
        for d in ("bin", "boot", "pkgs", "state", "etc/ssh", "var/lib/kiwi-server", "var/lib/dpkg/info", "etc/initramfs-tools/hooks", "etc/initramfs-tools/conf.d",
                  "etc/initramfs-tools/scripts/init-premount", "etc/initramfs-tools/scripts/init-bottom"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        for name, text in tools.items():
            with open(os.path.join(self.bin, name), "w") as f:
                f.write("#!/bin/sh\nR=%s\n%s" % (self.root, text))
            os.chmod(os.path.join(self.bin, name), 0o755)

    def here(self, script):
        script = script.replace('"$DESTDIR/', '"$DESTDIR@')     # (inside the boot system that is made: as it is)
        for a in ("/etc/", "/var/lib/kiwi-server", "/run/kiwi-server", "/var/lib/dpkg/", "/boot/", "/lib/modules/", "/usr/share/initramfs-tools"):
            script = script.replace(a, self.root + a)
        return script.replace('"$DESTDIR@', '"$DESTDIR/')

    def run(self, script, data=b""):
        r = subprocess.run(["bash", "-c", self.here(script)], input=data, capture_output=True, timeout=60,
                           env=dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], KIWI_OSTREE_SLEEP="0"))
        if r.returncode:
            raise util.KiwiError("exit %d: %s" % (r.returncode, r.stderr.decode()[-400:]))
        return r.stdout

    def path(self, *p):
        return os.path.join(self.root, *p)

    def exists(self, *p):
        return os.path.lexists(self.path(*p))


DEBIAN_TOOLS = {
    # dpkg's status as Debian 13 says it (the lab of 26 Dec 2026: a purge that stopped at its trigger on a full /boot leaves
    # dropbear-initramfs "config-files" and initramfs-tools "half-configured"; an install, the package "installed" and
    # initramfs-tools "half-configured"; the next apt run with room ends both)
    "dpkg": 'case "$1" in -s) [ -e "$R/pkgs/$2" ] && echo "Status: install ok $(cat "$R/pkgs/$2")" ;;\n'
            '--configure) echo "$*" >> "$R/state/dpkg"; [ -e "$R/state/full-trigger" ] || echo installed > "$R/pkgs/initramfs-tools" ;;\n'
            '*) exit 1 ;; esac\n',
    "dpkg-query": 'for a; do p=$a; done; [ -e "$R/pkgs/$p" ] || exit 1; cat "$R/pkgs/$p"\n',
    # the package: its hook, its config folder with a host key (its postinst makes one); purged, its conffile goes, not the rest.
    # Both make the running kernel's boot system (initramfs-tools' trigger): with state/full-trigger that fails after the
    # package is in, or out to its "config-files", and apt says dpkg's error. state/apt-locked: another apt holds dpkg's lock
    "apt-get": 'for p; do pkg=$p; done\n'
               'if [ -e "$R/state/apt-locked" ]; then echo "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (apt-get)" >&2; exit 100; fi\n'
               'case "$*" in\n'
               '*install*) for a; do case $a in -*|*=*|install) ;; *) echo installed > "$R/pkgs/$a" ;; esac; done; mkdir -p "$R/usr/share/initramfs-tools/hooks" "$R/etc/dropbear/initramfs"\n'
               '  : > "$R/usr/share/initramfs-tools/hooks/dropbear"; echo PRIVATE > "$R/etc/dropbear/initramfs/dropbear_ed25519_host_key"\n'
               '  echo "#" > "$R/etc/dropbear/initramfs/dropbear.conf" ;;\n'
               '*purge*) rm -f "$R/usr/share/initramfs-tools/hooks/dropbear" "$R/etc/dropbear/initramfs/dropbear.conf"\n'
               '  if [ -e "$R/state/full-trigger" ]; then echo config-files > "$R/pkgs/$pkg"; else rm -f "$R/pkgs/$pkg"; fi ;;\nesac\n'
               'if [ -e "$R/state/full-trigger" ]; then echo half-configured > "$R/pkgs/initramfs-tools"\n'
               '  echo "E: Sub-process /usr/bin/dpkg returned an error code (1)" >&2; exit 100; fi\n',
    # its public half from the private one, as the real one derives it; one it cannot read: an error
    "dropbearkey": 'case "$1" in -y) grep -qs PRIVATE "$3" || { echo "Error: Failed reading $3" >&2; exit 1; }\n'
                   '  echo "Public key portion is:"; echo "ssh-ed25519 AAAAC3NzaBootHostKey$(cksum < "$3" | cut -d" " -f1) root@quince"\n'
                   '  echo "Fingerprint: sha256!! x" ;; -t) echo PRIVATE > "$4" ;; esac\n',
    "dropbear": 'echo "Dropbear v2025.88" >&2\n',
    # initramfs-tools 0.148 as the lab of 26 Dec 2026 ran it on Debian 13 (~/kiwi-dev/h-535s/, h-1277r/): `-u` the newest kernel's
    # image only, `-u -k VERSION` that one (made when it is not there), `-k all` every one. mkinitramfs reads conf.d first (in its
    # own shell: kiwi-boot-lock), then the hooks, /usr/share's (dropbear's: the keys that may log in) before /etc's (kiwi-server's
    # own that need no hook-functions; the tunnel's and the loopback as their files), into IMAGE.new, moved over the image; then
    # the post-update hooks (run-parts: Armbian's 99-uboot), whose failure is update-initramfs's. As lsinitramfs lists it, with
    # "keys:SUM" for the keys that went in. A full /boot (state/full-VERSION): cpio fails, the image before stays, exit 1.
    # state/slow: seconds between dropbear's hook and kiwi-server's; state/clash: a VERSION whose image another one wrote then.
    # state/after-VERSION: a post-update hook fails after the image was made
    "update-initramfs": r"""echo "$*" >> "$R/state/built"
for c in "$R"/etc/initramfs-tools/conf.d/*; do [ -f "$c" ] && . "$c"; done
all=$(ls "$R"/boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' | sort -V)
case "$*" in *"-k all"*) vs=$all ;; *"-k "*) vs=$(printf '%s\n' "$*" | sed 's/.*-k //') ;; *) vs=$(printf '%s\n' $all | tail -n 1) ;; esac
for v in $vs; do
    i=$R/boot/initrd.img-$v
    echo "update-initramfs: Generating /boot/initrd.img-$v"
    if [ -e "$R/state/full-$v" ]; then
        echo "cpio: write error: No space left on device" >&2; echo "E: mkinitramfs failure uncompressed cpio 2" >&2
        echo "update-initramfs: failed for /boot/initrd.img-$v with 1." >&2; exit 1
    fi
    mkdir "$R/state/writing-$v" 2>/dev/null || echo "$v" >> "$R/state/clash"
    { if [ -e "$R/usr/share/initramfs-tools/hooks/dropbear" ]; then
          echo usr/sbin/dropbear
          if [ -e "$R/etc/dropbear/initramfs/authorized_keys" ]; then
              echo root-Xq3vA1b2c4/.ssh/authorized_keys; echo "keys:$(sha256sum < "$R/etc/dropbear/initramfs/authorized_keys" | cut -c1-8)"
          fi
          for f in "$R"/etc/dropbear/initramfs/dropbear*; do [ ! -e "$f" ] || echo "etc/dropbear/${f##*/}"; done
      fi
    } > "$i.new"
    [ ! -e "$R/state/slow" ] || sleep "$(cat "$R/state/slow")"
    DESTDIR=$(mktemp -d); export DESTDIR
    for h in "$R"/etc/initramfs-tools/hooks/kiwi-boot-sum "$R"/etc/initramfs-tools/hooks/kiwi-ring-timeouts; do [ ! -x "$h" ] || sh "$h"; done
    { (cd "$DESTDIR" && find . -mindepth 1 | sed 's|^\./||' | sort)
      [ ! -e "$R/etc/initramfs-tools/hooks/kiwi-relay" ] || [ ! -s "$R/etc/kiwi-server/boot-relay/key" ] || echo etc/kiwi-relay/key
      [ ! -e "$R/etc/initramfs-tools/scripts/init-premount/kiwi-loopback" ] || echo scripts/init-premount/kiwi-loopback
    } >> "$i.new"
    rm -rf "$DESTDIR"; mv -f "$i.new" "$i"; rmdir "$R/state/writing-$v" 2>/dev/null
    for h in "$R"/etc/initramfs/post-update.d/*; do
        [ -x "$h" ] || continue
        "$h" "$v" "$i" || { echo "run-parts: $h exited with return code 1" >&2; exit 1; }
    done
    [ ! -e "$R/state/after-$v" ] || { echo "run-parts: /etc/initramfs/post-update.d/zz-other exited with return code 1" >&2; exit 1; }
done
""",
    # (the lab of 26 Dec 2026: an image cut short lists what it reads, then "unmkinitramfs: zstd failed", exit 1)
    "lsinitramfs": 'echo "$1" >> "$R/state/listed"; cat "$1"\n'
                   'if [ -e "$R/state/unread-${1##*initrd.img-}" ]; then echo "unmkinitramfs: zstd failed" >&2; exit 1; fi\n',
    "sync": '[ ! -e "$R/state/sync-fails" ] || exit 1\ntail -n 1 "$R/state/built" >> "$R/state/synced"\n',
    # u-boot's: a header of 64 bytes, then the image as it is (an Orange Pi 4 LTS: uInitrd 64 bytes bigger than its initrd.img)
    "mkimage": 'for a; do s=${d:-}; d=$a; done\n{ printf "%064d" 0; cat "$s"; } > "$d"\n'
               'if [ -e "$R/state/mkimage-cut" ]; then truncate -s 100 "$d"; echo "mkimage: write error" >&2; exit 1; fi\n',
}

# Armbian's post-update hook as it is on an Orange Pi 4 LTS (Armbian 26.8.1, read 26 Dec 2026; the lab of boot-images-lab.sh
# runs it on a Debian VM too)
ARMBIAN_99_UBOOT = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "drills", "armbian-99-uboot")).read()

SSH_IN_IT = ("usr/sbin/dropbear", "root-Xq3vA1b2c4/.ssh/authorized_keys", "etc/dropbear/dropbear_ed25519_host_key", "etc/kiwi-relay/key")


def image(m, kernel):
    """What lsinitramfs lists of that kernel's boot system."""
    return open(m.path("boot", "initrd.img-" + kernel)).read().split()


COREOS_TOOLS = {
    # rpm-ostree as far as these scripts ask it: its own regeneration of the boot system, layered packages, initramfs-etc
    # rpm-ostree 2026.3 as the lab proof of 26 Dec 2026 read it off Fedora CoreOS 45 (~/kiwi-dev/h-535q/probe-*.log): `status
    # --json` its deployments, the one that boots next first, then (state/rollback) the one kept for a rollback, which holds what it
    # had; `status --jsonpath` (refused beside --json) an array of one; `initramfs --disable` an error where it is off already.
    # Each deployment also carries the base's own metadata (base-commit-meta), as the real one does
    "rpm-ostree": r"""S=$R/state
q() { f=1; printf '['; for a in $(cat "$1" 2>/dev/null); do [ -n "$f" ] || printf ', '; f=; printf '"%s"' "$a"; done; printf ']'; }
next() {
    p='[ ]'; [ ! -e $S/dracut-sshd ] || p='[ "dracut-sshd" ]'
    g=false; [ ! -e $S/regen ] || g=true
    printf '{\n    "unlocked" : "none",\n    "base-commit-meta" : {\n      "ostree.linux" : "7.3.4-300.fc45.x86_64",\n      "rpmostree.initramfs-args" : [ "--add=ignition", "--no-hostonly" ]\n    },\n    "booted" : true,\n    "staged" : false,\n    "requested-packages" : %s,\n    "packages" : %s,\n    "regenerate-initramfs" : %s,\n    "initramfs-args" : %s,\n    "initramfs-etc" : %s,\n    "requested-local-packages" : [ ]\n  }' \
        "$p" "$p" "$g" "$(q $S/regen)" "$(q $S/etc)"
}
case "$1 ${2:-}" in
"initramfs ") if [ -e $S/regen ]; then echo "Initramfs regeneration: enabled"; echo "Initramfs args: $(cat $S/regen)"; else echo "Initramfs regeneration: disabled"; fi ;;
"initramfs --enable") shift 2; echo "$*" > $S/regen ;;
"initramfs --disable") [ -e $S/regen ] || { echo "error: initramfs regeneration state is already disabled" >&2; exit 1; }; rm -f $S/regen ;;
"install "*) : > $S/dracut-sshd ;;
"uninstall dracut-sshd") [ -e $S/dracut-sshd ] || { echo "error: Package/capability dracut-sshd is not currently requested" >&2; exit 1; }; rm $S/dracut-sshd ;;
"status --json")
    case "${3:-}" in
    "") printf '{\n  "deployments" : [\n  %s' "$(next)"; [ ! -e $S/rollback ] || printf ',\n  %s' "$(cat $S/rollback)"; printf '\n  ]\n}\n' ;;
    *) echo "error: Cannot specify both --json and --jsonpath" >&2; exit 1 ;;
    esac ;;
"status --jsonpath")
    [ ! -e $S/no-answer ] || { echo "error: Unknown option --jsonpath" >&2; exit 1; }
    # (beside a staged one: the deployment that runs, and nothing after that)
    [ "$3" = '$.deployments[0]' ] || { printf '[\n'; [ "$3" != '$.deployments[1]' ] || cat $S/running 2>/dev/null; printf ']\n'; exit 0; }
    if [ -e $S/pending ]; then
        printf '[\n  %s\n]\n' "$(next)" | sed 's/"booted" : true/"booted" : false/; s/"staged" : false/"staged" : true/'
    else
        printf '[\n  %s\n]\n' "$(next)"
    fi ;;
"status --jsonpath="*) echo "rpm-ostree $*: not stood in for" >&2; exit 9 ;;
"initramfs-etc --untrack-all") rm -f $S/etc ;;
"initramfs-etc --track") shift; for a; do [ "$a" = --track ] || echo "$a" >> $S/etc; done ;;
*) echo "rpm-ostree $*: not stood in for" >&2; exit 9 ;;
esac
""",
    "ssh-keygen": 'for f; do :; done\necho PRIVATE > "$f"; echo "ssh-ed25519 AAAAC3NzaDracutHostKey" > "$f.pub"\n',
}


def coreos_boot(m):
    """What CoreOS's next boot system holds: its regeneration's (dracut-sshd and the files it takes in), else the image's own
    with what initramfs-etc carries in."""
    regen = m.path("state", "regen")
    if os.path.exists(regen):
        got = (["dracut-sshd"] if m.exists("state", "dracut-sshd") else []) + open(regen).read().replace(m.root, "").split()
        return [a for a in got if a.startswith("--arg=/") or a == "dracut-sshd"]
    return ["the image's own"] + (open(m.path("state", "etc")).read().replace(m.root, "").split() if m.exists("state", "etc") else [])


TARGETS = [("papaya", "203.0.113.5", 22, "10.8.0.1", 61009, 2222)]


class Machine:
    """A machine of the network with stand-ins for what makes its boot system (BootSystem)."""

    def host(self, target, ssh=False):
        tmp = tempfile.mkdtemp(prefix="fleet-")
        self.addCleanup(shutil.rmtree, tmp, True)
        fleet = types.SimpleNamespace(resolve_path=lambda rel: os.path.join(tmp, rel))
        util.write_text(fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), json.dumps({"quince": ["abc"], "lime": ["abc"]}))
        return types.SimpleNamespace(name="quince", target=target, fleet=fleet, cfg={"unlock": {"ssh": ssh, "rings": ["infra"]},
                                                                                       "debian": {"encrypt": True}})

    def off(self, m, h, said=None):
        dropped = []
        with mock.patch.object(unlock.remote, "run", lambda tgt, script, data=b"", **k: m.run(script, data)), \
                mock.patch.object(bootrelay, "no_boot_ssh", lambda host: dropped.append(host.name) or []), \
                mock.patch.object(util, "say", said.append if said is not None else lambda *a: None), \
                mock.patch.object(util, "warn", (lambda t: said.append("warning: " + t)) if said is not None else util.warn):
            return unlock.boot_ssh_off(h, "root@quince"), dropped

    def with_boot_ssh(self, part):
        with mock.patch.object(bootrelay, "participants", lambda f: {"quince": 61009}), \
                mock.patch.object(bootrelay, "known_hosts", lambda h, t: "203.0.113.5 ssh-ed25519 AAAAmaster\n"):
            return part(types.SimpleNamespace(name="quince", fleet=None), TARGETS)

    def debian(self):
        """A Debian machine with two kernels, Boot SSH and its tunnel set up as an apply does it."""
        m = BootSystem(self, DEBIAN_TOOLS)
        for kernel in ("6.1", "6.12"):
            os.makedirs(m.path("lib", "modules", kernel))
            open(m.path("boot", "vmlinuz-" + kernel), "w").close()
        return m

    def prepare(self, m, keys=b"no-pty ssh-ed25519 AAAAunlock kiwi\n"):
        script = unlock.BOOT_IMAGES + unlock.PREPARE_DROPBEAR % ('DROPBEAR_OPTIONS="-p 2222 -s -j -k"', unlock.LOOPBACK_PATH,
                                                                 unlock.LOOPBACK_HOOK, self.with_boot_ssh(bootrelay.debian_part))
        return m.run(script, keys)



class TestBootSSHOffIsOutOfTheBootSystem(Machine, unittest.TestCase):
    """unlock.ssh false: the network no longer used Boot SSH, but its SSH server, the keys that may log in, its host key and the
    tunnel's key with its dial scripts stayed on the unencrypted boot partition until a reinstall (backlog 535). Its default stays:
    on for an encrypted machine."""

    def test_debian_and_armbian(self):
        m = self.debian()
        self.assertIn(b"ssh-ed25519 AAAAC3NzaBootHostKey", self.prepare(m))
        for kernel in ("6.1", "6.12"):
            for f in SSH_IN_IT:
                self.assertIn(f, image(m, kernel), kernel)
        for target in ("debian", "armbian"):
            self.assertEqual(self.off(m, self.host(target, ssh=True)), (False, []))     # on: nothing goes
        h = self.host("debian")
        self.assertEqual(self.off(m, h), (True, ["quince"]))
        for kernel in ("6.1", "6.12"):          # every kernel's boot system made anew: no SSH server, no key, no tunnel
            self.assertEqual([f for f in image(m, kernel) if not f.startswith("etc/kiwi-boot")], ["etc"], kernel)
        for p in ("pkgs/dropbear-initramfs", "etc/dropbear/initramfs", "etc/kiwi-server/boot-relay", unlock.LOOPBACK_PATH[1:],
                  "etc/initramfs-tools/hooks/kiwi-relay", "etc/initramfs-tools/scripts/init-premount/kiwi-relay",
                  "etc/initramfs-tools/scripts/init-bottom/kiwi-relay", "etc/initramfs-tools/conf.d/kiwi-relay",
                  bootrelay.POST_UPDATE_PATH[1:], "var/lib/kiwi-server/boot-ssh-off.due"):
            self.assertFalse(m.exists(*p.split("/")), p)
        self.assertEqual((unlock.boot_ssh_word(h.fleet, "quince")[0], unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN).get("quince")), ("gone", []))
        # the next apply: nothing there, nothing made
        built = open(m.path("state", "built")).read()
        self.assertEqual(self.off(m, h), (False, ["quince"]))
        self.assertEqual(open(m.path("state", "built")).read(), built)
        # cut off before the older kernel's boot system was made: the next apply makes it
        open(m.path("var", "lib", "kiwi-server", "boot-ssh-off.due"), "w").close()
        util.write_text(m.path("boot", "initrd.img-6.1"), "usr/sbin/dropbear\n")
        self.assertEqual(self.off(m, h)[0], True)
        self.assertEqual(open(m.path("state", "built")).read(), built + "-u -k 6.1\n")
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1"))
        # a disk that is not encrypted never had it: not even asked
        plain = types.SimpleNamespace(**dict(vars(self.host("debian")), cfg={"unlock": {"ssh": False, "rings": []}, "debian": {}}))
        with mock.patch.object(unlock.remote, "run", mock.Mock(side_effect=AssertionError("asked"))):
            self.assertFalse(unlock.boot_ssh_off(plain, "t"))

    def test_controller_keys_stay_on_record_until_boot_ssh_is_gone(self):
        for failure in ("apt-locked", "full-trigger", "full-6.1", None):
            with self.subTest(failure=failure):
                h, m = self.host("debian"), self.debian()
                if failure:
                    self.prepare(m)
                    util.write_text(m.path("state", failure), "")
                    said = []
                    self.assertEqual(self.off(m, h, said), (False, ["quince"]))
                    self.assertTrue(said)
                    self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"], ["abc"])
                    self.assertTrue(m.exists("etc/initramfs-tools/conf.d/kiwi-relay"))
                    self.assertTrue(m.exists(bootrelay.POST_UPDATE_PATH[1:]))
                    os.unlink(m.path("state", failure))
                # With no Boot SSH to start with there is no "removed" line, and no reason to keep the note either.
                self.assertEqual(self.off(m, h)[0], bool(failure))
                self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN), {"lime": ["abc"], "quince": []})

    def test_coreos_and_ucore(self):
        m = BootSystem(self, COREOS_TOOLS)
        part, say = self.with_boot_ssh(bootrelay.coreos_part)
        script = unlock.PREPARE_DRACUT_SSHD.replace("# KIWI_RELAY_PART", part).replace("# KIWI_RELAY_SAY", say)
        self.assertIn(b"ssh-ed25519 AAAAC3NzaDracutHostKey", m.run(script, b"restrict ssh-ed25519 AAAAunlock kiwi\n"))
        had = coreos_boot(m)
        self.assertIn("dracut-sshd", had)
        self.assertIn("--arg=/etc/kiwi-relay", had)
        self.assertIn("--arg=/usr/bin/kiwi-boot-unlock", had)
        h = self.host("coreos")
        self.assertEqual(self.off(m, h), (True, ["quince"]))
        m.run(unlock.RING_TIMEOUTS_COREOS)              # (what unlock.bind does next: Clevis's time limits, carried in)
        self.assertEqual(coreos_boot(m), ["the image's own", "/etc/kiwi-curl/.curlrc",
                                          "/etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf"])
        for p in ("etc/dracut-sshd", "etc/ssh/dracut_ssh_host_ed25519_key", "etc/ssh/dracut_ssh_host_ed25519_key.pub",
                  "etc/kiwi-server/boot-relay", "etc/kiwi-server/unlock-boot.mark", "state/dracut-sshd"):
            self.assertFalse(m.exists(*p.split("/")), p)
        self.assertEqual(self.off(m, self.host("ucore"))[0], False)        # nothing left, nothing asked of rpm-ostree
        # dracut-sshd taken out by hand already: the rest goes all the same
        m.run(script, b"restrict ssh-ed25519 AAAAunlock kiwi\n")
        os.remove(m.path("state", "dracut-sshd"))
        self.assertEqual(self.off(m, self.host("ucore"))[0], True)
        self.assertFalse(m.exists("etc", "dracut-sshd"))
        self.assertFalse(m.exists("state", "regen"))

    def coreos_with_rollback(self):
        """A CoreOS machine with Boot SSH whose deployment that had it is kept for a rollback (the lab proof of 26 Dec 2026,
        Fedora CoreOS 45: its initramfs arguments still name dracut-sshd and kiwi-curl)."""
        m = BootSystem(self, COREOS_TOOLS)
        part, say = self.with_boot_ssh(bootrelay.coreos_part)
        script = unlock.PREPARE_DRACUT_SSHD.replace("# KIWI_RELAY_PART", part).replace("# KIWI_RELAY_SAY", say)
        m.run(script, b"restrict ssh-ed25519 AAAAunlock kiwi\n")
        rollback = m.run("rpm-ostree status --jsonpath '$.deployments[0]'").decode().strip()[1:-1].strip() \
            .replace('"booted" : true', '"booted" : false')
        util.write_text(m.path("state", "rollback"), rollback)
        return m

    def test_coreos_records_only_the_booted_deployment(self):
        for ssh in (False, True):
            with self.subTest(ssh=ssh):
                m, h = self.coreos_with_rollback(), self.host("coreos", ssh)
                h.fleet.hosts = {"quince": h}
                unlock._keep_json(h.fleet, unlock.CONTROLLER_KEYS_GONE, {"abc": {"name": "pixel", "still": ["quince"]}})
                util.write_text(m.path("state", "pending"), "")

                def apply():
                    if not ssh:
                        return self.off(m, h)
                    with mock.patch.object(unlock.remote, "run", lambda tgt, script, data=b"": m.run(script, data)), \
                            mock.patch.object(unlock.remote, "addresses", return_value=["192.0.2.7"]), \
                            mock.patch.object(bootrelay, "boot_targets", return_value=[]), \
                            mock.patch.object(bootrelay, "coreos_part", return_value=("", "")), \
                            mock.patch.object(bootrelay, "named", side_effect=lambda h, lines, key: lines), \
                            mock.patch.object(bootrelay, "took"), mock.patch.object(unlock, "authorized_lines", return_value=["restrict ssh-ed25519 AAAAnew"]):
                        unlock._initramfs_ssh(h, "root@quince")

                for _ in range(2):         # also the fast path on a second apply
                    apply()
                    self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"], ["abc"])
                    self.assertTrue(unlock.takes_password(h))
                    self.assertEqual(unlock.boot_keys_out(h.fleet), [])
                os.remove(m.path("state", "pending"))
                apply()
                self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"], [])
                self.assertEqual(unlock.takes_password(h), ssh)
                self.assertEqual(unlock.boot_keys_out(h.fleet), [("pixel", "quince")])
                self.assertEqual(unlock.boot_keys_out(h.fleet), [])

    def test_coreos_a_deployment_lost_in_a_power_cut_is_no_confirmation(self):
        """rpm-ostree stages the new boot system, and a power cut before the shutdown loses it. The files and the mark in /etc stay, and with
        them the next apply left early and wrote down that the running boot system has the new keys: it still let the removed controller in,
        and not the new one. The deployment that runs names what went into it."""
        for target in ("coreos", "ucore"):
            m, h = BootSystem(self, COREOS_TOOLS), self.host(target, ssh=True)

            def apply(*keys):
                with mock.patch.object(unlock.remote, "run", lambda tgt, script, data=b"": m.run(script, data)), \
                        mock.patch.object(unlock.remote, "addresses", return_value=["192.0.2.7"]), \
                        mock.patch.object(bootrelay, "boot_targets", return_value=[]), mock.patch.object(bootrelay, "coreos_part", return_value=("", "")), \
                        mock.patch.object(bootrelay, "named", side_effect=lambda h, lines, key: lines), mock.patch.object(bootrelay, "took"), \
                        mock.patch.object(unlock, "authorized_lines", return_value=["restrict " + k for k in keys]), \
                        mock.patch.object(unlock, "controller_keys", return_value={k: k for k in keys}):
                    unlock._initramfs_ssh(h, "root@quince")
                return unlock.boot_ssh_word(h.fleet, "quince")[0], unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"]
            old, new = "ssh-ed25519 AAAAold", "ssh-ed25519 AAAAnew"
            self.assertEqual(apply(old), ("there", [unlock.key_print(old)]))
            runs = open(m.path("state", "regen")).read()
            util.write_text(m.path("state", "pending"), "")
            self.assertEqual(apply(new), ("keys", [unlock.key_print(old)]))
            self.assertEqual(apply(new), ("keys", [unlock.key_print(old)]))
            os.remove(m.path("state", "pending"))
            staged = open(m.path("state", "regen")).read()
            self.assertNotEqual(staged, runs)
            util.write_text(m.path("state", "regen"), runs)             # the power cut: the deployment from before runs on
            run, m.run = m.run, lambda script, data=b"": util.write_text(m.path("state", "pending"), "") or run(script, data)
            self.assertEqual(apply(new), ("keys", [unlock.key_print(old)]))         # (staged once more, not taken as there)
            m.run = run
            self.assertEqual(open(m.path("state", "regen")).read(), staged)
            os.remove(m.path("state", "pending"))
            self.assertEqual(apply(new), ("there", [unlock.key_print(new)]))        # (it started with it)
            # an OS update waits beside it: nothing of Boot SSH is new there, and it stays confirmed
            util.write_text(m.path("state", "pending"), "")
            self.assertEqual(apply(new), ("there", [unlock.key_print(new)]))

    def install(self, m, h, *keys):
        with mock.patch.object(unlock.remote, "run", lambda tgt, script, data=b"": m.run(script, data)), \
                mock.patch.object(unlock.remote, "addresses", return_value=["192.0.2.7"]), \
                mock.patch.object(bootrelay, "boot_targets", return_value=[]), mock.patch.object(bootrelay, "coreos_part", return_value=("", "")), \
                mock.patch.object(bootrelay, "named", side_effect=lambda h, lines, key: lines), mock.patch.object(bootrelay, "took"), \
                mock.patch.object(unlock, "authorized_lines", return_value=["restrict " + k for k in keys]), \
                mock.patch.object(unlock, "controller_keys", return_value={k: k for k in keys}):
            unlock._initramfs_ssh(h, "root@quince")
        return unlock.boot_ssh_word(h.fleet, "quince")[0], unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN).get("quince")

    def staged(self, m, update=False):
        """Something waits for the next start beside the deployment that runs; `update`: an OS update, with all that one has."""
        util.write_text(m.path("state", "running"), m.run("rpm-ostree status --jsonpath '$.deployments[0]'").decode().strip()[1:-1].strip() + "\n")
        if update:
            util.write_text(m.path("state", "pending"), "")

    def test_coreos_with_an_os_update_that_waits_is_known(self):
        """An OS update is staged for weeks on a machine nobody restarts. What the network did not know by then, a first Boot SSH or one that
        went, stayed "not sure" for as long: the deployment that boots next said nothing of the one that runs, and that one was not asked
        (a reader, 31 Dec 2026)."""
        old, new = "ssh-ed25519 AAAAold", "ssh-ed25519 AAAAnew"
        for target in ("coreos", "ucore"):
            m, h = BootSystem(self, COREOS_TOOLS), self.host(target, ssh=True)
            self.install(m, h, old)
            self.staged(m, update=True)
            for word in ("install", "keys", "try", "", "gone"):
                unlock._boot_ssh_is(h, word)
                unlock._keep_json(h.fleet, unlock.CONTROLLER_KEYS_IN, {})
                self.assertEqual(self.install(m, h, old), ("there", [unlock.key_print(old)]), word)
            # other keys are only in the one that waits: the boot system of now takes the ones of before
            unlock._boot_ssh_is(h, "try")
            self.assertEqual(self.install(m, h, new), ("keys", [unlock.key_print(old)]))
            self.assertEqual(self.install(m, h, new), ("keys", [unlock.key_print(old)]))
            # it goes: out of the next one, and it is there until that one started
            h.cfg["unlock"]["ssh"] = False
            self.off(m, h)
            self.assertEqual(unlock.boot_ssh_word(h.fleet, "quince")[0], "out")
            self.off(m, h)
            self.assertEqual(unlock.boot_ssh_word(h.fleet, "quince")[0], "out")
            os.remove(m.path("state", "pending"))
            self.staged(m, update=True)             # (started without it, and the next OS update is staged already)
            self.off(m, h)
            self.assertEqual((unlock.boot_ssh_word(h.fleet, "quince")[0], unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"]), ("gone", []))

    def test_the_machine_knows_that_it_went_because_tang_does_it_alone(self):
        """Its agent goes by files from before the removal, or by a spare's copy of the network's record (a reader, 31 Dec 2026): the mark is
        on the machine before anything goes, and goes only when Boot SSH is in its boot system again. A binding that its agent made since
        the start that is the proof leaves Boot SSH where it is."""
        for target in ("debian", "coreos"):
            with self.subTest(target=target):
                m, h = self.debian() if target == "debian" else self.coreos_with_rollback(), self.host(target)
                if target == "debian":
                    self.prepare(m)
                mark, anew = m.path(*unlock.BOOT_SSH_OUT[1:].split("/")), m.path("run", "kiwi-server", "bound-anew")
                has = lambda m=m, target=target: m.exists("pkgs", "dropbear-initramfs") if target == "debian" else m.exists("state", "dracut-sshd")
                unlock._boot_ssh_is(h, "there")
                os.makedirs(os.path.dirname(anew))
                util.write_text(anew, "")
                with mock.patch.object(unlock, "tang_only", return_value=True):
                    said = []

                    def goes():
                        with mock.patch.object(unlock.remote, "run", lambda tgt, script, data=b"", **k: m.run(script, data)), \
                                mock.patch.object(bootrelay, "no_boot_ssh"), mock.patch.object(util, "say", said.append):
                            return unlock.boot_ssh_off(h, "root@quince", proven=True), unlock.boot_ssh_word(h.fleet, "quince")[0], has(), os.path.exists(mark)
                    self.assertEqual(goes(), (False, "there", True, False))
                    self.assertIn("quince: Boot SSH stays until Tang has unlocked the disk at a start: it was bound anew just now", said)
                    os.remove(anew)
                    tools = m.path("bin", "dpkg-query" if target == "debian" else "rpm-ostree")
                    text = util.read_text(tools)
                    util.write_text(tools, text.replace("\n", "\n[ -e %s ] || exit 9\n" % mark, 1))      # (before anything is touched)
                    os.chmod(tools, 0o755)
                    self.assertEqual(goes(), (True, "gone", False, True))
                    util.write_text(tools, text)
                    os.chmod(tools, 0o755)
                    self.assertEqual(goes(), (False, "gone", False, True))
                    util.write_text(anew, "")                       # (new keys for the same way since: it is still out)
                    self.assertEqual(goes(), (False, "gone", False, True))
                    if target == "debian":                          # (and one of before that is back goes)
                        self.prepare(m)
                        self.assertEqual(goes(), (True, "gone", False, True))
                    os.remove(anew)
                if target == "coreos":
                    h.cfg["unlock"]["ssh"] = True
                    self.staged(m, update=True)
                    self.assertEqual(self.install(m, h, "ssh-ed25519 AAAAa")[0], "install")
                    self.assertTrue(os.path.exists(mark))           # (only its next start has it)
                    os.remove(m.path("state", "pending"))
                    self.assertEqual(self.install(m, h, "ssh-ed25519 AAAAa")[0], "there")
                    self.assertFalse(os.path.exists(mark))
                util.write_text(mark, "")                           # switched off by a person: that one's to know, and nothing waits for an apply
                h.cfg["unlock"]["ssh"] = False
                self.off(m, h)
                self.assertFalse(os.path.exists(mark))

    def test_coreos_clevis_time_limits_come_back_beside_a_rollback(self):
        """The whole status was read, the rollback's arguments named kiwi-curl: the time limits were never carried in again
        ("No tracked files" after 3 applies). Only the deployment that boots next counts."""
        m = self.coreos_with_rollback()
        for apply in range(4):
            self.off(m, self.host("coreos"))
            self.assertEqual(m.run(unlock.RING_TIMEOUTS_COREOS), b"updated\n" if apply == 0 else b"", apply)   # then: there already
        self.assertEqual(coreos_boot(m), ["the image's own", "/etc/kiwi-curl/.curlrc",
                                          "/etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf"])

    def test_coreos_without_an_answer_about_its_next_boot_nothing_is_done(self):
        """rpm-ostree that does not say what the next boot holds: said, nothing taken out, nothing carried in (no guess from the
        whole status, which the rollback is in too)."""
        m = self.coreos_with_rollback()
        util.write_text(m.path("state", "no-answer"), "")
        said = []
        self.assertEqual(self.off(m, self.host("coreos"), said)[0], False)
        self.assertEqual(said, ["warning: quince: its Boot SSH is off, but still in its boot system: exit 1: rpm-ostree did not say "
                                "what its next boot holds (status --jsonpath). The next apply tries again"])
        self.assertTrue(m.exists("state", "dracut-sshd") and m.exists("state", "regen") and m.exists("etc", "dracut-sshd"))
        self.assertEqual(m.run(unlock.RING_TIMEOUTS_COREOS), b"unknown\n")
        self.assertFalse(m.exists("state", "etc"))

    def test_coreos_says_it_once_and_the_rollback_stays(self):
        """The rollback still listed dracut-sshd: every apply said again that Boot SSH went. It is said once, with the rollback
        that still has it; the rollback stays (an OS rollback is a safety net)."""
        m = self.coreos_with_rollback()
        said = []
        for _apply in range(3):
            self.off(m, self.host("coreos"), said)
        self.assertEqual(said, ["quince: Boot SSH is out of its boot system from its next boot on; its previous deployment, "
                                "kept for a rollback, has it until the next OS update"])
        self.assertIn(b'"dracut-sshd"', m.run("rpm-ostree status --json"))
        os.remove(m.path("state", "rollback"))                         # (pushed out by an OS update)
        m = self.coreos_with_rollback()
        os.remove(m.path("state", "rollback"))
        said.clear()
        self.off(m, self.host("coreos"), said)
        self.assertEqual(said, ["quince: Boot SSH is out of its boot system from its next boot on"])

    def test_every_apply_takes_it_out(self):
        """unlock.bind (a machine with Tang servers; on CoreOS before Clevis's time limits go in), an apply of a machine without
        them, the control node's own apply, and an apply whose Tang servers are away (renew_boot_ssh)."""
        src = util.read_text(os.path.join(ur.ROOT, "lib", "kiwiserver", "unlock.py"))
        bind = src[src.index("def bind(host, tgt, servers"):src.index("# ---- data disks")]
        self.assertLess(bind.index("boot_ssh_off(host, tgt"), bind.index("boot.timeouts(host, tgt)"))
        apply = util.read_text(os.path.join(ur.ROOT, "lib", "kiwiserver", "cli.py"))
        self.assertIn("without_tang(h, tgt, control=True)", apply)
        self.assertIn("without_tang(h, tgt)\n", apply)
        h = self.host("debian")
        h.cfg["unlock"]["rings"] = []
        with mock.patch.object(unlock, "boot_ssh_off") as remove, mock.patch.object(unlock, "unbind_rings"), \
                mock.patch.object(unlock.remote, "run", return_value=b""):
            for control in (True, False):
                cli.without_tang(h, "t", control=control)
            self.assertEqual(remove.call_args_list, [mock.call(h, "t")] * 2)
        went = []
        with mock.patch.object(unlock, "boot_ssh_off", lambda h, tgt: went.append(h.name)):
            cli.renew_boot_ssh(types.SimpleNamespace(name="quince", cfg={"unlock": {"ssh": False}}), "t", {})
        self.assertEqual(went, ["quince"])

    def test_its_tunnel_key_goes_from_the_masters(self):
        tmp = tempfile.mkdtemp(prefix="relay-")
        self.addCleanup(shutil.rmtree, tmp, True)
        fleet = types.SimpleNamespace(resolve_path=lambda rel: os.path.join(tmp, rel), hosts={"papaya": "papaya", "medlar": "medlar"})
        util.write_text(fleet.resolve_path(bootrelay.RECORD), json.dumps({
            "machines": {"quince": {"key": "ssh-ed25519 AAAA", "port": 61009, "dials": ["papaya", "medlar"]}, "lime": {}},
            "masters": {"papaya": {"keys": {"quince": {}, "lime": {}}}, "medlar": {"keys": {"quince": {}}}, "fig": {"keys": {"lime": {}}}},
            "allowed": {"quince": {"at": 1}}}))
        set_up = []

        def setup(master, run=None):
            set_up.append(master)
            if master == "medlar":
                raise util.KiwiError("away")
        with mock.patch.object(bootrelay, "setup_master", setup), mock.patch.object(util, "say", lambda *a: None):
            self.assertEqual(bootrelay.no_boot_ssh(types.SimpleNamespace(name="quince", fleet=fleet)), ["medlar"])
        self.assertEqual(sorted(set_up), ["medlar", "papaya"])
        rec = bootrelay._record(fleet)
        self.assertEqual((sorted(rec["machines"]), rec["allowed"]), (["lime"], {}))

    def test_its_default_stays(self):
        """On for an encrypted machine, off for one whose disk is not (config.Host), as before."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "fleet.yaml")
            util.write_text(path, """
defaults: {role: bare, domain: home, admin: {password_hash: $6$x$y}}
hosts:
  debian-crypt: {target: debian, debian: {encrypt: true}}
  debian-parts: {target: debian, debian: {partitioning: crypto}}
  board-crypt: {target: armbian, armbian: {board: odroidm1, encrypt: true}}
  coreos: {target: coreos}
  ucore: {target: ucore}
  off: {target: ucore, unlock: {ssh: false}}
  debian: {target: debian}
  board: {target: armbian, armbian: {board: odroidm1}}
  ram: {target: coreos-ram}
""")
            on = [n for n, h in config.Fleet.load(path).hosts.items() if h.cfg["unlock"]["ssh"]]
        self.assertEqual(on, ["debian-crypt", "debian-parts", "board-crypt", "coreos", "ucore"])


# ---- Boot SSH on: in every kernel's boot system (backlog 535, 26 Dec 2026) ---------------------------------------------------
class TestBootSSHIsInEveryBootSystem(Machine, unittest.TestCase):
    """Turned on, an apply made the newest kernel's boot system only (`update-initramfs -u`), turned off every one: after off
    and on again the older kernel's had no Boot SSH (seen: 6.12.117 without, 6.12.122 with), and started with it from the
    boot menu the machine waited at its screen. Each image is looked at now, a full /boot is said by its kernel."""

    def on(self, m, h=None, said=None):
        """What an apply runs for its Boot SSH (unlock._initramfs_ssh), on the stand-in machine: the kernels not made."""
        h = h or self.host("debian", ssh=True)
        part = self.with_boot_ssh(bootrelay.debian_part)
        with mock.patch.object(unlock.remote, "run", lambda tgt, script, data=b"", **k: m.run(script, data)), \
                mock.patch.object(unlock, "dropbear_conf", lambda host: 'DROPBEAR_OPTIONS="-p 2222 -s -j -k"'), \
                mock.patch.object(unlock, "authorized_lines", lambda host, servers=None, controllers=None: ["no-pty ssh-ed25519 AAAAunlock kiwi"]), \
                mock.patch.object(unlock, "controller_keys", lambda fleet: {"pixel": "ssh-ed25519 AAAApixel"}), \
                mock.patch.object(unlock.remote, "addresses", lambda host: ["192.0.2.7"]), \
                mock.patch.object(bootrelay, "boot_targets", lambda host: TARGETS), \
                mock.patch.object(bootrelay, "debian_part", lambda host, relay: part), \
                mock.patch.object(bootrelay, "named", lambda host, lines, key: lines), \
                mock.patch.object(bootrelay, "took", lambda host, out, relay: None), \
                mock.patch.object(util, "say", said.append if said is not None else lambda *a: None), \
                mock.patch.object(util, "warn", (lambda t: said.append("warning: " + t)) if said is not None else util.warn):
            return unlock._initramfs_ssh(h, "root@quince")

    def assert_ssh(self, m, *kernels):
        for kernel in kernels:
            got = image(m, kernel)
            self.assertEqual([f for f in SSH_IN_IT if f not in got], [], kernel)

    def test_on_again_reaches_every_kernel(self):
        m = self.debian()
        self.on(m)
        self.assert_ssh(m, "6.1", "6.12")
        self.off(m, self.host("debian"))
        self.assertEqual([f for f in image(m, "6.1") + image(m, "6.12") if f in SSH_IN_IT], [])
        self.assertEqual(self.on(m), [])
        self.assert_ssh(m, "6.1", "6.12")              # (origin/main: 6.1 without it)

    def test_a_machine_left_so_is_put_right_by_its_next_apply(self):
        """As an older release left a test machine: the newest kernel's with Boot SSH, the older one's without, nothing marked. The next
        apply, no setting touched, makes both."""
        m = self.debian()
        self.on(m)
        for f in (unlock.SUM_HOOK_PATH, unlock.BOOT_SEEN):
            os.remove(m.path(*f[1:].split("/")))
        util.write_text(m.path("boot", "initrd.img-6.1"), "usr\nusr/lib\n")
        util.write_text(m.path("boot", "initrd.img-6.12"), "\n".join(SSH_IN_IT) + "\n")
        self.assertEqual(self.on(m), [])
        self.assert_ssh(m, "6.1", "6.12")

    def test_an_image_that_did_not_reach_the_disk_is_not_made(self):
        """`sync` failed (a boot partition with a bad block), and the image counted as made: the old Tang binding went, and a power cut then left
        a boot system without Boot SSH, or none (Codex, 30 Dec 2026). It is said by its kernel, and the next apply makes it again."""
        for target in ("debian", "armbian"):
            m, said = self.debian(), []
            h = self.host(target, ssh=True)
            util.write_text(m.path("state", "sync-fails"), "")
            self.assertEqual(self.on(m, h, said), ["6.1", "6.12"])
            self.assertEqual((unlock.images_left(h)[1], unlock.boot_ssh_word(h.fleet, "quince")[0]), (True, "try"))
            self.assertFalse(unlock.agent_may_move(h))
            self.assertIn("it could not be written to the disk", said[0])
            os.remove(m.path("state", "sync-fails"))
            built = open(m.path("state", "built")).read()
            self.assertEqual(self.on(m, h), [])
            self.assertEqual(open(m.path("state", "built")).read(), built * 2)
            self.assertEqual(unlock.boot_ssh_word(h.fleet, "quince")[0], "there")

    def test_only_an_older_kernel_without_it_leaves_it_there(self):
        """The kernel it starts by default has it: that is the boot system that counts. Not made for that one: not sure."""
        for bad, word in (("6.1", "there"), ("6.12", "try")):
            m, h = self.debian(), self.host("debian", ssh=True)
            util.write_text(m.path("state", "full-" + bad), "")
            self.assertEqual(self.on(m, h, []), [bad])
            self.assertEqual(unlock.boot_ssh_word(h.fleet, "quince")[0], word)

    def test_an_apply_that_changes_nothing_makes_and_reads_nothing(self):
        m = self.debian()
        self.on(m)
        built, listed = (open(m.path("state", f)).read() for f in ("built", "listed"))
        self.assertEqual(built, "-u -k 6.1\n-u -k 6.12\n")      # (each kernel's, never `-u` alone: that is the newest's only)
        self.on(m)
        self.assertEqual((open(m.path("state", "built")).read(), open(m.path("state", "listed")).read()), (built, listed))
        # a key that may log in came: both made again
        self.prepare(m, b"no-pty ssh-ed25519 AAAAother kiwi\n")
        self.assertEqual(open(m.path("state", "built")).read(), built * 2)

    def test_its_private_keys_are_not_in_the_mark(self):
        """The mark is the fingerprint of what goes into the boot system, read from its files: its host key and the tunnel's key
        by their public half only (what is summed, read here), and a key of its own changes it (an outside review, 26 Dec 2026:
        a stand-in that said the same public half for any key proved neither). One dropbearkey cannot read: by its size and time."""
        m = self.debian()
        self.on(m)
        summed = m.path("state", "summed")
        util.write_text(os.path.join(m.bin, "sha256sum"), "#!/bin/sh\ntee -a %s | %s\n" % (summed, shutil.which("sha256sum")))
        os.chmod(os.path.join(m.bin, "sha256sum"), 0o755)
        mark = lambda: m.run("sh %s sum" % unlock.SUM_HOOK_PATH).strip()     # noqa: E731
        keys = ("etc/dropbear/initramfs/dropbear_ed25519_host_key", "etc/kiwi-server/boot-relay/key")
        for n, f in enumerate(keys):
            self.assertTrue(m.exists(*f.split("/")), f)
            util.write_text(m.path(*f.split("/")), "PRIVATE x7Qz%d secret half\n" % n)
        was = mark()
        text = open(summed).read()
        self.assertNotIn("x7Qz", text)
        self.assertEqual(text.count("ssh-ed25519 AAAAC3NzaBootHostKey"), 2)
        for f in keys:                                      # a key of its own: another public half, another mark
            util.write_text(m.path(*f.split("/")), "ANOTHER PRIVATE HALF\n")
            now = mark()
            self.assertNotEqual(now, was, f)
            was = now
        self.assertNotIn("ANOTHER", open(summed).read())
        util.write_text(m.path(*keys[0].split("/")), "BROKEN\n")      # one dropbearkey cannot read
        was = mark()
        util.write_text(m.path(*keys[0].split("/")), "BROKEN, longer\n")
        self.assertNotEqual(mark(), was)
        self.assertNotIn("BROKEN", open(summed).read())
        util.write_text(m.path("etc", "dropbear", "initramfs", "authorized_keys"), "no-pty ssh-ed25519 AAAAother kiwi\n")
        self.assertNotEqual(mark(), was)
        self.assertEqual(bootrelay.ON_MACHINE, "/etc/kiwi-server/boot-relay")    # (as SUM_HOOK names its files)

    def test_a_full_boot_is_said_by_its_kernel_and_the_others_are_made(self):
        m = self.debian()
        self.on(m)
        self.off(m, self.host("debian"))
        open(m.path("state", "full-6.1"), "w").close()
        said = []
        h = self.host("debian", ssh=True)
        self.assertEqual(self.on(m, h, said), ["6.1"])
        self.assert_ssh(m, "6.12")
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1"))      # (the image before stays)
        self.assertEqual(len(said), 1, said)
        self.assertRegex(said[0], r"^warning: quince: its boot system for kernel 6\.1 was not made anew: the boot partition is full "
                                  r"\(\d+ MB free\)\. Started with that kernel, Unlock disk may not reach it\. The next apply tries again$")
        self.assertEqual(unlock.images_left(h), (["6.1"], False))
        # a kernel's not made: the controllers' keys on record stay those of before (that one may still let one in that is gone)
        self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"], ["abc"])
        util.write_text(h.fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), json.dumps({"quince": ["before"]}))
        open(m.path("state", "full-6.12"), "w").close()
        util.write_text(m.path("etc", "initramfs-tools", "conf.d", "kiwi-unlock"), "IP=192.0.2.8::192.0.2.1:255.255.255.0::eth0:off\n")
        said.clear()
        self.assertEqual(self.on(m, h, said), ["6.1", "6.12"])
        self.assertEqual(unlock.images_left(h), (["6.1", "6.12"], True))         # (the one it starts by default among them)
        self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"], ["before"])
        # room again: the next apply makes both, says nothing
        for k in ("6.1", "6.12"):
            os.remove(m.path("state", "full-" + k))
        said.clear()
        self.assertEqual(self.on(m, h, said), [])
        self.assertEqual(said, [])
        self.assert_ssh(m, "6.1", "6.12")
        self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["quince"], [unlock.key_print("ssh-ed25519 AAAApixel")])

    def test_off_with_a_full_boot_is_not_said_as_done(self):
        m = self.debian()
        self.on(m)
        open(m.path("state", "full-6.1"), "w").close()
        said = []
        self.assertEqual(self.off(m, self.host("debian"), said)[0], False)
        self.assertEqual(len(said), 1, said)
        self.assertIn("its boot system for kernel 6.1 was not made anew", said[0])
        self.assertIn("Started with that kernel, it still has Boot SSH.", said[0])
        self.assertIn("usr/sbin/dropbear", image(m, "6.1"))
        self.assertTrue(m.exists("var", "lib", "kiwi-server", "boot-ssh-off.due"))
        os.remove(m.path("state", "full-6.1"))
        said.clear()
        self.assertEqual(self.off(m, self.host("debian"), said)[0], True)
        self.assertEqual(said, ["quince: Boot SSH is out of its boot system"])
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1"))

    def test_a_purge_whose_trigger_fails_on_a_full_boot_goes_on(self):
        """The lab, 26 Dec 2026: Boot SSH off on a full /boot. apt's purge made the running kernel's boot system at once, that
        failed, and the apply stopped there ("dpkg returned an error code (1)") with dropbear-initramfs left "config-files": none
        of the kernels' boot systems was looked at. Now the rest goes, each kernel's is said, the purge ends at the next apply."""
        m = self.debian()
        self.on(m)
        for f in ("full-trigger", "full-6.1"):
            open(m.path("state", f), "w").close()
        said = []
        self.assertEqual(self.off(m, self.host("debian"), said)[0], False)
        self.assertEqual(len(said), 1, said)
        self.assertIn("its boot system for kernel 6.1 was not made anew", said[0])
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.12"))     # (the other one made all the same)
        self.assertEqual(open(m.path("pkgs", "dropbear-initramfs")).read().strip(), "config-files")
        for f in ("full-trigger", "full-6.1"):
            os.remove(m.path("state", f))
        said.clear()
        self.assertEqual(self.off(m, self.host("debian"), said)[0], True)
        self.assertEqual(said, ["quince: Boot SSH is out of its boot system"])
        self.assertFalse(m.exists("pkgs", "dropbear-initramfs"))
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1"))

    def test_on_after_a_purge_that_stopped_halfway_installs_it_again(self):
        """dropbear-initramfs "config-files" counted as installed (dpkg -s says so too): Boot SSH on again never installed it, and
        its boot systems had no SSH server."""
        m = self.debian()
        util.write_text(m.path("pkgs", "dropbear-initramfs"), "config-files\n")
        self.assertEqual(self.on(m), [])
        self.assert_ssh(m, "6.1", "6.12")
        self.assertEqual(open(m.path("pkgs", "dropbear-initramfs")).read().strip(), "installed")
        # its install's own boot system failed (a full /boot): the package is in, each kernel's is said
        m = self.debian()
        for f in ("full-trigger", "full-6.12"):
            open(m.path("state", f), "w").close()
        said = []
        self.assertEqual(self.on(m, said=said), ["6.12"])
        self.assert_ssh(m, "6.1")
        self.assertEqual(len(said), 1, said)

    def test_the_time_limits_reach_every_kernel(self):
        """Clevis's time limits for a silent Tang server (.curlrc) and the network at boot (PREPARE_DEBIAN) went into the newest
        kernel's boot system only, as Boot SSH did."""
        m = self.debian()
        for p in unlock.DEBIAN_PACKAGES.split():
            util.write_text(m.path("pkgs", p), "installed\n")
        self.assertIn(b"updated", m.run(unlock.PREPARE_DEBIAN, b"192.0.2.7::192.0.2.1:255.255.255.0::IFACE:off\neth0\n"))
        for kernel in ("6.1", "6.12"):
            self.assertIn(".curlrc", image(m, kernel), kernel)
            self.assertIn("root/.curlrc", image(m, kernel), kernel)
        self.assertNotIn(b"updated", m.run(unlock.PREPARE_DEBIAN, b"192.0.2.7::192.0.2.1:255.255.255.0::IFACE:off\neth0\n"))

    def test_a_kernel_said_once_an_apply(self):
        h = self.host("debian", ssh=True)
        said, warned = set(), []
        out = b"image 6.1 failed 2048 - full\nimage 6.12 made\nimage-boots 6.12\n"
        with mock.patch.object(util, "warn", warned.append):
            self.assertEqual(unlock.images_said(h, out, said), (["6.1"], False))
            self.assertEqual(unlock.images_said(h, out, said), (["6.1"], False))
            self.assertEqual(unlock.images_left(h), (["6.1"], False))
            self.assertEqual(unlock.images_said(h, b"image 6.1 ok\nimage 6.12 failed 0 - said E: hook failed\nimage-boots 6.12\n"),
                             (["6.12"], True))
            self.assertEqual(unlock.images_said(h, b"image 6.1 failed 9000 - unread\nimage-boots 6.12\n"), (["6.1"], False))
            self.assertEqual(unlock.images_said(h, b"image - failed 0 - none\nimage-boots \n"), (["-"], True))
            self.assertEqual(unlock.images_said(h, b"image ? failed 0 - name\nimage 6.1 ok\nimage-boots 6.1\n"), (["?"], True))
            h.cfg["unlock"]["ssh"] = False
            unlock.images_said(h, b"image 6.1 failed 2048 ssh full\nimage 6.12 failed 2048 - full\nimage-boots 6.12\n")
        self.assertEqual(warned, [
            "quince: its boot system for kernel 6.1 was not made anew: the boot partition is full (2 MB free). Started with that "
            "kernel, Unlock disk may not reach it. The next apply tries again",
            "quince: its boot system for kernel 6.12 was not made anew: update-initramfs failed: E: hook failed. Started with that "
            "kernel, Unlock disk may not reach it. The next apply tries again",
            "quince: its boot system for kernel 6.1 was not made anew: lsinitramfs could not read it. Started with that kernel, "
            "Unlock disk may not reach it. The next apply tries again",
            "quince: no kernel in /boot with its modules: its boot systems were not looked at. The next apply tries again",
            "quince: a kernel in /boot has a name kiwi-server does not take: its boot systems were not looked at. The next apply "
            "tries again",
            "quince: its boot system for kernel 6.1 was not made anew: the boot partition is full (2 MB free). Started with that "
            "kernel, it still has Boot SSH. The next apply tries again",
            "quince: its boot system for kernel 6.12 was not made anew: the boot partition is full (2 MB free). The next apply "
            "tries again"])
        unlock.forget_images(h)
        self.assertEqual(unlock.images_left(h), ([], False))


# ---- what the outside reviews of #1277 found (26 Dec 2026) ----------------------------------------------------------------
class TestEachBootSystemIsAsSaid(Machine, unittest.TestCase):
    """An image is "made" only when update-initramfs said it was and it was read whole; on an Armbian board the one it boots is
    its kernel's; one boot system made at a time, apt's too; turned off, no copy keeps it. Each test fails on the branch as the
    reviews read it (41be663b)."""
    on = TestBootSSHIsInEveryBootSystem.on
    assert_ssh = TestBootSSHIsInEveryBootSystem.assert_ssh

    def board(self):
        """An Armbian board with two kernels: its post-update hook as the board has it, /boot/Image linked to the one installed
        last, the older one here (Armbian's kernel package links the kernel it installs, whatever its version)."""
        m = self.debian()
        os.makedirs(m.path("etc", "initramfs", "post-update.d"))
        hook = m.path("etc", "initramfs", "post-update.d", "99-uboot")
        util.write_text(hook, ARMBIAN_99_UBOOT.replace("/boot/", m.path("boot") + "/").replace("/etc/", m.path("etc") + "/"))
        os.chmod(hook, 0o755)
        util.write_text(m.path("etc", "armbian-release"), "BOARD=orangepi4-lts\nINITRD_ARCH=arm64\n")
        os.symlink("vmlinuz-6.1", m.path("boot", "Image"))
        return m

    def built(self, m):
        return open(m.path("state", "built")).read().splitlines() if m.exists("state", "built") else []

    def test_boot_ssh_images_are_private_before_the_first_apply(self):
        for target in ("debian", "armbian"):
            with self.subTest(target=target):
                m = self.debian()
                h = config.Fleet(m.path("fleet.yaml"), {"hosts": {"quince": {"target": target, target: {"encrypt": True},
                                 "unlock": {"ssh": True}}}}).hosts["quince"]
                if target == "debian":
                    # The installer copies its files to /target, then runs update-initramfs there.
                    os.makedirs(m.path("etc/dropbear/initramfs"))
                    script = debian.late_script(h).replace("T=/target", "T=").replace("/cdrom/", m.path("cdrom/"))
                    m.run('cp() { :; }; chmod() { :; }; sed() { :; }; ip() { :; }\n'
                          'in-target() { [ "$1" = systemctl ] || "$@"; }\n' + script)
                else:
                    m.run(armbian_build.customize(h) + "\nupdate-initramfs -u")
                self.assertEqual(os.stat(m.path("boot/initrd.img-6.12")).st_mode & 0o777, 0o600)
                self.assertEqual(m.run('for f in /etc/initramfs-tools/conf.d/*; do . "$f"; done; echo "$UMASK"'), b"0077\n")

    def test_boot_ssh_without_a_master_keeps_boot_images_private(self):
        m = self.board()
        self.on(m)
        h = self.host("armbian", ssh=True)
        files = [m.path("boot", name + k) for name in ("initrd.img-", "uInitrd-") for k in ("6.1", "6.12")]
        for f in files:
            os.chmod(f, 0o644)
        with mock.patch.object(bootrelay, "participants", return_value={}):
            part = bootrelay.debian_part(h, [])
        with mock.patch.object(self, "with_boot_ssh", return_value=part):
            self.prepare(m)
        self.assertFalse(m.exists("etc", "initramfs-tools", "hooks", "kiwi-relay"))
        self.assertIn("usr/sbin/dropbear", image(m, "6.1"))
        self.assertEqual([os.stat(f).st_mode & 0o777 for f in files], [0o600] * 4)
        self.assertEqual(m.run('for f in /etc/initramfs-tools/conf.d/*; do . "$f"; done; echo "$UMASK"'), b"0077\n")
        m.run("update-initramfs -u -k 6.1")
        self.assertEqual([os.stat(f).st_mode & 0o777 for f in files], [0o600] * 4)
        self.assertTrue(self.off(m, self.host("armbian"))[0])
        self.assertFalse(m.exists("etc", "initramfs-tools", "conf.d", "kiwi-relay"))
        self.assertFalse(m.exists(bootrelay.POST_UPDATE_PATH[1:]))

    def test_an_image_is_on_the_disk_before_it_is_said_to_be_made(self):
        """The lab, 30 Dec 2026: a machine whose power was cut a second after an apply had an older boot system. What an apply does next
        (the old Tang binding goes) counts on Boot SSH being there."""
        m, h = self.debian(), self.host("debian", ssh=True)
        self.assertEqual(self.on(m, h), [])
        made = [x for x in self.built(m) if "-k" in x]
        self.assertTrue(made)
        synced = open(m.path("state", "synced")).read().splitlines()
        self.assertEqual(synced, made)
        self.assertEqual(self.on(m, h), [])                 # nothing made, nothing to write
        self.assertEqual(open(m.path("state", "synced")).read().splitlines(), synced)

    def test_a_rebuild_that_update_initramfs_says_failed_is_not_made(self):
        """update-initramfs made the image, then a post-update hook of it failed: its exit status was thrown away, the image had
        the mark, and it was said "made" and never tried again."""
        m = self.debian()
        open(m.path("state", "after-6.1"), "w").close()
        said = []
        h = self.host("debian", ssh=True)
        self.assertEqual(self.on(m, h, said), ["6.1"])
        self.assertEqual(said, ["warning: quince: its boot system for kernel 6.1 was not made anew: update-initramfs failed: "
                                "run-parts: /etc/initramfs/post-update.d/zz-other exited with return code 1. Started with that "
                                "kernel, Unlock disk may not reach it. The next apply tries again"])
        n = self.built(m).count("-u -k 6.1")
        os.remove(m.path("state", "after-6.1"))
        self.assertEqual(self.on(m, h), [])                 # tried again, though its image has the mark of now
        self.assertEqual(self.built(m).count("-u -k 6.1"), n + 1)
        self.assertEqual(self.on(m, h), [])
        self.assertEqual(self.built(m).count("-u -k 6.1"), n + 1)

    def test_an_image_that_is_not_read_whole_is_not_called_right(self):
        """The lab, 26 Dec 2026: an image cut short lists its first 635 of 938 entries, the mark among them, then lsinitramfs fails.
        Its count of the mark alone said it was right."""
        m = self.debian()
        self.on(m)
        os.remove(m.path(*unlock.BOOT_SEEN[1:].split("/")))
        open(m.path("state", "unread-6.1"), "w").close()
        said = []
        self.assertEqual(self.on(m, said=said), ["6.1"])
        self.assertIn("-u -k 6.1", self.built(m)[2:])       # (made again, and still not read whole)
        self.assertEqual(said, ["warning: quince: its boot system for kernel 6.1 was not made anew: lsinitramfs could not read it. "
                                "Started with that kernel, Unlock disk may not reach it. The next apply tries again"])
        os.remove(m.path("state", "unread-6.1"))
        self.assertEqual(self.on(m), [])

    def test_no_rebuild_without_room_to_save_the_boards_boot_image(self):
        m = self.board()
        util.write_text(m.path("boot", "uInitrd-6.1"), "working image")
        os.symlink("uInitrd-6.1", m.path("boot", "uInitrd"))
        cp = m.path("bin", "cp")
        util.write_text(cp, '''#!/bin/bash
case ${!#} in */.kiwi-uInitrd-6.1.new) echo partial > "${!#}"; exit 1 ;; esac
exec /bin/cp "$@"
''', 0o755)
        said = m.run(unlock.BOOT_IMAGES + "\nboot_images || :")
        self.assertRegex(said, rb"image 6\.1 failed \d+ - full\n")
        self.assertEqual(self.built(m), ["-u -k 6.12"])
        self.assertFalse(m.exists("boot", ".kiwi-uInitrd-6.1.new"))
        self.assertEqual(os.readlink(m.path("boot", "uInitrd")), "uInitrd-6.1")
        self.assertEqual(util.read_text(m.path("boot", "uInitrd")), "working image")

    def test_a_board_starts_the_image_of_its_kernel(self):
        """Armbian's 99-uboot links /boot/uInitrd to the image made last: every kernel's made, the newest last, and a board that
        starts the older one (its /boot/Image) started it with the newer one's boot system. Now its own is made last and the link
        set back to it after another one's; its uInitrd is looked at too."""
        m = self.board()
        self.assertEqual(self.on(m), [])
        self.assertEqual(self.built(m), ["-u -k 6.12", "-u -k 6.1"])
        self.assertEqual(os.readlink(m.path("boot", "uInitrd")), "uInitrd-6.1")
        for k in ("6.1", "6.12"):
            u, i = (open(m.path("boot", n + k), "rb").read() for n in ("uInitrd-", "initrd.img-"))
            self.assertEqual(u[64:], i, k)
        # only the other kernel's made again: the link goes back to its own
        util.write_text(m.path("boot", "initrd.img-6.12"), "usr\n")
        self.assertEqual(self.on(m), [])
        self.assertEqual(self.built(m)[-1], "-u -k 6.12")
        self.assertEqual(os.readlink(m.path("boot", "uInitrd")), "uInitrd-6.1")
        # its uInitrd cut short (a power cut while 99-uboot wrote it): found, made again
        with open(m.path("boot", "uInitrd-6.1"), "r+b") as f:
            f.truncate(80)
        self.assertEqual(self.on(m), [])
        self.assertEqual(self.built(m)[-1], "-u -k 6.1")
        self.assertEqual(open(m.path("boot", "uInitrd-6.1"), "rb").read()[64:], open(m.path("boot", "initrd.img-6.1"), "rb").read())
        # mkimage fails: said, by its kernel, as the one it starts
        os.remove(m.path(*unlock.BOOT_SEEN[1:].split("/")))
        with open(m.path("boot", "uInitrd-6.1"), "r+b") as f:
            f.truncate(80)
        open(m.path("state", "mkimage-cut"), "w").close()
        said = []
        h = self.host("armbian", ssh=True)
        self.assertEqual(self.on(m, h, said), ["6.1"])
        self.assertEqual(unlock.images_left(h), (["6.1"], True))
        self.assertIn("kernel 6.1 was not made anew: update-initramfs failed: run-parts: ", said[0])
        # a link that points at another kernel's image is put back
        os.remove(m.path("state", "mkimage-cut"))
        self.assertEqual(self.on(m), [])
        os.remove(m.path("boot", "uInitrd"))
        os.symlink("uInitrd-6.12", m.path("boot", "uInitrd"))
        self.assertEqual(self.on(m), [])
        self.assertEqual(os.readlink(m.path("boot", "uInitrd")), "uInitrd-6.1")
        # the board's hook writes over the file the board starts from: where that breaks off, the one that worked is back
        works = open(m.path("boot", "uInitrd-6.1"), "rb").read()
        open(m.path("state", "mkimage-cut"), "w").close()
        os.remove(m.path(*unlock.BOOT_SEEN[1:].split("/")))
        util.write_text(m.path("boot", "initrd.img-6.1"), "etc\n")                         # (without what is set now: it is made anew)
        self.assertEqual(self.on(m, self.host("armbian", ssh=True), said), ["6.1"])
        self.assertEqual(open(m.path("boot", "uInitrd-6.1"), "rb").read(), works)
        # cut off in the middle of it (power): the next run puts it back first
        os.rename(m.path("boot", "uInitrd-6.1"), m.path("boot", ".kiwi-uInitrd-6.1"))
        util.write_text(m.path("boot", "uInitrd-6.1"), "half")
        self.assertEqual(self.on(m, self.host("armbian", ssh=True), said), ["6.1"])
        self.assertEqual(open(m.path("boot", "uInitrd-6.1"), "rb").read(), works)
        os.remove(m.path("state", "mkimage-cut"))
        self.assertEqual(self.on(m), [])
        self.assertEqual([f for f in os.listdir(m.path("boot")) if f.startswith(".kiwi")], [])

    def test_two_applies_at_once_take_turns(self):
        """Nothing kept two of them apart: both wrote the same IMAGE.new, and one moved a half image over the old one."""
        m = self.debian()
        util.write_text(m.path("state", "slow"), "1\n")
        script = m.here(unlock.BOOT_IMAGES + unlock.PREPARE_DROPBEAR % ('DROPBEAR_OPTIONS="-p 2222 -s -j -k"', unlock.LOOPBACK_PATH,
                                                                      unlock.LOOPBACK_HOOK, self.with_boot_ssh(bootrelay.debian_part)))
        env = dict(os.environ, PATH=m.bin + ":" + os.environ["PATH"])
        runs = [subprocess.Popen(["bash", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                for _ in range(2)]
        for r in runs:                          # both have their keys at once (communicate fed the second after the first ended)
            r.stdin.write(b"no-pty ssh-ed25519 AAAAunlock kiwi\n")
            r.stdin.close()
            r.stdin = None                       # communicate would flush the closed pipe before it waits
        outs = [r.communicate(timeout=60) for r in runs]
        self.assertEqual([r.returncode for r in runs], [0, 0], outs)
        self.assertFalse(m.exists("state", "clash"), open(m.path("state", "clash")).read() if m.exists("state", "clash") else "")
        self.assertEqual(sorted(self.built(m)), ["-u -k 6.1", "-u -k 6.12"])     # (the second found them made)
        self.assert_ssh(m, "6.1", "6.12")

    def test_a_child_that_reads_the_lock_file_again_does_not_wait_for_its_parent(self):
        """A child of that mkinitramfs that sources conf.d again (a package's hook) opened the lock anew and waited 15 minutes
        for the lock its own parent held. Under set -eu, as callers may run it."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        lock = os.path.join(d, "boot-images.lock")
        open(lock, "w").close()
        conf = os.path.join(d, "kiwi-boot-lock")
        util.write_text(conf, unlock.LOCK_CONF.replace(unlock.BOOT_LOCK, lock).replace(os.path.dirname(unlock.BOOT_LOCK), d))
        child = "set -eu; . %s; echo child" % conf
        env = {k: v for k, v in os.environ.items() if k != "KIWI_BOOT_LOCKED"}
        for name, run in (("the lock free at the start", "set -eu; . %s; sh -c %r; echo parent" % (conf, child)),
                          ("the lock held by the one that started it", "set -eu; exec 9>>%s; flock 9; KIWI_BOOT_LOCKED=1; "
                           "export KIWI_BOOT_LOCKED; . %s; sh -c %r; echo parent" % (lock, conf, child))):
            t0 = time.monotonic()
            try:
                r = subprocess.run(["sh", "-c", run], capture_output=True, timeout=20, env=env)
            except subprocess.TimeoutExpired:
                self.fail("%s: the child waited for its parent's lock" % name)
            self.assertEqual((r.returncode, r.stdout), (0, b"child\nparent\n"), (name, r.stderr))
            self.assertLess(time.monotonic() - t0, 5, name)

    def test_apts_own_rebuild_and_an_apply_take_turns(self):
        """apt's update-initramfs (a new kernel, a package's trigger) took the keys that may log in with dropbear's hook, then an
        apply wrote other ones, then kiwi-server's hook marked the image with the mark of the new ones: an image with the keys of
        before, called right by every apply after it."""
        m = self.debian()
        self.on(m)
        util.write_text(m.path("state", "slow"), "2\n")
        env = {k: v for k, v in os.environ.items() if k != "KIWI_BOOT_LOCKED"}
        apt = subprocess.Popen([os.path.join(m.bin, "update-initramfs"), "-u", "-k", "6.1"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=dict(env, PATH=m.bin + ":" + env["PATH"]))
        for _ in range(100):                    # its dropbear hook ran: the keys of before are in its image
            if m.exists("boot", "initrd.img-6.1.new"):
                break
            time.sleep(0.05)
        self.prepare(m, b"no-pty ssh-ed25519 AAAAother kiwi\n")
        apt.communicate(timeout=60)
        self.assertEqual(apt.returncode, 0)
        new = hashlib.sha256(b"no-pty ssh-ed25519 AAAAother kiwi\n").hexdigest()[:8]
        for k in ("6.1", "6.12"):
            self.assertIn("keys:" + new, image(m, k), k)
        self.assertFalse(m.exists("state", "clash"))

    def test_a_rebuild_cut_off_halfway_leaves_no_half_image(self):
        """A cut while update-initramfs wrote: its image beside the old one (IMAGE.new), never the one started; it takes room
        on the boot partition until something removes it."""
        m = self.debian()
        self.on(m)
        before = os.stat(m.path("boot", "initrd.img-6.1"))
        util.write_text(m.path("boot", "initrd.img-6.1.new"), "usr\n")
        self.assertEqual(self.on(m), [])
        self.assertFalse(m.exists("boot", "initrd.img-6.1.new"))
        self.assertEqual(os.stat(m.path("boot", "initrd.img-6.1")).st_ino, before.st_ino)

    def test_a_hook_that_lost_its_mode_is_put_right(self):
        m = self.debian()
        self.on(m)
        os.chmod(m.path(*unlock.SUM_HOOK_PATH[1:].split("/")), 0o644)
        os.remove(m.path(*unlock.BOOT_SEEN[1:].split("/")))
        util.write_text(m.path("boot", "initrd.img-6.1"), "usr\n")
        self.assertEqual(self.on(m), [])
        self.assertEqual(oct(os.stat(m.path(*unlock.SUM_HOOK_PATH[1:].split("/"))).st_mode & 0o777), "0o755")

    def test_what_a_full_boot_left_half_done_in_dpkg_is_ended(self):
        """The lab, 26 Dec 2026: after its trigger failed on a full /boot, initramfs-tools stayed "half-configured"; apt's next run
        ended it, an apply with nothing to install ran none."""
        m = self.debian()
        self.on(m)
        util.write_text(m.path("pkgs", "initramfs-tools"), "half-configured\n")
        self.on(m)
        self.assertEqual(open(m.path("state", "dpkg")).read(), "--configure --pending\n")
        self.assertEqual(open(m.path("pkgs", "initramfs-tools")).read().strip(), "installed")
        self.on(m)
        self.assertEqual(open(m.path("state", "dpkg")).read(), "--configure --pending\n")

    def test_kernel_names_are_taken_as_they_are(self):
        """Its kernels' names went through the shell's word splitting and grep's patterns: "6.1" removed the line of "6-1" from
        what was read, which was read again at every apply."""
        m = self.debian()
        os.makedirs(m.path("lib", "modules", "6-1"))
        open(m.path("boot", "vmlinuz-6-1"), "w").close()
        self.assertEqual(self.on(m), [])
        listed = open(m.path("state", "listed")).read()
        self.assertEqual(self.on(m), [])
        self.assertEqual(open(m.path("state", "listed")).read(), listed)
        open(m.path("boot", "vmlinuz-6.1 copy"), "w").close()       # (one no kernel has: said, never taken apart)
        said = []
        self.assertEqual(self.on(m, said=said), ["?"])
        self.assertEqual(len(said), 1, said)
        self.assertIn("a kernel in /boot has a name kiwi-server does not take", said[0])

    def test_a_kernel_without_its_modules_is_said(self):
        """A kernel in /boot whose modules are gone (a package half removed): skipped without a word, and "every image" was said
        of the ones looked at only."""
        m = self.debian()
        open(m.path("boot", "vmlinuz-6.2"), "w").close()
        said = []
        self.assertEqual(self.on(m, said=said), ["6.2"])
        self.assertEqual(said, ["warning: quince: its boot system for kernel 6.2 was not made anew: its kernel's modules are gone. "
                                "Started with that kernel, Unlock disk may not reach it. The next apply tries again"])
        self.assert_ssh(m, "6.1", "6.12")

    def test_clevis_installed_on_a_full_boot_goes_on_to_each_image(self):
        """The time limits' and the network's part (PREPARE_DEBIAN) installed Clevis under `set -e`: its trigger failing on a full
        /boot (the packages in, apt's exit 100) stopped it before any image was looked at."""
        m = self.debian()
        for f in ("full-trigger", "full-6.12"):
            open(m.path("state", f), "w").close()
        out = m.run(unlock.PREPARE_DEBIAN, b"192.0.2.7::192.0.2.1:255.255.255.0::IFACE:off\neth0\n").decode()
        self.assertIn("image 6.1 made", out)
        self.assertIn("image 6.12 failed", out)
        for p in unlock.DEBIAN_PACKAGES.split():
            self.assertEqual(open(m.path("pkgs", p)).read().strip(), "installed", p)

    def test_images_stay_private_until_the_last_dropbear_is_gone(self):
        m = self.debian()
        self.on(m)
        h = self.host("debian")
        full = m.path("state", "full-6.1")
        util.write_text(full, "full")
        # On the retry a local hook puts the server back into an otherwise current image.
        hook = m.path("etc", "initramfs", "post-update.d", "local")
        for reason in ("full", "left"):
            if reason == "left":
                os.remove(full)
                util.write_text(hook, '#!/bin/sh\n[ "$1" != 6.1 ] || echo usr/sbin/dropbear >> "$2"\n', 0o755)
            self.assertFalse(self.off(m, h, [])[0])
            self.assertEqual(unlock.images_left(h)[0], ["6.1"])
            self.assertIn("usr/sbin/dropbear", image(m, "6.1"))
            self.assertTrue(m.exists("var/lib/kiwi-server/boot-ssh-off.due"))
            self.assertEqual(m.run('for f in /etc/initramfs-tools/conf.d/*; do . "$f"; done; echo "$UMASK"'), b"0077\n")
        os.remove(hook)
        self.assertTrue(self.off(m, h)[0])
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1"))
        self.assertFalse(m.exists("var/lib/kiwi-server/boot-ssh-off.due"))
        self.assertFalse(m.exists("etc/initramfs-tools/conf.d/kiwi-relay"))

    def test_off_takes_the_copies_of_an_image_before_with_it(self):
        """update-initramfs keeps the image before as IMAGE.bak with backup_initramfs=yes: turned off, the one of each kernel held
        its SSH server, the keys that may log in, its host key and the tunnel's key, and "out of its boot system" was said."""
        m = self.debian()
        self.on(m)
        for k in ("6.1", "6.12"):
            shutil.copy(m.path("boot", "initrd.img-" + k), m.path("boot", "initrd.img-%s.bak" % k))
        util.write_text(m.path("boot", "initrd.img-6.1.dpkg-bak"), "usr/sbin/dropbear\n")
        util.write_text(m.path("boot", "initrd.img-6.12.old.bak"), "usr\n")        # (one without it stays)
        said = []
        self.assertEqual(self.off(m, self.host("debian"), said)[0], True)
        self.assertEqual(said, ["quince: Boot SSH is out of its boot system"])
        self.assertEqual(sorted(f for f in os.listdir(m.path("boot")) if "initrd" in f),
                         ["initrd.img-6.1", "initrd.img-6.12", "initrd.img-6.12.old.bak"])

    def test_off_looks_at_each_image_when_nothing_else_of_it_is_left(self):
        """Nothing of Boot SSH left on the machine but an older kernel's image (a purge and the files by hand, a cut before its mark):
        the script left at once and never looked."""
        m = self.debian()
        util.write_text(m.path("boot", "initrd.img-6.1"), "usr/sbin/dropbear\nroot-Xq3vA1b2c4/.ssh/authorized_keys\n")
        util.write_text(m.path("boot", "initrd.img-6.12"), "usr\n")
        self.assertEqual(self.off(m, self.host("debian"))[0], False)       # (nothing to say gone: none of its files were there)
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1"))
        self.assertEqual(self.built(m), ["-u -k 6.1", "-u -k 6.12"])

    def test_a_purge_that_fails_is_not_taken_for_done(self):
        """A purge that failed for another reason than a full /boot (dpkg's lock) was taken for done once the package was at its
        "config-files": "out of its boot system" said at every apply, the package never purged."""
        m = self.debian()
        self.on(m)
        for f in ("full-trigger", "full-6.1"):
            open(m.path("state", f), "w").close()
        self.off(m, self.host("debian"))
        for f in ("full-trigger", "full-6.1"):
            os.remove(m.path("state", f))
        self.assertEqual(open(m.path("pkgs", "dropbear-initramfs")).read().strip(), "config-files")
        open(m.path("state", "apt-locked"), "w").close()
        said = []
        h = self.host("debian")
        self.assertEqual(self.off(m, h, said)[0], False)
        self.assertEqual(said, ["warning: quince: its Boot SSH is off, but dropbear-initramfs was not purged (E: Could not get lock "
                                "/var/lib/dpkg/lock-frontend. It is held by process 4242 (apt-get)). The next apply tries again"])
        self.assertEqual(unlock.images_left(h), (["dropbear-initramfs"], False))
        self.assertTrue(m.exists("var", "lib", "kiwi-server", "boot-ssh-off.due"))
        self.assertNotIn("usr/sbin/dropbear", image(m, "6.1") + image(m, "6.12"))
        os.remove(m.path("state", "apt-locked"))
        said.clear()
        self.assertEqual(self.off(m, h, said)[0], True)
        self.assertEqual(said, ["quince: Boot SSH is out of its boot system"])
        self.assertFalse(m.exists("pkgs", "dropbear-initramfs"))
        self.assertEqual(self.off(m, h)[0], False)              # (said once)


if __name__ == "__main__":
    unittest.main()
