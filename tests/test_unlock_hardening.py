"""Disk unlock hardened (the outside review of 26 Dec 2026, backlog 535): each finding found true here, with the test that failed
before its repair. A Tang server switched off on its Settings tab, the control node's own ways of Unlock disk, Self-unlock asked
outside its window, the binding on record before the data disks had it, the proof of a new binding against minutes a person
gave, the window's restart in the middle of an apply, At boot of one machine from Kiwi Server, what the audit log keeps, the
one-time LUKS password of an Armbian build, and Boot SSH turned off: out of the boot system (Debian and Armbian, CoreOS and
uCore), read in a stand-in of the boot system that is made."""
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import test_tang_keys
import test_unlock_review as ur
import test_unlock_set as us
from kiwiserver import bootrelay, cli, config, control as controlmod, tangkeys, unlock, util
from kiwiserver.targets import armbian_build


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

    def bind(self, f, data, rows=(("/srv", "tang"),)):
        g = config.Fleet.load(f.path)

        def disks(*_a, **_k):
            if isinstance(data, Exception):
                raise data
            return data
        with mock.patch.object(unlock, "tree", lambda host, servers: {"pin": "tang"}), \
                mock.patch.object(unlock.luks, "current_key", lambda host: "k"), \
                mock.patch.object(unlock.remote, "run", lambda *a, **k: b""), \
                mock.patch.object(unlock, "_rebind", lambda *a, **k: True), \
                mock.patch.object(unlock, "leash_script", lambda *a: ""), \
                mock.patch.object(unlock, "data_disks", disks), mock.patch.object(unlock, "data_rows", lambda h: list(rows)), \
                mock.patch.object(unlock, "_initramfs_ssh", lambda *a: None), mock.patch.object(util, "warn", lambda *a: None):
            unlock.bind(g.hosts["lychee"], object(), {})
        return tangkeys.applied(g).get("lychee")

    def test_the_tang_servers_before_answer_until_every_disk_has_the_new_binding(self):
        f = us.network(self)
        ur.TestTheBindingStaysUntilItIsBoundAnew.control(self, f).save_settings("lychee", {("unlock", "rings"): ["home"]})
        before = {"rings": ["infra"], "threshold": 1}
        self.assertEqual(self.bind(f, {"/srv": "bound to keys its Tang servers no longer have"}), before)
        self.assertEqual(self.bind(f, util.KiwiError("lychee: its data disks did not answer")), before)
        self.assertEqual(self.bind(f, {"/srv": "missing"}), {"rings": ["home"], "threshold": 1})      # (bound anew when it is back)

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
        self.assertEqual(src.count("tangkeys.lend(host.fleet, servers, [host.name], 2)"), 2)       # _rebind and data_disks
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
        build = armbian_build.BUILD % {"c": armbian_build.CONTAINER, "args": "BOARD=x"}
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
        f = us.network(self)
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
        for d in ("bin", "boot", "pkgs", "state", "etc/ssh", "var/lib/kiwi-server", "etc/initramfs-tools/hooks", "etc/initramfs-tools/conf.d",
                  "etc/initramfs-tools/scripts/init-premount", "etc/initramfs-tools/scripts/init-bottom"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        for name, text in tools.items():
            with open(os.path.join(self.bin, name), "w") as f:
                f.write("#!/bin/sh\nR=%s\n%s" % (self.root, text))
            os.chmod(os.path.join(self.bin, name), 0o755)

    def here(self, script):
        for a in ("/etc/", "/var/lib/kiwi-server", "/boot/", "/usr/share/initramfs-tools"):
            script = script.replace(a, self.root + a)
        return script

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
    "dpkg": '[ "$1" = -s ] && [ -e "$R/pkgs/$2" ]\n',
    # the package: its hook, its config folder with a host key (its postinst makes one); purged, its conffile goes, not the rest
    "apt-get": 'for p; do pkg=$p; done\ncase "$*" in\n'
               '*install*) : > "$R/pkgs/$pkg"; mkdir -p "$R/usr/share/initramfs-tools/hooks" "$R/etc/dropbear/initramfs"\n'
               '  : > "$R/usr/share/initramfs-tools/hooks/dropbear"; echo PRIVATE > "$R/etc/dropbear/initramfs/dropbear_ed25519_host_key"\n'
               '  echo "#" > "$R/etc/dropbear/initramfs/dropbear.conf" ;;\n'
               '*purge*) rm -f "$R/pkgs/$pkg" "$R/usr/share/initramfs-tools/hooks/dropbear" "$R/etc/dropbear/initramfs/dropbear.conf" ;;\nesac\n',
    "dropbearkey": 'case "$1" in -y) echo "ssh-ed25519 AAAAC3NzaBootHostKey root@quince" ;; -t) echo PRIVATE > "$4" ;; esac\n',
    "dropbear": 'echo "Dropbear v2025.88" >&2\n',
    # initramfs-tools: -u the newest kernel's image, -k all every kernel's; what goes in, a line each
    "update-initramfs": 'echo "$*" >> "$R/state/built"\nk="6.12"; case "$*" in *"-k all"*) k="6.1 6.12" ;; esac\n'
                        'for v in $k; do {\n'
                        '  [ ! -e "$R/usr/share/initramfs-tools/hooks/dropbear" ] || { echo dropbear; for f in "$R"/etc/dropbear/initramfs/*; do [ -e "$f" ] && echo "file ${f##*/}"; done; }\n'
                        '  [ ! -e "$R/etc/initramfs-tools/hooks/kiwi-relay" ] || [ ! -s "$R/etc/kiwi-server/boot-relay/key" ] || echo "relay key"\n'
                        '  [ ! -e "$R/etc/initramfs-tools/scripts/init-premount/kiwi-loopback" ] || echo loopback\n'
                        '} > "$R/boot/initrd.img-$v"; done\n',
}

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
    [ "$3" = '$.deployments[0]' ] || { echo "rpm-ostree $*: not stood in for" >&2; exit 9; }
    printf '[\n  %s\n]\n' "$(next)" ;;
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


class TestBootSSHOffIsOutOfTheBootSystem(unittest.TestCase):
    """unlock.ssh false: the network no longer used Boot SSH, but its SSH server, the keys that may log in, its host key and the
    tunnel's key with its dial scripts stayed on the unencrypted boot partition until a reinstall (backlog 535). Its default stays:
    on for an encrypted machine."""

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

    def test_debian_and_armbian(self):
        m = BootSystem(self, DEBIAN_TOOLS)
        script = unlock.PREPARE_DROPBEAR % ('DROPBEAR_OPTIONS="-p 2222 -s -j -k"', unlock.LOOPBACK_PATH, unlock.LOOPBACK_HOOK,
                                            self.with_boot_ssh(bootrelay.debian_part))
        self.assertIn(b"ssh-ed25519 AAAAC3NzaBootHostKey", m.run(script, b"no-pty ssh-ed25519 AAAAunlock kiwi\n"))
        with open(m.path("boot", "initrd.img-6.1"), "w") as f:     # (an older kernel's, made while Boot SSH was on)
            f.write("dropbear\nfile authorized_keys\nfile dropbear_ed25519_host_key\nrelay key\n")
        self.assertEqual(open(m.path("boot", "initrd.img-6.12")).read().split("\n")[:1], ["dropbear"])
        self.assertIn("file authorized_keys", open(m.path("boot", "initrd.img-6.12")).read())
        self.assertIn("relay key", open(m.path("boot", "initrd.img-6.12")).read())
        for target in ("debian", "armbian"):
            self.assertEqual(self.off(m, self.host(target, ssh=True)), (False, []))     # on: nothing goes
        h = self.host("debian")
        self.assertEqual(self.off(m, h), (True, ["quince"]))
        for kernel in ("6.1", "6.12"):          # every kernel's boot system made anew: no SSH server, no key, no tunnel
            self.assertEqual(open(m.path("boot", "initrd.img-" + kernel)).read(), "", kernel)
        for p in ("pkgs/dropbear-initramfs", "etc/dropbear/initramfs", "etc/kiwi-server/boot-relay", unlock.LOOPBACK_PATH[1:],
                  "etc/initramfs-tools/hooks/kiwi-relay", "etc/initramfs-tools/scripts/init-premount/kiwi-relay",
                  "etc/initramfs-tools/scripts/init-bottom/kiwi-relay", "etc/initramfs-tools/conf.d/kiwi-relay",
                  bootrelay.POST_UPDATE_PATH[1:], "var/lib/kiwi-server/boot-ssh-off.due"):
            self.assertFalse(m.exists(*p.split("/")), p)
        self.assertNotIn("quince", unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN))
        # the next apply: nothing there, nothing made
        built = open(m.path("state", "built")).read()
        self.assertEqual(self.off(m, h), (False, ["quince"]))
        self.assertEqual(open(m.path("state", "built")).read(), built)
        # cut off before its boot system was made: the next apply makes it
        open(m.path("var", "lib", "kiwi-server", "boot-ssh-off.due"), "w").close()
        self.assertEqual(self.off(m, h)[0], True)
        self.assertGreater(len(open(m.path("state", "built")).read()), len(built))
        # a disk that is not encrypted never had it: not even asked
        plain = types.SimpleNamespace(**dict(vars(self.host("debian")), cfg={"unlock": {"ssh": False, "rings": []}, "debian": {}}))
        with mock.patch.object(unlock.remote, "run", mock.Mock(side_effect=AssertionError("asked"))):
            self.assertFalse(unlock.boot_ssh_off(plain, "t"))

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
        self.assertLess(bind.index("boot_ssh_off(host, tgt)"), bind.index("RING_TIMEOUTS_COREOS"))
        apply = util.read_text(os.path.join(ur.ROOT, "lib", "kiwiserver", "cli.py"))
        self.assertEqual(apply.count("elif not unlock.wanted(h):      # Boot SSH off: out of its boot system"), 2)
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
        src = util.read_text(os.path.join(ur.ROOT, "lib", "kiwiserver", "config.py"))
        self.assertIn('ssh=self.target in ("debian", "armbian", "coreos", "ucore") and self._disk_encrypted()', src)


if __name__ == "__main__":
    unittest.main()
