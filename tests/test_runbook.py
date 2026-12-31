"""The runbook (runbook.py, docs/design/runbook.md): the table in the fleet file, checked, and what
it says per machine: what is done, with a line or without one."""
import fcntl
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import runbook  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


def fleet(defaults=None, target="ucore", **own):
    f = types.SimpleNamespace(defaults={"runbook": defaults or []}, hosts={})
    for name, role, site, modules in (("medlar", "node", "home", ["git", "games"]), ("sorbet", "master", "netcup", ["vpn-server"])):
        f.hosts[name] = types.SimpleNamespace(name=name, role=role, modules=modules, fleet=f, target=target,
                                              cfg={"network": {"site": site}}, overrides={"runbook": own[name]} if name in own else {})
    return f


class TestRunbook(unittest.TestCase):
    def test_the_first_line_that_fits_wins_its_own_first(self):
        f = fleet([{"case": "part-down", "for": "role:node", "do": "restart", "after": 2, "tries": 3},
                   {"case": "part-down", "for": "all", "do": "tell"},
                   {"case": "machine-gone", "for": "site:netcup", "do": "restart", "after": 15},
                   {"case": "disk-full", "for": "part:git", "do": "prune-images", "at": 90}],
                  sorbet=[{"case": "part-down", "for": "sorbet", "do": "restart"}])
        medlar, sorbet = runbook.for_machine(f.hosts["medlar"]), runbook.for_machine(f.hosts["sorbet"])
        self.assertEqual((medlar["part-down"]["do"], medlar["machine-gone"], medlar["disk-full"]["do"]), ("restart", None, "prune-images"))
        self.assertEqual((sorbet["part-down"]["after"] if "after" in sorbet["part-down"] else None, sorbet["machine-gone"]["do"]),
                         (None, "restart"))
        self.assertEqual(runbook.sentence("part-down", medlar["part-down"]),
                         "When an app is down: restarted after 2 minutes, at most 3 times a day, then left to a person.")
        self.assertEqual(runbook.sentence("disk-full", medlar["disk-full"]), "When its disk fills up: old images of its apps are removed at 90 %.")
        self.assertEqual(runbook.sentence("machine-gone", None), "When it is unreachable: you are told; nothing is done.")
        self.assertEqual(runbook.errors(f), [])

    def test_what_a_line_may_say(self):
        for bad in ({"case": ["fire"], "do": "tell"}, {"case": "fire", "do": "tell"}, {"case": "part-down", "do": "reinstall"}, {"case": "part-down", "do": "tell", "when": 1},
                    {"case": "part-down", "do": "tell", "for": "group:x"}, {"case": "part-down", "do": "tell", "after": "soon"},
                    {"case": "part-down", "do": "tell", "at": 90}, {"case": "disk-full", "do": "tell", "at": 120}, "tell"):
            with self.assertRaises(KiwiError, msg=bad):
                runbook.lines({"runbook": [bad]})
        self.assertEqual(len(runbook.errors(fleet([{"case": "x"}], medlar=["y"]))), 2)
        with self.assertRaises(KiwiError):
            runbook.lines({"runbook": {"case": "part-down"}})


SYSTEMCTL = r'''#!/bin/bash
# systemctl cat|is-failed|is-active|restart UNIT: a unit is a file $NET/units/NAME holding its state
for a in "$@"; do case $a in -q) ;; *) set -- "$@" "$a" ;; esac; shift; done
what=$1; u=${2%.service}; f=$NET/units/$u
case $what in
    cat) [ -e "$f" ] ;;
    is-failed) [ "$(cat "$f" 2>/dev/null)" = failed ] ;;
    is-active) [ "$(cat "$f" 2>/dev/null)" = active ] || [ "$(cat "$f" 2>/dev/null)" = unhealthy ] ;;
    restart) echo "restart $u" >> "$NET/did"; echo active > "$f" ;;
esac
'''
PODMAN = '#!/bin/bash\n[ "$(cat "$NET/units/${@: -1}")" = unhealthy ] && echo unhealthy || echo healthy\n'
DATE = '#!/bin/bash\n[[ ${1:-} == +%s ]] && { cat "$NET/now"; exit 0; }\nexec /usr/bin/date "$@"\n'


class MachineBase(unittest.TestCase):
    """The machine's own runbook script in a folder, with a fake systemd and podman."""

    def setUp(self):
        import shutil
        import tempfile
        self.net = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.net, True)
        self.bin = os.path.join(self.net, "bin")
        os.makedirs(os.path.join(self.net, "units"))
        os.makedirs(self.bin)
        for name, text in (("kiwi-runbook", runbook.SCRIPT), ("systemctl", SYSTEMCTL), ("podman", PODMAN), ("date", DATE),
                           ("logger", "#!/bin/bash\nexit 0\n"), ("docker", "#!/bin/bash\nexit 1\n")):
            with open(os.path.join(self.bin, name), "w") as fh:
                fh.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        for unit, state in (("kn-git", "failed"), ("kn-vault", "unhealthy"), ("kn-paste", "inactive"), ("kn-games", "inactive")):
            self.put("units/" + unit, state)
        self.put("conf/conf", runbook.conf([("kn-git", "part-down", "restart", 2, 2), ("kn-vault", "part-down", "restart", 0, 3),
                                            ("kn-paste", "part-down", "restart", 0, 3), ("kn-games", "part-down", "restart", 0, 3)]))
        self.put("stopped/kn-paste", "")
        self.now = 1_000_000

    def put(self, rel, text):
        path = os.path.join(self.net, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)

    def tick(self, minutes=0):
        import subprocess
        self.now += minutes * 60
        self.put("now", str(self.now))
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], NET=self.net, KIWI_RUNBOOK_DIR=os.path.join(self.net, "conf"),
                   KIWI_RUNBOOK_RUN=os.path.join(self.net, "run"), KIWI_RUNBOOK_KEEP=os.path.join(self.net, "keep"),
                   KIWI_STOPPED_DIR=os.path.join(self.net, "stopped"), KIWI_APPLY_LOCK=os.path.join(self.net, "apply.lock"))
        subprocess.run([os.path.join(self.bin, "kiwi-runbook")], env=env, check=True, timeout=30)

    def did(self):
        try:
            with open(os.path.join(self.net, "did")) as fh:
                return fh.read().split("\n")[:-1]
        except OSError:
            return []

    def log(self):
        with open(os.path.join(self.net, "keep", "log")) as fh:
            return fh.read()



@unittest.skipUnless(__import__("shutil").which("bash") and __import__("shutil").which("flock"), "bash and flock needed")
class TestOnTheMachine(MachineBase):
    """kn-git fails, kn-vault is unhealthy, kn-paste was stopped by a person, kn-games stopped
    cleanly (asleep)."""

    def test_down_restarted_after_its_minutes_a_person_stop_and_a_clean_stop_left(self):
        self.tick()
        self.assertEqual(self.did(), ["restart kn-vault"])              # unhealthy, after 0 minutes
        self.tick(1)
        self.assertEqual(self.did(), ["restart kn-vault"])              # kn-git: 2 minutes not yet
        self.tick(1)
        self.assertEqual(self.did(), ["restart kn-vault", "restart kn-git"])
        self.assertIn("kn-git was down for 120 s: restarted (try 1 of 2 today)", self.log())
        self.assertNotIn("kn-paste", self.log())                        # a person stopped it
        self.assertNotIn("kn-games", self.log())                        # stopped cleanly: not down
        self.tick(1)
        self.assertIn("kn-git runs again", self.log())

    def test_tries_then_left_to_a_person_and_a_new_day(self):
        for _ in range(4):
            self.put("units/kn-git", "failed")
            self.tick(2)
        self.assertEqual(self.did().count("restart kn-git"), 2)
        self.assertEqual(self.log().count("kn-git is down: restarted 2 times today, left to a person"), 1)
        self.tick(24 * 60)                                              # a day later it may try again
        self.assertEqual(self.did().count("restart kn-git"), 3)

    def test_a_person_stop_ends_when_it_runs_again(self):
        self.put("units/kn-paste", "active")                            # started again (an apply)
        self.tick()
        self.assertFalse(os.path.exists(os.path.join(self.net, "stopped", "kn-paste")))
        self.put("units/kn-paste", "failed")
        self.tick()
        self.assertIn("restart kn-paste", self.did())

    def test_the_lines_for_the_machine(self):
        f = fleet([{"case": "part-down", "for": "part:git", "do": "restart", "after": 2},
                   {"case": "part-down", "for": "all", "do": "tell"}])
        rows = runbook.machine_lines(f.hosts["medlar"], {"kn-git": "git", "kn-games": "games"})
        self.assertEqual(rows, [("kn-git", "part-down", "restart", 2, 3)])     # tell: nothing to do there
        self.assertEqual(runbook.machine_lines(f.hosts["sorbet"], {"km-wg": "vpn-server"}), [])


class TestReported(unittest.TestCase):
    def test_what_the_runbook_did_is_in_the_facts_and_a_note(self):
        from kiwiserver import facts
        f = facts.parse("now=2000\nrunbook=1900 kn-git was down for 120 s: restarted (try 1 of 3 today)\nrunbook=x bad\n",
                        local_now=2000)
        self.assertEqual(f["runbook"], [{"at": 1900, "what": "kn-git was down for 120 s: restarted (try 1 of 3 today)"}])
        notes = facts.assess(f, now=2000)
        flat = " ".join(str(x) for x in (notes if isinstance(notes, (list, tuple)) else [notes]))
        self.assertIn("the runbook, ", flat)
        self.assertIn("kn-git was down for 120 s: restarted", flat)
        self.assertNotIn("runbook", facts.parse("now=1\n", local_now=1))


class TestApply(unittest.TestCase):
    def test_installed_with_lines_taken_away_without(self):
        bundle = types.SimpleNamespace(service_modules={"kn-git": "git"})
        render = lambda h: ("", bundle)                                               # noqa: E731
        ran = []
        run = lambda tgt, script, data=None: ran.append(script) or b""                # noqa: E731
        bare = fleet()
        self.assertEqual(runbook.after_apply(bare, bare.hosts["medlar"], "t", render, False, run), [])
        self.assertEqual(ran, [])                                   # nothing before, nothing now: not asked at all
        self.assertEqual(runbook.after_apply(bare, bare.hosts["medlar"], "t", render, True, run), [])
        self.assertEqual(ran, [runbook.REMOVE])                     # had some: taken away
        f = fleet([{"case": "part-down", "for": "all", "do": "restart", "after": 1}])
        ran[:] = []
        self.assertEqual(runbook.after_apply(f, f.hosts["medlar"], "t", render, False, run), [("kn-git", "part-down", "restart", 1, 3)])
        self.assertIn("kn-git part-down restart 1 3\n", ran[0])
        self.assertIn("kiwi_enable --now kiwi-runbook.timer", ran[0])


@unittest.skipUnless(__import__("shutil").which("bash") and __import__("shutil").which("flock"), "bash and flock needed")
class TestDiskFull(MachineBase):
    """disk-full on the machine: `df` says how full, what is asked of kiwi-stack and of podman is written down."""

    def setUp(self):
        super().setUp()
        self.put("conf/conf", runbook.conf([("-", "disk-full", "prune-images", 90, 0)]))
        for name, text in (("df", '#!/bin/bash\necho " Use%%"; echo " $(cat "$NET/pct")%%"\n'),
                           ("podman", '#!/bin/bash\necho "podman $*" >> "$NET/did"\n'),
                           ("kiwi-stack", '#!/bin/bash\necho "kiwi-stack $*" >> "$NET/did"; echo 70 > "$NET/pct"\n')):
            with open(os.path.join(self.bin, name), "w") as fh:
                fh.write(text.replace("%%", "%"))
            os.chmod(os.path.join(self.bin, name), 0o755)

    def test_pruned_at_its_mark_once_an_hour(self):
        self.put("pct", "80")
        self.tick()
        self.assertEqual(self.did(), [])
        self.put("pct", "93")
        self.tick()
        self.assertEqual(self.did(), ["kiwi-stack old-images quiet"])      # the stack's own only, never the runtime's prune
        self.assertIn("the disk was at 93 %: old images of its apps removed, now at 70 %", self.log())
        self.put("pct", "95")
        self.tick(10)
        self.assertEqual(len(self.did()), 1)                    # once an hour at most
        self.tick(60)
        self.assertEqual(len(self.did()), 2)

    def test_the_runbook_waits_for_the_checks_after_an_update(self):
        self.put("pct", "93")
        self.put("checking-images", "update")
        self.tick()
        self.assertEqual(self.did(), [])
        self.assertIn("93 %", self.log())
        os.unlink(os.path.join(self.net, "checking-images"))
        with open(os.path.join(self.bin, "kiwi-stack"), "w") as fh:
            fh.write('#!/bin/bash\necho "kiwi-stack $*" >> "$NET/did"\n')
        self.tick(1)
        self.assertEqual(self.did(), ["kiwi-stack old-images quiet"])
        self.assertIn("the disk is still at 93 %: left to a person", self.log())

    def test_a_job_that_broke_off_holds_old_images_back_for_a_day_only(self):
        self.put("pct", "93")
        self.put("checking-images", "update")
        self.tick()
        self.assertEqual(self.did(), [])
        os.utime(os.path.join(self.net, "checking-images"), (time.time() - 90000,) * 2)
        with open(os.path.join(self.bin, "kiwi-stack"), "w") as fh:
            fh.write('#!/bin/bash\necho "kiwi-stack $*" >> "$NET/did"\n')
        self.tick(1)
        self.assertEqual(self.did(), ["kiwi-stack old-images quiet"])

    def test_not_while_an_apply_runs(self):
        """An image the apply has just pulled looks old until its container is made: the next minute looks again."""
        self.put("pct", "93")
        with open(os.path.join(self.net, "apply.lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.tick()
            self.assertEqual((self.did(), os.path.exists(os.path.join(self.net, "keep", "log"))), ([], False))
        self.tick(1)
        self.assertEqual(self.did(), ["kiwi-stack old-images quiet"])

    def test_the_line_for_the_machine(self):
        f = fleet([{"case": "disk-full", "for": "all", "do": "prune-images", "at": 85}])
        self.assertEqual(runbook.machine_lines(f.hosts["medlar"], {"kn-git": "git"}), [("-", "disk-full", "prune-images", 85, 0)])


class TestKernelStuck(unittest.TestCase):
    """A CPU stuck in the kernel (damson, 23 Dec 2026: half an hour, and the page called the machine healthy)."""

    LOCKUP = "watchdog: BUG: soft lockup - CPU#0 stuck for %ds! [ping:2612756]"
    STALL = "rcu: INFO: rcu_preempt self-detected stall on CPU"

    def probe(self, *lines):
        """What the machine reports of a kernel log: (seconds ago, line) each."""
        import shutil
        import subprocess
        import tempfile
        from kiwiserver import facts
        if not shutil.which("bash") or not os.path.exists("/proc/uptime"):
            self.skipTest("bash and /proc needed")
        part = facts.SCRIPT[facts.SCRIPT.index('kv kernel_stuck "'):].split("# Packets cut into pieces")[0]
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open("/proc/uptime") as fh:
            up = float(fh.read().split()[0])
        with open(os.path.join(d, "log"), "w") as fh:
            fh.write("".join("[%12.6f] %s\n" % (up - ago, line) for ago, line in lines))
        with open(os.path.join(d, "dmesg"), "w") as fh:
            fh.write('#!/bin/bash\ncat "$D/log"\n')
        os.chmod(os.path.join(d, "dmesg"), 0o755)
        out = subprocess.run(["bash", "-c", 'kv() { [ -n "$2" ] && echo "$1=$2"; }\n' + part], capture_output=True, text=True,
                             env=dict(os.environ, D=d, PATH=d + ":" + os.environ["PATH"]))
        self.assertEqual(out.stderr, "")
        return facts.parse("now=10000\nos=Debian\nclock=yes\n" + out.stdout, local_now=10000)["kernel_stuck"]

    def test_the_probe_tells_a_stuck_cpu_from_a_pause(self):
        got = self.probe((300, self.LOCKUP % 900), (240, self.STALL), (180, "eth0: link up"), (120, self.LOCKUP % 1080))
        self.assertEqual(got["count"], 3)
        self.assertAlmostEqual(got["at"], 9880, delta=3)
        # a virtual machine that was paused: every CPU says it once, at the same time
        self.assertIsNone(self.probe((60, self.LOCKUP % 40), (59.9, self.LOCKUP % 40), (59.8, self.STALL)))
        self.assertIsNone(self.probe((5000, self.LOCKUP % 40), (4000, self.LOCKUP % 80)))        # long over
        self.assertIsNone(self.probe((10, "eth0: link up")))

    def test_it_is_a_fault_until_the_kernel_is_quiet_again(self):
        from kiwiserver import facts
        f = facts.parse("now=10000\nos=Debian\nclock=yes\nkernel_stuck=60 21\n", local_now=10000)
        state, problems, _notes = facts.assess(f, now=10000)
        got = [p for p in problems if p["key"] == "kernel-stuck"]
        self.assertEqual((state, len(got), got[0]["level"]), ("bad", 1, "bad"))
        self.assertEqual(got[0]["title"], "Kernel stuck")
        self.assertIn("Reboot", got[0]["hint"])
        self.assertEqual([a["label"] for a in facts.actions("kernel-stuck")], ["Reboot…"])
        _state, problems, _notes = facts.assess(f, now=9940 + facts.STUCK_SHOWN + 1)
        self.assertFalse([p for p in problems if p["key"] == "kernel-stuck"])


class TestCrashLoop(unittest.TestCase):
    def test_a_container_restarted_again_and_again_is_told(self):
        from kiwiserver import facts
        f = facts.parse("now=1\nrestarts=kn-git 5\nrestarts=kn-vault 1\nrestarts=kn-x nope\n", local_now=1)
        self.assertEqual(f["restarts"], {"kn-git": 5, "kn-vault": 1})
        problems = facts.assess(f, now=1)
        flat = " ".join(str(x) for x in (problems if isinstance(problems, (list, tuple)) else [problems]))
        self.assertIn("kn-git (5 times): restarted again and again in the last ten minutes", flat)
        self.assertNotIn("kn-vault (1", flat)                                   # once is no loop
        self.assertIn("crash-loop", flat)
        self.assertNotIn("restarts", facts.parse("now=1\n", local_now=1))

    def test_the_probe_counts_restarts_over_ten_minutes(self):
        import shutil
        import subprocess
        import tempfile
        from kiwiserver import facts
        if not shutil.which("bash"):
            self.skipTest("bash needed")
        part = facts.SCRIPT.split("    rs=/run/kiwi-server/restarts")[1].split("    # what this machine's runbook did")[0]
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for name, text in (("systemctl", '#!/bin/bash\ncat "$D/n"\n'), ("date", '#!/bin/bash\ncat "$D/now"\n')):
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
            os.chmod(os.path.join(d, name), 0o755)
        script = 'kv() { echo "$1=$2"; }\nrt=podman\nSTACK_SERVICES="kn-git"\nrs=%s/rs%s' % (d, part)
        def run(now, n):
            for k, v in (("now", now), ("n", n)):
                with open(os.path.join(d, k), "w") as fh:
                    fh.write(str(v))
            return subprocess.run(["bash", "-c", script], env=dict(os.environ, PATH=d + ":" + os.environ["PATH"], D=d),
                                  capture_output=True, text=True).stdout
        self.assertEqual(run(1000, 2), "")                          # the first count: nothing to say yet
        self.assertEqual(run(1060, 4), "restarts=kn-git 2\n")
        self.assertEqual(run(1120, 7), "restarts=kn-git 5\n")
        self.assertEqual(run(1900, 7), "")                          # ten minutes without one: quiet again


class TestMovingAddress(unittest.TestCase):
    def test_who_holds_it_is_in_the_facts_and_a_note(self):
        from kiwiserver import facts
        f = facts.parse("now=1\nvip=192.168.2.70 holds\n", local_now=1)
        self.assertEqual(f["vip"], {"address": "192.168.2.70", "holds": True})
        flat = " ".join(str(x) for x in facts.assess(f, now=1))
        self.assertIn("holds the virtual IP 192.168.2.70", flat)
        f = facts.parse("now=1\nvip=192.168.2.70 waits\n", local_now=1)
        self.assertIn("waits for the virtual IP", " ".join(str(x) for x in facts.assess(f, now=1)))
        self.assertNotIn("vip", facts.parse("now=1\nvip=x maybe\n", local_now=1))

    def test_the_machines_table_names_the_holder(self):
        try:
            from kiwiserver import web
        except ImportError:
            self.skipTest("the page's libraries are not here")
        self.assertEqual(web.tags(["gateway", "vip"], {"vip": {"address": "192.168.2.70", "holds": True}}),
                         ["gateway", "virtual IP 192.168.2.70"])
        self.assertEqual(web.tags(["gateway", "vip"], {"vip": {"address": "192.168.2.70", "holds": False}}), ["gateway"])


class TestOverdueBackup(unittest.TestCase):
    def setUp(self):
        from kiwi_test import own_network
        from kiwiserver import control, util
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        own_network(self)
        path = os.path.join(self.tmp, "fleet.yaml")
        util.write_text(path, "hosts:\n  medlar: {role: node}\n")
        self.c = c = control.Control(path, [sys.executable, "-c", "raise SystemExit(1)"], run_dir=os.path.join(self.tmp, "ram"))
        c.locked, c.look = lambda: False, lambda: None
        self.line = {"case": "backup-overdue", "do": "backup-now", "after": 600, "tries": 1}
        c.fleet_info = lambda **kw: {"hosts": [{"name": "medlar", "phase": "applied", "modules": ["backup"], "runbook": [self.line]}]}
        self.backup = {"last": 100, "age": 100000}
        c.status = lambda: {"hosts": [{"host": "medlar", "ok": True, "facts": {"backup": self.backup}}]}

    def test_a_backup_still_in_the_queue_costs_no_try_after_a_restart(self):
        from kiwiserver import control
        c = self.c
        with c._turns:          # its thread cannot leave the queue yet
            c.save_overdue()
            job, = c._queue
            self.assertEqual(c.backups_due(), {})
            again = control.Control(c.fleet_path, run_dir=os.path.join(self.tmp, "again"))
            again.fleet_info, again.status = c.fleet_info, c.status
            self.assertIn("medlar", again.backups_due())
        job["thread"].join()
        self.assertEqual(c.job(job["id"])["rc"], 1)
        self.assertEqual(again.backups_due(), {})       # once it ran, the try counts even after a restart

    def test_one_notification_when_the_last_backup_try_fails(self):
        import functools
        import json
        from kiwiserver import cli, notify, util
        c = self.c
        c.start = functools.partial(c.start, wait=True)
        self.line["tries"] = 2
        args = types.SimpleNamespace(fleet=c.fleet_path, test=False, status=os.path.join(self.tmp, "status"), events=None,
                                     state=c.health_file, no_send=False, porcelain=True)
        send = self.enterContext(mock.patch.object(notify, "send", return_value=[]))
        self.enterContext(mock.patch.object(cli, "main", lambda argv: print(json.dumps(c.fleet_info()))))
        self.enterContext(mock.patch.object(cli.agentmod, "url", return_value="https://control.home"))
        self.enterContext(mock.patch("sys.stdout"))

        def check():
            c.save_overdue()
            util.write_text(args.status, json.dumps(c.status()))
            cli.cmd_notify(args)
        check()
        send.assert_not_called()
        check()
        check()
        send.assert_called_once()
        self.assertEqual(send.call_args.kwargs["click"], "https://control.home/hosts/medlar")
        for word in ("medlar", "backup", "2", "person"):
            self.assertIn(word, send.call_args.args[2])
        now = c.clock()
        c.clock = lambda: now + 60 * runbook.BACKUP_AGAIN
        check()
        check()
        send.assert_called_once()      # more tries for the same overdue backup
        self.backup["last"] += 1       # a backup worked and is overdue in its turn
        check()
        check()
        self.assertEqual(send.call_count, 2)
        self.backup["last"] += 1
        check()
        c.kiwi = [sys.executable, "-c", "pass"]
        check()                        # the last try worked, even if its report has not come yet
        self.assertEqual(send.call_count, 2)


class TestControlNodeCases(unittest.TestCase):
    def test_the_outage_and_the_runbook_both_link_to_the_machine(self):
        from kiwiserver import health, watchdog
        f = fleet()
        events = watchdog.step(f, {"medlar": "node"}, {"medlar": False}, {"gone": {"medlar": 100}}, 4000, self.fail)
        told = health.update({}, [{"name": "medlar", "ok": False}], [], events, 4000)
        self.assertEqual([(e["kind"], e.get("go")) for e in told], [("wrong", "/hosts/medlar"), ("did", "/hosts/medlar")])

    def test_a_machine_gone_follows_its_runbook_line_then_recovery(self):
        from kiwiserver import watchdog
        f = fleet([{"case": "machine-gone", "for": "site:netcup", "do": "restart", "after": 5}],
                  medlar=[{"case": "machine-gone", "for": "medlar", "do": "tell"}])
        f.defaults["recovery"] = {"master": {"after": 15, "do": "tell"}, "node": {"after": 60, "do": "restart"}}
        self.assertEqual(watchdog.policy(f, "master", f.hosts["sorbet"]), (5.0, "restart"))     # its line
        self.assertEqual(watchdog.policy(f, "node", f.hosts["medlar"]), (60.0, "tell"))        # its own line: tell
        self.assertEqual(watchdog.policy(f, "master"), (15.0, "tell"))                         # no machine: recovery
        bare = fleet()
        bare.defaults["recovery"] = {"node": {"after": 30, "do": "restart"}}
        self.assertEqual(watchdog.policy(bare, "node", bare.hosts["medlar"]), (30.0, "restart"))  # no line: recovery


ROLES = {"master": types.SimpleNamespace(node_type="master"), "node": types.SimpleNamespace(node_type="node")}


class TestWhatIsSaidIsWhatHappens(unittest.TestCase):
    """The rows of a machine's page and of Kiwi Server (runbook.acting) against what the control node does (backlog 582)."""
    def net(self, defaults=None, control=True, provider="netcup", at_home=False, recovery=None, login=True, **own):
        f = fleet(defaults, **own)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        f.resolve_path = lambda p: os.path.join(tmp, os.path.basename(p))
        if login:
            open(f.resolve_path("netcup.token"), "w").close()
        f.hosts["medlar"].modules.append("backup")
        for h in f.hosts.values():
            h.standby_of, h.standby_endpoint, h.role_settings_raw = None, "", {"at_home": at_home}
            h.provider = lambda h=h: provider if h.role == "master" else ""
        f.hosts["sorbet"].cfg["vps"] = {"server": "v1"}
        if control:
            f.hosts["medlar"].modules.append("control")
        f.standbys = lambda name: [h for h in f.hosts.values() if h.standby_of == name]
        f.defaults["recovery"] = recovery or {}
        return f

    def said(self, f, name, case):
        line = runbook.acting(f.hosts[name], ROLES)[case]
        return line and runbook.words(case, line)[1]

    def test_the_rows_name_the_limits_of_their_rules(self):
        f = self.net([{"case": "part-down", "for": "part:git", "do": "restart"},
                      {"case": "part-down", "do": "tell"}, {"case": "update-failed", "do": "roll-back"}])
        h = f.hosts["medlar"]
        self.assertEqual([r[0] for r in runbook.machine_lines(h, {"web": "git", "db": "git", "play": "games"}) if r[1] == "part-down"], ["db", "web"])
        got = runbook.acting(h, ROLES)
        for case, words in (("part-down", "down"), ("update-failed", "LUKS password"), ("certificate-due", "network's CA")):
            with self.subTest(case=case):
                self.assertIn(words, " ".join(runbook.words(case, got[case])))
                self.assertIn(words, runbook.sentence(case, got[case]))
        self.assertIn("git", " ".join(runbook.words("part-down", got["part-down"])))

    def test_tell_checks_after_the_inherited_delay_and_can_send_devices_to_a_standby(self):
        from kiwiserver import health, watchdog
        f = self.net([{"case": "machine-gone", "do": "tell", "after": 0}], recovery={"master": {"after": 12}})
        f.hosts["medlar"].standby_of, f.hosts["medlar"].standby_endpoint = "sorbet", "203.0.113.1"
        state, seen, points = {"gone": {"sorbet": 100}}, {}, []

        def look(minutes):
            now = 100 + 60 * minutes
            events = watchdog.step(f, {"sorbet": "master"}, {"sorbet": False}, state, now, self.fail, point=points.append)
            return health.update(seen, [{"name": "sorbet", "ok": False, "need": "must"}], [], events, now)
        self.assertEqual([e["kind"] for e in look(2)], ["wrong"])
        self.assertEqual(points, [])
        self.assertEqual([e["what"] for e in look(12)], ["tell"])
        self.assertEqual(points, ["203.0.113.1"])
        line = runbook.acting(f.hosts["sorbet"], ROLES)["machine-gone"]
        self.assertEqual(line["after"], 12)
        for text in (runbook.words("machine-gone", line)[1], runbook.sentence("machine-gone", line)):
            self.assertIn("after 12 min", text)
            self.assertIn("standby master", text)

    def test_kiwi_server_and_kiwi_get_the_whole_runbook_without_apps(self):
        from kiwiserver import ui
        from test_sites_reported import gui_method
        h = self.net(control=False).hosts["medlar"]
        h.modules = []
        listed = {"name": h.name, "stops": "", "runbook": []}
        for case, line in runbook.acting(h, ROLES).items():
            title, sub = runbook.words(case, line)
            listed["runbook"].append({"case": case, "title": title, "line": sub})
        m = dict(ui.machine(h.name, listed, None), page=listed, sites={})
        window = types.SimpleNamespace(status={h.name: listed}, live={}, network_group=lambda *a, **k: None,
                                       deploy_group=lambda *a, **k: None, stops_group=lambda name: ui.group("Runbook", ui.runbook_rows(name, listed)))
        desktop = gui_method("ui_slots")(window, h.name)["details"](None)
        phone = ui.for_side(ui.machine_services(m, {}), ("page", "controller"))
        for parts in (desktop, phone):
            group, = [p for p in parts if p.get("title") == "Runbook"]
            self.assertEqual(len(group["rows"]), len(runbook.CASES))
            self.assertTrue(all("Nobody is told" in r["sub"] for r in group["rows"]))

    def test_a_certificate_is_applied_without_a_line(self):
        f = self.net()
        self.assertEqual(self.said(f, "medlar", "certificate-due"), "Apply (network's CA only)")
        self.assertEqual(runbook.sentence("certificate-due", runbook.acting(f.hosts["medlar"], ROLES)["certificate-due"]),
                         "When a certificate from the network's CA runs out: it is applied.")
        self.assertEqual(self.said(self.net([{"case": "certificate-due", "do": "tell"}]), "medlar", "certificate-due"), "You are told (network's CA only)")
        self.assertEqual(self.said(self.net(control=False), "medlar", "certificate-due"), "Nobody is told: no control node")

    def test_recovery_is_said_where_no_line_is(self):
        gone = {"master": {"after": 20, "do": "restart"}, "node": {"after": 60, "do": "restart"}}
        self.assertEqual(self.said(self.net(recovery=gone), "sorbet", "machine-gone"), "Try to reboot after 20 min")
        cannot = "Check and report after %d min (no suitable hosting provider)"
        self.assertEqual(self.said(self.net(recovery=gone), "medlar", "machine-gone"), cannot % 60)
        self.assertEqual(self.said(self.net(recovery=gone, provider="another"), "sorbet", "machine-gone"), cannot % 20)
        self.assertEqual(self.said(self.net(recovery=gone, at_home=True), "sorbet", "machine-gone"), cannot % 20)
        self.assertEqual(self.said(self.net(), "sorbet", "machine-gone"), "Check and report after 15 min, no reboot")
        line = [{"case": "machine-gone", "do": "restart"}]
        self.assertEqual(self.said(self.net(line), "sorbet", "machine-gone"), "Try to reboot after 15 min")    # recovery's minutes
        again = {"master": {"after": 15, "do": "reinstall"}}
        self.assertEqual(self.said(self.net(recovery=again), "sorbet", "machine-gone"), "Try to reboot after 15 min")
        self.assertEqual(self.said(self.net(line, recovery={"master": {"after": "soon"}}), "sorbet", "machine-gone"),
                         "You are told (its recovery setting cannot be read)")
        out = self.net(line, login=False)
        self.assertEqual(self.said(out, "sorbet", "machine-gone"), "Check and report after 15 min (no login at its hosting provider)")
        self.assertEqual(runbook.sentence("machine-gone", runbook.acting(out.hosts["sorbet"], ROLES)["machine-gone"]),
                         "When it is unreachable: the control node checks and reports what it finds after 15 minutes (no login at its hosting provider).")
        self.assertEqual(self.said(self.net(recovery={"master": {"after": 1.5, "do": "restart"}}), "sorbet", "machine-gone"),
                         "Try to reboot after 2 min")         # (whole minutes are counted: watchdog.step)

    def test_no_action_is_promised_that_nobody_carries_out(self):
        lines = [{"case": "machine-gone", "do": "restart"}, {"case": "backup-overdue", "do": "backup-now"}, {"case": "certificate-due", "do": "apply"}]
        cases = ("machine-gone", "backup-overdue", "certificate-due")
        alone = self.net(lines, control=False)
        self.assertEqual({self.said(alone, n, c) for n in alone.hosts for c in cases + ("disk-full",)}, {"Nobody is told: no control node"})
        self.assertEqual(runbook.sentence("disk-full", runbook.acting(alone.hosts["medlar"], ROLES)["disk-full"]),
                         "When its disk fills up: nobody is told, there is no control node.")
        own = self.net([{"case": "part-down", "do": "restart"}], control=False)
        self.assertEqual(self.said(own, "medlar", "part-down"), "Restart")          # the machine does it itself
        f = self.net(lines)
        self.assertEqual([self.said(f, "sorbet", c) for c in cases], ["Try to reboot after 15 min", "Nothing is done (no backup app)", "Apply (network's CA only)"])
        self.assertEqual(self.said(f, "medlar", "backup-overdue"), "Back up after 36 h, at each check until one works")
        with self.assertRaises(TypeError):
            runbook.acting(f.hosts["sorbet"])           # (without the roles a master would count as a node)

    def test_a_row_says_only_what_its_action_reads(self):
        extra = {"after": 10, "tries": 1}
        f = self.net([dict(extra, case=c, do=d) for c, d in (("machine-gone", "restart"), ("disk-full", "prune-images"), ("cut-off", "stop"),
                                                             ("certificate-due", "apply"), ("part-down", "restart"))])
        self.assertEqual([self.said(f, "sorbet", c) for c in ("machine-gone", "disk-full", "cut-off", "certificate-due", "part-down")],
                         ["Try to reboot after 10 min", "Old images removed", "Keeps running (stop is not built yet)", "Apply (network's CA only)",
                          "Restart after 10 min, 1× at most"])
        for case in ("part-down", "update-failed", "backup-overdue"):
            do = {"part-down": "restart", "update-failed": "roll-back", "backup-overdue": "backup-now"}[case]
            self.assertEqual(self.said(self.net([{"case": case, "do": do, "tries": 0, "after": 60}]), "medlar", case), "You are told")
            self.assertEqual(self.said(self.net([{"case": case, "do": "tell", "after": 60}]), "medlar", case), "You are told")
            self.assertEqual(self.said(self.net([{"case": case, "do": do, "tries": 0}], control=False), "medlar", case),
                             "Nobody is told: no control node")

    def test_an_overdue_backup_says_its_hours_and_a_zero(self):
        self.assertEqual(self.said(self.net([{"case": "backup-overdue", "do": "backup-now", "tries": 2}]), "medlar", "backup-overdue"),
                         "Back up after 36 h, 2× at most in a week")
        twice = runbook.acting(self.net([{"case": "backup-overdue", "do": "backup-now", "tries": 2}]).hosts["medlar"], ROLES)
        self.assertEqual(runbook.sentence("backup-overdue", twice["backup-overdue"]),
                         "When its backup is overdue: a backup starts after 36 hours, at most 2 times in a week.")
        self.assertEqual(self.said(self.net([{"case": "backup-overdue", "do": "backup-now", "after": 0}]), "medlar", "backup-overdue"),
                         "Back up after 6 h, at each check until one works")
        bare = runbook.acting(self.net([{"case": "backup-overdue", "do": "backup-now", "after": 0}]).hosts["medlar"], ROLES)
        self.assertEqual(runbook.sentence("backup-overdue", bare["backup-overdue"]),
                         "When its backup is overdue: a backup starts after 6 hours, and again at each check until one works.")

    def test_cut_off_stop_is_taken_and_never_promised(self):
        f = self.net([{"case": "cut-off", "do": "stop"}])
        self.assertEqual(runbook.errors(f), [])
        self.assertEqual(self.said(f, "medlar", "cut-off"), "Keeps running (stop is not built yet)")
        self.assertIn("it keeps running", runbook.sentence("cut-off", runbook.acting(f.hosts["medlar"], ROLES)["cut-off"]))

    def test_reinstall_stays_a_choice_that_says_what_it_does(self):
        from kiwiserver import form, watchdog
        self.assertIn("reinstall", watchdog.DO)
        for kind in ("master", "node"):
            doc = {"defaults": {"recovery": {kind: {"do": "reinstall"}}}}
            field = next(x for g in form.groups({}, ["ucore"], doc, None) for x in g["fields"] if x["name"] == "recovery.%s.do" % kind)
            self.assertEqual(field["options"][0], {"value": "tell", "label": "Alert only"})
            self.assertEqual((field["value"], field["options"][-1]),
                             ("reinstall", {"value": "reinstall", "label": "Restart (reinstall is not built yet)"}))
        f = self.net(recovery={"master": {"after": 1, "do": "reinstall"}})
        did = []
        got = watchdog.step(f, {"sorbet": "master"}, {"sorbet": False}, {"gone": {"sorbet": 0}}, 6000, did.append,
                            lambda n: watchdog.rebootable(f.hosts[n]))
        self.assertEqual((did, got[-1]["kind"]), (["sorbet"], "restarted"))
        self.assertIn("reinstall, which is not built yet", got[-1]["text"])


class TestSshReuse(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(tempfile, "tempdir", self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(mock.patch.dict(os.environ, KIWI_SSH_REUSE="1"))

    def test_plain_calls_share_a_connection_probes_and_forwards_do_not(self):
        from kiwiserver import remote
        seen = []
        fake = lambda argv, **k: seen.append(argv) or types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")  # noqa: E731
        remote.run("core@lime", "true", runner=fake)
        remote.run("core@lime", "true", runner=fake, options=["-R", "7500:localhost:7500"])
        on = " ".join(seen[0])
        self.assertIn("ControlMaster=auto", on)
        self.assertIn("ControlPersist=120", on)
        self.assertNotIn("ControlMaster=no", on)                      # ssh keeps the first value: replaced
        self.assertIn("ControlMaster=no", " ".join(seen[1]))          # a forward: its own connection
        os.environ["KIWI_SSH_REUSE"] = "0"
        remote.run("core@lime", "true", runner=fake)
        self.assertIn("ControlMaster=no", " ".join(seen[2]))
        self.assertEqual(remote.ssh_opts().count("ControlMaster=no"), 1)  # probes and the others as before

    def test_a_kept_connection_is_one_networks_own(self):
        """Two networks with a machine of the same name: ssh's %C is the same for both, and a kept connection asks for no host key."""
        from kiwiserver import remote
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.addCleanup(remote.configure, remote.KNOWN_HOSTS, remote.IDENTITIES, remote.CERTIFICATES)
        key = os.path.join(d, "id")
        with open(key, "w") as f:
            f.write("one")

        def way(net, identities=()):
            remote.configure(os.path.join(d, net, "known_hosts"), identities)
            got = [o for o in remote._reused(remote.ssh_opts()) if o.startswith("ControlPath=")]
            self.assertEqual(len(got), 1)
            return got[0]
        a, b = way("a"), way("b")
        self.assertNotEqual(a, b)
        self.assertEqual(a, way("a"))                                  # its own next command still goes through it
        self.assertTrue(a.endswith("-%C"), a)
        with_key = way("a", [key])
        self.assertNotEqual(a, with_key)
        os.rename(key, key + ".old")                                   # the key is exchanged: it logs in anew
        with open(key, "w") as f:
            f.write("two, longer")
        os.utime(key, ns=(1, 1))
        self.assertNotEqual(with_key, way("a", [key]))
        self.assertLess(len(a.split("=", 1)[1].replace("%C", "c" * 40)) + 17, 104)     # what a socket's path may be, with ssh's own ending


@unittest.skipUnless(__import__("shutil").which("bash") and __import__("shutil").which("flock"), "bash and flock needed")
class TestAnOsUpdateThatFailed(MachineBase):
    """update-failed: after the restart into a new OS image something that ran before does not run: back to the image before."""

    def setUp(self):
        super().setUp()
        for name, text in (("ostree", 'cat "$NET/images"'), ("rpm-ostree", '[ "$1" != status ] || { n=${3%]}; sed -n "$((${n##*[} + 1))p" "$NET/deployments" 2>/dev/null; exit 0; }; echo "rpm-ostree $*" >> "$NET/did"; [ ! -e "$NET/no-rollback" ]'),
                           ("podman", '[ "$1" = ps ] && cat "$NET/ps"; exit 0'),
                           ("systemctl", 'case $1 in reboot) echo reboot >> "$NET/did" ;; start) echo "$*" >> "$NET/did" ;; esac')):
            with open(os.path.join(self.bin, name), "w") as fh:
                fh.write("#!/bin/bash\n" + text + "\n")
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.put("conf/conf", runbook.conf([("-", "update-failed", "roll-back", 15, 1)]))
        for c in ("kn-nginx", "kn-git", "kn-paste"):
            self.put("quadlets/%s.container" % c, "")
        self.enterContext(mock.patch.dict(os.environ, KIWI_LOOK="0", KIWI_QUADLETS=os.path.join(self.net, "quadlets"), KIWI_UPTIME=os.path.join(self.net, "uptime"),
                                             KIWI_APPLY_LOCK=os.path.join(self.net, "apply.lock"), KIWI_KEY_ONLY=os.path.join(self.bin, "key-only"),
                                             KIWI_RINGS_ANSWER=os.path.join(self.bin, "rings"), KIWI_BOUND_ANEW=os.path.join(self.net, "bound-anew")))
        self.image("aaaaaaaaaa", up=90)
        self.runs("kn-nginx", "kn-git")             # (kn-paste was down before already)

    def image(self, booted, before="", up=0):
        self.put("images", "* fedora-coreos %s.0\n    origin: x\n%s" % (booted, "  fedora-coreos %s.1 (rollback)\n" % before if before else ""))
        self.put("uptime", "%d.12 3.4\n" % (up * 60))

    def runs(self, *names, unhealthy=()):
        self.put("ps", "".join("%s Up 3 hours (healthy)\n" % n for n in names) + "".join("%s Up 3 hours (unhealthy)\n" % n for n in unhealthy))

    def test_back_once_and_the_updates_wait(self):
        self.tick()
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=5)
        self.runs("kn-nginx", unhealthy=["kn-git"])
        self.tick(5)
        self.assertEqual(self.did(), [])                                # its minutes are not over
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=15)
        self.tick(10)
        self.assertEqual(self.did(), ["rpm-ostree cleanup -p", "rpm-ostree rollback", "reboot"])
        self.assertIn("since the OS update to bbbbbbbb not running: kn-git: back to aaaaaaaa, OS updates wait", self.log())
        self.assertNotIn("kn-paste", self.log())                        # down before it: not the update's
        self.image("aaaaaaaaaa", "bbbbbbbbbb", up=3)                    # it runs the one before again
        self.runs("kn-nginx", "kn-git")
        self.tick(3)
        self.assertEqual(len(self.did()), 3)
        self.assertTrue(os.path.exists(os.path.join(self.net, "keep", "os.hold")))
        self.tick(7 * 24 * 60)
        self.assertFalse(os.path.exists(os.path.join(self.net, "keep", "os.hold")))
        self.assertEqual(self.did()[3:], ["start --no-block zincati.service"])
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=20)                   # the same one once more, and no better: a person
        self.runs("kn-nginx")
        self.tick(30)
        self.tick(1)
        self.assertEqual(len(self.did()), 4)
        self.assertEqual(self.log().count("left to a person"), 1)

    def test_a_good_one_becomes_the_one_it_knows(self):
        self.tick()
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=15)
        self.tick(15)
        self.assertEqual(self.did(), [])
        self.assertIn("the new OS image bbbbbbbb is well", self.log())
        self.runs("kn-nginx")                                           # down later: an app's trouble, not the update's
        self.tick(60)
        self.assertEqual(self.did(), [])

    def test_what_was_taken_out_or_rests_is_not_missing(self):
        self.tick()
        os.unlink(os.path.join(self.net, "quadlets", "kn-git.container"))
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=15)
        self.runs()
        self.put("stopped/kn-nginx", "")                                # a person stopped it meanwhile
        self.tick(15)
        self.assertEqual(self.did(), [])

    def test_no_image_to_go_back_to_and_a_rollback_that_fails(self):
        self.tick()
        self.image("bbbbbbbbbb", up=15)
        self.runs("kn-nginx")
        self.tick(15)
        self.assertEqual(self.did(), [])
        self.assertIn("left to a person", self.log())
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=20)
        self.put("no-rollback", "")
        self.tick(1)
        self.assertNotIn("reboot", self.did())
        self.assertFalse(os.path.exists(os.path.join(self.net, "keep", "os.hold")))

    def test_only_where_its_disk_opens_without_a_person(self):
        """The lab, 16 December 2026: a machine alone at home went down for its reboot and waited for its LUKS password."""
        def script(name, rc):
            with open(os.path.join(self.bin, name), "w") as fh:
                fh.write("#!/bin/sh\nexit %d\n" % rc)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.tick()
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=15)
        self.runs("kn-nginx")
        script("key-only", 1)
        self.tick(15)
        self.tick(1)
        self.assertEqual(self.did(), [])
        self.assertEqual(self.log().count("its disk opens with its LUKS password only, so going back is left to a person"), 1)
        os.unlink(os.path.join(self.bin, "key-only"))
        script("rings", 1)                                              # its Tang servers do not answer: not now
        self.tick(1)
        self.assertEqual(self.did(), [])
        script("rings", 0)
        self.tick(1)
        self.assertEqual(self.did()[-1:], ["reboot"])
        from kiwiserver import unlock
        self.assertIn(unlock.KEY_ONLY_PATH, runbook.SCRIPT)
        self.assertIn(unlock.RINGS_ANSWER_PATH, runbook.SCRIPT)

    def test_not_to_an_image_without_boot_ssh_by_a_binding_that_opened_no_start(self):
        """Bound anew since it started, and Boot SSH in the boot system that runs only: going back left its screen, had that binding not
        opened it (a reader, 31 Dec 2026)."""
        self.tick()
        self.image("bbbbbbbbbb", "aaaaaaaaaa", up=15)
        self.runs("kn-nginx")
        self.put("bound-anew", "")
        ran, older = '[{"booted":true,"initramfs-args":["--arg=/etc/kiwi-boot-aa11"]}]\n', '[{"booted":false,"initramfs-args":[%s]}]\n'
        for deployments in (ran + older % "", '[{"booted":false,"staged":true,"initramfs-args":["--arg=/etc/kiwi-boot-aa11"]}]\n' + ran + older % "", ran, ""):
            self.put("deployments", deployments)
            self.tick(1)
            self.assertEqual(self.did(), [], deployments)
        self.assertEqual(self.log().count("since the OS update to bbbbbbbb not running: kn-git: its disk was bound anew since it started, and the OS image "
                                          "before has no Boot SSH, so going back is left to a person"), 1)
        self.put("deployments", ran + older % '"--arg=/etc/kiwi-boot-bb22"')      # that one takes its password too
        self.tick(1)
        self.assertEqual(self.did()[-1:], ["reboot"])

    def test_its_page_says_so(self):
        from kiwiserver import facts
        f = facts.parse("now=1800000000\nos_held=3600\n", local_now=1800000000)
        p = next(x for x in facts.assess(f)[1] if x["key"] == "os-held")
        self.assertIn("OS updates wait until", p["text"])
        self.assertNotIn("runs again", p["text"])
        self.assertNotIn("Rolled back", p["line"])
        self.assertIn("os-held", facts.HINTS)
        self.assertFalse([x for x in facts.assess(facts.parse("now=1800000000\n"))[1] if x["key"] == "os-held"])

    def test_the_line_for_the_machine(self):
        line = [{"case": "update-failed", "for": "all", "do": "roll-back"}]
        self.assertEqual(runbook.machine_lines(fleet(line).hosts["medlar"], {}), [("-", "update-failed", "roll-back", 15, 1)])
        debian = fleet(line, target="debian").hosts["medlar"]          # keeps no OS image to go back to
        self.assertEqual(runbook.machine_lines(debian, {}), [])
        self.assertEqual(runbook.sentence("update-failed", runbook.for_machine(debian)["update-failed"]),
                         "When an update fails: you are told; nothing is done.")
        sent = []
        runbook.after_apply(fleet(line), fleet(line).hosts["medlar"], "t", lambda h: ("", None), runner=lambda tgt, text: sent.append(text))
        self.assertIn("$u.service.d/95-kiwi-hold.conf", sent[0])
        self.assertIn("ConditionPathExists=!/var/lib/kiwi-server/runbook/os.hold", sent[0])


if __name__ == "__main__":
    unittest.main()
