"""The question before a window's restart on a machine with an app that has a warm standby (backlog 481, part 2): it restarts
only while its standby's machine or the control node answers (kiwi-standby heard), waits for that until the window's last
minute, else leaves the window out; the machine's page says so after the window, and from the second window in a row how long
(targets.WINDOW_RESTART, partstandby.GATE, facts.assess)."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from kiwi_test import checkout as setUpModule  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, HERE)

from kiwiserver import facts, partstandby as ps, targets  # noqa: E402
from test_standby_dead import VAULT, Machine  # noqa: E402


class TestTheGateSaysWhetherItHeard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-heard-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m = Machine(self.tmp)
        self.m.apply(VAULT, ["git"])

    def old(self, path, seconds):
        t = time.time() - seconds
        os.utime(path, (t, t))

    def test_its_standbys_word_or_the_control_nodes_answer_in_the_last_three_minutes(self):
        self.assertEqual(targets.GATE, ps.GATE_PATH)
        self.assertEqual(self.m.gate("heard"), (3, "vault:medlar"))              # nobody yet
        self.assertEqual(self.m.gate("may", "vault", "said by medlar, its warm standby")[0], 0)
        self.assertEqual(self.m.gate("heard"), (0, ""))
        # the word comes every minute; three minutes without it (partstandby.QUIET) is silence
        self.old(os.path.join(self.m.run_dir, "heard-standby", "vault"), ps.QUIET - 20)
        self.assertEqual(self.m.gate("heard"), (0, ""))
        self.old(os.path.join(self.m.run_dir, "heard-standby", "vault"), ps.QUIET + 5)
        self.assertEqual(self.m.gate("heard"), (3, "vault:medlar"))
        # the control node's answer to this machine's report (machineagent writes /run/kiwi-server/heard each time) is enough
        open(os.path.join(self.m.run_dir, "heard"), "w").close()
        self.assertEqual(self.m.gate("heard"), (0, ""))
        self.old(os.path.join(self.m.run_dir, "heard"), ps.QUIET + 5)
        self.assertEqual(self.m.gate("heard"), (3, "vault:medlar"))
        # after a boot /run is empty: nobody heard yet
        self.m.boot()
        self.assertEqual(self.m.gate("heard"), (3, "vault:medlar"))

    def test_a_file_ahead_of_the_clock_is_no_answer(self):
        # the clock went back an hour since: what was written then is in the future now, and says nothing
        for path in (os.path.join(self.m.run_dir, "heard"), os.path.join(self.m.run_dir, "heard-standby", "vault")):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").close()
            t = time.time() + 3600
            os.utime(path, (t, t))
        self.assertEqual(self.m.gate("heard"), (3, "vault:medlar"))

    def test_on_the_control_node_its_own_answer_does_not_count(self):
        # (its machine agent reports to itself: that answer says nothing about the time after its boot)
        open(os.path.join(self.m.run_dir, "heard"), "w").close()
        self.assertEqual(self.m.gate("heard", "standby"), (3, "vault:medlar"))
        self.assertEqual(self.m.gate("may", "vault", "said by medlar, its warm standby")[0], 0)
        self.assertEqual(self.m.gate("heard", "standby"), (0, ""))
        h = type("H", (), {"cfg": {}, "modules": ["control", "vault"], "updates": staticmethod(TestTheRestartAsksFirst.HOST.updates)})
        self.assertIn("kiwi-standby heard standby 2>", targets.window_restart_sh(h))
        self.assertIn("kiwi-standby heard 2>", targets.window_restart_sh(TestTheRestartAsksFirst.HOST))

    def test_docker_starts_its_apps_without_a_word_so_nothing_waits(self):
        m = Machine(os.path.join(self.tmp, "docker"))
        m.apply(VAULT, ["git"], runtime="docker")
        self.assertEqual(m.gate("heard"), (0, ""))

    def test_the_window_asks_only_a_gate_that_knows_the_question(self):
        self.assertIn(ps.HEARD, ps.GATE)
        self.assertEqual(targets.GATE_ASKS, ps.HEARD)

    def test_a_word_from_a_machine_it_went_to_is_no_word(self):
        self.m.gate("close", "vault", "said by the control node", "1000", "quince")
        self.assertEqual(self.m.gate("may", "vault", "said by medlar, its warm standby")[0], 1)
        self.assertEqual(self.m.gate("heard"), (3, "vault:medlar"))


@unittest.skipUnless(shutil.which("awk") and shutil.which("sh"), "awk or sh missing")
class TestTheRestartAsksFirst(unittest.TestCase):
    """targets.window_restart_sh with date, sleep, busctl, systemctl, rpm-ostree and the gate stood in for."""
    BEGIN = 1_800_000_000
    HOST = type("H", (), {"cfg": {}, "updates": staticmethod(lambda: {"time": "04:15", "length_minutes": 90, "days": ["Sun"]})})

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-window-asks-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        for d in (os.path.join(self.tmp, "run", "kiwi-server"), os.path.join(self.tmp, "lib"), self.bin):
            os.makedirs(d)
        for tool in ("sh", "cat", "awk", "mkdir", "rm", "head", "sed", "echo", "cut", "mv", "grep"):
            if shutil.which(tool):
                os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        self.fake("flock", "exit 0")
        open(os.path.join(self.tmp, "run", "reboot-required"), "w").close()

    def fake(self, name, body, where=None):
        path = where or os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n%s\n" % body)
        os.chmod(path, 0o755)

    def held(self):
        p = os.path.join(self.tmp, "run", "kiwi-server", "restart-held")
        return open(p).read() if os.path.exists(p) else None

    def window(self, answers_after, begin=BEGIN, gate=True, gate_body=None, at=120, edit=(), rings=None, jump=None):
        """The window's restart, asked `at` seconds in; the gate says "git:kumquat" until `answers_after` seconds after the
        window's beginning (None: never), or does `gate_body`. `edit`: (old, new) of the script's text; `rings`: the rings'
        check's exit status; `jump`: seconds the clock jumps in its first sleep (asleep). What it said, whether it restarted,
        and the seconds it took. Each call of the gate, of Self-unlock and of the rings is in self.calls."""
        t = self.tmp
        with open(os.path.join(t, "now"), "w") as fh:
            fh.write(str(begin + at))
        if jump:
            open(os.path.join(t, "jump"), "w").close()
        self.fake("date", 'case "$*" in *-d*) echo %d ;; *) cat %s/now ;; esac' % (begin, t))
        self.fake("sleep", 'n=$(cat %s/now); if [ -e %s/jump ]; then rm %s/jump; n=$((n + %d)); fi; echo $((n + $1)) > %s/now'
                  % (t, t, t, jump or 0, t))
        self.fake("busctl", "")
        self.fake("rpm-ostree", "echo '{}'")
        self.fake("systemctl", 'echo "$*" >> %s/systemctl.log\ncase "$1" in show) echo "{ OnCalendar=Sun *-*-* 04:15:00 ; '
                               'next_elapse=x }" ;; esac\nexit 0' % t)
        gate_path, unlock_path, rings_path = (os.path.join(t, n) for n in ("kiwi-standby", "self-unlock", "rings"))
        if gate:
            until = "true" if answers_after is None else '[ "$(cat %s/now)" -lt %d ]' % (t, begin + answers_after)
            body = gate_body or '[ "$1" = heard ] || exit 2\nif %s; then echo git:kumquat; exit 3; fi' % until
            self.fake("gate", "# %s\necho gate >> %s/calls\n%s" % (getattr(ps, "HEARD", "kiwi-standby heard 2"), t, body), gate_path)
        self.fake("unlock", 'echo "unlock $*" >> %s/calls\nexit 1' % t, unlock_path)
        if rings is not None:
            self.fake("rings", 'echo rings >> %s/calls\nexit %d' % (t, rings), rings_path)
        text = targets.window_restart_sh(self.HOST)
        for a, b in edit:
            text = text.replace(a, b)
        text = text.replace(targets.GATE, gate_path).replace(targets.RINGS_ANSWER, rings_path) \
            .replace("/usr/local/sbin/kiwi-self-unlock", unlock_path).replace("/run/", t + "/run/").replace("/var/lib/kiwi-server", t + "/lib")
        out = subprocess.run(["sh", "-c", "set -- kiwi-reboot-if-required\n" + text], capture_output=True, text=True,
                             env={"PATH": self.bin, "HOME": t}).stdout
        log, calls = os.path.join(t, "systemctl.log"), os.path.join(t, "calls")
        said = open(log).read().splitlines() if os.path.exists(log) else []
        self.calls = open(calls).read().splitlines() if os.path.exists(calls) else []
        for f in (log, calls):
            if os.path.exists(f):
                os.remove(f)
        return out, "reboot" in said, int(open(os.path.join(t, "now")).read()) - begin

    def test_a_window_that_stays_up_ends_its_tang_request(self):
        from kiwiserver import selfunlock, unlock
        from pathlib import Path
        ask = Path(self.tmp, "run/kiwi-server/tang.ask")
        self.fake("systemctl", "exit 0")
        self.fake("date", 'cat now')
        self.fake("sleep", 'echo 31 > now')
        self.fake("find", 'test -s "$1" && echo "$1"')
        for tool in ("tr", "head"):
            if not os.path.exists(os.path.join(self.bin, tool)):
                os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        def shell(code):
            return subprocess.run(["sh", "-c", code.replace("/run/kiwi-server", str(ask.parent))], cwd=self.tmp,
                                  env={"PATH": self.bin}, capture_output=True, text=True)
        for opens in (False, True, None):
            if opens is None:
                self.fake("sleep", 'kill -TERM "$PPID"')
            Path(self.tmp, "now").write_text("0")
            check = 'check() { [ "$(date)" = 31 ]; }' if opens else 'check() { return 1; }'
            script = unlock.RINGS_ANSWER
            run = shell('set -- 30 window\n' + check + '\n' + script[script.index('deadline=$(( $(date'):])
            self.assertEqual(run.returncode, 0 if opens else 1, run.stderr)
            if opens:
                self.assertTrue(Path(str(ask) + ".pending").exists())
                self.assertFalse(self.window(0, rings=1)[1])
            token = Path(str(ask) + ".over")
            report = shell('kv() { echo "$1=$2"; }\n' + '\n'.join(x for x in selfunlock.PROBE.splitlines() if "tang" in x))
            self.assertEqual(selfunlock.asked(report.stdout.encode(), "tang_over"), token.read_text().strip())
            token.unlink()

    def test_a_late_tang_request_is_closed_when_the_reboot_is_refused(self):
        from pathlib import Path
        ask = Path(self.tmp, "run/kiwi-server/tang.ask")
        self.fake("agent", "")
        self.window(0, rings=1, edit=[(targets.AGENT, os.path.join(self.bin, "agent"))])
        self.assertFalse(ask.exists())
        self.assertTrue(Path(str(ask) + ".over").is_file())

    def test_stopping_the_window_during_the_disk_wait_cancels_the_request(self):
        from pathlib import Path
        ask = Path(self.tmp, "run/kiwi-server/tang.ask")
        self.fake("agent", "")
        self.fake("rings", '[ "${1:-}" != 90 ] || kill -TERM "$PPID"; exit 1', os.path.join(self.tmp, "rings"))
        self.window(0, edit=[(targets.AGENT, os.path.join(self.bin, "agent"))])
        self.assertFalse(ask.exists())
        self.assertTrue(Path(str(ask) + ".over").is_file())

    def problem(self, now):
        f = facts.parse("now=%d\napplied=x\nclock=yes\nuptime=99999\nreboot=yes\nrestart_held=%s" % (now, self.held().strip()),
                        local_now=now)
        return next(x for x in facts.assess(f, now=now)[1] if x["key"] == "restart-held-standby")

    def test_it_restarts_while_the_standby_or_the_control_node_answers(self):
        said, restarted, took = self.window(0)
        self.assertTrue(restarted, said)
        self.assertEqual((took, self.held()), (120, None))
        # silent for ten minutes, then an answer: it waited for it
        said, restarted, took = self.window(600)
        self.assertTrue(restarted, said)
        self.assertGreaterEqual(took, 600)
        # a machine without an app with a warm standby has no gate: as before
        said, restarted, took = self.window(None, gate=False)
        self.assertTrue(restarted, said)

    def test_silent_the_whole_window_it_leaves_it_out_and_says_so(self):
        said, restarted, took = self.window(None)
        self.assertFalse(restarted)
        self.assertIn("but neither the warm standby (git:kumquat) nor the control node answers: the next window", said)
        self.assertGreaterEqual(took, 90 * 60 - 60)                     # it waited until the window's last minute
        self.assertLess(took, 90 * 60)
        first = self.held().split()[0]
        self.assertEqual(self.held().split()[1:], ["standby", "1", str(self.BEGIN), "git:kumquat"])
        # the machine's page: after the window, a warning; no line while all is well
        f = facts.parse("now=%d\napplied=x\nclock=yes\nuptime=99999\nreboot=yes\nrestart_held=%s" % (int(first) + 3600, self.held().strip()),
                        local_now=int(first) + 3600)
        p = next(x for x in facts.assess(f, now=int(first) + 3600)[1] if x["key"] == "restart-held-standby")
        self.assertEqual((p["level"], p["title"], p["line"]), ("warn", "Reboot postponed", "Warm standby and control node silent"))
        self.assertEqual(p["text"], "its reboot in the maintenance window was left out: neither kumquat, the warm standby of git, "
                                    "nor the control node answered")
        self.assertEqual(p["actions"][0]["label"], "Reboot…")
        f = facts.parse("now=1000\napplied=x\nclock=yes\nuptime=99999\nreboot=yes", local_now=1000)
        self.assertNotIn("restart-held-standby", [x["key"] for x in facts.assess(f, now=1000)[1]])
        # the next week's window, silent too: the second in a row, since the first; the page says how long
        said, restarted, _took = self.window(None, begin=self.BEGIN + 7 * 86400)
        self.assertFalse(restarted)
        self.assertEqual(self.held().split(), [first, "standby", "2", str(self.BEGIN + 7 * 86400), "git:kumquat"])
        now = self.BEGIN + 7 * 86400 + 90 * 60
        f = facts.parse("now=%d\napplied=x\nclock=yes\nuptime=99999\nreboot=yes\nrestart_held=%s" % (now, self.held().strip()),
                        local_now=now)
        p = next(x for x in facts.assess(f, now=now)[1] if x["key"] == "restart-held-standby")
        self.assertEqual(p["line"], "2 windows left out, for 7 days")
        self.assertIn("(2 windows in a row, for 7 days)", p["text"])
        # a window in which it answers: the restart, and the line goes with it
        said, restarted, _took = self.window(0, begin=self.BEGIN + 14 * 86400)
        self.assertTrue(restarted, said)
        self.assertIsNone(self.held())

    def test_an_older_gate_is_not_asked_and_holds_nothing(self):
        # (one that an apply put there before the window's restart came with the machine agent's pieces: it does not know
        # `heard`, says how to use it and ends with 2) restarted as before
        self.fake("gate", "echo 'kiwi-standby                         each app, and whether it may run here'; exit 2",
                  os.path.join(self.tmp, "kiwi-standby"))
        said, restarted, _took = self.window(None, gate=False)
        self.assertTrue(restarted, said)
        self.assertIsNone(self.held())

    def test_a_check_that_fails_is_said_as_failed_with_the_windows_in_a_row(self):
        said, restarted, took = self.window(None, gate_body="exit 1")
        self.assertFalse(restarted)
        self.assertIn("but the check whether its warm standby answers failed (kiwi-standby heard: exit 1): the next window", said)
        self.assertEqual(self.held().split()[1:], ["standby", "1", str(self.BEGIN), "failed", "1"])
        p = self.problem(self.BEGIN + 5400)
        self.assertEqual((p["title"], p["line"]), ("Reboot postponed", "Warm standby check failed"))
        self.assertIn("the check whether its warm standby or the control node answers failed (kiwi-standby heard: exit 1)", p["text"])
        self.window(None, begin=self.BEGIN + 7 * 86400, gate_body="exit 1")
        p = self.problem(self.BEGIN + 7 * 86400 + 5400)
        self.assertEqual(p["line"], "Check failed: 2 windows left out, for 7 days")
        self.assertLessEqual(len(p["line"]), 50)

    def test_each_window_counts_once_and_the_line_goes_with_the_reason(self):
        self.window(None)
        self.window(None, at=4000)              # (started again in the same window)
        self.assertEqual(self.held().split()[1:3], ["standby", "1"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "run", "kiwi-server", "restart-held.new")))
        # the next window they answer, but its Tang servers do not: the standby's line goes, the rings say their own
        said, restarted, _took = self.window(0, begin=self.BEGIN + 7 * 86400, rings=1)
        self.assertFalse(restarted)
        self.assertIn("the rings that open its disk do not answer", said)
        self.assertIn("rings", self.held())

    def test_it_waits_for_them_before_self_unlock_is_asked_for(self):
        # with Self-unlock for updates: silent the whole window, Self-unlock is never turned on; answered after ten minutes, then
        self_on = [("self=\n", "self=updates\n"), ('[ -n "$who$job" ] || break',
                                                     '[ -n "$who$job" ] || { [ "$self" = updates ] || break; self=asked; self_ask; continue; }')]
        said, restarted, _took = self.window(None, edit=self_on)
        self.assertFalse(restarted)
        self.assertNotIn("unlock ready", self.calls)
        said, restarted, _took = self.window(600, begin=self.BEGIN + 7 * 86400, edit=self_on)
        self.assertLess(self.calls.index("gate"), self.calls.index("unlock ready"))
        # asked again right before the restart: gone since, the window is left out and Self-unlock off again
        said, restarted, _took = self.window(None, begin=self.BEGIN + 14 * 86400, edit=self_on,
                                             gate_body='n=$(cat %s/gatecalls 2>/dev/null || echo 0); echo $((n + 1)) > %s/gatecalls\n'
                                                       '[ "$n" -lt 1 ] || { echo git:kumquat; exit 3; }' % (self.tmp, self.tmp))
        self.assertFalse(restarted)
        self.assertEqual(self.calls[-1], "unlock off update")
        self.assertIn("but neither the warm standby (git:kumquat) nor the control node answers", said)

    def test_never_after_the_windows_end(self):
        # asleep in its first wait, woken hours later; the gate answers then: no restart outside its window
        said, restarted, _took = self.window(600, jump=6 * 3600)
        self.assertFalse(restarted, said)
        self.assertIn("its update window is over", said)

    def test_the_held_line_keeps_whole_names_and_one_standby_is_named_once(self):
        many = " ".join("app%d:standby-machine-%d" % (i, i) for i in range(9))
        self.window(None, gate_body="echo %s; exit 3" % many)
        line = self.held().strip()
        self.assertLessEqual(len(line.split(" ", 1)[1]), 120)
        p = self.problem(self.BEGIN + 5400)
        named = re.findall(r"(standby-machine-\d+), the warm standby of (app\d+)", p["text"])
        self.assertTrue(named)
        self.assertTrue(all(s.endswith(a[3:]) for s, a in named), named)
        self.window(None, begin=self.BEGIN + 7 * 86400, gate_body="echo vault:medlar cloud:medlar; exit 3")
        p = self.problem(self.BEGIN + 7 * 86400 + 5400)
        self.assertIn("neither medlar, the warm standby of vault and cloud, nor the control node answered", p["text"])

    def test_texts_keep_the_looks_lengths(self):
        self.assertLessEqual(len(facts.WORDS["restart-held-standby"][1]), 50)
        self.assertLessEqual(len(facts.HINTS["restart-held-standby"]), 140)

    def test_a_hold_that_begins_while_waiting_for_the_apply_lock(self):
        for name, script, reason in [
                ("rings", "exit 1", "rings"),
                ("kiwi-standby", "# " + targets.GATE_ASKS + "\necho git:lime; exit 3", "standby"),
                ("bin/busctl", """echo 'a(ssssuu) 1 "shutdown" "fwupd" "writing" "block" 0 1'""", "fwupd"),
                ("bin/systemctl", 'echo "kn-backup.service loaded active running"', "kn-backup")]:
            with self.subTest(name):
                self.fake("later", script)
                self.fake("flock", "mv %s/bin/later %s/%s" % (self.tmp, self.tmp, name))
                said, restarted, _ = self.window(0, rings=0)
                self.assertFalse(restarted, said)
                self.assertIn(reason, self.held())
                if name == "bin/systemctl":
                    with open(os.path.join(self.tmp, "lib", "window-skipped")) as f:
                        self.assertIn("kn-backup", f.read())
        self.fake("flock", "echo %d > %s/now" % (self.BEGIN + 5400, self.tmp))
        self.assertFalse(self.window(0, rings=0)[1])

    def test_an_apply_ends_before_the_restart_and_none_begins(self):
        """The review of 26 Dec 2026: the window's restart came in the middle of an apply over SSH (its role, a disk's binding,
        its boot system made anew). It takes the apply lock first, as the machine agent's apply does, and holds it into the reboot."""
        from kiwiserver import machineagent
        self.assertEqual(targets.APPLY_LOCK, machineagent.APPLY_LOCK)
        self.fake("flock", 'echo "flock $*" >> %s/calls\nexit 1' % self.tmp)          # an apply holds it the whole window
        said, restarted, _took = self.window(0, gate=False)
        self.assertFalse(restarted, said)
        self.assertIn("but an apply ran until the window's end: the next window", said)
        self.assertTrue(any(c.startswith("flock -w ") and c.endswith(" 8") for c in self.calls), self.calls)
        self.fake("flock", "exit 0")                                                   # free: it restarts
        said, restarted, _took = self.window(0, gate=False)
        self.assertTrue(restarted, said)


if __name__ == "__main__":
    unittest.main()
