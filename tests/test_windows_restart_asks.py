"""The question before a window's restart on a machine with an app that has a warm standby (backlog 481, part 2): it restarts
only while its standby's machine or the control node answers (kiwi-standby heard), waits for that until the window's last
minute, else leaves the window out; the machine's page says so after the window, and from the second window in a row how long
(targets.WINDOW_RESTART, partstandby.GATE, facts.assess)."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, HERE)
os.environ["KIWI_SERVER_HOME"] = ROOT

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
        self.assertEqual(self.m.gate("heard"), (1, "vault:medlar"))              # nobody yet
        self.assertEqual(self.m.gate("may", "vault", "said by medlar, its warm standby")[0], 0)
        self.assertEqual(self.m.gate("heard"), (0, ""))
        # the word comes every minute; three minutes without it (partstandby.QUIET) is silence
        self.old(os.path.join(self.m.run_dir, "heard-standby", "vault"), ps.QUIET - 20)
        self.assertEqual(self.m.gate("heard"), (0, ""))
        self.old(os.path.join(self.m.run_dir, "heard-standby", "vault"), ps.QUIET + 5)
        self.assertEqual(self.m.gate("heard"), (1, "vault:medlar"))
        # the control node's answer to this machine's report (machineagent writes /run/kiwi-server/heard each time) is enough
        open(os.path.join(self.m.run_dir, "heard"), "w").close()
        self.assertEqual(self.m.gate("heard"), (0, ""))
        self.old(os.path.join(self.m.run_dir, "heard"), ps.QUIET + 5)
        self.assertEqual(self.m.gate("heard"), (1, "vault:medlar"))
        # after a boot /run is empty: nobody heard yet
        self.m.boot()
        self.assertEqual(self.m.gate("heard"), (1, "vault:medlar"))

    def test_a_word_from_a_machine_it_went_to_is_no_word(self):
        self.m.gate("close", "vault", "said by the control node", "1000", "quince")
        self.assertEqual(self.m.gate("may", "vault", "said by medlar, its warm standby")[0], 1)
        self.assertEqual(self.m.gate("heard"), (1, "vault:medlar"))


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
        for tool in ("sh", "cat", "awk", "mkdir", "rm", "head", "sed", "echo", "cut"):
            if shutil.which(tool):
                os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        open(os.path.join(self.tmp, "run", "reboot-required"), "w").close()

    def fake(self, name, body, where=None):
        path = where or os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n%s\n" % body)
        os.chmod(path, 0o755)

    def held(self):
        p = os.path.join(self.tmp, "run", "kiwi-server", "restart-held")
        return open(p).read() if os.path.exists(p) else None

    def window(self, answers_after, begin=BEGIN, gate=True):
        """The window's restart, asked two minutes in; the gate says "git:kumquat" until `answers_after` seconds after the
        window's beginning (None: never). What it said, whether it restarted, and the seconds it took."""
        t = self.tmp
        with open(os.path.join(t, "now"), "w") as fh:
            fh.write(str(begin + 120))
        self.fake("date", 'case "$*" in *-d*) echo %d ;; *) cat %s/now ;; esac' % (begin, t))
        self.fake("sleep", 'n=$(cat %s/now); echo $((n + $1)) > %s/now' % (t, t))
        self.fake("busctl", "")
        self.fake("rpm-ostree", "echo '{}'")
        self.fake("systemctl", 'echo "$*" >> %s/systemctl.log\ncase "$1" in show) echo "{ OnCalendar=Sun *-*-* 04:15:00 ; '
                               'next_elapse=x }" ;; esac\nexit 0' % t)
        gate_path = os.path.join(t, "kiwi-standby")
        if gate:
            until = "true" if answers_after is None else '[ "$(cat %s/now)" -lt %d ]' % (t, begin + answers_after)
            self.fake("gate", '[ "$1" = heard ] || exit 2\nif %s; then echo git:kumquat; exit 1; fi' % until, gate_path)
        text = targets.window_restart_sh(self.HOST).replace(targets.GATE, gate_path).replace("/run/", t + "/run/") \
            .replace("/var/lib/kiwi-server", t + "/lib")
        out = subprocess.run(["sh", "-c", "set -- kiwi-reboot-if-required\n" + text], capture_output=True, text=True,
                             env={"PATH": self.bin, "HOME": t}).stdout
        log = os.path.join(t, "systemctl.log")
        calls = open(log).read().splitlines() if os.path.exists(log) else []
        if os.path.exists(log):
            os.remove(log)
        return out, "reboot" in calls, int(open(os.path.join(t, "now")).read()) - begin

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
        self.assertEqual(self.held().split()[1:], ["standby", "1", "git:kumquat"])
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
        self.assertEqual(self.held().split(), [first, "standby", "2", "git:kumquat"])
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

    def test_texts_keep_the_looks_lengths(self):
        self.assertLessEqual(len(facts.WORDS["restart-held-standby"][1]), 50)
        self.assertLessEqual(len(facts.HINTS["restart-held-standby"]), 140)


if __name__ == "__main__":
    unittest.main()
