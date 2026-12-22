"""How long a rolling update waits for a machine (careful.answers): for its sites two minutes, for what the machine itself
says is still starting or being restored as long as that may take (a review, 20 Dec 2026)."""
import os
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from kiwiserver import careful, util

HOST = types.SimpleNamespace(name="papaya")


class TestWaiting(unittest.TestCase):
    def ask(self, says, wait=careful.WAIT):
        """`says`: seconds -> what the machine answers then. (what is not well, the seconds it took, what was said)."""
        now, said = [0], []

        def run(_tgt, _script):
            return says(now[0]).encode()
        with mock.patch.object(util, "say", said.append):
            bad = careful.answers(HOST, "x", ["vault.papaya.home"], run=run, wait=wait, sleep=lambda s: now.__setitem__(0, now[0] + s),
                                  clock=lambda: now[0])
        return bad, now[0], said

    def test_well_at_once_and_a_site_that_never_answers(self):
        self.assertEqual(self.ask(lambda t: "bad\nbusy \n"), ([], 0, []))
        bad, took, _said = self.ask(lambda t: "bad vault.papaya.home:502\nbusy \n")
        self.assertEqual((bad, took), (["vault.papaya.home:502"], careful.WAIT))

    def test_an_app_that_may_start_for_ten_minutes_gets_them(self):
        bad, took, said = self.ask(lambda t: "bad cloud.papaya.home:502\nbusy nextcloud \n" if t < 600 else
                                   "bad cloud.papaya.home:502\nbusy \n" if t < 615 else "bad\nbusy \n")
        self.assertEqual((bad, took), ([], 615))
        self.assertEqual(said, ["papaya: waiting for nextcloud to start, 30 minutes at most"])

    def test_one_without_a_site_and_a_restore_are_waited_for(self):
        self.assertEqual(self.ask(lambda t: "bad\nbusy kn-worker \n" if t < 60 else "bad\nbusy \n"), ([], 60, []))
        bad, took, said = self.ask(lambda t: "bad\nbusy restore \n" if t < 400 else "bad\nbusy \n")
        self.assertEqual((bad, took), ([], 400))
        self.assertIn("a restore to end", said[0])

    def test_not_for_ever(self):
        bad, took, _said = self.ask(lambda t: "bad cloud.papaya.home:502\nbusy nextcloud \n")
        self.assertEqual(bad, ["cloud.papaya.home:502", "nextcloud:starting"])
        self.assertTrue(careful.BUSY <= took <= careful.BUSY + 60)

    def test_one_look_waits_for_nothing_and_an_older_answer_is_read(self):
        self.assertEqual(self.ask(lambda t: "bad\nbusy nextcloud \n", wait=0), ([], 0, []))
        self.assertEqual(self.ask(lambda t: "bad\n"), ([], 0, []))

    def test_the_machine_says_what_starts_and_whether_a_restore_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            pod = os.path.join(tmp, "podman")
            with open(pod, "w") as fh:
                fh.write("#!/bin/sh\ncase \"$*\" in *health=starting*) printf 'nextcloud\\nkn-x\\n' ;; *unhealthy*) echo kn-y ;; esac\n")
            os.chmod(pod, 0o755)
            mark = os.path.join(tmp, "restoring")
            script = "NAMES=\n" + careful.VERIFY_SCRIPT.replace("/run/kiwi-stack/restoring", mark)

            def say():
                return subprocess.run(["sh", "-c", script], env={"PATH": tmp + ":/usr/bin:/bin"}, capture_output=True, text=True).stdout.split("\n")[:2]
            self.assertEqual(say(), ["bad kn-y:unhealthy", "busy nextcloud kn-x "])
            with open(mark, "w") as fh:
                fh.write("%d\n" % os.getpid())
            self.assertEqual(say()[1], "busy restore nextcloud kn-x ")
            with open(mark, "w") as fh:
                fh.write("999999999\n")                                   # one that ended without taking its mark away
            self.assertEqual(say()[1], "busy nextcloud kn-x ")

    def test_a_stack_whose_turn_has_not_come_is_still_starting(self):
        """What systemctl says of kiwi-stack.service: its job waits right after the boot, then it is activating. One that failed
        has no container that could be unwell."""
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("podman", ""), ("systemctl", 'printf "%s\\n" $STACK')):
                with open(os.path.join(tmp, name), "w") as fh:
                    fh.write("#!/bin/sh\n%s\n" % body)
                os.chmod(os.path.join(tmp, name), 0o755)

            def say(stack, script=careful.VERIFY_SCRIPT):
                return subprocess.run(["sh", "-c", "NAMES=\n" + script], env={"PATH": tmp + ":/usr/bin:/bin", "STACK": stack},
                                      capture_output=True, text=True).stdout.splitlines()
            self.assertEqual(say("ActiveState=inactive Job=7938"), ["bad", "busy kiwi-stack "])
            self.assertEqual(say("ActiveState=activating Job=7938"), ["bad", "busy kiwi-stack "])
            self.assertEqual(say("ActiveState=active Job="), ["bad", "busy "])
            self.assertEqual(say("ActiveState=inactive Job="), ["bad", "busy "])            # (a machine without a stack)
            self.assertEqual(say("ActiveState=failed Job="), ["bad kiwi-stack:failed", "busy "])
            # started, and its VPN server is not there (it ends again and again): a master is not up without it
            must = "MUST='vpn-server pihole'\n" + careful.VERIFY_SCRIPT
            self.assertEqual(say("ActiveState=active Job=", must), ["bad vpn-server:missing pihole:missing", "busy "])
            with open(os.path.join(tmp, "podman"), "w") as fh:
                fh.write("#!/bin/sh\n[ \"$*\" != 'ps --format {{.Names}}' ] || printf 'kn-vpn-server\\nkn-pihole-x\\n'\n")
            self.assertEqual(say("ActiveState=active Job=", must), ["bad pihole:missing", "busy "])


if __name__ == "__main__":
    unittest.main()
