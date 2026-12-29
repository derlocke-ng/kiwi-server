"""A machine reports what a person reads first and what its agent says after it."""
import tempfile
import unittest
from unittest import mock

from kiwiserver import control, facts, fleetstate, machineagent, near, netboot, partstandby, pieces, selfunlock, sshca, sshlogins


class TestReportLines(unittest.TestCase):
    def test_a_status_line_cut_short_cannot_hide_the_probe(self):
        import subprocess
        script = facts.SCRIPT.replace(facts.HUMAN, "printf starting").replace(facts.PROBE, "echo uptime=7")
        out = subprocess.check_output(["sh", "-c", script], text=True)
        self.assertEqual(facts.split(out)[1], "uptime=7\n")

    def test_a_message_can_end_with_the_mark(self):
        lines = "kiwi-done a 0 ok\nkiwi-done b 1 note: %s\n" % facts.MARK
        for prefix in ("", facts.MARK + "\n", "old\n" + facts.MARK + "\n"):
            with self.subTest(prefix=prefix):
                self.assertEqual(machineagent.done_lines((prefix + lines).encode()), [("a", 0, "ok"), ("b", 1, "note: " + facts.MARK)])
                self.assertEqual(facts.directives(prefix + lines), lines)
        self.assertEqual(facts.split("note: %s\n" % facts.MARK + lines)[1], "")

    def test_only_the_agents_lines_count(self):
        text = ("kiwi-done old 0 ok\nkiwi-engine agent 99\nkiwi-engine site 51820 192.168.1.1\nkiwi-login lost 1\n"
                "self_ask=%s\ntang_ask=%s\ngate=old open\nkiwi-netboot waits 00:11:22:33:44:55 old\n"
                "sshhostkey=ssh-ed25519 old\nluks=1\n%s\nkiwi-done new 1 failed\ngate=new closed peer\n"
                "kiwi-login lost 2\nkiwi-netboot waits 00:11:22:33:44:66 new\n" % ("a" * 36, "b" * 36, facts.MARK))
        body = text.encode()
        with tempfile.TemporaryDirectory() as t:
            for got, want in ((machineagent.done_lines(body), [("new", 1, "failed")]), (pieces.said(body)["agent"], 0),
                              (near.said(text)["port"], None), (selfunlock.asked(body), ""), (selfunlock.asked(body, "tang_ask"), ""),
                              (partstandby.gates(text), {"new": ("closed", "peer")}), (sshlogins.parse(body), [{"kind": "lost", "at": 2}]),
                              (netboot.told(t, t, "a", body)[1], ["00:11:22:33:44:66"]), (sshca.reported_key(body), ""),
                              (facts.parse(text, local_now=100), facts.parse(facts.split(text)[1], local_now=100))):
                with self.subTest(want=str(want)[:40]):
                    self.assertEqual(got, want)
        self.assertEqual(machineagent.done_lines(b"kiwi-done new 1 failed\n"), [("new", 1, "failed")])

    def test_the_human_lines_cannot_change_the_record_of_an_apply(self):
        with tempfile.TemporaryDirectory() as t:
            c = mock.Mock(fleet_dir=t, run=t, _kept_seen={}, _role_failed={}, KEPT_LINE=control.Control.KEPT_LINE)
            fleetstate.change(t, lambda state: state.update(rendered={"a": "ok"}))
            body = ("role_failed=yes\nstandby_kept=docs 123 /old\n%s\nstandby_kept=mail 123 /kept\n" % facts.MARK).encode()
            with self.subTest("kept"):
                control.Control._note_kept(c, "a", body)
                self.assertEqual(fleetstate.read(t)["standby_kept"], {"a": ["/kept"]})
            with self.subTest("rendered"):
                control.Control._note_role_failed(c, "a", body)
                self.assertEqual(fleetstate.read(t)["rendered"], {"a": "ok"})
