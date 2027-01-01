"""Opening the data disks after a password boot."""
import json
import os
import sys
from pathlib import Path
from unittest import mock

import test_kiwiserver
from kiwiserver import control, facts, fleetstate, luks, machineagent, remote, timeline, ui, unlock, util


class TestDataTick(test_kiwiserver.Base):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime"))
        self.defaults = self.base_defaults(target="debian", debian={"encrypt": True})
        self.hosts = {n: {"mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"],
                          "unlock": {"rings": ["home"], "at_boot": "on-demand"}} for n in ("lime", "fig")}
        self.path = self.fleet({"defaults": self.defaults, "hosts": self.hosts}).path
        self.ran = Path(self.tmp, "ran")
        self.node()

    def node(self):
        cmd = [sys.executable, "-c", "import sys; open(%r, 'a').write(' '.join(sys.argv[1:]) + '\\n')" % str(self.ran)]
        c = self.c = control.Control(self.path, kiwi_cmd=cmd, run_dir=os.path.join(self.tmp, "ram"))
        c.locked = lambda: False
        c.look = mock.Mock()
        c.fleet_info = mock.Mock(return_value={})
        start = c.start

        def run(*a, **kw):
            self.assertFalse(c._down_lock.locked())
            self.assertFalse(c.lock.locked())
            return start(*a, wait=True, **kw)
        c.start = run

    def report(self, name="fig", boot="one", disks="/mnt/data locked tang", reason=""):
        now = int(self.c.clock())
        self.c._reported_boot(name, now, now, boot, ("datadisks=%s|\n" % disks).encode(), reason)

    def test_once_even_if_the_control_service_restarts(self):
        self.report()
        self.assertTrue(self.c.data_tick())
        self.report()
        self.assertFalse(self.c.data_tick())
        self.node()
        self.report()
        self.assertFalse(self.c.data_tick())
        self.report(boot="two")
        self.assertTrue(self.c.data_tick())
        self.assertEqual(self.ran.read_text().splitlines(), ["unlock %s fig --data" % self.path] * 2)
        self.assertNotIn("fig", self.c._unlock_told)      # no claim about who unlocked its system disk
        lines = [json.loads(s) for s in Path(self.c.dir, "audit.jsonl").read_text().splitlines()]
        self.assertEqual([(e["user"], e["what"], e["hosts"], e["at"], e["result"]) for e in lines if e["what"] == "unlock"],
                         [("control", "unlock", ["fig"], "data", "ok")] * 2)
        self.assertIn("data disk", timeline._set("unlock", lines[0]).lower())

    def test_only_the_signed_facts_trigger_the_job_and_the_worker_checks_again(self):
        when = str(int(self.c.clock()))
        line = b"datadisks=/mnt/data locked tang|\n"
        mark = (facts.MARK + "\n").encode()
        with mock.patch.object(self.c, "_agent_keys", return_value={"fig": "key"}), mock.patch.object(self.c, "_back"):
            self.assertTrue(self.c.report("fig", when, "one", "wrong", mark + line))
            self.assertFalse(self.c.data_tick())
            for body in (line + mark, mark + line):
                sign = machineagent.signature("key", "fig", when, "one", body)
                self.assertIsNone(self.c.report("fig", when, "one", sign, body))
                if body.endswith(mark):
                    self.assertFalse(self.c.data_tick())
        start = self.c.start

        def opened_meanwhile(*a, **kw):
            self.report(disks="/mnt/data ok tang")
            return start(*a, **kw)

        with mock.patch.object(self.c, "start", side_effect=opened_meanwhile):
            self.assertTrue(self.c.data_tick())
        self.assertFalse(self.ran.exists())

    def test_own_machine_waits_for_the_store_and_failure_is_one_try(self):
        self.report("lime")
        with mock.patch.object(self.c, "locked", return_value=True):
            self.assertFalse(self.c.data_tick())
        self.c.kiwi = ["false"]
        jid, = self.c.data_tick()
        self.assertEqual(self.c.job(jid)["state"], "failed")
        self.report("lime")
        self.assertFalse(self.c.data_tick())

    def test_pause_and_power_off_leave_the_attempt_for_later(self):
        self.report()
        self.fleet({"defaults": dict(self.defaults, unlock={"paused": True}), "hosts": self.hosts})
        self.assertFalse(self.c.data_tick())
        self.fleet({"defaults": self.defaults, "hosts": self.hosts})
        fleetstate.change(self.tmp, lambda s: s.update(off={"fig": 1}))
        self.assertFalse(self.c.data_tick())
        fleetstate.change(self.tmp, lambda s: s.update(off={}))
        self.c._goes_down("fig", "poweroff")
        self.assertFalse(self.c.data_tick())
        self.assertFalse(self.ran.exists())
        self.report(boot="two")
        self.c._came_up("fig", "two")
        self.assertTrue(self.c.data_tick())

    def test_only_a_current_report_of_a_locked_encrypted_disk(self):
        self.report(boot="")
        self.assertFalse(self.c.data_tick())
        for disks in ("/mnt/data ok tang", "/mnt/data missing tang", "/mnt/data locked plain", ""):
            self.report()
            self.report(disks=disks)
            self.assertFalse(self.c.data_tick())
        self.report()
        self.report(reason="poweroff")
        self.assertFalse(self.c.data_tick())
        self.report()
        with mock.patch.object(self.c, "clock", return_value=self.c.clock() + 600):
            self.assertFalse(self.c.data_tick())
        self.assertFalse(self.ran.exists())
        self.report(disks="/mnt/data locked file")
        with mock.patch.object(self.c, "start", side_effect=util.KiwiError("busy")):
            self.assertFalse(self.c.data_tick())
        self.assertTrue(self.c.data_tick())

    def test_one_timer_round_starts_both_and_checks_again_before_ssh(self):
        self.report()
        self.report("lime")
        node = mock.MagicMock()
        node.locked.return_value = node.charge.holds.return_value = False
        node.clock.return_value, node.status_minutes, node.watch_seconds = 1000, 10, 0
        node.tell.return_value = {}
        stop = mock.Mock()
        stop.is_set.side_effect = [False, True]
        node.data_tick.side_effect = self.c.data_tick
        # The pause was switched on after the jobs were asked for.
        with mock.patch.object(self.c, "_data_allowed", side_effect=[True, False, True, False]):
            control.Control.loop(node, stop)
        node.data_tick.assert_called_once()
        self.assertFalse(self.ran.exists())
        self.assertFalse(self.c.data_tick())


class TestDataWarning(test_kiwiserver.Base):
    def test_one_warning_per_unavailable_disk_and_no_boot_unlock(self):
        f = facts.parse("datadisks=/mnt/data locked tang|/mnt/b missing file|/mnt/c ok tang|/mnt/d missing plain|\n")
        f.update(applied=True, uptime=20)
        state, problems, _notes = facts.assess(f)
        self.assertEqual(state, "warn")
        self.assertEqual([p["title"] for p in problems], ["Data disk locked", "Data disk missing", "Data disk missing"])
        for p, at in zip(problems, ["/mnt/data", "/mnt/b", "/mnt/d"]):
            self.assertEqual((p["key"], p["level"]), ("data-disk", "warn"))
            self.assertIn(at, p["line"])
            self.assertIn(at, p["text"])
            self.assertTrue(p["text"].endswith("."))
            buttons = ui.problem_actions("fig", p)
            # (an unencrypted one has nothing to unlock)
            self.assertEqual([b["label"] for b in buttons], ["Mute"] if at == "/mnt/d" else ["Unlock disk", "Mute"])
            self.assertNotIn("run:unlock:fig", [b["do"] for b in buttons])
        self.assertIn("data-disk", facts.QUIETABLE)
        state, problems, notes = facts.assess(f, quiet=["data-disk"])
        self.assertEqual((state, problems), ("ok", []))
        self.assertEqual([n.quiet for n in notes if n.quiet], ["data-disk"] * 3)
        self.assertEqual(facts.assess(dict(f, data_disks=f["data_disks"][2:3]))[0], "ok")

    def test_data_command_sends_only_the_existing_opener_over_ssh(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {}}})
        with mock.patch.object(remote, "reach", return_value="core@fig"), mock.patch.object(remote, "run") as run, \
                mock.patch.object(luks, "current_key", return_value="test-password"):
            run.return_value = b"data /mnt/data opened 0\nnow /mnt/data ok tang\n"
            rc, out, err = test_kiwiserver.TestManage.run_cli(self, "unlock", f.path, "fig", "--data")
        self.assertEqual(rc, 0, err)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[:2], ("core@fig", unlock.OPEN_DATA_SCRIPT))
        self.assertNotIn("test-password", out + err)
        self.assertIn("The data disk at /mnt/data is open on fig.", out)

    def test_the_opener_reports_each_disk_that_stays_closed(self):
        h = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {}}}).hosts["fig"]
        with mock.patch.object(luks, "current_key", return_value=""), mock.patch.object(remote, "run") as run:
            with self.assertRaisesRegex(util.KiwiError, "The LUKS password for fig is not on record"):
                unlock.open_data(h, "fig")
            run.assert_not_called()
        with mock.patch.object(luks, "current_key", return_value="example"), mock.patch.object(remote, "run") as run:
            run.return_value = b"now /mnt/data locked tang\nnow /mnt/other missing file\n"
            with self.assertRaises(util.KiwiError) as failed:
                unlock.open_data(h, "fig")
            self.assertEqual(str(failed.exception), "On fig, the data disk at /mnt/data does not open with its LUKS password. "
                             "On fig, the data disk at /mnt/other is not there.")
            run.return_value = b"now /mnt/data ok tang\n"
            with mock.patch.object(util, "say") as say:
                self.assertEqual(unlock.open_data(h, "fig"), 0)
                say.assert_called_once_with("On fig, none of its data disks is locked.")
