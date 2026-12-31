"""Run the actual reboot command with a backup, firmware writer or apply in its way."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from kiwiserver import careful, power, targets, util


class RebootHeld(unittest.TestCase):
    host = SimpleNamespace(name="lime", modules=["control"])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = d = Path(tmp.name)
        (d / "run").mkdir()
        (d / "sbin").mkdir()
        for name, body in {
            "flock": 'echo "$*" > wait; [ "$B" != apply ] && touch locked',
            "systemctl": '''test -e locked || exit 7
case "$1" in
list-units)
    unit=$B state=start
    case "$B" in
      job) unit=kn-backup.service ;;
      error) exit 1 ;;
      retry) unit=kiwi-order-42.service state=auto-restart ;;
    esac
    shift
    for pattern do
        case "$unit" in $pattern) echo "$unit loaded activating $state"; break ;; esac
    done ;;
reboot) echo reboot >> log; [ "$B" != refused ] ;;
esac''',
            "busctl": '''case "$B" in
firmware) echo 'a(ssssuu) 1 "shutdown" "fwupd" "writing" "block" 0 1' ;;
bus) exit 1 ;;
esac''',
            "sbin/kiwi-standby": '# %s\necho "$*" >> log\n[ "$B" != standby ] || { echo git:fig; exit 3; }' % targets.GATE_ASKS,
            "sbin/kiwi-rings-answer": 'test -e locked && echo rings >> log && [ "$B" != rings ]',
            "sbin/kiwi-key-only": '[ "$B" != key ]',
            "systemd-run": "exit 1",
        }.items():
            (d / name).write_text("#!/bin/sh\n" + body + "\n")
            (d / name).chmod(0o755)
        self.held = d / "run/kiwi-server/restart-held"

    def run_script(self, tgt, script):
        script = script.replace("/run/", str(self.d) + "/run/").replace("/usr/local/sbin/", str(self.d) + "/sbin/")
        p = subprocess.run(["sh", "-c", script], cwd=self.d, capture_output=True,
                           env=dict(os.environ, PATH=str(self.d) + ":" + os.environ["PATH"], B=self.block))
        if p.returncode:
            raise util.KiwiError("refused")
        return p.stdout

    def test_careful_restart_waits_before_the_local_checks(self):
        self.block = "rings"
        with self.assertRaisesRegex(careful.RestartHeld, "rings"):
            careful.restart_and_wait(self.host, lambda: "lime", "eb9b11cf-e322-4bbd-8171-123456789abc",
                                     run=self.run_script, wait=0, sleep=lambda _: self.fail("no reboot"))
        self.assertEqual((self.d / "wait").read_text().strip(), "-w 300 8")
        self.assertEqual((self.d / "log").read_text().splitlines(), ["rings"])

    def test_restart_under_lock(self):
        for self.block, why in [("apply", "apply"), ("job", "backup"), ("firmware", "firmware"), ("standby", "standby"),
                                ("rings", "rings"), ("key", "unlock"), ("error", "backup"), ("bus", "firmware")]:
            with self.subTest(self.block), self.assertRaisesRegex(careful.RestartHeld, why):
                careful.restart_and_wait(self.host, lambda: "lime", "eb9b11cf-e322-4bbd-8171-123456789abc",
                                         run=self.run_script, wait=0, sleep=lambda _: self.fail("no reboot"))
            self.assertIn(why, self.held.read_text())
            self.held.unlink()
        self.assertNotIn("reboot", (self.d / "log").read_text())

    def test_only_the_requested_unit_answers(self):
        for self.block in ("kiwi-self-apply.service", "kiwi-order-42.service", "kiwi-stack-update.service"):
            with self.subTest(self.block):
                self.assertEqual(self.run_script("lime", "touch locked; systemctl list-units 'kiwi-apply-*.service'"), b"")

    def test_all_backup_units_hold_an_automatic_restart(self):
        for self.block in ("kn-backup.service", "kn-backup-test.service", "km-backup-offsite.service"):
            with self.subTest(self.block), self.assertRaisesRegex(careful.RestartHeld, self.block):
                careful.check_restart(self.run_script("lime", targets.restart_now(self.host)))

    def test_an_apply_still_updating_images_also_holds_the_restart(self):
        for self.block in ("kiwi-self-apply.service", "kiwi-apply-123.service", "kiwi-stack-update.service", "kiwi-order-42.service"):
            with self.subTest(self.block), mock.patch.object(power.remote, "reach", return_value="lime"):
                with self.assertRaisesRegex(careful.RestartHeld, "apply|image update"):
                    power.run(self.host, "restart", runner=self.run_script)
                self.assertNotIn("backup", self.held.read_text())

    def test_a_missing_guard_on_a_machine_with_rings_is_not_an_answer(self):
        (self.d / "sbin/kiwi-rings-answer").unlink()
        host = SimpleNamespace(name="lime", modules=[], cfg={"unlock": {"rings": ["home"]}}, target="debian")
        self.block = ""
        with mock.patch.object(power.remote, "reach", return_value="lime"):
            power.run(host, "restart", runner=self.run_script)
        self.assertIn("reboot", (self.d / "log").read_text())
        with self.assertRaisesRegex(careful.RestartHeld, "Apply"):
            careful.check_restart(self.run_script("lime", targets.restart_now(host)))
        self.assertIn("rings", self.held.read_text())

    def test_the_page_shows_a_hold_even_for_a_manual_restart(self):
        from kiwiserver import facts
        f = facts.parse("now=1000\napplied=x\nclock=yes\nuptime=99999\nrestart_held=900 now: its backup runs", local_now=1000)
        self.assertIn("backup", next(p["text"] for p in facts.assess(f, now=1000)[1] if p["key"] == "restart-held"))

    def test_a_past_hold_is_shown_for_a_day_or_while_a_restart_is_wanted(self):
        from kiwiserver import facts
        f = facts.parse("now=100000\napplied=x\nclock=yes\nuptime=99999", local_now=100000)
        for reboot, age, show in ((False, 0, True), (False, 86399, True), (False, 86400, False),
                                  (False, None, False), (True, 90000, True), (True, None, True)):
            with self.subTest(reboot=reboot, age=age):
                f.update(reboot=reboot, restart_held={"who": "now: an apply runs there", "age": age})
                texts = [p["text"] for p in facts.assess(f, now=100000)[1] if p["key"] == "restart-held"]
                self.assertEqual(texts, ["It did not restart because an apply runs there."] if show else [])
        f.update(reboot=True, restart_held={"age": 60})
        self.assertIn("a lock", next(p["text"] for p in facts.assess(f, now=100000)[1] if p["key"] == "restart-held"))

    def test_several_stop_even_when_nobody_would_wait_for_the_first(self):
        from test_reboot_several import Machines, host
        for person in (False, True):
            m = Machines(host("lime", person=person), host("pear", person=person))
            usual = m.run
            self.block = "firmware"
            m.run = lambda tgt, script: self.run_script(tgt, script) if "systemctl reboot" in script else usual(tgt, script)
            self.assertIn("firmware", m.go()[1])
            self.assertFalse(m.rebooted)

    def test_ram_refusal_never_falls_through_to_power_off(self):
        from test_renew import World, renew
        w = World(str(self.d))
        r = w.begin()
        self.block = "firmware"
        r.run = lambda tgt, script: self.run_script(tgt, script) if "systemctl reboot" in script else w.run(tgt, script)
        with self.assertRaisesRegex(renew.NotNow, "firmware"):
            r.step()
        self.assertNotIn("off", w.log)
        self.assertFalse(r.rec()["down"])
        self.block = "refused"
        with self.assertRaisesRegex(renew.NotNow, "refused"):
            r.step()
        self.assertNotIn("off", w.log)

    def test_personal_restart(self):
        with mock.patch.object(power.remote, "reach", return_value="lime"):
            for self.block in ("job", "rings", "key", "standby"):
                with self.subTest(self.block):
                    power.run(self.host, "restart", runner=self.run_script)
                    self.assertEqual((self.d / "wait").read_text().strip(), "-w 300 8")
            self.assertEqual((self.d / "log").read_text().splitlines(), ["reboot"] * 4)

    def test_several_manual_restarts(self):
        from test_reboot_several import Machines, host
        m = Machines(host("lime", person=True), host("pear", person=True))
        usual = m.run
        self.block = "job"
        m.run = lambda tgt, script: self.run_script(tgt, script) if "systemctl reboot" in script else usual(tgt, script)
        self.assertEqual(m.go()[1], "")
        self.assertEqual((self.d / "log").read_text().splitlines(), ["reboot"] * 2)

    def test_power_distinguishes_a_cut_reply_from_no_connection(self):
        error = util.KiwiError("SSH stopped")
        error.status = 255
        with mock.patch.object(power.remote, "reach", return_value="lime"):
            power.run(self.host, "restart", runner=mock.Mock(side_effect=error))
            error.unopened = True
            with self.assertRaises(util.KiwiError):
                power.run(self.host, "restart", runner=mock.Mock(side_effect=error))

    def test_power(self):
        with mock.patch.object(power.remote, "reach", return_value="lime"):
            self.block = "apply"
            with self.assertRaisesRegex(util.KiwiError, "apply"):
                power.run(self.host, "restart", runner=self.run_script)
            self.assertFalse((self.d / "run/kiwi-server/going-down").exists())
            self.block = "refused"
            with self.assertRaisesRegex(util.KiwiError, "refused"):
                power.run(self.host, "restart", runner=self.run_script)
            self.assertFalse((self.d / "run/kiwi-server/going-down").exists())
            self.block = "retry"
            power.run(self.host, "restart", runner=self.run_script)
            self.assertEqual((self.d / "log").read_text().splitlines()[-1:], ["reboot"])
            self.assertFalse(self.held.exists())


class RollingDrill(unittest.TestCase):
    def setUp(self):
        self.d = d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.script = (Path(__file__).parent / "drills/rolling-masters.sh").read_text().replace(
            "/run/kiwi-server/restart-held", str(d / "held")).replace("/etc/kiwi-server/stack.env", str(d / "stack.env"))
        (d / "stack.env").write_text("STACK_RUNTIME=podman\nSTACK_PREFIX=km\n")
        for tool, body in {
            "systemctl": 'case $1 in start) [ "$B" != missing ] ;; is-active) [ "$B" != ended ] ;; esac',
            "systemd-run": '[ "$B" != timer ]',
            "podman": 'case $1 in exec) [ "$B" != away ] && echo 10.1.1.1 ;; stop) [ "$B" != fail ] ;; esac',
            "sleep": 'if [ "$B" = held ]; then echo "100 now: its backup runs (kn-backup.service)" > held; fi',
        }.items():
            (d / tool).write_text('#!/bin/bash\necho "' + tool + ' $*" >> calls\n' + body + '\n')
            (d / tool).chmod(0o755)

    def drill(self, block, *args):
        (self.d / "calls").write_text("")
        r = subprocess.run(["bash", "-c", self.script, "drill", *args], cwd=self.d, capture_output=True, text=True, timeout=5,
                           env=dict(os.environ, PATH=str(self.d) + ":" + os.environ["PATH"], B=block))
        self.calls = (self.d / "calls").read_text()
        return r.returncode, r.stdout + r.stderr

    def test_backup_at_restart(self):
        self.assertEqual(self.drill("", "backup", "bad")[0], 2)
        for block in ("missing", "ended", "timeout"):
            self.assertEqual(self.drill(block, "backup", "2")[0], 1)
        rc, said = self.drill("held", "backup", "2")
        self.assertEqual(rc, 0, said)
        self.assertIn("systemctl start --no-block kn-backup.service", self.calls)
        self.assertIn("kn-backup.service", said)
        self.assertEqual(self.drill("", "backup", "2")[0], 1)    # same hold as before

    def test_pihole_with_a_recovery_timer(self):
        self.assertEqual(self.drill("", "pihole", "60")[0], 2)
        for block in ("away", "timer"):
            self.assertEqual(self.drill(block, "pihole", "60", "10.1.1.1")[0], 1)
            self.assertNotIn("podman stop", self.calls)
        self.assertEqual(self.drill("fail", "pihole", "60", "10.1.1.1")[0], 1)
        rc, said = self.drill("", "pihole", "60", "10.1.1.1")
        self.assertEqual(rc, 0, said)
        self.assertLess(self.calls.index("podman start km-pihole"), self.calls.index("podman stop km-pihole"))
        self.assertIn("--on-active=60s", self.calls)
