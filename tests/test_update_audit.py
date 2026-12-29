"""Failure paths in Update network. Machines, clocks and the image provider are local doubles."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from kiwiserver import VERSION, careful, cli, control, controlsync, jobsummary, renew, selfupdate, util
import test_cli_front as front
import test_reboot_several as reboot
import test_renew as images


class Health(unittest.TestCase):
    def test_missing_health_result(self):
        bad = careful.answers(reboot.host("lime"), "lime", [], wait=0, run=lambda *_: b"busy\n")
        self.assertEqual(bad, ["?"])

    def test_only_a_complete_busy_line_clears_the_machine(self):
        h = reboot.host("lime")
        for reply in (b"bad\n", b"bad\nbusy\n", b"bad\nbusy \n"):
            with self.subTest(reply=reply):
                self.assertEqual(careful.answers(h, "lime", [], wait=0, run=lambda *_: reply), ["?"])
        idle = self.probe(careful.VERIFY_SCRIPT.replace("/run/kiwi-stack/restoring", "/dev/null"))
        self.assertEqual(careful.answers(h, "lime", [], wait=0, run=lambda *_: idle), [])
        self.assertEqual(careful.answers(h, "lime", [], wait=0, run=lambda *_: b"bad\n", script=careful.MESH_SCRIPT), [])

    def probe(self, script, runtime="", stack=""):
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("podman", runtime), ("systemctl", stack)):
                path = Path(tmp, name)
                path.write_text("#!/bin/sh\n" + body)
                path.chmod(0o755)
            env = {"PATH": tmp + ":/usr/bin:/bin", "KIWI_STACK_ENV": tmp + "/stack.env"}
            return subprocess.check_output(["sh", "-c", script], env=env)

    def test_activating_without_job_number(self):
        script = careful.VERIFY_SCRIPT.replace("/run/kiwi-stack/restoring", "/dev/null")
        self.assertIn(b"busy kiwi-stack", self.probe(script, stack="echo ActiveState=activating"))

    def test_vpn_container_without_interface(self):
        out = self.probe(careful.BACK_SCRIPT, runtime='[ "$1" = ps ] && echo km-vpn-server')
        self.assertIn(b"vpn-server:down", out.split())

    def test_configured_dns_is_required(self):
        host = reboot.host("gate", "master", modules=["vpn-server", "dns"])
        bad = careful.master_back(host, "gate", ("", []), wait=0, run=lambda *_: b"bad dns:down\n")
        self.assertEqual(bad, ["its Pi-hole does not run"])

    def test_no_peer_at_first_look(self):
        host = reboot.host("gate", "master")
        bad = careful.master_back(host, "gate", ("old", ["a"]), wait=0,
                                  run=lambda *_: b"bad\nstarted new\nshook 0\n")
        self.assertEqual(bad, ["nobody shook hands with its VPN server again"])

    def test_empty_boot_id_is_not_a_new_boot(self):
        with self.assertRaisesRegex(util.KiwiError, "not back"):
            careful.restart_and_wait(reboot.host("lime"), lambda: "lime", "ab2b8a61-69a6-44d8-9d82-f7d8d719a0c1",
                                     run=lambda *_: b"\n", wait=0, sleep=lambda _: None)

    def test_incomplete_restart_check_keeps_the_machine_up(self):
        host = reboot.host("lime", ip="192.0.2.1")
        for reply in (b"", b"nonsense asked", b"asked asked"):
            with self.subTest(reply=reply):
                self.assertTrue(careful.kept_from_restart(host, "lime", run=lambda *_: reply))
        for reply in (b"needs", b"fine junk", b"unknown", b""):
            with self.subTest(reply=reply), self.assertRaises(util.KiwiError):
                careful.needs_restart(host, "lime", run=lambda *_: reply)
        run = mock.Mock(return_value=b"unchanged")
        with self.assertRaises(util.KiwiError):
            careful.restart_and_wait(host, lambda: "lime", "", run=run, wait=0, sleep=lambda _: None)
        run.assert_not_called()
        with self.assertRaisesRegex(util.KiwiError, "not back"):
            careful.restart_and_wait(host, lambda: "lime", "ab2b8a61-69a6-44d8-9d82-f7d8d719a0c1", run=run, wait=0, sleep=lambda _: None)

    def test_only_complete_health_records_can_clear_a_master(self):
        host = reboot.host("gate", "master")
        for reply in (b"not bad", b"bad", b"bad\nstarted new\nshook ?\n", b"bad\nbad dns:down\nstarted new\nshook 0",
                      b"bad\nstarted new\nshook ?\nshook 1", b"bad\nstarted new\nstarted\nshook 1"):
            with self.subTest(reply=reply):
                self.assertTrue(careful.master_back(host, "gate", ("", []), wait=0, run=lambda *_: reply))
        self.assertTrue(careful.answers(host, "gate", [], wait=0, run=lambda *_: b"bad\nbad vault:down\n"))

    def test_ram_master_goes_after_waited_machines(self):
        machines = reboot.Machines(reboot.host("gate", "master", "coreos-ram"), reboot.host("other", "master"))
        _, error = machines.go()
        self.assertEqual(error, "")
        self.assertEqual(machines.rebooted, ["other", "gate"])

    def test_missing_report_stops_the_next_reboot(self):
        machines = reboot.Machines(reboot.host("gate", "master"), reboot.host("other", "master"))
        with mock.patch.object(careful, "reported_since", return_value=False):
            _, error = machines.go()
        self.assertIn("has not reported", error)
        self.assertEqual(machines.rebooted, ["gate"])


class ImageChange(images.Base):
    def test_resume_between_attachment_and_power_on(self):
        r = self.w.begin()
        self.w.power_on = False
        self.w.attached = "new.iso"
        self.assertFalse(r.step())
        self.assertTrue(self.w.power_on)
        self.assertEqual(self.w.done()[-1], "on")

    def test_busy_or_wrong_image_keeps_the_way_back(self):
        r = self.w.begin()
        self.assertFalse(r.step())
        for result in ((images.NEW, "busy"), (images.OLD, "ready")):
            with self.subTest(result=result), mock.patch.object(r, "look", return_value=result):
                self.assertFalse(r.step())
                self.assertEqual(r.rec()["phase"], "boot")
                self.assertIn(images.OLD, self.w.store.values())

    def test_transient_fault_gets_another_look(self):
        r = self.w.begin()
        r.step()
        self.w.sleep(60)
        self.w.sick = ["ring:7501"]
        self.assertFalse(r.step())
        self.w.sick = []
        self.assertEqual(r.through(), "done")
        self.settled(self.w, images.NEW)


class FollowUpdate(unittest.TestCase):
    def test_explicit_stop_overrides_success_status(self):
        lines = ["error: lime failed: stopped here. Not touched: pear"]
        result = jobsummary.summarize(["lime", "pear"], lines, "ok")
        self.assertEqual([s["state"] for s in result["steps"]], ["failed", "left"])

    def test_no_retry_with_no_remaining_targets(self):
        steps = [{"name": "lime", "state": "ok"}]
        job = {"action": "update", "state": "failed", "hosts": ["lime"], "summary": {"steps": steps}}
        self.assertIsNone(control.Control.retry(job))

    def test_retry_cannot_replay_self_unlock_consent(self):
        job = {"action": "reboot", "state": "failed", "hosts": ["lime"], "ask": {"at": "self"}}
        self.assertIsNone(control.Control.retry(job))

    def test_interrupted_step_is_not_done(self):
        steps = jobsummary.summarize(["lime", "pear"], [":: lime: sending the role script to core@lime"], "failed")
        self.assertEqual([s["state"] for s in steps["steps"]], ["failed", "left"])

    def test_only_a_completed_update_succeeds(self):
        for state in ("failed", "stopped", "restarted"):
            page = front.Page([(200, {"state": state})])
            with self.subTest(state=state), mock.patch.object(controlsync, "api_for", return_value=(page, None)), \
                    mock.patch.object(controlsync, "push_api"), mock.patch.object(controlsync, "pull_api"):
                if state == "restarted":
                    with self.assertRaisesRegex(util.KiwiError, "restarted"):
                        controlsync.run_api(".", "fleet.yaml", "update", ["lime"])
                else:
                    self.assertFalse(controlsync.run_api(".", "fleet.yaml", "update", ["lime"]))
                self.assertEqual(page.jobs, 1)

    def test_unrelated_job_after_self_update(self):
        page = front.Page([(200, {"state": "ok"})], meta={"first": {"action": "self-update"}},
                          listed=[(200, {"jobs": []}), (200, {"jobs": [
                              {"id": "a", "action": "update"}, {"id": "b", "action": "update", "self_job": "first"}]})])
        self.assertEqual(controlsync.handed_over(".", "first", page, wait=0)[0], "b")


class ControlUpdate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.node = c = control.Control(str(Path(tmp.name, "fleet.yaml")), kiwi_cmd=[sys.executable, "-c", "pass"],
                                        run_dir=str(Path(tmp.name, "ram")))
        c.fleet_info = lambda **kw: {"hosts": [{"name": "lime", "phase": "applied"}]}
        c.locked = lambda: False
        c._pushed = lambda: False
        c.look = mock.Mock()
        c.audit = mock.Mock()
        c._masters = lambda: []
        c.newest_release = lambda: VERSION
        self.rows = {"lime": {"state": "ok"}}

    def waiting(self):
        self.node._write_waiting({"lime": {"since": 10, "tries": 0, "action": "update"}})

    def test_retry_excludes_busy_and_already_retrying_machines(self):
        c = self.node
        self.waiting()
        c.start = mock.Mock(return_value="job")
        for busy in (control.EVERY, {"lime"}):
            c._busy = busy
            self.assertIsNone(c._apply_who_is_back(self.rows))
        c._busy = None
        self.assertEqual(c._apply_who_is_back(self.rows), "job")
        self.assertIsNone(c._apply_who_is_back(self.rows))
        c.start.assert_called_once_with("update", ["lime"], user="control", self_first=False)

    def test_retry_after_lock_or_failed_start(self):
        c = self.node
        self.waiting()
        c.start = mock.Mock(side_effect=[util.KiwiError("busy"), "job"])
        with mock.patch.object(c, "locked", return_value=True):
            self.assertIsNone(c._apply_who_is_back(self.rows))
            c.start.assert_not_called()
        self.assertIsNone(c._apply_who_is_back(self.rows))
        self.assertEqual(c._apply_who_is_back(self.rows), "job")

    def test_no_retry_after_removal_or_cancellation(self):
        c = self.node
        c._write_waiting({"removed": {"action": "update"}})
        Path(c.jobs_dir, "job.log").write_text("warning: lime is unreachable: skipped, nothing changed there\n")
        c._note_applied({"id": "job", "hosts": ["lime"], "action": "update", "user": "control"})
        self.assertEqual(c.waiting(), {})

    def test_update_owns_the_gate(self):
        for action in ("update", "self-update"):
            self.assertIs(self.node._machines_of({"hosts": ["lime"], "action": action}), control.EVERY)

    def test_rollback_cannot_silently_drop_a_second_machine(self):
        with self.assertRaises(util.KiwiError):
            self.node.argv("service", ["lime", "pear"], "go-back", "kn-vault")

    def test_expired_handoff_is_reported_and_removed(self):
        c = self.node
        selfupdate.hand_over(c.dir, "anna", "1.0.0", "1.0.1", 1)
        c.start = mock.Mock()
        self.assertIsNone(c.handed_tick(now=2 + selfupdate.VALID + selfupdate.FALLBACK))
        c.start.assert_not_called()
        self.assertIsNone(selfupdate.read(c.dir))
        self.assertEqual(c.audit.call_args.kwargs["result"], "failed")

    def test_unrelated_update_leaves_handoff_intact(self):
        c = self.node
        selfupdate.hand_over(c.dir, "anna", VERSION, "99.0.0", 10)
        selfupdate.started(c.dir, "another", VERSION)
        jid = c.start("update", ["lime"], user="control", wait=True)
        self.assertEqual(c.job(jid)["state"], "ok")
        self.assertEqual((selfupdate.read(c.dir) or {}).get("job"), "another")

    def test_targeted_update_never_becomes_a_network_update(self):
        c = self.node
        major, minor, patch = selfupdate.version(VERSION)
        c.newest_release = lambda: "%d.%d.%d" % (major, minor, patch + 1)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "lime"}):
            for args in ({"hosts": ["lime"]}, {"self_first": False}):
                jid = c.start("update", user="control", wait=True, **args)
                self.assertEqual(c.job(jid)["action"], "update")
                self.assertIsNone(selfupdate.read(c.dir))

    def test_stalled_push_refuses_update(self):
        c = self.node
        c.reload_if_pushed = mock.Mock(return_value="busy")
        c._pushed = lambda: True
        c._waits = lambda: ""
        jid = c.start("update", ["lime"], user="control", wait=True)
        job = c.job(jid)
        self.assertEqual(job["state"], "failed")
        self.assertIn(c.SYNC_RUNS, job["error"])

    def test_release_opt_in_inside_open_window(self):
        c = self.node
        c.release_state = lambda: {"newer": True, "newest": "2.99.0"}
        c.newest_major = lambda: ""
        c.start = mock.Mock(return_value="job")
        fleet = mock.Mock(hosts={}, defaults={"updates": {"release": False}})
        with mock.patch("kiwiserver.config.Fleet.load", return_value=fleet), \
                mock.patch("kiwiserver.pieces.window_open", return_value=True):
            self.assertIsNone(c.release_tick(now=1))
            c.start.assert_not_called()
            fleet.defaults["updates"]["release"] = True
            self.assertEqual(c.release_tick(now=2), "job")

    def test_same_machine_waits_even_without_a_save(self):
        gate = control.Gate()
        with gate.machines(["lime"]), mock.patch.object(gate._c, "wait", side_effect=TimeoutError):
            with gate.machines(["pear"]):
                pass
            with self.assertRaises(TimeoutError), gate.machines(["pear", "lime"]):
                self.fail("overlapping jobs ran together")

    def test_pending_save_waits_for_update_and_push(self):
        c = self.node
        c._unsaved = "full disk"
        c._save = mock.Mock()
        with c.lock.anyway():
            c.save_again()
            c._save.assert_not_called()
            self.assertTrue(c.lock.locked())
        with mock.patch.object(c, "_pushed", return_value=True):
            c.save_again()
            c._save.assert_not_called()
        with mock.patch.object(c, "_push_lock", side_effect=util.LockBusy("busy")):
            c.save_again()
            c._save.assert_not_called()
        c.save_again()
        c._save.assert_called_once()

    def test_recheck_for_push_after_the_job_waited(self):
        c = self.node
        c._waits = lambda: c.LOGIN_FIRST
        jid = c.start("update", ["lime"], user="control", wait=True)
        self.assertEqual(c.job(jid)["state"], "failed")
        self.assertIn(c.LOGIN_FIRST, c.job(jid)["error"])

    def test_cancelled_reboot_never_announces_downtime(self):
        c = self.node
        job = c.job_id()
        c._stopped[job] = "admin"
        with mock.patch.object(c, "_goes_down") as down:
            c.start("reboot", ["lime"], user="control", wait=True, job=job)
        self.assertEqual(c.job(job)["state"], "stopped")
        down.assert_not_called()

    def test_update_holds_exclusive_lock_while_running(self):
        c = self.node
        seen = []
        popen = subprocess.Popen

        def run(*args, **kwargs):
            seen.append(c.lock.locked())
            return popen(*args, **kwargs)

        with mock.patch.object(subprocess, "Popen", run):
            jid = c.start("update", ["lime"], user="control", wait=True)
        self.assertEqual(c.job(jid)["state"], "ok")
        self.assertEqual(seen, [True])
        self.assertFalse(c.lock.locked())

    def test_update_cannot_start_on_unopened_data(self):
        c = self.node
        c._pushed = lambda: True
        c._waits = lambda: ""
        for locked, message in ((False, "could not take it yet"), (True, "new password")):
            def reload(wait, **kw):
                c.locked = lambda: wait and locked

            c.locked = lambda: False
            c.reload_if_pushed = reload
            with self.subTest(locked=locked):
                jid = c.start("update", ["lime"], user="control", wait=True)
                self.assertEqual(c.job(jid)["state"], "failed")
                self.assertIn(message, c.job(jid)["error"])

    def test_no_release_while_locked(self):
        c = self.node
        c.release_state = lambda: {"newer": True, "newest": "2.99.0"}
        c.newest_major = lambda: ""
        c.locked = lambda: True
        c.start = mock.Mock(return_value="job")
        fleet = mock.Mock(hosts={}, defaults={"updates": {"release": True}})
        with mock.patch("kiwiserver.config.Fleet.load", return_value=fleet), \
                mock.patch("kiwiserver.pieces.window_open", return_value=True):
            self.assertIsNone(c.release_tick(now=1))
            c.start.assert_not_called()


class OwnGuard(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "control").mkdir()
        (root / "note").write_text(f"kn-control old repo:v1 1 1 {root}\n")
        (root / "kn-control.container").write_text("Image=repo:v2\n")
        self.public = root / "kn-control-public.container"
        self.public.write_text("Image=independent\n")

    def guard(self, restart=0):
        # The replacement answers after one second. A healthy page must have time to come up.
        env = dict(PATH="/usr/bin:/bin", KIWI_GUARD_LIMIT="2", KIWI_GUARD_STEP="1",
                   KIWI_OWN_NOTE=str(self.root / "note"), KIWI_QUADLET_DIR=str(self.root),
                   RESTART=str(restart))
        stubs = """
date() { cat now; }
echo 10 > now
sleep() { echo $(( $(cat now) + $1 )) > now; }
logger() { echo "$*"; }
systemctl() { echo "unit $*"; if [ "$1" = restart ]; then return "$RESTART"; fi; }
podman() {
    case $1 in
        inspect) case $3 in *StartedAt*) echo 10 ;; *) echo new ;; esac ;;
        exec) [ -e recovering ] && [ "$(cat now)" -gt 10 ] ;;
        tag) echo "tag $*" ;;
    esac
}
"""
        return subprocess.check_output(["bash", "-c", stubs + cli.OWN_GUARD, "_", "now"],
                                       cwd=self.root, env=env, text=True, timeout=5)

    def test_recovering_page_gets_its_grace_period(self):
        (self.root / "recovering").touch()
        out = self.guard()
        self.assertNotIn("unit restart", out)
        self.assertFalse((self.root / "note").exists())

    def test_independent_public_image_is_not_rewritten(self):
        self.assertIn("unit restart kn-control.service", self.guard())
        self.assertEqual(self.public.read_text(), "Image=independent\n")
        self.assertEqual((self.root / "kn-control.container").read_text(), "Image=repo:v1\n")

    def test_failed_restart_does_not_claim_recovery(self):
        out = self.guard(restart=1)
        self.assertIn("unit restart kn-control.service", out)
        self.assertNotIn("runs again", out)
        self.assertFalse((self.root / "control/own-update.said").exists())
