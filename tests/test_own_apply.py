"""An Update network or an apply that restarts the control page ends as what it was (backlog 731): the unit on the control node's own
machine goes on, leaves in the control node's folder how it ended (ownapply.py), and the job ends with that."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import UNIT_HERE, WebBase, _have_web, eventually, have, write  # noqa: E402
from kiwiserver import VERSION, cli, config, control as controlmod, fleetstate, ownapply, timeline, unlock, util  # noqa: E402

JOB = "20261230-030000-abcdef"
TOOLS = {"systemctl": '[ "$1" != is-active ] || exit 3\n', "systemd-run": UNIT_HERE,
         "podman": 'case "$*" in "ps "*) echo kn-control ;; *Mounts*) echo "$FLEET" ;; esac\n'}


class Unit:
    """The unit's shell, run as systemd runs it, with the control node's folder at `folder`."""
    def tools(self, tmp, folder):
        self.folder = folder
        os.makedirs(os.path.join(tmp, "unit-bin"))
        for name, text in TOOLS.items():
            write(os.path.join(tmp, "unit-bin", name), "#!/bin/bash\n" + text)
            os.chmod(os.path.join(tmp, "unit-bin", name), 0o755)
        self.env = dict(os.environ, PATH=os.path.join(tmp, "unit-bin") + os.pathsep + os.environ["PATH"], FLEET=os.path.dirname(folder))
        self.failed = os.path.join(tmp, "role.failed")
        self.enterContext(mock.patch.object(ownapply, "FAILED", self.failed))

    def unit(self, role, images=None, job=JOB):
        """The unit from its start to its end: (its exit status, what it left)."""
        with mock.patch.object(cli, "OWN_NOTED", "own_note() { :; }"), mock.patch.object(cli, "OWN_LOOK", ":"), \
                mock.patch.object(cli, "UPDATE_OWN_GUARDED", cli.UPDATE_OWN_GUARDED.replace(cli.UPDATE_IMAGES, images or ":").replace(cli.OWN_LOOK, ":")):
            script = cli.self_apply(images is not None, role=role, job=job)
        r = subprocess.run(["bash", "-c", script], env=self.env, capture_output=True, text=True)
        self.out = r.stdout
        return r.returncode, ownapply.read(self.folder)


@unittest.skipUnless(shutil.which("bash"), "bash needed")
class TestTheUnit(Unit, unittest.TestCase):
    """What the unit leaves."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(os.path.join(self.tmp, "fleet", "control"))
        self.tools(self.tmp, os.path.join(self.tmp, "fleet", "control"))

    def test_it_says_for_which_job_it_ended_and_how(self):
        seen = os.path.join(self.tmp, "seen")
        rc, note = self.unit("cp %s/own-apply %s" % (self.folder, seen))
        self.assertEqual((rc, note["job"], note["role"], note["exit"], note["images"]), (0, JOB, 0, 0, []))
        self.assertEqual(note["boot"], util.read_text(ownapply.BOOT).strip())
        self.assertEqual(util.read_text(seen), "job %s\nboot %s\n" % (JOB, note["boot"]))      # (as long as it runs: no end)
        self.assertEqual(os.stat(os.path.join(self.folder, "own-apply")).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(self.folder)), ["own-apply"])                        # (nothing half written beside it)

    def test_the_number_the_role_ended_with_is_not_lost(self):
        """systemd empties ${rc:-$role} of a unit's command that does not double its $."""
        role = "(exit %d); rc=$?; [ $rc = 0 ]"
        self.assertEqual(self.unit(role % cli.NOT_UP)[0], 0)
        rc, note = self.unit(role % 7)
        self.assertEqual((rc, note["role"], note["exit"], "step" in note), (7, 7, 7, False))
        self.assertEqual(self.unit(role % 75)[1]["exit"], 1)

    def test_images_nobody_knows_the_end_of(self):
        """No file for what the update said of each image, or one that could not take it all: a photo app that went back is no "ok"."""
        path = os.path.join(self.tmp, "unit-bin")
        for name, text in (("mktemp", "exit 1\n"), ("tee", "cat; exit 1\n")):
            with self.subTest(name):
                write(os.path.join(path, name), "#!/bin/bash\n" + text)
                os.chmod(os.path.join(path, name), 0o755)
                rc, note = self.unit("true", images="echo images: photo=back")
                os.remove(os.path.join(path, name))
                self.assertIn("images: photo=back", self.out)
                self.assertEqual((rc, note["exit"], note["update"]), (0, 0, "lost"))
                lines, rc = ownapply.said("fig", note)
                self.assertEqual((rc, lines[-1]), (75, ":: fig: update waits: How the update of its container images ended is not known."))
        self.assertEqual(self.unit("true", images="echo images: photo=new")[1]["update"], "")
        self.assertNotIn("update", self.unit("true")[1])            # (an apply alone)

    def test_a_role_that_failed_says_where_and_an_older_failure_is_not_taken(self):
        write(self.failed, "failed: x\nstep: old one\n")
        os.utime(self.failed, (1, 1))
        self.assertNotIn("step", self.unit("false")[1])
        rc, note = self.unit("printf 'failed: x\\nstep: starting the stack\\n' > %s; false" % self.failed)
        self.assertEqual((rc, note["step"]), (1, "starting the stack"))
        lines, rc = ownapply.said("fig", note)
        self.assertEqual((rc, lines), (1, ['error: fig: The role stopped at "starting the stack". Its log on the page of fig says more.',
                                           "error: failed: fig"]))

    def test_an_update_leaves_the_answer_for_each_image(self):
        rc, note = self.unit("true", images="echo pulling; echo images: photo=new vault=network; (exit 75)")
        self.assertEqual((rc, note["exit"], note["images"]), (75, 75, ["images: photo=new vault=network"]))
        self.assertIn("pulling\nimages: photo=new vault=network\n", self.out)                   # (the job's log has it as before)
        self.assertEqual(self.unit("true", images="(exit 3)")[1]["exit"], 3)
        self.assertEqual(ownapply.said("fig", ownapply.read(self.folder))[0][0],
                         "error: fig: Its container images were not updated. Update on its page tries again.")

    def test_without_a_job_or_a_folder_it_runs_as_before(self):
        self.assertEqual(self.unit("true", job=""), (0, {}))
        shutil.rmtree(self.folder)
        self.assertEqual(self.unit("true"), (0, {}))

    def test_whether_it_still_runs(self):
        write(os.path.join(self.folder, "own-apply"), "job %s\nboot %s\n" % (JOB, util.read_text(ownapply.BOOT).strip()))
        note = ownapply.read(self.folder)
        self.assertTrue(ownapply.runs(note))
        self.assertFalse(ownapply.runs(note, time.time() + ownapply.SILENT + 1))        # killed: nobody touches the file any more
        self.assertFalse(ownapply.runs(dict(note, boot="another start")))               # a power cut
        self.assertFalse(ownapply.runs(dict(note, exit=0)))
        self.assertFalse(ownapply.runs({}))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestBesideAnUpdate(WebBase):
    """The timers go on while an update has every machine."""
    KIWI = """import os, sys, time
what = sys.argv[1]
with open(%r, "a") as f: f.write(what + chr(10))
if what == "unlock": open(%r, "w").close()
if what == "apply":
    end = time.time() + 25
    while not os.path.exists(%r):
        if time.time() > end: sys.exit("not back after its reboot")
        time.sleep(0.05)
"""

    def test_a_machine_that_the_update_restarted_is_opened_beside_it(self):
        """kiwi2, 31 Dec 2026: the look that is due every ten minutes waited in the timers for the update, the update waited for
        a master at its LUKS prompt, and these timers open that: 15 minutes, then the update gave up. Here as there: the update
        ends well only once Unlock disk ran."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        name = sorted(config.Fleet.load(self.c.fleet_path).hosts)[0]
        seen, go = os.path.join(self.tmp, "ran"), os.path.join(self.tmp, "opened")
        write(seen, "")
        self.c.kiwi, self.c.newest_release = [sys.executable, "-c", self.KIWI % (seen, go, go)], lambda: VERSION
        self.c.fleet_info = lambda fresh=False: {"hosts": [{"name": name, "phase": "applied"}]}
        util.write_text(os.path.join(self.c.run, "status.json"), json.dumps({"time": 1, "hosts": [{"host": name, "ok": True, "state": "ok"}]}))

        class Stop(threading.Event):
            def wait(self, _s=None):
                return super().wait(0.05)
        stop, ran = Stop(), lambda: util.read_text(seen).split()
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST=""), mock.patch.object(unlock, "opened_unasked", lambda h: h.name == name), \
                mock.patch.object(unlock, "ssh_only", lambda h: h.name == name):
            job = self.c.start("update", user="anna")
            self.assertIs(eventually(lambda: self.c._busy, lambda b: b is controlmod.EVERY), controlmod.EVERY)
            os.makedirs(self.c.reports_dir, exist_ok=True)
            util.write_text(os.path.join(self.c.reports_dir, name + ".last"), json.dumps({"at": int(time.time()), "reason": "reboot", "why": "", "boot": "x"}))
            before = ran().count("status")
            loop = threading.Thread(target=self.c.loop, args=(stop,), daemon=True)
            loop.start()
            try:
                got = eventually(lambda: self.c.job(job), lambda j: j["state"] in ("ok", "failed"))
                self.assertEqual(got["state"], "ok", got.get("error"))
                self.assertEqual(ran().count("unlock"), 1)
                self.assertGreater(eventually(lambda: ran().count("status"), lambda n: n > before), before)      # the look that was due: now
            finally:
                stop.set()
                loop.join(60)
        self.assertFalse(loop.is_alive())


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestTheJob(Unit, WebBase):
    """The control node after the restart its own apply brought."""
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROL_HOST="fig"))
        self.kept = os.path.join(self.c.dir, "jobs", JOB + ".json")
        os.makedirs(os.path.dirname(self.kept), exist_ok=True)

    def cut(self, said=":: one after the other, each asked before the next: olive, fig\n:: olive: update complete\n:: fig: sending the role script to x\n"
                       ":: fig: applying itself and updating its container images\n", action="update", hosts=("olive", "fig"), end=None, job=JOB):
        """The page restarts while its own machine applies itself; `end`: what the unit has left by then."""
        meta = {"id": JOB, "action": action, "hosts": list(hosts), "user": "anna", "state": "running", "started": time.time(), "ended": None,
                "rc": None, "ask": {}, "restarts_control": True}
        write(self.kept, json.dumps(meta))
        write(os.path.join(self.c.jobs_dir, JOB + ".log"), said)
        self.note(end, job)
        store = self.c.store
        self.c = controlmod.Control(self.c.fleet_path, run_dir=self.c.run, kiwi_cmd=self.c.kiwi)
        self.c.store = store
        self.c.fleet_info = lambda fresh=False: None if self.c.locked() else {"hosts": [{"name": h} for h in hosts]}
        return json.loads(util.read_text(self.kept))

    def note(self, end=None, job=JOB, boot=None):
        write(os.path.join(self.c.dir, "own-apply"), "job %s\nboot %s\n%s" % (job, boot or util.read_text(ownapply.BOOT).strip(), end or ""))

    def job(self):
        return json.loads(util.read_text(self.kept))

    def states(self):
        return {s["name"]: s["state"] for s in self.job()["summary"]["steps"]}

    def audited(self):
        return [(e["what"], e["result"]) for e in self.c.audit_tail(20) if e.get("job") == JOB and e.get("result")]

    def test_it_goes_on_and_ends_well_also_while_the_store_is_closed(self):
        self.assertTrue(self.c.locked())
        got = self.cut()
        self.assertEqual((got["state"], got["ended"], got["goes_on"]), ("running", None, True))
        self.c._own_applied()                                       # it still runs
        self.assertEqual(self.job()["state"], "running")
        self.assertFalse(self.c.stop(JOB))                          # nothing of it runs here
        self.assertEqual(self.job()["state"], "running")
        self.note("role 0\nexit 0\nupdate \nimages: photo=new\n")
        self.c._own_applied()
        got = self.job()
        self.assertEqual((got["state"], got["rc"], "goes_on" in got, got["ended"] is not None), ("ok", 0, False, True))
        self.assertEqual(self.states(), {"olive": "ok", "fig": "ok"})
        self.assertIsNone(self.c.retry(got))
        self.assertEqual(self.audited(), [])                        # (its line waits for the open store)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c._say_cut()
        self.c._say_cut()
        self.assertEqual(self.audited(), [("update", "ok")])
        self.assertEqual(timeline.merge(log=self.c.audit_tail(5))[0]["state"], "ok")
        self.assertIn(":: fig: update complete", self.c.log(JOB)[0])
        # a second word of the same unit, or of another job, changes nothing
        self.note("role 1\nexit 1\n")
        self.c._own_applied()
        self.assertEqual(self.job(), {k: v for k, v in got.items() if k != "unsaid"})

    def test_users_that_an_account_takes_over_are_done_after_it(self):
        """The command that does it at the end of an apply was cut with the page (cli.joins_now)."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        fleetstate.change(self.c.fleet_dir, lambda s: s.setdefault("people", {}).update(join={
            "paperless@fig": {n: {"id": "id of " + n, "name": n} for n in ("carla", "ben")}, "cloud@plum": {"carla": {"id": "id of carla", "name": "carla"}}}))
        for end, want in (("role 1\nexit 1\n", []), ("role 0\nexit 0\n", [(("handover", ["fig"], "anna"), {"module": "paperless", "at": "="})])):
            self.cut(action="apply", end=end)
            self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
            with mock.patch.object(self.c, "start") as start:
                self.c._own_applied()
                self.c._say_cut()
            self.assertEqual([(c.args, c.kwargs) for c in start.call_args_list], want)
        self.assertEqual(self.c._joins_of("paperless", "fig"), ["ben", "carla"])
        self.assertEqual(self.c.argv("handover", ["fig"], "=", "paperless")[-3:], [self.c.fleet_path, "join", "paperless@fig"])

    def test_a_takeover_waits_after_the_restart_with_the_store_closed(self):
        from kiwiserver import people, web
        from test_kiwiserver import serve_app

        def note(name="", pid=""):
            fleetstate.change(self.c.fleet_dir, lambda s: people.join(s.setdefault("people", {}), "paperless@fig", "carla", name, pid))
        self.assertTrue(self.c.locked())
        note("carla", "id of carla")
        self.cut(action="apply", end="role 0\nexit 0\n")
        self.c._own_applied()
        self.assertTrue(self.c.locked())
        self.assertEqual(self.c._joins_of("paperless", "fig"), ["carla"])
        # The cached listing does not yet know about the takeover.
        self.c.fleet_info = lambda fresh=False: {"hosts": [{"name": "fig", "role": "node", "hostname": "fig.home", "modules": ["paperless"]}]}
        _server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        for look in ("shared", "classic"):
            code, page = self.ask("/hosts/fig?look=" + look)
            self.assertEqual(code, 200)
            self.assertEqual(page.count("account takeover"), 1)
        self.assertTrue(json.loads(self.ask("/api/machines")[1])["hosts"][0]["join_waiting"])
        note()
        self.assertNotIn("account takeover", self.ask("/hosts/fig?look=shared")[1])
        self.assertFalse(json.loads(self.ask("/api/machines")[1])["hosts"][0]["join_waiting"])

    def test_a_full_disk_at_its_end_is_tried_again(self):
        self.cut(end="role 0\nexit 0\n")
        with mock.patch.object(util, "write_text", side_effect=OSError(28, "No space left on device")), self.assertRaises(OSError):
            self.c._own_applied()
        self.assertEqual(self.job()["state"], "running")
        self.c._own_applied()
        self.assertEqual(self.job()["state"], "ok")

    def test_a_summary_without_its_own_machine_gets_it(self):
        self.cut(":: one after the other, each asked before the next: olive\n:: olive: update complete\n", hosts=("olive",), end="role 1\nexit 1\n")
        self.c._own_applied()
        self.assertEqual((self.job()["state"], self.states()), ("failed", {"olive": "ok", "fig": "failed"}))

    def test_without_its_own_name_a_job_was_cut(self):
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST=""):
            self.assertEqual(self.cut(end="role 1\nexit 1\n")["state"], "restarted")

    def test_each_end_of_the_role_with_the_store_closed_and_open(self):
        """From the role's exit status to the job's end, for an update and for an apply alone. 76: an app still waits, the role is in.
        75 of the role: the lock was not free; 75 of the images: the machine tries again."""
        self.tools(self.tmp, self.c.dir)
        ends = [(0, ":", "ok"), (cli.NOT_UP, ":", "ok"), (75, ":", "failed"), (7, ":", "failed"), (0, "(exit 75)", "stopped"), (0, "(exit 3)", "failed"),
                (0, None, "ok"), (cli.NOT_UP, None, "ok"), (75, None, "failed"), (7, None, "failed")]
        for opened in (False, True):
            if opened:
                self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
            self.assertEqual(self.c.locked(), not opened)
            for role, images, want in ends:
                with self.subTest(opened=opened, role=role, images=images):
                    self.cut(action="apply" if images is None else "update")
                    self.assertEqual(self.job()["state"], "running")
                    self.unit("(exit %d); rc=$?; [ $rc = 0 ]" % role, images)
                    self.c._own_applied()
                    fig = {"ok": "ok", "failed": "failed", "stopped": "waiting"}[want]
                    self.assertEqual((self.job()["state"], self.states()["fig"]), (want, fig))
                    self.assertEqual([m["state"] for m in self.c._cut], [want])
                    if opened:
                        self.c._say_cut()

    def test_its_loop_ends_it_with_the_store_closed(self):
        self.cut(end="role 0\nexit 0\nupdate \n")

        class Once:
            def __init__(self):
                self.rounds = 0

            def is_set(self):
                return self.rounds > 0

            def wait(self, _s):
                self.rounds += 1
        self.c.loop(Once())
        self.assertTrue(self.c.locked())
        self.assertEqual(self.job()["state"], "ok")

    def test_its_loop_looks_at_the_machines_before_the_networks_update(self):
        """What this node knew is gone with the restart of its own update, and no look goes beside the network's update: Overview
        read "pending" for every machine until that ended (14 minutes, 30 Dec 2026)."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        path, done = os.path.join(self.c.run, "status.json"), []

        class Rounds:
            left = 3

            def is_set(self):
                return self.left == 0

            def wait(self, _s):
                self.left -= 1

        def look(only=None, stay=True):
            if self.answers and not only:
                done.append("look")
                util.write_text(path, json.dumps({"time": self.c.clock(), "hosts": [{"host": "fig", "ok": True, "state": "ok"}]}))
        for answers, limit, want in ((True, 300, ["look", "update", "update"]), (False, 300, []), (False, -1, ["update"] * 3)):
            with self.subTest(answers=answers, limit=limit), mock.patch.object(self.c, "refresh_status", look), \
                    mock.patch.object(self.c, "FIRST_LOOK", limit), mock.patch.object(self.c, "handed_tick", lambda: done.append("update")):
                self.answers, self.c._looks_since, self.c.looking = answers, None, False
                if os.path.exists(path):
                    os.remove(path)
                done.clear()
                self.c.loop(Rounds())
                self.assertEqual(done, want)
        util.write_text(path, json.dumps({"time": 1, "hosts": []}))
        self.c._looks_since, self.c.looking = None, True            # a look that a login started writes machine by machine: not yet
        self.assertFalse(self.c._looked_once())
        self.c.looking = False
        self.assertTrue(self.c._looked_once())

    def test_it_failed(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.cut(end="role 1\nexit 1\nstep starting the stack\n")
        self.c._own_applied()
        got = self.job()
        why = 'The role stopped at "starting the stack". Its log on the page of fig says more.'
        self.assertEqual((got["state"], got["error"], self.states()), ("failed", "fig: " + why, {"olive": "ok", "fig": "failed"}))
        self.assertEqual(self.c.retry(got)["hosts"], ["fig"])
        self.c._say_cut()
        self.assertEqual([(e["hosts"], e["result"]) for e in self.c.audit_tail(5) if e.get("job") == JOB], [(["fig"], "failed"), (["olive"], "ok")])

    def test_an_image_that_waits(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        for end, book in (("role 0\nexit 75\nupdate \nimages: photo=network\n", ["fig"]), ("role 0\nexit 0\nupdate \nimages: photo=held\n", [])):
            with self.subTest(end):
                self.cut(end=end)
                self.c._own_applied()
                got = self.job()
                self.assertEqual((got["state"], got["rc"], got["said"]), ("stopped", 75, "Update unfinished. Choose Retry to try again now."))
                fig = got["summary"]["steps"][1]
                self.assertEqual((fig["state"], fig["said"], len(fig["images"])), ("waiting", "Update unfinished", 1))
                self.c._say_cut()
                self.assertEqual([h for h, e in self.c.waiting().items() if e["action"] == "update"], book)     # (tried again by this node)
                self.c.forget_waiting("fig")

    def test_an_apply_of_settings(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.cut(":: fig: sending the role script to x\n:: fig: applying itself, detached (this page may drop for a moment)\n", "apply", ("fig",),
                 "role 0\nexit 0\n")
        self.c._own_applied()
        self.assertEqual((self.job()["state"], self.states()), ("ok", {"fig": "ok"}))

    def test_the_network_knows_what_it_got_though_the_restart_ended_the_command(self):
        """Its own machine stood as "changes not applied yet" for good."""
        folder = self.c.fleet_dir

        def noted():
            fleetstate.change(folder, lambda s: (s.setdefault("rendered", {}).update(fig="new"), s.setdefault("apply_waiting", {}).pop("fig", None)))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        for end, job, rendered, waits in (("role 0\nexit 0\n", JOB, "new", {}), ("role 7\nexit 7\n", JOB, "old", {"fig": 1}),
                                          ("role 0\nexit 0\n", "another", "old", {"fig": 1})):
            with self.subTest(end=end, job=job):
                fleetstate.change(folder, lambda s: s.update(rendered={"fig": "old"}, apply_waiting={"fig": 1}))
                steps = fleetstate.planned(folder, noted)
                self.assertEqual(fleetstate.read(folder)["rendered"], {"fig": "old"})       # (nothing written yet)
                ownapply.keep(self.c.dir, job, steps)
                self.ended(":: fig: applying itself, detached (this page may drop for a moment)\n", "apply", ("fig",), end)
                state = fleetstate.read(folder)
                self.assertEqual((state["rendered"], state.get("apply_waiting") or {}), ({"fig": rendered}, waits))
                self.assertEqual(os.path.exists(os.path.join(self.c.dir, ownapply.STEPS)), job != JOB)

    def test_the_notes_wait_for_a_write_that_succeeds(self):
        self.assertTrue(self.c.login(self.PW))
        path = os.path.join(self.c.dir, ownapply.STEPS)
        ownapply.keep(self.c.dir, JOB, [["set", ["rendered", "fig"], "new"]])
        self.cut(end="role 0\nexit 0\nupdate \n")
        self.c._own_applied()
        for error in (util.LockBusy(), OSError("The disk is full.")):
            with mock.patch.object(fleetstate, "receive", side_effect=error):
                self.c._say_cut()
            self.assertTrue(os.path.exists(path))
            self.assertTrue(self.job().get("unsaid"))
        with mock.patch.object(ownapply, "util") as files:
            files.read_text.side_effect = [OSError(), util.read_text(path)]
            self.c._say_cut()
        self.assertTrue(os.path.exists(path))
        self.c._say_cut()
        self.assertEqual(fleetstate.read(self.c.fleet_dir)["rendered"]["fig"], "new")
        self.assertFalse(os.path.exists(path))
        self.assertNotIn("unsaid", self.job())
        self.assertEqual(self.audited(), [("update", "ok")])

    def ended(self, *a, **k):
        """(state, error or what it said, {machine: its state}, its lines in the audit log) of a job that a restart did not cut."""
        self.cut(*a, **k)
        self.c._own_applied()
        self.c._say_cut()
        got, said = self.job(), [e for e in reversed(self.c.audit_tail(9)) if e.get("job") == JOB and e.get("result")]
        os.remove(os.path.join(self.c.dir, "audit.jsonl"))
        return got["state"], got.get("error") or got.get("said") or "", self.states(), [(e["hosts"], e["result"]) for e in said]

    def test_a_machine_that_was_left_out_ends_it_as_the_command_would(self):
        """Unreachable, or the only master left: a failure (cli.cmd_apply); asleep or switched off: none; images that wait: unfinished."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        log = ":: one after the other, each asked before the next: olive, fig\n%s\n:: fig: sending the role script to x\n"
        for line, state, words, olive in (
                ("warning: olive is unreachable: skipped, nothing changed there (timed out)", "failed", "were unreachable and skipped: olive", "stopped"),
                ("warning: olive is the only master left: skipped, nothing changed there (gate is off)", "failed",
                 "left alone as the only master: olive", "stopped"),
                (":: olive is asleep: skipped, nothing changed there (it gets its update when it is back)", "ok", "", "stopped"),
                (":: olive is switched off: skipped, nothing changed there (it takes the update when it is back)", "ok",
                 "Skipped, because switched off: olive. The next check that finds it on applies it.", "stopped"),
                (":: olive: update waits: Its disk is full.", "stopped", "Update unfinished. Choose Retry to try again now.", "stopped"),
                (":: olive: update complete", "ok", "", "ok")):
            with self.subTest(line):
                got = self.ended(log % line, end="role 0\nexit 0\nupdate \n")
                self.assertEqual(got[:2], (state, words))
                self.assertEqual(got[3], [(["olive", "fig"], "ok")] if olive == "ok" else [(["fig"], "ok"), (["olive"], olive)])
        got = self.ended(log % ":: olive is unreachable: skipped, nothing changed there", end="role 7\nexit 7\nupdate \n")
        self.assertEqual((got[0], got[1][:21]), ("failed", "fig: The role failed."))        # (a machine that failed comes first)

    def test_an_ordinary_apply_of_several(self):
        """"applied" is a machine's last line there. When this node's own fails, one it had not reached is not said to be done."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        olive, fig = ":: olive: sending the role script to x\n", ":: fig: sending the role script to x\n"
        done = olive + ":: olive: applied\n" + fig
        self.assertEqual(self.ended(done, "apply", end="role 0\nexit 0\n"), ("ok", "", {"olive": "ok", "fig": "ok"}, [(["olive", "fig"], "ok")]))
        self.assertEqual(self.ended(done, "apply", end="role 7\nexit 7\n")[2:],
                         ({"olive": "ok", "fig": "failed"}, [(["olive"], "ok"), (["fig"], "failed")]))
        self.assertEqual(self.ended(olive + fig, "apply", end="role 7\nexit 7\n")[2:],
                         ({"olive": "left", "fig": "failed"}, [(["olive"], "stopped"), (["fig"], "failed")]))

    def test_an_apply_that_brought_a_missed_update(self):
        """Whether images were fetched is the unit's word, not the job's action."""
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        log = ":: fig: applying itself and updating its container images\n"
        self.c._write_waiting({"fig": {"action": "update"}})
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(apply_waiting={"fig": "update"}))
        ownapply.keep(self.c.dir, JOB, [["del", ["apply_waiting", "fig"]]])
        got = self.ended(log, "apply", ("fig",), "role 0\nexit 0\nupdate \nimages: photo=held\n")
        self.assertEqual((got[0], got[2]), ("stopped", {"fig": "waiting"}))
        self.assertEqual(fleetstate.read(self.c.fleet_dir)["apply_waiting"], {"fig": "update"})
        self.assertEqual(self.c.waiting()["fig"]["action"], "update")
        ownapply.keep(self.c.dir, JOB, [["del", ["apply_waiting", "fig"]]])
        got = self.ended(log, "apply", ("fig",), "role 0\nexit 0\nupdate \nimages: photo=new\n")
        self.assertEqual((got[0], got[2]), ("ok", {"fig": "ok"}))
        self.assertNotIn("apply_waiting", fleetstate.read(self.c.fleet_dir))
        self.assertEqual(self.c.waiting(), {})

    def test_what_is_still_to_be_said_survives_another_restart(self):
        """The store closed at its end, and this node restarted once more before anybody opened it."""
        def again():
            store = self.c.store
            self.c = controlmod.Control(self.c.fleet_path, run_dir=self.c.run, kiwi_cmd=self.c.kiwi)
            self.c.store, self.c.fleet_info = store, lambda fresh=False: {"hosts": [{"name": h} for h in ("olive", "fig")]}
        for end, state in (("role 0\nexit 75\nupdate \nimages: photo=network\n", "stopped"), ("", "restarted")):
            with self.subTest(state):
                self.c.lock_store()
                self.cut(end=end)
                if state == "restarted":
                    os.utime(os.path.join(self.c.dir, "own-apply"), (1, 1))
                self.c._own_applied()
                self.assertEqual(self.job()["state"], state)
                again()
                self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
                self.c._say_cut()
                said = self.audited()
                self.assertIn(("update", state), said)
                if state == "stopped":
                    self.assertEqual([h for h, e in self.c.waiting().items() if e["action"] == "update"], ["fig"])       # (the retry book)
                again()
                self.c._say_cut()
                self.assertEqual(self.audited(), said)                  # (once)
                os.remove(os.path.join(self.c.dir, "audit.jsonl"))

    def test_its_end_counts_where_memory_was_too_full_to_take_it(self):
        self.cut(end="role 7\nexit 7\nupdate \n")
        put, live = util.write_text, os.path.join(self.c.jobs_dir, JOB + ".json")
        self.assertEqual(self.c.job(JOB)["state"], "running")
        write(live, json.dumps(self.job()))

        def full(path, *a, **k):
            if path == live:
                raise OSError(28, "No space left on device")
            return put(path, *a, **k)
        with mock.patch.object(util, "write_text", full):
            self.c._own_applied()
        self.c = controlmod.Control(self.c.fleet_path, run_dir=self.c.run, kiwi_cmd=self.c.kiwi)        # (what it kept in memory is gone)
        self.assertEqual(json.loads(util.read_text(live))["state"], "running")
        self.assertEqual((self.c.job(JOB)["state"], self.c.jobs()[0]["state"]), ("failed", "failed"))

    def test_two_hundred_newer_jobs_do_not_push_it_out(self):
        self.cut()
        for n in range(203):
            self.c._keep({"id": "20261231-%06d-abcdef" % n, "action": "backup", "hosts": [], "state": "ok", "ended": 1})
        self.assertEqual(len(os.listdir(os.path.dirname(self.kept))), 201)
        self.note("role 0\nexit 0\nupdate \n")
        self.c._own_applied()
        self.assertEqual(self.job()["state"], "ok")

    def test_a_machine_it_had_not_reached_keeps_its_retry(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        ownapply.keep(self.c.dir, JOB, [["set", ["rendered", "fig"], "new"]])
        self.cut(":: olive: sending the role script to x\n:: fig: sending the role script to x\n", "apply", end="role 0\nexit 0\n")
        self.c._own_applied()
        got = self.job()
        self.assertEqual((got["state"], self.states()), ("restarted", {"olive": "running", "fig": "ok"}))
        self.assertEqual(self.c.retry(got)["hosts"], ["olive"])
        self.c._say_cut()
        self.assertEqual(fleetstate.read(self.c.fleet_dir).get("rendered"), {"fig": "new"})
        self.assertFalse(os.path.exists(os.path.join(self.c.dir, ownapply.STEPS)))
        self.assertEqual([(e["result"], e["left"]) for e in self.c.audit_tail(5) if e.get("job") == JOB], [("restarted", ["olive"])])

    def test_a_completed_update_leaves_the_book_even_when_another_machine_was_cut(self):
        self.assertTrue(self.c.login(self.PW))
        self.c._write_waiting({h: {"action": "update", "tries": 2} for h in ("olive", "fig")})
        self.cut(":: olive: sending the role script to x\n:: fig: applying itself and updating its container images\n",
                 "apply", end="role 0\nexit 0\nupdate \n")
        os.remove(self.c._log_path(JOB))      # The unit's answer survives the loss of the log in RAM.
        self.c._own_applied()
        self.c._say_cut()
        self.assertEqual(self.c.waiting(), {"olive": {"action": "update", "tries": 2}})

    def test_a_unit_that_never_said_its_end(self):
        """A power cut in its middle, an older word for another job, none at all: cut by the restart, as before."""
        was = self.note
        for note in ({"boot": "another-start"}, {"job": "20261230-020000-aaaaaa", "end": "role 0\nexit 0\n"}, None):
            with self.subTest(note):
                self.note = lambda *_a, note=note: note and was(note.get("end"), note.get("job", JOB), note.get("boot"))
                with contextlib.suppress(FileNotFoundError):
                    os.remove(os.path.join(self.c.dir, "own-apply"))
                got = self.cut()
                self.note = was
                self.assertEqual((got["state"], "goes_on" in got, got["summary"]["steps"][1]["state"]), ("restarted", False, "running"))
                self.assertEqual(self.c.retry(got)["hosts"], ["fig"])
        ownapply.keep(self.c.dir, JOB, [["set", ["rendered", "fig"], "new"]])
        got = self.cut(":: olive: update complete\n")        # killed later: nobody touches its word any more
        self.assertEqual(got["state"], "running")
        os.utime(os.path.join(self.c.dir, "own-apply"), (1, 1))
        self.c._own_applied()
        self.assertEqual((self.job()["state"], "goes_on" in self.job()), ("restarted", False))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c._say_cut()
        self.assertFalse(os.path.exists(os.path.join(self.c.dir, ownapply.STEPS)))
        self.assertNotIn("rendered", fleetstate.read(self.c.fleet_dir))
        self.assertEqual(self.audited()[:1], [("update", "restarted")])

    def test_its_page_says_that_it_still_runs(self):
        from kiwiserver import web
        from test_kiwiserver import serve_app
        self.cut()
        _server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        body = self.ask("/jobs/" + JOB)[1]
        self.assertIn(">The control node restarted. Its own apply still runs.</p>", body)
        self.assertNotIn(">Stop</button>", body)
        self.assertNotIn(">Retry</button>", body)
        self.note("role 0\nexit 0\n")
        self.c._own_applied()
        body = self.ask("/jobs/" + JOB)[1]
        self.assertIn(">Done.</p>", body)
        self.assertNotIn(">Retry</button>", body)

    def test_a_jobs_command_knows_its_job(self):
        self.c.kiwi = [sys.executable, "-c", "import os; print('job', os.environ.get('KIWI_JOB_ID'))"]
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        jid = self.c.start("apply", ["fig"], user="anna", wait=True)
        self.assertIn("job " + jid, self.c.log(jid)[0])
        for value, want in ((jid, jid), ("$(reboot)", ""), ("", "")):
            with mock.patch.dict(os.environ, KIWI_JOB_ID=value):
                self.assertEqual(ownapply.job(), want)


if __name__ == "__main__":
    unittest.main()
