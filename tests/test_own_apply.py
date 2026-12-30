"""An Update network or an apply that restarts the control page ends as what it was (backlog 731): the unit on the control node's own
machine goes on, leaves in the control node's folder how it ended (ownapply.py), and the job ends with that."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import UNIT_HERE, WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import cli, control as controlmod, ownapply, timeline, util  # noqa: E402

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

    def test_a_role_that_failed_says_where_and_an_older_failure_is_not_taken(self):
        write(self.failed, "failed: x\nstep: old one\n")
        os.utime(self.failed, (1, 1))
        self.assertNotIn("step", self.unit("false")[1])
        rc, note = self.unit("printf 'failed: x\\nstep: starting the stack\\n' > %s; false" % self.failed)
        self.assertEqual((rc, note["step"]), (1, "starting the stack"))
        lines, rc = ownapply.said("fig", True, note)
        self.assertEqual((rc, lines), (1, ['error: fig: The role stopped at "starting the stack". Its log on the page of fig says more.',
                                           "error: failed: fig"]))

    def test_an_update_leaves_the_answer_for_each_image(self):
        rc, note = self.unit("true", images="echo pulling; echo images: photo=new vault=network; (exit 75)")
        self.assertEqual((rc, note["exit"], note["images"]), (75, 75, ["images: photo=new vault=network"]))
        self.assertIn("pulling\nimages: photo=new vault=network\n", self.out)                   # (the job's log has it as before)
        self.assertEqual(self.unit("true", images="(exit 3)")[1]["exit"], 3)
        self.assertEqual(ownapply.said("fig", True, ownapply.read(self.folder))[0][0],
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
        self.note("role 0\nexit 0\nimages: photo=new\n")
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
        self.assertEqual(self.job(), got)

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
        self.cut(end="role 0\nexit 0\n")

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
        for end, book in (("role 0\nexit 75\nimages: photo=network\n", ["fig"]), ("role 0\nexit 0\nimages: photo=held\n", [])):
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

    def test_a_machine_it_had_not_reached_keeps_its_retry(self):
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.cut(":: olive: sending the role script to x\n:: fig: sending the role script to x\n", "apply", end="role 0\nexit 0\n")
        self.c._own_applied()
        got = self.job()
        self.assertEqual((got["state"], self.states()), ("restarted", {"olive": "running", "fig": "ok"}))
        self.assertEqual(self.c.retry(got)["hosts"], ["olive"])
        self.c._say_cut()
        self.assertEqual([(e["result"], e["left"]) for e in self.c.audit_tail(5) if e.get("job") == JOB], [("restarted", ["olive"])])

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
        got = self.cut()                                    # killed later: nobody touches its word any more
        self.assertEqual(got["state"], "running")
        os.utime(os.path.join(self.c.dir, "own-apply"), (1, 1))
        self.c._own_applied()
        self.assertEqual((self.job()["state"], "goes_on" in self.job()), ("restarted", False))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c._say_cut()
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
