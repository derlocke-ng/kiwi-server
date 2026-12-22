"""A job's log outlives a restart of the control service (kiwi2, 22 Dec 2026: every update of the network ends with one,
and its log read "kept in memory only and is gone"). It lies in the machine's own memory, bound into the container
(KIWI_STORE_RAM, where the open store is): never on a disk, cut to a size, gone with its job's entry."""
import json
import os
import shutil
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import control as controlmod, web  # noqa: E402
from test_kiwiserver import WebBase, _have_web, eventually, have, serve_app  # noqa: E402

# an update of two machines, as `apply --update --careful` says it
UPDATE = ("print(':: one after the other, each asked before the next: b, a')\n"
          "print(':: b: sending the role script to core@b')\n"
          "print('warning: b: its clock is 2 s off')\n"
          "print(':: b: its 2 services answer')\n"
          "print(':: a: sending the role script to core@a', flush=True)\n")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestJobLogKept(WebBase):
    def setUp(self):
        super().setUp()
        # as in its container: the machine's memory bound in, and its own that goes with it (run_dir)
        self.ram = os.path.join(self.tmp, "machine-ram")
        os.makedirs(self.ram)
        env = mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "a", "KIWI_STORE_RAM": self.ram})
        env.start()
        self.addCleanup(env.stop)
        self.c = self.control()
        self.assertTrue(self.c.login(self.PW))

    def control(self):
        fake = [sys.executable, "-c", "import sys; print('ran', *sys.argv[1:])"]
        c = controlmod.Control(self.f.path, kiwi_cmd=fake, run_dir=os.path.join(self.tmp, "ram"))
        c.fleet_info = lambda *a, **k: {"hosts": [{"name": "a", "phase": "applied"}, {"name": "b", "phase": "applied"}]}
        c.look = lambda: None
        return c

    def restarted(self):
        """The control service started again: what its container had in memory is gone, the machine's own is there."""
        shutil.rmtree(self.c.run)
        return self.control()

    def page(self, c, path):
        _server, port = serve_app(self, web.make_app(c), log_level="error")
        self.url, self.cookie = "http://127.0.0.1:%d" % port, ""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        return self.ask(path)

    def test_the_log_is_there_after_the_service_restarted(self):
        self.c.kiwi = [sys.executable, "-c", UPDATE + "print(':: a: applying itself, detached (this page may drop for a moment)')"]
        jid = self.c.start("update", wait=True)
        self.assertEqual(self.c.job(jid)["state"], "ok")
        whole = self.c.log(jid)[0]
        self.assertIn("b: its 2 services answer", whole)
        self.assertTrue(self.c.logs_dir.startswith(self.ram + os.sep))              # in the machine's memory
        self.assertEqual(os.listdir(self.c.logs_dir), [jid + ".log"])
        self.assertEqual(os.stat(self.c._log_path(jid)).st_mode & 0o777, 0o600)
        for d in (self.c.logs_dir, os.path.dirname(self.c.logs_dir)):
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        for d in (self.c.jobs_dir, os.path.join(self.c.dir, "jobs")):               # nowhere else, and never on the disk
            self.assertEqual([f for f in os.listdir(d) if f.endswith(".log")], [])
        c = self.restarted()
        self.assertEqual(c.job(jid)["state"], "ok")
        self.assertEqual(c.log(jid), (whole, len(whole.encode())))
        self.assertEqual(c.log(jid, len(whole.encode())), ("", len(whole.encode())))     # (a reader that goes on)
        # the page's reads: whole, its errors and warnings only, what changed only
        self.assertEqual(self.page(c, "/api/jobs/%s/log?text=1" % jid), (200, whole))
        self.assertEqual(self.ask("/api/jobs/%s/log?text=1&show=errors" % jid)[1], "warning: b: its clock is 2 s off\n")
        self.assertNotIn("warning:", self.ask("/api/jobs/%s/log?text=1&show=changes" % jid)[1])
        self.assertIn(":: a: applying itself", self.ask("/api/jobs/%s/log?text=1&show=changes" % jid)[1])
        got = json.loads(self.ask("/api/jobs/%s/log?offset=0" % jid)[1])
        self.assertEqual((got["text"], got["state"]), (whole, "ok"))
        self.assertNotIn("kept in memory only", self.ask("/jobs/" + jid)[1])

    def test_a_restart_in_the_middle_keeps_what_was_said_until_then(self):
        go, middle = os.path.join(self.tmp, "go"), os.path.join(self.tmp, "middle")
        self.c.kiwi = [sys.executable, "-c", "import os, time\n" + UPDATE + "while not os.path.exists(%r): time.sleep(0.05)\n" % go]
        jid = self.c.start("update")
        eventually(lambda: os.path.isfile(self.c._log_path(jid)) and "role script to core@a" in self.c.log(jid)[0])
        # as the restart finds it: the job's entry on the disk and its log, in the middle of machine a
        for d in (self.c.logs_dir, os.path.join(self.c.dir, "jobs")):
            shutil.copytree(d, os.path.join(middle, os.path.basename(d)))
        open(go, "w").close()
        eventually(lambda: self.c.job(jid)["state"] != "running")
        for d in (self.c.logs_dir, os.path.join(self.c.dir, "jobs")):
            shutil.rmtree(d)
            shutil.copytree(os.path.join(middle, os.path.basename(d)), d)
        c = self.restarted()
        job = c.job(jid)
        self.assertEqual(job["state"], "restarted")
        self.assertEqual([(s["name"], s["state"]) for s in job["summary"]["steps"]], [("b", "ok"), ("a", "running")])
        self.assertIn("warning: b: its clock is 2 s off", c.log(jid)[0])
        self.assertIn("a: sending the role script", c.log(jid)[0])
        self.assertEqual(c.retry(job)["hosts"], ["a"])                              # Retry goes on where it was

    def test_the_machine_itself_restarted_and_the_log_is_gone(self):
        jid = self.c.start("apply", ["b"], wait=True)
        shutil.rmtree(self.ram)                                                     # (its memory: the open store too)
        c = self.restarted()
        self.assertEqual(c.job(jid)["state"], "ok")
        self.assertRegex(c.log(jid)[0], r"^The log was kept in memory only and is gone\.\nBegan \d\d:\d\d:\d\d, ended \d\d:\d\d:\d\d: ok\.\n$")

    def test_a_long_log_is_cut_to_a_size_when_its_job_ends(self):
        self.c.LOG_KEPT = 4000
        self.c.kiwi = [sys.executable, "-c", "print(':: b: sending the role script to core@b')\n"
                       "print(':: b: its 2 services answer, no container reports unhealthy')\n"
                       "for i in range(900): print('line %03d of what a machine printed' % i)\n"
                       "print('failed: a')\nraise SystemExit(1)"]
        jid = self.c.start("apply", ["b", "a"], wait=True)
        text = self.c.log(jid)[0]
        self.assertLessEqual(len(text), 4000)
        self.assertTrue(text.startswith(":: b: sending the role script to core@b\n"))
        self.assertTrue(text.endswith("line 899 of what a machine printed\nfailed: a\n"))
        self.assertRegex(text, r"\n\[\.\.\. \d+ kB of this log were cut here: it was kept by its start and its end \.\.\.\]\nline \d+ of")
        self.assertNotIn("line 450 ", text)
        self.assertEqual(text.count("\n"), len(text.splitlines()))                  # whole lines
        # what was read from all of it stays: how each machine went, in the job and on the disk
        steps = [("b", "ok", ""), ("a", "failed", "")]
        self.assertEqual([(s["name"], s["state"], s["step"]) for s in self.c.job(jid)["summary"]["steps"]], steps)
        self.assertEqual(self.restarted().job(jid)["summary"], self.c.job(jid)["summary"])
        ends = sorted((e["hosts"][0], e["result"]) for e in self.c.audit_tail(5) if e.get("job") == jid and e.get("result"))
        self.assertEqual(ends, [("a", "failed"), ("b", "ok")])
        # a reader that was further than the cut log is long gets nothing a second time
        self.assertEqual(self.c.log(jid, 30000), ("", 30000))

    def test_a_log_that_runs_away_is_cut_while_its_job_runs(self):
        """A job in a loop would take the machine's memory, where the open store lies: its log is cut every look, for a job
        that may be quiet for hours too (a backup)."""
        go = os.path.join(self.tmp, "go")
        self.c.LOG_KEPT, self.c.LOG_MOST, self.c.QUIET_TICK = 4000, 20000, 0.1
        self.c.kiwi = [sys.executable, "-c", "import os, time\nprint('the first line')\n"
                       "for i in range(2000): print('line %%04d of a loop' %% i)\n"
                       "print('the loop ended', flush=True)\n"
                       "while not os.path.exists(%r): time.sleep(0.05)\nprint('the last line')" % go]
        jid = self.c.start("save", ["b"])
        eventually(lambda: os.path.isfile(self.c._log_path(jid)) and "were cut here" in self.c.log(jid)[0])
        text, at = self.c.log(jid, 40000)                                           # a reader from before the cut: from its start
        self.assertTrue(text.startswith("the first line\n"))
        self.assertTrue(text.endswith("the loop ended\n"))
        self.assertEqual(at, len(text.encode()))
        self.assertEqual(self.c.job(jid)["state"], "running")
        open(go, "w").close()
        eventually(lambda: self.c.job(jid)["state"] != "running")
        self.assertEqual(self.c.job(jid)["state"], "ok")                            # the job itself was left alone
        text = self.c.log(jid)[0]
        self.assertTrue(text.startswith("the first line\n"))
        self.assertTrue(text.endswith("the loop ended\nthe last line\n"))           # ...and wrote on at the log's end
        self.assertLessEqual(len(text), 4000)

    def test_a_log_goes_with_its_jobs_entry(self):
        old = self.c.start("apply", ["b"], wait=True)
        c = self.restarted()                                                        # (its entry: the one on the disk)
        for jid in ("20000101-000001-aaaaaa", "20000101-000002-aaaaaa"):            # the jobs' entries went, their logs are left
            with open(c._log_path(jid), "w") as fh:
                fh.write("x\n")
        new = c.start("apply", ["b"], wait=True)
        self.assertEqual(set(os.listdir(c.logs_dir)), {old + ".log", new + ".log"})
        c.KEEP_JOBS = 0                                                             # beyond the newest in memory: both go
        os.remove(os.path.join(c.dir, "jobs", old + ".json"))
        last = c.start("apply", ["b"], wait=True)
        self.assertEqual(os.listdir(c.logs_dir), [last + ".log"])

    def test_without_the_machines_memory_it_is_where_it_was(self):
        with mock.patch.dict(os.environ):
            del os.environ["KIWI_STORE_RAM"]
            c = self.control()
        self.assertEqual(c.logs_dir, c.jobs_dir)
        jid = c.start("apply", ["b"], wait=True)
        self.assertTrue(os.path.isfile(os.path.join(c.jobs_dir, jid + ".log")))
        self.assertIn("ran apply", c.log(jid)[0])


if __name__ == "__main__":
    unittest.main()
