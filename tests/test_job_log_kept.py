"""A job's log outlives a restart of the control service (kiwi2, 22 Dec 2026: every update of the network ends with one,
and its log read "kept in memory only and is gone"). The log itself is written in the container's own memory, whole.
What is kept of it also lies in the machine's own memory, bound into the container (KIWI_STORE_RAM, where the open
store is): never on a disk, 2 MiB at most at any moment, with how each machine went, gone with its job's entry."""
import json
import os
import shutil
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import control as controlmod, jobsummary, util  # noqa: E402
from test_kiwiserver import WebBase, _have_web, eventually, have, serve_app  # noqa: E402

# an update of two machines, as `apply --update --careful` says it
UPDATE = ("print(':: one after the other, each asked before the next: b, a')\n"
          "print(':: b: sending the role script to core@b')\n"
          "print('warning: b: its clock is 2 s off')\n"
          "print(':: b: its 2 services answer')\nprint(':: b: update complete')\n"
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

    def over(self, jid):
        """Waits until the job is through and its thread has written its entry and its log: not while they are taken away."""
        eventually(lambda: self.c.job(jid)["state"] != "running")
        for t in threading.enumerate():
            if "(_run)" in t.name:
                t.join(20)

    def control(self):
        fake = [sys.executable, "-c", "import sys; print('ran', *sys.argv[1:])"]
        c = controlmod.Control(self.f.path, kiwi_cmd=fake, run_dir=os.path.join(self.tmp, "ram"))
        c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "phase": "applied"} for n in "bcda"]}
        c.look = lambda: None
        c.MIRROR_TICK = 0.05
        return c

    def kept(self, jid):
        """What is kept of the job's log in the machine's memory now; "" when nothing."""
        try:
            with open(os.path.join(self.c.logs_dir, jid + ".log"), errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def restarted(self):
        """The control service started again: what its container had in memory is gone, the machine's own is there."""
        shutil.rmtree(self.c.run)
        return self.control()

    def page(self, c, path):
        from kiwiserver import web
        _server, port = serve_app(self, web.make_app(c), log_level="error")
        self.url, self.cookie = "http://127.0.0.1:%d" % port, ""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        return self.ask(path)

    def test_the_log_is_there_after_the_service_restarted(self):
        self.c.kiwi = [sys.executable, "-c", UPDATE + "print(':: a: applying itself and updating its container images')\nprint(':: a: update complete')"]
        jid = self.c.start("update", ["b", "a"], wait=True)
        self.assertEqual(self.c.job(jid)["state"], "ok")
        whole = self.c.log(jid)[0]
        self.assertIn("b: its 2 services answer", whole)
        self.assertTrue(self.c.logs_dir.startswith(self.ram + os.sep))              # what is kept: in the machine's memory
        self.assertEqual(os.listdir(self.c.logs_dir), [jid + ".log"])
        self.assertEqual(self.kept(jid), whole)                                     # all of it: it is short
        self.assertEqual(os.stat(os.path.join(self.c.logs_dir, jid + ".log")).st_mode & 0o777, 0o600)
        for d in (self.c.logs_dir, os.path.dirname(self.c.logs_dir)):
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        self.assertTrue(os.path.isfile(os.path.join(self.c.jobs_dir, jid + ".log")))        # the log itself: the container's own
        self.assertEqual([f for f in os.listdir(os.path.join(self.c.dir, "jobs")) if f.endswith(".log")], [])   # never on the disk
        self.assertEqual(self.c._kept_logs, {})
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

    def test_the_unfinished_update_still_offers_retry_after_a_restart(self):
        self.c.kiwi = [sys.executable, "-c", UPDATE + "print(':: a: image waits: photo — needs more disk space')\n"
                       "print(':: a: update waits: The machine tries again in six hours.')\nraise SystemExit(75)"]
        jid = self.c.start("update", ["b", "a"], wait=True)
        c = self.restarted()
        code, page = self.page(c, "/jobs/" + jid)
        self.assertEqual(code, 200)
        for word in ("Update unfinished", "photo — needs more disk space", "six hours", ">Retry<"):
            self.assertIn(word, page)
        self.assertEqual(c.retry(c.job(jid))["hosts"], ["a"])
        got = json.loads(self.ask("/api/jobs/%s/log" % jid)[1])
        self.assertEqual((got["state"], got["rc"]), ("stopped", 75))

    def test_the_job_list_is_there_after_the_service_restarted(self):
        """22 Dec 2026: after a restart Activity and GET /api/jobs were empty, with every ended job on the disk."""
        first, second = (self.c.start("apply", [h], wait=True) for h in "ab")
        self.assertEqual([j["id"] for j in self.c.jobs()], sorted((first, second), reverse=True))      # (each once)
        c = self.restarted()
        self.assertEqual([(j["id"], j["state"]) for j in c.jobs()], [(j, "ok") for j in sorted((first, second), reverse=True)])
        self.assertEqual(len(c.jobs(1)), 1)
        third = c.start("apply", ["c"], wait=True)
        self.assertEqual({j["id"] for j in c.jobs()}, {first, second, third})
        # one whose file the full RAM disk refused: as it ended, not as its file says
        with mock.patch.dict(c._unwritten, {third: dict(c.job(third), state="failed")}):
            self.assertEqual({j["id"]: j["state"] for j in c.jobs()}[third], "failed")
        self.c = c
        self.page(c, "/audit")
        listed = json.loads(self.ask("/api/jobs")[1])["jobs"]
        self.assertEqual({j["id"] for j in listed}, {first, second, third})

    def test_a_restart_finds_jobs_behind_twenty_newer_ones(self):
        job = {"action": "apply", "hosts": ["b"], "user": "anna", "ended": None}
        for state in ("waiting", "running"):
            self.c._keep(dict(job, id=state, state=state))
        self.c._keep(dict(job, id="unsaid", state="restarted", ended=1, unsaid=True))
        for n in range(20):
            self.c._keep(dict(job, id="z%02d" % n, state="ok", ended=2))
        c = self.restarted()
        for jid in ("waiting", "running", "unsaid"):
            with self.subTest(jid=jid):
                self.assertEqual(c.job(jid)["state"], "restarted")
                self.assertTrue(c.job(jid)["ended"])
        self.assertCountEqual([j["id"] for j in c._cut], ["waiting", "running", "unsaid"])
        self.assertEqual(c.job("unsaid")["ended"], 1)

    def test_a_restart_in_the_middle_keeps_what_was_said_until_then(self):
        go, middle = os.path.join(self.tmp, "go"), os.path.join(self.tmp, "middle")
        self.c.kiwi = [sys.executable, "-c", "import os, time\n" + UPDATE + "while not os.path.exists(%r): time.sleep(0.05)\n" % go]
        jid = self.c.start("update", ["b", "a"])
        eventually(lambda: "role script to core@a" in self.kept(jid))               # (kept within a moment of its being said)
        # as the restart finds it: the job's entry on the disk and its log, in the middle of machine a
        for d in (self.c.logs_dir, os.path.join(self.c.dir, "jobs")):
            shutil.copytree(d, os.path.join(middle, os.path.basename(d)))
        open(go, "w").close()
        self.over(jid)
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

    def test_a_restart_of_several_keeps_each_machines_story(self):
        """Backlog 277: of one machine its log said who unlocked it also when the log was gone; of several nothing."""
        self.c._keep({"id": "20261222-100000-abc", "action": "reboot", "hosts": ["a", "b", "c"], "user": "x", "state": "failed", "started": 0, "ended": 400,
                      "rc": 1, "went": {"a": 0, "b": 200}, "came": {"a": 100}, "unlocks": {"a": {"at": 60, "by": "anna"}}})
        with mock.patch.object(util, "zone", return_value=util.zone_named("UTC")):
            text = self.c.log("20261222-100000-abc")[0]
        self.assertEqual(text.splitlines()[1:], ["a: restarted 00:00:00, unlocked 00:01:00 by anna, back 00:01:40.", "b: restarted 00:03:20."])

    # an update of b, c, d, a with a machine that prints a lot: b and c go through, then d fails (a review, 22 Dec 2026)
    LONG = ("import os, sys, time\n"
            "print(':: one after the other, each asked before the next: b, c, d, a')\n"
            "for i in range(300): print('line %03d of what a machine printed at the start' % i)\n"
            "print(':: b: sending the role script to core@b')\nprint(':: b: applied')\nprint(':: b: its 2 services answer')\nprint(':: b: update complete')\n"
            "print(':: c: sending the role script to core@c')\nprint(':: c: applied')\nprint(':: c: its 1 service answers')\nprint(':: c: update complete')\n"
            "for i in range(900): print('line %03d of what a machine printed' % i)\n"
            "print(':: d: sending the role script to core@d', flush=True)\n")

    def test_what_is_kept_of_a_long_log_reads_as_the_whole_log_did(self):
        self.c.LOG_KEPT = 4000
        self.c.kiwi = [sys.executable, "-c", self.LONG + "print('error: d failed: stopped here. Not touched: a', file=sys.stderr)\n"
                       "raise SystemExit(1)"]
        jid = self.c.start("update", wait=True)
        whole = self.c.log(jid)[0]
        self.assertIn("line 450 of what a machine printed\n", whole)                # the log itself: nothing cut
        want = [("b", "ok"), ("c", "ok"), ("d", "failed"), ("a", "left")]
        self.assertEqual([(s["name"], s["state"]) for s in self.c.job(jid)["summary"]["steps"]], want)
        self.assertEqual(self.c.retry(self.c.job(jid)), {"hosts": ["d", "a"], "skip": ["a"], "ask": ""})
        c = self.restarted()                                                        # what is kept: all that is left now
        text = c.log(jid)[0]
        self.assertLessEqual(len(text), 4000)
        self.assertTrue(text.startswith(":: one after the other, each asked before the next: b, c, d, a\nline 000 of"))
        self.assertTrue(text.endswith("line 899 of what a machine printed\n:: d: sending the role script to core@d\n"
                                      "error: d failed: stopped here. Not touched: a\n"))
        self.assertRegex(text, r"\n\[\.\.\. \d+ kB of this log were cut here: its start, its end and how each machine went are kept \.\.\.\]\n")
        self.assertNotIn("line 450 ", text)
        self.assertIn(":: b: applied\n:: b: its 2 services answer\n:: b: update complete\n:: c: sending the role script to core@c\n:: c: applied\n", text)
        self.assertEqual(text.count("\n"), len(text.splitlines()))                  # whole lines
        self.assertEqual([(s["name"], s["state"]) for s in c.summary(c.job(jid))["steps"]], want)      # read from what is kept
        self.assertEqual(c.job(jid)["summary"], self.c.job(jid)["summary"])
        self.assertEqual(c.log(jid, len(whole.encode())), ("", len(whole.encode())))     # (a reader from before the restart)

    def test_a_restart_in_the_middle_of_a_long_update_does_not_change_how_it_went(self):
        """With its log cut, machines that had gone through read "not reached", and Retry would have run them again."""
        go = os.path.join(self.tmp, "go")
        self.c.LOG_KEPT = 4000
        self.c.kiwi = [sys.executable, "-c", self.LONG + "while not os.path.exists(%r): time.sleep(0.05)\n" % go]
        jid = self.c.start("update")
        eventually(lambda: "role script to core@d" in self.kept(jid))
        self.assertLessEqual(len(self.kept(jid)), 4000)
        middle = os.path.join(self.tmp, "middle")
        for d in (self.c.logs_dir, os.path.join(self.c.dir, "jobs")):
            shutil.copytree(d, os.path.join(middle, os.path.basename(d)))
        open(go, "w").close()
        self.over(jid)
        for d in (self.c.logs_dir, os.path.join(self.c.dir, "jobs")):
            shutil.rmtree(d)
            shutil.copytree(os.path.join(middle, os.path.basename(d)), d)
        c = self.restarted()
        job = c.job(jid)
        self.assertEqual(job["state"], "restarted")
        self.assertEqual([(s["name"], s["state"]) for s in job["summary"]["steps"]],
                         [("b", "ok"), ("c", "ok"), ("d", "running"), ("a", "waiting")])
        self.assertEqual(c.retry(job)["hosts"], ["d", "a"])                         # not b and c once more

    def test_a_log_that_runs_away_never_takes_more_of_the_machines_memory(self):
        """A job in a loop: its log grows in the container's own memory (which has a limit), and what is kept of it
        beside the open store is LOG_KEPT at every look, also for a job that may be quiet for hours (a backup)."""
        go = os.path.join(self.tmp, "go")
        self.c.LOG_KEPT, self.c.MIRROR_READ = 4000, 3000
        self.c.kiwi = [sys.executable, "-c", "import os, time\nprint('the first line', flush=True)\ntime.sleep(0.3)\n"
                       "for i in range(4000): print('line %%04d of a loop' %% i)\n"
                       "print('the loop ended', flush=True)\n"
                       "while not os.path.exists(%r): time.sleep(0.05)\nprint('the last line')" % go]
        jid = self.c.start("save", ["b"])
        sizes = []

        def looked():
            sizes.append(len(self.kept(jid)))
            return self.kept(jid).endswith("the loop ended\n")
        eventually(looked)
        self.assertLessEqual(max(sizes), 4000)
        self.assertTrue(self.kept(jid).startswith("the first line\n"))
        self.assertIn("kB of this log were cut here", self.kept(jid))
        self.assertGreater(os.path.getsize(os.path.join(self.c.jobs_dir, jid + ".log")), 80000)     # the log itself: whole
        self.assertEqual(self.c.job(jid)["state"], "running")
        open(go, "w").close()
        eventually(lambda: self.c.job(jid)["state"] != "running")
        self.assertEqual(self.c.job(jid)["state"], "ok")
        self.assertTrue(self.kept(jid).endswith("the loop ended\nthe last line\n"))
        self.assertLessEqual(len(self.kept(jid)), 4000)
        self.assertIn("line 2000 of a loop\n", self.c.log(jid)[0])                  # (read whole while this process has it)

    def test_a_log_goes_with_its_jobs_entry(self):
        old = self.c.start("apply", ["b"], wait=True)
        c = self.restarted()                                                        # (its entry: the one on the disk)
        for name in ("20000101-000001-aaaaaa.log", "20000101-000002-aaaaaa.log", "20000101-000003-aaaaaa.log.new"):
            with open(os.path.join(c.logs_dir, name), "w") as fh:                   # the jobs' entries went, their logs are left
                fh.write("x\n")
        new = c.start("apply", ["b"], wait=True)
        self.assertEqual(set(os.listdir(c.logs_dir)), {old + ".log", new + ".log"})
        c.KEEP_JOBS = 0                                                             # beyond the newest in memory: both go
        os.remove(os.path.join(c.dir, "jobs", old + ".json"))
        last = c.start("apply", ["b"], wait=True)
        self.assertEqual(os.listdir(c.logs_dir), [last + ".log"])
        self.assertEqual([f for f in os.listdir(c.jobs_dir) if f.endswith(".log")], [last + ".log"])

    def test_without_the_machines_memory_it_is_where_it_was(self):
        with mock.patch.dict(os.environ):
            del os.environ["KIWI_STORE_RAM"]
            c = self.control()
        self.assertEqual(c.logs_dir, c.jobs_dir)
        c.LOG_KEPT = 4000
        c.kiwi = [sys.executable, "-c", "for i in range(900): print('line %03d of what a machine printed' % i)"]
        jid = c.start("apply", ["b"], wait=True)
        self.assertEqual([f for f in os.listdir(c.jobs_dir) if f.endswith(".log")], [jid + ".log"])
        self.assertEqual(c.log(jid)[0].count("\n"), 900)                            # one file, as it was written
        self.assertEqual(os.listdir(self.ram), [d for d in os.listdir(self.ram) if d.startswith("kiwi-server-")])   # (the store's)


class TestKept(unittest.TestCase):
    """jobsummary.Kept: a log of any length in `most` bytes, and how the job went is not lost."""
    NOISE = b"".join(b"noise %04d from a machine\n" % i for i in range(400))
    SAID = (b":: b: sending the role script to core@b\n:: b: applied\n:: b: its 2 services answer\n"
            b"warning: c is unreachable: skipped, nothing changed there (timed out)\n"
            b'{"moved": "vault", "from": "b"}\n')

    def test_a_short_log_is_kept_as_it_is(self):
        k = jobsummary.Kept(4000)
        for piece in (b"one\ntw", b"o\n", b"", b"three"):                          # in pieces, a line in two
            k.add(piece)
        self.assertEqual(k.text(), b"one\ntwo\nthree")

    def test_a_long_one_keeps_its_start_its_end_and_how_the_job_went(self):
        k = jobsummary.Kept(4000)
        whole = b"the first line\n" + self.NOISE + self.SAID + self.NOISE + b"error: d failed: stopped here. Not touched: a\n"
        for i in range(0, len(whole), 777):
            k.add(whole[i:i + 777])
            self.assertLessEqual(len(k.text()), 4000)                               # at every moment
        text = k.text()
        self.assertTrue(text.startswith(b"the first line\nnoise 0000 from a machine\n"))
        self.assertTrue(text.endswith(b"noise 0399 from a machine\nerror: d failed: stopped here. Not touched: a\n"))
        self.assertIn(self.SAID + b"[... ", text)                                   # in their order, then what is gone
        self.assertIn(b" kB of this log were cut here: its start, its end and how each machine went are kept ...]\n", text)
        self.assertEqual(text.count(b"[... "), 1)
        for _ in range(20):                                                         # and it stays so, however long it goes on
            k.add(self.NOISE)
        self.assertIn(self.SAID + b"error: d failed: stopped here. Not touched: a\n[... ", k.text())    # (the stop is kept too)
        self.assertLessEqual(len(k.text()), 4000)

    def test_nothing_gone_nothing_said(self):
        k = jobsummary.Kept(4000)
        whole = self.NOISE[:900] + self.SAID * 9                                    # past its end only lines that are kept
        k.add(whole)
        self.assertEqual(k.text(), whole)

    def test_a_line_without_an_end_and_a_log_that_was_not_read(self):
        k = jobsummary.Kept(4000)
        k.add(b"start\n" + b"#" * 100000)                                           # a progress bar
        self.assertLessEqual(len(k.text()), 4000)
        k.skip(5 << 20)
        k.add(b"the end\n")
        self.assertTrue(k.text().startswith(b"start\n") and k.text().endswith(b"the end\n"))
        self.assertRegex(k.text(), rb"\[\.\.\. 5\d\d\d kB of this log were cut here")

    def test_the_lines_how_a_job_went_hangs_on(self):
        for line in (":: one after the other, each asked before the next: b, a", ":: b: sending the role script to core@b",
                     ":: b: applied", ":: a: applying itself, detached (this page may drop for a moment)",
                     ":: b: its 2 services answer, no container reports unhealthy", ":: b: its OS update waits for a reboot: rebooting it",
                     "warning: b is unreachable: skipped, nothing changed there (x)", ":: b is asleep: skipped, nothing changed there",
                     "error: b is applied, and of its services these do not answer: control.b.home. Stopped here. Not touched: a",
                     '{"erase": "dora", "erased": []}'):
            self.assertTrue(jobsummary.counts(line), line)
        for line in ("noise", "b: Pulling image", ":: b: newer container images into use", "warning: b: its clock is 2 s off", ""):
            self.assertFalse(jobsummary.counts(line), line)


if __name__ == "__main__":
    unittest.main()
