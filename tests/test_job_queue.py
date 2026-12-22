"""Jobs on the control node wait in a queue (docs/design/jobs.md, backlog 15): in the order asked, a person's before the
control node's own, past jobs on other machines and never past one they would hold up; Stop takes a waiting job out."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import control as controlmod, util  # noqa: E402
from test_kiwiserver import WebBase, _have_web, eventually, have  # noqa: E402

HOSTS = ["a", "b", "c"]
# a stand-in for kiwi-server: says that it began, waits until the test lets it go, says that it ended
SCRIPT = ("import os, sys, time\n"
          "tag = '-'.join([sys.argv[1]] + [x for x in sys.argv[3:] if x in %r])\n"
          "if tag.split('-')[0] not in ('apply', 'plan', 'check', 'unlock') and not tag.startswith('status-'): sys.exit(0)\n"
          "open(%r, 'a').write('start %%s\\n' %% tag)\n"
          "while not (os.path.exists(os.path.join(%r, tag)) or os.path.exists(os.path.join(%r, 'all'))): time.sleep(0.02)\n"
          "open(%r, 'a').write('end %%s\\n' %% tag)\n")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestJobQueue(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.book, self.go = os.path.join(self.tmp, "book"), os.path.join(self.tmp, "go")
        os.makedirs(self.go)
        open(self.book, "w").close()
        self.c.kiwi = [sys.executable, "-c", SCRIPT % (HOSTS, self.book, self.go, self.go, self.book)]
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "phase": "applied"} for n in HOSTS]}
        self.c.look = lambda: None
        self.c.QUEUE_TICK = 0.2

    def tearDown(self):
        self.let("all")                             # whatever a failed test left running ends
        super().tearDown()

    def said(self, word="start"):
        return [ln.split(" ", 1)[1] for ln in util.read_text(self.book).splitlines() if ln.startswith(word + " ")]

    def let(self, *tags):
        for t in tags:
            open(os.path.join(self.go, t), "w").close()

    def began(self, *tags):
        self.assertEqual(eventually(self.said, lambda got: len(got) >= len(tags)), list(tags))

    def state(self, jid):
        return self.c.job(jid)["state"]

    def waits(self, jid, n):
        """The job waits, and says so: `n` jobs before it."""
        j = eventually(lambda: self.c.job(jid), lambda j: j.get("position") == n)
        self.assertEqual((j["state"], j.get("position"), j.get("waits")), ("waiting", n, "%d job%s before it" % (n, "" if n == 1 else "s")))

    def ended(self, jid, state="ok"):
        self.assertEqual(eventually(lambda: self.state(jid), lambda s: s not in ("waiting", "running")), state)

    def test_a_persons_job_goes_before_the_control_nodes_own(self):
        first = self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        timer = self.c.start("status", ["a"], user="control")          # the control node's own: a look it takes by itself
        self.waits(timer, 1)
        click = self.c.start("plan", ["a"], user="pixel")               # a person, asked after it
        self.waits(click, 1)
        self.waits(timer, 2)
        self.assertEqual([(q["id"], q["priority"], q["position"]) for q in self.c.queue()],
                         [(click, "person", 1), (timer, "control", 2)])
        self.let("apply-a")
        self.began("apply-a", "plan-a")                                 # the person's first
        self.waits(timer, 1)
        self.ended(first)
        self.let("plan-a")
        self.began("apply-a", "plan-a", "status-a")
        self.let("status-a")
        self.ended(timer)
        self.assertEqual(self.c.queue(), [])
        self.assertNotIn("position", self.c.job(timer))                 # (what it waited for is not kept of a job that ran)

    def test_in_the_order_asked_past_other_machines_and_never_past_one_it_would_hold_up(self):
        self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        second = self.c.start("status", ["a"], user="admin")
        third = self.c.start("plan", ["a"], user="admin")
        self.waits(third, 2)
        self.c.start("apply", ["b"], user="admin")                      # another machine: at once, past both
        self.began("apply-a", "apply-b")
        alone = self.c.start("check", user="admin")                     # every machine: after all that runs or waits
        self.waits(alone, 4)
        last = self.c.start("status", ["c"], user="admin")              # c is free, but the check before it needs it too
        self.waits(last, 1)
        self.assertEqual([q["id"] for q in self.c.queue()], [second, third, alone, last])
        self.let("apply-b")
        eventually(lambda: self.said("end"), lambda got: "apply-b" in got)
        self.waits(alone, 3)
        self.assertEqual(self.state(last), "waiting")                   # (b's job ended: still not past the check)
        self.let("apply-a")
        self.began("apply-a", "apply-b", "status-a")                    # the order asked: status before plan
        self.assertEqual(self.state(third), "waiting")
        self.let("status-a")
        self.began("apply-a", "apply-b", "status-a", "plan-a")
        self.let("plan-a")
        self.began("apply-a", "apply-b", "status-a", "plan-a", "check")
        self.assertEqual(self.state(last), "waiting")
        self.let("check")
        self.began("apply-a", "apply-b", "status-a", "plan-a", "check", "status-c")
        self.let("status-c")
        self.ended(last)

    def test_stop_takes_a_waiting_job_out_at_once(self):
        first = self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        out = self.c.start("plan", ["a"], user="admin")
        behind = self.c.start("status", ["a"], user="admin")
        self.waits(behind, 2)
        self.assertTrue(self.c.stop(out, user="pixel"))
        self.ended(out, "stopped")                                      # while the first still runs
        self.assertEqual(self.state(first), "running")
        self.assertIn("stopped by pixel before it began", self.c.log(out)[0])
        self.waits(behind, 1)
        self.assertEqual([q["id"] for q in self.c.queue()], [behind])
        self.let("apply-a")
        self.began("apply-a", "status-a")                               # the one stopped never began
        self.let("status-a")
        self.ended(behind)
        line = [e for e in self.c.audit_tail(10) if e["what"] == "stopped a job"][-1]
        self.assertEqual((line["user"], line["job"]), ("pixel", out))

    def test_a_machine_that_does_not_come_back_holds_only_its_own_jobs(self):
        """A job that hangs on its machine: the jobs for other machines run, the ones for it wait, and Stop frees them."""
        hung = self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        waiting = self.c.start("status", ["a"], user="admin")
        other = self.c.start("apply", ["b"], user="admin")
        self.began("apply-a", "apply-b")
        self.let("apply-b")
        self.ended(other)
        self.waits(waiting, 1)
        self.assertTrue(self.c.stop(hung, user="admin"))
        self.ended(hung, "stopped")
        self.began("apply-a", "apply-b", "status-a")
        self.let("status-a")
        self.ended(waiting)

    def test_an_unlock_waits_for_nothing(self):
        self.c.start("check", user="admin")                             # has the control node alone
        self.began("check")
        self.c.start("unlock", ["a"], user="pixel")
        self.began("check", "unlock-a")                                 # beside it, never queued
        self.assertEqual(self.c.queue(), [])
        self.let("all")

    def test_a_restart_of_the_control_node_leaves_nothing_that_holds_the_next_job_up(self):
        self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        waiting = self.c.start("status", ["a"], user="admin")
        self.waits(waiting, 1)
        again = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram"))    # (started anew)
        again.fleet_info, again.look = self.c.fleet_info, lambda: None
        self.assertEqual(again.queue(), [])
        new = again.start("plan", ["a"], user="admin")
        self.began("apply-a", "plan-a")                                 # the new process's queue starts empty
        self.let("all")
        eventually(lambda: again.job(new)["state"], lambda s: s == "ok")

    def test_the_page_and_the_api_say_what_a_job_waits_for(self):
        self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        jid = self.c.start("status", ["a"], user="admin")
        self.waits(jid, 1)
        got = json.loads(self.ask("/api/jobs")[1])
        self.assertEqual([(q["id"], q["action"], q["hosts"], q["user"], q["priority"], q["position"], q["waits"]) for q in got["queue"]],
                         [(jid, "status", ["a"], "admin", "person", 1, "1 job before it")])
        self.assertIsInstance(got["queue"][0]["asked"], float)
        one = json.loads(self.ask("/api/jobs/" + jid)[1])
        self.assertEqual((one["state"], one["priority"], one["position"], one["waits"]), ("waiting", "person", 1, "1 job before it"))
        self.assertEqual(json.loads(self.ask("/api/jobs/%s/log?offset=0" % jid)[1])["waits"], "1 job before it")
        body = self.ask("/jobs/" + jid)[1]
        self.assertIn("Waiting: 1 job before it.", body)
        self.assertIn('action="/jobs/%s/stop"' % jid, body)             # Stop takes it out of the queue
        self.assertIn("It has not begun: nothing changes.", body)
        csrf = body.split('name="csrf" value="', 1)[1].split('"', 1)[0]
        self.assertEqual(self.ask("/jobs/%s/stop" % jid, {"csrf": csrf})[0], 303)
        self.ended(jid, "stopped")
        self.assertEqual(json.loads(self.ask("/api/jobs")[1])["queue"], [])
        self.assertIsNone(json.loads(self.ask("/api/jobs/%s/log?offset=0" % jid)[1])["waits"])
        self.assertEqual(self.said(), ["apply-a"])


if __name__ == "__main__":
    unittest.main()
