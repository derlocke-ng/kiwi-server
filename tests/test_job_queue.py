"""Jobs on the control node wait in a queue (docs/design/jobs.md, backlog 15): in the order asked, a person's before the
control node's own, past jobs on other machines and never past one they would hold up; Stop takes a waiting job out."""
import contextlib
import io
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import careful, cli, control as controlmod, power, remote, selfupdate, timeline, util  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, eventually, have, serve_app  # noqa: E402

HOSTS = ["a", "b", "c"]
# a stand-in for kiwi-server: says that it began, waits until the test lets it go, says that it ended
SCRIPT = ("import os, sys, time\n"
          "tag = '-'.join([sys.argv[1]] + [x for x in sys.argv[3:] if x in %r])\n"
          "if tag.split('-')[0] not in ('apply', 'plan', 'check', 'unlock', 'power', 'next') and not tag.startswith('status-'): sys.exit(0)\n"
          "open(%r, 'a').write('start %%s\\n' %% tag)\n"
          "while not (os.path.exists(os.path.join(%r, tag)) or os.path.exists(os.path.join(%r, 'all'))): time.sleep(0.02)\n"
          "open(%r, 'a').write('end %%s\\n' %% tag)\n"
          # (who its turn waited for, as its command is told; and a job the test makes fail)
          "open(%r, 'a').write('%%s %%s\\n' %% (tag, os.environ.get('KIWI_WAITED_FOR', '-')))\n"
          "sys.exit(1 if os.path.exists(os.path.join(%r, 'fail-' + tag)) else 0)\n")


class QueueBase(WebBase):
    """A control node whose jobs the test lets go one by one."""

    def setUp(self):
        super().setUp()
        self.c.look = lambda: None                  # (before the login: it takes a look, which came into the book late now and then)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.book, self.go = os.path.join(self.tmp, "book"), os.path.join(self.tmp, "go")
        os.makedirs(self.go)
        open(self.book, "w").close()
        self.c.kiwi = [sys.executable, "-c", SCRIPT % (HOSTS, self.book, self.go, self.go, self.book, self.book + ".told", self.go)]
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "hostname": n, "role": "bare", "phase": "applied"} for n in HOSTS]}
        self.c.QUEUE_TICK = 0.2

    def tearDown(self):
        for job in self.c.queue():                  # the test may have failed before the other master reported
            self.c.stop(job["id"])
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


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestJobQueue(QueueBase):

    def test_a_second_install_does_not_wait_to_erase_it_again(self):
        first = self.c.start("setup", ["a"], again=True)
        self.began("next-a")
        with self.assertRaisesRegex(util.KiwiError, first):
            self.c.start("setup", ["a"], again=True)
        # A plain next from the API can also be the first install.
        other = self.c.start("setup", ["b"])
        self.waits(other, 1)
        with self.assertRaisesRegex(util.KiwiError, other):
            self.c.start("setup", ["b"], again=True)
        self.let("next-a")
        self.ended(first)
        self.began("next-a", "next-b")
        self.let("next-b")
        self.ended(other)
        self.ended(self.c.start("setup", ["a"], again=True))
        self.assertEqual(self.said(), ["next-a", "next-b", "next-a"])

    def test_a_boot_systems_keys_are_written_beside_the_apply_of_another_machine(self):
        """One small job for one machine: it goes beside another's apply, and waits for its own machine's. The key that went is said to
        be still in the boot system of the machine that is away once the apply is over, and not lost meanwhile."""
        from kiwiserver import config, unlock
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"
        fleet = config.Fleet.load(self.c.fleet_path)
        for n in ("b", "c"):
            fleet.hosts.setdefault(n, mock.Mock(boot_ssh_disk=False))
        self.enterContext(mock.patch.object(config.Fleet, "load", lambda *a, **k: fleet))
        self.enterContext(mock.patch.object(cli, "boot_systems", lambda f, names=(): [type("H", (), {"name": n}) for n in HOSTS]))
        states = {"c": "down"}
        self.c.status = lambda: {"hosts": [{"host": n, "state": states.get(n, "ok")} for n in HOSTS]}
        unlock.set_controller_key(fleet, "pixel", key)
        util.write_text(fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), json.dumps(dict.fromkeys(HOSTS, [unlock.key_print(key)])))
        unlock.set_controller_key(fleet, "pixel", None)

        def said():
            return [e["what"] for e in self.c.audit_tail(30) if "boot system" in e["what"]]

        def written(name):
            got = unlock._json_at(fleet, unlock.CONTROLLER_KEYS_IN)
            util.write_text(fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), json.dumps(dict(got, **{name: []})))
        apply_b = self.c.start("apply", ["b"], user="admin")
        self.began("apply-b")
        first = self.c.boot_keys_tick()
        self.began("apply-b", "unlock-a")                       # (both run)
        self.assertEqual((self.state(apply_b), self.state(first)), ("running", "running"))
        self.assertIsNone(self.c.boot_keys_tick())              # (one at a time)
        written("a")
        self.let("unlock-a")
        self.ended(first)
        second = self.c.boot_keys_tick()
        self.waits(second, 1)                                   # (its own machine is applied: after that)
        self.assertEqual(said(), [])                            # (an apply holds the network's data: said later)
        written("b")
        self.let("apply-b", "unlock-b")
        self.ended(apply_b)
        self.ended(second)
        # (what the job still writes when it is over holds the network's data for a moment: the next look says it, a minute later)
        self.assertEqual(eventually(lambda: (self.c.boot_keys_tick(), said()), lambda got: got[0] is not None or got[1]),
                         (None, ["the unlock key of pixel is still in c's boot system"]))

    def test_stopping_a_waiter_does_not_hide_the_install(self):
        first = self.c.start("setup", ["a"], again=True)
        self.began("next-a")
        second = self.c.start("setup", ["a"])
        self.waits(second, 1)
        self.c.stop(second)
        self.ended(second, "stopped")
        with self.assertRaisesRegex(util.KiwiError, first):
            self.c.start("setup", ["a"], again=True)
        self.let("next-a")
        self.ended(first)
        self.ended(self.c.start("setup", ["a"], again=True))

    def test_a_failed_audit_leaves_no_waiting_install(self):
        with mock.patch.object(self.c, "audit", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.c.start("setup", ["a"], again=True)
        self.assertEqual([j["state"] for j in self.c.jobs()], ["failed"])
        self.assertEqual(self.c.queue(), [])
        self.let("next-a")
        self.ended(self.c.start("setup", ["a"], again=True))
        self.assertEqual(self.said(), ["next-a"])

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

    def test_an_allowed_address_waits_for_nothing_and_is_in_the_audit_log(self):
        """Allow once (backlog 395): a person waits for it, and it lets something past the masters' gate: who, which address."""
        self.c.start("check", user="admin")
        self.began("check")
        self.c.start("address-allow", ["a"], at="198.51.33.20", user="pixel")
        self.began("check", "unlock-a")
        line = next(e for e in self.c.audit_tail(20) if e["what"] == "address-allow")
        self.assertEqual((line["user"], line["hosts"]), ("pixel", ["a"]))
        self.assertNotIn("198.51.33.20", json.dumps(self.c.audit_tail(20, ssh="beside")))      # a home's address: not for every reader
        line = next(e for e in self.c.audit_tail(20, addresses=True) if e["what"] == "address-allow")
        self.assertEqual(line["allowed_address"], "198.51.33.20")
        self.let("all")

    def test_an_accepted_boot_key_is_in_the_audit_log(self):
        """It says whom Unlock disk sends the disk's key to from now on: who accepted it, for which machine, which key."""
        fp = "SHA256:" + "x" * 43
        self.c.start("boot-key-accept", ["a"], at=fp, user="pixel")
        line = next(e for e in self.c.audit_tail(20) if e["what"] == "boot-key-accept")
        self.assertEqual((line["user"], line["hosts"], line["key"]), ("pixel", ["a"], fp))
        shown = timeline._logged(line)
        self.assertIn("Accepted a new boot key of", json.dumps(shown))
        self.assertIn(fp, json.dumps(shown))
        self.let("all")

    def test_every_job_that_changes_something_is_in_the_audit_log(self):
        """A new action is in CHANGES, or it is named here with why not. boot-key-accept and router were in neither (24 Dec 2026)."""
        looks = {"status", "plan", "check", "watch", "doctor", "mtu", "tell-test"}      # they only look, or send a test message
        said = {"adopt", "adopt-debian",        # "a waiting starter stick adopted", "a running Debian machine adopted"
                "boot-keys",                    # the controller's key that came or went is the line; this carries it out
                "wake"}                         # powers a machine on, and changes nothing on it
        self.assertEqual(set(controlmod.ACTIONS) - controlmod.CHANGES, looks | said)
        for a in controlmod.CHANGES:
            self.assertIn(a, timeline.VERBS, "no words for it in the log")

    def restart(self):
        old = self.c
        self.c = controlmod.Control(self.f.path, kiwi_cmd=old.kiwi, run_dir=old.run + "-new")
        self.c.fleet_info, self.c.look, self.c.QUEUE_TICK = old.fleet_info, lambda: None, 0.1

    def test_a_restored_job_asks_accounts_once_even_if_they_do_not_answer(self):
        self.let("all")
        for answer, state in ((util.KiwiError("Accounts did not answer."), "ok"), ([{"name": ["anna"]}], "failed")):
            with self.subTest(state=state):
                self.c._roles_put({"anna": ["operators"]})
                with mock.patch.object(threading.Thread, "start"):
                    jid = self.c.start("plan", ["a"], user="account:anna")
                with mock.patch.object(controlmod.Control, "has_accounts", return_value=True), \
                        mock.patch.object(controlmod.Control, "accounts_read", side_effect=[answer]) as read:
                    self.restart()
                    self.ended(jid, state)
                    read.assert_called_once_with("list")
        self.assertEqual(self.said(), ["plan-a"])

    def test_a_password_job_cannot_run_after_switching_to_accounts(self):
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.start("plan", ["a"], user="admin")
        self.let("all")
        with mock.patch.object(controlmod.Control, "network_mode", return_value="accounts"):
            self.restart()
            self.ended(jid, "failed")
        self.assertIn("password", self.c.job(jid)["error"])
        self.assertEqual(self.said(), [])

    def test_resume_waits_for_the_first_look_and_obeys_a_takeover(self):
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.start("plan", ["a"])
        row = self.c._queue[0]["saved"]

        def looked(timeout):
            self.c._looked = True
            self.c.charge.over = (1, "b")

        with mock.patch.object(self.c.charge, "asks", return_value=True), mock.patch.object(self.c._turns, "wait", looked):
            with self.assertRaisesRegex(util.KiwiError, "b is the control node"):
                self.c._resume(self.c.job(jid), row)
        self.c.charge.over = None
        with mock.patch.object(self.c.charge, "now", return_value={"role": "spare"}):
            with self.assertRaisesRegex(util.KiwiError, "spare"):
                self.c._resume(self.c.job(jid), row)

    def test_restart_keeps_the_order_until_login_and_takes_each_job_only_once(self):
        # The service disappeared after accepting the jobs, before their threads ran.
        with mock.patch.object(threading.Thread, "start"), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="a"):
            first = self.c.start("apply", ["a"], user="pixel")
            second = self.c.start("status", ["a"])
            out = self.c.start("plan", ["a"])
            timer = self.c.start("check", user="control")
        path = os.path.join(self.c.dir, "queue.json")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        saved = util.read_text(path)
        self.assertNotIn(timer, saved)
        self.c.lock_store()
        self.restart()
        self.assertEqual([q["id"] for q in self.c.queue()], [first, second, out])
        self.assertEqual(self.c.job(first)["user"], "pixel")
        self.assertIn("secret store", self.c.job(first)["waits"])
        self.assertTrue(self.c.stop(out))
        self.assertNotIn(out, util.read_text(path))
        self.ended(out, "stopped")
        self.assertEqual(self.said(), [])
        self.assertTrue(self.c.login(self.PW))
        self.began("apply-a")
        self.assertNotIn(first, util.read_text(path))
        self.waits(second, 1)
        self.let("all")
        self.ended(second)
        self.assertEqual(self.said(), ["apply-a", "status-a"])
        # Even an old copy left beside a job that has already run cannot replay it.
        util.write_text(path, saved, 0o600)
        self.restart()
        self.assertEqual(self.c.queue(), [])
        self.assertEqual([self.state(j) for j in (first, second, out)], ["ok", "ok", "stopped"])
        self.assertEqual(self.said(), ["apply-a", "status-a"])

    def test_a_job_with_input_and_an_old_job_need_a_new_request(self):
        with mock.patch.object(threading.Thread, "start"):
            password = self.c.start("router", ["a"], at="root@192.0.2.1", secret="test-router-password")
            key = self.c.start("desk-build", ["a"], secret="test-join-key")
            export = self.c.export_person("mira")
            with mock.patch.object(self.c, "clock", return_value=time.time() - 3601):
                old = self.c.start("status", ["a"])
        for root, _, files in os.walk(self.c.dir):
            for name in files:
                data = util.read_bytes(os.path.join(root, name))
                for secret in ("test-router-password", "test-join-key", export["password"]):
                    self.assertNotIn(secret.encode(), data)
        saved = util.read_text(os.path.join(self.c.dir, "queue.json"))
        for jid in (password, key, export["job"]):
            self.assertNotIn(jid, saved)
        self.restart()
        self.assertEqual(self.c.queue(), [])
        for jid in (password, key, export["job"], old):
            j = self.c.job(jid)
            self.assertEqual(j["state"], "failed" if jid == old else "restarted")       # (the old one never began: nothing repeats it)
            self.assertIn("Start this job again.", j["error"])
            self.assertIn(j["error"], self.c.log(jid)[0])
        from kiwiserver import web
        _, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        body = self.ask("/jobs/" + password)[1]
        self.assertNotIn("its own update. It is back.", body)
        self.assertIn(self.c.job(password)["error"], body)
        self.assertIn('id="say" class="banner warn"', body)
        self.assertIn("hour", self.c.job(old)["error"])
        self.assertEqual(self.said(), [])

    def test_damaged_jobs_do_not_hide_the_others_at_restart(self):
        self.c._keep(dict(id="active", action="status", hosts=["a"], state="running"))
        with mock.patch.object(threading.Thread, "start"):
            waiting = self.c.start("plan", ["b"])
        folder = os.path.join(self.c.dir, "jobs")
        for jid, bad in (("bad", None), ("list", []), ("number", 0), ("missing", {"state": "running", "action": "apply"}),
                         ("empty", {"state": "running", "id": "empty"}), ("wrong", {"id": "active", "action": "status", "state": "running"}),
                         ("went", {"id": "went", "action": "reboot", "state": "ok", "went": []})):
            util.write_text(os.path.join(folder, jid + ".json"), json.dumps(bad))
        util.write_text(os.path.join(folder, "broken.json"), "{")
        self.let("all")
        self.restart()
        self.ended(waiting)
        self.assertEqual(self.state("active"), "restarted")
        self.assertEqual([j["id"] for j in self.c._cut], ["active"])
        self.assertEqual({j["id"] for j in self.c.jobs()}, {"active", waiting})

    def test_a_damaged_old_job_does_not_break_the_next_save(self):
        folder = os.path.join(self.c.dir, "jobs")
        os.makedirs(folder, exist_ok=True)
        for n in range(201):
            util.write_text(os.path.join(folder, "%03d.json" % n), "null")
        self.c._keep(dict(id="new", action="status", state="ok", ended=time.time()))
        self.assertEqual(self.state("new"), "ok")

    def test_a_full_disk_cannot_turn_a_recorded_end_into_a_restart(self):
        self.let("all")
        for retry in (False, True):
            with self.subTest(retry=retry):
                with mock.patch.object(self.c, "_keep", side_effect=OSError("disk full")):
                    jid = self.c.start("plan", ["a"], wait=True)
                end = self.c.job(jid)["ended"]
                self.assertEqual(self.state(jid), "ok")
                if retry:
                    self.c.save_again()
                else:
                    self.c = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=self.c.run)
                    self.assertEqual(self.c._cut, [])
                self.restart()       # this time the RAM disk is gone
                self.assertEqual((self.state(jid), self.c.job(jid)["ended"]), ("ok", end))

    def test_running_job_is_not_replayed_even_with_the_old_queue(self):
        path = os.path.join(self.c.dir, "queue.json")
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.start("apply", ["a"])
        saved = util.read_text(path)
        self.restart()
        self.began("apply-a")
        running = self.c
        util.write_text(path, saved, 0o600)
        self.restart()
        self.assertEqual(self.state(jid), "restarted")
        self.assertIn("The control node restarted before this job finished.", self.c.log(jid)[0])
        self.assertEqual(self.c.queue(), [])
        self.let("all")
        eventually(lambda: running.job(jid)["state"] == "ok", seconds=5)
        self.assertEqual(self.said(), ["apply-a"])

    def test_setting_the_password_is_not_starting_the_service(self):
        self.c._keep(dict(id="active", action="status", hosts=["a"], state="running"))
        args = cli.build_parser().parse_args(["serve", self.f.path, "--set-password"])
        with mock.patch.object(controlmod.Control, "_restore_queue") as restore, \
                mock.patch.object(controlmod.Control, "set_password") as password, \
                mock.patch("kiwiserver.controlsync.no_second_password"), mock.patch.object(sys, "stdin", io.StringIO(self.PW + "\n")), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_serve(args)
        password.assert_called_once_with(self.PW)
        restore.assert_not_called()
        self.assertEqual(self.state("active"), "running")

    def test_stop_only_takes_effect_when_it_can_be_kept(self):
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.start("plan", ["a"])
        with mock.patch.object(self.c, "_keep", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.c.stop(jid)
        self.assertNotIn(jid, self.c._stopped)
        self.assertTrue(self.c.stop(jid))

    def test_a_kept_stop_stands_even_if_the_queue_cannot_be_written(self):
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.start("plan", ["a"])
        with mock.patch.object(self.c, "_save_queue", side_effect=OSError("disk full")):
            self.assertTrue(self.c.stop(jid))
        self.restart()
        self.assertEqual(self.state(jid), "stopped")
        self.assertEqual(self.c.queue(), [])

    def test_stop_survives_a_restart_before_the_worker_wakes(self):
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.start("plan", ["a"])
        self.assertTrue(self.c.stop(jid, user="pixel"))
        self.restart()
        self.assertEqual(self.state(jid), "stopped")
        self.assertIn("stopped by pixel before it began", self.c.log(jid)[0])
        self.assertEqual(self.c.queue(), [])

    def waiting_update(self):
        with mock.patch.object(threading.Thread, "start"), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="a"), \
                mock.patch.object(controlmod, "VERSION", "2.1.0"), mock.patch.object(self.c, "newest_release", return_value="2.2.0"):
            return self.c.start("update")

    def test_a_refused_self_update_cannot_hand_over_the_password_job(self):
        first = self.waiting_update()
        self.let("all")
        with mock.patch.object(controlmod.Control, "network_mode", return_value="accounts"):
            self.restart()
            self.ended(first, "failed")
        self.assertIsNone(selfupdate.read(self.c.dir))

    def test_stop_cancels_the_network_update_before_the_worker_wakes(self):
        first = self.waiting_update()
        self.assertTrue(self.c.stop(first))
        self.assertIsNone(selfupdate.read(self.c.dir))

    def test_a_worker_that_cannot_remove_the_hand_over_still_records_the_stop(self):
        first = self.waiting_update()
        worker = self.c._queue[0]["thread"]
        with mock.patch.object(selfupdate, "done", side_effect=OSError("disk full")):
            self.assertTrue(self.c.stop(first))
            worker.start()
            worker.join()
        self.restart()
        self.assertEqual(self.state(first), "stopped")
        with mock.patch.object(controlmod, "VERSION", "2.2.0"), mock.patch.object(self.c, "start"):
            self.assertIsNone(self.c.handed_tick())

    def test_restart_finishes_a_stop_even_if_the_hand_over_remained(self):
        first = self.waiting_update()
        self.c._keep(dict(self.c.job(first), stopped_by="pixel"))
        self.restart()
        self.assertEqual(self.state(first), "stopped")
        self.assertIsNone(selfupdate.read(self.c.dir))

    def test_an_expired_self_update_has_no_following_update(self):
        with mock.patch.object(self.c, "clock", return_value=time.time() - 3601):
            first = self.waiting_update()
        self.restart()
        self.assertEqual(self.state(first), "failed")
        self.assertIsNone(selfupdate.read(self.c.dir))
        page = self.ask("/jobs/" + first)[1]
        self.assertNotIn("update starts by itself in up to", page)
        self.assertIn("more than an hour ago", page)

    def test_a_changed_self_update_has_no_following_update(self):
        first = self.waiting_update()
        with mock.patch.object(controlmod.Control, "_command_check", return_value="changed"):
            self.restart()
            self.ended(first, "failed")
        self.assertIsNone(selfupdate.read(self.c.dir))

    def test_a_late_hand_over_cannot_revive_a_stopped_job(self):
        first = self.waiting_update()
        self.c._keep(dict(self.c.job(first), state="stopped", ended=time.time()))
        self.restart()
        with mock.patch.object(controlmod, "VERSION", "2.2.0"), mock.patch.object(self.c, "start") as start:
            self.assertIsNone(self.c.handed_tick())
            start.assert_not_called()
        self.assertIsNone(selfupdate.read(self.c.dir))

    def test_a_network_update_still_in_the_queue_is_not_handed_over_twice(self):
        # A late restart: the fallback was accepted, but had not got its turn.
        with mock.patch.object(threading.Thread, "start"):
            selfupdate.hand_over(self.c.dir, "admin", "2.1.0", "2.2.0", time.time(), self_job="first")
            selfupdate.ended(self.c.dir, time.time() - selfupdate.FALLBACK - 1)
            with mock.patch.object(controlmod, "VERSION", "2.1.0"):
                jid = self.c.handed_tick()
            self.assertEqual(self.state(jid), "waiting")
            with mock.patch.object(controlmod, "VERSION", "2.2.0"):
                self.restart()
                self.assertIsNone(self.c.handed_tick())
            self.assertEqual([q["id"] for q in self.c.queue()], [jid])
            self.assertTrue(self.c.stop(jid))
            self.assertIsNone(selfupdate.read(self.c.dir))

    def test_a_waiting_job_cannot_be_submitted_under_the_same_id_again(self):
        with mock.patch.object(threading.Thread, "start"):
            first = self.c.start("plan", ["a"])
            with self.assertRaises(util.KiwiError):
                self.c.start("check", job=first)
            self.assertEqual([q["action"] for q in self.c.queue()], ["plan"])

    def test_a_cycle_does_not_hold_up_the_rest_of_the_queue(self):
        with mock.patch.object(threading.Thread, "start"):
            one, two, three, good = [self.c.start("plan", ["a"]) for _ in range(4)]
        path = os.path.join(self.c.dir, "queue.json")
        rows = json.loads(util.read_text(path))
        for row, parent in zip(rows, (two, three, one)):
            row["after"] = parent
        util.write_text(path, json.dumps(rows))
        self.let("all")
        self.restart()
        self.assertEqual(eventually(lambda: self.state(good), lambda s: s == "ok", seconds=3), "ok")
        self.assertEqual(self.c.queue(), [])
        self.assertEqual(json.loads(util.read_text(path)), [])
        self.assertEqual(self.said(), ["plan-a"])

    def test_bad_rows_do_not_replace_or_prevent_a_good_request(self):
        with mock.patch.object(threading.Thread, "start"):
            good = self.c.start("plan", ["a"])
        path = os.path.join(self.c.dir, "queue.json")
        row, = json.loads(util.read_text(path))
        broken = [{"user": ""}, {"user": 3}, {"asked": float("nan")}, {"asked": float("inf")}, {"asked": 10 ** 400},
                  {"ask": {"why": "extra"}}, {"ask": {"module": []}}, {"ask": {"only": "false"}}, {"person": []}]
        rows = [dict(row, id="bad%d" % i, **change) for i, change in enumerate(broken)]
        util.write_text(path, json.dumps(rows + [dict(row, hosts=None), row]))
        with mock.patch.object(threading.Thread, "start"):
            self.restart()
        self.assertEqual([q["id"] for q in self.c.queue()], [good])
        self.assertEqual(json.loads(util.read_text(path)), [row])

    def test_a_queue_too_deep_to_read_does_not_prevent_startup(self):
        util.write_text(os.path.join(self.c.dir, "queue.json"), "[" * 10000 + "]" * 10000)
        self.restart()
        self.assertEqual(self.c.queue(), [])

    def test_a_restart_does_not_change_what_was_confirmed(self):
        with mock.patch.object(threading.Thread, "start"):
            setup = self.c.start("setup", ["a"], only=True)
            plan = self.c.start("plan", ["b"])
        path = os.path.join(self.c.dir, "queue.json")
        rows = json.loads(util.read_text(path))
        rows[0]["ask"] = {"again": True}    # no longer the same command
        util.write_text(path, json.dumps([None, *rows, rows[1]]), 0o600)
        self.let("all")
        self.restart()
        self.ended(setup, "failed")
        self.ended(plan)
        self.assertEqual(self.said(), ["plan-b"])

    def test_a_failed_queue_write_never_starts_the_command(self):
        write = util.write_text

        def fail(path, data, *args, **kw):
            if path.endswith("/queue.json") and json.loads(data) == []:
                raise OSError("disk full")
            return write(path, data, *args, **kw)
        self.let("all")
        with mock.patch.object(util, "write_text", fail):
            jid = self.c.start("plan", ["a"], wait=True)
        self.assertEqual(self.state(jid), "failed")
        self.restart()
        self.assertEqual(self.c.queue(), [])
        self.assertEqual(self.said(), [])

    def test_after_a_failure_the_whole_chain_stops_even_on_other_machines(self):
        first = self.c.start("apply", ["a"])
        self.began("apply-a")
        second = self.c.start("plan", ["b"], after=first)
        last = self.c.start("status", ["c"], after=second)
        self.assertIn(first, eventually(lambda: self.c.job(second).get("waits")))
        self.assertEqual(self.state(last), "waiting")
        self.let("fail-apply-a", "all")
        self.ended(first, "failed")
        for jid, before, why in ((second, first, "failed"), (last, second, "was stopped")):
            self.ended(jid, "stopped")
            j = json.loads(self.ask("/api/jobs/" + jid)[1])
            self.assertEqual(j["after"], before)
            self.assertIsNone(j["started"])
            message = "This job was not begun because job %s %s." % (before, why)
            self.assertEqual(j["error"], message)
            self.assertIn(message, self.c.log(jid)[0])
            self.assertIn(message, self.ask("/jobs/" + jid)[1])
        self.assertEqual(self.said(), ["apply-a"])

    def test_after_a_waiter_that_is_stopped_and_after_a_timer(self):
        self.c.start("check")
        self.began("check")
        timer = self.c.start("apply", ["a"], user="control")
        waiting = self.c.start("plan", ["a"], after=timer)
        cancelled = self.c.start("status", ["c"])
        child = self.c.start("plan", ["b"], after=cancelled)
        self.assertTrue(self.c.stop(cancelled))
        self.ended(child, "stopped")
        self.let("check")
        self.began("check", "apply-a")
        self.let("all")
        self.ended(waiting)
        self.assertEqual(self.said(), ["check", "apply-a", "plan-a"])

    def test_after_poweroff_does_not_wait_for_another_boot(self):
        self.let("all")
        first = self.c.start("poweroff", ["a"], wait=True)
        self.assertEqual(self.c._after(first), "")

    def test_after_a_restart_times_out_even_with_a_locked_disk(self):
        from kiwiserver import watchdog
        self.let("all")
        first = self.c.start("reboot", ["a"], wait=True)
        end = self.c.job(first)["ended"]
        with mock.patch.object(self.c, "clock", return_value=end + watchdog.PLANNED_WAIT):
            self.assertIn("report", self.c._after(first))
        with mock.patch.object(self.c, "clock", return_value=end + watchdog.PLANNED_WAIT + 1):
            for locked in (False, True):
                with self.subTest(locked=locked):
                    if locked:
                        self.c._boots["a"] = "new"
                        self.c._reported_at["a"] = self.c._boot_seen["a"] = self.c.clock()
                        self.c._data_locked["a"] = True
                    with self.assertRaisesRegex(controlmod.NotBegun, "%d minutes" % (watchdog.PLANNED_WAIT // 60)):
                        self.c._after(first)

    def test_waiting_for_a_boot_does_not_reserve_the_network(self):
        self.let("all")
        first = self.c.start("reboot", ["a"], wait=True)
        child = self.c.start("check", after=first)
        self.assertIn("report", eventually(lambda: self.c.job(child).get("waits")))
        other = self.c.start("plan", ["b"])
        self.assertEqual(eventually(lambda: self.state(other), lambda s: s == "ok", seconds=3), "ok")
        self.assertEqual(self.state(child), "waiting")
        self.assertTrue(self.c.stop(child))
        self.ended(child, "stopped")

    def test_a_timer_can_take_its_turn_even_if_its_follower_was_queued_first(self):
        enqueue = self.c._enqueue

        def delayed(meta, thread, saved):
            if meta["priority"] == "control":
                self.c.start("plan", ["a"], after=meta["id"])
            return enqueue(meta, thread, saved)

        self.let("all")
        with mock.patch.object(self.c, "_enqueue", delayed):
            self.c.start("status", ["a"], user="control")
        self.assertEqual(eventually(self.said, lambda tags: len(tags) == 2, seconds=3), ["status-a", "plan-a"])

    def test_after_a_reboot_needs_a_new_boot_and_open_disks_even_after_a_restart(self):
        self.c._boots["a"] = "old"
        self.let("power-a")
        first = self.c.start("reboot", ["a"], wait=True)
        with mock.patch.object(threading.Thread, "start"):
            child = self.c.start("plan", ["b"], after=first)
        self.restart()
        self.assertEqual(self.c.job(child)["after"], first)
        self.assertIn("a", eventually(lambda: self.c.job(child).get("waits")))
        self.c.QUEUE_TICK = 60     # a report wakes it
        def report(boot, disk):
            now = self.c.clock()
            self.c._reported_at["a"] = now
            self.c._reported_boot("a", int(now), now, boot, ("datadisks=/mnt/data %s tang|\n" % disk).encode())
            self.c._came_up("a", boot)
        report("old", "ok")
        report("new", "locked")
        job = eventually(lambda: self.c.job(child), lambda j: "unlock" in (j.get("waits") or ""), seconds=3)
        self.assertEqual(job["state"], "waiting")
        self.assertIn("unlock", job["waits"])
        self.assertEqual(self.said(), ["power-a"])
        report("new", "ok")
        self.let("all")
        self.assertEqual(eventually(lambda: self.state(child), lambda s: s == "ok", seconds=3), "ok")
        self.assertEqual(self.said(), ["power-a", "plan-b"])

    def test_after_a_restart_an_interrupted_parent_stops_the_chain_while_locked(self):
        with mock.patch.object(threading.Thread, "start"):
            parent = self.c.start("router", ["a"], at="root@192.0.2.1", secret="test")
            child = self.c.start("plan", ["b"], after=parent)
            last = self.c.start("unlock", ["c"], after=child)
        self.c.lock_store()
        self.restart()
        self.ended(child, "stopped")
        self.ended(last, "stopped")
        self.assertIn("interrupted by a restart", self.c.job(child)["error"])
        self.assertIn(child, self.c.job(last)["error"])
        self.assertEqual(self.said(), [])

    def test_after_an_update_waits_only_for_the_machine_it_restarted(self):
        self.c._boots.update(a="old", b="old")
        with mock.patch.object(self.c, "kiwi", [sys.executable, "-c", "print(':: a: back from its reboot, its disk unlocked')"]):
            first = self.c.start("update", ["a", "b"], wait=True)
        self.assertEqual(self.state(first), "ok")
        second = self.c.start("plan", ["c"], after=first)
        self.assertIn("until a reports", eventually(lambda: self.c.job(second).get("waits"), seconds=3) or "")
        other = self.c.start("status", ["b"])
        self.began("status-b")
        self.let("all")
        self.ended(other)
        self.assertEqual(self.state(second), "waiting")
        # A report has reached the node, but its disk status has not been read yet.
        now = self.c.clock()
        self.c._boots["a"] = "new"
        self.c._reported_at["a"] = now
        self.assertIn("report", self.c._after(first))
        self.c._reported_boot("a", int(now), now, "new", b"datadisks=/mnt/data ok tang|\n")
        self.c._came_up("a", "new")
        self.ended(second)
        self.assertEqual(self.said(), ["status-b", "plan-c"])

    def test_after_from_the_page_and_api_and_an_unknown_job(self):
        import urllib.request
        self.c.controller = lambda token: "pixel" if token == "tok" else None
        def post(after):
            body = json.dumps(dict(action="status", hosts=["b"], after=after)).encode()
            req = urllib.request.Request(self.url + "/api/jobs", body, {"Authorization": "Bearer tok", "Content-Type": "application/json"})
            with urllib.request.urlopen(req) as r:
                return json.load(r)["job"]
        first = self.c.start("check")
        self.began("check")
        for wrong in ("missing", "../job", [first], True, None):
            with self.assertRaises(urllib.error.HTTPError) as err:
                post(wrong)
            self.assertEqual(err.exception.code, 400)
            err.exception.close()
        second = post(first)
        self.assertEqual(json.loads(self.ask("/api/jobs/" + second)[1])["after"], first)
        page = self.ask("/jobs/" + second)[1]
        self.assertIn("After this job", page)
        self.assertIn('name="after" value="%s"' % second, page)
        csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
        status, where = self.ask("/run", dict(csrf=csrf, after=second, action="plan", host="a"))
        self.assertEqual(status, 303)
        third = where.split("/")[-1]
        self.assertEqual(self.c.job(third)["after"], second)
        _, many = self.ask("/run-many", dict(csrf=csrf, after=third, action="plan", host="b"))
        fourth = many.split("/")[-1]
        self.assertEqual(self.c.job(fourth)["after"], third)
        self.let("check")
        self.began("check", "status-b")
        self.assertIn(second, eventually(lambda: self.c.job(third).get("waits")))
        self.let("all")
        self.ended(fourth)
        self.assertEqual(self.said(), ["check", "status-b", "plan-a", "plan-b"])

    def test_activity_has_the_queue_once_in_order_and_each_stop_works(self):
        from kiwiserver import controlsync
        self.c.controller = lambda token: "pixel" if token == "tok" else None
        api = controlsync.Api(self.url)
        api.token = "tok"
        self.c.job_id = mock.Mock(side_effect=["20261230-090000-000001", "20261230-090001-000002", "20261230-090002-000003"])
        running = self.c.start("apply", ["a"])
        self.began("apply-a")
        first = self.c.start("status", ["a"], user="account:anna")
        second = self.c.start("plan", ["a"], user="admin")
        self.waits(second, 2)
        for look in ("shared", "classic"):
            with self.subTest(look=look):
                page = self.ask("/activity?look=" + look)[1]
                queue = page.split("Waiting jobs", 1)[1]
                self.assertLess(queue.index(first), queue.index(second))
                self.assertIn("anna", queue)
                self.assertIn("After 1 job", queue)
                self.assertIn("After 2 jobs", queue)
                for jid in (first, second):
                    self.assertEqual(queue.count('data-go="/jobs/%s"' % jid), 1)
                    self.assertEqual(queue.count('action="/jobs/%s/stop"' % jid), 1)
                csrf = queue.split('name="csrf" value="', 1)[1].split('"', 1)[0]
        status, got = api.call("GET", "/api/activity")
        self.assertEqual(status, 200)
        self.assertEqual([q["id"] for q in got["queue"]], [first, second])
        words = "\n".join(cli.activity_lines(got))
        self.assertLess(words.index(first), words.index(second))
        self.assertIn("After 1 job", words)
        self.assertIn("anna", words)
        self.assertNotIn("waiting  status", words)
        bar = json.loads(self.ask("/api/applying")[1])["bar"]
        self.assertEqual(bar["job"], running)
        self.assertEqual(bar["queue"], got["queue"])
        with mock.patch.object(self.c, "role_of", return_value="viewer"):
            self.assertNotIn('action="/jobs/%s/stop"' % first, self.ask("/activity")[1])
            self.assertFalse(api.call("GET", "/api/activity")[1]["queue"][0]["can_stop"])
            self.assertEqual(api.call("POST", "/api/jobs/%s/stop" % first, {})[0], 403)
        self.assertEqual(api.call("POST", "/api/jobs/%s/stop" % first, {})[1], {"stopped": True})
        self.ended(first, "stopped")
        self.assertEqual(self.ask("/jobs/%s/stop" % second, {"csrf": csrf})[0], 303)
        self.ended(second, "stopped")
        self.assertNotIn("Waiting jobs", self.ask("/activity")[1])
        self.assertNotIn("queue", api.call("GET", "/api/activity")[1])
        self.assertEqual(self.said(), ["apply-a"])

    def test_activity_is_notified_even_if_the_three_newest_job_files_did_not_change(self):
        # A burst of jobs in one second has random suffixes. The last three file names need not change.
        for i in range(3):
            self.c._write(dict(id="20261230-090000-fffff%d" % i, action="status", hosts=["b"], state="ok"))
        before = self.c.changes()
        with mock.patch.object(threading.Thread, "start"):
            self.c.start("status", ["a"], job="20261230-090000-000001")
        self.assertNotEqual(before, self.c.changes())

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


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestMastersRestartInTurn(QueueBase):
    """Two masters in use (a and b): a restart of one waits while the other is down on purpose and coming back. Never
    both away at once (backlog 211, docs/design/jobs.md: the hold "the other master")."""

    def setUp(self):
        super().setUp()
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "phase": "applied"} for n in HOSTS],
                                             "masters": [{"name": "a"}, {"name": "b"}]}
        self.c._boots.update(a="boot-1", b="boot-1", c="boot-1")
        self.now = [time.time() + 1]            # (never back: a page whose clock went back locks)
        self.c.clock = lambda: self.now[0]

    def restarted(self, name):
        """The job that restarts `name` ran: the machine is down on purpose from now."""
        jid = self.c.start("reboot", [name], user="admin")
        eventually(self.said, lambda got: "power-" + name in got)
        self.let("power-" + name)
        self.ended(jid)
        self.assertIn(name, [d["name"] for d in self.c.down()])
        return jid

    def held(self, jid, words):
        j = eventually(lambda: self.c.job(jid), lambda j: j.get("waits"))
        self.assertEqual((j["state"], j["waits"], j["position"]), ("waiting", words, 0))

    def reports(self, c, name, boot):
        c._boots[name] = boot
        c._reported_at[name] = c.clock()
        c._came_up(name, boot)

    def test_the_second_ones_restart_waits_until_the_first_is_back(self):
        self.c.lock_after = lambda: 0           # (the made-up clock runs, and the page does not lock meanwhile: test_page_lock)
        self.restarted("a")
        second = self.c.start("reboot", ["b"], user="pixel")
        self.held(second, "until a is back")
        self.assertEqual(json.loads(self.ask("/api/jobs")[1])["queue"][0]["waits"], "until a is back")
        self.assertIn("Waiting: until a is back.", self.ask("/jobs/" + second)[1])
        other = self.c.start("reboot", ["c"], user="admin")                 # any other machine: not held
        self.began("power-a", "power-c")
        self.let("power-c")
        self.ended(other)
        self.reports(self.c, "a", "boot-1")                                 # its last word before it went: not back yet
        self.held(second, "until a is back")
        self.reports(self.c, "a", "boot-2")                                 # from another boot: back
        self.began("power-a", "power-c", "power-b")
        self.let("power-b")
        self.ended(second)
        # its command is told whom its turn waited for: it asks that master's VPN server and Pi-hole first (cmd_power)
        self.assertEqual(util.read_text(self.book + ".told").split("\n")[:-1], ["power-a -", "power-c -", "power-b a"])

    def test_a_restart_that_failed_at_once_holds_nobody(self):
        """b's restart failed (its command could not log in): b never went down, and a's restart, which waited for it,
        goes. It failed in the same second with "not back after 10 minutes" (a review, 22 Dec 2026)."""
        first = self.c.start("reboot", ["b"], user="admin")
        self.began("power-b")
        second = self.c.start("reboot", ["a"], user="pixel")
        self.held(second, "until b is back")
        self.let("fail-power-b", "power-b")
        self.ended(first, "failed")
        self.assertNotIn("b", [d["name"] for d in self.c.down()])
        self.began("power-b", "power-a")                                    # a's restart starts: nothing to wait for
        self.assertEqual(self.c.job(second)["state"], "running")
        self.let("power-a")
        self.ended(second)
        self.assertEqual(util.read_text(self.book + ".told").split("\n")[:-1], ["power-b -", "power-a -"])

    def test_a_restart_that_was_stopped_holds_nobody(self):
        first = self.c.start("reboot", ["b"], user="admin")
        self.began("power-b")
        second = self.c.start("reboot", ["a"], user="pixel")
        self.held(second, "until b is back")
        self.assertTrue(self.c.stop(first, user="admin"))
        self.ended(first, "stopped")
        self.began("power-b", "power-a")
        self.let("power-a")
        self.ended(second)

    def test_both_asked_at_once_go_one_after_the_other(self):
        jobs = {"a": self.c.start("reboot", ["a"], user="admin"), "b": self.c.start("reboot", ["b"], user="admin")}
        first = eventually(self.said, lambda got: len(got) >= 1)[0].split("-")[1]
        other = "b" if first == "a" else "a"
        self.held(jobs[other], "until %s is back" % first)
        self.let("power-" + first)
        self.ended(jobs[first])
        self.held(jobs[other], "until %s is back" % first)                  # its job ended, the machine is not back
        self.assertEqual(self.said(), ["power-" + first])
        self.reports(self.c, first, "boot-2")
        self.began("power-" + first, "power-" + other)

    def test_a_master_that_does_not_come_back_keeps_the_other_one_up(self):
        from kiwiserver import watchdog
        self.restarted("a")
        second = self.c.start("reboot", ["b"], user="pixel")
        self.held(second, "until a is back")
        self.now[0] += watchdog.PLANNED_WAIT + 1                            # longer than a planned restart may take
        self.ended(second, "failed")
        self.assertIn("b is not restarted: a is not back from its restart after 10 minutes, and b carries the network alone. "
                      "Try again when a is back.", self.c.log(second)[0])
        self.assertEqual(self.said(), ["power-a"])                          # nothing was done on b
        self.assertNotIn("b", [d["name"] for d in self.c.down()])
        self.reports(self.c, "a", "boot-2")
        again = self.c.start("reboot", ["b"], user="pixel")
        self.began("power-a", "power-b")
        self.let("power-b")
        self.ended(again)

    def test_a_master_switched_off_on_purpose_is_not_waited_for(self):
        off = self.c.start("poweroff", ["a"], user="admin")
        self.began("power-a")
        self.let("power-a")
        self.ended(off)
        self.c.start("reboot", ["b"], user="admin")
        self.began("power-a", "power-b")

    def test_a_restart_does_not_say_done_before_it_is_kept(self):
        saving, go = threading.Event(), threading.Event()
        keep = self.c._keep

        def slow(meta):
            saving.set()
            go.wait()
            return keep(meta)

        self.c._keep = slow
        first = self.c.start("reboot", ["a"])
        self.let("power-a")
        try:
            self.assertTrue(saving.wait(60))
            self.assertEqual(self.state(first), "running")
        finally:
            go.set()
        self.ended(first)

    def test_after_a_restart_of_the_control_node_it_still_waits(self):
        """The control node restarted in the middle: what a kept job took down is down on purpose still."""
        self.c.clock = __import__("time").time                              # (a kept job's end is read against the day's time)
        first = self.restarted("a")
        again = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram"))
        again.fleet_info, again.look, again.QUEUE_TICK = self.c.fleet_info, lambda: None, 0.2
        self.assertEqual([(d["name"], d["why"], d["by"]) for d in again.down()], [("a", "reboot", "admin")])
        second = again.start("reboot", ["b"], user="pixel")
        j = eventually(lambda: again.job(second), lambda j: j.get("waits"))
        self.assertEqual((j["state"], j["waits"]), ("waiting", "until a is back"))
        again.clock = lambda: __import__("time").time() + 61               # (its boot before is not known: a minute counts)
        self.reports(again, "a", "boot-2")
        self.began("power-a", "power-b")
        self.assertTrue(again.job(first).get("back"))                       # ...and its job says when it was back
        self.let("power-b")
        eventually(lambda: again.job(second)["state"], lambda s: s == "ok")

    def test_one_master_waits_for_nobody(self):
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "phase": "applied"} for n in HOSTS], "masters": [{"name": "a"}]}
        self.restarted("b")
        self.c.start("reboot", ["a"], user="admin")
        self.began("power-b", "power-a")


class TestAMastersRestartFromAComputer(Base):
    """`kiwi-server power` (Kiwi Server's Restart and Power off, `machine restart`): with a control node a master's
    restart is that node's job, where it waits for the other master; and the master it waited for is asked first."""

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master()},
            "gate-b": {"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16")},
            "sh3": {"role": "bare"}}})
        self.sent, self.done, self.back = [], [], []
        self.ssh = mock.Mock(return_value=b"")

    def power(self, *args, forward=True, **env):
        out, err = io.StringIO(), io.StringIO()

        def to_control(fleet, action, hosts, part, at=""):
            self.assertEqual(at, "no-unlock" if "--no-unlock" in args else "")
            if forward:
                self.sent.append((action, list(hosts)))
            return forward
        with mock.patch.object(cli, "forward_to_control", to_control), mock.patch.object(remote, "run", self.ssh), \
                mock.patch.object(power, "run", lambda host, action, ssh=None, **k: self.done.append((host.name, action))), \
                mock.patch.object(cli, "mark_off", lambda *a, **k: None), mock.patch.object(remote, "reach", lambda h, *a: "core@" + h.name), \
                mock.patch.object(careful, "master_back", lambda h, tgt, before, **k: list(self.back)), \
                mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(["power", self.f.path] + list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    def test_with_a_control_node_a_masters_restart_is_its_job(self):
        self.assertEqual(self.power("gate", "restart", "--yes")[0], 0)
        self.assertEqual(self.power("gate-b", "off", "--yes")[0], 0)
        self.assertEqual((self.sent, self.done), ([("reboot", ["gate"]), ("poweroff", ["gate-b"])], []))
        self.assertEqual(self.power("gate", "restart")[0], 1)                       # (asked first, as before: nothing sent)
        self.assertEqual(len(self.sent), 2)
        self.power("sh3", "restart", "--yes")                                       # any other machine: from here, as before
        self.assertEqual((len(self.sent), self.done), (2, [("sh3", "restart")]))
        self.power("gate", "restart", "--yes", "--ssh", "core@192.0.2.7")           # a way given by hand: from here
        self.assertEqual(self.done[-1], ("gate", "restart"))
        self.assertTrue(any("claim 90 job-" in call.args[1] for call in self.ssh.call_args_list))
        self.power("gate", "restart", "--yes", forward=False)                       # no control node, or this is it: from here
        self.assertEqual((len(self.sent), self.done[-1]), (2, ("gate", "restart")))

    def test_one_master_is_restarted_from_here(self):
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()}}})
        self.assertEqual(self.power("gate", "restart", "--yes")[0], 0)
        self.assertEqual((self.sent, self.done), ([], [("gate", "restart")]))

    def test_the_master_it_waited_for_is_asked_before_it_goes(self):
        rc, said = self.power("gate-b", "restart", "--yes", forward=False, KIWI_WAITED_FOR="gate")
        self.assertEqual((rc, self.done), (0, [("gate-b", "restart")]))
        self.assertIn("gate reported again: asking its VPN server and its Pi-hole before gate-b goes", said)
        self.back, self.done = ["its VPN server is not up"], []
        rc, said = self.power("gate-b", "restart", "--yes", forward=False, KIWI_WAITED_FOR="gate")
        self.assertEqual((rc, self.done), (1, []))                                  # nothing done on gate-b
        self.assertIn("gate-b is not restarted: gate is not back (its VPN server is not up), and gate-b carries the network alone. "
                      "Try again when gate is back", said)
        # back, and its VPN server starts over and over: whoever only gate-b hears would be cut off (a review, 30 Dec 2026)
        self.back = []
        with mock.patch.object(careful, "heard_again", return_value=["pear"]):
            rc, said = self.power("gate-b", "restart", "--yes", forward=False, KIWI_WAITED_FOR="gate")
        self.assertEqual((rc, self.done), (1, []))
        self.assertIn("gate is not back (its VPN server starts over and over, and pear has not reached it)", said)
        self.back = ["its VPN server is not up"]
        rc, said = self.power("gate-b", "restart", "--yes", "--no-unlock", forward=False)
        self.assertEqual((rc, self.done), (0, [("gate-b", "restart")]))
        self.assertIn("gate is not well", said)
        self.assertIn("VPN", said)
        self.back, self.done = [], []
        rc, _said = self.power("gate-b", "restart", "--yes", forward=False)
        self.assertEqual((rc, self.done), (0, [("gate-b", "restart")]))


if __name__ == "__main__":
    unittest.main()
