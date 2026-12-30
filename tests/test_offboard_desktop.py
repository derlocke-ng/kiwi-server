"""Offboarding with a desktop in the network, from the click to the end: the real agent's script against the real control page
(test_new_seed's desktop), the real rotations. Asked for the LUKS passwords only: the service secrets go first, the desktop's
next report still counts after the new seed, its disk takes the new LUKS password, and only then is the step done."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_new_seed  # noqa: E402
from kiwiserver import cli, offboard, remote, store as storemod, util  # noqa: E402


class WholeFlowTest(test_new_seed.TestDesktop):
    def setUp(self):
        super().setUp()
        self.minute()                                       # the desktop is enrolled and has reported
        self.settled("before")
        self.people = [{"name": [n], "displayname": [n.title()], "memberof": ["admins@id.example"]} for n in ("anna", "carla")]
        self.c.has_accounts, self.c.accounts_read = (lambda: True), (lambda *a: self.people if a == ("list",) else [])
        self.c.accounts = lambda *a, **k: None
        for name, whose in (("carlas-pc", "carla"), ("annas-pc", "anna")):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.c.set_person(name, whose)
        self.jobs = []
        self.c.start, self.c.job = self.job_started, lambda jid: next((j for j in self.jobs if j["id"] == jid), None)
        self.o = offboard.Offboarding(self.c)

    def job_started(self, action, hosts=(), user="admin", module="", **kw):
        self.jobs.append({"id": "j%d" % (len(self.jobs) + 1), "action": action, "hosts": list(hosts), "user": user, "state": "running"})
        return self.jobs[-1]["id"]

    def step(self, key):
        rec = next(r for r in self.o.all() if r["name"] == "carla")
        return next(s for s in rec["steps"] if s["key"] == key)

    def test_a_personal_disk_finishes_the_seed_step_without_skip(self):
        from kiwiserver import clientagent, controlsync, fleettext, rotate, ui
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {"desk": {"install": {"disk_key": "own"}}}), 0o600)
        self.o.begin("carla", ["seed"], user="annas-pc")
        self.o.tick()
        self.rotate()
        self.jobs[0]["state"] = "ok"
        self.c.seed_left = lambda: []      # no database to wait for
        self.c.seed_waits = lambda: []
        self.desk.w("offline", "yes")
        self.minute()
        self.o.tick()
        self.assertEqual(self.step("seed")["state"], "begun")
        # A step saved by an older release as failed resumes without another rotation.
        self.o._step("carla", "seed", state="failed", error="Still the old value: desk (LUKS password)")
        self.o.tick()
        self.assertEqual(self.step("seed")["state"], "begun")
        why = self.c.rotation()["disk_waits"]["desk"]
        self.assertIn("prove-disk", why)
        self.assertEqual(next(d for d in self.c.clients() if d["name"] == "desk")["disk_wait"], why)
        self.assertIn(why, json.dumps(ui.offboard_place(self.o.view("carla"))))
        self.assertIn(why, json.dumps(ui.rotate_keys({"side": "page"}, self.c.rotation())))
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.c.reports_dir):
            f = self.fleet_now()
            self.assertIn(why, str(rotate.plan(f, (), cli.modset(f))))
            self.assertIn(why, str(rotate.overview(f, cli.modset(f))))
        out = io.StringIO()
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=""), mock.patch.object(controlsync, "remote_of", return_value={"name": "annas-pc"}), \
                mock.patch.object(controlsync, "rotation_api", return_value=self.c.rotation()), contextlib.redirect_stdout(out):
            cli.main(["rotate", self.c.fleet_path])
        self.assertEqual(out.getvalue().count(why), 1)
        os.utime(clientagent.report_path(self.c.reports_dir, "desk"), (1, 1))
        self.assertIn("offline", self.c.rotation()["disk_waits"]["desk"])
        # one machine that never reports again ends the wait, whatever a personal disk still waits for
        real, waits = self.c.clock, self.c.seed_waits
        self.c.seed_waits, self.c.clock = lambda: ["papaya"], lambda: real() + offboard.REPORT_WAIT + 60
        self.o.tick()
        self.assertEqual((self.step("seed")["state"], self.step("seed")["error"]), ("failed", "No report since: papaya"))
        self.c.seed_waits, self.c.clock = waits, real
        self.o.tick()
        self.assertEqual(self.step("seed")["state"], "begun")
        os.remove(self.desk.t + "/offline")
        self.minute()
        self.o.tick()
        self.assertEqual((self.step("seed")["state"], len(self.jobs)), ("ok", 1))

    def test_from_the_click_to_the_disk(self):
        password, key = self.desk.keys()[0], self.desk.read("agent/answers.pub")
        rec = self.o.begin("carla", ["luks"], user="annas-pc")
        self.assertEqual(rec["also"], ["seed"])
        self.o.tick()
        self.assertEqual([j["action"] for j in self.jobs], ["rotate-seed"])
        self.rotate()                                       # what its job does; no app's database answers
        self.jobs[0]["state"] = "ok"
        self.o.tick()
        self.assertEqual((self.step("seed")["state"], self.step("luks")["state"]), ("failed", "running"))
        self.assertRegex(self.step("seed")["error"], "^Still the old value: papaya cloud$")
        self.assertEqual((self.jobs[1]["action"], self.jobs[1]["hosts"]), ("rotate-luks", [test_new_seed.NAME]))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["rotate", self.c.fleet_path, "luks", test_new_seed.NAME])
        self.jobs[1]["state"] = "ok"
        self.o.tick()
        self.assertEqual((self.step("luks")["state"], self.step("luks")["waits"]), ("begun", [test_new_seed.NAME]))
        self.assertEqual(self.desk.keys(), [password])      # it was off meanwhile: the old one opens its disk
        self.opens(" while the desktop is off")
        for _ in range(3):                                  # it is on again: a report, the new password, that its disk has it
            self.minute()
            self.assertEqual(self.desk.answer(), "200")
        self.settled("after")
        self.assertNotIn(password, self.desk.keys())
        self.assertNotEqual(self.desk.read("agent/answers.pub"), key)
        self.o.tick()
        self.assertEqual((self.step("luks")["state"], self.step("luks")["waits"], len(self.jobs)), ("ok", [], 2))
        self.o.mark("carla", "seed", "retry", "annas-pc")   # the databases answer again
        self.o.tick()
        self.assertEqual([j["action"] for j in self.jobs], ["rotate-seed", "rotate-luks", "rotate-seed"])
        seed, main = util.read_bytes(os.path.join(self.c.fleet_dir, "secrets", "seed")), cli.main
        with mock.patch.object(remote, "reach", lambda h, *_a: "core@" + h.name), mock.patch.object(remote, "run", lambda *_a, **_k: b""), \
                mock.patch.object(cli, "main", lambda argv=None: 0 if argv[0] == "apply" else main(argv)), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            main(["rotate", self.c.fleet_path, "seed", "--again"])
        self.jobs[2]["state"] = "ok"
        self.o.tick()
        self.assertEqual((self.step("seed")["state"], self.step("seed")["error"], len(self.jobs)), ("ok", "", 3))
        self.assertEqual(util.read_bytes(os.path.join(self.c.fleet_dir, "secrets", "seed")), seed)      # no other new seed


for _name in [n for n in dir(test_new_seed.TestDesktop) if n.startswith("test_")]:
    setattr(WholeFlowTest, _name, None)                     # (they run in test_new_seed)


if __name__ == "__main__":
    unittest.main()
