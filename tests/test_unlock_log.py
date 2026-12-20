"""What a controller did at a boot system while the control node could not hear it (POST /api/unlock/done), and what a job
says once its log is gone with a restart. The owner, 20 Dec 2026, after unlocking the control node from the phone: "maybe we
get a log entry too"."""
import json
import os
import sys
import time
import unittest
from unittest import mock

from kiwiserver import control as controlmod, timeline
from test_kiwiserver import StoreBase, have
AGE = have("age") and have("age-keygen")


@unittest.skipUnless(AGE, "age not installed")
class TestUnlockLog(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": "damson"}, {"name": "crumble"}]}
        self.now = int(time.time())

    def lines(self):
        return [e for e in self.c.audit_tail(50) if e.get("when")]

    def test_it_is_written_with_the_time_it_happened_and_once(self):
        at = self.now - 60
        one = {"machine": "damson", "at": at, "how": "opened", "way": "lan"}
        self.assertEqual(self.c.unlocks_told("pixel", [one]), (1, 0))
        self.assertEqual(self.c.unlocks_told("pixel", [one, dict(one)]), (2, 0))             # an answer that got lost
        self.assertEqual(len(self.lines()), 1)
        e = self.lines()[0]
        self.assertEqual((e["user"], e["what"], e["hosts"], e["way"]), ("pixel", "disk unlocked", ["damson"], "lan"))
        self.assertEqual(e["when"], time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(at)))
        self.assertEqual(self.c.unlocks_told("tablet", [one]), (1, 0))                         # another phone's is another entry
        self.assertEqual(len(self.lines()), 2)
        item = next(i for i in timeline.merge(log=self.lines()) if i["who"].startswith("pixel"))
        self.assertEqual((item["what"], item["ts"], item["state"]), ("Unlocked the disk · over the LAN", at, ""))

    def test_what_went_wrong_is_said_so(self):
        self.c.unlocks_told("pixel", [{"machine": "damson", "at": self.now - 9, "how": "refused", "way": "crumble"},
                                      {"machine": "damson", "at": self.now - 5, "how": "other-key"}])
        self.assertEqual([(i["what"], i["state"]) for i in timeline.merge(log=self.lines())],
                         [("Boot system with another SSH key: nothing sent", "failed"), ("LUKS password refused at boot · through crumble", "failed")])

    def test_one_that_cannot_be_is_left_out_and_not_the_whole_call(self):
        good = {"machine": "damson", "at": self.now, "how": "opened"}
        bad = [dict(good, machine="papaya"), dict(good, at=self.now + 4000), dict(good, at=self.now - 31 * 86400), dict(good, at="now"),
               dict(good, at=True), dict(good, how="guessed"), "x", None]
        self.assertEqual(self.c.unlocks_told("pixel", bad + [good]), (1, len(bad)))
        self.assertEqual(len(self.lines()), 1)
        self.assertEqual(self.c.unlocks_told("pixel", [dict(good, way="<b>")] + [good] * 70), (50, 21))
        self.assertNotIn("way", self.lines()[0])                                                 # (no place this network knows)

    def test_a_restart_says_when_the_machine_was_back(self):
        at = 1797752553.0                                           # 20 Dec 2026, 08:42:33 in Berlin, the zone of this fleet
        job = {"id": "20261220-074228-faf086", "action": "reboot", "hosts": ["damson"], "user": "pixel", "state": "ok", "started": at - 5, "ended": at, "rc": 0}
        self.c._write(job)
        self.c._keep(job)
        self.c._goes_down("damson", "reboot", by="pixel", boot="one", job=job["id"])
        self.c._came_up("damson", "one")                                                          # the same boot: not yet
        self.assertIsNone(self.c.job(job["id"]).get("back"))
        with mock.patch.object(controlmod.time, "time", lambda: at + 159):
            self.c._came_up("damson", "two")
        self.assertEqual(self.c.job(job["id"])["back"], at + 159)
        text, offset = self.c.log(job["id"])
        self.assertIn("damson: restarted 08:42:33, back 08:45:12.", text)
        self.assertEqual(self.c.log(job["id"], offset), ("", offset))                              # (a reader that goes on gets it once)

    def test_the_control_nodes_own_restart_too(self):
        job = {"id": "20261220-074228-faf086", "action": "reboot", "hosts": ["damson"], "user": "pixel", "state": "ok",
               "started": time.time() - 165, "ended": time.time() - 160, "rc": 0}
        self.c._keep(job)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "damson"}):
            self.c._restarted_jobs()
        self.assertAlmostEqual(self.c.job(job["id"])["back"], time.time(), delta=5)
        self.assertIn("damson: restarted ", self.c.log(job["id"])[0])
        other = dict(job, id="20261220-074229-aaaaaa", action="apply", state="failed")
        self.c._keep(other)
        self.assertRegex(self.c.log(other["id"])[0], r"Began \d\d:\d\d:\d\d, ended \d\d:\d\d:\d\d: failed\.")
        self.assertEqual(self.c.log("20261220-000000-nojob0"), ("", 0))


    def looked(self, at, **more):
        os.makedirs(self.c.run, exist_ok=True)
        self.c._put(os.path.join(self.c.run, "status.json"), json.dumps({"time": at, "hosts": [
            dict({"host": "damson", "ok": False, "locked": True, "state": "down", "problems": [{"text": "its disk is locked"}]}, **more)]}))

    def test_an_unlocked_machine_waits_for_nobody_until_its_boot_system_is_seen_again(self):
        """The owner, 20 Dec 2026, after unlocking nashi: "it's unlocked, but it still wants to get unlocked"."""
        self.looked(self.now - 30)
        self.c._unlocked("damson", self.now, "pixel")
        h = self.c.status()["hosts"][0]
        self.assertEqual((h["locked"], h["problems"]), (False, []))
        self.assertEqual([(d["name"], d["by"]) for d in self.c.down()], [("damson", "pixel")])         # it starts, and that is said
        self.looked(self.now + 60)                                                                     # ...and is there again: it waits
        self.c._unlocked("damson", self.now, "pixel")
        self.assertTrue(self.c.status()["hosts"][0]["locked"])

    def test_the_restarts_job_tells_the_whole_story(self):
        at = 1797752553.0                                           # 20 Dec 2026, 08:42:33 in Berlin, the zone of this fleet
        job = {"id": "20261220-074228-faf086", "action": "reboot", "hosts": ["damson"], "user": "pixel", "state": "ok", "started": at - 5, "ended": at, "rc": 0}
        self.c._write(job)
        self.c._keep(job)
        log = os.path.join(self.c.jobs_dir, job["id"] + ".log")
        with open(log, "w") as fh:
            fh.write("damson restarts now\n")
        self.c._goes_down("damson", "reboot", by="pixel", boot="one", job=job["id"])
        self.c._unlocked("damson", at + 119, "pixel")
        self.c._unlocked("damson", at + 125, "tablet")                                                  # (a second try says nothing new)
        with mock.patch.object(controlmod.time, "time", lambda: at + 159):
            self.c._came_up("damson", "two")
        self.assertEqual(self.c.log(job["id"])[0], "damson restarts now\n08:44:32  damson: unlocked by pixel\n08:45:12  damson is back\n")
        os.remove(log)
        self.assertIn("damson: restarted 08:42:33, unlocked 08:44:32 by pixel, back 08:45:12.", self.c.log(job["id"])[0])

    def test_the_times_are_the_networks_not_the_containers(self):
        at = 1797755569                                             # 20 Dec 2026, 08:32:49 UTC
        with mock.patch.object(controlmod.util, "read_text", lambda p: "defaults: {timezone: Europe/Berlin}\n"):
            self.assertEqual(self.c._clock(at), "09:32:49")
        with mock.patch.object(controlmod.util, "read_text", lambda p: "defaults: {timezone: Nowhere/None}\n"):
            self.assertRegex(self.c._clock(at), r"^\d\d:32:49$")

    def test_the_control_nodes_own_unlock_is_told_afterwards(self):
        job = {"id": "20261220-074228-faf086", "action": "reboot", "hosts": ["damson"], "user": "pixel", "state": "ok",
               "started": self.now - 165, "ended": self.now - 160, "rc": 0}
        self.c._keep(job)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "damson"}):
            self.c._restarted_jobs()
            self.c.unlocks_told("pixel", [{"machine": "damson", "at": self.now - 40, "how": "opened"}])
        self.assertEqual(self.c.job(job["id"])["unlocked"], {"at": self.now - 40, "by": "pixel"})
        self.assertRegex(self.c.log(job["id"])[0], "restarted .*, unlocked .* by pixel, back ")


if __name__ == "__main__":
    unittest.main()
