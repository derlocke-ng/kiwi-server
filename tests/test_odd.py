"""What a closed Kiwi says something for (GET /api/watch): emergencies nobody has taken, and what should not have happened. The
owner, 20 Dec 2026: "I don't want to be bombarded if something happens that should happen"."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from kiwiserver import control as controlmod, health, machineagent, spare, util
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")


class TestGoodbye(unittest.TestCase):
    def test_the_next_boot_says_goodbye_for_the_one_before_until_taken(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        util.write_text(d + "/conf", "NAME=lime\nURL=https://control.example\n")
        util.write_text(d + "/key", "k")
        util.write_text(d + "/facts.sh", "echo uptime=20\n")
        util.write_text(d + "/going-down", "an update\n")
        util.write_text(d + "/systemctl", '#!/bin/sh\ncase $1 in is-system-running) echo stopping ;; list-jobs) echo reboot.target ;; esac\n', 0o755)
        # (what the control node answers is signed for the report: only then is the goodbye taken)
        util.write_text(d + "/curl", """#!%s
import os, shutil, sys
sys.path.insert(0, %r)
from kiwiserver import machineagent
a, d = sys.argv[1:], os.environ["KIWI_AGENT_DIR"]
sign = next((x.split(":", 1)[1].strip() for x in a if x.startswith("X-Kiwi-Sign:")), "")
for x in a:
    if x.startswith("@"):
        shutil.copy(x[1:], d + "/sent")
for flag, text in (("-o", ""), ("-D", "HTTP/1.1 200 OK\\r\\nX-Kiwi-Reply: %%s\\r\\n\\r\\n" %% machineagent.reply_signature("k", "lime", sign, b""))):
    if flag in a:
        open(a[a.index(flag) + 1], "w").write(text)
print(os.environ["CODE"])
""" % (sys.executable, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib")), 0o755)
        script = machineagent.SCRIPT.replace("/proc/sys/kernel/random/boot_id", d + "/boot").replace("/run/kiwi-server/going-down", d + "/going-down")

        def send(boot, code, *args):
            util.write_text(d + "/boot", boot)
            env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], KIWI_AGENT_DIR=d, KIWI_AGENT_STATE=d + "/state",
                       KIWI_AGENT_RUN=d, KIWI_ENGINE_DIR=d + "/eng", KIWI_RUN=d, CODE=code)
            subprocess.run(["bash", "-c", script, "agent", *args], env=env, check=True, capture_output=True, timeout=15)
            return util.read_text(d + "/sent")
        self.assertIn("kiwi-last reboot an update", send("one", "503", "last"))
        self.assertNotIn("kiwi-goodbye", send("one", "200"))     # the report already on its way when the unit stops
        for code in ("503", "403", "200"):
            self.assertIn("kiwi-goodbye one reboot an update", send("two", code))
        self.assertNotIn("kiwi-goodbye", send("two", "200"))
        util.write_text(d + "/going-down", "the leash: Tang is gone")
        self.assertIn("the leash", send("two", "503", "last"))
        util.write_text(d + "/systemctl", "#!/bin/sh\necho running\n", 0o755)
        self.assertNotIn("kiwi-goodbye", send("two", "503"))     # the shutdown was cancelled offline
        self.assertFalse(os.path.exists(d + "/going-down"))
        self.assertNotIn("kiwi-goodbye", send("three", "200"))
        util.write_text(d + "/going-down", "the leash: Tang is gone")
        send("three", "503")
        self.assertFalse(os.path.exists(d + "/going-down"))


@unittest.skipUnless(AGE, "age not installed")
class TestOdd(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": n} for n in ("damson", "kumquat", "nashi")]}
        self.now = int(time.time())

    def texts(self, who="pixel", **kw):
        return [x["text"] for x in self.c.odd(who, **kw)]

    def test_what_should_happen_is_not_in_it(self):
        for what in ("login", "login", "settings changed", "opened the secret store", "disk unlocked", "made a controller invite"):
            self.c.audit("admin", what, hosts=["damson"])
        self.c.audit("admin", "reboot", hosts=["damson"], result="ok")
        for _ in range(4):
            self.c.audit("admin", "login failed", address="10.10.3.3")
        self.c.audit("admin", "login")                                                           # got it right: four wrong ones are nothing
        self.c.audit("admin", "login failed")
        self.assertEqual(self.texts(), [])

    def test_what_should_not_is_and_names_nobody(self):
        self.c.audit("tablet", "joined as controller with a controller invite", address="203.0.113.9")
        self.c.audit("admin", "changed the control password")
        self.c.unlocks_told("pixel", [{"machine": "nashi", "at": self.now - 9, "how": "other-key"}])
        for _ in range(7):
            self.c.audit("admin", "login failed", address="203.0.113.9")
        said = self.c.odd("laptop")
        self.assertEqual(sorted(x["text"] for x in said), ["5 wrong passwords in a row at the control page", "A new controller joined the network",
                                                           "The boot system of nashi shows another SSH key", "The network password was changed"])
        self.assertNotRegex(str(said), r"203\.0\.113|tablet|admin")
        self.assertEqual(len({x["key"] for x in said}), 4)
        self.assertEqual(said, self.c.odd("laptop"))                                              # the same keys when it asks again

    def test_not_what_the_one_who_asks_did(self):
        self.c.audit("pixel", "joined as controller with a controller invite")
        self.c.unlocks_told("pixel", [{"machine": "nashi", "at": self.now - 9, "how": "refused"}])
        self.assertEqual(self.texts("pixel"), [])
        self.assertEqual(len(self.texts("laptop")), 2)

    def test_a_restart_nobody_asked_for_and_a_power_cut_is_one(self):
        self.c.audit("control", "restarted unasked", hosts=["damson"])
        self.assertEqual(self.texts(), ["damson restarted, not planned"])
        for h in ("kumquat", "nashi"):
            self.c.audit("control", "restarted unasked", hosts=[h])
        self.assertEqual(self.texts(), ["3 machines restarted, not planned."])
        self.assertEqual(self.texts(now=time.time() + 25 * 3600), [])                             # yesterday's is in the audit log

    def say(self, name, boot, body=b"os=Debian\nuptime=40\n", sent=None, late=False):
        self.now += 20
        self.c.clock = lambda: self.now
        self.c._agent_keys = lambda: {name: "k"}
        self.c._back = lambda name, *a, **k: None
        when = str(sent or self.now)
        why = self.c.report(name, when, boot, machineagent.signature("k", name, when, boot, body), body)
        self.assertIn("a later time is here already", why) if late else self.assertIsNone(why)

    def start_again(self):
        # A power cut takes all of RAM, including the last reports and the shutdown messages.
        self.c = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, clock=lambda: self.now,
                                    run_dir=os.path.join(self.tmp, "ram-%d" % self.now))

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_a_shared_window_while_this_node_was_away(self):
        for name in ("damson", "nashi", "kumquat"):
            self.say(name, "one")
        self.start_again()
        self.assertEqual(self.c._boots, dict.fromkeys(("damson", "nashi", "kumquat"), "one"))
        for name in ("damson", "nashi", "kumquat"):
            self.say(name, "two", b"uptime=40\nkiwi-goodbye one reboot an update\n")
        self.now += 2000
        self.assertEqual(self.texts(), [])
        self.say("nashi", "three", b"uptime=40\nkiwi-goodbye one reboot an update\n")
        self.assertEqual(self.texts(), ["nashi restarted, not planned"])

    def test_only_newer_reports_can_change_anything(self):
        self.say("lime", "a")
        self.now -= 18
        self.say("lime", "b", b"new")
        latest = self.now
        self.start_again()
        self.say("lime", "a", b"old", latest - 1, late=True)
        self.say("lime", "c", b"repeat", latest, late=True)
        self.say("lime", "b", b"kiwi-last reboot", latest, late=True)
        self.assertNotIn("lime", self.c._reported_at)
        self.assertEqual(self.c.down(), [])
        self.say("lime", "b", b"newer")
        self.say("lime", "a", b"old", self.now - 1, late=True)
        self.assertEqual(util.read_text(self.c.reports_dir + "/lime.txt"), "newer")
        self.assertEqual(self.c._boots["lime"], "b")
        self.assertEqual(sum(e["what"] == "restarted unasked" for e in self.c.audit_tail(10)), 1)

    def test_two_reports_of_one_second(self):
        """The agent reports again as soon as an order ran: its result does not wait for the next minute."""
        self.say("lime", "a", b"first")
        at = self.now
        self.say("lime", "a", b"with a result", at)
        self.assertEqual(util.read_text(self.c.reports_dir + "/lime.txt"), "with a result")
        with mock.patch.object(self.c, "_take_report") as take:
            for body in (b"first", b"with a result"):                                       # either one again is a repeat
                self.say("lime", "a", body, at)
            take.assert_not_called()
            take.return_value = None
            self.say("lime", "a", b"a third", at)
            take.assert_called_once()

    def test_the_times_of_the_restarts_decide_which_were_together(self):
        for n in ("damson", "nashi", "kumquat"):
            self.say(n, "one")
        self.now += 6000
        self.start_again()
        self.say("nashi", "two", b"uptime=40\n")
        self.say("damson", "two", b"uptime=5000\n")
        first = self.now - 5000
        self.say("kumquat", "two", b"uptime=5020\n")
        self.assertEqual(self.texts(), ["nashi restarted, not planned", "2 machines restarted, not planned."])
        self.assertEqual(self.c.odd()[-1]["at"], first)
        self.assertEqual(sum(e.get("at") == first for e in self.c.audit_tail(10)), 2)

    def test_a_failed_job_gives_up_only_its_own_plan(self):
        def stopped(proc, meta, log):
            proc.wait()
            if len(meta["hosts"]) > 1:
                meta.update(went={}, came={})
                util.write_text(log, ":: nashi: rebooting\n:: kumquat: rebooting\n")
                self.c._told_down(meta)
            if "nashi" in meta["hosts"]:
                self.say("nashi", before, b"kiwi-last reboot asked by Kiwi\n")
            return 1
        for before, after, jobs in (("one", "two", [["nashi"], ["kumquat"]]), ("two", "three", [["nashi", "kumquat"]])):
            for name in ("nashi", "kumquat"):
                self.say(name, before)
            with mock.patch.object(self.c, "_wait", stopped), mock.patch.object(self.c, "look", lambda: None):
                for hosts in jobs:
                    self.c.start("reboot", hosts, user="admin", wait=True)
            self.assertEqual([x["name"] for x in self.c.down()], ["nashi"])
            self.start_again()
            for name in ("nashi", "kumquat"):
                self.say(name, after)
            self.assertEqual(list(self.c._restart_news), ["kumquat"])

    def test_a_job_that_never_sent_the_restart(self):
        self.say("nashi", "one")
        with mock.patch.object(self.c.charge, "asks", return_value=True), mock.patch.object(self.c, "_spare_read", side_effect=util.LockBusy()):
            jid = self.c.start("reboot", ["nashi"], user="admin", wait=True)
        self.assertEqual(self.c.job(jid)["state"], "failed")
        self.assertEqual(self.c.down(), [])
        self.start_again()
        self.say("nashi", "two", b"uptime=1")
        self.assertEqual(self.texts(), ["nashi restarted, not planned"])

    def test_a_failed_or_stopped_job_does_not_restore_went(self):
        for state in ("failed", "stopped"):
            util.write_text(self.c.dir + "/jobs/" + state + ".json", json.dumps(dict(state=state, went={"lime": time.time()}, came={})))
        self.start_again()
        self.assertEqual(self.c.down(), [])

    def test_only_complete_plans_survive(self):
        self.say("lime", "one")
        path = self.c._boots_path
        kept = json.loads(util.read_text(path))
        plan = dict(start=self.now, until=self.now + 600, job="j")
        for bad in ({"until": self.now + 600}, dict(plan, job=[]), dict(plan, start=True), dict(plan, until=0), dict(plan, until="later")):
            kept["planned"] = {"lime": bad, "": plan, "unknown": plan}
            util.write_text(path, json.dumps(kept))
            self.start_again()
            self.assertEqual(self.c._planned, {})
            self.say("lime", "one")

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_the_spare_has_no_boot_of_its_own_to_compare_yet(self):
        self.assertFalse(spare.travels("control/boots.json"))
        self.say("lime", "one")
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="nashi"):
            self.start_again()
            self.say("lime", "two")
            self.assertEqual(self.texts(), [])
            self.start_again()
            self.say("lime", "three")
            self.assertEqual(self.texts(), ["lime restarted, not planned"])

    def test_a_long_silence_dates_the_last_report(self):
        self.say("lime", "one")
        date = util.at(self.now, "%Y-%m-%d")
        self.now += 8 * 86400
        self.start_again()
        self.say("lime", "two", b"uptime=200000")
        self.assertIn("some time since " + date, self.texts()[0])
        self.now += 400
        self.assertIn("some time since " + date, health.restarts({}, [], self.c._restarts_due(), {}, self.now)[0]["text"])

    def test_a_cancelled_goodbye_or_tang_loss_is_forgotten(self):
        for name, why in (("lime", b"poweroff"), ("nashi", b"reboot the leash"), ("kumquat", b"reboot")):
            self.say(name, "one")
            self.say(name, "one", b"kiwi-last " + why)
            self.say(name, "one")
        self.assertEqual(self.c.down(), [])
        self.start_again()
        for name in ("lime", "nashi", "kumquat"):
            self.say(name, "two")
        self.assertEqual(self.texts(), ["3 machines restarted, not planned."])

    def test_tang_loss_is_told_by_name_even_when_its_goodbye_came_late(self):
        self.say("lime", "one")
        self.say("lime", "one", b"kiwi-last reboot the leash: its site's rings did not answer\n")
        self.assertEqual(self.c.down(), [])
        self.say("nashi", "one")
        self.start_again()
        self.say("lime", "two")
        self.say("nashi", "two", b"kiwi-goodbye one reboot the leash: its site's rings did not answer\n")
        self.assertEqual(sorted(self.texts()), ["Reboot on Tang loss restarted lime", "Reboot on Tang loss restarted nashi"])
        self.c.opened()["lime"] = {"boot": "two", "how": "password"}
        self.now += 400
        due = self.c._restarts_due()
        self.assertEqual([x["host"] for x in due], ["lime", "nashi"])
        self.assertIn("Reboot on Tang loss", health.restarts({}, [], due, {}, self.now)[0]["text"])
        self.assertIn("Reboot on Tang loss", health.restarts({"restart_told": {"lime": self.now}}, [], due[:1], {}, self.now)[0]["text"])
        util.write_text(os.path.join(self.c.run, "status.json"), json.dumps({"time": self.now, "hosts": []}))
        self.c.tell()
        self.assertEqual([x["why"] for x in self.c.restarted()], ["Reboot on Tang loss"] * 2)

    def test_the_estimated_start_must_be_inside_the_plan(self):
        for name in ("late", "early", "inside", "now"):
            self.say(name, "one")
        for name in self.c._boots:
            self.c._goes_down(name, "reboot", job="j")
        start = self.now
        self.say("now", "two", b"os=Debian")
        self.now += 10800
        self.start_again()
        self.say("late", "two", b"os=Debian")
        self.say("early", "two", b"uptime=%d" % (self.now + 21 - start))
        self.say("inside", "two", b"uptime=%d" % (self.now + 20 - start))
        self.assertEqual(sorted(self.c._restart_news), ["early", "late"])

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_a_power_cut_took_this_node_too(self):
        for n in ("damson", "nashi", "kumquat"):
            self.say(n, "one")
        for i, order in enumerate((("damson", "nashi"), ("nashi", "damson"))):
            self.start_again()
            self.say("kumquat", "one")
            for n in order:
                self.say(n, "again%d" % i)
            self.assertEqual(self.texts()[0], "2 machines restarted, not planned.")
            self.c.opened()["nashi"] = {"boot": "again%d" % i, "how": "tang"}
            self.assertEqual(self.c._restarts_due(), [])
            self.now += 400
            due = self.c._restarts_due()
            self.assertEqual([x["host"] for x in due], ["damson", "nashi"])
            self.assertEqual({x["at"] for x in due}, {self.now - 440, self.now - 460})
            util.write_text(os.path.join(self.c.run, "status.json"), json.dumps({"time": self.now, "hosts": []}))
            self.c.tell()
            self.assertEqual([x["host"] for x in self.c.restarted()], ["damson", "nashi"])
            self.start_again()
            for n in order:
                self.say(n, "again%d" % i)
            self.now += 400
            self.assertEqual(self.c._restarts_due(), [])
            self.assertEqual(sum(e["what"] == "restarted unasked" for e in self.c.audit_tail(30)), 2 * (i + 1))

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_the_control_node_alone_is_reported_after_a_few_minutes(self):
        self.say("damson", "one")
        self.start_again()
        self.say("damson", "two")
        self.assertEqual(self.texts(), [])
        self.now += 400
        self.assertEqual(self.texts(), ["damson restarted, not planned"])
        self.assertEqual([x["host"] for x in self.c._restarts_due()], ["damson"])

    def test_only_the_boot_that_said_goodbye_was_planned(self):
        self.say("lime", "one")
        self.say("lime", "one", b"kiwi-last update\n")
        self.now += 10800                    # it restarted on time, but the control node was away for hours
        self.start_again()
        self.say("lime", "two", b"uptime=10800\n")
        self.assertEqual(self.texts(), [])
        self.say("lime", "")
        self.assertIsNotNone(self.c.report("lime", str(self.now), "three", "wrong", b"os=Debian\n"))
        self.start_again()
        self.say("lime", "three")
        self.assertEqual(self.texts(), ["lime restarted, not planned"])

    def test_a_full_disk_keeps_the_last_boot_and_the_next_report_tries_again(self):
        self.say("lime", "one")
        path = os.path.join(self.c.dir, "boots.json")
        before, settle = util.read_text(path), util.settle

        def full(tmp, dest, *args):
            if dest == path:
                raise OSError("full")
            return settle(tmp, dest, *args)
        with mock.patch.object(util, "settle", full), mock.patch.object(util, "warn") as warn:
            self.say("lime", "two")
            warn.assert_called()
        self.assertEqual(util.read_text(path), before)
        self.say("lime", "two")
        self.start_again()
        self.say("lime", "two")
        self.assertEqual(self.texts(), ["lime restarted, not planned"])
        self.assertEqual(sum(e["what"] == "restarted unasked" for e in self.c.audit_tail(30)), 1)

    def test_unlocking_with_a_password_is_no_second_message(self):
        """Kiwi has said that the machine waits. The restart itself stays in the list of what is odd."""
        self.say("lime", "one")
        self.say("lime", "two")
        self.c.opened()["lime"] = {"boot": "two", "how": "password"}
        util.write_text(self.c.run + "/status.json", json.dumps({"time": self.now, "hosts": []}))
        self.c.tell()
        self.assertEqual((self.c.restarted(), self.c._restarts_due()), ([], []))
        self.assertEqual(self.texts(), ["lime restarted, not planned"])


if __name__ == "__main__":
    unittest.main()
