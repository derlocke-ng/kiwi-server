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
        self.assertIn("kiwi-last", send("two", "503", "last"))
        util.write_text(d + "/systemctl", "#!/bin/sh\necho running\n", 0o755)
        self.assertNotIn("kiwi-goodbye", send("two", "200"))     # the shutdown was cancelled
        self.assertNotIn("kiwi-goodbye", send("three", "200"))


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
        self.assertEqual(self.texts(), ["3 machines restarted at once, not planned: a power cut?"])
        self.assertEqual(self.texts(now=time.time() + 25 * 3600), [])                             # yesterday's is in the audit log

    def say(self, name, boot, body=b"os=Debian\nuptime=40\n"):
        self.now += 20
        self.c.clock = lambda: self.now
        self.c._agent_keys = lambda: {name: "k"}
        self.c._back = lambda name: None
        when = str(self.now)
        self.assertIsNone(self.c.report(name, when, boot, machineagent.signature("k", name, when, boot, body), body))

    def start_again(self):
        # A power cut takes all of RAM, including the last reports and the shutdown messages.
        self.c = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, clock=lambda: self.now,
                                    run_dir=os.path.join(self.tmp, "ram-%d" % self.now))

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_a_shared_window_while_this_node_was_away(self):
        for name in ("damson", "nashi", "kumquat"):
            self.say(name, "one")
        self.start_again()
        self.say("damson", "two")           # this node alone is quiet, the others said goodbye while it was away
        for name in ("nashi", "kumquat"):
            self.say(name, "two", b"uptime=40\nkiwi-goodbye one reboot an update\n")
        self.assertEqual(self.texts(), [])
        self.now += 2000
        self.say("nashi", "three", b"uptime=40\nkiwi-goodbye one reboot an update\n")   # it belongs to a different boot
        self.assertEqual(self.texts(), ["nashi restarted, not planned"])

    def test_a_quick_report_of_another_boot_is_taken_before_the_agent_drops_its_goodbye(self):
        self.say("lime", "one")
        self.now -= 18
        self.say("lime", "two", b"kiwi-goodbye one reboot an update\n")
        self.say("lime", "two")
        self.assertEqual(self.texts(), [])

    def test_the_times_of_the_restarts_decide_which_were_together(self):
        for n in ("damson", "nashi", "kumquat"):
            self.say(n, "one")
        self.now += 6000
        self.start_again()
        self.say("nashi", "two", b"uptime=40\n")
        self.say("damson", "two", b"uptime=5000\n")
        first = self.now - 5000
        self.say("kumquat", "two", b"uptime=5020\n")
        self.assertEqual(self.texts(), ["nashi restarted, not planned", "2 machines restarted at once, not planned: a power cut?"])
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

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_this_nodes_update_beside_an_unasked_restart(self):
        for name in ("damson", "nashi"):
            self.say(name, "one")
        with self.c._working_on({"id": "j", "user": "pixel", "action": "self-update", "hosts": ["damson"]}):
            self.now += 1800         # during a long update the agent still reports
            self.say("damson", "one")
            self.start_again()
        self.say("nashi", "two")
        self.say("damson", "two")
        self.assertEqual(self.texts(), ["nashi restarted, not planned"])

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

    def test_only_a_recent_report_counts_even_when_the_file_is_new(self):
        self.say("lime", "one")
        self.say("nashi", "one")
        self.now += 8 * 86400
        self.say("nashi", "one")                 # the same boot, but its last report must move forward
        self.start_again()
        self.say("lime", "two")
        self.say("nashi", "two")
        self.assertEqual(self.texts(), ["nashi restarted, not planned"])

    def test_switched_off_ends_in_a_week_or_when_the_same_boot_reports(self):
        self.say("lime", "one")
        self.say("lime", "one", b"kiwi-last poweroff\n")
        self.assertEqual([x["name"] for x in self.c.down()], ["lime"])
        self.assertEqual(self.c._planned["lime"]["until"], self.now + 7 * 86400)
        self.now += 7 * 86400
        self.assertEqual(self.c.down(), [])
        self.say("lime", "one")
        self.say("lime", "one", b"kiwi-last halt\n")
        self.say("lime", "one")
        self.assertEqual(self.c.down(), [])
        self.start_again()
        self.say("lime", "two")
        self.assertEqual(self.texts(), ["lime restarted, not planned"])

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

    def test_a_plan_and_a_late_report_without_uptime(self):
        for name in ("lime", "nashi", "kumquat"):
            self.say(name, "one")
            self.c._goes_down(name, "reboot", by="pixel", job="j")
        self.now += 10800
        self.start_again()
        self.say("lime", "two", b"os=Debian\n")     # no uptime
        self.say("nashi", "two", b"uptime=0\n")     # just booted, long after the plan ended
        self.assertEqual(self.texts(), ["nashi restarted, not planned"])
        self.say("kumquat", "one")                 # the plan ran out and the machine was still there
        self.say("kumquat", "two", b"os=Debian\n")
        self.assertEqual(sorted(self.c._restart_news), ["kumquat", "nashi"])

    @mock.patch.dict(os.environ, KIWI_CONTROL_HOST="damson")
    def test_a_power_cut_took_this_node_too(self):
        for n in ("damson", "nashi", "kumquat"):
            self.say(n, "one")
        for i, order in enumerate((("damson", "nashi"), ("nashi", "damson"))):
            self.start_again()
            self.say("kumquat", "one")
            for n in order:
                self.say(n, "again%d" % i)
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
    def test_a_restart_here_alone_and_planned_restarts_are_quiet(self):
        for n in ("damson", "nashi", "kumquat"):
            self.say(n, "one")
        self.start_again()
        self.say("damson", "two")                         # only this node
        self.say("nashi", "one")
        self.say("kumquat", "one")
        self.now += 1000
        self.assertEqual(self.texts(), [])
        self.say("damson", "two", b"kiwi-last reboot an update\n")
        self.c._goes_down("nashi", "reboot", by="pixel", job="j")
        self.start_again()
        self.say("damson", "three")
        self.say("nashi", "two")
        self.say("kumquat", "two")                       # the only one nobody planned
        self.assertEqual(self.texts(), ["kumquat restarted, not planned"])
        self.c._forget_reports(["nashi"])
        self.start_again()
        self.say("nashi", "new")
        self.say("kumquat", "two")
        self.assertEqual(self.texts(), ["kumquat restarted, not planned"])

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

    def test_a_restart_is_unasked_only_when_it_was(self):
        """Through the machine's own reports: one that said it goes down, or that a job restarted, came back as it should."""
        self.c._agent_keys = lambda: {"damson": "k", "nashi": "k", "kumquat": "k"}
        self.c.look = lambda *a, **k: None
        clock = [time.time()]
        self.c.clock = lambda: clock[0]
        told = lambda: [e["hosts"] for e in reversed(self.c.audit_tail(50)) if e.get("what") == "restarted unasked"]     # noqa: E731

        def say(name, boot, body=b"os=Debian\n"):
            clock[0] += 20
            with mock.patch.object(machineagent, "check", lambda *a, **k: None):
                self.assertIsNone(self.c.report(name, str(int(clock[0])), boot, "x", body))
        for n in ("damson", "nashi", "kumquat"):
            say(n, "one")                                               # (the first report of each: nothing to compare with)
        self.assertEqual(told(), [])
        self.c._goes_down("damson", "reboot", by="pixel", job="j")       # a job restarted it
        say("damson", "two")
        say("nashi", "one", b"kiwi-last update the system's updates")    # it went down by itself and said so
        say("nashi", "two")
        self.assertEqual(told(), [])
        say("kumquat", "one")
        say("kumquat", "two")                                           # it was just gone, and is there again
        self.assertEqual(told(), [["kumquat"]])
        say("kumquat", "two")
        self.assertEqual(told(), [["kumquat"]])
        # ...and told in the next look's message once it is known who opened its disk (health.restarts), else after a while
        self.assertEqual(self.c._restarts_due(), [])
        self.c.opened()["kumquat"] = {"boot": "two", "how": "tang", "by": [], "at": clock[0]}
        self.assertEqual([(x["host"], x["how"]) for x in self.c._restarts_due()], [("kumquat", "tang")])
        say("damson", "three", b"os=Debian\nuptime=40\n")
        self.assertEqual([x["host"] for x in self.c._restarts_due()], ["kumquat"])      # (damson: who opened it is not known yet)
        clock[0] += 400
        got = {x["host"]: x for x in self.c._restarts_due()}
        self.assertEqual((got["damson"]["how"], got["damson"]["at"]), ("", int(clock[0] - 400 - 40)))
        self.c.opened()["damson"] = {"boot": "three", "how": "password", "by": ["control"], "at": clock[0]}
        self.assertEqual(sorted(x["host"] for x in self.c._restarts_due()), ["kumquat"])     # (opened through Kiwi: told then)
        # once the look's message told it, a closed Kiwi reads it in /api/watch for a day (527): kumquat, by Tang
        util.write_text(os.path.join(self.c.run, "status.json"), json.dumps({"time": clock[0], "hosts": []}))
        self.c.locked = lambda: False
        self.c.tell()
        got = {x["host"]: x for x in self.c.restarted()}
        self.assertEqual(got["kumquat"], {"host": "kumquat", "at": got["kumquat"]["at"], "how": "tang"})
        self.assertNotIn("damson", got)                                   # (opened through Kiwi: told then)
        self.assertEqual(self.c._restarts_due(), [])                      # (told once)
        clock[0] += controlmod.Control.RESTART_TOLD_KEEP + 1
        self.assertEqual(self.c.restarted(), [])


if __name__ == "__main__":
    unittest.main()
