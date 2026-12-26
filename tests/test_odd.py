"""What a closed Kiwi says something for (GET /api/watch): emergencies nobody has taken, and what should not have happened. The
owner, 20 Dec 2026: "I don't want to be bombarded if something happens that should happen"."""
import json
import os
import sys
import time
import unittest
from unittest import mock

from kiwiserver import control as controlmod, util
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")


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

    def test_a_restart_is_unasked_only_when_it_was(self):
        """Through the machine's own reports: one that said it goes down, or that a job restarted, came back as it should."""
        from kiwiserver import machineagent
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
