"""A job in a few words per machine (jobsummary.py; the owner, 13 Dec 2026: kiwi2's update failed at crumble-b and the
phone could not show why)."""
import unittest

from kiwiserver import jobsummary

KIWI2 = [":: one after the other, each asked before the next: crumble-b, crumble, damson",
         ":: crumble-b: sending the role script to core@crumble.internal",
         ":: role master applied — log: /var/log/kiwi-server-role.log",
         "error: crumble-b is applied, and of its services these do not answer: pihole.crumble.internal, "
         "control.crumble.internal. Stopped here. Not touched: crumble, damson"]


class SummaryTest(unittest.TestCase):
    def test_completion_clears_the_image_hold_but_not_an_app_wait(self):
        message = "applied. Some apps still wait. The machine tries again."
        step, = jobsummary.summarize(["gate"], ["gate: " + message, "gate: update complete"], "ok")["steps"]
        self.assertEqual(step["said"], message)

    def test_a_second_pass_has_its_own_waits(self):
        lines = ["gate: update held: photo", "gate: sending the role script"]
        step, = jobsummary.summarize(["gate"], lines, update=True)["steps"]
        self.assertEqual((step["state"], step["error"]), ("running", ""))

    def test_only_the_finished_update_is_done(self):
        lines = [":: a: update complete", ":: b: applying itself, detached", ":: c: sending the role script to core@c",
                 ":: c: its 1 service answers", "error: c: could not start the new OS image"]
        steps = jobsummary.summarize(["a", "b", "c"], lines, "failed", update=True)["steps"]
        self.assertEqual([s["state"] for s in steps], ["ok", "waiting", "failed"])
        self.assertIn("OS image", steps[2]["error"])

    def test_an_ordinary_apply_is_done_with_its_applied_line(self):
        lines = [":: a: sending the role script to core@a", ":: a: applied", ":: b: sending the role script to core@b"]

        def states(more=(), state="running", hosts=("a", "b")):
            return [s["state"] for s in jobsummary.summarize(list(hosts), lines[:2 * len(hosts)] + list(more), state)["steps"]]
        self.assertEqual(states(), ["ok", "running"])
        self.assertEqual(states(["error: failed: a"], "failed"), ["failed", "ok"])                      # (named at its end all the same)
        self.assertEqual(states([":: a: rebooting"]), ["running", "running"])
        self.assertEqual(states([":: a: sending the role script to core@a"]), ["running", "running"])
        self.assertEqual(states(["error: not all boot systems are as set"], "failed", ("a",)), ["failed"])      # (it names nobody)

    def test_a_boot_system_that_was_not_made_fails_its_machine_whatever_answers_later(self):
        """Its role is in and its services answer: the machine was shown as done, the job as failed at nobody, and Retry had nothing to try
        again (Codex, 30 Dec 2026). A second pass in the same job that makes it counts."""
        left = "warning: %s: applied, but not all its boot systems are as set (said above): the next apply tries again"
        end = "error: not all boot systems are as set on a: the next apply tries again"
        sent = [":: %s: sending the role script to core@%s" % (n, n) for n in "ab"]
        for update, lines in ((False, [sent[0], left % "a", ":: a: its 1 service answers", sent[1], ":: b: applied", end]),
                              (True, [sent[0], left % "a", ":: a: update complete", sent[1], ":: b: update complete", end]),
                              (False, [":: a: applying itself, detached", sent[1], ":: b: applied", end])):       # (the control node itself)
            got = jobsummary.summarize(["a", "b"], lines, "failed", update=update)["steps"]
            self.assertEqual([(s["name"], s["state"]) for s in got], [("a", "failed"), ("b", "ok")], lines)
            self.assertEqual(got[0]["error"], "Not all its boot systems are as set.")
        lines = [sent[0], left % "a", sent[0], ":: a: applied", sent[1], ":: b: applied"]
        self.assertEqual([s["state"] for s in jobsummary.summarize(["a", "b"], lines, "ok", update=False)["steps"]], ["ok", "ok"])
        for line in (left % "a", end):
            self.assertTrue(jobsummary.counts(line), line)

    def test_a_plain_apply_can_finish_beside_a_missed_update(self):
        lines = [":: a: update complete", ":: b: sending the role script to core@b",
                 ":: b: applied. Some container images still wait. The machine tries again.", ":: b: applied"]
        steps = jobsummary.summarize(["a", "b"], lines, "ok", update=False)["steps"]
        self.assertEqual([s["state"] for s in steps], ["ok", "ok"])
        self.assertIn("tries again", steps[1]["said"])

    def test_a_careful_update_that_stopped_says_who_failed_why_and_who_is_left(self):
        got = jobsummary.summarize(["--careful", "--reboot", "crumble", "crumble-b", "damson"], KIWI2, "failed")
        self.assertEqual([(s["name"], s["state"]) for s in got["steps"]],
                         [("crumble-b", "failed"), ("crumble", "left"), ("damson", "left")])
        self.assertEqual(got["steps"][0]["error"],
                         "of its services these do not answer: pihole.crumble.internal, control.crumble.internal")
        self.assertEqual((got["left"], got["stopped"]), (["crumble", "damson"], "crumble-b failed: stopped there"))

    def test_while_it_runs_and_when_it_went_through(self):
        lines = KIWI2[:2]
        got = jobsummary.summarize(["crumble", "crumble-b", "damson"], lines)
        self.assertEqual([(s["name"], s["state"], s["step"]) for s in got["steps"]],
                         [("crumble-b", "running", "applying"), ("crumble", "waiting", ""), ("damson", "waiting", "")])
        done = KIWI2[:2] + [":: crumble-b: it has no service to ask, no container reports unhealthy",
                            ":: crumble: its OS update waits for a reboot: rebooting it",
                            ":: crumble: back from its reboot, its disk unlocked, its services and containers well",
                            ":: lime is unreachable: skipped, nothing changed there (no route to host)"]
        got = jobsummary.summarize(["crumble", "crumble-b", "damson", "lime"], done, "ok")
        self.assertEqual({s["name"]: s["state"] for s in got["steps"]},
                         {"crumble-b": "ok", "crumble": "ok", "damson": "ok", "lime": "skipped"})
        self.assertEqual(got["steps"][-1]["error"], "unreachable: no route to host")

    def test_the_control_node_updates_itself_last(self):
        """It says no "update complete": it restarts the page that shows the job."""
        lines = [":: Updating the network", ":: crumble: sending the role script to core@a", ":: crumble: its 3 services answer",
                 ":: damson: sending the role script to core@b"]
        states = lambda more: {x["name"]: x["state"] for x in jobsummary.summarize(["crumble", "damson"], lines + more)["steps"]}  # noqa: E731
        self.assertEqual(states([]), {"crumble": "running", "damson": "running"})
        self.assertEqual(states([":: crumble: update complete", ":: damson: it has no service to ask now: it applies itself and restarts the control page"]),
                         {"crumble": "ok", "damson": "ok"})

    def test_a_job_of_several_names_its_failed_ones_at_its_end(self):
        lines = [":: a: sending the role script to core@a", ":: b: sending the role script to core@b",
                 "error: the role script failed on b", "failed: b"]
        got = jobsummary.summarize(["a", "b"], lines, "failed")
        self.assertEqual({s["name"]: s["state"] for s in got["steps"]}, {"a": "ok", "b": "failed"})
        self.assertEqual(got["steps"][1]["error"], "the role script failed on b")

    def test_why_a_job_failed(self):
        """In one line and in words (backlog 233): ssh's own words, a file of the control node or "failed: papaya" tell nobody why."""
        for host, lines, said in (
                ("papaya", ["error: core@papaya.home: ssh: Could not resolve hostname papaya.home: Name or service not known"], "papaya is unreachable"),
                ("papaya", ["error: core@192.168.1.30: ssh: connect to host 192.168.1.30 port 22: No route to host"], "192.168.1.30 is unreachable"),
                ("papaya", ["error: papaya: its LUKS password is not on record (secrets/luks/papaya.key)"], "its LUKS password is not on record"),
                ("papaya", ["error: papaya: not enrolled yet: kiwi-server device add fleet.yaml papaya, once its master runs"], "not enrolled yet"),
                ("papaya", ["error: papaya: the download failed", "  curl: (6) x", "error: failed: papaya"], "the download failed"),
                ("papaya", ["error: were unreachable and skipped: papaya"], "papaya is unreachable; nothing changed there"),
                ("", ["error: were unreachable and skipped: papaya, lime"], "papaya, lime are unreachable; nothing changed there"),
                ("", ["error: failed: papaya"], "failed: papaya"), ("", [":: papaya: applied"], "")):
            self.assertEqual(jobsummary.reason(lines, host), said, lines)
        # each of several has its own
        got = jobsummary.summarize(["a", "b", "c"], ["error: a: no space left", "error: b: not enrolled yet", "error: failed: a, b"], "failed")
        self.assertEqual([(s["name"], s["state"], s["error"]) for s in got["steps"]],
                         [("a", "failed", "no space left"), ("b", "failed", "not enrolled yet"), ("c", "left", "")])
        got = jobsummary.summarize(["a"], ["warning: a is unreachable: skipped, nothing changed there (core@a.home: ssh: connect to host a.home: x)"], "ok")
        self.assertEqual(got["steps"][0]["error"], "unreachable")

    def test_the_log_filtered(self):
        self.assertEqual(jobsummary.shown(KIWI2, "errors"), KIWI2[-1:])
        self.assertEqual(len(jobsummary.shown(KIWI2, "all")), 4)
        self.assertIn(KIWI2[1], jobsummary.shown(KIWI2, "changes"))
        # what a machine that is well says is no error, whatever words it takes (22 Dec 2026)
        well = [":: lime: its 2 services answer, no container reports unhealthy; the network's 9 services answer through it",
                ":: annas-phone is unenrolled: its reports are refused from now on"]
        bad = ["error: lime is applied, and 1 container reports unhealthy: kn-vault. Stopped here. Not touched: none",
               ":: lime: its 2 services answer, no container reports unhealthy, and its backup failed"]
        self.assertEqual(jobsummary.shown(well + bad, "errors"), bad)

    def test_a_machine_that_sleeps_is_skipped_and_says_so(self):
        """13 Dec 2026: off as it should be (its sleep window, on demand) is no failure of an update."""
        out = jobsummary.summarize(["lime", "papaya"], [
            ":: lime is asleep: skipped, nothing changed there (it gets its update when it is back)",
            ":: papaya: sending the role script to core@papaya",
            ":: papaya: its 2 services answer, no container reports unhealthy"], "ok")
        self.assertEqual([(s["name"], s["state"], s["error"]) for s in out["steps"]],
                         [("lime", "skipped", "asleep: it gets its update when it is back"), ("papaya", "ok", "")])


    def test_power_on_says_how_the_machine_came_up(self):
        """Backlog 459: Power on ended 'ok' for a packet alone. Its step says is on, waits for unlock (Unlock disk next), or
        did not come up and why; a refusal is a failure with its reason, not a machine "not reached"."""
        sent = ":: fig: packet sent from papaya (02:00:00:00:00:40, sent on eth0)"
        got = jobsummary.summarize(["fig"], [sent, ":: fig: waiting for it to answer (up to 5 minutes)"])
        self.assertEqual([(s["state"], s["step"]) for s in got["steps"]], [("running", "starting")])
        got = jobsummary.summarize(["fig"], [sent, ":: fig: is on"], "ok")["steps"][0]
        self.assertEqual((got["state"], got["said"], got.get("next")), ("ok", "is on", None))
        got = jobsummary.summarize(["fig"], [sent, ":: fig: is on and waits for unlock: Unlock disk"], "ok")["steps"][0]
        self.assertEqual((got["state"], got["said"], got.get("next")), ("ok", "waits for unlock", "unlock"))
        got = jobsummary.summarize(["fig"], [":: fig: is on already: no packet sent"], "ok")["steps"][0]
        self.assertEqual((got["state"], got["said"]), ("ok", "is on"))
        got = jobsummary.summarize(["fig"], [sent, "error: fig: did not come up within 5 minutes: Wake-on-LAN may be off in "
                                             "its firmware (BIOS/UEFI), or it has no power"], "failed")["steps"][0]
        self.assertEqual((got["state"], got["error"]), ("failed", "did not come up within 5 minutes: Wake-on-LAN may be off in its "
                                                                  "firmware (BIOS/UEFI), or it has no power"))
        got = jobsummary.summarize(["fig"], ["error: fig: not woken: Wake-on-LAN is off"], "failed")["steps"][0]
        self.assertEqual((got["state"], got["error"]), ("failed", "not woken: Wake-on-LAN is off"))
        self.assertTrue(jobsummary.counts(":: fig: is on"))


if __name__ == "__main__":
    unittest.main()
