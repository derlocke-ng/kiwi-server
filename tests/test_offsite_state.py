"""How a backup server's last offsite copy ended, and how full its offsite host is (backlog 472): read from its offsite-state,
said on its Backups row, and a problem (so a notification) only when a person has to act."""
import unittest

from kiwiserver import facts, health, ui

BASE = "now=1000\napplied=x\nos=Debian GNU/Linux 13 (trixie)\nclock=yes\nuptime=99999\nbackup_store=/srv 1000000\nbackup_offsite=900\n"
GIB = 1 << 30


def machine(state):
    return facts.parse(BASE + "backup_offsite_state=%s\n" % state, local_now=1000)


def row(state, until="07:00"):
    f = machine(state)
    return ui.offsite_row({"name": "papaya", "facts": f, "offsite": {"place": "dav.example.org", "time": "05:30", "until": until}})


def keys(state):
    return [p["key"] for p in facts.assess(machine(state), now=1000)[1] if p["key"].startswith("offsite")]


class TestOffsiteState(unittest.TestCase):
    def test_the_line_backup_offsite_writes_is_read(self):
        run = machine("result=clock at=950 copied=%d total=%d used=%d size=%d networks=3 until=07:00" % (34 * GIB, 61 * GIB, 41 * GIB, 50 * GIB))
        self.assertEqual(run["backup_store"]["offsite"]["run"], {"result": "clock", "at": 950, "copied": 34 * GIB, "total": 61 * GIB,
                                                                 "used": 41 * GIB, "size": 50 * GIB, "networks": 3})
        self.assertNotIn("run", machine("result=whatever")["backup_store"]["offsite"])
        self.assertIsNone(facts.offsite_run("garbage"))
        self.assertIsNone(machine("result=done copied= total=")["backup_store"]["offsite"]["run"]["copied"])

    def test_ended_by_the_clock_is_no_problem_and_says_what_is_left(self):
        r = row("result=clock copied=%d total=%d used=%d size=%d networks=3" % (34 * GIB, 61 * GIB, 41 * GIB, 50 * GIB))
        self.assertEqual(r["sub"], "Copied 34.0 of 61.0 GiB · rest next night")
        self.assertNotIn("dot", r)
        self.assertEqual(r["info"], ui.OFFSITE_HOLDS + " Offsite host: 41.0 of 50.0 GiB used.")      # the two numbers apart
        self.assertEqual(keys("result=clock used=1 size=10"), [])

    def test_up_to_date_says_how_full_the_offsite_host_is(self):
        r = row("result=done copied=5 total=5 used=%d size=%d networks=3" % (20 * GIB, 50 * GIB))
        self.assertEqual((r["sub"], r["dot"]), ("Up to date · Offsite host: 20.0 of 50.0 GiB used", "ok"))
        self.assertEqual(r["info"], ui.OFFSITE_HOLDS + " Nightly 05:30–07:00.")
        self.assertEqual(row("result=done used=%d networks=3" % (3 * GIB))["sub"], "Up to date · Offsite host: 3.0 GiB used")   # (no size known)

    def test_nearly_full_is_a_warning_and_one_problem_whatever_the_number(self):
        r = row("result=done used=%d size=%d" % (46 * GIB, 50 * GIB))
        self.assertEqual(r["dot"], "warn")
        self.assertEqual(keys("result=done used=%d size=%d" % (46 * GIB, 50 * GIB)), ["offsite-nearly-full"])
        self.assertEqual(keys("result=done used=%d size=%d" % (44 * GIB, 50 * GIB)), [])
        one, two = (facts.assess(machine("result=done used=%d size=%d" % (u * GIB, 100 * GIB)), now=1000)[1] for u in (91, 93))
        self.assertEqual(health._key(one[-1]["text"]), health._key(two[-1]["text"]))     # (one notification, not one each night)

    def test_a_full_offsite_host_is_bad_and_a_problem(self):
        r = row("result=full used=%d size=%d" % (49 * GIB, 50 * GIB))
        self.assertEqual((r["sub"], r["dot"]), ("Offsite host full: copy stopped", "bad"))
        self.assertEqual(keys("result=full used=1 size=10"), ["offsite-full"])

    def test_no_network_backup_there_yet_is_said(self):
        r = row("result=done used=1 networks=0")
        self.assertNotIn(ui.OFFSITE_HOLDS, r["info"])
        self.assertTrue(r["info"].startswith("All backups. The newest network backups go there at its next copy."), r["info"])

    def test_no_run_yet_and_no_window(self):
        self.assertEqual(ui.offsite_row({"name": "papaya", "facts": {}, "offsite": {"place": "dav.example.org", "time": "05:30", "until": ""}})["sub"],
                         "Nightly at 05:30 to dav.example.org")

    def test_every_line_fits(self):
        for state in ("result=clock copied=%d total=%d" % (999 * GIB, 1023 * GIB), "result=done used=%d size=%d" % (999 * GIB, 1000 * GIB),
                      "result=failed used=%d size=%d" % (999 * GIB, 1000 * GIB), "result=full"):
            r = row(state)
            self.assertLessEqual(len(r["sub"]), ui.TEXT_LIMITS["sub"], r["sub"])
            self.assertTrue(r["info"].startswith(ui.OFFSITE_HOLDS), r["info"])           # (what it holds, first, always)

    def test_sizes_in_the_unit_of_the_larger(self):
        self.assertEqual(ui.size_of(512 << 20, 2 * GIB), "0.5 of 2.0 GiB")
        self.assertEqual(ui.size_of(5 << 10, 700 << 10), "5 of 700 KiB")


if __name__ == "__main__":
    unittest.main()
