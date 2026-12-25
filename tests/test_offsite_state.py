"""How a backup server's last offsite copy ended, and how full its offsite host is (backlog 472): read from its offsite-state,
said on its Backups row, and a problem (so a notification) only when a person has to act."""
import unittest

from kiwiserver import facts, health, ui

BASE = "now=1000\napplied=x\nos=Debian GNU/Linux 13 (trixie)\nclock=yes\nuptime=99999\nbackup_store=/srv 1000000\nbackup_offsite=900\n"
GIB = 1 << 30


def machine(state):
    return facts.parse(BASE + "backup_offsite_state=%s\n" % state, local_now=1000)


def row(state, until="07:00", now=1000):
    f = machine(state)
    return ui.offsite_row({"name": "papaya", "facts": f, "offsite": {"place": "dav.example.org", "time": "05:30", "until": until}}, now=now)


def keys(state):
    return [p["key"] for p in facts.assess(machine(state), now=1000)[1] if p["key"].startswith("offsite")]


class TestOffsiteState(unittest.TestCase):
    def test_the_line_backup_offsite_writes_is_read(self):
        run = machine("result=clock at=950 copied=%d total=%d used=%d size=%d networks=3 until=07:00" % (34 * GIB, 61 * GIB, 41 * GIB, 50 * GIB))
        self.assertEqual(run["backup_store"]["offsite"]["run"], {"result": "clock", "at": 950, "copied": 34 * GIB, "total": 61 * GIB,
                                                                 "used": 41 * GIB, "size": 50 * GIB, "networks": 3, "complete": None,
                                                                 "begun": None, "network": None})
        self.assertNotIn("run", machine("result=whatever")["backup_store"]["offsite"])
        self.assertIsNone(facts.offsite_run("garbage"))
        self.assertIsNone(machine("result=done copied= total=")["backup_store"]["offsite"]["run"]["copied"])

    def test_ended_by_the_clock_is_no_problem_and_says_what_is_left(self):
        r = row("result=clock copied=%d total=%d used=%d size=%d networks=3" % (34 * GIB, 61 * GIB, 41 * GIB, 50 * GIB))
        self.assertEqual((r["sub"], r["dot"]), ("Copied 34.0 of 61.0 GiB · rest next night", "ok"))   # (a dot as the others: the text in line)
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

    def test_a_copy_that_was_not_complete_for_days_is_said_and_after_a_week_warned(self):
        """A store that grows faster than its window: every night "rest next night", and the new backups never get there (the
        manager's reading of #467)."""
        day, now = 86400, 30 * 86400
        clock = "result=clock copied=%d total=%d networks=3 complete=%d begun=%d"
        r = row(clock % (34 * GIB, 61 * GIB, now - day // 2, 1), now=now)                 # (last night's: nothing more)
        self.assertEqual((r["sub"], r["dot"]), ("Copied 34.0 of 61.0 GiB · rest next night", "ok"))
        r = row(clock % (34 * GIB, 61 * GIB, now - 3 * day, 1), now=now)
        self.assertEqual((r["sub"], r["dot"]), ("Copied 34.0 of 61.0 GiB · Last complete: 3 days ago", "ok"))
        r = row(clock % (34 * GIB, 61 * GIB, now - 8 * day, 1), now=now)
        self.assertEqual((r["sub"], r["dot"]), ("Copied 34.0 of 61.0 GiB · Last complete: 8 days ago", "warn"))
        self.assertLessEqual(len(r["sub"]), ui.TEXT_LIMITS["sub"])
        r = row("result=clock copied=1 total=9 begun=%d" % (now - 3 * day), now=now)        # (a first copy still on its way)
        self.assertEqual(r["sub"], "Copied 1 of 9 KiB · Not complete yet".replace("1 of 9 KiB", ui.size_of(1, 9)))
        r = row("result=failed complete=%d" % (now - 2 * day), now=now)
        self.assertIn("Last complete: 2 days ago.", r["info"])
        late = lambda state: [p for p in facts.assess(machine(state), now=now)[1] if p["key"] == "offsite-behind"]     # noqa: E731
        self.assertEqual(late(clock % (1, 2, now - 6 * day, 1)), [])
        one, two = late(clock % (1, 2, now - 8 * day, 1)), late(clock % (1, 2, now - 9 * day, 1))
        self.assertEqual((one[0]["level"], one[0]["line"]), ("warn", "Not complete for 8 days"))
        self.assertEqual(health._key(one[0]["text"]), health._key(two[0]["text"]))       # (one notification, not one each night)
        self.assertEqual(len(late("result=failed begun=%d" % (now - 8 * day))), 1)       # (never complete: since its first run)
        self.assertEqual(late("result=full complete=%d" % (now - 8 * day)), [])          # (full says it already)
        self.assertEqual(late("result=done complete=%d" % now), [])

    def test_a_copy_without_the_newest_network_backup_is_not_up_to_date(self):
        """The store's copy whole, the network backup not there: the offsite host alone does not bring the network back (a
        review of #467: it said "Up to date")."""
        r = row("result=done used=1 networks=0 network=missing")
        self.assertEqual((r["sub"], r["dot"]), ("Up to date but for the network backup", "warn"))
        self.assertEqual(keys("result=done network=missing"), ["offsite-network"])
        self.assertEqual(keys("result=done network=ok"), [])
        self.assertEqual(keys("result=done network=none"), [])
        self.assertIsNone(facts.offsite_run("result=done network=whatever")["network"])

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
