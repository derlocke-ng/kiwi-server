"""Every time a person reads is in the network's time zone (defaults.timezone), said by util.at. The control node's container
runs in UTC: a restart of 09:32 stood at 08:32 in its own job, a desktop's jobs and the SCIM token's date did the same."""
import datetime
import glob
import os
import re
import shutil
import tempfile
import time
import unittest
from unittest import mock

from kiwiserver import asleep, cli, control as controlmod, facts, incident, timeline, ui, util, wipe

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AT = 1797755569                 # 20 Dec 2026, 08:32:49 UTC; in Auckland it is 21:32:49, in Kiritimati the 20th, 22:32:49
LATE = 1797764400               # 11:00 UTC: past midnight in Auckland, the 21st

# what is written for a program to read, or names a file: (module, a piece of the line) and why
STAMPS = (("ai.py", "", "the benchmark's own file"),
          ("cli.py", "day = time.strftime", "the folder of a removed machine's secrets"),
          ("cli.py", "exports, time.strftime", "an export's file name, sorted by it"),
          ("cli.py", "datetime.timezone.utc", "a machine's journal, handed on with its zone"),
          ("cli.py", '"%Y-%m-%dT%H:%M:%S%z"), "user"', "the audit log, with its zone, as control.py writes it"),
          ("config.py", "day, n = time.strftime", "the folder of a password that is set aside in the secret store"),
          ("control.py", "%z", "the audit log, with its zone"),
          ("control.py", "%Y%m%d-%H%M%S-", "a job's id"),
          ("control.py", 'sn["time"][:16]', "one backup's snapshots on several servers, by their minute"),
          ("mediaexpiry.py", '"%Y-%m-%dT%H:%M:%S%z"), "user"', "the audit log, with its zone, as control.py writes it"),
          ("pieces.py", "zone).date()", "the maintenance window, in its machine's zone"),
          ("pieces.py", "zone) != local", "the maintenance window, in its machine's zone"),
          ("machinekey.py", "%z", "a rotation's record, with its zone"),
          ("rotate.py", "%z", "a rotation's record, with its zone"),
          ("store.py", "hybrid key", "a comment in the key's file"),
          ("store.py", "secrets.left-", "a folder's name"),
          ("util.py", "zone())", "the helper"),
          ("kiwi-server-gui", "audit-documents", "a file name"),
          ("kiwi-server-gui", 'sn["time"][:16]', "one backup's snapshots on several servers, by their minute"))


class TestNetworkTimes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(util.network_zone, util._network["path"])
        self.path = os.path.join(self.tmp, "fleet.yaml")
        self.zone("Pacific/Auckland")

    def zone(self, name):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("defaults: {%s}\n" % ("timezone: %s" % name if name else "domain: example.org"))
        util.network_zone(self.path)

    def test_the_networks_zone_and_a_change_of_it(self):
        self.assertEqual(util.at(AT, "%H:%M:%S"), "21:32:49")
        self.zone("Europe/Berlin")
        self.assertEqual(util.at(AT), "09:32")

    def test_a_closed_store_keeps_the_zone(self):
        util.at(AT)
        os.remove(self.path)            # the secret store closed: the network's file is gone from memory
        self.assertEqual(util.at(AT), "21:32")

    def test_without_a_zone_it_is_this_computers(self):
        for name in ("", "Nowhere/None"):
            self.zone(name)
            self.assertEqual(util.at(AT), time.strftime("%H:%M", time.localtime(AT)))
        util.network_zone(None)
        self.assertEqual(util.at(AT), time.strftime("%H:%M", time.localtime(AT)))

    def test_the_shared_places(self):
        self.assertEqual(ui.checked_line({"checked": AT}), "checked 21:32:49")
        self.assertEqual(ui.clock_at(AT, AT - 3600), "21:32")
        self.assertEqual(ui.clock_at(LATE, AT), "tomorrow 00:00")           # the same day in UTC
        jobs = ui.desktop_jobs({"orders": [{"what": "update", "at": AT, "state": "ok"}]})
        self.assertIn("20 Dec 21:32", str(jobs))
        self.assertIn("Made 21 Dec 2026 by pixel", str(ui.scim_place({"url": "https://c.example.org", "made": {"made": LATE, "by": "pixel"}})))

    def test_stored_times(self):
        self.assertEqual(timeline.said_at("2026-12-20T08:32:49+0000"), "2026-12-20 21:32")
        self.assertEqual(timeline.said_at("2026-12-20T08:32:49.123456789Z", "%Y-%m-%d"), "2026-12-20")
        self.assertEqual(timeline.said_at("2026-12-20T21:32:49"), "2026-12-20 21:32")      # no zone in it: the network's
        self.assertEqual((timeline.said_at(None), timeline.said_at("?")), ("", "?"))

    def test_the_day_of_a_server_snapshot(self):
        server = {"disks": [], "snapshots": [{"name": "before", "id": "a", "at": "2026-12-20T14:00:00Z"}, {"name": "old", "id": "b", "at": ""}]}
        self.assertEqual([x["at"] for x in wipe.provider_rows(server)], ["2026-12-21", ""])        # (past midnight in Auckland)

    def test_the_timeline_by_the_networks_days(self):
        items = timeline.merge(log=[{"time": "2026-12-20T11:00:00+0000", "user": "pixel", "what": "login"},
                                    {"time": "2026-12-20T08:32:49+0000", "user": "pixel", "what": "login"}])
        self.assertEqual([(day, [timeline.clock(i) for i in got]) for day, got in timeline.by_day(items, LATE + 60)],
                         [("Today", ["00:00"]), ("Yesterday", ["21:32"])])

    def test_an_incidents_period_is_typed_in_it(self):
        self.assertEqual(incident.parse_time("2026-12-20 21:32"), AT - 49)
        self.assertIn("2026-12-20 21:32", incident.report([], AT, AT + 60, "en"))

    def test_what_a_machine_reports(self):
        _state, problems, notes = facts.assess({"runbook": [{"at": AT, "what": "nginx: restarted"}], "clock_back": {"at": AT, "by": 3600}}, now=AT)
        self.assertIn("the runbook, 21:32: nginx: restarted", notes)
        self.assertTrue(any("at 21:32: until 22:32" in p["text"] for p in problems), problems)

    def test_a_sleep_window_is_the_machines(self):
        class Now(datetime.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls.fromtimestamp(AT, tz)
        host = mock.Mock(cfg={"timezone": "Pacific/Auckland", "asleep": {"from": "21:00", "until": "22:00"}})
        with mock.patch.object(asleep.datetime, "datetime", Now):
            self.assertTrue(asleep.now_asleep(host))
            host.cfg["timezone"] = "Europe/Berlin"          # 09:32 there
            self.assertFalse(asleep.now_asleep(host))

    def test_the_control_service_and_a_command_set_it(self):
        util.network_zone(None)
        c = controlmod.Control(self.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        self.assertEqual(c._clock(AT), "21:32:49")
        util.network_zone(None)
        self.assertEqual(cli.main(["access", self.path, "--porcelain"]) in (0, 1), True)
        self.assertEqual(util._network["path"], self.path)

    def test_no_time_is_made_beside_it(self):
        """A time made with the clock of the computer it runs on (localtime, strftime without a zone), or cut out of a stored
        one: util.at and timeline.said_at are for that. What no person reads is in STAMPS, each with its reason."""
        made = re.compile(r"\blocaltime\(|\bfromtimestamp\(|\btime\.strftime\(|\btime\.ctime\(|datetime\.now\(\)|\bmktime\("
                          r"|\[:1[069]\]\s*(?:\.|\|)\s*replace\(.T.|\"\]\[:1[069]\]"
                          r"|\b(?:at|begun|last|since|time)(?: or \"\"\))?\[:1[069]\]")
        found, used = [], set()
        for path in sorted(glob.glob(os.path.join(HERE, "lib/kiwiserver/*.py"))) + [os.path.join(HERE, "gui/kiwi-server-gui")]:
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    if not made.search(line) or "gmtime" in line:
                        continue
                    why = next((s for s in STAMPS if s[0] == name and s[1] in line), None)
                    used.add(why)
                    if not why:
                        found.append("%s:%d: %s" % (name, n, line.strip()[:120]))
        self.assertEqual(found, [])
        self.assertEqual([s for s in STAMPS if s not in used], [], "no line of theirs is left")


if __name__ == "__main__":
    unittest.main()
