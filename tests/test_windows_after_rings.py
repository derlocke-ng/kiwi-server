"""Maintenance windows after the Tang servers' (lib/kiwiserver/windows.py; backlog 75, the owner's yes of 13 Dec 2026):
a machine without its own updates.time starts after the windows of the machines that run its Tang servers; its own
time is kept, with a warning; chains in order, a cycle kept as set with the warning, past midnight into the next day."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
os.environ["KIWI_SERVER_HOME"] = ROOT

from kiwiserver import config, form, pieces, targets, ui, windows  # noqa: E402
from kiwiserver.targets import coreos  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+windows+test+key+0000000000000000000000000000 test@kiwi"


def tang(*rings, **more):
    """A machine that runs the Tang servers `rings` (the tang module)."""
    return dict({"node": {"modules": ["tang"], "tang": {"rings": {r: str(7500 + i) for i, r in enumerate(rings)}}}}, **more)


def opened_by(*rings, **more):
    """A machine whose disk those Tang servers unlock at boot."""
    return dict({"unlock": {"rings": list(rings), "threshold": 1}}, **more)


class TestWindowsAfterRings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-windows-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fleet(self, hosts, **defaults):
        d = {"target": "debian", "role": "node", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
             "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [KEY]}}
        d.update(defaults)
        self.data = {"defaults": d, "hosts": hosts}
        return config.Fleet(os.path.join(self.tmp, "fleet.yaml"), self.data)

    def window(self, f, name):
        return pieces.window_of(f.hosts[name].updates())

    def warnings(self, f, name):
        h = f.hosts[name]
        h.validate(None)
        return h.warnings

    def test_a_machine_starts_after_its_tang_servers_machines_window(self):
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home")})
        self.assertEqual(self.window(f, "papaya"), "Sun@03:30+90")          # the Tang server's machine: as set
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")            # its window's end, 05:00, and 30 minutes
        lime = f.hosts["lime"]
        self.assertEqual(windows.why(windows.of(lime)), "After papaya's maintenance window: its Tang server runs there")
        self.assertEqual(windows.words(lime.updates()), "Sunday from 05:30")
        self.assertEqual(self.warnings(f, "lime"), [])
        # what restarts it follows: its timer, its window script, Zincati, its machine agent's window
        self.assertIn("05:30", targets.on_calendar(lime.updates()["days"], lime.updates()["time"]))
        self.assertIn("${at:-05:30}", targets.window_restart_sh(lime))
        self.assertIn('start_time = "05:30"', coreos.zincati_config(lime))
        # the settings as written are untouched: only the window it keeps moved
        self.assertEqual(lime.cfg["updates"]["time"], "03:30")

    def test_its_own_time_is_kept_and_a_warning_says_it_overlaps(self):
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home", updates={"time": "04:00"}),
                        "quince": opened_by("home", updates={"time": "05:30"})})
        self.assertEqual(self.window(f, "lime"), "Sun@04:00+90")
        self.assertEqual(windows.why(windows.of(f.hosts["lime"])), "")
        self.assertEqual(self.warnings(f, "lime"), ["restarts while papaya may restart, where its Tang server home runs: their "
                                                    "maintenance windows overlap (updates.time)"])
        self.assertEqual(self.window(f, "quince"), "Sun@05:30+90")          # after papaya's (and its 30 minutes): no warning
        self.assertEqual(self.warnings(f, "quince"), [])

    def test_a_chain_is_worked_out_in_order(self):
        # a's window is its own (03:30 to 05:00); b's Tang server unlocks c, a's unlocks b; the network's time is 05:00
        f = self.fleet({"a": tang("a", updates={"time": "03:30"}), "b": tang("b", unlock={"rings": ["a"], "threshold": 1}),
                        "c": opened_by("b")}, updates={"time": "05:00"})
        self.assertEqual(self.window(f, "a"), "Sun@03:30+90")
        self.assertEqual(self.window(f, "b"), "Sun@05:30+90")
        self.assertEqual(self.window(f, "c"), "Sun@07:30+90")               # after b's window as b keeps it
        self.assertEqual(windows.why(windows.of(f.hosts["c"])), "After b's maintenance window: its Tang server runs there")

    def test_machines_that_unlock_each_others_disks_keep_their_times_with_a_warning(self):
        f = self.fleet({"x": tang("x", unlock={"rings": ["y"], "threshold": 1}),
                        "y": tang("y", unlock={"rings": ["x"], "threshold": 1})})
        self.assertEqual((self.window(f, "x"), self.window(f, "y")), ("Sun@03:30+90", "Sun@03:30+90"))
        self.assertEqual(self.warnings(f, "x"), ["restarts while y may restart, where its Tang server y runs: their maintenance "
                                                 "windows overlap, and they unlock each other's disks (updates.time on one of them)"])
        self.assertIn("they unlock each other's disks", self.warnings(f, "y")[0])
        # a time of its own for one of them settles it: the other starts after it
        f = self.fleet({"x": tang("x", unlock={"rings": ["y"], "threshold": 1}, updates={"time": "03:30"}),
                        "y": tang("y", unlock={"rings": ["x"], "threshold": 1})})
        self.assertEqual((self.window(f, "x"), self.window(f, "y")), ("Sun@03:30+90", "Sun@05:30+90"))
        self.assertEqual((self.warnings(f, "x"), self.warnings(f, "y")), ([], []))

    def test_past_midnight_it_moves_into_the_next_day(self):
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home")}, updates={"days": ["Sun"], "time": "23:00"})
        self.assertEqual(self.window(f, "lime"), "Mon@01:00+90")
        self.assertEqual(windows.words(f.hosts["lime"].updates()), "Monday from 01:00")
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home")}, updates={"days": ["Sat", "Sun"], "time": "23:30"})
        self.assertEqual(self.window(f, "lime"), "Sun,Mon@01:30+90")         # each of its days moves along
        # every day (no days): still every day, later
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home")}, updates={"days": [], "time": "23:30"})
        self.assertEqual((f.hosts["lime"].updates()["days"], f.hosts["lime"].updates()["time"]), ([], "01:30"))
        self.assertEqual(windows.words(f.hosts["lime"].updates()), "every day from 01:30")

    def test_without_rings_nothing_moves(self):
        f = self.fleet({"papaya": tang("home"), "plain": {},
                        "operator": opened_by("operator"),                  # a Tang server no machine runs (the operator's)
                        "asks": {"unlock": {"rings": ["home"], "threshold": 1, "opens": "by-a-person"}},
                        "off": opened_by("home", updates={"enabled": False})})
        for name in ("plain", "operator", "asks"):
            self.assertEqual(self.window(f, name), "Sun@03:30+90", name)
            self.assertEqual(self.warnings(f, name), [], name)
        self.assertEqual(self.window(f, "off"), "-")

    def test_a_tang_servers_machine_on_another_day_moves_nothing(self):
        f = self.fleet({"papaya": tang("home", updates={"days": ["Sat"]}), "lime": opened_by("home")})
        self.assertEqual((self.window(f, "papaya"), self.window(f, "lime")), ("Sat@03:30+90", "Sun@03:30+90"))
        self.assertEqual(self.warnings(f, "lime"), [])
        # a machine whose updates are off never restarts in a window: nothing to wait for
        f = self.fleet({"papaya": tang("home", updates={"enabled": False}), "lime": opened_by("home")})
        self.assertEqual(self.window(f, "lime"), "Sun@03:30+90")

    def test_its_switch_and_every_tang_servers_machine_count(self):
        f = self.fleet({"papaya": tang("home"), "medlar": tang("own", updates={"time": "05:30"}),
                        "lime": {"unlock": {"rings": ["home"], "threshold": 1, "switch": "own"}}})
        self.assertEqual(self.window(f, "lime"), "Sun@07:30+90")            # after medlar's, which starts after papaya's
        self.assertEqual(windows.why(windows.of(f.hosts["lime"])),
                         "After the maintenance windows of papaya and medlar: its Tang servers run there")

    def test_another_time_zone_is_compared_in_winter_and_summer(self):
        # papaya keeps UTC: its 03:30 to 05:00 is 04:30 to 06:00 in Berlin in winter, 05:30 to 07:00 in summer
        f = self.fleet({"papaya": tang("home", timezone="UTC"), "lime": opened_by("home")})
        self.assertEqual(self.window(f, "lime"), "Sun@07:30+90")

    def test_the_settings_form_and_the_page_say_why(self):
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home"), "quince": opened_by("home", updates={"time": "04:00"})})
        self.assertEqual(windows.from_data(self.data)["lime"]["updates"], windows.of(f.hosts["lime"])["updates"])
        schema = {"roles": [], "modules": []}

        def time_field(host):
            return next(x for g in form.groups(schema, ["debian"], self.data, host) for x in g["fields"]
                        if x["path"] == ["updates", "time"])
        self.assertEqual(time_field("lime")["help"], "HH:MM local time. Its window now: Sunday from 05:30. After papaya's "
                                                     "maintenance window: its Tang server runs there")
        self.assertIn("It restarts while papaya may restart, where its Tang server home runs", time_field("quince")["help"])
        self.assertEqual(time_field("papaya")["help"], "HH:MM local time")
        # the page's Settings say the machine's warning, as Kiwi Server's banner does; after Save what was saved
        f.hosts["quince"].validate(None)
        said = ui.settings_saved("quince", None, True, "", f.hosts["quince"].warnings[0])[0]["rows"][0]
        self.assertEqual((said["title"], said["sub"], said["info"]), ("Restarts while papaya may restart", "Where its Tang server "
                                                                      "home runs", "Their maintenance windows overlap (updates.time)"))
        self.assertNotIn("Restarts", str(ui.settings_saved("quince", "1", True, "", f.hosts["quince"].warnings[0])))


if __name__ == "__main__":
    unittest.main()
