"""Maintenance windows by role and app (lib/kiwiserver/windows.py; backlog 481): a machine that runs an app with a warm
standby (keep_ready) and has no updates.time of its own starts after the windows of its standbys' machines and of the
control node; a person's own time is kept, with a warning (a title and a line on its Updates row); two machines that keep
each other's apps: the one named first keeps its time; with a Tang server's reason in the cycle the Tang server wins; Tang
alone as before (tests/test_windows_after_rings.py)."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

from kiwi_test import checkout as setUpModule, own_network  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import cli, config, pieces, targets, windows  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+windows+test+key+0000000000000000000000000000 test@kiwi"
CONTROL = {"node": {"modules": ["control"]}}


def runs(*apps, **more):
    """A machine that runs `apps` (its node block)."""
    return dict({"node": {"modules": list(apps)}}, **more)


def ready(standbys, **more):
    """A machine whose apps have warm standbys: {app: machine}."""
    return dict(runs(*standbys, keep_ready=dict(standbys)), **more)


def tang(*rings, **more):
    return dict({"node": {"modules": ["tang"], "tang": {"rings": {r: str(7500 + i) for i, r in enumerate(rings)}}}}, **more)


def opened_by(*rings, **more):
    return dict({"unlock": {"rings": list(rings), "threshold": 1}}, **more)


class TestWindowsByRole(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-windows-role-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        own_network(self)

    def fleet(self, hosts, **defaults):
        d = {"target": "debian", "role": "node", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
             "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [KEY]}}
        d.update(defaults)
        self.data = {"defaults": d, "hosts": hosts}
        return config.Fleet(os.path.join(self.tmp, "fleet.yaml"), self.data)

    def window(self, f, name):
        return pieces.window_of(f.hosts[name].updates())

    def why(self, f, name):
        return windows.why(windows.of(f.hosts[name]))

    def warnings(self, f, name):
        h = f.hosts[name]
        h.validate(None)
        return h.warnings

    def test_it_starts_after_its_standbys_machine_and_the_control_node(self):
        f = self.fleet({"papaya": CONTROL, "kumquat": {}, "medlar": ready({"git": "kumquat"})})
        self.assertEqual(self.window(f, "kumquat"), "Sun@03:30+90")
        self.assertEqual(self.window(f, "papaya"), "Sun@03:30+90")
        self.assertEqual(self.window(f, "medlar"), "Sun@05:30+90")          # 05:00, their end, and 30 minutes
        self.assertEqual(self.why(f, "medlar"), "After the maintenance windows of kumquat and papaya: the warm standby of git "
                                                "and the control node run there")
        self.assertEqual((self.warnings(f, "medlar"), windows.of(f.hosts["medlar"])["overlap"]), ([], None))
        # what restarts it follows, and the fleet file is as written
        medlar = f.hosts["medlar"]
        self.assertIn("05:30", targets.on_calendar(medlar.updates()["days"], medlar.updates()["time"]))
        self.assertIn("${at:-05:30}", targets.window_restart_sh(medlar))
        self.assertEqual(medlar.cfg["updates"]["time"], "03:30")

    def test_the_row_says_why_with_one_machine(self):
        # the standby is the control node itself; without a control node the standby's machine alone
        f = self.fleet({"kumquat": CONTROL, "medlar": ready({"git": "kumquat"})})
        self.assertEqual(self.why(f, "medlar"), "After kumquat's maintenance window: the warm standby of git and the control "
                                                "node run there")
        f = self.fleet({"kumquat": {}, "medlar": ready({"git": "kumquat"})})
        self.assertEqual(self.window(f, "medlar"), "Sun@05:30+90")
        self.assertEqual(self.why(f, "medlar"), "After kumquat's maintenance window: the warm standby of git runs there")
        f = self.fleet({"kumquat": {}, "medlar": ready({"git": "kumquat", "onion": "kumquat"})})
        self.assertEqual(self.why(f, "medlar"), "After kumquat's maintenance window: the warm standbys of git and onion run there")

    def test_its_length_stays(self):
        f = self.fleet({"kumquat": {}, "medlar": ready({"git": "kumquat"})}, updates={"length_minutes": 60})
        self.assertEqual(self.window(f, "medlar"), "Sun@05:00+60")          # 03:30 + 60, and 30 minutes
        f = self.fleet({"kumquat": {}, "medlar": ready({"git": "kumquat"})})
        self.assertEqual(f.hosts["medlar"].updates()["length_minutes"], 90)

    def test_neither_may_restart_in_the_apps_window(self):
        # kumquat's own window begins in the middle of what would be medlar's: medlar goes after it, not before
        f = self.fleet({"kumquat": {"updates": {"time": "04:00"}}, "medlar": ready({"git": "kumquat"})})
        self.assertEqual(self.window(f, "medlar"), "Sun@06:00+90")
        # a standby whose window ends just before the app's begins, 30 minutes before, moves nothing
        f = self.fleet({"kumquat": {"updates": {"time": "01:30"}}, "medlar": ready({"git": "kumquat"})})
        self.assertEqual(self.window(f, "medlar"), "Sun@03:30+90")
        self.assertEqual(self.why(f, "medlar"), "")

    def test_every_standby_counts_not_one_of_them(self):
        # (with Tang servers one of two that answers is enough: here every one of them must be up)
        f = self.fleet({"kumquat": {}, "lychee": {"updates": {"time": "05:30"}}, "medlar": ready({"git": "kumquat", "vault": "lychee"})})
        self.assertEqual(self.window(f, "medlar"), "Sun@07:30+90")
        self.assertEqual(self.why(f, "medlar"), "After the maintenance windows of kumquat and lychee: the warm standbys of git "
                                                "and vault run there")

    def test_the_control_node_moves_only_for_its_own_reasons(self):
        # it keeps its window although others need its word; they come after it
        f = self.fleet({"papaya": CONTROL, "medlar": ready({"git": "kumquat"}), "kumquat": {}, "quince": ready({"vault": "kumquat"})})
        self.assertEqual(self.window(f, "papaya"), "Sun@03:30+90")
        self.assertEqual((self.window(f, "medlar"), self.window(f, "quince")), ("Sun@05:30+90", "Sun@05:30+90"))
        # its own app with a warm standby moves it, and whoever needs its word comes after its window as it keeps it
        f = self.fleet({"papaya": dict(CONTROL, node={"modules": ["control", "vault"]}, keep_ready={"vault": "lychee"}),
                        "lychee": {}, "medlar": ready({"git": "kumquat"}), "kumquat": {}})
        self.assertEqual(self.window(f, "papaya"), "Sun@05:30+90")
        self.assertEqual(self.why(f, "papaya"), "After lychee's maintenance window: the warm standby of vault runs there")
        self.assertEqual(self.window(f, "medlar"), "Sun@07:30+90")
        # a machine without an app with a warm standby does not wait for the control node
        f = self.fleet({"papaya": CONTROL, "kumquat": {}})
        self.assertEqual(self.window(f, "kumquat"), "Sun@03:30+90")

    def test_its_own_time_is_kept_with_a_warning_of_a_title_and_a_line(self):
        # (kumquat with a time of its own too: else it leaves medlar's window, test_the_standbys_machine_leaves_...)
        f = self.fleet({"kumquat": {"updates": {"time": "03:30"}}, "medlar": ready({"git": "kumquat"}, updates={"time": "04:00"})})
        self.assertEqual(self.window(f, "medlar"), "Sun@04:00+90")
        self.assertEqual(self.why(f, "medlar"), "")
        self.assertEqual(self.warnings(f, "medlar"), ["restarts while kumquat may restart, where the warm standby of git runs: "
                                                      "their maintenance windows overlap (updates.time)"])
        self.assertEqual(windows.of(f.hosts["medlar"])["overlap"],
                         {"title": "Maintenance windows overlap", "line": "kumquat restarts then too: git's warm standby", "info": ""})
        # the control node's word: the line says it; where who and why do not fit, the why is behind the ⓘ
        f = self.fleet({"papaya": CONTROL, "medlar": ready({"git": "kumquat"}, updates={"time": "04:00"}), "kumquat": {"updates": {"time": "09:00"}}})
        self.assertEqual(windows.of(f.hosts["medlar"])["overlap"]["line"], "papaya restarts then too: the control node")
        f = self.fleet({"papaya": CONTROL, "medlar": ready({"git": "kumquat"}, updates={"time": "04:00"}), "kumquat": {"updates": {"time": "03:30"}}})
        over = windows.of(f.hosts["medlar"])["overlap"]
        self.assertEqual(over, {"title": "Maintenance windows overlap", "line": "kumquat and papaya restart then too",
                                "info": "The warm standby of git and the control node run there"})
        # the Tang servers' warning has the same form, with its own why
        f = self.fleet({"papaya": tang("home"), "lime": opened_by("home", updates={"time": "04:00"})})
        self.assertEqual(windows.of(f.hosts["lime"])["overlap"],
                         {"title": "Maintenance windows overlap", "line": "papaya restarts then too: its Tang server home", "info": ""})
        # every text within the look's lengths: a title of three words, a line of 50 characters, an ⓘ of 140
        self.assertLessEqual(len(over["title"].split()), 3)
        self.assertLessEqual(len(over["line"]), 50)
        self.assertLessEqual(len(over["info"]), 140)
        long = self.fleet({"a-very-long-machine-name": {"updates": {"time": "03:30"}}, "another-long-machine-name": {"updates": {"time": "03:30"}},
                           "m": ready({"git": "a-very-long-machine-name", "vault": "another-long-machine-name"}, updates={"time": "04:00"})})
        self.assertLessEqual(len(windows.of(long.hosts["m"])["overlap"]["line"]), 50)

    def test_two_machines_that_keep_each_others_apps(self):
        # the one named first in the fleet file keeps its time, the other starts after it
        f = self.fleet({"a": ready({"git": "b"}), "b": ready({"vault": "a"})})
        self.assertEqual((self.window(f, "a"), self.window(f, "b")), ("Sun@03:30+90", "Sun@05:30+90"))
        self.assertEqual(self.why(f, "b"), "After a's maintenance window: the warm standby of vault runs there")
        self.assertEqual((self.warnings(f, "a"), self.warnings(f, "b")), ([], []))
        f = self.fleet({"b": ready({"vault": "a"}), "a": ready({"git": "b"})})
        self.assertEqual((self.window(f, "b"), self.window(f, "a")), ("Sun@03:30+90", "Sun@05:30+90"))
        # three in a ring: the first one keeps its time; c starts after it, and b, which keeps a's git ready, does not
        # restart in a's window either: after c's (and a's)
        f = self.fleet({"a": ready({"git": "b"}), "b": ready({"vault": "c"}), "c": ready({"onion": "a"})})
        self.assertEqual([self.window(f, n) for n in "abc"], ["Sun@03:30+90", "Sun@07:30+90", "Sun@05:30+90"])
        self.assertEqual(self.why(f, "c"), "After a's maintenance window: the warm standby of onion runs there")
        self.assertEqual(self.why(f, "b"), "After the maintenance windows of a and c: the warm standby of vault and git run there")
        self.assertEqual([self.warnings(f, n) for n in "abc"], [[], [], []])
        # with a time of its own the second one keeps its time, and the first one, its reason dropped, says where they meet
        f = self.fleet({"a": ready({"git": "b"}), "b": ready({"vault": "a"}, updates={"time": "04:00"})})
        self.assertEqual((self.window(f, "a"), self.window(f, "b")), ("Sun@06:00+90", "Sun@04:00+90"))
        self.assertEqual(self.warnings(f, "a"), [])

    def test_a_pair_kept_as_set_where_they_meet_says_so(self):
        # a's reason is dropped (named first); b keeps a time of its own in a's window: both say where they meet
        f = self.fleet({"a": ready({"git": "b"}, updates={"time": "03:30"}), "b": ready({"vault": "a"}, updates={"time": "04:00"})})
        self.assertIn("their maintenance windows overlap (updates.time)", self.warnings(f, "a")[0])
        self.assertIn("where the warm standby of vault runs", self.warnings(f, "b")[0])

    def test_with_a_tang_server_in_the_cycle_the_tang_server_wins(self):
        # b's disk opens with a's Tang server (b after a); a's git has its warm standby on b (a after b): a keeps its time
        f = self.fleet({"a": tang("home", node={"modules": ["tang", "git"], "tang": {"rings": {"home": "7500"}}}, keep_ready={"git": "b"}),
                        "b": opened_by("home")})
        self.assertEqual((self.window(f, "a"), self.window(f, "b")), ("Sun@03:30+90", "Sun@05:30+90"))
        self.assertEqual(self.why(f, "b"), "After a's maintenance window: its Tang server and git run there")
        self.assertEqual(self.why(f, "a"), "")
        self.assertEqual((windows.of(f.hosts["a"])["roles"], self.warnings(f, "a"), self.warnings(f, "b")), ({}, [], []))
        # named the other way round: the same
        f = self.fleet({"b": opened_by("home"),
                        "a": tang("home", node={"modules": ["tang", "git"], "tang": {"rings": {"home": "7500"}}}, keep_ready={"git": "b"})})
        self.assertEqual((self.window(f, "a"), self.window(f, "b")), ("Sun@03:30+90", "Sun@05:30+90"))

    def test_tang_servers_alone_as_before(self):
        # machines that unlock each other's disks keep their times with the warning, an app with a standby elsewhere changes nothing
        hosts = {"x": tang("x", unlock={"rings": ["y"], "threshold": 1}), "y": tang("y", unlock={"rings": ["x"], "threshold": 1}),
                 "papaya": tang("home"), "lime": opened_by("home")}
        f = self.fleet(dict(hosts))
        before = {n: (self.window(f, n), self.why(f, n), self.warnings(f, n)) for n in hosts}
        self.assertEqual(before["lime"][:2], ("Sun@05:30+90", "After papaya's maintenance window: its Tang server runs there"))
        self.assertEqual((before["x"][0], before["y"][0]), ("Sun@03:30+90", "Sun@03:30+90"))
        self.assertIn("they unlock each other's disks", before["x"][2][0])
        f = self.fleet(dict(hosts, kumquat={"updates": {"days": ["Sat"]}}, medlar=ready({"git": "kumquat"}, updates={"days": ["Sat"]})))
        self.assertEqual({n: (self.window(f, n), self.why(f, n), self.warnings(f, n)) for n in hosts}, before)
        # no app reason anywhere in a network without warm standbys; the Tang warning has its title and line beside it
        plan = windows.plan(self.fleet(dict(hosts)).hosts)
        self.assertEqual({n: e["roles"] for n, e in plan.items()}, {n: {} for n in hosts})
        self.assertEqual((plan["lime"]["overlap"], plan["x"]["overlap"]["line"]), (None, "y restarts then too: its Tang server y"))

    def test_the_standbys_machine_leaves_the_apps_window_where_the_app_keeps_its_time(self):
        # (the outside review's B2) quince keeps a time of its own: medlar, which keeps vault ready, does not restart in its window
        # (it may begin where that window ends: no 30 minutes after it, as a Tang server's machine after a machine it unlocks)
        f = self.fleet({"quince": ready({"vault": "medlar"}, updates={"time": "03:30"}), "medlar": {}})
        self.assertEqual((self.window(f, "quince"), self.window(f, "medlar")), ("Sun@03:30+90", "Sun@05:00+90"))
        self.assertEqual(self.why(f, "medlar"), "After quince's maintenance window: vault runs there")
        self.assertEqual((self.warnings(f, "quince"), self.warnings(f, "medlar")), ([], []))
        # medlar moved for its Tang server onto quince's own 05:30: on, past quince's window too
        f = self.fleet({"tangbox": tang("r1"), "quince": ready({"vault": "medlar"}, updates={"time": "05:30"}), "medlar": opened_by("r1")})
        self.assertEqual((self.window(f, "quince"), self.window(f, "medlar")), ("Sun@05:30+90", "Sun@07:00+90"))
        self.assertEqual(self.why(f, "medlar"), "After the maintenance windows of tangbox and quince: its Tang server and vault run there")
        self.assertEqual((self.warnings(f, "quince"), self.warnings(f, "medlar")), ([], []))
        # in a Tang cycle quince keeps its time: medlar goes after it
        f = self.fleet({"quince": dict(tang("x", unlock={"rings": ["y"], "threshold": 1}), keep_ready={"vault": "medlar"}),
                        "y": tang("y", unlock={"rings": ["x"], "threshold": 1}), "medlar": {}})
        self.assertEqual((self.window(f, "quince"), self.window(f, "medlar")), ("Sun@03:30+90", "Sun@05:00+90"))
        # medlar with a time of its own stays, and says where they meet; the control node as the standby does not move either
        f = self.fleet({"quince": ready({"vault": "medlar"}, updates={"time": "03:30"}), "medlar": {"updates": {"time": "04:00"}}})
        self.assertEqual(self.warnings(f, "medlar"), ["restarts while quince may restart, where vault runs: their maintenance windows "
                                                      "overlap (updates.time)"])
        self.assertEqual(windows.of(f.hosts["medlar"])["overlap"]["line"], "quince restarts then too: vault")
        f = self.fleet({"quince": ready({"vault": "papaya"}, updates={"time": "03:30"}), "papaya": CONTROL})
        self.assertEqual(self.window(f, "papaya"), "Sun@03:30+90")
        self.assertIn("restarts while quince may restart, where vault runs", self.warnings(f, "papaya")[0])

    def test_a_cycle_is_broken_as_the_reasons_are_after_each_drop(self):
        # (the outside review's B1) a runs b's Tang server and keeps vault's standby on b; the control node keeps cloud's on b.
        # Dropped one at a time, the graph as it is after each drop: a's reason for b (b waits for a instead), then the control
        # node's for b (b waits for it instead). Nothing overlaps
        f = self.fleet({"a": tang("r_a", node={"modules": ["tang", "vault"], "tang": {"rings": {"r_a": "7500"}}}, keep_ready={"vault": "b"}),
                        "b": opened_by("r_a"), "ctrl": dict(CONTROL, node={"modules": ["control", "cloud"]}, keep_ready={"cloud": "b"})})
        self.assertEqual([self.window(f, n) for n in ("a", "b", "ctrl")], ["Sun@05:30+90", "Sun@07:30+90", "Sun@03:30+90"])
        self.assertEqual([self.warnings(f, n) for n in ("a", "b", "ctrl")], [[], [], []])

    def test_the_plan_follows_the_fleet_files_order_not_the_names(self):
        # (the outside review's C1) the same fleet, its first machine named a or z: the same windows by place
        def three(first):
            return self.fleet({first: dict(opened_by("r_c"), node={"modules": ["p1"]}, keep_ready={"p1": "b"}),
                               "b": ready({"p2": first}), "c": tang("r_c", node={"modules": ["tang", "p3"], "tang": {"rings": {"r_c": "7500"}}},
                                                                    keep_ready={"p3": "b"})})
        got = []
        for first in ("a", "z"):
            f = three(first)
            got.append([self.window(f, n) for n in (first, "b", "c")] + [self.warnings(f, n) for n in (first, "b", "c")])
            # its reason for b that was dropped is not said; the one the other one's drop added is
            self.assertEqual(windows.of(f.hosts[first])["roles"]["b"], [("app", "p2")])
        self.assertEqual(got[0], got[1])
        self.assertEqual(got[0][:3], ["Sun@07:30+90", "Sun@03:30+90", "Sun@05:30+90"])
        self.assertEqual(got[0][3:], [[], [], []])
        # the plan kept on the fleet follows a new order too
        f = self.fleet({"a": ready({"git": "b"}), "b": ready({"vault": "a"})})
        self.assertEqual(self.window(f, "a"), "Sun@03:30+90")
        f.hosts = {"b": f.hosts["b"], "a": f.hosts["a"]}
        self.assertEqual(windows.of(f.hosts["a"])["updates"]["time"], "05:30")

    def test_a_tang_reason_that_does_not_move_it_still_keeps_it_out_of_the_apps_window(self):
        # (the outside review's B3) medlar's disk opens with one of r1 (quince) and r2 (fig): r2 alone is enough, so the Tang
        # reason does not move it; vault's warm standby on medlar does
        f = self.fleet({"quince": tang("r1", node={"modules": ["tang", "vault"], "tang": {"rings": {"r1": "7500"}}}, keep_ready={"vault": "medlar"}),
                        "fig": tang("r2", updates={"time": "08:00"}), "medlar": opened_by("r1", "r2")})
        self.assertEqual((self.window(f, "quince"), self.window(f, "medlar")), ("Sun@03:30+90", "Sun@05:30+90"))
        self.assertEqual(self.why(f, "medlar"), "After quince's maintenance window: its Tang server and vault run there")
        self.assertEqual((self.warnings(f, "quince"), self.warnings(f, "medlar")), ([], []))

    def test_a_dropped_control_nodes_reason_is_not_called_a_pair(self):
        # (the outside review's T2) a and the control node wait for each other; the control node finds no free time
        f = self.fleet({"a": ready({"vault": "b"}), "ctrl": dict(CONTROL, node={"modules": ["control", "cloud", "git"]},
                                                                  keep_ready={"cloud": "a", "git": "s"}),
                        "s": {"updates": {"days": [], "time": "00:00", "length_minutes": 1440}}, "b": {"updates": {"time": "08:00"}}})
        said = self.warnings(f, "a")
        self.assertEqual(len(said), 1)
        self.assertNotIn("each other's warm standbys", said[0])
        self.assertIn("the control node waits for it too", said[0])

    def test_fedora_coreos_with_an_app_with_a_warm_standby_reboots_in_its_own_window(self):
        # Zincati asks nobody: such a machine stages its updates with rpm-ostree, and its window's restart reboots it, as one
        # whose disk opens through Tang servers (coreos.stages)
        from kiwiserver.targets.coreos import install as coreos
        f = self.fleet({"kumquat": {}, "medlar": ready({"git": "kumquat"}), "plain": {}}, target="coreos")
        self.assertEqual((coreos.stages(f.hosts["medlar"]), coreos.stages(f.hosts["plain"])), (True, False))
        files = [p for p, *_ in targets.window_files(f.hosts["medlar"])]
        self.assertIn(coreos.STAGED_REBOOT_SCRIPT, files)
        self.assertNotIn(coreos.ZINCATI_WINDOW, files)
        self.assertEqual(targets.os_updates(f.hosts["medlar"])[0], "instead-of-zincati")
        self.assertEqual([p for p, *_ in targets.window_files(f.hosts["plain"])], [coreos.ZINCATI_WINDOW])
        self.assertIn("05:30", targets.window_restart_sh(f.hosts["medlar"]))

    def test_the_command_line_and_the_page_get_the_warning(self):
        f = self.fleet({"kumquat": {"updates": {"time": "03:30"}}, "medlar": ready({"git": "kumquat"}, updates={"time": "04:00"}),
                        "quince": ready({"vault": "kumquat"})})
        path = os.path.join(self.tmp, "fleet.yaml")
        import yaml
        with open(path, "w") as fh:
            yaml.safe_dump(self.data, fh)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["list", path, "--porcelain"])
        rows = {r["name"]: r for r in json.loads(out.getvalue())["hosts"]}
        self.assertEqual(rows["medlar"]["updates_overlap"]["line"], "kumquat restarts then too: git's warm standby")
        self.assertIsNone(rows["quince"]["updates_overlap"])
        self.assertEqual(rows["quince"]["updates_why"], "After kumquat's maintenance window: the warm standby of vault runs there")
        self.assertEqual(rows["quince"]["updates"]["time"], "05:30")
        # the settings form says it as with Tang servers: the window now and why
        from kiwiserver import form
        field = next(x for g in form.groups({"roles": [], "modules": []}, ["debian"], self.data, "quince") for x in g["fields"]
                     if x["path"] == ["updates", "time"])
        self.assertEqual(field["help"], "HH:MM local time. Its window now: Sunday from 05:30. After kumquat's maintenance window: "
                                        "the warm standby of vault runs there")
        del f


if __name__ == "__main__":
    unittest.main()
