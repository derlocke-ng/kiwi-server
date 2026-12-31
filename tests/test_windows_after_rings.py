"""Maintenance windows after the Tang servers' (lib/kiwiserver/windows.py; backlog 75, the owner's yes of 13 Dec 2026):
a machine without its own updates.time starts after the windows of the machines that run its Tang servers; its own
time is kept, with a warning; chains in order, a cycle kept as set with the warning, past midnight into the next day.
The window reaches the machine: the role's window step writes its timer, its script or Zincati's strategy anew."""
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

from kiwi_test import checkout as setUpModule  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import VERSION, cli, config, facts, form, machineagent, pieces, roles as rolesmod, targets, ui, unlock, windows  # noqa: E402
from kiwiserver.targets.coreos import install as coreos  # noqa: E402
from kiwiserver.targets.debian import install as debian  # noqa: E402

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

    def test_one_minute_is_saved_and_warned_about_only_where_the_script_restarts(self):
        from unittest import mock
        short = {"length_minutes": 1}
        f = self.fleet({"lime": {"updates": short}, "apple": {"updates": {"length_minutes": 2}},
                        "off": {"updates": dict(short, enabled=False)}, "ram": {"target": "coreos-ram", "updates": short},
                        "plain": {"target": "coreos", "updates": short, "unlock": {"rings": []}},
                        "staged": {"target": "coreos", "updates": short, "unlock": {"rings": ["home"]}}})
        warning = "This maintenance window is too short to restart in and needs at least two minutes."
        self.assertEqual(windows.problems(f.hosts["lime"].updates()), [])
        self.assertEqual(f.hosts["lime"].updates()["length_minutes"], 1)
        for name in f.hosts:
            self.assertEqual(warning in self.warnings(f, name), name in ("lime", "staged"), name)
        self.assertEqual(ui.page_warning({"warnings": f.hosts["lime"].warnings}), warning)
        row = windows.warning_row(f.hosts["lime"])
        self.assertIn(warning, str(ui.window_rows({"name": "lime", "facts": {}, "updates": f.hosts["lime"].updates(),
                                                   "updates_overlap": row})))
        args = cli.build_parser().parse_args(["check", f.path])
        with mock.patch.object(cli, "load", return_value=(f, {}, None)), mock.patch.object(cli, "Renderer") as render, \
                mock.patch.object(cli.util, "warn") as warn, mock.patch.object(cli, "make_tc"), \
                self.assertRaisesRegex(cli.KiwiError, "no master"):
            render.return_value.dns_records.return_value = []
            cli.cmd_check(args)
        warn.assert_any_call("lime: " + warning)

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
                        "asks": {"unlock": {"rings": ["home"], "threshold": 1, "at_boot": "on-demand"}},     # (no planned restart)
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

    def test_every_tang_servers_machine_counts(self):
        f = self.fleet({"papaya": tang("home"), "medlar": tang("own", updates={"time": "05:30"}),
                        "lime": {"unlock": {"rings": ["home", "own"], "threshold": 2}}})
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
        said = ui.settings_saved("quince", None, True, ui.page_warning({"warnings": f.hosts["quince"].warnings}))[0]["rows"][0]
        self.assertEqual((said["title"], said["sub"]), ("Check its settings", "Restarts while papaya may restart, where its Tang "
                                                        "server home runs: their maintenance windows overlap"))
        self.assertNotIn("Restarts", str(ui.settings_saved("quince", "1", True, f.hosts["quince"].warnings[0])))


    def test_its_clevis_binding_says_how_many_tang_servers_must_be_up(self):
        # threshold 1 of two: away's machine restarts on Saturday, home's is enough on Sunday
        f = self.fleet({"papaya": tang("home"), "sorbet": tang("away", updates={"days": ["Sat"]}),
                        "lime": opened_by("home", "away")})
        self.assertEqual(self.window(f, "lime"), "Sun@03:30+90")
        # both on Sunday: after the one that ends first (papaya's, 05:00), not after sorbet's three hours
        f = self.fleet({"papaya": tang("home"), "sorbet": tang("away", updates={"length_minutes": 180}),
                        "lime": opened_by("home", "away")})
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")
        self.assertEqual(windows.why(windows.of(f.hosts["lime"])), "After papaya's maintenance window: its Tang server runs there")
        # both must answer: after both
        f = self.fleet({"papaya": tang("home"), "sorbet": tang("away", updates={"length_minutes": 180}),
                        "lime": {"unlock": {"rings": ["home", "away"], "threshold": 2}}})
        self.assertEqual(self.window(f, "lime"), "Sun@07:00+90")
        # an own time where one is up: no warning
        f = self.fleet({"papaya": tang("home"), "sorbet": tang("away", updates={"days": ["Sat"]}),
                        "lime": opened_by("home", "away", updates={"time": "04:00"})})
        self.assertEqual(self.warnings(f, "lime"), [])

    def test_a_machine_in_ram_moves_others_and_one_without_encryption_moves_nothing(self):
        # sorbet runs from RAM: the control node restarts it from a newer OS image in its window (23 Dec 2026); its own
        # window stays, with no disk to unlock
        f = self.fleet({"sorbet": tang("away", target="coreos-ram"), "lime": opened_by("away"),
                        "papaya": tang("home"), "plain": opened_by("home", encryption=False)})
        self.assertEqual((self.window(f, "lime"), windows.why(windows.of(f.hosts["lime"]))),
                         ("Sun@05:30+90", "After sorbet's maintenance window: its Tang server runs there"))
        self.assertEqual(self.window(f, "plain"), "Sun@03:30+90")
        f = self.fleet({"sorbet": tang("away", target="coreos-ram", unlock={"rings": ["home"], "threshold": 1}), "papaya": tang("home")})
        self.assertEqual(self.window(f, "sorbet"), "Sun@03:30+90")
        # with its updates off nothing restarts it
        f = self.fleet({"sorbet": tang("away", target="coreos-ram", updates={"enabled": False}), "lime": opened_by("away")})
        self.assertEqual(self.window(f, "lime"), "Sun@03:30+90")

    def test_the_master_whose_tang_port_forward_it_needs_counts_too(self):
        # lime reaches papaya's Tang server at home only through gate's Tang port forward (no shared LAN): papaya
        # restarts on Saturday, gate on Sunday
        gate = {"role": "master", "master": {"vpn-server": {"wg_host": "vpn.example.org"}}}
        papaya = tang("home", updates={"days": ["Sat"]})
        f = self.fleet({"gate": gate, "papaya": papaya, "lime": opened_by("home")})
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")
        self.assertEqual(windows.why(windows.of(f.hosts["lime"])),
                         "After gate's maintenance window: the Tang port forward to its Tang server runs there")
        self.assertEqual(self.window(f, "gate"), "Sun@03:30+90")
        # what windows counts is what kiwi-server sets up (unlock.relays), and the unlock.via it fills in counts the same
        roles = rolesmod.discover()
        servers = unlock.ring_servers(f, lambda x: rolesmod.resolve_settings(roles[x.role], x, None))
        self.assertEqual([c.name for c in unlock.relays(f, servers, lambda s: "10.8.0.5")["home"]["clients"]], ["lime"])
        self.assertEqual(windows.of(f.hosts["lime"])["ways"], {"gate": [("home", "forward")]})
        via = {"home": "http://vpn.example.org:7612"}
        f = self.fleet({"gate": gate, "papaya": papaya, "lime": {"unlock": {"rings": ["home"], "threshold": 1, "via": via}}})
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")
        # on one LAN at one site, fixed addresses: no Tang port forward
        lan = {"dhcp": False, "gateway": "192.168.1.1"}
        f = self.fleet({"gate": gate, "papaya": dict(papaya, network=dict(lan, address="192.168.1.30/24")),
                        "lime": opened_by("home", network=dict(lan, address="192.168.1.31/24"))})
        self.assertEqual(self.window(f, "lime"), "Sun@03:30+90")
        f = self.fleet({"gate": gate, "papaya": dict(papaya, network=dict(lan, address="192.168.1.30/24")),
                        "lime": opened_by("home", network=dict(lan, address="192.168.1.31/24", site="away"))})
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")
        # its Clevis binding: one of two is enough, and quince's Tang server is on its LAN
        quince = tang("lan", updates={"days": ["Sat"]}, network=dict(lan, address="192.168.1.30/24"))
        f = self.fleet({"gate": gate, "papaya": papaya, "quince": quince,
                        "lime": opened_by("home", "lan", network=dict(lan, address="192.168.1.31/24"))})
        self.assertEqual(self.window(f, "lime"), "Sun@03:30+90")
        f.hosts["lime"].cfg["unlock"]["threshold"] = 2
        f._windows = None
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")
        # a master in RAM restarts in its window too; its own time is kept, with the warning
        f = self.fleet({"gate": dict(gate, target="coreos-ram"), "papaya": papaya, "lime": opened_by("home")})
        self.assertEqual(self.window(f, "lime"), "Sun@05:30+90")
        f = self.fleet({"gate": gate, "papaya": papaya, "lime": opened_by("home", updates={"time": "04:00"})})
        self.assertEqual(self.warnings(f, "lime"), ["restarts while gate may restart, where the Tang port forward to its Tang "
                                                    "server home runs: their maintenance windows overlap (updates.time)"])
        # each needs the other: both keep their times, with the warning
        f = self.fleet({"gate": dict(gate, unlock={"rings": ["lime"], "threshold": 1}), "papaya": papaya,
                        "lime": tang("lime", unlock={"rings": ["home"], "threshold": 1})})
        self.assertEqual((self.window(f, "gate"), self.window(f, "lime")), ("Sun@03:30+90", "Sun@03:30+90"))
        self.assertIn("they unlock each other's disks", self.warnings(f, "lime")[0])
        # both papaya's and gate's on Sunday: after both, and why names both
        f = self.fleet({"gate": gate, "papaya": tang("home"), "lime": opened_by("home")})
        self.assertEqual(windows.why(windows.of(f.hosts["lime"])), "After the maintenance windows of papaya and gate: its Tang "
                                                                   "server and the Tang port forward to its Tang server run there")

    def test_the_control_node_that_opens_the_way_counts_too(self):
        # gate at a hoster reaches papaya's Tang server through a tunnel into its initramfs (unlock.via to 127.0.0.1);
        # papaya's disk is not encrypted, so it is no opener: the control node, kiwi2, opens the way
        gate = {"role": "master", "master": {"vpn-server": {"wg_host": "vpn.example.org"}},
                "unlock": {"rings": ["home"], "threshold": 1, "via": {"home": "http://127.0.0.1:7500"}}}
        kiwi2 = {"node": {"modules": ["control"]}}
        f = self.fleet({"gate": gate, "papaya": tang("home", updates={"days": ["Sat"]}), "kiwi2": kiwi2})
        self.assertEqual(self.window(f, "gate"), "Sun@05:30+90")
        self.assertEqual(windows.why(windows.of(f.hosts["gate"])),
                         "After kiwi2's maintenance window: the opener of its Tang server runs there")
        # papaya's disk encrypted: papaya opens the way itself
        f = self.fleet({"gate": gate, "papaya": tang("home", updates={"days": ["Sat"]}, debian={"encrypt": True}), "kiwi2": kiwi2})
        self.assertEqual(self.window(f, "gate"), "Sun@03:30+90")
        # ... unless unlock.openers leaves it out
        f = self.fleet({"gate": dict(gate, unlock=dict(gate["unlock"], openers=[])), "kiwi2": kiwi2,
                        "papaya": tang("home", updates={"days": ["Sat"]}, debian={"encrypt": True})})
        self.assertEqual(self.window(f, "gate"), "Sun@05:30+90")
        # a Fedora CoreOS disk the starter stick encrypted, without a ring: its LUKS password on record says it, not the file. The
        # settings form, which reads the file alone, called it not encrypted and named kiwi2's window (backlog 107)
        coreos = tang("home", updates={"days": ["Sat"]}, target="coreos")
        f = self.fleet({"gate": gate, "papaya": coreos, "kiwi2": kiwi2})
        self.assertEqual(self.window(f, "gate"), "Sun@05:30+90")
        os.makedirs(os.path.join(self.tmp, "secrets", "luks"))
        with open(os.path.join(self.tmp, "secrets", "luks", "papaya.key"), "w") as fh:
            fh.write("x")
        f = self.fleet({"gate": gate, "papaya": coreos, "kiwi2": kiwi2})
        self.assertEqual(self.window(f, "gate"), "Sun@03:30+90")
        self.assertEqual(windows.from_data(self.data, self.tmp)["gate"]["updates"], windows.of(f.hosts["gate"])["updates"])
        self.assertEqual(windows.from_data(self.data)["gate"]["after"], ["kiwi2"])              # (without the folder: as before)
        help_ = next(x for g in form.groups({"roles": [], "modules": []}, ["debian"], self.data, "gate", self.tmp)
                     for x in g["fields"] if x["path"] == ["updates", "time"])["help"]
        self.assertNotIn("kiwi2", help_)
        # no control node: nothing more to wait for
        f = self.fleet({"gate": gate, "papaya": tang("home", updates={"days": ["Sat"]})})
        self.assertEqual(self.window(f, "gate"), "Sun@03:30+90")

    def test_time_zones_are_compared_every_week_and_a_skipped_hour_is_stepped_over(self):
        # New York's clocks change three weeks before Berlin's in spring and a week after in autumn: then its 03:30
        # is 08:30 here, else 09:30. Two dates a year (winter, summer) saw only 09:30
        f = self.fleet({"ny": tang("home", timezone="America/New_York", updates={"time": "03:30"}), "lime": opened_by("home")},
                       updates={"time": "08:00"})
        self.assertEqual(self.window(f, "lime"), "Sun@11:30+90")
        # 02:30 on the Sunday Berlin's clocks skip from 02:00 to 03:00 does not exist: 03:00
        f = self.fleet({"papaya": tang("home", updates={"time": "00:30"}), "lime": opened_by("home")}, updates={"time": "00:30"})
        self.assertEqual(self.window(f, "lime"), "Sun@03:00+90")
        # (a time as set is kept as it is)
        f = self.fleet({"lime": {"updates": {"time": "02:30"}}})
        self.assertEqual(self.window(f, "lime"), "Sun@02:30+90")

    def test_every_day_is_a_window_for_the_machine_agent(self):
        self.assertEqual(pieces.window_of({"days": [], "time": "03:30", "length_minutes": 90}), "Mon,Tue,Wed,Thu,Fri,Sat,Sun@03:30+90")
        self.assertEqual(pieces.window_words(pieces.window_of({"time": "03:30", "length_minutes": 90})), "every day from 03:30")
        self.assertEqual(pieces.window_of({"enabled": False, "days": [], "time": "03:30", "length_minutes": 90}), "-")

    def test_the_page_says_no_step_no_install_media_and_no_command(self):
        new = {"phase": "enroll", "errors": ["mango: not enrolled yet: kiwi-server device add fleet.yaml mango, once its master runs"],
               "warnings": ["no disk: set — configs render, but no install media can be built"]}
        self.assertEqual(ui.page_warning(new, installed=False), "no disk: set — configs render, but no install media can be built")
        self.assertEqual(ui.page_warning(new, installed=True), "")
        self.assertEqual(ui.page_warning({"warnings": ["notify.mail.password: a password written in the fleet file: kiwi-server "
                                                       "secrets keep <network> moves it"]}), "notify.mail.password: a password written "
                                                                                             "in the fleet file")
        self.assertEqual(ui.page_warning({"errors": ["x: it stopped (sudo journalctl -u kiwi-role)"]}), "x: it stopped")


class TestTheWindowReachesTheMachine(unittest.TestCase):
    """The role's window step (roles.window_lines), as its rendered script has it, run with systemd stood in for and
    the machine's files under a folder of the test (KS_WINDOW_ROOT)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-windows-step-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.roles = rolesmod.discover()

    def script(self, target, moved=True, **lime):
        d = {"target": target, "role": "bare", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
             "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [KEY]}}
        hosts = {"lime": dict({"unlock": {"rings": ["home"], "threshold": 1}} if moved else {}, **lime)}
        if moved:
            hosts["papaya"] = tang("home", role="node")
        f = config.Fleet(os.path.join(self.tmp, "fleet.yaml"), {"defaults": d, "hosts": hosts})
        h = f.hosts["lime"]
        rolesmod.resolve_settings(self.roles[h.role], h, None)
        return h, rolesmod.render_script(h, self.roles[h.role], VERSION)

    def step(self, script, root):
        """The step as the script has it: its files' lines and its function, run in bash."""
        lines = script.splitlines()
        files = [ln for ln in lines if ln.startswith(("declare -A KS_WINDOW_FILES", "KS_WINDOW_FILES[", "KS_WINDOW_HOW[",
                                                      "KS_WINDOW_ORDER="))]
        fn = script[script.index("ks_update_window() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        sh = ("set -euo pipefail\nsystemctl() { echo \"systemctl $*\"; }\nks_say() { echo \"say $*\"; }\n" + "\n".join(files) +
              "\n" + fn + "KS_WINDOW_ROOT=%s\nks_update_window\n" % shlex.quote(root))
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def put(self, root, path, text="the window as it was installed\n"):
        p = root + path
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def read(self, root, path):
        with open(root + path) as fh:
            return fh.read()

    def test_debian_and_ucore_get_their_timer_and_script_anew(self):
        for target, timer, script in (("debian", "kiwi-reboot-if-required.timer", targets.WINDOW_SCRIPT),
                                      ("ucore", "kiwi-staged-reboot.timer", coreos.STAGED_REBOOT_SCRIPT)):
            root = os.path.join(self.tmp, target)
            unit = "/etc/systemd/system/" + timer
            self.put(root, unit)
            self.put(root, script)
            h, text = self.script(target)
            self.assertEqual(h.updates()["time"], "05:30")
            said = self.step(text, root)
            self.assertIn("OnCalendar=Sun *-*-* 05:30:00", self.read(root, unit))
            self.assertEqual(self.read(root, script), targets.window_restart_sh(h))
            self.assertIn("${at:-05:30}", self.read(root, script))
            self.assertEqual(os.stat(root + script).st_mode & 0o777, 0o755)
            # the timer is disabled before systemd reads its new time and enabled after: restarted, it counts from its
            # last run, and a window moved to a time between then and now restarted the machine at once (proven with a
            # real systemd: tests/drills/image-timer-systemd.sh)
            self.assertEqual([x for x in said.splitlines() if x.startswith("systemctl")],
                             ["systemctl is-enabled -q %s" % timer, "systemctl is-active -q %s" % timer,
                              "systemctl disable --now %s" % timer, "systemctl daemon-reload",
                              "systemctl enable --now %s" % timer], target)
            self.assertEqual(self.step(text, root), "", target)                 # as it is already: nothing done
            # a window moved again: written again; one not moved: as its install media wrote it
            _h, plain = self.script(target, moved=False)
            self.assertIn("daemon-reload", self.step(plain, root))
            self.assertIn("OnCalendar=Sun *-*-* 03:30:00", self.read(root, unit))

    def test_coreos_gets_zincatis_strategy_anew_and_nothing_is_made_where_it_was_not(self):
        root = os.path.join(self.tmp, "coreos")
        path = "/etc/zincati/config.d/55-updates-strategy.toml"
        self.put(root, path)
        h, text = self.script("coreos", moved=False, updates={"time": "05:30"})
        self.assertEqual(self.step(text, root).splitlines(),
                         ["say its maintenance window as the network sets it now: 55-updates-strategy.toml",
                          "systemctl try-restart zincati.service"])
        self.assertEqual(self.read(root, path), coreos.zincati_config(h))
        self.assertIn('start_time = "05:30"', self.read(root, path))
        self.assertEqual(self.step(text, root), "")
        empty = os.path.join(self.tmp, "set-up-another-way")
        _h, text = self.script("debian")
        self.assertEqual(self.step(text, empty), "")
        self.assertFalse(os.path.exists(empty))

    # the unit of a Debian or Armbian machine installed before 2.338.0, as two of kiwi2's still had it (14 Dec 2026)
    OLD_UNIT = ("[Unit]\nDescription=Kiwi Server: reboot if an update requires it\n\n"
                "[Service]\nType=oneshot\n"
                "ExecStart=/bin/sh -c 'if [ -e /var/run/reboot-required ]; then "
                "echo \"reboot required by an update, rebooting\"; systemctl reboot; "
                "else echo \"no reboot required\"; fi'\n")
    RINGS = "[Service]\nExecCondition=/usr/local/sbin/kiwi-rings-answer 1800\n"

    def test_an_older_machine_gets_the_restart_its_install_media_write_now(self):
        unit, timer = targets.REBOOT_UNIT, "/etc/systemd/system/kiwi-reboot-if-required.timer"
        dropin = unit + ".d/rings.conf"
        for target in ("debian", "armbian"):
            root = os.path.join(self.tmp, "old-" + target)
            h, text = self.script(target, moved=False)
            media = debian.iso_files(h, "")                       # what its install media write (adopt the same)
            self.put(root, unit, self.OLD_UNIT)
            self.put(root, timer, media["kiwi-reboot-if-required.timer"][0])
            self.put(root, dropin, self.RINGS)                      # unlock.bind's guard: a drop-in, it stays
            os.makedirs(root + targets.ROLE_DIR)                    # (its role.sh is there while it applies)
            said = self.step(text, root).splitlines()
            # the script first, then the unit that runs it; systemd reads them again, nothing is started
            self.assertEqual(said, ["say its maintenance window as the network sets it now: window-restart.sh",
                                    "say its maintenance window as the network sets it now: kiwi-reboot-if-required.service",
                                    "systemctl daemon-reload"], target)
            self.assertEqual(self.read(root, targets.WINDOW_SCRIPT), media["window-restart.sh"][0])
            self.assertEqual(self.read(root, unit), media["kiwi-reboot-if-required.service"][0])
            self.assertEqual(self.read(root, timer), media["kiwi-reboot-if-required.timer"][0])
            self.assertEqual(os.stat(root + targets.WINDOW_SCRIPT).st_mode & 0o777, 0o755)
            self.assertEqual(os.stat(root + unit).st_mode & 0o777, 0o644)
            self.assertEqual(self.read(root, dropin), self.RINGS)
            self.assertIn("ExecStart=/bin/sh %s kiwi-reboot-if-required" % targets.WINDOW_SCRIPT, self.read(root, unit))
            self.assertEqual([n for n in os.listdir(root + "/etc/systemd/system") if n.endswith(".kiwi-new")], [])
            # current now: nothing written, systemd not asked
            self.assertEqual(self.step(text, root), "", target)
            # a moved window on an older machine: its timer too, the timer alone taking the new time
            os.remove(root + targets.WINDOW_SCRIPT)
            self.put(root, unit, self.OLD_UNIT)
            _h, moved = self.script(target)
            said = [x for x in self.step(moved, root).splitlines() if x.startswith("systemctl")]
            t = "kiwi-reboot-if-required.timer"
            self.assertEqual(said, ["systemctl is-enabled -q " + t, "systemctl is-active -q " + t, "systemctl disable --now " + t,
                                    "systemctl daemon-reload", "systemctl enable --now " + t])
            self.assertIn("OnCalendar=Sun *-*-* 05:30:00", self.read(root, timer))

    def test_the_older_machines_timer_stays_on_or_off_as_it_was(self):
        root = os.path.join(self.tmp, "old-held")
        unit, timer = targets.REBOOT_UNIT, "kiwi-reboot-if-required.timer"
        # its disk waits at boot for a Tang server someone forwards in: unlock switched its timer off, it stays off
        _h, held = self.script("debian", moved=False, unlock={"rings": ["home"], "threshold": 1,
                                                              "via": {"home": "http://127.0.0.1:7500"}})
        self.put(root, "/etc/systemd/system/" + timer)
        self.put(root, unit, self.OLD_UNIT)
        os.makedirs(root + targets.ROLE_DIR)
        self.assertEqual(self.timer_step(held, root, False), ["systemctl is-enabled -q %s" % timer])     # asked, left off
        self.assertEqual(self.read(root, targets.WINDOW_SCRIPT)[:9], "#!/bin/sh")
        # updates on and its timer on: asked, left on
        self.put(root, unit, self.OLD_UNIT)
        _h, on = self.script("debian", moved=False)
        self.assertEqual(self.timer_step(on, root, True), ["systemctl is-enabled -q %s" % timer])

    def test_the_whole_role_with_window_brings_an_older_machine_up_to_date(self):
        """`role.sh --window` as the machine agent runs it, the whole rendered script, systemctl and dpkg-query stood in
        for: the window's files, then its OS updates."""
        root, bin_ = os.path.join(self.tmp, "whole"), os.path.join(self.tmp, "whole-bin")
        os.makedirs(bin_)
        for name, body in (("systemctl", '[ "$1" != is-enabled ] || exit 0'), ("dpkg-query", "echo 'install ok installed'")):
            with open(os.path.join(bin_, name), "w") as fh:
                fh.write('#!/bin/sh\necho "%s $*" >> "$LOG"\n%s\n' % (name, body))
            os.chmod(os.path.join(bin_, name), 0o755)
        unit, timer = targets.REBOOT_UNIT, "/etc/systemd/system/kiwi-reboot-if-required.timer"
        self.put(root, unit, self.OLD_UNIT)
        self.put(root, timer)                                       # an older time
        os.makedirs(root + targets.ROLE_DIR)
        os.makedirs(root + "/etc/apt/apt.conf.d")
        h, text = self.script("debian", moved=False)
        with open(os.path.join(self.tmp, "role.sh"), "w") as fh:
            fh.write(text)
        log = os.path.join(self.tmp, "calls.log")

        def run():
            open(log, "w").close()
            env = dict(os.environ, PATH=bin_ + os.pathsep + os.environ["PATH"], LOG=log, KS_WINDOW_ROOT=root)
            r = subprocess.run(["bash", os.path.join(self.tmp, "role.sh"), "--window"], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(log) as fh:
                return [x.rsplit(": ", 1)[-1] for x in r.stdout.splitlines()], fh.read().splitlines()

        said, calls = run()
        self.assertEqual(said, ["window-restart.sh", "kiwi-reboot-if-required.service", "kiwi-reboot-if-required.timer",
                                "20auto-upgrades", "52kiwi-updates"])
        t = "kiwi-reboot-if-required.timer"
        self.assertEqual(calls, ["systemctl is-enabled -q " + t, "systemctl is-active -q " + t, "systemctl disable --now " + t,
                                 "systemctl daemon-reload", "systemctl enable --now " + t,
                                 "dpkg-query -W -f ${Status} unattended-upgrades"])
        media = debian.iso_files(h, "")
        for path, name in ((targets.WINDOW_SCRIPT, "window-restart.sh"), (unit, "kiwi-reboot-if-required.service"),
                           (timer, "kiwi-reboot-if-required.timer"), ("/etc/apt/apt.conf.d/20auto-upgrades", "20auto-upgrades"),
                           ("/etc/apt/apt.conf.d/52kiwi-updates", "52kiwi-updates")):
            self.assertEqual(self.read(root, path), media[name][0], name)
        # current now: nothing written, nothing reloaded or restarted
        self.assertEqual(run(), ([], ["systemctl is-enabled -q kiwi-reboot-if-required.timer",
                                      "dpkg-query -W -f ${Status} unattended-upgrades"]))

    def test_a_script_that_cannot_be_written_leaves_its_unit_as_it_was(self):
        root = os.path.join(self.tmp, "no-room")
        self.put(root, targets.REBOOT_UNIT, self.OLD_UNIT)        # (no folder for the script: it cannot be written)
        _h, text = self.script("debian", moved=False)
        self.assertEqual(self.step(text, root), "")                 # nothing written, systemd not asked
        self.assertEqual(self.read(root, targets.REBOOT_UNIT), self.OLD_UNIT)
        self.assertFalse(os.path.exists(root + targets.WINDOW_SCRIPT))

    def test_a_machine_without_the_unit_gets_no_script(self):
        root = os.path.join(self.tmp, "no-unit")
        self.put(root, "/etc/systemd/system/kiwi-reboot-if-required.timer")    # a timer, no unit: set up another way
        _h, text = self.script("debian", moved=False)
        self.step(text, root)
        self.assertFalse(os.path.exists(root + targets.WINDOW_SCRIPT))
        self.assertFalse(os.path.exists(root + targets.REBOOT_UNIT))
        # uCore and CoreOS: their units have run their script, or Zincati, since 2.0.0; nothing is written beside them
        for target in ("ucore", "coreos"):
            h, _text = self.script(target, moved=False)
            self.assertEqual([p for p, _t, _m, _u, beside in targets.window_files(h) if beside], [], target)

    def timer_step(self, script, root, enabled):
        """The step with a systemctl that knows whether the timer is enabled; what it was asked."""
        lines = script.splitlines()
        files = [ln for ln in lines if ln.startswith(("declare -A KS_WINDOW_FILES", "KS_WINDOW_"))]
        fn = script[script.index("ks_update_window() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        # (a timer that is not enabled is not active here either)
        stub = 'systemctl() { echo "systemctl $*"; [[ $1 != is-enabled && $1 != is-active ]] || %s; }' % ("true" if enabled else "false")
        sh = ("set -euo pipefail\n" + stub + "\nks_say() { echo \"say $*\"; }\n" + "\n".join(files) + "\n" + fn +
              "KS_WINDOW_ROOT=%s\nks_update_window\n" % shlex.quote(root))
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [x for x in r.stdout.splitlines() if x.startswith("systemctl") and "able" in x]

    def test_updates_off_switch_the_reboot_timer_off_and_on_again(self):
        for target, timer in (("debian", "kiwi-reboot-if-required.timer"), ("ucore", "kiwi-staged-reboot.timer")):
            root = os.path.join(self.tmp, "timer-" + target)
            self.put(root, "/etc/systemd/system/" + timer)
            _h, off = self.script(target, moved=False, updates={"enabled": False})
            self.assertEqual(self.timer_step(off, root, True), ["systemctl is-enabled -q %s" % timer,
                                                                 "systemctl disable --now %s" % timer])
            self.assertEqual(self.timer_step(off, root, False), ["systemctl is-enabled -q %s" % timer])   # off already
            _h, on = self.script(target, moved=False)
            self.assertEqual(self.timer_step(on, root, False), ["systemctl is-enabled -q %s" % timer,
                                                                "systemctl enable --now %s" % timer])
            self.assertEqual(self.timer_step(on, root, True), ["systemctl is-enabled -q %s" % timer])     # on already
        # a disk that waits at boot for a Tang server someone forwards in: unlock switched its timer off; left so
        _h, held = self.script("debian", moved=False, unlock={"rings": ["home"], "threshold": 1,
                                                              "via": {"home": "http://127.0.0.1:7500"}})
        self.assertIn("KS_WINDOW_ON='-'", held)
        self.assertEqual(self.timer_step(held, os.path.join(self.tmp, "timer-debian"), False), [])
        # CoreOS: Zincati's strategy says it (enabled = false), no timer of its own
        h, zincati = self.script("coreos", moved=False, updates={"enabled": False})
        self.assertIn("KS_WINDOW_TIMER=''", zincati)
        self.assertIn("enabled = false", coreos.zincati_config(h))

    def test_a_moved_window_is_its_own_small_step_not_the_whole_role(self):
        _h, moved = self.script("debian")
        _h, plain = self.script("debian", moved=False)
        self.assertNotEqual(moved, plain)
        # the role's own part is the same (no whole role for it, on the machine agent or over SSH) ...
        self.assertEqual(cli._system_print(moved), cli._system_print(plain))
        # ... and what the network says for the machine is not: it is applied
        self.assertNotEqual(rolesmod.data_print_of(moved), rolesmod.data_print_of(plain))
        # the step runs after every apply (the stack's steps alone too), alone with --window, and the agent asks so
        # (on Debian the security baseline's step after it, test_baseline)
        self.assertTrue(moved.endswith('if [[ ${1:-} == --window ]]; then ks_update_window; ks_os_updates; ks_baseline; exit 0; fi\n'
                                       'ks_main "$@"\nks_update_window\nks_os_updates\nks_baseline\n'))
        self.assertIn('"$1/role.sh" --window', machineagent.SCRIPT)
        r = subprocess.run(["bash", "-n"], input=moved, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # updates switched on or off: the same small steps (os_updates_lines)
        _h, off = self.script("debian", moved=False, updates={"enabled": False})
        self.assertEqual(cli._system_print(off), cli._system_print(plain))
        self.assertNotEqual(rolesmod.data_print_of(off), rolesmod.data_print_of(plain))

    def os_step(self, script, root, installed=True, enabled=True, apt_ok=True):
        """The OS updates' step as the script has it (roles.os_updates_lines), with systemctl, dpkg-query and ks_apt
        stood in for: what it asked and said, in order (the apt files sorted: bash keeps no order of them)."""
        lines = script.splitlines()
        values = [ln for ln in lines if ln.startswith(("declare -A KS_WINDOW_FILES", "KS_WINDOW_", "KS_UPDATES_ENABLED="))]
        fn = script[script.index("ks_os_updates() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        stubs = ('systemctl() { echo "systemctl $*"; [[ $1 != is-enabled ]] || %s; }\n' % ("true" if enabled else "false") +
                 "dpkg-query() { %s; }\n" % ("echo 'install ok installed'" if installed else "return 1") +
                 'ks_apt() { echo "ks_apt $*"; %s; }\n' % ("true" if apt_ok else "return 1") +
                 'ks_say() { echo "say $*"; }\nks_warn() { echo "warn $*"; }\nKS_OS=debian\n')
        sh = "set -euo pipefail\n" + stubs + "\n".join(values) + "\n" + fn + "KS_WINDOW_ROOT=%s\nks_os_updates\n" % shlex.quote(root)
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        said = r.stdout.splitlines()
        files = sorted(x for x in said if x.startswith("say its OS updates as the network sets them now"))
        return [x for x in said if x not in files] + files

    def test_updates_switched_on_later_bring_unattended_upgrades_and_off_let_it_rest(self):
        apt = "/etc/apt/apt.conf.d/"
        now = "say its OS updates as the network sets them now: "
        for target in ("debian", "armbian"):
            root = os.path.join(self.tmp, "apt-" + target)
            os.makedirs(root + apt)
            h, on = self.script(target, moved=False)
            _h, off = self.script(target, moved=False, updates={"enabled": False})
            # installed with updates off: no unattended-upgrades, no settings; off, nothing is done
            self.assertEqual(self.os_step(off, root, installed=False), [], target)
            self.assertEqual(os.listdir(root + apt), [])
            # switched on: the package (never when off), then the settings its install media write with updates on
            self.assertEqual(self.os_step(on, root, installed=False, apt_ok=False),
                             ["ks_apt unattended-upgrades", "warn unattended-upgrades did not install: the next apply tries again"])
            self.assertEqual(os.listdir(root + apt), [])
            self.assertEqual(self.os_step(on, root, installed=False), [
                "ks_apt unattended-upgrades", "say its updates are on: unattended-upgrades installs them",
                now + "20auto-upgrades", now + "52kiwi-updates"], target)
            media = debian.iso_files(h, "")
            for name in ("20auto-upgrades", "52kiwi-updates"):
                self.assertEqual(self.read(root, apt + name), media[name][0], name)
                self.assertEqual(os.stat(root + apt + name).st_mode & 0o777, 0o644)
            self.assertEqual(self.os_step(on, root), [], target)            # as it is: nothing done
            # switched off: unattended-upgrades stays installed and runs no more; on again
            self.assertEqual(self.os_step(off, root), [now + "20auto-upgrades"], target)
            self.assertIn('APT::Periodic::Unattended-Upgrade "0";', self.read(root, apt + "20auto-upgrades"))
            self.assertEqual(self.read(root, apt + "52kiwi-updates"), media["52kiwi-updates"][0])
            self.assertEqual(self.os_step(off, root), [], target)
            self.assertEqual(self.os_step(on, root), [now + "20auto-upgrades"], target)
            # a machine set up another way (no apt settings): left as it is
            self.assertEqual(self.os_step(on, os.path.join(self.tmp, "elsewhere-" + target), installed=False), [])

    def test_ucores_timer_that_stages_updates_follows_updates_on_and_off(self):
        t = "rpm-ostreed-automatic.timer"
        root = os.path.join(self.tmp, "ucore-os")
        self.put(root, "/usr/lib/systemd/system/" + t)
        h, on = self.script("ucore", moved=False)
        hoff, off = self.script("ucore", moved=False, updates={"enabled": False})
        self.assertEqual(self.os_step(on, root, enabled=False), ["systemctl is-enabled -q " + t, "systemctl enable --now " + t,
                                                                 "say its updates are on: rpm-ostree fetches and stages them again"])
        self.assertEqual(self.os_step(on, root, enabled=True), ["systemctl is-enabled -q " + t])        # as it is
        self.assertEqual(self.os_step(off, root, enabled=True), ["systemctl is-enabled -q " + t, "systemctl disable --now " + t,
                                                                 "say its updates are off: rpm-ostree fetches none"])
        self.assertEqual(self.os_step(off, root, enabled=False), ["systemctl is-enabled -q " + t])
        # as its install media: off disables it (Ignition), on leaves uCore's own (enabled)
        units = coreos.build_butane(hoff, "")["systemd"]["units"]
        self.assertIn({"name": t, "enabled": False}, units)
        self.assertNotIn(t, [u["name"] for u in coreos.build_butane(h, "")["systemd"]["units"]])
        # no such timer there (set up another way), and CoreOS (Zincati's strategy, a window file): nothing
        self.assertEqual(self.os_step(on, os.path.join(self.tmp, "no-timer"), enabled=False), [])
        _h, zincati = self.script("coreos", moved=False, updates={"enabled": False})
        self.assertIn("KS_WINDOW_UPDATES=''", zincati)
        self.assertEqual(self.os_step(zincati, root), [])

    def test_coreos_with_tang_servers_reboots_the_guarded_way(self):
        """Backlog 70: Zincati asks nobody whether the Tang servers answer that open the disk again. A Fedora CoreOS with
        some takes uCore's way: rpm-ostree stages, the window's own timer reboots, with its guards."""
        timer, service = "/etc/systemd/system/kiwi-staged-reboot.timer", "/etc/systemd/system/kiwi-staged-reboot.service"
        h, text = self.script("coreos")
        self.assertTrue(coreos.stages(h))
        root = os.path.join(self.tmp, "coreos-rings")
        self.put(root, coreos.ZINCATI_WINDOW)                       # installed before it had Tang servers: under Zincati
        for d in ("/var/lib/kiwi-server", "/etc/systemd/system"):
            os.makedirs(root + d)
        said = self.step(text, root)
        self.assertIn("staged-reboot.sh", said)
        self.assertIn("OnCalendar=Sun *-*-* 05:30:00", self.read(root, timer))
        self.assertIn(coreos.STAGED_REBOOT_SCRIPT, self.read(root, service))
        self.assertEqual(self.read(root, coreos.STAGED_REBOOT_SCRIPT), targets.window_restart_sh(h))
        self.assertIn("\nKS_WINDOW_TIMER='kiwi-staged-reboot.timer'\nKS_WINDOW_ON='1'\n", text)
        self.assertEqual(self.step(text, os.path.join(self.tmp, "another-way")), "")        # not Kiwi's: nothing is made
        # Zincati goes, rpm-ostree stages from now on; a second run finds it so
        t = "/usr/lib/systemd/system/rpm-ostreed-automatic.timer"
        self.put(root, t)
        self.put(root, coreos.RPM_OSTREED, "[Daemon]\n#AutomaticUpdatePolicy=none\n#IdleExitTimeout=60\n")
        did = self.os_step(text, root, enabled=True)
        self.assertIn("systemctl disable --now zincati.service", did)
        self.assertEqual(self.read(root, coreos.RPM_OSTREED), "[Daemon]\nAutomaticUpdatePolicy=stage\n#IdleExitTimeout=60\n")
        did = self.os_step(text, root, enabled=False)
        self.assertNotIn("systemctl disable --now zincati.service", did)
        self.assertIn("systemctl enable --now rpm-ostreed-automatic.timer", did)
        # a new install has it from the start
        bu = coreos.build_butane(h, "")
        units = {u["name"]: u.get("enabled") for u in bu["systemd"]["units"]}
        self.assertEqual((units["zincati.service"], units["rpm-ostreed-automatic.timer"], units["kiwi-staged-reboot.timer"]), (False, True, True))
        paths = [f["path"] for f in bu["storage"]["files"]]
        self.assertIn(coreos.RPM_OSTREED, paths)
        self.assertNotIn(coreos.ZINCATI_WINDOW, paths)
        # without Tang servers: Zincati, as before
        h, text = self.script("coreos", moved=False)
        self.assertFalse(coreos.stages(h))
        self.assertEqual([u for u in coreos.build_butane(h, "")["systemd"]["units"] if u["name"] == "zincati.service"], [])


@unittest.skipUnless(shutil.which("awk") and shutil.which("sh"), "awk or sh missing")
class TestTheRestartWaitsForBackups(unittest.TestCase):
    """The window's restart (targets.window_restart_sh) waits while the machine's own backup jobs run, by the clock,
    until its window's end at most (with date, sleep, busctl, systemctl and rpm-ostree stood in for)."""
    BEGIN = 1_800_000_000
    HOST = type("H", (), {"cfg": {}, "updates": staticmethod(lambda: {"time": "04:15", "length_minutes": 90, "days": ["Sun"]})})

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-windows-backup-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(os.path.join(self.tmp, "run", "kiwi-server"))
        os.makedirs(os.path.join(self.tmp, "lib"))
        os.makedirs(self.bin)
        for tool in ("sh", "cat", "awk", "mkdir", "rm", "head", "sed", "echo", "cut", "mv"):
            if shutil.which(tool):
                os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        open(os.path.join(self.tmp, "run", "reboot-required"), "w").close()

    def fake(self, name, body):
        with open(os.path.join(self.bin, name), "w") as fh:
            fh.write("#!/bin/sh\necho \"$*\" >> %s/%s.log\n%s\n" % (self.tmp, name, body))
        os.chmod(os.path.join(self.bin, name), 0o755)

    def now(self):
        with open(os.path.join(self.tmp, "now")) as fh:
            return int(fh.read())

    def file(self, *path):
        try:
            with open(os.path.join(self.tmp, *path)) as fh:
                return fh.read()
        except OSError:
            return None

    def run_window(self, job, until, begin=BEGIN, firmware=False):
        """`job` (list-units' line) runs until `until` seconds after the window's beginning (`begin`); the restart is
        asked two minutes in. What it said, and whether it restarted."""
        t = self.tmp
        with open(os.path.join(t, "now"), "w") as fh:
            fh.write(str(begin + 120))
        self.fake("date", 'case "$*" in *-d*) echo %d ;; *) cat %s/now ;; esac' % (begin, t))
        self.fake("sleep", 'n=$(cat %s/now); echo $((n + $1)) > %s/now' % (t, t))
        self.fake("flock", "exit 0")
        self.fake("busctl", """echo 'a(ssssuu) 1 "shutdown" "fwupd" "writing" "block" 0 1'""" if firmware else "")
        self.fake("rpm-ostree", "echo '{}'")
        self.fake("systemctl", 'case "$1" in\nshow) echo "{ OnCalendar=Sun *-*-* 04:15:00 ; next_elapse=x }" ;;\n'
                               'list-units) [ "$(cat %s/now)" -lt %d ] && echo "%s" ;;\nesac\nexit 0' % (t, begin + until, job))
        text = targets.window_restart_sh(self.HOST).replace("/run/", t + "/run/").replace("/var/lib/kiwi-server", t + "/lib")
        out = subprocess.run(["sh", "-c", "set -- kiwi-reboot-if-required\n" + text], capture_output=True, text=True,
                             env={"PATH": self.bin, "HOME": t}).stdout
        with open(os.path.join(t, "systemctl.log")) as fh:
            calls = fh.read().splitlines()
        os.remove(os.path.join(t, "systemctl.log"))
        return out, "reboot" in calls

    def test_it_waits_for_a_backup_that_runs_and_not_for_one_that_waits_to_try_again(self):
        said, restarted = self.run_window("kn-backup.service loaded activating start Backup of lime", 600)
        self.assertTrue(restarted, said)
        self.assertIn("rebooting", said)
        self.assertGreaterEqual(self.now(), self.BEGIN + 600)
        said, restarted = self.run_window("kn-backup.service loaded activating auto-restart Backup of lime", 3600)
        self.assertTrue(restarted, said)
        self.assertEqual(self.now(), self.BEGIN + 120)              # not a second waited

    def test_only_backups_can_be_ignored_after_a_skipped_window(self):
        for unit in ("kiwi-self-apply.service", "kiwi-apply-123.service", "kiwi-stack-update.service",
                     "kiwi-order-42.service", "firmware", "retry"):
            with self.subTest(unit):
                with open(os.path.join(self.tmp, "lib", "window-skipped"), "w") as f:
                    f.write("%d kn-backup.service\n" % (self.BEGIN - 86400))
                job = "kn-backup.service loaded active running"
                if unit == "retry":
                    job += "\nkiwi-order-42.service loaded activating auto-restart"
                elif unit != "firmware":
                    job += "\n%s loaded activating start" % unit
                said, restarted = self.run_window(job, 7200, firmware=unit == "firmware")
                self.assertEqual(restarted, unit == "retry", said)
                if unit != "retry":
                    self.assertIn("fwupd" if unit == "firmware" else unit, said)

    def test_a_backup_that_runs_through_a_window_does_not_hold_the_next(self):
        offsite = "kn-backup-offsite.service loaded activating start Offsite copy"
        said, restarted = self.run_window(offsite, 3 * 3600)
        self.assertFalse(restarted)
        self.assertIn("but kn-backup-offsite.service still ran at the window's end: the next window", said)
        at, who = self.file("run", "kiwi-server", "restart-held").split(" ", 1)
        self.assertEqual((who, self.file("lib", "window-skipped")), ("kn-backup-offsite.service\n",
                                                                     "%d kn-backup-offsite.service\n" % self.BEGIN))
        # the machine's page says so, never silent
        f = facts.parse("now=1000\napplied=x\nclock=yes\nuptime=99999\nreboot=yes\nrestart_held=900 %s" % who, local_now=1000)
        p = next(x for x in facts.assess(f, now=1000)[1] if x["key"] == "restart-held-backup")
        self.assertEqual((p["text"], p["hint"]), ("its reboot in the maintenance window was held back: its offsite copy ran "
                                                  "through the window", facts.HINTS["restart-held-backup"]))
        # the same window asked again: it still waits
        said, restarted = self.run_window(offsite, 3 * 3600)
        self.assertFalse(restarted)
        self.assertIn("next window", p["hint"])
        said, restarted = self.run_window(offsite, 600, begin=self.BEGIN + 7 * 86400)
        self.assertTrue(restarted, said)
        self.assertEqual(self.now(), self.BEGIN + 7 * 86400 + 120)
        self.assertEqual((self.file("lib", "window-skipped"), self.file("run", "kiwi-server", "restart-held")), (None, None))
        # and the week after it waits for its backups again
        said, restarted = self.run_window("kn-backup.service loaded activating start Backup", 600, begin=self.BEGIN + 14 * 86400)
        self.assertTrue(restarted)
        self.assertGreaterEqual(self.now(), self.BEGIN + 14 * 86400 + 600)


if __name__ == "__main__":
    unittest.main()
