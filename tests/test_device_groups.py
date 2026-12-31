"""A device in several VPN groups, and one in none (backlog 685): vpn-server.member_of, the blocks of a group, the closed range, and
what the masters, the nodes' web servers and the direct connections make of them. The master's own rules, packet by packet:
kiwi-modules' test_access_rules.SeveralGroups and tests/netns/device-groups.sh."""
import ipaddress
import itertools
import json
import os
import unittest
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwimodules import modules as kiwimodules
from kiwiserver import access, addone, cli, config, machtable, near, ui, wgconf, wgplain
from kiwiserver.util import KiwiError

GROUPS = {"family": {"subnet": "10.8.5.0/24", "reach": ["apps"]}, "staff": {"subnet": "10.8.6.0/24", "reach": ["papaya", "cloud.lychee"], "peers": False},
          "devices": {"subnet": "10.8.3.0/24", "reach": ["all"], "admin": True}, "helpdesk": {"subnet": "10.8.7.0/24", "reach": ["papaya"], "admin": True},
          "careful": {"subnet": "10.8.8.0/24", "reach": [], "internet": False, "block": ["lychee", "cloud.papaya", "admin"]}}


def denied(ranges, address):
    return any(ipaddress.ip_address(address) in ipaddress.ip_network(r) for r in ranges)


class TestTheModel(unittest.TestCase):
    def test_the_closed_range_is_below_the_boot_names_and_moves_out_of_the_way(self):
        plain = "10.8.0.0/24"
        self.assertEqual(access.closed_range({}, "10.8.0.0/16", [plain]), "10.8.239.0/24")
        self.assertEqual(access.closed_range({}, "10.20.0.0/16", ["10.20.0.0/24"]), "10.20.239.0/24")        # another VPN subnet: the same place
        taken = {"mine": {"subnet": "10.8.239.0/24"}, "wide": {"subnet": "10.8.236.0/23"}}
        self.assertEqual(access.closed_range(taken, "10.8.0.0/16", [plain]), "10.8.238.0/24")
        self.assertEqual(access.closed_range(dict(taken, more={"subnet": "10.8.238.0/24"}), "10.8.0.0/16", [plain]), "10.8.235.0/24")
        for small in ("10.8.0.0/20", "10.8.0.0/22", "10.8.0.0/24"):     # no place for it
            self.assertEqual(access.closed_range({}, small, [plain]), "", small)
        self.assertEqual(access.closed_range({}, "10.8.0.0/16", ["10.8.0.0/16"]), "")        # the plain range is all of it
        self.assertNotEqual(access.next_range({"g%d" % i: {"subnet": "10.8.%d.0/24" % i} for i in range(1, 238)}, "10.8.0.0/16"), "10.8.239.0/24")

    def test_whose_groups_count(self):
        its = lambda name, address, **named: access.its_groups(GROUPS, named, name, address, "10.8.239.0/24")     # noqa: E731
        self.assertEqual(its("a", "10.8.5.2"), (["family"], ""))
        self.assertEqual(its("a", "10.8.5.2", a=["staff", "family"]), (["staff", "family"], ""))
        self.assertEqual(its("a", "10.8.5.2", a=[]), ([], "nothing"))
        self.assertEqual(its("a", "10.8.239.2"), ([], "nothing"))
        self.assertEqual(its("a", "10.8.0.44"), ([], "everything"))           # from before: as it was
        self.assertEqual(its("a", "10.8.239.2", a=["family"]), (["family"], ""))

    def test_a_file_as_it_is_now_means_what_it_meant(self):
        """No member_of and no block: the same refusals at every node, with the entries of single devices worked out or without."""
        groups = {n: {k: v for k, v in g.items() if k != "block"} for n, g in GROUPS.items()}
        full = kiwimodules.vpn_devices(groups, None, None, None, "")
        self.assertEqual(full, groups)
        for node in ("papaya", "lychee"):
            self.assertEqual(access.node_rules(groups, node, node + ".home", ["portainer.%s.home" % node]),
                             {"papaya": {"names": {"portainer.papaya.home": ["10.8.5.0/24", "10.8.6.0/24", "10.8.8.0/24"]}, "others": []},
                              "lychee": {"names": {"cloud.lychee.home": [], "portainer.lychee.home": ["10.8.5.0/24", "10.8.6.0/24", "10.8.8.0/24"]},
                                         "others": ["10.8.6.0/24"]}}[node])
        self.assertEqual(access.admin_ranges(groups), ["10.8.5.0/24", "10.8.6.0/24", "10.8.8.0/24"])

    def test_a_node_refuses_a_device_what_its_groups_do_not_give_together(self):
        """Every set of up to three groups: a page opens when one of them gives it and none blocks it. The master sends the web port on
        (or not) by its own rules; here is what the node's web server says about the names."""
        sets = [list(c) for n in range(4) for c in itertools.combinations(GROUPS, n)]
        names = {"d%d" % i: s for i, s in enumerate(sets)}
        ips = {d: "10.8.5.%d" % (i + 10) for i, d in enumerate(names)}
        full = kiwimodules.vpn_devices(GROUPS, names, ips, None, "10.8.239.0/24")
        gives = {("papaya", "cloud"): {"family", "staff", "devices", "helpdesk"}, ("papaya", "paste"): {"family", "staff", "devices", "helpdesk"},
                 ("papaya", "portainer"): {"devices", "helpdesk"}, ("lychee", "cloud"): {"family", "staff", "devices"},
                 ("lychee", "paste"): {"family", "devices"}, ("lychee", "portainer"): {"devices"}}
        blocked = {("lychee", "cloud"), ("lychee", "paste"), ("lychee", "portainer"), ("papaya", "cloud"), ("papaya", "portainer")}
        for node, page in gives:
            rules = access.node_rules(full, node, node + ".home", ["portainer.%s.home" % node])
            refused = rules["names"].get("%s.%s.home" % (page, node), rules["others"])
            for d, of in names.items():
                want = bool(gives[node, page] & set(of)) and not ("careful" in of and (node, page) in blocked)
                self.assertEqual(not denied(refused, ips[d]), want, "%s: %s.%s" % (of, page, node))
            # the ranges themselves, and a device of one that has no entry
            self.assertEqual(denied(refused, "10.8.5.250"), "family" not in gives[node, page])
            self.assertTrue(denied(refused, "10.8.8.7") or (node, page) not in blocked)
        self.assertEqual({n: denied(access.admin_ranges(full, "lychee", "lychee.home"), ips[n]) for n in names},
                         {n: "devices" not in of or "careful" in of for n, of in names.items()})
        self.assertEqual({n: denied(access.admin_ranges(full), ips[n]) for n in names},        # (on a master the switch alone opens its admin pages)
                         {n: not {"devices", "helpdesk"} & set(of) or "careful" in of for n, of in names.items()})

    def test_a_direct_connection_only_where_the_masters_would_let_everything_through(self):
        host = type("H", (), {"name": "papaya", "hostname": "papaya.home"})()

        def may(groups, address):
            table = near.vpn_groups([{"groups": GROUPS, "member_of": {"d": groups}, "device_ips": {"d": address}, "no_group_subnet": "10.8.239.0/24"}])
            return near.may_desk(table, {}, address, host, "10.8.0.9", "192.168.1.9"), near.may(table, {}, (host, "10.8.0.9", ""), (host, address, ""))
        self.assertEqual(may(["family"], "10.8.3.5"), (False, False))             # its range has all of it, its groups have not
        self.assertEqual(may(["family", "devices"], "10.8.5.5"), (True, True))
        self.assertEqual(may(["devices", "careful"], "10.8.3.5"), (False, False))     # a block: the master sees to it
        self.assertEqual(may([], "10.8.3.5"), (False, False))
        # what a gateway node takes over for a PC at home: an entry's end is no refusal there either
        lines = near.carried_rules("-A KIWI_GROUPS_FWD -s 10.8.5.5/32 -d 10.8.0.9 -j DROP\n-A KIWI_GROUPS_FWD -s 10.8.5.5/32 -j RETURN\n", ["10.8.0.1"])
        self.assertEqual(lines[1:], ["-A -s 10.8.5.5/32 -d 10.8.0.9 -j DROP", "-A -s 10.8.5.5/32 -j RETURN"])

    def test_a_groups_block_changed(self):
        found = [{"name": "papaya", "hostname": "papaya.home", "ip": "10.8.0.9", "master": False, "services": ["cloud"], "admin": []}]
        change = lambda **kw: access.change(GROUPS, "family", found, "home", "10.8.0.0/16", add=[], reach=None, **kw)["family"]      # noqa: E731
        self.assertEqual(change(block=["cloud.papaya.home", "internet", "papaya:22"])["block"], ["cloud.papaya", "internet", "papaya:22"])
        self.assertNotIn("block", access.change({"g": {"subnet": "10.8.1.0/24", "block": ["papaya"]}}, "g", found, "home", "10.8.0.0/16", block=[])["g"])
        with self.assertRaisesRegex(KiwiError, "no machine called nashi"):
            change(block=["nashi"])
        row = access.view(GROUPS, {}, found, "home", {"a": "10.8.5.2", "b": "10.8.5.3"}, {"b": ["staff", "careful"]})
        by = {r["name"]: r for r in row}
        self.assertEqual([by[g]["devices"] for g in ("family", "staff", "careful")], [["a"], ["b"], ["b"]])
        self.assertEqual(by["careful"]["blocks"], "lychee, cloud.papaya, admin services")

    def test_the_api_and_the_pages_change_a_block_with_the_command(self):
        rules = {"who": [dict(r, open=None) for r in access.view(GROUPS, {}, [], "home")], "machines": [], "master": "gate", "masters": ["gate"]}
        changes = access.api_changes(rules, {"family": {"block": ["internet"]}})
        self.assertEqual(access.change_argv(rules, changes), [("family", ["family", "--add", "--block", "internet"])])
        self.assertEqual(access.change_argv(rules, access.api_changes(rules, {"careful": {"block": []}})), [("careful", ["careful", "--add", "--block", "nothing"])])
        self.assertEqual(access.change_argv(rules, access.api_changes(rules, {"careful": {}})), [])
        with self.assertRaises(access.Wrong):
            access.api_changes(rules, {"family": {"block": "internet"}})
        with self.assertRaisesRegex(KiwiError, "nothing a group can block"):
            access.change_argv(rules, access.api_changes(rules, {"family": {"block": ["--new"]}}))

    def test_a_controller_needs_groups_that_open_the_control_page(self):
        rows = access.view(GROUPS, {}, [], "home")
        choices = addone.groups(rows, list(GROUPS))
        self.assertEqual(addone.manage_refused(choices, ["family", "devices"]), "")
        self.assertIn("does not open the admin services", addone.manage_refused(choices, ["family", "staff"]))
        self.assertIn("careful blocks the admin services", addone.manage_refused(choices, "devices,careful"))
        self.assertIn("(none)", addone.manage_refused(choices, []))


class TestADesktopsMedia(unittest.TestCase):
    def test_its_one_time_key_never_gives_more_than_its_groups(self):
        """The key on a desktop's install media is an address of its own in a group's range: whoever finds it has that group."""
        from kiwiserver import access as accessmod, join
        groups = dict(GROUPS, **{accessmod.JOIN_GROUP: {"subnet": "10.8.9.0/24", "reach": ["control.papaya"]}})
        for mine, at, all_groups in ((None, "10.8.5.0/24", groups), ([], "", groups), (["staff", "family"], "10.8.6.0/24", groups),
                                     (["staff", "careful"], "10.8.9.0/24", groups), (["staff", "careful"], "", GROUPS)):
            fleet = mock.Mock(member_of=lambda mine=mine: {} if mine is None else {"desk": mine})
            master = mock.Mock(module_settings={"vpn-server": {"groups": all_groups}})
            self.assertEqual(join.desk_subnet(fleet, master, "desk", "10.8.5.7"), at, mine)


class Device(server.Base):
    """The commands, on a network with one master and no server that is asked."""
    def setUp(self):
        super().setUp()
        self.push = mock.patch.object(wgplain, "push_all", lambda fl, m, ssh=None, **kw: [])
        self.push.start()
        self.addCleanup(self.push.stop)

    def network(self, masters=1, groups=GROUPS, comment="", **vs):
        hosts = {"gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": dict({"wg_host": "vpn.example.org"}, **vs)})}}
        if masters == 2:
            hosts["gate-b"] = {"role": "master", "target": "debian", "master": dict(self.master(**{"vpn-server": {"wg_host": "vpn-b.example.org"}}),
                                                                                  mesh_subnet="10.9.0.0/16")}
        for i, n in enumerate(("papaya", "lychee")):
            hosts[n] = {"role": "node", "target": "debian", "node": {"vpn_ip": "10.8.0.%d" % (31 + i), "preset": "minimal"}}
        d = dict(self.base_defaults(), master={"vpn-server": {"groups": {n: g for n, g in groups.items() if n != "careful"}}})
        return self.fleet({"defaults": d, "hosts": hosts}).path

    def run_cli(self, *args, ok=True):
        rc, out, err = server.TestManage.run_cli(self, *args)
        self.assertEqual(rc == 0, ok, out + err)
        return out + err

    def groups_of(self, path, name):
        return json.loads(self.run_cli("device", "groups", path, name, "--porcelain").strip().splitlines()[-1])

    def data(self, path):
        with open(path) as f:
            return yaml.safe_load(f)

    def conf(self, name):
        with open(os.path.join(self.tmp, "secrets", "devices", name + ".conf")) as f:
            return f.read()

    def vpn(self, path):
        """The first master's vpn-server settings as a render has them."""
        fleet, roles, ms = cli.load(cli.build_parser().parse_args(["list", path]))
        r = cli.Renderer(fleet, roles, None, None, ms)
        r.scan()
        return next(iter(fleet.masters())).module_settings["vpn-server"], r

    def test_device_names_and_addresses_are_checked_before_use(self):
        fleet = config.Fleet.load(self.network())
        with self.assertRaisesRegex(KiwiError, "anna"):
            access.its_groups(GROUPS, {"anna": ["family"]}, "anna", "")
        for name in ("../phone", "bad name", "bad\n", "a-", "a-join", 42):
            self.assertTrue(access.member_problems({name: []}, {}), name)
            with mock.patch.object(fleet, "resolve_path", side_effect=AssertionError), self.assertRaises(KiwiError):
                fleet.device_ips([name])
        with self.assertRaises(KiwiError):
            fleet.device_ips(["papaya"])
        for text in (None, "Address = garbage", "Address = 10.8.9.999", "No address"):
            if text:
                server.write(fleet.resolve_path("secrets/devices/anna.conf"), text)
            with self.assertRaisesRegex(KiwiError, "anna"):
                fleet.fill_members({"member_of": {"anna": []}})
            with self.assertRaisesRegex(KiwiError, "anna"):
                cli.save_members(fleet, fleet.masters()[0], {"anna": []})
        server.write(wgplain.state_path(fleet, "gate"), "{")
        with self.assertRaisesRegex(KiwiError, "bert"):
            fleet.device_ips(["bert"])
        # a broken config without groups of its own stops nothing else: its own row says so
        row, = machtable.device_rows(fleet.resolve_path("secrets/devices"), ["anna"], {})
        self.assertEqual((row["address"], row["groups"], row["reaches"], row["admin"]), ("", [], "unknown", False))
        self.assertEqual(ui.groups_words(row), "Config not readable")
        for stray in ("anna (conflicted copy 2026-12-29 120000).conf", "Anna.conf", ".anna.conf.swp"):
            server.write(fleet.resolve_path("secrets/devices/" + stray), "Address = garbage")
        self.assertEqual(machtable.device_names(fleet.resolve_path("secrets/devices")), ["anna"])
        self.assertEqual(access.suggested_group(GROUPS, fleet.resolve_path("secrets/devices")), "devices")

    def test_a_missing_address_stops_the_render(self):
        path = self.network(member_of={"anna": ["family"]})
        with self.assertRaisesRegex(KiwiError, "anna"):
            self.vpn(path)
        self.assertIn("anna", self.run_cli("access", path, ok=False))

    def test_a_master_cannot_have_its_own_members(self):
        f = config.Fleet.load(self.network(masters=2, member_of={"anna": ["family"]}))
        self.assertIn("member_of", " ".join(f.warnings + f.errors))

    def test_near_checks_isolation_and_each_master(self):
        vs = {"groups": GROUPS, "member_of": {"a": ["devices"]}, "device_ips": {"a": "10.8.5.7"}}
        host = mock.Mock(hostname="papaya.home")
        for servers in ([dict(vs, isolated_subnet="10.8.5.0/24")], [vs, {"groups": GROUPS}]):
            self.assertFalse(near.may_desk(near.vpn_groups(servers), {}, "10.8.5.7", host, "10.8.0.9", "192.168.1.1"))

    def test_near_keeps_generated_addresses_out_of_settings(self):
        from kiwiserver import control
        c = mock.Mock(fleet_path=self.network())
        f, groups, _ = control.Control._near_data(c)
        self.assertTrue(groups)
        self.assertFalse(f.masters()[0].module_settings["vpn-server"].get("no_group_subnet"))

    def test_device_commands_check_names_before_reading_configs(self):
        f = config.Fleet.load(self.network(masters=2))
        with mock.patch.object(f, "resolve_path", side_effect=AssertionError):
            for call in (cli.device_cut, cli.device_seen):
                with self.assertRaises(KiwiError):
                    call(f, "../phone")

    def test_node_blocks_both_web_ports_and_addresses(self):
        for target in ("papaya:80", "papaya.home:80", "10.8.0.31", "10.8.0.0/24"):
            g = dict(GROUPS["devices"], block=[target])
            rules = access.node_rules({"g": g}, "papaya", "papaya.home", ip="10.8.0.31")
            self.assertIn(g["subnet"], rules.get("others", []), target)
            self.assertFalse(access._may_open([g], "cloud", False, "papaya", "papaya.home", "10.8.0.31"))
        self.assertFalse(access._holds("10.8.0.0/24", "unknown"))

    def test_custom_admin_page_keeps_its_name(self):
        fleet = mock.Mock(hosts={"papaya": mock.Mock(hostname="papaya.home", role="node")})
        fleet.hosts["papaya"].name = "papaya"
        found = access.machines(fleet, {"node": mock.Mock(node_type="node")}, [("10.8.0.31", "papaya.home"), ("10.8.0.31", "panel.home")],
                                {"papaya.home": ["panel.home"]}, {"panel.home": "control"})
        self.assertEqual(found[0]["words"], {"panel.home": "control"})
        with mock.patch.object(access, "node_rules", wraps=access.node_rules) as check:
            cli._nodes_touched(found, (GROUPS, {}), (GROUPS, {}), {}, "")
            self.assertIn("panel.home", check.call_args.args[3])
            self.assertEqual(check.call_args.args[4], found[0]["words"])

    def test_legacy_and_manual_addresses_wait_and_the_command_says_so(self):
        path = self.network()
        self.run_cli("enroll", path, "bert", "--group", "devices")
        server.write(os.path.join(self.tmp, "secrets/devices/old.conf"), "Address = 10.8.0.77/16\n")
        self.assertIn("No group: everything", self.run_cli("device", "list", path))
        for args, name, old in [(("device", "groups", path, "old", "none"), "old", "everything"),
                                (("device", "add", path, "new", "--address", "10.8.3.40", "--group", "family"), "new", "devices")]:
            self.assertIn("Waits for Apply", self.run_cli(*args))
            for call in (("device", "list", path), ("device", "groups", path, name), ("access", path)):
                line = next(x for x in self.run_cli(*call).splitlines() if name in x and "Waits for Apply" in x)
                self.assertIn(old, line)
        self.assertIn("No group: nothing", self.run_cli("device", "list", path))

    def test_partial_apply_and_failed_apply_keep_each_machines_old_access(self):
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "family")
        self.run_cli("enroll", path, "bert", "--group", "devices")
        f = config.Fleet.load(path)
        cli.change_state(f, lambda s: s.setdefault("rendered", {}).update(gate="old", papaya="old"))
        self.run_cli("device", "groups", path, "anna", "devices")
        cli.change_state(f, lambda s: s["rendered"].update(gate="new", papaya="failed"))
        self.assertIn("papaya", cli.groups_waiting(f, ["papaya"])["anna"]["machines"])
        self.run_cli("device", "groups", path, "anna", "family")
        self.assertIn("devices", cli.groups_waiting(f, ["gate"])["anna"]["less"])
        cli.change_state(f, lambda s: s["rendered"].update(gate="old", papaya="old"))
        self.assertFalse(cli.groups_waiting(f, ["gate", "papaya"]))

    def test_wait_names_the_block_when_added_or_removed(self):
        path = self.network()
        self.run_cli("access", path, "careful", "--new", "nothing", "--block", "internet", "papaya")
        self.run_cli("enroll", path, "anna", "--group", "family")
        f = config.Fleet.load(path)
        for args in (("device", "groups", path, "anna", "family", "careful"), ("access", path, "careful", "--block", "nothing")):
            self.run_cli(*args)
            line = self.run_cli("device", "groups", path, "anna")
            wait = self.groups_of(path, "anna")["waits"]
            self.assertIn("family", wait["previous"])
            self.assertIn("papaya", wait["still" if args[0] == "device" else "blocked"])
            for word in ("Waits for Apply", "papaya", "Internet"):
                self.assertIn(word, line)
            cli.change_state(f, lambda s: s.setdefault("rendered", {}).update(gate="new", papaya="new", lychee="new"))

    def test_small_mesh_enrolment_waits(self):
        path = self.network(groups={"family": GROUPS["family"], "stop": dict(GROUPS["careful"], block=["internet"])})
        d = self.data(path)
        d["defaults"]["master"]["mesh_subnet"] = "10.8.0.0/20"
        server.write(path, yaml.safe_dump(d))
        self.assertIn("Waits for Apply", self.run_cli("device", "add", path, "anna", "--group", "family,stop"))
        self.assertIn("Internet", self.run_cli("device", "groups", path, "anna"))

    def test_removed_address_held_and_wait_forgotten(self):
        path = self.network(masters=2)
        self.run_cli("enroll", path, "anna", "--group", "family")
        addr = access.device_address(self.conf("anna"))
        self.run_cli("device", "groups", path, "anna", "staff")
        f = config.Fleet.load(path)
        with mock.patch.object(wgplain.Peers, "client", return_value=None):
            self.run_cli("device", "remove", path, "anna")
        self.assertIn(addr, cli.held_addresses(f))
        self.assertNotIn("anna", cli._groups_wait(f))

    def test_a_device_with_a_broken_config_can_always_be_removed(self):
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "family,staff")
        server.write(os.path.join(self.tmp, "secrets/devices/anna.conf"), "Address = bad")
        with mock.patch.object(wgplain.Peers, "client", return_value=None):
            self.assertIn("Apply the masters before you add another device", self.run_cli("device", "remove", path, "anna"))
        self.assertNotIn("anna", config.Fleet.load(path).member_of())

    def test_bad_group_operations(self):
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "family")
        for flags in (("--add", "--remove", "family"), ("--add", "none"), ("--remove", "none")):
            self.run_cli("device", "groups", path, "anna", *flags, ok=False)

    def test_last_admin_group_and_control_node(self):
        path = self.network(groups={k: GROUPS[k] for k in ("family", "devices")})
        d = self.data(path)
        d["hosts"]["lychee"]["node"]["modules"] = ["control"]
        server.write(path, yaml.safe_dump(d))
        for t in ("all", "admin", "apps", "nodes", "lychee", "control.lychee", "10.8.0.32"):
            self.assertIn("last", self.run_cli("access", path, "devices", "--block", t, ok=False), t)
        before = self.data(path)
        for args in (("--admin", "no"), ("nothing",), ("papaya",)):         # what could be saved before is saved, with a word
            said = self.run_cli("access", path, "devices", *args)
            self.assertIn("The last group that opens the admin services", said, args)
            self.assertIn("It is saved", said)
            self.assertNotEqual(self.data(path), before)
            server.write(path, yaml.safe_dump(before))
            self.assertEqual(self.data(path), d)

    def test_closed_devices_and_blocked_groups_do_not_count_as_admins(self):
        from kiwiserver import control, auditwords
        path = self.network()
        self.run_cli("enroll", path, "phone", "--group", "none")
        folder = os.path.join(self.tmp, "secrets/devices")
        self.assertEqual(access.suggested_group(GROUPS, folder, {"phone": []}, "10.8.239.0/24"), "devices")
        self.assertEqual(access.suggested_group(GROUPS, folder, {}, "10.8.239.0/24"), "devices")
        self.assertEqual(access.suggested_group(GROUPS, folder, {"phone": ["devices", "careful"]}), "devices")
        groups = dict(GROUPS, devices=dict(GROUPS["devices"], block=["Admin"]))
        choices = addone.groups(access.view(groups, {}, [], "home"), ["devices"])
        self.assertFalse(addone.opens_admin(choices, "devices"))
        fields = {f["name"]: f for f in addone.fields("phone", choices, "devices")}
        self.assertFalse(fields["manage"]["default"])
        self.assertFalse(fields["group"]["choices"][0]["admin"])
        self.assertEqual(fields["group"]["choices"][-1]["label"], "No group")
        self.assertEqual(control.Control.own_group(mock.Mock(fleet_info=lambda: {"admin_groups": ["devices", "other"], "admin_blocked": ["devices"]})), "other")
        self.assertIn("no group", auditwords.said({"what": "anna: VPN groups none"})["line"])

    def test_controller_sends_blocks_and_members_and_checks_the_reply(self):
        from kiwiserver import controlsync
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "family")
        self.run_cli("access", path, "family", "--block", "peers")
        server.write(os.path.join(self.tmp, "control", "remote"), json.dumps({"url": "https://control.x"}))
        waits = {"anna": {"machines": ["gate"], "less": ["staff"]}}
        with mock.patch.object(controlsync, "waiting_api", return_value={"groups_wait": waits}):
            self.assertEqual(self.groups_of(path, "anna")["waits"], waits["anna"])
            rules = json.loads(self.run_cli("access", path, "--porcelain"))
            self.assertEqual(rules["devices"]["anna"]["waits"], waits["anna"])
        with mock.patch.object(controlsync, "push_api"), mock.patch.object(controlsync, "pull_api"), \
                mock.patch.object(controlsync, "access_api") as api:
            for args, want in [(("family", "--block", "internet"), ["internet"]), (("family", "--block", "nothing"), []),
                               (("kids", "--new", "apps", "--block", "internet"), ["internet"])]:
                api.return_value = {"saved": [args[0]], "blocks": {args[0]: want}}
                self.run_cli("access", path, *args)
                self.assertEqual(api.call_args.args[1]["who"][args[0]]["block"], want)
            api.return_value = {"saved": ["family"]}
            self.assertIn("older", self.run_cli("access", path, "family", "all", "--block", "internet", ok=False))
            api.return_value = {"saved": []}
            self.assertIn("older", self.run_cli("device", "groups", path, "anna", "none", ok=False))
            self.assertEqual(api.call_args.args[1]["devices"], {"anna": []})

    def test_rendered_master_blocks_before_grant_and_stops_before_range(self):
        path = self.network()
        self.run_cli("access", path, "family", "--block", "papaya:22", "peers")
        self.run_cli("enroll", path, "anna", "--group", "devices")
        self.run_cli("enroll", path, "bert", "--group", "devices")
        self.run_cli("device", "groups", path, "anna", "family", "devices")
        vs, renderer = self.vpn(path)
        master = renderer.fleet.masters()[0]
        files = renderer.bundle(master, renderer.prepare(master)).files
        rules = next(t for p, (t, _) in files.items() if p.endswith("/groups.rules"))
        if isinstance(rules, bytes):
            rules = rules.decode()
        src = "-A KIWI_GROUPS_FWD -s " + vs["device_ips"]["anna"] + "/32 "
        self.assertLess(rules.index(src + "-d 10.8.0.31 -p tcp --dport 22 -j DROP"), rules.index(src + "-j RETURN"))
        self.assertLess(rules.index(src + "-j RETURN"), rules.index("-A KIWI_GROUPS_FWD -s 10.8.3.0/24"))
        self.assertIn("-s 10.8.239.0/24 -d 10.8.0.0/16 -j DROP", rules)

    def test_a_device_keeps_its_address_whatever_its_groups(self):
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "family")
        self.run_cli("enroll", path, "bert", "--group", "devices")
        conf = self.conf("anna")
        address = access.device_address(conf)
        self.assertEqual(self.groups_of(path, "anna"), {"name": "anna", "groups": ["family"], "reaches": "", "address": address, "exit": "", "exit_from": ""})
        said = self.run_cli("device", "groups", path, "anna", "staff", "--add")
        self.assertIn("anna (%s): family, staff" % address, said)
        self.assertRegex(said, r"kiwi-server apply \S+ gate lychee papaya|kiwi-server apply \S+ gate")
        self.assertEqual(self.data(path)["defaults"]["master"]["vpn-server"]["member_of"], {"anna": ["family", "staff"]})
        self.assertEqual(self.conf("anna"), conf)
        vs, r = self.vpn(path)
        self.assertEqual(vs["device_ips"], {"anna": address})
        self.assertEqual(vs["no_group_subnet"], "10.8.239.0/24")
        self.assertEqual(r._groups["device.anna"]["subnet"], address + "/32")
        self.run_cli("device", "groups", path, "anna", "family", "--remove")
        self.assertEqual(self.groups_of(path, "anna")["groups"], ["staff"])
        self.run_cli("device", "groups", path, "anna", "none")
        self.assertEqual((self.groups_of(path, "anna")["groups"], self.groups_of(path, "anna")["reaches"]), ([], "nothing"))
        self.run_cli("device", "groups", path, "anna", "family")         # back to what its address says: no entry
        self.assertNotIn("member_of", self.data(path)["defaults"]["master"]["vpn-server"])
        self.assertIn("nothing changes", self.run_cli("device", "groups", path, "anna", "family"))
        self.assertIn("no VPN group kids", self.run_cli("device", "groups", path, "anna", "kids", ok=False))
        self.assertIn("papaya is a machine", self.run_cli("device", "groups", path, "papaya", "family", ok=False))
        self.assertIn("no device called carla", self.run_cli("device", "groups", path, "carla", "family", ok=False))

    def test_a_new_device_without_a_group_reaches_nothing(self):
        path = self.network()
        self.run_cli("enroll", path, "phone", "--group", "none")
        self.assertTrue(access.device_address(self.conf("phone")).startswith("10.8.239."))
        self.assertEqual(self.groups_of(path, "phone")["reaches"], "nothing")
        self.assertEqual(self.data(path)["defaults"]["master"]["vpn-server"]["member_of"], {"phone": []})
        vs, _r = self.vpn(path)
        self.assertEqual(vs["device_ips"], {})          # (its address is closed as it is: nothing for the masters to learn)
        self.run_cli("device", "groups", path, "phone", "family")
        self.assertEqual(self.vpn(path)[0]["device_ips"], {"phone": access.device_address(self.conf("phone"))})
        # without a word the usual group, as before
        self.run_cli("enroll", path, "tablet")
        self.assertEqual(self.groups_of(path, "tablet")["groups"], ["family"])

    def test_an_address_by_hand_never_gives_everything(self):
        """`device add NAME --address`: an address outside every group's subnet reached everything on the VPN."""
        path = self.network()
        self.assertIn("10.8.0.77 is in no group's VPN subnet", self.run_cli("enroll", path, "a1", "--address", "10.8.0.77", ok=False))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "secrets", "devices", "a1.conf")))
        for name, address, group, entry in (("a2", "10.8.0.77", "none", []), ("a3", "10.8.0.78", "family", ["family"]), ("a4", "10.8.6.40", "family", ["family"]),
                                            ("a5", "10.8.5.40", "family", None), ("a6", "10.8.5.41", "", None)):
            said = self.run_cli("enroll", path, name, "--address", address, *(["--group", group] if group else []))
            self.assertEqual(access.device_address(self.conf(name)), address)
            self.assertEqual(config.Fleet.load(path).member_of().get(name), entry, name)
            self.assertEqual("until the next apply of the masters" in said, name in ("a2", "a3", "a4"), said)

    def test_it_stays_closed_when_someone_makes_a_group_at_its_range(self):
        path = self.network()
        self.run_cli("enroll", path, "phone", "--group", "none")
        address = access.device_address(self.conf("phone"))
        d = self.data(path)
        d["defaults"]["master"]["vpn-server"]["groups"]["late"] = {"subnet": "10.8.239.0/24", "reach": ["all"], "admin": True}
        server.write(path, yaml.safe_dump(d))
        self.assertEqual(self.groups_of(path, "phone")["reaches"], "nothing")
        vs, _r = self.vpn(path)
        self.assertEqual((vs["device_ips"], vs["no_group_subnet"]), ({"phone": address}, "10.8.238.0/24"))

    def test_the_vpn_subnet_is_the_masters_own(self):
        path = self.network()
        d = self.data(path)
        d["hosts"]["gate"]["master"].update(mesh_subnet="10.20.0.0/16")
        d["hosts"]["gate"]["master"]["vpn-server"].update(wg_subnet="10.20.0.0/24", wg_default_address="10.20.0.x", server_ip="10.20.0.1")
        for g in d["defaults"]["master"]["vpn-server"]["groups"].values():
            g["subnet"] = g["subnet"].replace("10.8.", "10.20.")
        for i, n in enumerate(("papaya", "lychee")):
            d["hosts"][n]["node"]["vpn_ip"] = "10.20.0.%d" % (31 + i)
        server.write(path, yaml.safe_dump(d))
        self.run_cli("enroll", path, "phone", "--group", "none")
        self.assertTrue(access.device_address(self.conf("phone")).startswith("10.20.239."))
        self.assertEqual(self.vpn(path)[0]["no_group_subnet"], "10.20.239.0/24")

    def test_no_group_to_give_is_said_and_never_everything(self):
        path = self.network(groups={"devices": GROUPS["devices"]})
        self.assertIn("which VPN group? --group devices", self.run_cli("enroll", path, "phone", ok=False))
        d = self.data(path)
        d["defaults"]["master"]["vpn-server"]["groups"] = {}
        server.write(path, yaml.safe_dump(d))
        self.assertIn("this network has no VPN group", self.run_cli("enroll", path, "phone", ok=False))
        small = self.network(groups={"family": {"subnet": "10.8.0.128/26", "reach": ["apps"]}}, wg_subnet="10.8.0.0/25")
        d = self.data(small)
        d["defaults"]["master"]["mesh_subnet"] = "10.8.0.0/24"
        server.write(small, yaml.safe_dump(d))
        self.assertIn("10.8.0.0/24 is too small a VPN subnet for a device without a group", self.run_cli("enroll", small, "phone", "--group", "none", ok=False))

    def test_a_device_whose_groups_block_something_starts_closed(self):
        path = self.network()
        self.run_cli("access", path, "careful", "--new", "nothing", "--block", "lychee", "internet")
        self.assertEqual(self.data(path)["defaults"]["master"]["vpn-server"]["groups"]["careful"]["block"], ["lychee", "internet"])
        self.run_cli("enroll", path, "one", "--group", "family,staff")
        self.assertTrue(access.device_address(self.conf("one")).startswith("10.8.5."))
        self.run_cli("enroll", path, "two", "--group", "family,careful")
        self.assertTrue(access.device_address(self.conf("two")).startswith("10.8.239."))       # (the masters do not know its block yet)
        self.assertEqual(self.data(path)["defaults"]["master"]["vpn-server"]["member_of"], {"one": ["family", "staff"], "two": ["family", "careful"]})
        said = self.run_cli("access", path)
        self.assertIn("blocked: lychee, the Internet", said)
        self.assertIn("devices: one, two", said)

    def test_a_removed_devices_address_and_groups_go_with_it(self):
        """The masters have the rules of its address until their next apply: the next device does not get it, nor the groups of the name."""
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "family")
        self.run_cli("enroll", path, "bert", "--group", "devices")
        address = access.device_address(self.conf("anna"))
        self.run_cli("device", "groups", path, "anna", "family", "devices")
        self.run_cli("enroll", path, "anna", "--remove")
        self.assertNotIn("member_of", self.data(path)["defaults"]["master"]["vpn-server"])
        self.run_cli("enroll", path, "anna", "--group", "family")
        self.assertNotEqual(access.device_address(self.conf("anna")), address)
        self.assertEqual(self.groups_of(path, "anna")["groups"], ["family"])
        # and a name that was left in the file by hand gives a new device nothing
        d = self.data(path)
        d["defaults"]["master"]["vpn-server"]["member_of"] = {"carla": ["devices"]}
        server.write(path, yaml.safe_dump(d))
        self.run_cli("enroll", path, "carla", "--group", "family")
        self.assertEqual(self.groups_of(path, "carla")["groups"], ["family"])

    def test_the_last_device_with_the_admin_services_keeps_them(self):
        path = self.network()
        self.run_cli("enroll", path, "anna", "--group", "devices")
        self.assertIn("anna is the last device that opens the admin services", self.run_cli("device", "groups", path, "anna", "family", ok=False))
        self.assertIn("last device", self.run_cli("device", "groups", path, "anna", "none", ok=False))
        self.run_cli("enroll", path, "bert", "--group", "family")
        self.run_cli("device", "groups", path, "bert", "devices", "--add")
        self.run_cli("device", "groups", path, "anna", "family")
        self.assertIn("bert is the last device", self.run_cli("device", "groups", path, "bert", "devices", "--remove", ok=False))

    def test_a_change_waits_at_the_device_until_its_machines_were_applied(self):
        path = self.network()
        for n, g in (("anna", "family"), ("bert", "devices")):
            self.run_cli("enroll", path, n, "--group", g)
        fleet = config.Fleet.load(path)
        cli.change_state(fleet, lambda st: st.setdefault("rendered", {}).update(gate="v2:a", papaya="v2:b", lychee="v2:b"))
        self.run_cli("device", "groups", path, "anna", "staff")
        self.assertEqual(cli.groups_waiting(fleet, ["gate"]), {"anna": {"machines": ["gate"], "less": ["family"]}})
        self.assertEqual(cli.groups_waiting(fleet, []), {})
        info = {"groups": {n: g["subnet"] for n, g in GROUPS.items()}, "member_of": config.Fleet.load(path).member_of(), "admin_groups": ["devices"],
                "groups_wait": cli.groups_waiting(fleet, ["gate"])}
        row = {r["name"]: r for r in machtable.device_rows(os.path.join(self.tmp, "secrets", "devices"), ["anna", "bert"], info)}
        self.assertEqual((row["anna"]["groups"], row["anna"]["waits"], row["anna"]["admin"]), (["staff"], {"machines": ["gate"], "less": ["family"]}, False))
        self.assertEqual((row["bert"]["waits"], row["bert"]["admin"]), (None, True))
        cli.change_state(fleet, lambda st: st["rendered"].update(gate="v2:c", papaya="v2:c", lychee="v2:c"))      # applied since: another change waits there, not this one
        self.assertEqual(cli.groups_waiting(fleet, ["gate"]), {})
        self.run_cli("device", "groups", path, "anna", "devices")
        self.run_cli("device", "groups", path, "anna", "staff")          # back again before an apply: nothing waits
        self.assertEqual(cli.groups_waiting(fleet, ["gate", "papaya", "lychee"]), {})

    def test_two_masters_and_the_exit_of_the_first_group_that_names_one(self):
        groups = dict(GROUPS, staff=dict(GROUPS["staff"], exit="gate-b"), helpdesk=dict(GROUPS["helpdesk"], exit="gate"))
        path = self.network(masters=2, groups=groups)
        for n, g in (("anna", "family"), ("bert", "devices")):
            self.run_cli("enroll", path, n, "--group", g)
        address = access.device_address(self.conf("anna"), "10.8.0.0/16")
        first = lambda: next(p for p in wgconf._sections(self.conf("anna")) if p[0] == "Peer")           # noqa: E731
        before = first()
        self.assertEqual(self.groups_of(path, "anna")["exit"], "gate")
        self.run_cli("device", "groups", path, "anna", "family", "staff")
        got = self.groups_of(path, "anna")
        self.assertEqual((got["groups"], got["exit"], got["exit_from"], got["address"]), (["family", "staff"], "gate-b", "", address))
        self.assertNotEqual(first(), before)            # its Internet goes by the other master: that peer first
        said = self.run_cli("device", "groups", path, "anna", "helpdesk", "staff")
        self.assertIn("its Internet goes through gate (the exit of helpdesk)", said)
        self.assertEqual(self.data(path)["defaults"]["master"]["vpn-server"]["member_of"], {"anna": ["helpdesk", "staff"]})
        self.assertEqual([m.name for m in config.Fleet.load(path).exit_order(address, "anna")], ["gate", "gate-b"])
        # both masters know the device, and the closed range is closed by both
        fleet, roles, ms = cli.load(cli.build_parser().parse_args(["list", path]))
        r = cli.Renderer(fleet, roles, None, None, ms)
        r.scan()
        self.assertEqual([(m.module_settings["vpn-server"]["device_ips"], m.module_settings["vpn-server"]["no_group_subnet"]) for m in fleet.masters()],
                         [({"anna": address}, "10.8.239.0/24")] * 2)

    def test_the_file_keeps_its_comments_and_says_what_is_wrong(self):
        text = "defaults:\n  master:\n    vpn-server:\n      # who is who\n      groups:\n        family: {subnet: 10.8.5.0/24}\nhosts:\n  gate:\n    role: master   # the first\n"
        out, kept = access.rewrite_members(text, "gate", "master", {"anna": ["family"]})
        self.assertTrue(kept)
        self.assertIn("# who is who", out)
        self.assertIn("role: master   # the first", out)
        self.assertEqual(yaml.safe_load(out)["defaults"]["master"]["vpn-server"]["member_of"], {"anna": ["family"]})
        self.assertEqual(yaml.safe_load(access.rewrite_members(out, "gate", "master", {})[0]), yaml.safe_load(text))
        for bad, said in ((["anna"], "a device and its groups"), ({"anna": "family"}, "a list of VPN groups"), ({"anna": ["kids"]}, "there is no VPN group kids"),
                          ({"anna": ["family", "family"]}, "named twice"), ({"anna": ["kiwi-join"]}, "no device's group")):
            self.assertIn(said, " ".join(access.member_problems(bad, {"family": {}, "kiwi-join": {}})))
        path = self.network()
        d = self.data(path)
        d["defaults"]["master"]["vpn-server"]["member_of"] = {"anna": ["kids"]}
        server.write(path, yaml.safe_dump(d))
        self.assertIn("there is no VPN group kids", self.run_cli("validate", path, ok=False))


class NotOnTheVpnYet(unittest.TestCase):
    def test_a_controllers_code_before_the_control_nodes_own_apply_says_what_to_do(self):
        """Kiwi's trial, 31 Dec 2026: "no machine called papaya (there is: none on the VPN yet)" told nobody what to do."""
        from kiwiserver import control
        with self.assertRaises(KiwiError) as e:
            access.canon("control.papaya", [], "home")
        self.assertEqual(control.Control._no_join_group("papaya", "make the code again", "error: %s" % e.exception),
                         "papaya is not on the VPN yet: apply papaya, then make the code again.")
        self.assertIn("a full disk", control.Control._no_join_group("papaya", "make the code again", "error: a full disk"))


if __name__ == "__main__":
    unittest.main()
