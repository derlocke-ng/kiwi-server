"""Four things follow where a machine reports from (the proposal of 13 Dec 2026, backlog 12; the owner's yes of 18 Dec):
the control node works out each machine's site from what it reports (machtable.where) after every look and keeps it in
the fleet's state (`reported`: {machine: {site, since}}); cli.site_of says that site, else `network.site`, masters
their written one. Wake-on-LAN, LAN unlock (url, one_lan, the master's Tang port forwards), the runbook's `site:` lines
with the watchdog's "whole site unreachable", and the backup checks read it. What says what a site has (the moving
address, the cache, the clocks) keeps the written site. A machine that has reported from another site for more than a
day: one quiet row on its page, and Take SITE writes the site into its settings."""
import ast
import copy
import ipaddress
import json
import os
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
from urllib.parse import urlsplit

from kiwi_test import checkout as setUpModule, own_network  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

import yaml  # noqa: E402

from kiwiserver import cli, config, fleetstate, machtable, recovery, roles as rolesmod, runbook, ui, unlock, util, wake  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+sites+test+key+00000000000000000000000000000000 test@kiwi"
HOME, FRIEND = "a1" * 8, "f2" * 8
DAY = 86400


def lan(address, **more):
    return dict({"dhcp": False, "address": address, "gateway": "192.168.2.1"}, **more)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="kiwi-sites-"))
        own_network(self)

    def fleet(self, hosts, reported=None, applied=None):
        """A fleet in a folder of the test's own; `reported`: what the control node keeps in the fleet's state."""
        d = {"target": "debian", "role": "node", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
             "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [KEY]}}
        state = {}
        if reported:
            state["reported"] = reported
        if applied:
            state["applied"] = applied
        if state:
            util.write_text(fleetstate.path(self.tmp), json.dumps(state))
        return config.Fleet(os.path.join(self.tmp, "fleet.yaml"), {"defaults": d, "hosts": copy.deepcopy(hosts)})


HOSTS = {"gate": {"role": "master", "master": {"vpn-server": {"wg_host": "vpn.example.org"}}},
         "papaya": {"network": lan("192.168.2.30/24")},
         "lychee": {"network": lan("192.168.2.40/24", wol=True)},
         "kumquat": {"network": lan("192.168.2.50/24", site="friend")}}
MOVED = {"lychee": {"site": "friend", "since": 1000}}


class SiteOfTest(Base):
    def test_the_reported_site_when_there_is_one_else_the_written_one(self):
        f = self.fleet(HOSTS)
        self.assertEqual([cli.site_of(f.hosts[n]) for n in ("papaya", "lychee", "kumquat")], ["home", "home", "friend"])
        f = self.fleet(HOSTS, reported=MOVED)
        self.assertEqual(cli.site_of(f.hosts["lychee"]), "friend")
        self.assertEqual(cli.site_of(f.hosts["lychee"], written=True), "home")       # (its settings')
        self.assertEqual(cli.site_of(f.hosts["papaya"]), "home")
        self.assertEqual(unlock._site(f.hosts["lychee"]), "friend")                     # (the same helper)

    def test_masters_keep_their_written_site(self):
        f = self.fleet(HOSTS, reported={"gate": {"site": "home", "since": 1}})
        self.assertEqual(cli.site_of(f.hosts["gate"]), "home")
        hosts = dict(HOSTS, gate=dict(HOSTS["gate"], network={"site": "hoster"}))
        f = self.fleet(hosts, reported={"gate": {"site": "home", "since": 1}})
        self.assertEqual(cli.site_of(f.hosts["gate"]), "hoster")

    def test_what_is_not_a_fleets_machine_has_its_written_site(self):
        self.assertEqual(cli.site_of(types.SimpleNamespace(cfg={"network": {"site": "office"}})), "office")
        self.assertEqual(cli.site_of(types.SimpleNamespace(cfg=None)), "home")
        self.assertEqual(cli.reported_sites(None), {})
        self.assertEqual(cli.reported_sites(types.SimpleNamespace(dir=self.tmp)), {})
        util.write_text(fleetstate.path(self.tmp), json.dumps({"reported": {"a": "office", "b": {"site": ""}, "c": {"site": "x"}}}))
        self.assertEqual(cli.reported_sites(types.SimpleNamespace(dir=self.tmp)), {"c": {"site": "x"}})


class WhereKeptTest(Base):
    @staticmethod
    def machines(lychee_place=FRIEND, lychee_site="home"):
        return [{"name": "gate", "role": "master", "site": "home", "facts": {"place": "d4" * 8}},
                {"name": "papaya", "role": "node", "site": "home", "facts": {"place": HOME}},
                {"name": "kumquat", "role": "node", "site": "friend", "facts": {"place": FRIEND}},
                {"name": "lychee", "role": "node", "site": lychee_site, "facts": {"place": lychee_place} if lychee_place else {}}]

    def test_a_machine_at_another_site_is_kept_with_since_when(self):
        self.assertEqual(machtable.reported(self.machines(), {}, 5000), {"lychee": {"site": "friend", "since": 5000}})
        # the next look: since stays as it was
        self.assertEqual(machtable.reported(self.machines(), {"lychee": {"site": "friend", "since": 5000}}, 9000),
                         {"lychee": {"site": "friend", "since": 5000}})
        # off (no report): what was found last stays, Wake-on-LAN needs it then
        self.assertEqual(machtable.reported(self.machines(None), {"lychee": {"site": "friend", "since": 5000}}, 9000),
                         {"lychee": {"site": "friend", "since": 5000}})

    def test_back_at_its_own_site_or_taken_it_has_none(self):
        self.assertEqual(machtable.reported(self.machines(HOME), {"lychee": {"site": "friend", "since": 5000}}, 9000), {})
        # its settings say friend now (Take friend): nothing left to keep, reporting or not
        self.assertEqual(machtable.reported(self.machines(FRIEND, "friend"), {"lychee": {"site": "friend", "since": 1}}, 9), {})
        self.assertEqual(machtable.reported(self.machines(None, "friend"), {"lychee": {"site": "friend", "since": 1}}, 9), {})
        # a master never; a machine the fleet no longer has is gone
        self.assertEqual(machtable.reported(self.machines(HOME), {"gate": {"site": "x", "since": 1}, "old": {"site": "x"}}, 9), {})

    def test_the_control_node_keeps_it_in_the_fleets_state(self):
        os.makedirs(os.path.join(self.tmp, "node"))
        path = os.path.join(self.tmp, "node", "fleet.yaml")
        util.write_text(path, "defaults: {}\nhosts: {}\n")
        c = controlmod.Control(path, run_dir=os.path.join(self.tmp, "ram"), clock=lambda: 7000)
        listed = {"hosts": [dict(m, facts=None) for m in self.machines()]}
        said = {"hosts": [{"host": m["name"], "facts": m["facts"]} for m in self.machines()]}
        self.assertFalse(c.note_sites(said))                    # (no listing yet: the first full look brings it)
        util.write_text(os.path.join(c.run, "fleet.json"), json.dumps(listed))
        self.assertTrue(c.note_sites(said))
        self.assertEqual(fleetstate.read(c.fleet_dir)["reported"], {"lychee": {"site": "friend", "since": 7000}})
        self.assertFalse(c.note_sites(said))                    # nothing new: nothing written
        said["hosts"][-1]["facts"] = {"place": HOME}
        self.assertTrue(c.note_sites(said))
        self.assertNotIn("reported", fleetstate.read(c.fleet_dir))
        # after a look, the listing says it (`list`'s reported)
        with mock.patch.object(c, "note_sites", return_value=True) as noted, mock.patch.object(c, "publish") as published, \
                mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "fleet_info") as info:
            c.kiwi = [sys.executable, "-c", "print('{\"host\": \"papaya\", \"ok\": true, \"facts\": {}}')"]
            c._pieces_stamp = "as before the move"
            c.refresh_status()
            self.assertTrue(noted.called)
            self.assertIn(mock.call(fresh=True), info.call_args_list)
            # ...and the machines' pieces are made again: which Tang server's address, which resolver follow the site (backlog 195)
            self.assertIsNone(c._pieces_stamp)
            published.assert_called_once_with()
            noted.return_value, c._pieces_stamp = False, "nobody moved"
            c.refresh_status()
            self.assertEqual(c._pieces_stamp, "nobody moved")
            published.assert_called_once_with()

    def test_a_move_noted_while_the_pieces_are_being_made_is_not_lost(self):
        """The run under way has read the network as it was: it must not count as the one that was asked for meanwhile."""
        os.makedirs(os.path.join(self.tmp, "node"))
        path = os.path.join(self.tmp, "node", "fleet.yaml")
        util.write_text(path, "defaults: {}\nhosts: {}\n")
        c = controlmod.Control(path, run_dir=os.path.join(self.tmp, "ram"))
        runs = []

        def make(argv, **_kw):
            runs.append(argv)
            if len(runs) == 1:              # (the machine's report comes in now)
                c._pieces_stamp = None
                c.publish()
            return types.SimpleNamespace(returncode=0, stdout="papaya\n", stderr="")
        with mock.patch.object(controlmod.subprocess, "run", make), mock.patch.object(c, "locked", return_value=False), \
                mock.patch.object(c, "_know_names"):
            c.publish(wait=True)
            c.publish(wait=True)            # the next report
            self.assertEqual(len(runs), 2)
            c.publish(wait=True)            # made since: nothing left to do
            self.assertEqual(len(runs), 2)


class ListedTest(Base):
    def test_list_says_where_it_reports_from_beside_its_written_site(self):
        hosts = {n: dict(h, role=h.get("role") or "bare") for n, h in HOSTS.items() if n != "gate"}
        path = os.path.join(self.tmp, "fleet.yaml")
        util.write_text(path, yaml.safe_dump({"defaults": {"domain": "home", "target": "debian", "disk": "/dev/sda",
                                                           "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [KEY]}},
                                              "hosts": hosts}))
        util.write_text(fleetstate.path(self.tmp), json.dumps({"reported": MOVED}))
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["list", path, "--porcelain"])
        rows = {h["name"]: h for h in json.loads(out.getvalue())["hosts"]}
        self.assertEqual((rows["lychee"]["site"], rows["lychee"]["reported"]), ("home", {"site": "friend", "since": 1000}))
        self.assertEqual((rows["papaya"]["site"], rows["papaya"]["reported"]), ("home", None))


class WakeTest(Base):
    def test_it_is_woken_by_a_machine_where_it_reports_from(self):
        net = ipaddress.ip_network("192.168.2.0/24")
        f = self.fleet(HOSTS)
        self.assertEqual([h.name for h in wake.wakers(f, f.hosts["lychee"], net)], ["papaya"])
        f = self.fleet(HOSTS, reported=MOVED)          # carried to the friend's: kumquat there wakes it
        self.assertEqual([h.name for h in wake.wakers(f, f.hosts["lychee"], net)], ["kumquat"])
        self.assertEqual([h.name for h in wake.wakers(f, f.hosts["kumquat"], net)], ["lychee"])


TANG = {"node": {"modules": ["tang"], "tang": {"rings": {"home": "7500"}}}}


class LanUnlockTest(Base):
    def hosts(self, lime_site="home"):
        return {"gate": {"role": "master", "master": {"vpn-server": {"wg_host": "vpn.example.org"}}},
                "papaya": {"network": lan("192.168.2.30/24"), "node": dict(TANG["node"], vpn_ip="10.8.0.30")},
                "lime": {"network": lan("192.168.2.31/24", site=lime_site), "unlock": {"rings": ["home"], "threshold": 1}}}

    def relays(self, f):
        roles = rolesmod.discover()
        servers = unlock.ring_servers(f, lambda x: rolesmod.resolve_settings(roles[x.role], x, None))
        got = unlock.relays(f, servers, lambda s: "10.8.0.5")
        return servers, {r: ([c.name for c in e["clients"]], [c.name for c in e["kept"]]) for r, e in got.items()}

    def test_one_lan_and_the_url_follow_the_reported_site(self):
        f = self.fleet(self.hosts())
        servers, got = self.relays(f)
        self.assertTrue(unlock.one_lan(f.hosts["lime"], f.hosts["papaya"]))
        self.assertEqual(unlock.url(f.hosts["lime"], "home", f.hosts["papaya"], 7500), "http://192.168.2.30:7500")
        self.assertEqual(got, {})
        # lime reports from the office: no LAN to papaya there; the master's Tang port forward, in its binding next apply
        f = self.fleet(self.hosts(), reported={"lime": {"site": "office", "since": 1000}})
        self.assertFalse(unlock.one_lan(f.hosts["lime"], f.hosts["papaya"]))
        self.assertTrue(unlock.one_lan(f.hosts["lime"], f.hosts["papaya"], written=True))
        self.assertEqual(self.relays(f)[1], {"home": (["lime"], [])})
        with self.assertRaises(util.KiwiError):         # (no way to it at boot without the forward the scan fills in)
            unlock.url(f.hosts["lime"], "home", f.hosts["papaya"], 7500)

    def test_the_forward_its_binding_names_is_offered_until_its_next_apply(self):
        # its settings say office (bound through the master's forward); it reports from home, on papaya's LAN
        f = self.fleet(self.hosts("office"))
        self.assertEqual(self.relays(f)[1], {"home": (["lime"], [])})
        f = self.fleet(self.hosts("office"), reported={"lime": {"site": "home", "since": 1000}}, applied={"lime": 900})
        self.assertEqual(unlock.url(f.hosts["lime"], "home", f.hosts["papaya"], 7500), "http://192.168.2.30:7500")
        self.assertEqual(self.relays(f)[1], {"home": ([], ["lime"])})       # offered too; its binding takes the LAN
        f = self.fleet(self.hosts("office"), reported={"lime": {"site": "home", "since": 1000}}, applied={"lime": 1100})
        self.assertEqual(self.relays(f)[1], {})                             # applied since: its binding names the LAN

    def test_the_masters_forward_and_the_clients_way_from_the_scan(self):
        roles = rolesmod.discover()
        ms = __import__("kiwiserver.modules", fromlist=["x"])
        f = self.fleet(self.hosts(), reported={"lime": {"site": "office", "since": 1000}})
        r = cli.Renderer(f, roles, os.path.join(self.tmp, "out"), None, ms.discover())
        r.scan()
        self.assertEqual(sorted(r._relays), ["home"])
        self.assertEqual(f.hosts["lime"].cfg["unlock"]["via"]["home"], "http://vpn.example.org:%d" % unlock.relay_port("home"))

    def network(self, second=True, both=False, via=None, target="debian", forwards=None, single="", endpoint="198.51.100.8"):
        from kiwiserver import modules
        hosts = self.hosts("office")
        hosts["lime"]["target"] = target
        if target == "debian":
            hosts["lime"]["debian"] = {"encrypt": True}
        if target == "armbian":
            hosts["lime"]["armbian"] = {"encrypt": True, "board": "rockpi-4b"}
        if second:
            hosts["gate2"] = {"role": "master", "master": {"mesh_subnet": "10.9.0.0/16", "vpn-server": {"wg_host": endpoint, "unlock_relay": forwards or {}}}}
        if both:
            hosts["pear"] = {"network": lan("192.168.2.40/24"), "node": {"vpn_ip": "10.8.0.40", "modules": ["tang"],
                                                                        "tang": {"rings": {"other": "7501"}}}}
            hosts["lime"]["unlock"] = {"rings": ["home", "other"], "threshold": 2}
        if via:
            hosts["lime"]["unlock"]["via"] = {"home": via}
        for i, name in enumerate(("papaya", "lime", "pear"), 30):
            if name in hosts:
                node = hosts[name].setdefault("node", {})
                node["modules"] = ["vpn-client" if name == single else "mesh"] + node.get("modules", [])
                for suffix in ("", "@gate2"):
                    util.write_text(os.path.join(self.tmp, "secrets", name + ".home" + suffix + ".conf"), "[Interface]\nAddress = 10.8.0.%d/32\n" % i)
        f = self.fleet(hosts)
        roles, ms = rolesmod.discover(), modules.discover()
        self.assertEqual(f.errors + f.validate(roles), [])
        return f, roles, ms

    def binding(self, broken="", **options):
        from kiwiserver import tangkeys
        f, roles, ms = self.network(**options)
        h = f.hosts["lime"]
        r = cli.Renderer(f, roles, os.path.join(self.tmp, "out"), None, ms)
        prepare = r.prepare

        def render(host, **kw):
            if host.name == broken:
                raise util.KiwiError("cannot render it now")
            return prepare(host, **kw)
        with mock.patch.object(r, "prepare", render):
            r.scan()
        servers = unlock.ring_servers(f, r.prepare)
        keys = {s.name + "/" + ring: {n: json.dumps({"key": n + "/" + ring}) for n in ("lime", "lime.now")}
                for ring, (s, port) in servers.items() if ring != unlock.OPERATOR}
        with mock.patch.object(unlock, "ring_facts", return_value=("print", "{}")), \
                mock.patch.object(tangkeys, "advs", lambda f, s, ring, names, **kw: keys[s.name + "/" + ring]), \
                mock.patch.object(tangkeys, "_known", return_value=keys), mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp):
            h.unlock_pins = unlock.pins(h, servers)
            tree = unlock.tree(h, servers)
            unlock._boot_ssh_is(h, "there")
            files = cli.ring_tree_files(f, roles, ms, h)
            self.assertEqual(json.loads(files[cli.RING_TREE][0]), tree)
            self.assertEqual(files[cli.RING_WAY][0].decode().strip(), unlock.way_print(tree))
        return h, tree

    def test_rotation_and_direct_binding_use_the_same_relays_as_apply(self):
        from kiwiserver import rotate

        def ring(fleet, name, servers, rebind, *args):
            rebind(fleet.hosts["lime"])
            return []

        for both in (False, True):
            for cmd, args in (("rotate", ["ring", "home"]), ("rotate", ["tang", "lime"]), ("unlock", ["lime", "--bind"])):
                f, roles, ms = self.network(both=both)
                with self.subTest(args=args, both=both), mock.patch.object(cli, "load", return_value=(f, roles, ms)), \
                        mock.patch.object(cli, "share", return_value=False), mock.patch.object(cli, "spread", return_value=False), \
                        mock.patch.object(rotate, "ring", ring), mock.patch.object(rotate, "machine_tang", lambda f, h, s, bind: bind(h)), \
                        mock.patch.object(cli.remote, "reach"), mock.patch.object(unlock, "bind") as bind:
                    cli.main([cmd, f.path] + args)
                    bind.assert_called_once()
                    h = bind.call_args.args[0]
                    routes = getattr(h, "extra_relays" if both else "relay_urls", {})
                    for name in h.cfg["unlock"]["rings"]:
                        port = unlock.relay_port(name)
                        self.assertEqual(routes.get(name), ["http://198.51.100.8:%d" % port])
                        self.assertEqual(h.cfg["unlock"]["via"][name], "http://vpn.example.org:%d" % port)

    def test_either_master_reaches_the_same_key(self):
        port = unlock.relay_port("home")
        urls = ["http://vpn.example.org:%d" % port, "http://198.51.100.8:%d" % port]
        for target in ("debian", "armbian", "coreos", "ucore"):
            h, tree = self.binding(target=target)
            self.assertEqual(tree, {"t": 1, "pins": {"tang": [{"url": url, "adv": {"key": "lime/home"}} for url in urls]}})
            if target in ("coreos", "ucore"):          # Ignition asks every URL at install
                install = cli.coreos_t.build_butane(h, "true\n")["boot_device"]["luks"]
                self.assertEqual([p["url"] for p in install["tang"]], urls[:1])
        self.assertEqual(unlock.tang_urls(self.binding(second=False)[1]), urls[:1])
        self.assertEqual(unlock.tang_urls(self.binding(via="http://chosen:7500")[1]), ["http://chosen:7500"])
        self.assertEqual(unlock.tang_urls(self.binding(forwards={str(port): "10.8.0.40:7500"})[1]), urls[:1])

    def test_both_machines_must_reach_the_second_master_themselves(self):
        for name in ("papaya", "lime"):
            with self.subTest(single=name), mock.patch.object(util, "warn") as warn:
                h, tree = self.binding(single=name)
                self.assertEqual(unlock.tang_urls(tree), [h.cfg["unlock"]["via"]["home"]])
                self.assertEqual(sum("Tang" in call.args[0] and name in call.args[0] for call in warn.call_args_list), 1)
        self.assertEqual(len(unlock.tang_urls(self.binding(endpoint="192.168.2.1")[1])), 1)

    def test_a_master_that_did_not_render_is_still_in_use(self):
        both = self.binding()[1]
        for master in ("gate", "gate2"):
            self.assertEqual(self.binding(broken=master)[1], both)

    def test_two_required_servers_have_one_way_each(self):
        """Both ways of two servers and the emergency key take 24 KB; a LUKS header has room for 12."""
        h, tree = self.binding(both=True, target="ucore")
        self.assertFalse(getattr(h, "relay_urls", None))

        def opens(t, answers):
            pins = t["pins"]
            count = sum((p["adv"]["key"], urlsplit(p["url"]).hostname) in answers for p in pins.get("tang", []))
            return count + sum(opens(s, answers) for s in pins.get("sss", [])) >= t["t"]
        first = "vpn.example.org"
        self.assertFalse(opens(tree, {("lime/home", first)}))
        self.assertTrue(opens(tree, {("lime/home", first), ("lime/other", first)}))
        self.assertTrue(opens(tree, {("lime.now/home", first)}))
        install = cli.coreos_t.build_butane(h, "true\n")["boot_device"]["luks"]
        self.assertEqual((install["threshold"], len(install["tang"])), (2, 2))   # Ignition has a flat list

    def test_only_a_roomy_system_gets_both_routes_for_two_required_servers(self):
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp):
            for size in ("16384", "bogus", "65536"):
                util.write_text(self.tmp + "/lime.txt", "luks=1\nluks_metadata_size=%s\n" % size)
                os.utime(self.tmp + "/lime.txt", (1, 1))        # (a machine that is off for a while keeps both routes)
                h, tree = self.binding(both=True)
                normal, emergency = tree["pins"]["sss"]
                self.assertEqual((normal["t"], emergency["t"]), (2, 1))
                if size != "65536":
                    self.assertEqual(len(unlock.tang_urls(tree)), 4)
                    continue
                self.assertEqual(len(unlock.tang_urls(emergency)), 4)
                self.assertEqual(len(normal["pins"]["sss"]), 2)
                for pin in normal["pins"]["sss"]:
                    self.assertEqual(pin["t"], 1)
                    self.assertEqual({urlsplit(u).hostname for u in unlock.tang_urls(pin)}, {"vpn.example.org", "198.51.100.8"})
                    self.assertEqual(len({t["adv"]["key"] for t in pin["pins"]["tang"]}), 1)
            self.assertEqual(len(unlock.tang_urls(self.binding(both=True, via="http://chosen:7500")[1])), 6)
            self.assertEqual(len(unlock.tang_urls(self.binding(both=True, single="lime")[1])), 4)

    def test_apply_checks_the_installed_disk_even_before_the_first_report(self):
        h, _ = self.binding(both=True)
        for size, routes in ((b"65536", 2), (b"32768", 2), (b"16384", 0), (b"", 0)):
            with mock.patch.object(unlock.luks, "current_key", return_value="key"), \
                    mock.patch.object(unlock.remote, "run", return_value=size), \
                    mock.patch.object(unlock, "_binding_trees", side_effect=util.KiwiError("stop")):
                with self.assertRaisesRegex(util.KiwiError, "stop"):
                    unlock.bind(h, "lime", {})
                self.assertEqual(len(getattr(h, "relay_urls", {})), routes)

    def test_a_second_route_does_not_hide_the_local_tang_server_from_the_leash(self):
        h = self.fleet(self.hosts()).hosts["lime"]
        local = "http://192.168.2.30:7500"
        remote = {"t": 1, "pins": {"tang": [{"url": "http://gate:7600"}, {"url": "http://gate2:7600"}]}}
        tree = {"t": 2, "pins": {"tang": [{"url": local}, {"url": "http://127.0.0.1:7599"}], "sss": [remote]}}
        self.assertEqual(unlock.leash_urls(h, tree), [local])


class RunbookTest(Base):
    def test_site_lines_fit_where_it_reports_from(self):
        line = runbook.lines({"runbook": [{"case": "machine-gone", "for": "site:friend", "do": "restart"}]})[0]
        f = self.fleet(HOSTS)
        self.assertFalse(runbook.fits(line, f.hosts["lychee"]))
        self.assertTrue(runbook.fits(line, f.hosts["kumquat"]))
        f = self.fleet(HOSTS, reported=MOVED)
        self.assertTrue(runbook.fits(line, f.hosts["lychee"]))

    def test_the_whole_site_unreachable_counts_where_they_report_from(self):
        from kiwiserver import watchdog
        f = self.fleet(HOSTS, reported=MOVED)
        kinds = {"gate": "master", "papaya": "node", "lychee": "node", "kumquat": "node"}
        site = {n: cli.site_of(f.hosts[n]) for n in kinds}            # (as cmd_recover gives it)
        self.assertEqual(site, {"gate": "home", "papaya": "home", "lychee": "friend", "kumquat": "friend"})
        state, said = {}, {"gate": True, "papaya": True, "lychee": False, "kumquat": False}
        with mock.patch.object(watchdog, "policy", lambda fleet, kind, host=None: (1, "restart")):
            watchdog.step(f, kinds, said, state, 0, lambda n: None, site=site)
            events = watchdog.step(f, kinds, said, state, 600, lambda n: None, site=site)
        lychee = [e for e in events if e["host"] == "lychee"]
        self.assertTrue(lychee and "Nothing is rebooted" in lychee[-1]["text"], events)


class BackupCheckTest(Base):
    def test_elsewhere_is_where_it_reports_from(self):
        roles = rolesmod.discover()
        f = self.fleet(HOSTS)
        self.assertNotEqual(recovery._place(f.hosts["lychee"], roles), recovery._place(f.hosts["kumquat"], roles))
        f = self.fleet(HOSTS, reported=MOVED)
        self.assertEqual(recovery._place(f.hosts["lychee"], roles), recovery._place(f.hosts["kumquat"], roles))
        from kiwiserver import compliance
        self.assertEqual(compliance._site(f.hosts["lychee"], roles), "friend")
        self.assertEqual(recovery._place(f.hosts["gate"], roles), "hoster")

    def test_no_lan_address_stands_in_for_a_name(self):
        """docs/design/one-address.md: a name has one address. Machines at one site reach each other directly through
        WireGuard at that address (near.py), so no render carries LAN addresses for names any more."""
        self.assertFalse(hasattr(cli.Renderer, "lan_addresses"))

    def test_what_a_site_has_keeps_the_written_site(self):
        # the moving address's pair, the cache, the clocks: by their settings' site, as before (proposal: "Not changed")
        f = self.fleet(HOSTS, reported=MOVED)
        r = cli.Renderer.__new__(cli.Renderer)
        r._scanned = True
        r._clocks = [(ipaddress.ip_interface("192.168.2.50/24"), "kumquat", "friend"),
                     (ipaddress.ip_interface("192.168.2.30/24"), "papaya", "home")]
        r._master_clock, r._master_ip = False, ""
        self.assertEqual(r.time_servers(f.hosts["lychee"], types.SimpleNamespace(node_type="node")), ["192.168.2.30"])


class QuietRowTest(unittest.TestCase):
    def machine(self, reported, site="home"):
        return ui.machine("lychee", {"role": "node", "site": site, "reported": reported, "phase": "applied", "applied": 1},
                          {"ok": True, "state": "ok", "facts": {}})

    def rows(self, m):
        return [r for p in ui.machine_overview(m) if p["kind"] == "group" for r in p["rows"]]

    def test_after_a_day_one_quiet_row_with_take(self):
        m = self.machine({"site": "friend", "since": time.time() - 2 * DAY})
        row = ui.site_row(m)
        self.assertEqual((row["title"], row["sub"]), ("Reports from friend", "Settings say home"))
        self.assertEqual([(b["label"], b["do"], b["style"]) for b in row["buttons"]], [("Take friend", "take-site:friend:lychee", "flat")])
        self.assertFalse(row.get("dot"))                    # never a problem
        self.assertIn(row, self.rows(m))
        self.assertNotIn("Problems", [p.get("title") for p in ui.machine_overview(m)])

    def test_none_within_a_day_or_once_taken(self):
        self.assertIsNone(ui.site_row(self.machine({"site": "friend", "since": time.time() - 3600})))
        self.assertIsNone(ui.site_row(self.machine({"site": "friend", "since": time.time() - 2 * DAY}, site="friend")))
        self.assertIsNone(ui.site_row(self.machine(None)))
        self.assertIsNone(ui.site_row(self.machine({"site": "friend"})))
        m = self.machine({"site": "friend", "since": time.time() - 3600})
        self.assertFalse([r for r in self.rows(m) if r["title"].startswith("Reports from")])


def gui_method(name):
    """A method of Kiwi Server's window, out of its source, without GTK."""
    src = util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui"))
    for cls in ast.parse(src).body:
        if isinstance(cls, ast.ClassDef):
            for n in cls.body:
                if isinstance(n, ast.FunctionDef) and n.name == name:
                    ns = {"SAVED_THERE": object()}
                    exec(compile(ast.Module(body=[n], type_ignores=[]), "kiwi-server-gui", "exec"), ns)
                    return ns[name]
    raise KeyError(name)


class TakeInKiwiServerTest(unittest.TestCase):
    def test_take_writes_the_site_as_any_setting(self):
        take = gui_method("take_site")
        did = []

        class Doc:
            dirty = False

            def __init__(self):
                self.data = {"lychee": {}}

            def hosts(self):
                return ["lychee"]

            def get(self, host, path):
                return self.data[host].get(path)

            def set(self, host, path, value):
                self.data[host][path] = value

            def save(self):
                did.append("saved")
        win = types.SimpleNamespace(doc=Doc(), saving=False, undo_discard=1, status={"lychee": {"site": "home", "reported": {"site": "friend"}}},
                                    writing=lambda: "", save_on_node=lambda said: ("file", ""),
                                    mark_dirty=lambda: did.append("dirty"), render_current=lambda: did.append("drawn"),
                                    toast=lambda *a: did.append(a), sync=lambda after_save=False: did.append("sync"))
        take(win, "lychee", "friend")
        self.assertEqual(win.doc.data["lychee"], {("network", "site"): "friend"})
        self.assertEqual(win.status["lychee"], {"site": "friend", "reported": None})
        self.assertEqual(did[:3], ["saved", "dirty", "drawn"])
        self.assertIn("sync", did)
        did.clear()
        take(win, "lychee", "friend")                      # (already so: nothing)
        self.assertEqual(did, [])


if __name__ == "__main__":
    unittest.main()
