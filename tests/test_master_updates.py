"""A master whose disk the control node opens at boot restarts for its updates (backlog 122): the control node says with
every report's answer that it would open it now, the machine's agent keeps that for five minutes, and the restart of its
maintenance window asks for it. Until 2.371.0 its restart timer was switched off and the updates of the one machine on the
Internet waited for a person, for good."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver  # noqa: E402
import test_orders  # noqa: E402
from test_kiwiserver import have, write  # noqa: E402
from test_orders import KEY  # noqa: E402
from kiwiserver import cli, config, control as controlmod, facts, luks, machineagent as agent, rings, roles as rolesmod, setup as setupmod, \
    ui, unlock, util  # noqa: E402

FORWARDED = "1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://127.0.0.1:7500\"}]}}'"


class Base(unittest.TestCase):
    """A master at a hoster, its Tang server at home; a control node (or none)."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def fleet(self, control=True, recovery=None, home=None, **more):
        net = {"dhcp": False, "gateway": "192.168.2.1"}
        raw = {"defaults": {"domain": "home", "network": dict(net, dns=["9.9.9.9"]), **({"recovery": recovery} if recovery else {})}, "hosts": {
            "sorbet": {"target": "debian", "disk": "/dev/sda", "role": "master", "debian": {"encrypt": True}, "network": {"dhcp": True},
                       "master": {"vpn-server": {"wg_host": "203.0.113.40"}},
                       "unlock": dict({"rings": ["home"], "threshold": 1, "ssh": True, "via": {"home": "http://127.0.0.1:7500"}}, **more)},
            "papaya": {"target": "debian", "disk": "/dev/sda", "role": "node", **(home or {}), "network": {"address": "192.168.2.30/24"},
                       "node": {"modules": ["vpn-client", "reverse-proxy", "tang"] + (["control"] if control else []), "vpn_ip": "10.8.0.2",
                                "tang": {"rings": {"home": 7500}}}}}}
        path = os.path.join(self.tmp, "fleet.yaml")
        write(path, yaml.safe_dump(raw))
        write(os.path.join(self.tmp, "secrets", "seed"), "s" * 40 + "\n")
        return config.Fleet.load(path)


class TestTheTimer(Base):
    def test_it_restarts_where_the_control_node_opens_it(self):
        m = lambda **kw: self.fleet(**kw).hosts["sorbet"]       # noqa: E731
        self.assertTrue(unlock.forwarded(m()))
        self.assertTrue(unlock.opened_unasked(m()))
        self.assertEqual(rolesmod.window_timer(m())[1], "1")
        # nobody brings the Tang server by itself: no control node, or a person was chosen for it. As before
        for kw in ({"control": False}, {"recovery": {"unlock": False}}):
            self.assertFalse(unlock.opened_unasked(m(**kw)), kw)
            self.assertEqual(rolesmod.window_timer(m(**kw))[1], "-", kw)
        self.assertFalse(unlock.opened_unasked(m(opens="by-a-person")))     # (its own guard holds it: kiwi-key-only)


    def test_the_control_nodes_own_machine_alone_on_site_waits_for_a_person(self):
        """Boot SSH lets Kiwi unlock it, but nobody does it unasked: the one that would is this machine. No update and no
        maintenance window restarts it, or the control node stays away until somebody unlocks it."""
        from kiwiserver import careful
        write(os.path.join(self.tmp, "secrets", "luks", "papaya.key"), "words of the disk\n")
        for system in ({"target": "ucore"}, {"target": "coreos"}, {"target": "debian", "debian": {"encrypt": True}}):
            h = self.fleet(rings=[], via={}, home=dict(system, unlock={"ssh": True})).hosts["papaya"]
            self.assertTrue(unlock.ssh_only(h) and unlock.takes_password(h), system)
            self.assertFalse(unlock.opened_unasked(h), system)
            self.assertEqual(careful.kept_from_restart(h), careful.PERSON, system)


class TestTheControlNodesWord(Base):
    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_it_comes_while_the_tang_server_answers(self):
        f, now = self.fleet(), [1000.0]
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=lambda: now[0], run_dir=os.path.join(self.tmp, "ram"))
        asked, up = [], [True]

        def urlopen(url, timeout=None):
            asked.append(url)
            if not up[0] or "papaya.home" in url:               # (its name is not known here: the next address)
                raise OSError("refused")
            return mock.MagicMock(__enter__=lambda s: mock.Mock(status=200), __exit__=lambda *a: None)
        with mock.patch.object(controlmod.Control, "locked", lambda _self: False), mock.patch("urllib.request.urlopen", urlopen):
            kind, at, sign = c.opens_line("sorbet").split(" ")
            self.assertEqual((kind, at), ("opens", "1000"))
            self.assertEqual(sign, agent.opens_signature(agent.key(f, f.hosts["sorbet"]), "sorbet", 1000))
            self.assertIn("http://192.168.2.30:7500/adv", asked)
            self.assertIsNone(c.opens_line("papaya"))           # it opens no disk of that one
            self.assertIsNone(c.opens_line("nobody"))
            n = len(asked)
            now[0] += 30
            self.assertIsNotNone(c.opens_line("sorbet"))        # (asked once a minute)
            self.assertEqual(len(asked), n)
            up[0] = False
            now[0] += 60
            self.assertIsNone(c.opens_line("sorbet"))           # the Tang server is down: no word, no restart


    def test_a_master_that_gets_its_luks_password_from_the_control_node(self):
        """The master of every first network: no Tang server, SSH in its boot system. The control node sends the password."""
        f = self.fleet(rings=[], via={})
        h = f.hosts["sorbet"]
        self.assertTrue(unlock.ssh_only(h) and unlock.opened_unasked(h))
        self.assertEqual(rolesmod.window_timer(h)[1], "1")
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=lambda: 1000.0, run_dir=os.path.join(self.tmp, "ram"))
        line = lambda: c._reads.clear() or c.opens_line("sorbet")       # noqa: E731 - (the files' times are the same second)
        with mock.patch.object(controlmod.Control, "locked", lambda _self: False):
            self.assertIsNone(line())                           # neither its password nor its boot system's key is on record
            write(os.path.join(self.tmp, "secrets", "luks", "sorbet.key"), "words of the disk\n")
            self.assertIsNone(line())                           # it would not know whom it sends the password to
            write(unlock._known_hosts(h), "[203.0.113.40]:2222 ssh-ed25519 AAAAbootkey\n")
            self.assertEqual(line().split(" ")[:2], ["opens", "1000"])
        # an update may restart it when its own guard agrees; without a control node a person has to be there, as before
        from kiwiserver import careful
        says = lambda *w: lambda tgt, script: (" ".join(w) + " asked\n").encode()      # noqa: E731
        self.assertEqual(careful.kept_from_restart(h, "t", run=says()), "")
        self.assertIn("someone unlocks it", careful.kept_from_restart(h, "t", run=says("key-only")))
        alone = self.fleet(control=False, rings=[], via={}).hosts["sorbet"]
        self.assertIn("someone unlocks it", careful.kept_from_restart(alone, "t", run=says()))


    def test_it_is_bound_once_the_tang_server_at_home_runs(self):
        """A new network: the master is set up before the first machine on site, so its disk is not bound yet. As soon as the Tang
        server answers, the control node binds its disk, and nothing else of the network is applied."""
        f, now, up, jobs = self.fleet(), [10 ** 6], [False], []
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=lambda: now[0], run_dir=os.path.join(self.tmp, "ram"))
        row = {"host": "sorbet", "state": "ok", "facts": {"encryption": "key"}}
        with mock.patch.object(controlmod.Control, "locked", lambda _self: False), mock.patch.object(c, "status", lambda: {"hosts": [row]}), \
                mock.patch.object(c, "_tang_there", lambda p: up[0]), \
                mock.patch.object(luks, "current_key", lambda h: "test-key"), \
                mock.patch.object(c, "start", lambda action, hosts, user="": jobs.append((action, hosts, user)) or "job-1"):
            self.assertIsNone(c.bind_tick())                    # it does not run yet
            up[0] = True
            self.assertEqual(c.bind_tick(), "job-1")
            self.assertEqual(jobs, [("nbde-on", ["sorbet"], "control")])
            now[0] += 600
            self.assertIsNone(c.bind_tick())                    # (not again at once, whatever came of it)
            now[0] += c.BIND_AGAIN
            row["facts"] = {"encryption": "bound", "tang_urls": ["http://127.0.0.1:7500"]}
            self.assertIsNone(c.bind_tick())                    # it is bound: nothing to do
            row["facts"] = {"encryption": "bound"}
            self.assertIsNone(c.bind_tick())                    # (a report of an older machine does not say to what)
            row["facts"] = {"encryption": "bound", "tang_urls": ["http://127.0.0.1:7509"]}
            self.assertEqual(c.bind_tick(), "job-1")            # to others than the network says: bound again
            jobs.pop()
            # a data disk of it that a key file still opens (the role made it; docs/design/disks.md): bound the same way
            now[0] += c.BIND_AGAIN * 2
            row["facts"] = {"encryption": "bound", "tang_urls": ["http://127.0.0.1:7500"],
                            "data_disks": [{"at": "/mnt/data", "state": "ok", "way": "tang-file"}]}
            self.assertEqual(c.bind_tick(), "job-1")
            self.assertEqual(jobs.pop(), ("nbde-on", ["sorbet"], "control"))
            now[0] += c.BIND_AGAIN * 4
            row["facts"]["data_disks"] = [{"at": "/mnt/data", "state": "ok", "way": "tang"}]
            self.assertIsNone(c.bind_tick())                    # bound: nothing to do
            now[0] += c.BIND_AGAIN * 4
            row["facts"] = {"encryption": "key"}
            now[0] += c.BIND_AGAIN
            row["state"] = "gone"
            self.assertIsNone(c.bind_tick())                    # not there: nothing to apply
        self.assertEqual(len(jobs), 1)


class TestADiskThatIsNotBound(Base):
    def test_its_password_after_a_while(self):
        """The lab, 16 Dec 2026: a new master restarted before its disk was bound. The control node brought it the Tang server, which
        could not open it, and held that line for good: its LUKS password never got its turn."""
        f, stays = self.fleet(), []
        h = f.hosts["sorbet"]

        def runner(argv, **kw):
            stays.append(kw.get("timeout"))
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        ask = lambda: unlock.open_disk(h, {"home": (f.hosts["papaya"], 7500)}, runner=runner, clock=lambda: 0.0, sleep=lambda s: None)     # noqa: E731
        with mock.patch.object(unlock, "_forward", lambda *_a: ("home", "7500:192.168.2.30:7500")), \
                mock.patch.object(unlock.remote, "addresses", lambda _h: ["203.0.113.40"]), \
                mock.patch.object(unlock.remote, "_answers", lambda *_a, **_k: True), \
                mock.patch.object(unlock, "_initramfs_ssh_argv", lambda *_a: ["ssh"]):
            for key, stay in (("test-key", unlock.TANG_TAKES), (None, 300)):       # (no password to send: the whole time)
                with mock.patch.object(luks, "current_key", lambda _h, key=key: key), self.assertRaises(util.KiwiError) as e:
                    ask()
                self.assertIn("not bound to it", str(e.exception))
                self.assertEqual(stays.pop(), stay)

    def test_the_binding_is_tried_again(self):
        """Its machine restarted just then (the lab): after half an hour, then after twice as long each time; at once when it was away."""
        f, now, jobs = self.fleet(), [10 ** 6], []
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=lambda: now[0], run_dir=os.path.join(self.tmp, "ram"))
        row = {"host": "sorbet", "state": "ok", "facts": {"encryption": "key"}}
        with mock.patch.object(controlmod.Control, "locked", lambda _self: False), mock.patch.object(c, "status", lambda: {"hosts": [row]}), \
                mock.patch.object(c, "_tang_there", lambda p: True), mock.patch.object(luks, "current_key", lambda h: "test-key"), \
                mock.patch.object(c, "start", lambda action, hosts, user="": jobs.append(now[0]) or "job"):
            for _ in range(24 * 6):
                c.bind_tick()
                now[0] += 600
            self.assertEqual([round((t - jobs[0]) / 1800) for t in jobs], [0, 1, 3, 7, 15, 31])
            row.update(state="down", facts={})
            c.bind_tick()
            row.update(state="ok", facts={"encryption": "key"})
            self.assertEqual(c.bind_tick(), "job")


class TestTwoTangServersAtHome(Base):
    """The second machine on site runs a Tang server too (the owner, 16 Dec 2026: "maybe second tang"): it unlocks the first one,
    which nothing unlocked before, and either of them the master."""
    def hosts(self):
        with open(os.path.join(self.tmp, "fleet.yaml"), encoding="utf-8") as fh:
            return yaml.safe_load(fh)["hosts"]

    def test_the_first_ones_disk_is_not_encrypted(self):
        """Nothing to unlock there: it names no Tang server (the network would not validate); the master gets both all the same."""
        path = self.fleet().path
        setupmod.add_home_machine(path, "minimal", "192.168.2.31", "quince", gateway="192.168.2.1")
        self.assertNotIn("unlock", self.hosts()["papaya"])
        self.assertEqual(self.hosts()["sorbet"]["unlock"]["rings"], ["home", "house"])

    def test_a_second_machine_brings_one(self):
        path = self.fleet(home={"debian": {"encrypt": True}, "unlock": {"ssh": True}}).path
        name = setupmod.add_home_machine(path, "minimal", "192.168.2.31", "quince", gateway="192.168.2.1")
        hosts = self.hosts()
        self.assertEqual(hosts[name]["node"]["tang"], {"rings": {"house": "7502"}})
        self.assertIn("tang", hosts[name]["node"]["modules"])
        self.assertEqual(hosts[name]["unlock"], {"rings": ["home"]})
        self.assertEqual(hosts["papaya"]["unlock"], {"ssh": True, "rings": ["house"]})
        self.assertEqual(hosts["sorbet"]["unlock"], {"rings": ["home", "house"], "threshold": 1, "ssh": True,
                                                     "via": {"home": "http://127.0.0.1:7500", "house": "http://127.0.0.1:7502"}})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
            cli.main(["validate", path, "--porcelain"])
        self.assertEqual([e for e in json.loads(out.getvalue())["errors"] if "unlock" in str(e) or "tang" in str(e).lower()], [])
        # a third one: no third Tang server, either of the two unlocks it
        third = setupmod.add_home_machine(path, "minimal", "192.168.2.32", "fig", gateway="192.168.2.1")
        hosts = self.hosts()
        self.assertNotIn("tang", hosts[third]["node"])
        self.assertEqual(hosts[third]["unlock"], {"rings": ["home", "house"]})
        self.assertEqual(hosts["papaya"]["unlock"], {"ssh": True, "rings": ["house"]})

    def test_not_on_a_disk_that_is_not_encrypted_nor_on_the_routers_address(self):
        path = self.fleet().path
        before = {n: self.hosts()[n]["unlock"] for n in ("sorbet",)}
        plain = setupmod.add_home_machine(path, "minimal", "192.168.2.31", "quince", "debian", "192.168.2.1", as_is=True)
        moving = setupmod.add_home_machine(path, "minimal", "", "fig")
        hosts = self.hosts()
        self.assertNotIn("tang", hosts[plain]["node"])
        self.assertNotIn("tang", hosts[moving]["node"])
        self.assertNotIn("unlock", hosts["papaya"])
        self.assertEqual({n: hosts[n]["unlock"] for n in before}, before)

    def test_the_first_machine_on_site_takes_its_password_over_the_network(self):
        """Backlog 133: nothing unlocks it yet, so its boot system takes its LUKS password over SSH. A second machine's Tang
        server unlocks it then, and Boot SSH stays. Not on a disk that is not encrypted, nor without an address of its own."""
        def network():
            path = self.fleet().path
            raw = yaml.safe_load(util.read_text(path))
            del raw["hosts"]["papaya"]
            raw["hosts"]["sorbet"]["unlock"] = {"ssh": True}
            write(path, yaml.safe_dump(raw))
            return path
        path = network()
        first = setupmod.add_home_machine(path, "minimal", "192.168.2.30", "papaya", gateway="192.168.2.1")
        self.assertEqual(self.hosts()[first]["unlock"], {"ssh": True})
        self.assertTrue(unlock.takes_password(config.Fleet.load(path).hosts[first]))
        plain = setupmod.add_home_machine(network(), "minimal", "192.168.2.30", "quince", as_is=True, gateway="192.168.2.1", accept_plain=True)
        self.assertNotIn("unlock", self.hosts()[plain])
        moving = setupmod.add_home_machine(network(), "minimal", "", "fig")
        self.assertNotIn("unlock", self.hosts()[moving])

    def test_what_a_person_chose_stays(self):
        path = self.fleet(rings=["home"], via={"home": "http://203.0.113.9:7600"}).path
        setupmod.add_home_machine(path, "minimal", "192.168.2.31", "quince", gateway="192.168.2.1")
        self.assertEqual(self.hosts()["sorbet"]["unlock"]["rings"], ["home"])


class TestNetworksThatExist(Base):
    """What a new network has from its start, offered where it is missing (backlog 149): rings.plan, NBDE's "Set up"."""
    LUKS = {"debian": {"encrypt": True}, "unlock": {"ssh": True}}

    def network(self, *more, home=None, **unlock_):
        """sorbet opens with its password only; papaya is the control node; `more`: further machines on site."""
        path = self.fleet(home=dict(self.LUKS, **(home or {}))).path
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        raw["hosts"]["sorbet"]["unlock"] = dict({"ssh": True}, **unlock_)
        raw["hosts"]["papaya"]["node"].pop("tang")
        raw["hosts"]["papaya"]["node"]["modules"].remove("tang")
        for i, (name, extra) in enumerate(more):
            raw["hosts"][name] = dict({"target": "debian", "disk": "/dev/sda", "role": "node", "network": {"address": "192.168.2.%d/24" % (40 + i)},
                                       "node": {"modules": ["vpn-client", "reverse-proxy"], "vpn_ip": "10.8.0.%d" % (3 + i)}}, **dict(self.LUKS, **extra))
        write(path, yaml.safe_dump(raw))
        return self.planned(path)

    def planned(self, path):
        f, roles = config.Fleet.load(path), rolesmod.discover()
        servers = unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(roles[h.role], h, cli.modset(f)))
        return f, rings.plan(f, servers)

    def test_two_machines_at_home_and_a_master(self):
        f, got = self.network(("quince", {}))
        self.assertEqual(got["new"], {"home": "papaya", "house": "quince"})
        self.assertEqual(got["by"], {"papaya": ["quince"], "quince": ["papaya"], "sorbet": ["papaya", "quince"]})
        self.assertEqual(rings.write_plan(f, got), ["papaya", "quince"])
        f, again = self.planned(f.path)
        self.assertEqual(again["unlock"], {})                       # done: nothing more to offer
        self.assertEqual(f.hosts["sorbet"].cfg["unlock"]["via"], {"home": "http://127.0.0.1:7500", "house": "http://127.0.0.1:7502"})
        self.assertTrue(f.hosts["papaya"].cfg["unlock"]["ssh"])      # (what it had stays)
        self.assertEqual(f.errors, [])

    def test_who_counts_on_a_machine_that_leaves(self):
        """What an erase says before its name is typed (wipe.others): whose disks it opens, and the only gateway of a site."""
        from kiwiserver import wipe
        f, got = self.network(("quince", {}))
        rings.write_plan(f, got)
        raw = yaml.safe_load(util.read_text(f.path))
        raw["clients"] = {"desk": {"unlock": {"rings": ["house"]}}, "lap": {"unlock": {"rings": ["home"]}}}
        raw["hosts"]["papaya"]["node"]["modules"] += ["gateway", "dns"]
        write(f.path, yaml.safe_dump(raw))
        f, roles = config.Fleet.load(f.path), rolesmod.discover()

        def others(name):
            return {x["who"]: x["what"] for x in wipe.others(f, roles, cli.modset(f), name)}
        waits, less = "Its disk needs its LUKS password at boot", "One Tang server less for its disk"
        self.assertEqual(others("quince"), {"papaya": waits, "sorbet": less, "desk": waits})
        got = others("papaya")
        self.assertEqual({k: v for k, v in got.items() if k != "Site home"}, {"quince": waits, "sorbet": less, "lap": waits})
        self.assertIn("Site home", got)
        self.assertEqual(others("sorbet"), {"Every machine and device": "The last master in use: no VPN without it"})

    def test_one_machine_at_home(self):
        _f, got = self.network()
        self.assertEqual((got["new"], got["by"]), ({"home": "papaya"}, {"sorbet": ["papaya"]}))     # (nobody for papaya itself)

    def test_where_nothing_is_offered(self):
        _f, got = self.network(home={"debian": {}, "unlock": {}})           # papaya's disk is plain: no Tang keys on it
        self.assertEqual(got["unlock"], {})
        _f, got = self.network(("quince", {"debian": {}, "unlock": {}}))
        self.assertEqual(got["by"], {"sorbet": ["papaya"]})
        _f, got = self.network(("quince", {"network": {"address": "192.168.9.30/24", "site": "friend"}}))      # at another place
        self.assertEqual(got["by"].get("papaya"), None)
        f = self.fleet(home=self.LUKS)                                      # the master is bound; only papaya asks, and nobody is there
        self.assertEqual(self.planned(f.path)[1]["unlock"], {})

    def test_a_tang_server_that_is_there_is_used(self):
        path = self.network(("quince", {}))[0].path
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        raw["hosts"]["quince"]["node"].update(modules=["vpn-client", "reverse-proxy", "tang"], tang={"rings": {"infra": 7511}})
        write(path, yaml.safe_dump(raw))
        f, got = self.planned(path)
        self.assertEqual((got["new"], got["by"]["papaya"], got["by"]["sorbet"]), ({"home": "papaya"}, ["quince"], ["quince", "papaya"]))
        self.assertEqual(got["unlock"]["sorbet"]["via"], {"infra": "http://127.0.0.1:7511", "home": "http://127.0.0.1:7500"})
        rings.write_plan(f, got)
        self.assertEqual(config.Fleet.load(path).errors, [])

    def test_a_removed_machines_tang_server_goes_with_it(self):
        """The lab, 16 Dec 2026: the second machine on site was removed, and NBDE said "Unlocked by nobody" for good."""
        f, got = self.network(("quince", {}))
        rings.write_plan(f, got)
        f, _again = self.planned(f.path)
        servers = {"home": (f.hosts["papaya"], 7500), "house": (f.hosts["quince"], 7502)}
        blocks, words = rings.without(f, f.hosts["quince"], servers)
        self.assertEqual(blocks, {"papaya": {"ssh": True}, "sorbet": {"ssh": True, "rings": ["home"], "via": {"home": "http://127.0.0.1:7500"}}})
        self.assertEqual(len(words), 1)
        self.assertIn("papaya was unlocked by quince: it waits for its LUKS password", words[0])
        self.assertEqual(rings.without(f, f.hosts["sorbet"], servers), ({}, []))        # (it runs none)
        # two must answer and one is left: the owner decides, nothing is loosened by itself
        with open(f.path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        raw["hosts"]["sorbet"]["unlock"]["threshold"] = 2
        raw["hosts"]["papaya"]["unlock"] = {"rings": ["home2"], "switch": "house", "ssh": True}
        write(f.path, yaml.safe_dump(raw))
        f = config.Fleet.load(f.path)
        blocks, words = rings.without(f, f.hosts["quince"], {"home": (f.hosts["papaya"], 7500), "house": (f.hosts["quince"], 7502)})
        self.assertEqual(blocks, {})
        self.assertEqual((len(words), "needs 2 Tang servers" in words[1], "its dedicated Tang server runs on quince" in words[0]), (2, True, True))

    def test_one_password_after_a_power_cut(self):
        """Two machines on site unlock each other and the master: NBDE said "no machine that could unlock them is up", in red, for
        what every network with two machines on site has."""
        from kiwiserver import recovery
        first = "papaya waits for its LUKS password"
        for more, rest in (((("quince", {}),), "then quince and sorbet unlock automatically"), ((), "then sorbet unlocks automatically")):
            f, got = self.network(*more)
            rings.write_plan(f, got)
            path = f.path
            f, roles = config.Fleet.load(path), rolesmod.discover()
            rows = unlock.picture(f, roles, cli.modset(f))
            state, said = unlock.summary(rows)
            self.assertEqual((state, said), ("warn", "After a restart, %s; %s." % (first, rest)))
            self.assertEqual([r["name"] for r in rows if r["attention"]], [])
            hosts = recovery._resolved(f, roles, cli.modset(f))
            check = recovery.power_cut_checks(f, hosts, path)[0]
            self.assertIsNone(check["ok"])
            self.assertEqual(check["text"], "After a power cut that stops every machine, %s; %s." % (first, rest))

    def test_its_row(self):
        m = lambda name, **kw: dict({"name": name, "way": "by a person", "line": "Unlocked by you", "rings": []}, **kw)      # noqa: E731
        head = lambda *ms: [r for r in ui.nbde(list(ms), None)["parts"][0]["rows"] if r["title"] == "Network unlock (NBDE)"]   # noqa: E731
        got = head(m("sorbet", could=["papaya", "quince"]), m("papaya", could=["quince"]))
        self.assertEqual(got[0]["sub"], "sorbet and papaya wait for a LUKS password at boot. papaya and quince can unlock them.")
        self.assertEqual(got[0]["buttons"][0]["do"], "run:nbde-tang:")
        self.assertEqual(head(m("sorbet", could=["papaya"]))[0]["sub"], "sorbet waits for a LUKS password at boot. papaya can unlock it.")
        self.assertEqual(head(m("sorbet")), [])


class TestTheSwitch(Base):
    """Automated unlocking off for one machine whose Tang server unlocks others too (backlog 132): its own Clevis binding goes."""
    def run_it(self, state, key="test-key", **more):
        f, did = self.fleet(**more), []
        h = f.hosts["sorbet"]
        with mock.patch.object(luks, "current_key", lambda _h: key), mock.patch.object(cli.remote, "reach", lambda _h: "t"), \
                mock.patch.object(cli.remote, "run", lambda *_a, **_k: did.append("guard") or b""), \
                mock.patch.object(unlock, "bind", lambda *_a, **_k: did.append("bind")), \
                mock.patch.object(unlock, "unbind_rings", lambda _h, _t: did.append("unbind %s" % unlock.wanted(_h))), \
                mock.patch.object(unlock, "boot_ssh", lambda *_a: did.append("boot key")):
            cli.unlock_automated(f, h, state, {})
        return did, config.Fleet.load(f.path).hosts["sorbet"].cfg["unlock"].get("opens", "by-itself")

    def test_off_and_on(self):
        self.assertEqual(self.run_it("off"), (["unbind False", "guard", "boot key"], "by-a-person"))
        self.assertEqual(self.run_it("off", opens="by-a-person"), ([], "by-a-person"))
        self.assertEqual(self.run_it("on", opens="by-a-person"), (["bind"], "by-itself"))
        self.assertEqual(self.run_it("on"), (["bind"], "by-itself"))        # not bound yet: bound now (Control.bind_tick)

    def test_its_setting_on_one_line(self):
        """As Add a machine writes it: `unlock: { rings: [home] }` (the lab: the machine was switched and the setting was not)."""
        f = self.fleet()
        text = util.read_text(f.path)
        i = text.index("    unlock:")
        block = yaml.safe_load(text)["hosts"]["sorbet"]["unlock"]
        after = text[i:].split("\n")
        n = next(k for k, ln in enumerate(after[1:], 1) if not ln.startswith("     "))
        write(f.path, text[:i] + "    unlock: " + json.dumps(block) + "\n" + "\n".join(after[n:]))
        f = config.Fleet.load(f.path)
        h = f.hosts["sorbet"]
        with mock.patch.object(luks, "current_key", lambda _h: "test-key"), mock.patch.object(cli.remote, "reach", lambda x: x.name), \
                mock.patch.object(cli.remote, "run", lambda *_a, **_k: b""), mock.patch.object(unlock, "unbind_rings", lambda *_a: None), \
                mock.patch.object(unlock, "boot_ssh", lambda *_a: None):
            cli.unlock_automated(f, h, "off", {})
        got = config.Fleet.load(f.path).hosts["sorbet"].cfg["unlock"]
        self.assertEqual((got["opens"], got["rings"], got["via"]), ("by-a-person", ["home"], {"home": "http://127.0.0.1:7500"}))

    def test_the_tang_servers_machine_opens_the_way_too(self):
        """While the control node is away (the lab, 16 Dec 2026: 320 s and no end): the machine that runs the Tang server brings it to
        the master, also where it uses none itself. Its targets come with the binding, and go when the master is switched off."""
        from kiwiserver import opener
        for state, targets in (("on", True), ("off", False)):
            f, seen = self.fleet(home={"target": "ucore"}), {}
            h, home = f.hosts["sorbet"], f.hosts["papaya"]
            with mock.patch.object(luks, "current_key", lambda _h: "test-key"), mock.patch.object(cli.remote, "reach", lambda x: x.name), \
                    mock.patch.object(cli.remote, "run", lambda *_a, **_k: b""), mock.patch.object(unlock, "bind", lambda *_a, **_k: None), \
                    mock.patch.object(unlock, "_password_on_record", lambda _h: True), mock.patch.object(unlock, "unbind_rings", lambda *_a: None), \
                    mock.patch.object(unlock, "boot_ssh", lambda *_a: None), \
                    mock.patch.object(opener, "after_apply", lambda x, t, s: seen.__setitem__((x.name, t), opener.plan(x, s))):
                cli.unlock_automated(f, h, state, {"home": (home, 7500)})
            self.assertEqual(list(seen), [("papaya", "papaya")], state)
            self.assertEqual(bool(seen[("papaya", "papaya")]), targets, state)
            if targets:
                self.assertIn("sorbet 203.0.113.40 2222 7500 127.0.0.1:7500", seen[("papaya", "papaya")][0])

    def test_never_without_its_password_on_record(self):
        with self.assertRaises(util.KiwiError):
            self.run_it("off", key=None)
        self.assertEqual(config.Fleet.load(os.path.join(self.tmp, "fleet.yaml")).hosts["sorbet"].cfg["unlock"].get("opens", "by-itself"), "by-itself")

    def test_its_row(self):
        m = {"name": "sorbet", "way": "by itself", "auto": True, "line": "Unlocked by papaya", "switch": "",
             "rings": [{"ring": "home", "server": "papaya", "path": "forwarded"}]}
        row = lambda m: [r for p in ui.nbde([m], None)["parts"] for r in p.get("rows") or [] if r["title"] == "sorbet"][0]      # noqa: E731
        self.assertEqual((row(m)["switch"]["on"], row(m)["switch"]["do"]), (True, "run:nbde-off:sorbet"))
        self.assertEqual((row(dict(m, auto=False))["switch"]["on"], row(dict(m, auto=False))["switch"]["do"]), (False, "run:nbde-on:sorbet"))
        self.assertNotIn("switch", row(dict(m, rings=[])))
        # no SSH in its boot system: Unlock disk would not help, and neither the switch nor its line says so
        self.assertIn("at its screen", row(dict(m, over_ssh=False))["switch"]["tip"])
        off = {"way": "by a person", "rings": m["rings"], "auto": False}
        self.assertIn("LUKS password at the console", unlock.line(dict(off, over_ssh=False)))
        self.assertIn("Unlock disk", unlock.line(dict(off, over_ssh=True)))
        c = controlmod.Control(self.fleet().path, kiwi_cmd=["kiwi-server"], run_dir=os.path.join(self.tmp, "ram"))
        self.assertEqual(c.argv("nbde-off", ["sorbet"])[-4:], ["unlock", c.fleet_path, "sorbet", "--automated", "off"][-4:])

    def test_the_report_says_what_the_disk_is_bound_to(self):
        self.assertEqual(facts.parse("luks=1\nluks_tang=http://127.0.0.1:7500 http://127.0.0.1:7502 \n")["tang_urls"],
                         ["http://127.0.0.1:7500", "http://127.0.0.1:7502"])
        self.assertNotIn("tang_urls", facts.parse("luks=1\n"))


class TestTheAgent(unittest.TestCase):
    setUp, run_agent = test_orders.TestAgentOrders.setUp, test_orders.TestAgentOrders.run_agent

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_it_keeps_the_word_when_it_is_the_control_nodes(self):
        kept = os.path.join(self.t, "run", "opener")

        def told(key=KEY, at=5000):
            with open(os.path.join(self.t, "answer"), "w") as f:
                f.write("opens %d %s\n" % (at, agent.opens_signature(key, "quince", at)))
            with mock.patch.dict(os.environ, {"KIWI_RUN": self.t + "/run"}):
                self.run_agent()
            if not os.path.exists(kept):
                return None
            with open(kept) as f:
                return f.read().strip()
        self.assertIsNone(told(key="another machine's key"))
        self.assertEqual(told(), "5000")
        self.assertEqual(told(at=5060), "5060")


class TestTheGuard(unittest.TestCase):
    answer = test_kiwiserver.TestNoLockout.answer

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_a_forwarded_tang_server_counts_while_the_control_node_is_there(self):
        kept = os.path.join(self.tmp, "opener")
        with mock.patch.dict(os.environ, {"KIWI_OPENER": kept}):
            self.assertEqual(self.answer([FORWARDED], [], opens=[])[0], 1)          # it never said so
            for ago, rc in ((10, 0), (290, 0), (400, 1), (-60, 0), (-900, 1)):
                write(kept, "%d\n" % (time.time() - ago))
                self.assertEqual(self.answer([FORWARDED], [], opens=[])[0], rc, ago)
            write(kept, "nonsense\n")
            self.assertEqual(self.answer([FORWARDED], [], opens=[])[0], 1)
            # a Tang server it reaches by itself is asked itself: the word is for a forwarded one only
            write(kept, "%d\n" % time.time())
            self.assertEqual(self.answer([FORWARDED.replace("127.0.0.1", "192.168.2.30")], [], opens=[])[0], 1)


    def test_the_guard_of_a_disk_with_its_password_only(self):
        script = unlock.INSTALL_KEY_ONLY.split("<<'KIWI_EOF'\n", 1)[1].split("KIWI_EOF\n", 1)[0]
        path, kept = os.path.join(self.tmp, "key-only"), os.path.join(self.tmp, "opener")
        write(path, script)

        def ask():
            r = subprocess.run(["sh", path], capture_output=True, text=True, env=dict(os.environ, KIWI_OPENER=kept))
            return r.returncode, r.stdout
        rc, said = ask()
        self.assertEqual(rc, 1)
        self.assertIn("the control node does not say that it sends it: no restart", said)
        write(kept, "%d\n" % (time.time() - 60))
        self.assertEqual(ask(), (0, ""))
        write(kept, "%d\n" % (time.time() - 600))
        self.assertEqual(ask()[0], 1)


if __name__ == "__main__":
    unittest.main()
