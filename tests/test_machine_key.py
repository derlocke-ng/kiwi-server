"""The machines' own WireGuard keys made new (docs/design/rotate-machine-keys.md, machinekey.py): made on the machine,
beside the old one on every master and standby master, the old one gone once the master heard the new one. A made-up
network, and the run cut off at every step: nobody is ever locked out, and the next run finishes it."""
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import test_kiwiserver as tk  # noqa: E402
from kiwiserver import bootrelay, cli, config, connect, machineagent, machinekey, remote, rotate, util, wgeasy, wgplain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


def _client_of(peers, name):
    return next(c for c in peers.state["clients"].values() if c["name"] == name)


class Cut(BaseException):
    """The power goes: nothing after this line runs (no KiwiError: nobody handles it)."""


class Fleet:
    def __init__(self, d):
        self.dir, self.path, self.hosts, self.defaults = d, os.path.join(d, "fleet.yaml"), {}, {}

    def resolve_path(self, p):
        return os.path.join(self.dir, p)

    def masters(self):
        return [h for h in self.hosts.values() if h.role == "master" and not h.standby_of]

    def standbys(self, name):
        return [h for h in self.hosts.values() if h.standby_of == name]

    def mesh_default(self):
        return "10.8.0.0/16"

    def mesh_of(self, _master):
        return self.mesh_default()

    def host(self, name, role, server_ip="", standby_of=None, **kw):
        h = types.SimpleNamespace(
            name=name, hostname=name + ".lab", role=role, fleet=self, standby_of=standby_of, target="debian", cfg={}, admin={},
            modules=["vpn-server"] if role == "master" else ["mesh"], role_settings={"docker_dir": "/srv"}, role_settings_raw={},
            module_settings={"vpn-server": {"wg_easy": False, "wg_host": name + ".example.org", "server_ip": server_ip,
                                            "wg_default_address": re.sub(r"\d+$", "x", server_ip)}} if role == "master" else {})
        h.__dict__.update(kw)
        self.hosts[name] = h
        return h


def peers_of(conf):
    """{public key: preshared key} of a master's wg0.conf, and its pairs [(old, new)]."""
    got = {re.search(r"(?m)^PublicKey = (\S+)", p).group(1): re.search(r"(?m)^PresharedKey = (\S+)", p).group(1)
           for p in conf.split("[Peer]")[1:]}
    return got, re.findall(r"(?m)^# Next = (\S+) (\S+) \S+$", conf)


class World:
    """The masters' VPN servers and the machines, as kiwi-stack and vpn-server's run.sh behave."""

    def __init__(self, fleet):
        self.fleet, self.confs, self.heard = fleet, {}, {}
        self.keys, self.runs, self.trials = {}, {}, {}      # machine: {public: private}; (machine, master): config
        self.away, self.held, self.cut_at, self.n, self.log = set(), False, None, 0, []
        self.disk = tempfile.mkdtemp()

    def point(self, what):
        self.n += 1
        self.log.append(what)
        if self.n == self.cut_at:
            raise Cut(what)

    def keep(self):
        self.point("before the store is on the disk")
        shutil.rmtree(self.disk)
        shutil.copytree(self.fleet.dir, self.disk)
        self.point("the store is on the disk")

    def lose_what_was_not_kept(self):
        shutil.rmtree(self.fleet.dir)
        shutil.copytree(self.disk, self.fleet.dir)

    def serves(self, name, conf):
        self.confs[name] = conf
        for k in [k for k, pub in self.heard.items() if k[0] == name and pub not in peers_of(conf)[0]]:
            del self.heard[k]

    def works(self, machine, carrier):
        """Does this machine's tunnel to the master work when `carrier` (it, or its standby) serves it?"""
        text = self.runs[(machine, carrier.standby_of or carrier.name)]
        got = peers_of(self.confs[carrier.name])[0]
        pub = wgeasy.public_key(wgeasy.private_key(text)) if wgeasy.private_key(text) else None
        return pub in got and got[pub] == re.search(r"(?m)^PresharedKey = (\S+)", text).group(1)

    def talk(self, machine, carrier):
        if self.works(machine, carrier):
            pub = wgeasy.public_key(wgeasy.private_key(self.runs[(machine, carrier.standby_of or carrier.name)]))
            self.heard[(carrier.name, machine)] = pub

    def config_arrives(self, name):
        """The machine's config from the network's data: kiwi-stack's preflight, the key filled in, the trial."""
        h = self.fleet.hosts[name]
        for m in self.fleet.masters():
            text = util.read_text(machinekey._conf(self.fleet, m, h))
            if wgeasy.own_key(text):
                pub = wgeasy.config_public(text)
                if pub not in self.keys[name]:
                    raise KiwiError("%s: names a WireGuard key it does not hold. Nothing was changed" % name)
                text = wgeasy.with_key(text, self.keys[name][pub])
            was = self.runs.get((name, m.name))
            if text != was and not self.held:
                self.runs[(name, m.name)] = text
                if was and not self.works(name, m):     # silent: back to the one it had
                    self.runs[(name, m.name)] = was
            self.talk(name, m)

    def apply(self, name):
        self.point("before the update of " + name)
        try:
            self.config_arrives(name)
        except KiwiError as e:
            self.log.append(str(e))
            return 1
        self.point("the update of " + name)
        return 0

    def pieces(self, meanwhile=lambda: None):
        """What the control node hands out by itself: every master's conf and every machine's config as the data says. The
        masters may have theirs first (`meanwhile`): a machine that is off the VPN then never gets its own."""
        for m in self.fleet.masters():
            for c in [m] + self.fleet.standbys(m.name):
                wgplain.write_confs(self.fleet, m)
                self.serves(c.name, util.read_text(wgplain.conf_path(self.fleet, c.name)))
        meanwhile()
        for h in self.fleet.hosts.values():
            if h.role != "master":
                try:
                    self.config_arrives(h.name)
                except KiwiError:
                    pass

    def run(self, tgt, script, data=None, **kw):
        name = tgt.split("@")[1]
        if name in self.away:
            raise KiwiError("%s does not answer" % name)
        self.point("before %s: %s" % (name, script.split("\n")[0][:40]))
        out = self._run(name, script, data)
        self.point("%s: %s" % (name, script.split("\n")[0][:40]))
        return out.encode()

    def _run(self, name, script, data):
        if script == machinekey.MAKE:
            private, public = wgplain.new_key()
            self.keys[name][public] = private
            return public + "\n"
        if script == machinekey.TIDY:
            named = {wgeasy.config_public(t) for (n, _m), t in self.runs.items() if n == name}
            self.keys[name] = {k: v for k, v in self.keys[name].items() if k in named}
            return ""
        if script == machinekey.PAIRS:
            got, pairs = peers_of(self.confs[name])
            last = {k[1]: v for k, v in self.heard.items() if k[0] == name}
            return "".join("%s %s a %s\n" % (o, n, "new" if n in last.values() else "old") for o, n in pairs)
        m = re.search(r"wg-key has (\S+) ", script)
        if m:
            return "yes" if m.group(1).strip("'") in self.keys[name] else "no"
        if "head -c" in script and data is not None:        # wgplain.push: the state, then the conf
            size = int(re.search(r"head -c (\d+)", script).group(1))
            self.serves(name, data[size:].decode())
            return "put"
        raise AssertionError("unexpected on %s: %s" % (name, script[:80]))


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.said = []
        for p in (mock.patch.object(util, "say", lambda *a, **k: self.said.append(a[0])),
                  mock.patch.object(util, "warn", lambda *a, **k: self.said.append(a[0])),
                  mock.patch.object(remote, "reach", lambda h, *a: "root@" + h.name)):
            p.start()
            self.addCleanup(p.stop)
        self.new()

    def new(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        self.f = f = Fleet(d)
        self.a = f.host("gate", "master", "10.8.0.1")
        self.b = f.host("gate-two", "master", "10.9.0.1")
        self.s = f.host("gate-spare", "master", "10.8.0.1", standby_of="gate")
        self.deb = f.host("deb", "node")
        self.other = f.host("sky", "node")
        self.w = World(f)
        self.addCleanup(shutil.rmtree, self.w.disk, True)
        for h in (self.deb, self.other):
            self.w.keys[h.name] = {}
            for m in (self.a, self.b):
                p = wgplain.Peers(f, m)
                p.create(h.hostname)
                util.write_text(machinekey._conf(f, m, h), p.configuration(p.client(h.hostname)["id"]), 0o600)
        self.w.pieces()
        shutil.rmtree(self.w.disk)
        shutil.copytree(f.dir, self.w.disk)
        self.first = {(n, m): wgeasy.config_public(t) for (n, m), t in self.w.runs.items()}
        self.patch = mock.patch.object(remote, "run", self.w.run)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        return self.w

    def rotate(self, *names, **kw):
        t = [0]
        kw.setdefault("say", self.said.append)

        def sleep(s):
            t[0] += s
        with mock.patch.object(machinekey.time, "sleep", sleep):
            real = machinekey.Rotation.__init__

            def init(me, *a, **k):
                real(me, *a, **dict(k, sleep=sleep, clock=lambda: t[0]))
            with mock.patch.object(machinekey.Rotation, "__init__", init):
                return machinekey.rotate(self.f, self.w.apply, names, keep=self.w.keep, **kw)

    def assertNobodyOut(self, note=""):
        for h in (self.deb, self.other):
            for m in (self.a, self.b, self.s):
                self.assertTrue(self.w.works(h.name, m), "%s is off the VPN of %s %s" % (h.name, m.name, note))

    def assertDone(self, *names, note=""):
        for n in names:
            for m in (self.a, self.b):
                pub = wgeasy.public_key(wgeasy.private_key(self.w.runs[(n, m.name)]))
                self.assertNotEqual(pub, self.first[(n, m.name)], note)
                text = util.read_text(machinekey._conf(self.f, m, self.f.hosts[n]))
                self.assertTrue(wgeasy.own_key(text), note)                     # its private half is on the machine alone
                self.assertEqual(wgeasy.config_public(text), pub, note)
                for c in [m] + self.f.standbys(m.name):
                    got, pairs = peers_of(self.w.confs[c.name])
                    self.assertEqual((pub in got, self.first[(n, m.name)] in got, pairs), (True, False, []), note)
        state = rotate.load(self.f)
        self.assertEqual(machinekey.pending(self.f, state), [], note)
        for d, _dirs, files in os.walk(self.f.dir):
            for x in files:
                t = util.read_text(os.path.join(d, x))
                for n in names:
                    for private in self.w.keys[n].values():
                        self.assertNotIn(private, t, "the private key of %s is in %s %s" % (n, x, note))


class MachineKeyTest(Case):
    def test_a_machine_makes_its_keys_and_the_old_ones_go(self):
        self.assertEqual(self.rotate("deb"), [])
        self.assertNobodyOut()
        self.assertDone("deb")
        self.assertEqual(self.w.runs[("sky", "gate")].count("# PublicKey"), 0)      # the others as they were
        self.assertEqual(len(self.w.keys["deb"]), 2)                                # one for each master
        self.assertIn("make a network backup now", self.said[-1])
        self.assertRegex(rotate.load(self.f)["last"]["machine-key:deb"], r"^\d{4}-")
        # and once more, from a key that was made on the machine
        self.first = {(n, m): wgeasy.config_public(t) for (n, m), t in self.w.runs.items()}
        self.assertEqual(self.rotate("deb"), [])
        self.assertDone("deb")

    def test_an_apply_between_the_window_and_the_control_nodes_look(self):
        """It ends the first master's part (cmd_apply: heard): the control node goes on with the second one all the same."""
        self.w.held = True
        self.assertEqual(self.rotate("deb"), ["deb"])
        self.w.held = False                                                         # its maintenance window came
        self.assertEqual(self.w.apply("deb"), 0)
        self.assertEqual(machinekey.heard(self.f, ["deb"], keep=self.w.keep), [])
        state = rotate.load(self.f)
        self.assertEqual(state["machine_key"]["pending"]["deb"]["at"], {})
        own = "kiwi-engine own " + " ".join(wgeasy.config_public(t) for (n, _m), t in self.w.runs.items() if n == "deb") + "\n"
        self.assertEqual(machinekey.answered(self.f, state, {"deb": own}), ["deb"])
        self.assertEqual(self.rotate("deb"), [])
        self.assertDone("deb")
        self.assertNobodyOut()

    def test_all_of_them_and_one_that_is_off_waits(self):
        self.w.away.add("sky")
        self.assertEqual(self.rotate(), ["sky"])
        self.assertDone_except("sky")
        self.assertNobodyOut()
        self.w.away.clear()
        self.assertEqual(self.rotate(), [])                 # the ones that wait, not all of them again
        self.assertDone("deb", "sky")

    def assertDone_except(self, name):
        self.assertEqual(machinekey.pending(self.f, rotate.load(self.f)), [name])
        self.assertEqual(wgeasy.config_public(self.w.runs[(name, "gate")]), self.first[(name, "gate")])

    def test_a_cut_at_every_step_locks_nobody_out(self):
        """The power goes at step 1, 2, 3 …: before and after every call to a machine and every write of the store to the
        disk. With what was not written yet lost, and with it there. The network's data then reaches every master and
        machine (their pieces), and the machine is on the VPN of both masters and of the standby master; the next run
        finishes the rotation."""
        self.rotate("deb")
        steps = self.w.n
        self.assertGreater(steps, 40)
        for lost in (True, False):
            for n in range(1, steps + 1):
                self.new()
                self.w.cut_at = n
                try:
                    self.rotate("deb")
                    self.fail("no cut at %d" % n)
                except Cut as e:
                    note = "(cut %d, %s%s)" % (n, e, ", what was not on the disk is lost" if lost else "")
                self.assertNobodyOut(note)                  # as it stands, before anything else happens
                if lost:
                    self.w.lose_what_was_not_kept()
                self.assertNobodyOut(note)
                self.w.pieces(lambda: self.assertNobodyOut(note + " with the masters' pieces"))
                self.assertNobodyOut(note + " with its pieces")
                self.assertEqual(self.rotate("deb"), [], note)
                self.assertNobodyOut(note + " finished")
                self.assertDone("deb", note=note)

    def test_the_spare_control_node_takes_over_at_every_step(self):
        """The spare has the network data from before the job, and what the job had it given since (spare_knows): with that on
        every master nobody is off the VPN, whatever step the takeover came at, and the rotation is finished from there."""
        def knows():
            self.w.point("the spare is asked")
            shutil.rmtree(spare)
            shutil.copytree(self.w.disk, spare)
            self.w.point("the spare has it")
            return ""
        spare = os.path.join(self.tmp, "spare")
        with mock.patch.object(machinekey, "spare_knows", knows):
            self.new()
            shutil.copytree(self.w.disk, spare)
            self.rotate()
            steps = self.w.n
            self.assertGreater(steps, 90)
            for n in range(1, steps + 1):
                self.new()
                shutil.rmtree(spare)
                shutil.copytree(self.w.disk, spare)
                self.w.cut_at = n
                with self.assertRaises(Cut) as cut:
                    self.rotate()
                note = "(taken over at %d, %s)" % (n, cut.exception)
                shutil.rmtree(self.f.dir)
                shutil.copytree(spare, self.f.dir)
                self.w.pieces(lambda: self.assertNobodyOut(note + " with the masters' pieces"))
                self.assertNobodyOut(note + " with its pieces")
                if n % 7 == 0:
                    self.assertEqual(self.rotate(), [], note)
                    self.assertNobodyOut(note + " finished")
                    self.assertDone("deb", "sky", note=note)

    def test_a_spare_that_is_off_is_said_once_and_does_not_stop_it(self):
        with mock.patch.object(machinekey, "spare_knows", lambda: "it does not answer"):
            self.assertEqual(self.rotate(), [])
        self.assertDone("deb", "sky")
        self.assertEqual(len([x for x in self.said if "the spare control node does not have the new WireGuard keys yet (it does not answer)" in x]), 1)

    def test_a_master_that_starts_again_in_between(self):
        """run.sh reads its pairs again, and has heard nobody yet: the old key stays until the machine is heard."""
        self.w.held = True                                  # (its restart waits for the maintenance window)
        self.assertEqual(self.rotate("deb"), ["deb"])
        self.assertIn("gate has not heard its next WireGuard key yet", " ".join(self.said))
        self.w.heard.clear()
        self.assertEqual(self.rotate("deb"), ["deb"])
        self.assertNobodyOut()
        self.assertEqual(len(peers_of(self.w.confs["gate"])[1]), 1)     # the same next key, not another one each time
        self.w.held = False
        self.assertEqual(self.rotate("deb"), [])
        self.assertDone("deb")

    def test_a_standby_master_that_is_off_stops_it_before_the_machine_changes(self):
        self.w.away.add("gate-spare")
        self.assertEqual(self.rotate("deb"), ["deb"])
        self.assertEqual(wgeasy.config_public(self.w.runs[("deb", "gate")]), self.first[("deb", "gate")])
        self.assertEqual(wgeasy.config_public(util.read_text(machinekey._conf(self.f, self.a, self.deb))), self.first[("deb", "gate")])
        self.assertNobodyOut()
        self.w.away.clear()
        self.assertEqual(self.rotate("deb"), [])
        self.assertDone("deb")

    def test_skipped_before_and_after_it_was_told(self):
        self.w.away.add("gate-spare")                       # stops before the machine is told
        self.rotate("deb")
        self.w.away.clear()
        self.assertEqual(self.rotate(waive=["deb"]), [])
        self.assertEqual(peers_of(self.w.confs["gate"])[1], [])
        self.assertNobodyOut()
        self.w.held = True                                  # told, its restart waits: which key it has is not known here
        self.rotate("deb")
        self.assertEqual(self.rotate(waive=["deb"]), [])
        self.assertIn("keep both", self.said[-1])
        self.assertEqual(len(peers_of(self.w.confs["gate"])[1]), 1)
        self.w.held = False
        self.w.pieces()                                     # it takes the new one later: still let in
        self.assertNobodyOut()
        self.assertEqual(self.rotate("deb"), [])
        self.assertDone("deb")

    def test_a_machine_installed_anew_gets_a_key_made_here(self):
        for told in (False, True):                          # after a rotation, and in the middle of one
            self.new()
            if told:
                self.w.held = True
            self.rotate("deb")
            self.w.held = False
            self.w.keys["deb"] = {}                         # its disk is a new one
            for m in ("gate", "gate-two"):
                self.w.runs[("deb", m)] = "[Interface]\nPrivateKey = \n[Peer]\nPresharedKey = none\n"
            gone = machinekey.lost(self.f, [self.deb, self.other])
            self.assertEqual([(h.name, m.name) for h, m in gone], [("deb", "gate"), ("deb", "gate-two")][:1 if told else 2])
            for h, m in gone:
                machinekey.again(self.f, h, m, keep=self.w.keep)
            self.assertFalse(wgeasy.own_key(util.read_text(machinekey._conf(self.f, self.a, self.deb))))
            self.assertEqual(self.w.apply("deb"), 0)
            self.assertNobodyOut()
            self.assertEqual(self.rotate("deb") if told else machinekey.heard(self.f, ["deb"], keep=self.w.keep), [] if told else ["deb"])
            self.assertNobodyOut()
            self.assertEqual(peers_of(self.w.confs["gate"])[1], [])
            self.assertNotIn('"private"', util.read_text(self.f.resolve_path(rotate.STATE)))
            self.assertEqual(machinekey.lost(self.f, [self.deb]), [])

    def test_only_the_key_file_is_gone_while_its_tunnel_runs(self):
        """The master heard the next key, and the machine does not hold its file any more: the key it runs with is not the
        one that goes from the master for the one made here."""
        self.w.held = True
        self.rotate("deb")
        self.w.held = False
        self.assertEqual(self.w.apply("deb"), 0)            # its tunnel has the next key, and the master heard it
        self.w.keys["deb"] = {}
        self.assertNobodyOut()
        for m in (self.a, self.b):
            entry = ((rotate.load(self.f).get("machine_key") or {}).get("pending") or {}).get("deb")
            real = self.w.serves
            with mock.patch.object(self.w, "serves", lambda n, c: (real(n, c), self.assertNobodyOut("(told %s, %s)" % (n, entry)))):
                for h, x in machinekey.lost(self.f, [self.deb]):
                    machinekey.again(self.f, h, x, keep=self.w.keep)
        self.assertNobodyOut()
        self.assertEqual(self.rotate("deb"), [])
        self.assertNobodyOut()
        self.assertEqual(peers_of(self.w.confs["gate"])[1], [])

    def test_a_master_that_does_not_say_which_key_runs_changes_nothing(self):
        self.w.held = True
        self.rotate("deb")
        self.w.held = False
        self.w.apply("deb")
        self.w.keys["deb"] = {}
        before, real = util.read_text(self.f.resolve_path("secrets/wg-easy/gate.json")), self.w._run
        self.w._run = lambda name, script, data: (_ for _ in ()).throw(KiwiError("no")) if script == machinekey.PAIRS else real(name, script, data)
        with self.assertRaisesRegex(KiwiError, "does not say which WireGuard key deb runs with"):
            machinekey.again(self.f, self.deb, self.a, keep=self.w.keep)
        self.assertEqual(util.read_text(self.f.resolve_path("secrets/wg-easy/gate.json")), before)
        self.assertNobodyOut()

    def test_installed_anew_right_after_its_new_key_was_heard(self):
        """The master took the next key for good, and the run ended before it noted that: the machine that is installed anew
        then gets another one, not the one its disk took along."""
        self.w.held = True
        self.rotate("deb")
        self.w.held = False
        self.w.apply("deb")
        wgplain.Peers(self.f, self.a).take_next(self.deb.hostname)
        self.w.keys["deb"] = {}
        machinekey.again(self.f, self.deb, self.a, keep=self.w.keep)
        text = util.read_text(machinekey._conf(self.f, self.a, self.deb))
        self.assertTrue(wgeasy.private_key(text))
        self.assertEqual(wgeasy.public_key(wgeasy.private_key(text)), wgeasy.config_public(text))
        self.assertEqual(self.w.apply("deb"), 0)
        self.assertNobodyOut()

    def test_one_machine_whose_master_does_not_answer_does_not_stop_the_others(self):
        self.w.held = True
        self.rotate()
        self.w.held = False
        for n in ("deb", "sky"):
            self.w.apply(n)
        real = machinekey.Rotation.settle
        with mock.patch.object(machinekey.Rotation, "settle",
                               lambda me, h, m, wait=0: (_ for _ in ()).throw(KiwiError("off")) if h.name == "deb" else real(me, h, m, wait)):
            machinekey.heard(self.f, ["deb", "sky"], keep=self.w.keep)
        self.assertEqual({n: list(e["at"]) for n, e in rotate.load(self.f)["machine_key"]["pending"].items()}, {"deb": ["gate"], "sky": []})
        self.assertIn("deb: the rotation of its WireGuard key goes on later: off", self.said)

    def test_install_media_bring_a_key_and_the_running_machine_stays_on_the_vpn(self):
        machinekey.for_media(self.f, self.deb, keep=self.w.keep)
        self.assertEqual(machinekey.pending(self.f, rotate.load(self.f)), [])       # the key it has is in the data: as ever
        self.w.held = True
        self.rotate("deb")
        with self.assertRaisesRegex(KiwiError, "make its install media after that"):
            machinekey.for_media(self.f, self.deb, keep=self.w.keep)
        self.w.held = False
        self.rotate("deb")
        machinekey.for_media(self.f, self.deb, keep=self.w.keep)
        self.assertNobodyOut()
        self.assertTrue(wgeasy.private_key(util.read_text(machinekey._conf(self.f, self.a, self.deb))))
        self.w.pieces()                                     # until it is installed anew it runs, with either
        self.assertNobodyOut()

    def test_install_media_from_before_are_outdated(self):
        import time
        at = lambda: rotate.load(self.f)                                             # noqa: E731
        now = time.time()
        self.assertFalse(rotate.media_outdated(at(), "deb", now - 60))
        self.rotate("deb")
        self.assertTrue(rotate.media_outdated(at(), "deb", now - 60))
        self.assertFalse(rotate.media_outdated(at(), "sky", now - 60))               # (its key is as it was)
        self.assertFalse(rotate.media_outdated(at(), "deb", now + 60))
        machinekey.for_media(self.f, self.deb, keep=self.w.keep)                     # the new ones bring a key made here
        self.assertFalse(rotate.media_outdated(at(), "deb", time.time()))
        self.assertTrue(any("install media you have not used yet again" in x for x in self.said), self.said)
        # a new seed: under way, then done
        t = 1798020000
        begun, ended = (time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(x)) for x in (t, t + 172800))
        for state in ({"seed": {"started": begun}}, {"last": {"seed": ended}, "began": {"seed": begun}}):
            self.assertEqual([rotate.media_outdated(state, "deb", t + x) for x in (-1, 0, 86400)], [True, False, False])

    def test_nothing_changes_on_it_before_every_master_has_its_next_key(self):
        """A standby master that did not take the conf: the machine would be off it when it takes over."""
        serves = self.w.serves
        self.w.serves = lambda name, conf: None if name == "gate-spare" else serves(name, conf)
        self.assertEqual(self.rotate("deb"), ["deb"])
        self.assertIn("gate-spare's VPN server does not have the next WireGuard key of deb yet", " ".join(self.said))
        self.assertFalse(wgeasy.own_key(util.read_text(machinekey._conf(self.f, self.a, self.deb))))
        self.w.pieces()
        self.assertNobodyOut()
        self.w.serves = serves
        self.assertEqual(self.rotate("deb"), [])
        self.assertDone("deb")

    def test_what_has_no_key_to_rotate(self):
        self.deb.target = "coreos-ram"
        with self.assertRaisesRegex(KiwiError, "runs in RAM"):
            self.rotate("deb")
        self.deb.target = "debian"
        elsewhere, own = ({"wireguard_config": "secrets/%s.conf" % x} for x in ("elsewhere", "deb.lab"))
        for modules, raw, takes in (
                (["vpn-client"], {"vpn-client": elsewhere}, ["gate-two"]), (["vpn-client"], {"vpn-client": own}, ["gate", "gate-two"]),
                # (with the mesh app the VPN client is another VPN's, and config_b the second master's)
                (["mesh", "vpn-client"], {"vpn-client": elsewhere}, ["gate", "gate-two"]),
                (["mesh"], {"mesh": {"config_b": "secrets/deb.lab@gate-two.conf"}}, ["gate", "gate-two"]),
                (["mesh"], {"mesh": {"config_a": "secrets/elsewhere.conf"}}, ["gate-two"])):
            self.deb.modules, self.deb.role_settings_raw = modules, raw
            self.assertEqual([m.name for m in machinekey.tunnels(self.f, self.deb)], takes, raw)
        self.deb.modules, self.deb.role_settings_raw = ["mesh"], {}
        self.a.module_settings["vpn-server"]["wg_easy"] = self.b.module_settings["vpn-server"]["wg_easy"] = True
        with self.assertRaisesRegex(KiwiError, "no tunnel to a master with plain WireGuard"):
            self.rotate("deb")

    def test_not_while_the_masters_own_key_is_rotated_and_the_other_way_round(self):
        under = {"gate": {"old": "a", "new": "b", "begun": "2026-12-22", "address": "10.8.0.1"}}
        rotate._change(self.f, lambda s: s.update(wireguard=under))
        self.assertEqual(self.rotate("deb"), ["deb"])
        self.assertIn("the WireGuard key of the master gate is being rotated", " ".join(self.said))
        rotate._change(self.f, lambda s: s.clear())
        self.w.held = True
        self.rotate("deb")
        with self.assertRaisesRegex(KiwiError, "deb gets a new WireGuard key on gate: finish that first"):
            rotate.wireguard(self.f, "gate")

    def test_the_unlock_tunnels_gate_knows_both_keys_meanwhile(self):
        first = [self.first[("deb", "gate")]]
        self.assertEqual(bootrelay._wg_keys(self.deb, self.a), first)
        self.assertEqual(bootrelay._wg_keys(self.deb, self.b), [self.first[("deb", "gate-two")]])   # (its key there, not the first master's)
        gates = []
        with mock.patch.object(bootrelay, "_record", lambda f: {"masters": {"gate": {}}}), \
                mock.patch.object(bootrelay, "setup_master", lambda m, tgt: gates.append((m.name, bootrelay._wg_keys(self.deb, m)))):
            self.w.held = True
            self.rotate("deb")
            new = rotate.load(self.f)["machine_key"]["pending"]["deb"]["at"]["gate"]["new"]
            self.assertEqual(gates, [("gate", first + [new])])              # before the machine heard of it
            self.w.held = False
            self.rotate("deb")
            self.assertEqual(gates[-1], ("gate", [new]))


class ThroughTheCommandsTest(tk.Base):
    """`apply` and `build` of one machine whose keys were made on it, with the real settings of a network of two masters."""

    def setUp(self):
        super().setUp()
        vpn = {"wg_host": "vpn.example.org", "wg_easy": False}
        self.f = self.fleet({"defaults": dict(self.base_defaults(), master={"mesh_subnet": "10.8.0.0/16"}), "hosts": {
            "gate": {"role": "master", "master": self.master(**{"vpn-server": dict(vpn)})},
            "gate-b": {"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16", **{"vpn-server": dict(vpn, wg_host="vpn-b.example.org")})},
            "sh3": {"role": "node", "node": {"preset": "minimal", "modules": ["mesh"]}}}})
        self.holds, self.asked, self.sent, self.said = False, [], [], ""
        self.cli("enroll", self.f.path, "sh3")
        self.cli("enroll", self.f.path, "sh3", "--reuse-peer")
        fleet = self.now()
        for m in fleet.masters():               # after a rotation: made on the machine, only its public half is here
            path, public = machinekey._conf(fleet, m, fleet.hosts["sh3"]), wgplain.new_key()[1]
            util.write_text(path, wgeasy.with_own_key(util.read_text(path), public, "psk"), 0o600)
            peers = wgplain.Peers(fleet, m)
            _client_of(peers, "sh3.kiwi").update(publicKey=public, privateKey="", preSharedKey="psk")
            util.write_text(wgplain.state_path(fleet, m.name), json.dumps(peers.state), 0o600)

    def now(self):
        return config.Fleet.load(self.f.path)

    def private(self):
        """The masters whose config for the machine has its private half here."""
        fleet = self.now()
        return [m.name for m in fleet.masters() if wgeasy.private_key(util.read_text(machinekey._conf(fleet, m, fleet.hosts["sh3"])))]

    def run_on(self, tgt, script, *_a, **_k):
        name = tgt.split("@")[-1].split(".")[0]
        if "wg-key has" in script:
            self.asked.append(name)
            return b"yes\n" if self.holds else b"no\n"
        if script == machinekey.PAIRS:
            conf = util.read_text(self.now().resolve_path("secrets/wg-easy/%s.conf" % name))
            return "".join("%s %s a old\n" % p for p in peers_of(conf)[1]).encode()
        return b"put" if "head -c" in script else b""

    def cli(self, *argv, **more):
        out = io.StringIO()
        with contextlib.ExitStack() as st:
            for p in [mock.patch.object(remote, "run", self.run_on), mock.patch.object(remote, "answering", lambda h: remote.target(h)),
                      mock.patch.object(remote, "reach", lambda h, *a, **k: "core@%s.kiwi" % h.name),
                      mock.patch.object(remote, "run_apart", tk.apart(lambda tgt, script, *a, **k: self.sent.append(tgt) or 0)),
                      mock.patch.object(connect, "resolves", lambda n, s: True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out)] \
                    + [mock.patch.object(o, n, v) for (o, n), v in more.get("also", {}).items()]:
                st.enter_context(p)
            rc = cli.main(list(argv))
        self.said = out.getvalue()
        return rc

    def test_an_apply_of_one_machine_that_was_installed_anew(self):
        self.assertEqual(self.private(), [])
        self.assertEqual(self.cli("apply", self.f.path, "sh3"), 0, self.said)
        self.assertEqual((sorted(set(self.asked)), self.private()), (["sh3"], ["gate", "gate-b"]), self.said)
        self.assertEqual(self.sent, ["core@sh3.kiwi"])
        self.assertIn("a new WireGuard key for gate-b, made here", self.said)

    def test_an_apply_of_one_that_has_its_keys(self):
        self.holds = True
        self.assertEqual(self.cli("apply", self.f.path, "sh3"), 0, self.said)
        self.assertEqual(self.private(), [])

    def test_an_apply_ends_a_rotation_that_waited(self):
        heard = []
        self.holds = True
        self.assertEqual(self.cli("apply", self.f.path, "sh3", also={(machinekey, "heard"): lambda f, names, **k: heard.append(names)}), 0, self.said)
        self.assertEqual(heard, [["sh3"]])

    def test_install_media_with_its_role_bring_the_keys(self):
        media = []

        def build(r, host, _cache):
            r.prepare(host)
            media.append([wgeasy.private_key(v.decode()) for k, v in host.module_files.items() if "config" in k])
            path = os.path.join(self.tmp, "sh3.iso")
            tk.write(path, "x")
            return types.SimpleNamespace(iso=path)
        self.assertEqual(self.cli("build", self.f.path, "sh3", "--self-contained", also={(cli.Renderer, "build"): build}), 0, self.said)
        self.assertEqual(([bool(x) for x in media[0]], self.private()), ([True, True], ["gate", "gate-b"]), self.said)


class TextTest(unittest.TestCase):
    CONF = ("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\nDNS = 10.8.0.1\nMTU = 1360\n\n[Peer]\nPublicKey = %s\n"
            "PresharedKey = p1\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n")

    def test_a_config_with_the_machines_own_key(self):
        private, public = wgplain.new_key()
        server, own = wgplain.new_key()[1], wgplain.new_key()[1]
        conf = self.CONF % (private, server)
        self.assertEqual(wgeasy.config_public(conf), public)
        got = wgeasy.with_own_key(conf, own, "p2")
        self.assertEqual(got, (self.CONF % ("", server)).replace("PrivateKey = \n", "# PublicKey = %s\nPrivateKey = \n" % own)
                         .replace("PresharedKey = p1\n", "PresharedKey = p2\n"))
        self.assertEqual((wgeasy.config_public(got), wgeasy.own_key(got)), (own, True))
        again = wgeasy.with_own_key(got, public, "p3", private)         # one made here: with its private half
        self.assertEqual(again, (self.CONF % (private, server)).replace("PrivateKey", "# PublicKey = %s\nPrivateKey" % public)
                         .replace("PresharedKey = p1\n", "PresharedKey = p3\n"))
        self.assertEqual(wgeasy.config_public("[Interface]\nPrivateKey = \n"), "")
        self.assertIn("[Peer]\nPresharedKey = p4\n", wgeasy.with_own_key(conf.replace("PresharedKey = p1\n", ""), own, "p4"))

    def test_what_the_agent_says(self):
        self.assertEqual(machinekey.told_own("kiwi-engine agent 10\nkiwi-engine own A= B=\n"), ["A=", "B="])
        self.assertEqual(machinekey.told_own("kiwi-engine agent 10\n"), [])
        self.assertIn('kiwi-engine own$("$stack" wg-key state', machineagent.SCRIPT)
        f = types.SimpleNamespace(hosts={"deb": 1, "sky": 1})
        state = {"machine_key": {"pending": {"deb": {"at": {"gate": {"new": "A=", "given": "2026"}}},
                                             "sky": {"at": {"gate": {"new": "C=", "given": None}}}}}}
        reports = {"deb": "kiwi-engine own A=\n", "sky": "kiwi-engine own C=\n"}
        self.assertEqual(machinekey.answered(f, state, reports), ["deb"])
        self.assertEqual(machinekey.answered(f, state, {"deb": "kiwi-engine own Z=\n"}), [])
        state["machine_key"]["pending"]["deb"] = {"at": {}, "done": ["gate"]}      # the next master's turn
        self.assertEqual(machinekey.answered(f, state, reports), ["deb"])
        state["machine_key"]["pending"]["deb"]["done"] = []                         # asked for, nothing begun
        self.assertEqual(machinekey.answered(f, state, reports), [])


class VendoredTest(unittest.TestCase):
    """What a rotation needs on the machines (kiwi-stack) and the masters (kiwi-modules) is in the copies kept here: a machine
    asked for a key by a kiwi-stack that makes none, or a master that knows no pair, only waits."""

    def test_the_copies_here_know_it(self):
        def has(path, *words):
            text = util.read_text(os.path.join(HERE, "..", *path.split("/")))
            self.assertEqual([w for w in words if w not in text], [], "%s is from before: vendor the newer one (tools/vendor.sh)" % path)
        has("roles/common/lib.sh", "ks_wg_preflight", "ks_seed_before")
        has("roles/common/kiwi-stack", "wg-key")
        has("modules/vpn-server/run.sh.j2", "/run/kiwi-next")


if __name__ == "__main__":
    unittest.main()
