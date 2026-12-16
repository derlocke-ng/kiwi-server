"""A master whose disk the control node opens at boot restarts for its updates (backlog 122): the control node says with
every report's answer that it would open it now, the machine's agent keeps that for five minutes, and the restart of its
maintenance window asks for it. Until 2.371.0 its restart timer was switched off and the updates of the one machine on the
Internet waited for a person, for good."""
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
from kiwiserver import config, control as controlmod, machineagent as agent, roles as rolesmod, unlock  # noqa: E402

FORWARDED = "1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://127.0.0.1:7500\"}]}}'"


class Base(unittest.TestCase):
    """A master at a hoster, its Tang server at home; a control node (or none)."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def fleet(self, control=True, recovery=None, **more):
        net = {"dhcp": False, "gateway": "192.168.2.1"}
        raw = {"defaults": {"domain": "home", "network": dict(net, dns=["9.9.9.9"]), **({"recovery": recovery} if recovery else {})}, "hosts": {
            "sorbet": {"target": "debian", "disk": "/dev/sda", "role": "master", "debian": {"encrypt": True}, "network": {"dhcp": True},
                       "master": {"vpn-server": {"wg_host": "203.0.113.40"}},
                       "unlock": dict({"rings": ["home"], "threshold": 1, "ssh": True, "via": {"home": "http://127.0.0.1:7500"}}, **more)},
            "papaya": {"target": "debian", "disk": "/dev/sda", "role": "node", "network": {"address": "192.168.2.30/24"},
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
        """A new network: the master is set up before the first machine at home, so its disk is not bound yet. As soon as the Tang
        server answers, the control node applies the master once."""
        f, now, up, jobs = self.fleet(), [10 ** 6], [False], []
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=lambda: now[0], run_dir=os.path.join(self.tmp, "ram"))
        row = {"host": "sorbet", "state": "ok", "facts": {"encryption": "key"}}
        with mock.patch.object(controlmod.Control, "locked", lambda _self: False), mock.patch.object(c, "status", lambda: {"hosts": [row]}), \
                mock.patch.object(c, "_tang_there", lambda p: up[0]), \
                mock.patch.object(c, "start", lambda action, hosts, user="": jobs.append((action, hosts, user)) or "job-1"):
            self.assertIsNone(c.bind_tick())                    # it does not run yet
            up[0] = True
            self.assertEqual(c.bind_tick(), "job-1")
            self.assertEqual(jobs, [("apply", ["sorbet"], "control")])
            now[0] += 600
            self.assertIsNone(c.bind_tick())                    # (not again at once, whatever came of it)
            now[0] += c.BIND_AGAIN
            row["facts"]["encryption"] = "bound"
            self.assertIsNone(c.bind_tick())                    # it is bound: nothing to do, ever
            row["facts"]["encryption"] = "key"
            row["state"] = "gone"
            self.assertIsNone(c.bind_tick())                    # not there: nothing to apply
        self.assertEqual(len(jobs), 1)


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
