"""The peers in the network data, the master's wg0.conf and the end of a one-time place."""
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from fakemaster import FakeMaster  # noqa: E402
from kiwiserver import backup, util, wgconf, wgplain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Fleet:
    def __init__(self, d, standbys=()):
        self.dir, self._standbys, self.hosts = d, list(standbys), {}

    def resolve_path(self, p):
        return os.path.join(self.dir, p)

    def standbys(self, name):
        return [s for s in self._standbys if s.standby_of == name]

    def masters(self):
        return [h for h in self.hosts.values() if not h.standby_of]

    def mesh_default(self):
        return "10.8.0.0/16"

    defaults = {}


def master(fleet, name="gate", **vs):
    h = types.SimpleNamespace(name=name, modules=["vpn-client", "vpn-server"], standby_of=None, fleet=fleet,
                              role_settings={"docker_dir": "/home/core/docker"},
                              module_settings={"vpn-server": dict({"wg_host": "vpn.example.org", "wg_port": 51820,
                                                                   "server_ip": "10.8.0.1"}, **vs)})
    fleet.hosts[name] = h
    return h


class PeersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.standby = types.SimpleNamespace(name="gate-b", standby_of="gate", modules=["vpn-server"], fleet=None,
                                             module_settings={}, role_settings={})
        self.fleet = Fleet(self.tmp, [self.standby])
        self.standby.fleet = self.fleet
        self.m = master(self.fleet)

    def test_a_join_checks_a_kept_connection_before_sending_the_peers_once(self):
        self.enterContext(mock.patch.object(tempfile, "tempdir", self.tmp))
        self.enterContext(mock.patch.dict(os.environ, KIWI_SSH_REUSE="1"))
        wgplain.Peers(self.fleet, self.m).create("anna")
        for state in ("dead", "stuck", "warm", "cold", "refused"):
            sent, probes = [], []

            def run(argv, **kw):
                if kw.get("input"):
                    sent.append(argv)
                    return subprocess.CompletedProcess(argv, 1 if state == "refused" else 0, b"put\nloaded\n", b"failed")
                self.assertLessEqual(kw["timeout"], 3)
                probes.append(argv[-2] if "-O" in argv else argv[-1])
                if state == "stuck" or (argv[-1] == "true" and state == "dead"):
                    raise subprocess.TimeoutExpired(argv, kw["timeout"])
                return subprocess.CompletedProcess(argv, int(state == "cold"), b"", b"")

            loaded = {}
            with self.subTest(state=state):
                if state == "refused":
                    with self.assertRaisesRegex(KiwiError, "failed"):
                        wgplain.push(self.m, "core@gate", runner=run, loaded=loaded)
                else:
                    wgplain.push(self.m, "core@gate", runner=run, loaded=loaded)
                    self.assertEqual(loaded, {"gate": True})
                self.assertEqual(len(sent), 1)
                self.assertEqual("true" in probes, state not in ("cold", "stuck"))
                self.assertEqual("stop" in probes, state in ("dead", "stuck"))
                self.assertEqual("ControlPath=none" in sent[0], state == "stuck")

    def test_a_join_also_checks_the_standby_but_only_reports_the_master(self):
        wgplain.Peers(self.fleet, self.m).create("anna")
        loaded, checked = {}, []

        def run(tgt, script, data, runner):
            if runner is not subprocess.run:
                checked.append(tgt)
            return b"same\nloaded\n"

        with mock.patch.object(wgplain.remote, "answering", lambda h: h.name), mock.patch.object(wgplain.remote, "run", run):
            self.assertEqual(wgplain.push_all(self.fleet, self.m, loaded=loaded), [])
        self.assertEqual(checked, ["gate", "gate-b"])
        self.assertEqual(loaded, {"gate": True})

    def test_a_master_gets_its_own_key_and_peers(self):
        self.assertEqual(wgplain.owner(self.standby), "gate")
        p = wgplain.Peers(self.fleet, self.m)
        a = p.create("papaya.home")
        b = p.create("annas-phone")
        self.assertEqual((a["address"], b["address"]), ("10.8.0.2", "10.8.0.3"))
        self.assertNotIn("privateKey", a)
        with self.assertRaisesRegex(KiwiError, "on its VPN already"):
            p.create("annas-phone")
        conf = p.configuration(b["id"])
        priv = wgconf.private_key(conf)
        self.assertTrue(wgconf.is_public_key(wgconf.public_key(priv)))
        self.assertIn("Address = 10.8.0.3/24\nDNS = 10.8.0.1\n", conf)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\nEndpoint = vpn.example.org:51820\n", conf)
        self.assertIn("PublicKey = %s\n" % p.state["server"]["publicKey"], conf)
        st = json.loads(open(wgplain.state_path(self.fleet, "gate")).read())
        self.assertEqual(sorted(c["name"] for c in st["clients"].values()), ["annas-phone", "papaya.home"])
        self.assertEqual(oct(os.stat(wgplain.state_path(self.fleet, "gate")).st_mode & 0o777), "0o600")
        # the master's wg0.conf, and its standby's the same
        server = open(wgplain.conf_path(self.fleet, "gate")).read()
        self.assertEqual(server, open(wgplain.conf_path(self.fleet, "gate-b")).read())
        self.assertIn("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\n"
                      "PostUp = bash /etc/wireguard/start.sh\n" % p.state["server"]["privateKey"], server)
        self.assertIn("# PublicKey = %s\n" % p.state["server"]["publicKey"], server)     # (the agent reports it)
        self.assertEqual(re.findall(r"AllowedIPs = (\S+)", server), ["10.8.0.2/32", "10.8.0.3/32"])
        self.assertIn("PublicKey = %s\n" % wgconf.public_key(priv), server)

    def test_a_group_address_a_removal_and_a_key_made_on_the_phone(self):
        p = wgplain.Peers(self.fleet, self.m)
        c = p.create("annas-phone")
        p.set_address(c["id"], "10.8.3.2")
        self.assertIn("AllowedIPs = 10.8.3.2/32", open(wgplain.conf_path(self.fleet, "gate")).read())
        other = p.create("bert")
        with self.assertRaisesRegex(KiwiError, "another VPN peer"):
            p.set_address(other["id"], "10.8.3.2")
        own = wgconf.public_key(wgplain.new_key()[0])
        self.assertEqual(p.give_key("annas-phone", "", own), "given")
        self.assertIsNone(p.give_key("annas-phone", "", own))        # (had it)
        self.assertIn("PrivateKey = \n", p.configuration(c["id"]))  # (the phone fills it in)
        self.assertIn("PublicKey = %s\n" % own, open(wgplain.conf_path(self.fleet, "gate")).read())
        p.delete(other["id"])
        again = wgplain.Peers(self.fleet, self.m)                    # (read back from the network's data)
        self.assertEqual([x["name"] for x in again.clients()], ["annas-phone"])
        self.assertNotIn("bert", open(wgplain.conf_path(self.fleet, "gate")).read())

    def test_a_peer_switched_off_or_without_a_key_is_not_in_the_servers_conf(self):
        st = {"server": {"privateKey": "S", "publicKey": "SP", "address": "10.8.0.1"},
              "clients": {"a": {"name": "on", "address": "10.8.0.2", "publicKey": "K1", "preSharedKey": "P", "createdAt": "1"},
                          "b": {"name": "off", "address": "10.8.0.3", "publicKey": "K2", "enabled": False, "createdAt": "2"},
                          "c": {"name": "nokey", "address": "10.8.0.4", "publicKey": "", "createdAt": "3"}}}
        text = wgplain.server_conf(st, "gate")
        self.assertEqual(re.findall(r"# (\S+) \(", text), ["on"])
        self.assertIn("PresharedKey = P\n", text)

    def test_the_masters_key_changes_and_every_peer_keeps_its_own(self):
        p = wgplain.Peers(self.fleet, self.m)
        c = p.create("papaya.home")
        mine = wgconf.private_key(p.configuration(c["id"]))
        new = wgplain.new_key()[0]
        p.set_server_key(new)
        conf = p.configuration(c["id"])
        self.assertEqual(wgconf.private_key(conf), mine)
        self.assertIn("PublicKey = %s\n" % wgconf.public_key(new), conf)
        self.assertIn("PrivateKey = %s\n" % new, open(wgplain.conf_path(self.fleet, "gate")).read())


class MasterTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fleet = Fleet(self.tmp)
        self.m = master(self.fleet)
        self.ran = []

        def run(tgt, script, data=None, runner=None):
            self.ran.append((script, data))
            return b"put\nends\n"
        orig = backup.remote.run
        backup.remote.run = wgplain.remote.run = run
        self.addCleanup(setattr, backup.remote, "run", orig)

    def test_only_the_conf_goes_to_the_master(self):
        peers = wgplain.Peers(self.fleet, self.m)
        phone = peers.create("phone")
        wgplain.push(self.m, "t")
        with open(wgplain.conf_path(self.fleet, "gate"), "rb") as f:
            self.assertEqual(self.ran[-1][1], f.read())
        self.assertNotIn(wgconf.private_key(peers.configuration(phone["id"])).encode(), self.ran[-1][1])

    def test_a_peer_cannot_take_anothers_key_even_when_the_push_is_deferred(self):
        peers = wgplain.Peers(self.fleet, self.m)
        phone = peers.create("phone")
        laptop = peers.create("laptop")
        with self.assertRaisesRegex(KiwiError, "something else"):
            peers.give_key("phone", "", laptop["publicKey"])
        self.assertEqual(wgplain.Peers(self.fleet, self.m).client("phone"), phone)
        own = wgplain.new_key()[1]
        self.assertEqual(peers.give_key("phone", "", own), "given")
        self.assertEqual(wgplain.Peers(self.fleet, self.m).client("phone")["publicKey"], own)
        self.assertEqual(self.ran, [])

    def test_a_key_another_machine_changes_to_is_taken(self):
        """While a machine changes its key both of its keys are on the master: two peers with one key, and WireGuard gives it to the last."""
        p = wgplain.Peers(self.fleet, self.m)
        for n in ("papaya", "annas-phone"):
            p.create(n)
        key = wgconf.public_key(wgplain.new_key()[0])
        p.next_key("papaya", key)
        with self.assertRaisesRegex(KiwiError, "something else on its VPN server has the WireGuard key"):
            p.give_key("annas-phone", "", key)
        p.next_key("papaya", None)
        self.assertEqual(p.give_key("annas-phone", "", key), "given")

    def test_a_config_of_ones_own_is_said_with_every_change(self):
        own = os.path.join(self.tmp, "mine.conf")
        for given, said in ((own, True), ("gate.conf", False), (wgplain.conf_path(self.fleet, "gate"), False), ("", False)):
            with self.subTest(given=given), mock.patch.object(wgplain.util, "warn") as warn, mock.patch.object(wgplain, "push", return_value=True), \
                    mock.patch.object(wgplain.remote, "reach", lambda h, *_a: h.name):
                self.m.module_settings["vpn-server"]["server_config"] = given
                self.assertEqual(wgplain.push_all(self.fleet, self.m), [])
                self.assertEqual(any("a file of your own (%s)" % own in c.args[0] for c in warn.call_args_list), said)

    def test_no_end_is_set_for_a_partial_peer_key(self):
        with self.assertRaisesRegex(KiwiError, "not a WireGuard public key"):
            backup.end_key_at(self.m, "t", "pixel-join", "partial", 2000000000)
        self.assertEqual(self.ran, [])

    def test_a_key_given_is_a_change_of_the_data_put_onto_the_master(self):
        p = wgplain.Peers(self.fleet, self.m)
        p.create("annas-phone")
        own = wgconf.public_key(wgplain.new_key()[0])
        p.give_key("annas-phone", "", own)
        self.assertTrue(wgplain.push(self.m, "t"))
        script, data = self.ran[-1]
        self.assertIn("/home/core/docker/km-vpn-server/wg0.conf", script)
        self.assertIn(("PublicKey = %s" % own).encode(), data)
        self.assertIsNone(p.give_key("annas-phone", "", own))

    def test_an_expiry_with_no_configuration_leaves_no_empty_replacement(self):
        pub = wgconf.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        script = self.ran[-1][0]
        edit = script[script.index('if [ -f "$f" ]; then awk'):script.index("exec 9>&-")]
        path = os.path.join(self.tmp, "wg0.conf")
        subprocess.run(["sh", "-uc", edit], env=dict(os.environ, f=path), capture_output=True)
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(path + ".new"))

    @unittest.skipUnless(os.path.exists("/dev/full") and shutil.which("awk"), "needs /dev/full and awk")
    def test_a_full_disk_leaves_the_other_peers_in_place_when_one_expires(self):
        pub = wgconf.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        script = self.ran[-1][0]
        # the edit of wg0.conf and what follows: the running server lets the peer go all the same
        edit = 'ex() { echo "$*"; }\n' + script[script.index('if [ -f "$f" ]; then awk'):script.index("systemctl stop")] + "echo done\n"
        path = os.path.join(self.tmp, "wg0.conf")
        text = "[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = FIG=\n"
        with open(path, "w") as fh:
            fh.write(text)
        os.symlink("/dev/full", path + ".new")
        r = subprocess.run(["sh", "-uc", edit], env=dict(os.environ, f=path, k=pub), capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (1, "wg set wg0 peer %s remove\n" % pub))       # (the timer stays, and the service tries again)
        self.assertFalse(os.path.islink(path))
        with open(path) as fh:
            self.assertEqual(fh.read(), text)

    def test_expiry_keeps_its_timer_until_the_running_server_drops_the_peer(self):
        pub = wgconf.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        install = self.ran[-1][0].replace("/etc/", self.tmp + "/etc/").replace("/home/core/docker", self.tmp)
        units = self.tmp + "/etc/systemd/system/"
        os.makedirs(units)
        tools = {"systemctl": "exit 0", "docker": "exit 1", "sleep": "exit 0",
                 "podman": '''case "$1" in
    ps) echo km-vpn-server ;;
    exec) echo "$*" >> attempts; [ -e ready ] ;;
    *) exit 2 ;;
esac'''}
        for name, body in tools.items():
            util.write_text(self.tmp + "/bin/" + name, "#!/bin/bash\n" + body + "\n", 0o755)
        env = dict(os.environ, PATH=self.tmp + "/bin:" + os.environ["PATH"])
        conf = self.tmp + "/km-vpn-server/wg0.conf"
        util.write_text(conf, "[Interface]\nPrivateKey = x\n\n# pixel-join (22-bb)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.9/32\n" % pub)
        subprocess.run(["bash", "-c", install], cwd=self.tmp, env=env, check=True, capture_output=True)
        unit = units + backup.end_unit("pixel-join")
        command = next(line for line in util.read_text(unit + ".service").splitlines() if line.startswith("ExecStart="))
        script = command.split()[-1]
        for ready in (False, True):
            if ready:
                util.write_text(self.tmp + "/ready", "yes")
            r = subprocess.run(["bash", script], cwd=self.tmp, env=env, capture_output=True, timeout=10)
            self.assertEqual(r.returncode, 0 if ready else 1, r.stderr)
            self.assertNotIn(pub, util.read_text(conf))
            for path in (unit + ".timer", unit + ".service", script):
                self.assertEqual(os.path.isfile(path), not ready, path)
            attempts = util.read_text(self.tmp + "/attempts").splitlines()
            self.assertEqual(attempts, ["exec -i km-vpn-server wg set wg0 peer %s remove" % pub] * (61 if ready else 60))

    def test_a_one_time_place_ends_on_the_master(self):
        pub = wgconf.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        script = self.ran[-1][0]
        self.assertIn("\nk=%s\nf=/home/core/docker/km-vpn-server/wg0.conf\n" % pub, script)
        self.assertLess(script.index("cut-keys"), script.index('ex wg set wg0 peer "$k" remove'))      # (what is not loaded again)
        # the script itself, on a master whose wg0.conf names it and one more
        d = os.path.join(self.tmp, "km-vpn-server")
        os.makedirs(d)
        with open(os.path.join(d, "wg0.conf"), "w") as fh:
            fh.write("[Interface]\nPrivateKey = x\n\n# fig (11-aa)\n[Peer]\nPublicKey = FIG=\nAllowedIPs = 10.8.0.5/32\n\n"
                     "# pixel-join (22-bb)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.9/32\n" % pub)
        inner = script[script.index("k="):script.index("systemctl stop")].replace("/home/core/docker", self.tmp)
        r = subprocess.run(["sh", "-uc", 'ex() { echo "$*"; }\n' + inner], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "wg set wg0 peer %s remove\n" % pub, ""))
        with open(os.path.join(d, "cut-keys")) as fh:
            self.assertEqual(fh.read(), "\n22-bb %s\n" % pub)
        with open(os.path.join(d, "wg0.conf")) as fh:
            conf = fh.read()
        self.assertIn("FIG=", conf)
        self.assertNotIn(pub, conf)
        # what it writes is for root only, whatever the service's umask: the server's private key stands in it
        self.assertLess(script.index("\numask 077\n"), script.index("ex()"))
        # a standby whose VPN server does not run: the file is all there is, and it is done; not when nobody can say whether it runs
        for ps, code, said in (("echo km-dns", 0, "done\n"), ("echo km-dns; echo km-vpn-server", 1, ""), ("return 1", 1, "")):
            r = subprocess.run(["sh", "-uc", "ex() { return 1; }\nrun() { %s; }\nrt=run c=km-vpn-server\nsleep() { :; }\n%secho done\n" % (ps, inner)],
                               capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout), (code, said), r.stderr)
        # the list of what is never loaded could not be written: tried again, not done
        r = subprocess.run(["sh", "-uc", "ex() { :; }\nbad=1\n" + inner + "echo done\n"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (1, ""))



class PushLoadsTest(unittest.TestCase):
    """A device that joins gets in at once: the master's run.sh loads the new wg0.conf when kiwi-server asks (USR1), and the
    answer waits until each master has it (backlog 543: the masters took a phone's new key 10 to 15 s after the answer)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.conf = os.path.join(self.tmp, "wg0.conf")
        with open(self.conf, "w") as fh:
            fh.write("[Interface]\n\n# annas-phone (1-a)\n[Peer]\nPublicKey = A=\n")
        # the container: `exec` reads what run.sh says it loaded, `inspect` names run.sh, which loads it a moment after its signal
        self.run_sh = subprocess.Popen(["sh", "-c", "trap 'sleep 0.3; sha256sum < wg0.conf | cut -c1-64 > loaded' USR1; echo ready\n"
                                                    "while :; do sleep 0.1; done"], cwd=self.tmp, stdout=subprocess.PIPE)
        self.addCleanup(self.run_sh.stdout.close)
        self.addCleanup(self.run_sh.wait)
        self.addCleanup(self.run_sh.kill)
        self.run_sh.stdout.readline()
        self.podman = os.path.join(self.tmp, "podman")
        with open(self.podman, "w") as fh:
            fh.write('#!/bin/sh\nT=%s\necho "$*" >> $T/calls\ncase $1 in\n  exec) cat $T/loaded 2>/dev/null ;;\n'
                     '  inspect) echo %d ;;\nesac\n' % (self.tmp, self.run_sh.pid))
        os.chmod(self.podman, 0o755)

    def loads(self, had):
        if had is not None:
            with open(os.path.join(self.tmp, "loaded"), "w") as fh:
                fh.write(had + "\n")
        began = time.time()
        r = subprocess.run(["sh", "-c", wgplain.LOADED_SH.replace("@CONF@", self.conf)], capture_output=True, text=True,
                           env=dict(os.environ, STACK_RUNTIME=self.podman))
        calls = open(os.path.join(self.tmp, "calls")).read().split("\n") if os.path.exists(os.path.join(self.tmp, "calls")) else []
        return r.stdout.strip(), [c.split(" ")[0] for c in calls if c], time.time() - began

    def test_the_master_loads_it_now_and_the_push_waits_for_that(self):
        said, calls, took = self.loads("an older one")
        self.assertEqual(said, "loaded")
        self.assertLess(took, 3)
        # Podman and Docker take a signal sent through them for a stop by hand: after it the restart policy brings nothing back
        self.assertNotIn("kill", calls)
        self.assertIsNone(self.run_sh.poll())

    def test_a_vpn_server_without_a_process_gets_no_signal(self):
        """(kill 0 would signal the whole login)"""
        script = wgplain.LOADED_SH.replace("sleep 0.2", ":").replace("@CONF@", self.conf)
        with open(os.path.join(self.tmp, "loaded"), "w") as fh:
            fh.write("an older one\n")
        for pid in ("", "0", "1", "no such object"):
            with self.subTest(pid=pid):
                with open(self.podman, "w") as fh:
                    fh.write("#!/bin/sh\ncase $1 in exec) cat %s/loaded ;; inspect) echo '%s' ;; esac\n" % (self.tmp, pid))
                r = subprocess.run(["sh", "-c", "kill() { echo \"signal $*\"; }\n" + script], capture_output=True, text=True,
                                   env=dict(os.environ, STACK_RUNTIME=self.podman))
                self.assertEqual(r.stdout.split(), ["waits"])

    def test_one_that_has_it_is_not_asked_again(self):
        sha = subprocess.run(["sh", "-c", "sha256sum < %s | cut -c1-64" % self.conf], capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.loads(sha)[:2], ("loaded", ["exec"]))

    def test_a_vpn_server_that_says_nothing_is_not_waited_for(self):
        """(a standby, whose VPN server does not run)"""
        said, calls, took = self.loads(None)
        self.assertEqual((said, calls), ("waits", ["exec"]))
        self.assertLess(took, 1)

    def test_the_answer_names_each_master_and_one_that_is_off_is_not_logged_in_to(self):
        fleet = Fleet(self.tmp)
        m, b = master(fleet), master(fleet, "gate-b")
        for h in (m, b):
            wgplain.Peers(fleet, h).create("annas-phone")
        ran = []

        def run(tgt, script, data=None, runner=None):
            ran.append(tgt)
            self.assertIn('kill -USR1 "$pid"', script)
            return b"put\nloaded\n" if tgt == "core@gate" else b"same\nwaits\n"
        loaded = {}
        with mock.patch.object(wgplain.remote, "run", run), \
                mock.patch.object(wgplain.remote, "answering", lambda h: "core@" + h.name):
            self.assertEqual(wgplain.push_all(fleet, m, loaded=loaded), [])
            self.assertEqual(wgplain.push_all(fleet, b, loaded=loaded), [])
        self.assertEqual(loaded, {"gate": True, "gate-b": False})
        ran.clear()
        loaded.clear()
        with mock.patch.object(wgplain.remote, "run", run), mock.patch.object(wgplain.remote, "answering", lambda h: None), \
                mock.patch.object(wgplain.remote, "reach", lambda *a: self.fail("a login to a master that does not answer")):
            self.assertEqual(wgplain.push_all(fleet, b, loaded=loaded), ["gate-b"])
        self.assertEqual((ran, loaded), ([], {}))


class OneWriterTest(unittest.TestCase):
    """A master's wg0.conf is replaced whole, by one writer at a time, and never by one with an older key; the network's data keep what
    another command changed meanwhile (backlog 566)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fleet = Fleet(self.tmp)
        self.m = master(self.fleet)
        self.m.role_settings["docker_dir"] = os.path.join(self.tmp, "there")
        self.peers = wgplain.Peers(self.fleet, self.m)
        self.peers.create("annas-phone")
        self.there = FakeMaster(os.path.join(self.tmp, "there"), util.read_bytes(wgplain.conf_path(self.fleet, "gate")))
        run = mock.patch.object(wgplain.remote, "run", self.there.run)
        run.start()
        self.addCleanup(run.stop)

    def test_the_file_arrives_and_the_master_says_its_key(self):
        self.peers.create("a-laptop")
        loaded = {}
        self.assertTrue(wgplain.push(self.m, "t", loaded=loaded))
        self.assertEqual((loaded, self.there.text()), ({"gate": True}, util.read_text(wgplain.conf_path(self.fleet, "gate"))))
        self.assertFalse(wgplain.push(self.m, "t"))                 # (the same again)
        server = wgplain.Peers(self.fleet, self.m).state["server"]
        self.assertEqual(wgplain.ask(self.m, "t"), (server["publicKey"], server["publicKey"], server["number"]))
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.there.conf))), ["wg0.conf"])

    def test_no_key_goes_to_a_machine_without_a_vpn_server(self):
        """Its first apply looks whether its disk is encrypted; the peers did not wait for that, with the master's private key beside them."""
        shutil.rmtree(os.path.dirname(self.there.conf))
        with self.assertRaisesRegex(KiwiError, "gate has no VPN server yet: its peers come with its apply"):
            wgplain.push(self.m, "t")
        self.assertFalse(os.path.exists(os.path.dirname(self.there.conf)))

    def test_a_file_that_was_cut_on_its_way_changes_nothing(self):
        was, run = self.there.text(), self.there.run
        self.peers.create("a-laptop")
        with mock.patch.object(wgplain.remote, "run", lambda tgt, script, data=None, **kw: run(tgt, script, data[:200], **kw)), \
                self.assertRaisesRegex(KiwiError, "did not arrive whole"):
            wgplain.push(self.m, "t")
        self.assertEqual(self.there.text(), was)
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.there.conf))), ["wg0.conf"])

    def test_a_push_waits_for_another_writer(self):
        self.peers.create("a-laptop")
        lock = os.open(os.path.dirname(self.there.conf), os.O_RDONLY)
        fcntl.flock(lock, fcntl.LOCK_EX)
        t = threading.Timer(0.6, os.close, [lock])
        t.start()
        self.addCleanup(t.join)
        began = time.time()
        wgplain.push(self.m, "t")
        self.assertGreater(time.time() - began, 0.4)
        self.assertIn("a-laptop", self.there.text())

    def test_a_push_leaves_the_next_ones_file_alone(self):
        """It waited for the VPN server after it gave the lock back, and then took the file away that the next one was writing."""
        self.assertLess(wgplain.PUT_SH.index("trap - EXIT"), wgplain.PUT_SH.index("exec 9>&-"))
        f = os.path.join(self.tmp, "x", "wg0.conf")
        os.mkdir(os.path.dirname(f))
        script = "f=%s\n" % f + wgplain.PUT_SH.replace("@SUM@", hashlib.sha256(b"new").hexdigest()).replace("@NUMBER@", "1").replace("@OWNER@", "gate")
        r = subprocess.run(["sh", "-c", script + "echo next > \"$f.new\""], input=b"new", capture_output=True)
        self.assertEqual((r.stdout, util.read_text(f), util.read_text(f + ".new")), (b"put\n", "new", "next\n"))

    def test_an_older_key_does_not_replace_a_newer_one(self):
        older = json.loads(json.dumps(self.peers.state))
        self.peers.set_server_key(wgplain.new_key()[0])
        self.assertEqual(self.peers.state["server"]["number"], older["server"]["number"] + 1)
        wgplain.push(self.m, "t")
        now = self.there.text()
        with self.assertRaisesRegex(KiwiError, "newer WireGuard key"):
            wgplain.push(self.m, "t", state=older)
        self.assertEqual(self.there.text(), now)
        # a standby master of another one before: that one's number says nothing about this key
        with open(self.there.conf, "w") as fh:
            fh.write(re.sub(r"(?m)^# Key = .*$", "# Key = 999999999999 gate-b", now))
        self.assertTrue(wgplain.push(self.m, "t"))

    def test_what_a_master_does_not_say_is_not_none(self):
        key = self.peers.state["server"]["publicKey"]
        self.there.mark("off")
        self.assertEqual(wgplain.ask(self.m, "t")[:2], ("", key))   # (known not to run)
        self.there.mark("broken")
        with self.assertRaises(KiwiError):
            wgplain.ask(self.m, "t")

    def test_a_change_made_meanwhile_stays(self):
        """A phone gets a new key while a switch of the master's key has read the peers (codex-rev-wg1b, 11), and the other way round."""
        switch, phone = wgplain.Peers(self.fleet, self.m), wgplain.Peers(self.fleet, self.m)
        private, public = wgplain.new_key()
        phone.give_key("annas-phone", "", public)
        server, _p = wgplain.new_key()
        switch.set_server_key(server)
        phone.create("a-laptop")
        state = wgplain.Peers(self.fleet, self.m).state
        self.assertEqual(state["server"]["privateKey"], server)
        self.assertEqual({c["name"]: c["publicKey"] for c in state["clients"].values()}["annas-phone"], public)
        conf = util.read_text(wgplain.conf_path(self.fleet, "gate"))
        self.assertTrue(server in conf and public in conf and "a-laptop" in conf)


if __name__ == "__main__":
    unittest.main()
