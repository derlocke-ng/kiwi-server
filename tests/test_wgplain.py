"""The master's VPN server without wg-easy (docs/design/wireguard-plain.md): the peers in the network's data, the calls
of wg-easy's API on them, the master's wg0.conf rendered from them, and what wg-easy needed by hand (keys given back,
a copy kept, the one-time place's end) done as a change of that data."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

from kiwiserver import backup, wgeasy, wgplain
from kiwiserver.util import KiwiError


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


def master(fleet, name="gate", wg_easy=False, **vs):
    h = types.SimpleNamespace(name=name, modules=["vpn-client", "vpn-server"], standby_of=None, fleet=fleet,
                              role_settings={"docker_dir": "/home/core/docker"},
                              module_settings={"vpn-server": dict({"wg_easy": wg_easy, "wg_host": "vpn.example.org",
                                                                   "wg_port": 51820, "server_ip": "10.8.0.1"}, **vs)})
    fleet.hosts[name] = h
    return h


class PeersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.standby = types.SimpleNamespace(name="gate-b", standby_of="gate", modules=["vpn-server"], fleet=None,
                                             module_settings={"vpn-server": {"wg_easy": False}}, role_settings={})
        self.fleet = Fleet(self.tmp, [self.standby])
        self.standby.fleet = self.fleet
        self.m = master(self.fleet)

    def test_plain_is_only_a_vpn_server_with_wg_easy_off(self):
        self.assertTrue(wgplain.plain(self.m))
        self.assertFalse(wgplain.plain(master(Fleet(self.tmp), wg_easy=True)))
        self.assertTrue(wgplain.plain(master(Fleet(self.tmp), wg_easy=None)))      # (not set: plain WireGuard)
        node = types.SimpleNamespace(name="n", modules=["vpn-client"], module_settings={"vpn-server": {"wg_easy": False}})
        self.assertFalse(wgplain.plain(node))
        self.assertEqual(wgplain.owner(self.standby), "gate")

    def test_a_master_that_never_ran_wg_easy_gets_its_own_key_and_peers_as_wg_easy_gave_them(self):
        p = wgplain.Peers(self.fleet, self.m)
        a = p.create("papaya.home")
        b = p.create("annas-phone")
        self.assertEqual((a["address"], b["address"]), ("10.8.0.2", "10.8.0.3"))
        self.assertNotIn("privateKey", a)                   # (as the API lists them)
        with self.assertRaisesRegex(KiwiError, "on its VPN already"):
            p.create("annas-phone")
        conf = p.configuration(b["id"])
        priv = wgeasy.private_key(conf)
        self.assertTrue(wgeasy.is_public_key(wgeasy.public_key(priv)))
        self.assertIn("Address = 10.8.0.3/24\nDNS = 10.8.0.1\n", conf)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\nEndpoint = vpn.example.org:51820\n", conf)
        self.assertIn("PublicKey = %s\n" % p.state["server"]["publicKey"], conf)
        # kept in the network's data, in wg-easy's shape: a master that switches has nothing to convert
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
        self.assertIn("PublicKey = %s\n" % wgeasy.public_key(priv), server)

    def test_a_group_address_a_removal_and_a_key_made_on_the_phone(self):
        p = wgplain.Peers(self.fleet, self.m)
        c = p.create("annas-phone")
        p.set_address(c["id"], "10.8.3.2")
        self.assertIn("AllowedIPs = 10.8.3.2/32", open(wgplain.conf_path(self.fleet, "gate")).read())
        other = p.create("bert")
        with self.assertRaisesRegex(KiwiError, "another VPN peer"):
            p.set_address(other["id"], "10.8.3.2")
        own = wgeasy.public_key(wgplain.new_key()[0])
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
        mine = wgeasy.private_key(p.configuration(c["id"]))
        new = wgplain.new_key()[0]
        p.set_server_key(new)
        conf = p.configuration(c["id"])
        self.assertEqual(wgeasy.private_key(conf), mine)
        self.assertIn("PublicKey = %s\n" % wgeasy.public_key(new), conf)
        self.assertIn("PrivateKey = %s\n" % new, open(wgplain.conf_path(self.fleet, "gate")).read())


class WithoutWgEasyTest(unittest.TestCase):
    """What wg-easy needed by hand is nothing, or a change of the network's data, for a plain master."""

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

    def test_no_copy_to_keep_or_put_back_and_no_keys_held(self):
        self.assertFalse(backup.keep_wireguard(self.m, "t"))
        self.assertFalse(backup.put_back_wireguard(self.m, "t"))
        self.assertEqual(backup.keys_pending(self.m, "t", []), {})
        self.assertEqual(self.ran, [])

    def test_an_old_wg_easy_copy_stays_off_a_plain_master(self):
        path = self.fleet.resolve_path("secrets/wg-easy/gate.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump({"clients": {}}, f)
        self.assertFalse(backup.put_back_wireguard(self.m, "t"))
        self.assertEqual(self.ran, [])

    def test_a_peer_cannot_take_anothers_key_even_when_the_push_is_deferred(self):
        peers = wgplain.Peers(self.fleet, self.m)
        phone = peers.create("phone")
        laptop = peers.create("laptop")
        with self.assertRaisesRegex(KiwiError, "something else"):
            backup.give_key(self.m, None, "phone", "", laptop["publicKey"])
        self.assertEqual(wgplain.Peers(self.fleet, self.m).client("phone"), phone)
        own = wgplain.new_key()[1]
        self.assertEqual(backup.give_key(self.m, None, "phone", "", own), "kept")
        self.assertEqual(wgplain.Peers(self.fleet, self.m).client("phone")["publicKey"], own)
        self.assertEqual(self.ran, [])

    def test_no_end_is_set_for_a_partial_peer_key(self):
        with self.assertRaisesRegex(KiwiError, "not a WireGuard public key"):
            backup.end_key_at(self.m, "t", "pixel-join", "partial", 2000000000)
        self.assertEqual(self.ran, [])

    def test_a_key_given_is_a_change_of_the_data_put_onto_the_master(self):
        p = wgplain.Peers(self.fleet, self.m)
        p.create("annas-phone")
        own = wgeasy.public_key(wgplain.new_key()[0])
        self.assertEqual(backup.give_key(self.m, "t", "annas-phone", "", own), "live")
        script, data = self.ran[-1]
        self.assertIn("/home/core/docker/km-vpn-server/wg0.conf", script)
        self.assertIn(("PublicKey = %s" % own).encode(), data)
        self.assertFalse(backup.give_key(self.m, "t", "annas-phone", "", own))

    def test_an_expiry_with_no_configuration_leaves_no_empty_replacement(self):
        pub = wgeasy.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        script = self.ran[-1][0]
        edit = script.split('ex wg set wg0 peer "$k" remove || exit 1\n')[1].split("systemctl stop")[0]
        path = os.path.join(self.tmp, "wg0.conf")
        subprocess.run(["sh", "-uc", edit], env=dict(os.environ, f=path), capture_output=True)
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(path + ".new"))

    @unittest.skipUnless(os.path.exists("/dev/full") and shutil.which("awk"), "needs /dev/full and awk")
    def test_a_full_disk_leaves_the_other_peers_in_place_when_one_expires(self):
        pub = wgeasy.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        script = self.ran[-1][0]
        # Just the edit of wg0.conf, after removing the live peer.
        edit = script[script.index('[ -f "$f" ] && awk'):script.index("systemctl stop")]
        path = os.path.join(self.tmp, "wg0.conf")
        text = "[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = FIG=\n"
        with open(path, "w") as fh:
            fh.write(text)
        os.symlink("/dev/full", path + ".new")
        r = subprocess.run(["sh", "-uc", edit], env=dict(os.environ, f=path), capture_output=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.islink(path))
        with open(path) as fh:
            self.assertEqual(fh.read(), text)

    def test_a_one_time_place_ends_on_the_master_without_wg_easys_api(self):
        pub = wgeasy.public_key(wgplain.new_key()[0])
        backup.end_key_at(self.m, "t", "pixel-join", pub, 2000000000)
        script = self.ran[-1][0]
        self.assertIn("\nk=%s\nf=/home/core/docker/km-vpn-server/wg0.conf\n" % pub, script)
        self.assertLess(script.index("cut-keys"), script.index('ex wg set wg0 peer "$k" remove'))      # (what is not loaded again)
        self.assertNotIn("node -e", script)
        self.assertNotIn("51821", script)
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



class PushLoadsTest(unittest.TestCase):
    """A device that joins gets in at once: the master's run.sh loads the new wg0.conf when kiwi-server asks (USR1), and the
    answer waits until each master has it (backlog 543: the masters took a phone's new key 10 to 15 s after the answer)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.conf = os.path.join(self.tmp, "wg0.conf")
        with open(self.conf, "w") as fh:
            fh.write("[Interface]\n\n# annas-phone (1-a)\n[Peer]\nPublicKey = A=\n")
        # the container: `exec` reads what run.sh says it loaded; `kill` is run.sh loading it a moment later
        self.podman = os.path.join(self.tmp, "podman")
        with open(self.podman, "w") as fh:
            fh.write('#!/bin/sh\nT=%s\necho "$*" >> $T/calls\ncase $1 in\n  exec) cat $T/loaded 2>/dev/null ;;\n'
                     '  kill) (sleep 0.3; sha256sum < $T/wg0.conf | cut -c1-64 > $T/loaded) & ;;\nesac\n' % self.tmp)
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
        self.assertIn("kill", calls)
        self.assertLess(took, 3)
        self.assertIn("kill --signal USR1 km-vpn-server", open(os.path.join(self.tmp, "calls")).read())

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
            self.assertIn("kill --signal USR1", script)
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

if __name__ == "__main__":
    unittest.main()
