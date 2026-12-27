"""Two rotations at the same moment, and one that is cut off (rotate.py, secrets/rotation.json): each keeps what the other
noted, and after a cut at any write the machines open with a key the network has, and the same command goes on."""
import json
import os
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import certs, config, machinekey, rotate, unlock, util, wgeasy  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
import test_rotate_ca_vpn as tr  # noqa: E402

quiet = lambda *_a: None        # noqa: E731


class Cut(BaseException):
    """The power goes out."""


class Case(tk.Base):
    home, keys_on, runner = tk.TestRotate.home, tk.TestRotate.keys_on, tk.TestRotate.runner
    wg_easy = False

    def setUp(self):
        super().setUp()
        self.start()

    def start(self):
        """A network from nothing: two machines with its SSH key and a disk that the Tang server `house` opens, a CA, a master."""
        tk.shutil.rmtree(self.tmp, ignore_errors=True)
        os.makedirs(self.tmp)
        self.user, self.refuses = __import__("getpass").getuser(), set()
        self.bin = os.path.join(self.tmp, "bin")
        tk.write(os.path.join(self.bin, "getent"), '#!/bin/sh\necho "u:x:0:0::$FAKE_HOME:/bin/sh"\n')
        os.chmod(os.path.join(self.bin, "getent"), 0o755)
        self.key = util.ssh_key(os.path.join(self.tmp, "secrets", "admin_ed25519"), "the network")
        vpn = dict(self.master()["vpn-server"], server_ip="10.9.0.1", wg_easy=self.wg_easy)
        disk = {"role": "bare", "unlock": {"rings": ["house"]}}
        self.f = self.fleet({
            "defaults": dict(self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}, admin={"user": self.user, "ssh_keys": [
                "secrets/admin_ed25519.pub"]}), tls={"ca_key": "ecdsa-p384"}),
            "hosts": {"a": dict(disk), "b": dict(disk), "tang": {"role": "bare"},
                      "gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": vpn})}}})
        self.f.hosts["gate"].module_settings = {"vpn-server": vpn}
        self.f.hosts["gate"].modules = ["vpn-server"]
        for n in self.f.hosts:
            tk.write(os.path.join(self.home(n), ".ssh", "authorized_keys.d", "ignition"), util.read_text(self.key + ".pub"))
        self.ring, self.bound = {"new": 1, "hidden": []}, {"a": 1, "b": 1}
        old = rotate.new_private_key()
        self.vpn_state = {"server": {"privateKey": old, "publicKey": wgeasy.public_key(old), "address": "10.9.0.1"}, "clients": {}}
        tk.write(self.f.resolve_path("secrets/wg-easy/gate.json"), json.dumps(self.vpn_state))
        tk.write(self.f.resolve_path("secrets/a.kiwi.conf"), "[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = %s\n" % wgeasy.public_key(old))

    # ---- the machines ----
    def rotate_ring(self, _server, _ring, _names=()):
        self.ring = {"new": self.ring["new"] + 1, "hidden": self.ring["hidden"] + [self.ring["new"]]}

    def finish_ring(self, _server, _ring, _names=()):
        self.ring["hidden"] = []

    def rebind(self, h):
        self.bound[h.name] = self.ring["new"]

    def on_gate(self, _tgt, _script, data=None, **_kw):
        if data:
            self.vpn_state, end = json.JSONDecoder().raw_decode(data.decode())
            if not self.wg_easy:        # plain WireGuard runs with the conf that comes behind it
                key = data.decode()[end:].split("PrivateKey = ")[1].split()[0]
                self.vpn_state["server"] = {"privateKey": key, "publicKey": wgeasy.public_key(key)}
        if "wg show wg0 public-key" in _script:        # which key its running VPN server has
            has = self.vpn_state["server"]["publicKey"]
            return ("saved %s\nkey %s\n" % ("yes" if "grep -qF -- %s " % has in _script else "no", has)).encode()
        return b"given\n" if data else json.dumps(self.vpn_state).encode()

    # ---- the rotations, each run to where it goes by itself ----
    def fresh(self):
        f = config.Fleet.load(self.f.path)
        for n, h in f.hosts.items():
            h.modules, h.module_settings = self.f.hosts[n].modules, self.f.hosts[n].module_settings
        return f

    def ssh(self, reach=lambda h: None):
        return rotate.ssh(self.fresh(), reach=lambda h: reach(h) or "%s@%s" % (self.user, h.name), say=quiet, runner=self.runner)

    def tang(self, rebind=None):
        f = self.fresh()
        with mock.patch.multiple(unlock, rotate_ring=self.rotate_ring, finish_ring=self.finish_ring, retire=lambda *a: None):
            return rotate.ring(f, "house", {"house": (f.hosts["tang"], 7500)}, rebind or self.rebind, say=quiet)

    def ca(self, **kw):
        return rotate.ca(self.fresh(), say=quiet, **kw)

    def vpn(self, **kw):
        with mock.patch("kiwiserver.remote.run", self.on_gate):
            return rotate.wireguard(self.fresh(), "gate", reach=lambda h: "root@gate", say=quiet, **kw)

    def notes(self):
        return rotate.load(self.f)


class TestTwoAtOnce(Case):
    def test_each_keeps_what_the_other_noted(self):
        certs.ensure_ca(rotate.ca_dir(self.f), key_type="ecdsa-p384")
        once = []

        def meanwhile(h):
            """While the SSH keys' rotation is at its first machine, all the others come in."""
            if once:
                return
            once.append(h.name)

            def away(m):
                raise KiwiError("off")
            for run in (lambda: self.tang(away), self.ca, self.vpn, lambda: machinekey.Rotation(self.fresh()).save()):
                t = threading.Thread(target=run)
                t.start()
                t.join(60)
        self.assertEqual(self.ssh(meanwhile), [])
        s = self.notes()
        self.assertEqual((s["rings"]["house"]["pending"], bool(s["ca"]["begun"]), bool(s["wireguard"]["gate"]["new"])), (["a", "b"], True, True))
        self.assertTrue(s["last"]["ssh"])
        # and the other way round: the SSH keys', whole, while the Tang server's is at its first machine
        self.assertEqual(self.tang(lambda h: (self.ssh(), self.rebind(h))), [])
        self.assertEqual((sorted(self.notes()["last"]), self.bound, self.ring["hidden"]), (["ring:house", "ssh"], {"a": 2, "b": 2}, []))
        self.assertTrue(self.notes()["ca"])

    def test_many_writers_lose_nothing(self):
        def run(i):
            state = rotate.load(self.f)
            for n in range(8):
                state.setdefault("rings", {}).setdefault("r%d" % i, {"begun": "x", "pending": []})["pending"].append(n)
                rotate._save(self.f, state)
                rotate._change(self.f, lambda s: s.setdefault("seed_again", []).append("%d-%d" % (i, n)))
        threads = [threading.Thread(target=run, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        s = self.notes()
        self.assertEqual({k: v["pending"] for k, v in s["rings"].items()}, {"r%d" % i: list(range(8)) for i in range(6)})
        self.assertEqual(len(set(s["seed_again"])), 48)

    def test_two_runs_of_one_rotation_share_its_machines(self):
        """One run is at machine a while the other does b: whichever comes last ends it."""
        for go, done in ((self.ssh, "ssh"), (self.tang, "ring:house")):
            with self.subTest(done):
                left = []

                def other():
                    f = self.fresh()
                    if done == "ssh":
                        rotate.ssh(f, ["b", "tang", "gate"], reach=lambda h: "%s@%s" % (self.user, h.name), say=quiet, runner=self.runner)
                    else:
                        with mock.patch.multiple(unlock, rotate_ring=self.rotate_ring, finish_ring=self.finish_ring, retire=lambda *a: None):
                            rotate.ring(f, "house", {"house": (f.hosts["tang"], 7500)}, self.rebind, ["b"], say=quiet)

                def at(h):
                    if h.name == "a" and not left:
                        left.append(1)
                        t = threading.Thread(target=other)
                        t.start()
                        t.join(60)
                    if done != "ssh":
                        self.rebind(h)
                self.assertEqual(go(at), [])
                self.assertIn(done, self.notes()["last"])
        self.assertEqual((self.bound, self.ring), ({"a": 2, "b": 2}, {"new": 2, "hidden": []}))

    def test_a_run_that_comes_late_leaves_the_next_rotation_alone(self):
        """The rotation this run is in was ended by another one, and the next has begun: its old keys open the machines."""
        now, late = ["2026-12-20T10:00:00"], []
        with mock.patch.object(rotate.time, "strftime", lambda *_a: now[0]):
            def meanwhile(h):
                if h.name == "tang" and not late:
                    late.append(1)
                    self.ssh()
                    now[0] = "2026-12-21T10:00:00"
                    rotate.begin(self.fresh())
            self.assertEqual(self.ssh(meanwhile), [])
        s = self.notes()["ssh"]
        self.assertEqual((s["started"], s["done"]), ("2026-12-21T10:00:00", []))
        self.opens()
        self.assertTrue(os.path.isfile(self.key + ".old"))
        self.assertEqual(self.ssh(), [])
        self.assertFalse(os.path.exists(self.key + ".old"))

    def opens(self):
        """Every machine opens with an SSH key the network has."""
        have = [util.read_text(p).split()[1] for p in (self.key + ".pub", self.key + ".old.pub") if os.path.isfile(p)]
        for n in self.f.hosts:
            self.assertTrue(any(k in self.keys_on(n) for k in have), n)

    def test_parallel_saves_keep_removals_and_both_runs_progress(self):
        state = self.notes()
        state.update(seed_again=["a", "b"], rings={"house": {"begun": "then", "pending": ["a", "b"]}})
        rotate._save(self.f, state)
        state["seed_again"] = ["b", "a"]            # a retried last, no other writer
        rotate._save(self.f, state)
        self.assertEqual(self.notes()["seed_again"], ["b", "a"])
        other = self.notes()
        state["rings"]["house"]["pending"].remove("a")
        state.pop("seed_again")
        other["rings"]["house"]["pending"].remove("b")
        rotate._save(self.f, other)
        rotate._save(self.f, state)
        self.assertNotIn("seed_again", self.notes())
        self.assertEqual(self.notes()["rings"]["house"]["pending"], [])

    def test_a_machine_without_a_network_ring_is_not_rebound(self):
        rebound = []
        with self.assertRaisesRegex(KiwiError, "bound to no Tang server"):
            rotate.machine_tang(self.f, self.f.hosts["a"], {}, rebound.append, say=quiet)
        self.assertEqual(rebound, [])

    def test_only_the_requested_disk_is_rebound_even_if_retirement_fails(self):
        said = []
        with mock.patch.multiple(unlock, rotate_ring=self.rotate_ring, finish_ring=self.finish_ring), \
                mock.patch.object(unlock, "retire", side_effect=KiwiError("off")):
            left = rotate.ring(self.f, "house", {"house": (self.f.hosts["tang"], 7500)}, self.rebind,
                               names=["a"], say=said.append)
        self.assertEqual((left, self.bound), (["b"], {"a": 2, "b": 1}))
        self.assertEqual(rotate.ring_pending(self.f, "house"), ["b"])
        self.assertIn("key before stays on tang", " ".join(said))

    def test_a_late_ring_run_cannot_retire_the_next_runs_keys(self):
        def meanwhile(h):
            self.rebind(h)
            if h.name == "b":
                self.assertEqual(self.tang(), [])
                now[0] = "2026-12-21T11:00:00"

                def away(host):
                    raise KiwiError("offline")
                self.assertEqual(self.tang(away), ["a", "b"])
        now = ["2026-12-21T10:00:00"]
        with mock.patch.object(rotate.time, "strftime", lambda *_a: now[0]):
            self.assertEqual(self.tang(meanwhile), [])
        self.assertEqual(rotate.ring_pending(self.f, "house"), ["a", "b"])
        self.assertEqual(self.ring["hidden"], [2])

    def test_adding_a_retry_does_not_restore_one_another_writer_finished(self):
        state = self.notes()
        state["seed_again"] = ["a", "b"]
        rotate._save(self.f, state)
        mine, other = self.notes(), self.notes()
        other["seed_again"].remove("a")
        rotate._save(self.f, other)
        mine["seed_again"].append("c")
        rotate._save(self.f, mine)
        self.assertEqual(self.notes()["seed_again"], ["b", "c"])


class TestCutOff(Case):
    def cuts(self, what, look, before=quiet, most=90):
        """what() with its n-th change of a file name cut off, for every n: look() then. The number of cuts."""
        real = {k: getattr(os, k) for k in ("replace", "remove", "unlink")}
        for n in range(1, most):
            self.start()
            before()
            seen = [0]

            def count(k):
                def step(*a, **kw):
                    seen[0] += 1
                    if seen[0] == n:
                        raise Cut()
                    return real[k](*a, **kw)
                return step
            with mock.patch.multiple(os, **{k: count(k) for k in real}):
                try:
                    what()
                except Cut:
                    pass
                else:
                    return n - 1
            with self.subTest(cut=n):
                look()
        self.fail("more than %d writes" % most)

    def test_the_ssh_keys(self):
        def look():
            TestTwoAtOnce.opens(self)
            self.assertEqual(self.ssh(), [])
            TestTwoAtOnce.opens(self)
            self.assertFalse(os.path.exists(self.key + ".old"))
            self.assertTrue(self.notes()["last"]["ssh"])
        self.assertGreater(self.cuts(self.ssh, look), 10)

    def test_the_tang_keys(self):
        def look():
            self.assertTrue(set(self.bound.values()) <= {self.ring["new"], *self.ring["hidden"]}, (self.bound, self.ring))
            self.tang()
            self.assertEqual((set(self.bound.values()), self.ring["hidden"]), ({self.ring["new"]}, []))
            self.assertTrue(self.notes()["last"]["ring:house"])
        self.assertGreater(self.cuts(self.tang, look), 4)

    def test_a_masters_wireguard_key(self):
        def key():
            return util.read_text(self.f.resolve_path("secrets/a.kiwi.conf")).split()[-1]

        def fits():
            server = self.vpn_state["server"]
            self.assertEqual(wgeasy.public_key(server["privateKey"]), server["publicKey"])
            named = self.notes()["wireguard"].get("gate") or {}
            if key() != server["publicKey"]:            # (the machine has both, and takes the one that answers)
                self.assertEqual({key(), server["publicKey"]}, {named.get("old"), named.get("new")})

        def back():
            """After a cut in the switch: switched, back to the old key, switched again and finished."""
            fits()
            old = self.notes()["wireguard"]["gate"]["old"]
            self.vpn(switch=True)
            self.vpn(back=True)
            fits()
            self.assertEqual((self.vpn_state["server"]["publicKey"], key()), (old, old))
            self.vpn(switch=True)
            self.vpn(finish=True)
            self.assertEqual(self.vpn_state["server"]["publicKey"], key())
            self.assertNotEqual(key(), old)

        def forward():
            fits()
            if self.notes()["wireguard"]["gate"]["switched"]:       # (Finish waits for the master, which has the old key: back again)
                self.vpn(back=True)
            fits()
            self.vpn(switch=True)
            self.vpn(finish=True)
            fits()
        for self.wg_easy in (False, True):
            self.assertGreater(self.cuts(lambda: self.vpn(switch=True), back, before=self.vpn), 3)
            self.assertGreater(self.cuts(lambda: self.vpn(back=True), forward, before=lambda: (self.vpn(), self.vpn(switch=True))), 2)

    @unittest.skipUnless(tr.shutil.which("openssl"), "needs openssl")
    def test_the_ca(self):
        d = lambda: rotate.ca_dir(self.f)        # noqa: E731

        def made():
            certs.ensure_ca(d(), key_type="ecdsa-p384")
            certs.ensure_host_cert(d(), "a.kiwi")
            self.first = certs.first_cert(util.read_text(os.path.join(d(), "kiwiCA.pem")))

        def trusted():
            """The machine's certificate is one that both a client with the old CA and one with what is there now takes."""
            pem, crt = os.path.join(d(), "kiwiCA.pem"), os.path.join(d(), "hosts", "a.kiwi", "cert.pem")
            self.assertTrue(certs.issued_by(crt, pem) or tr.verify(util.read_text(pem), crt))

        def ends():
            trusted()
            if not certs.under_way(d()) and not self.notes().get("ca"):
                self.ca()
            self.ca(finish=True)
            trusted()
            self.assertEqual((bool(self.notes()["ca"]), bool(self.notes()["last"]["ca"]), certs.under_way(d())), (False, True, False))
        self.assertGreater(self.cuts(lambda: self.ca(finish=True), ends, before=lambda: (made(), self.ca())), 3)

        def undone():
            if certs.under_way(d()):
                self.ca(undo=True)
            certs.ensure_host_cert(d(), "a.kiwi")       # (as the machine's next files are made)
            self.assertFalse(self.notes()["ca"])
            self.assertEqual(util.read_text(os.path.join(d(), "kiwiCA.pem")), self.first)
            trusted()
        self.assertGreater(self.cuts(lambda: self.ca(undo=True), undone, before=lambda: (made(), self.ca())), 3)


if __name__ == "__main__":
    unittest.main()
