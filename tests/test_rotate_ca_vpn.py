"""Rotating the network's CA and a master's WireGuard key (docs/design/rotate-ca-vpn.md): the CA with an overlap
(a new CA cross-signed by the old one, every machine's certificate issued again, both trusted until finish, a way
back); the CA's kind of key as a setting; a master's WireGuard key announced, switched and finished, with the
machine agent and the desktop's agent taking the other key by themselves when the master stays silent."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import certs, clientagent, config, machineagent, rotate, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, write  # noqa: E402


def verify(ca_text, cert_path, chain_text=""):
    """openssl verify with only these CAs trusted, and what the server sends after its certificate."""
    t = tempfile.mkdtemp()
    try:
        write(os.path.join(t, "ca.pem"), ca_text)
        argv = ["openssl", "verify", "-CAfile", os.path.join(t, "ca.pem")]
        if chain_text:
            write(os.path.join(t, "chain.pem"), chain_text)
            argv += ["-untrusted", os.path.join(t, "chain.pem")]
        return subprocess.run(argv + [cert_path], capture_output=True).returncode == 0
    finally:
        shutil.rmtree(t, ignore_errors=True)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestCaRotation(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.d = os.path.join(self.t, "ca")
        self.quiet = mock.patch.object(util, "say", lambda *a, **k: None)
        self.quiet.start()

    def tearDown(self):
        self.quiet.stop()
        shutil.rmtree(self.t, ignore_errors=True)

    def test_a_rotation_overlaps_finishes_and_can_be_undone(self):
        _k, pem = certs.ensure_ca(self.d, name_constraints=["lab"])
        old = util.read_text(pem)
        self.assertEqual(certs.key_kind(old), "rsa4096")
        certs.ensure_host_cert(self.d, "deb2.lab", names=["pastebin.lab"])
        crt = os.path.join(self.d, "hosts", "deb2.lab", "cert.pem")
        full = os.path.join(self.d, "hosts", "deb2.lab", "fullchain.pem")
        key_before = util.read_text(os.path.join(self.d, "hosts", "deb2.lab", "privkey.pem"))
        # begin: a new CA of another kind, both trusted, the machine's certificate from the new one, the same key
        self.assertEqual(certs.begin_rotation(self.d, "ecdsa-p384", name_constraints=["lab"]), ["deb2.lab"])
        both = certs.certificates(util.read_text(pem))
        self.assertEqual((len(both), both[1]), (2, old))
        new = both[0]
        self.assertEqual(certs.key_kind(new), "ecdsa-p384")
        self.assertEqual(certs.ca_permitted(new), ["lab"])
        self.assertTrue(certs.under_way(self.d))
        self.assertEqual(util.read_text(os.path.join(self.d, "hosts", "deb2.lab", "privkey.pem")), key_before)
        self.assertEqual(sorted(certs.cert_names(crt)), ["*.deb2.lab", "deb2.lab", "pastebin.lab"])
        sent = "".join(certs.certificates(util.read_text(full))[1:])
        self.assertTrue(verify(new, crt))                        # a client that has the new CA
        self.assertTrue(verify(old, crt, sent))                  # one that has only the old: through the cross certificate
        self.assertFalse(verify(old, crt))                       # (without it, it would not)
        self.assertTrue(certs.issued_by(crt, pem))
        k2, f2 = certs.ensure_host_cert(self.d, "deb2.lab", names=["pastebin.lab"])     # a render keeps it
        self.assertEqual(util.read_text(f2), util.read_text(full))
        certs.ensure_host_cert(self.d, "fig.lab")                # a new one is the new CA's, with the cross certificate
        self.assertTrue(verify(old, os.path.join(self.d, "hosts", "fig.lab", "cert.pem"), sent))
        with self.assertRaisesRegex(KiwiError, "under way already"):
            certs.begin_rotation(self.d, "rsa4096")
        # finish: the new one alone
        certs.finish_rotation(self.d)
        self.assertEqual(util.read_text(pem), new)
        self.assertEqual(certs.certificates(util.read_text(full))[1:], [new])
        self.assertFalse(certs.under_way(self.d))
        self.assertFalse(any(n.startswith("kiwiCA.old") or n == certs.CROSS for n in os.listdir(self.d)))
        # undo: the CA before signs again, the only one trusted
        certs.begin_rotation(self.d, "ed25519", name_constraints=["lab"])
        self.assertEqual(certs.key_kind(util.read_text(pem)), "ed25519")
        self.assertTrue(verify(certs.first_cert(util.read_text(pem)), crt))          # (an Ed25519 CA signs too)
        certs.undo_rotation(self.d)
        self.assertEqual(util.read_text(pem), new)
        self.assertTrue(verify(new, crt))
        with self.assertRaisesRegex(KiwiError, "nothing to undo"):
            certs.undo_rotation(self.d)

    def test_a_new_ca_is_of_the_kind_the_settings_name(self):
        _k, pem = certs.ensure_ca(self.d, key_type="ecdsa-p256")
        self.assertEqual(certs.key_kind(util.read_text(pem)), "ecdsa-p256")
        with self.assertRaisesRegex(KiwiError, "not a kind of key"):
            certs.ca_key_kind("dsa1024")


class TestCaRotationCommand(Base):
    def test_rotate_ca_begins_says_what_waits_and_finishes(self):
        f = self.fleet({"defaults": dict(self.base_defaults(), tls={"name_constraints": ["kiwi"], "ca_key": "ecdsa-p384"}),
                        "hosts": {"papaya": {"role": "bare"}}})
        d = rotate.ca_dir(f)
        with mock.patch.object(util, "say", lambda *a, **k: None):
            certs.ensure_ca(d, name_constraints=["kiwi"])
            certs.ensure_host_cert(d, "papaya.kiwi")
        said = []
        self.assertEqual(rotate.ca(f, say=said.append), ["papaya.kiwi"])
        self.assertIn("a new CA (ECDSA P-384) beside the old one", said[0])
        self.assertTrue(rotate.ca_state(f)["under_way"])
        rows = {w: (st, how) for w, st, how in rotate.plan(f)}
        self.assertEqual(rows["The network's CA certificate (ECDSA P-384)"][1], "rotate ca --finish")
        self.assertIn("under way since", rows["The network's CA certificate (ECDSA P-384)"][0])
        said.clear()
        rotate.ca(f, say=said.append)                            # again: it says what is under way, changes nothing
        self.assertIn("under way since", said[0])
        rotate.ca(f, finish=True, say=said.append)
        self.assertFalse(rotate.ca_state(f)["under_way"])
        self.assertIn("rotated 20", str(rotate.plan(f)))

    def test_a_kind_of_key_that_does_not_exist_is_refused_in_the_settings(self):
        f = self.fleet({"defaults": dict(self.base_defaults(), tls={"ca_key": "dsa1024"}), "hosts": {"papaya": {"role": "bare"}}})
        self.assertTrue(any("tls.ca_key" in e for e in f.hosts["papaya"].validate(self.roles)))


class TestWireguardRotation(Base):
    """A master's WireGuard key: announced to the machines (their pieces) and desktops (their profile), switched on
    the master and in every config the network keeps, finished; back and cancel as the ways back."""

    def setUp(self):
        super().setUp()
        self.old_private = rotate.new_private_key()
        from kiwiserver import wgeasy
        self.old = wgeasy.public_key(self.old_private)
        self.f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master()}},
            "clients": {"desk": {}}})
        rolesmod = __import__("kiwiserver.roles", fromlist=["x"])
        for h in self.f.hosts.values():
            rolesmod.resolve_settings(self.roles[h.role], h, self.ms)
        self.state = {"server": {"privateKey": self.old_private, "publicKey": self.old, "address": "10.9.0.1"},
                      "clients": {"a1": {"name": "phone", "publicKey": "P" * 43 + "="}}}
        write(self.f.resolve_path("secrets/wg-easy/gate.json"), json.dumps(self.state))
        peer = "[Peer]\nPublicKey = %s\nPresharedKey = x\nAllowedIPs = 10.9.0.0/16\nEndpoint = vpn.example.org:51820\n" % self.old
        for rel in ("secrets/papaya.kiwi.conf", "secrets/devices/phone.conf", "secrets/devices/desk.conf"):
            write(self.f.resolve_path(rel), "[Interface]\nPrivateKey = k\nAddress = 10.9.0.5/32\n\n" + peer)
        write(self.f.resolve_path("secrets/devices/other.conf"), "[Interface]\nPrivateKey = k\n\n[Peer]\nPublicKey = %s\n" % ("Q" * 43 + "="))
        self.on_master = dict(self.state)
        self.scripts = []

    def fake_run(self, tgt, script, data=None, runner=None, **kw):
        self.scripts.append(script)
        if script.startswith("cat ") and data is None:
            return json.dumps(self.on_master).encode()
        if data:
            self.on_master = json.loads(data)
        return b"given\n"

    def test_announce_switch_back_and_finish(self):
        from kiwiserver import remote
        said = []
        devices = rotate.wireguard(self.f, "gate", say=said.append)
        self.assertEqual(devices, ["phone"])                             # the desktop's agent follows; "other" is elsewhere
        e = rotate.wireguard_under_way(self.f)["gate"]
        self.assertEqual((e["address"], e["old"], e["switched"]), ("10.8.0.1", self.old, None))       # its vpn-server.server_ip
        self.assertEqual(oct(os.stat(self.f.resolve_path("secrets/wg-easy/gate.next.key")).st_mode & 0o777), "0o600")
        self.assertEqual(rotate.next_lines(self.f), "10.8.0.1 %s %s\n" % (self.old, e["new"]))
        self.assertIn("The WireGuard key of the master gate", dict((w, s) for w, s, _h in rotate.plan(self.f)))
        prof = clientagent.profile(config.Fleet.load(self.f.path), "desk").decode()
        self.assertIn("\nvpn_next a 10.8.0.1 %s %s\n" % (self.old, e["new"]), prof)
        # the switch: the master's VPN server with the new key, then every config the network keeps
        with mock.patch.object(remote, "run", self.fake_run):
            devices = rotate.wireguard(self.f, "gate", reach=lambda h: "root@gate", switch=True, say=said.append)
        self.assertEqual(devices, ["phone"])
        self.assertEqual(self.on_master["server"]["publicKey"], e["new"])
        self.assertEqual(self.on_master["clients"], self.state["clients"])          # its devices as they were
        self.assertIn("systemctl try-restart km-vpn-server.service", self.scripts[-1])
        self.assertEqual(json.loads(util.read_text(self.f.resolve_path("secrets/wg-easy/gate.json")))["server"]["publicKey"], e["new"])
        for rel in ("secrets/papaya.kiwi.conf", "secrets/devices/phone.conf", "secrets/devices/desk.conf"):
            self.assertIn("PublicKey = %s\n" % e["new"], util.read_text(self.f.resolve_path(rel)), rel)
        self.assertIn("PublicKey = %s" % ("Q" * 43 + "="), util.read_text(self.f.resolve_path("secrets/devices/other.conf")))
        self.assertIn("devices with a plain WireGuard app need their new WireGuard config (Devices, its QR code): phone", "\n".join(said))
        self.assertTrue(rotate.next_lines(self.f))                     # still announced: a machine that missed it can follow
        # back: the old key on the master and in the configs again
        with mock.patch.object(remote, "run", self.fake_run):
            rotate.wireguard(self.f, "gate", reach=lambda h: "root@gate", back=True, say=said.append)
        self.assertEqual(self.on_master["server"], self.state["server"])
        self.assertIn("PublicKey = %s\n" % self.old, util.read_text(self.f.resolve_path("secrets/devices/phone.conf")))
        with self.assertRaisesRegex(KiwiError, "switch first"):
            rotate.wireguard(self.f, "gate", finish=True)
        with mock.patch.object(remote, "run", self.fake_run):
            rotate.wireguard(self.f, "gate", reach=lambda h: "root@gate", switch=True, say=said.append)
        rotate.wireguard(self.f, "gate", finish=True, say=said.append)
        self.assertEqual(rotate.next_lines(self.f), "")
        self.assertFalse(os.path.exists(self.f.resolve_path("secrets/wg-easy/gate.next.key")))
        self.assertFalse(os.path.exists(self.f.resolve_path("secrets/wg-easy/gate.old.key")))
        self.assertIn("rotated 20", dict((w, s) for w, s, _h in rotate.plan(self.f))["The WireGuard key of the master gate"])

    def test_cancel_before_the_switch_and_refusals(self):
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        rotate.wireguard(self.f, "gate", cancel=True, say=lambda *a: None)
        self.assertEqual(rotate.next_lines(self.f), "")
        with self.assertRaisesRegex(KiwiError, "announce the new WireGuard key first"):
            rotate.wireguard(self.f, "gate", switch=True)
        with self.assertRaisesRegex(KiwiError, "not a master of this network"):
            rotate.wireguard(self.f, "papaya")


def _functions(script, names):
    """The shell functions `names` of an agent's script, as text."""
    out = []
    for n in names:
        m = re.search(r"(?ms)^%s\(\) \{.*?^\}\n" % re.escape(n), script)
        assert m, n
        out.append(m.group(0))
    return "".join(out)


class TestMachineAgentFollows(unittest.TestCase):
    """The machine agent's wg_next, run for real with a stand-in ping, ip, networkctl and kiwi-stack."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.old, self.new = "O" * 43 + "=", "N" * 42 + "/="
        self.stack = os.path.join(self.t, "stack")
        cur = os.path.join(self.t, "eng", "p-s", "kiwi")
        os.makedirs(cur)
        os.makedirs(os.path.join(self.stack, "kiwi", "mesh"))
        os.makedirs(os.path.join(self.t, "st"))
        os.makedirs(os.path.join(self.t, "bin"))
        write(os.path.join(self.t, "eng", "current"), "p s\n")
        write(os.path.join(cur, "wireguard-next"), "10.9.0.1 %s %s\n" % (self.old, self.new))
        self.conf = os.path.join(self.stack, "kiwi", "mesh", "a.conf")
        write(self.conf, "[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n" % self.old)
        write(os.path.join(self.stack, "kiwi", "mesh.sh"), "echo mesh.sh >> %s/log\n" % self.t)
        for tool, body in {"ping": '[ -f %s/answers ] || exit 1\ngrep -q "$(cat %s/answers)" %s' % (self.t, self.t, self.conf),
                           "ip": "echo ip $* >> %s/log" % self.t, "networkctl": "echo networkctl $* >> %s/log" % self.t,
                           "logger": "shift 2; echo \"$*\" >> %s/said" % self.t}.items():
            write(os.path.join(self.t, "bin", tool), "#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(self.t, "bin", tool), 0o755)
        self.funcs = _functions(machineagent.SCRIPT, ["wg_answers", "wg_restart", "wg_next"])

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def run_next(self):
        env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"])
        script = ("eng=%s/eng; st=%s/st; stack=true\nSTACK_DIR=%s\n%s\nwg_next\n" % (self.t, self.t, self.stack, self.funcs))
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def key(self):
        return re.search(r"PublicKey = (\S+)", util.read_text(self.conf)).group(1)

    def test_silent_for_150_s_it_takes_the_other_key_and_back(self):
        write(os.path.join(self.t, "answers"), self.old)               # the master answers with the old key
        self.run_next()
        self.assertEqual(util.read_text(os.path.join(self.t, "st", [n for n in os.listdir(os.path.join(self.t, "st"))
                                                                     if n.startswith("wg-good.")][0])).strip(), self.old)
        write(os.path.join(self.t, "answers"), self.new)               # the master switched
        self.run_next()
        self.assertEqual(self.key(), self.old)                         # silent, but not for 150 s yet
        tag = [n for n in os.listdir(os.path.join(self.t, "st")) if n.startswith("wg-silent.")][0]
        write(os.path.join(self.t, "st", tag), str(int(time.time()) - 200))
        self.run_next()
        self.assertEqual(self.key(), self.new)
        log = util.read_text(os.path.join(self.t, "log"))
        self.assertIn("ip link delete kiwi-mesh-a", log)
        self.assertIn("mesh.sh", log)
        self.assertIn("takes the master's other WireGuard key", util.read_text(os.path.join(self.t, "said")))
        self.run_next()                                                # it answers: the new key is the good one
        self.assertEqual(self.key(), self.new)
        os.remove(os.path.join(self.t, "answers"))                     # the master went back: silent again
        write(os.path.join(self.t, "answers"), self.old)
        self.run_next()
        write(os.path.join(self.t, "st", tag), str(int(time.time()) - 200))
        self.run_next()
        self.assertEqual(self.key(), self.old)

    def test_a_config_its_pieces_changed_only_starts_again(self):
        write(os.path.join(self.t, "answers"), self.old)
        self.run_next()                                                # it answered with the old key
        write(self.conf, util.read_text(self.conf).replace(self.old, self.new))      # its pieces brought the new one
        os.remove(os.path.join(self.t, "answers"))
        self.run_next()
        tag = [n for n in os.listdir(os.path.join(self.t, "st")) if n.startswith("wg-silent.")][0]
        write(os.path.join(self.t, "st", tag), str(int(time.time()) - 200))
        self.run_next()
        self.assertEqual(self.key(), self.new)                         # not swapped back to the old one
        self.assertIn("starts again with the WireGuard key its pieces name", util.read_text(os.path.join(self.t, "said")))

    def test_without_an_announcement_it_does_nothing(self):
        os.remove(os.path.join(self.t, "eng", "p-s", "kiwi", "wireguard-next"))
        self.run_next()
        self.assertFalse(os.path.exists(os.path.join(self.t, "log")))


class TestDesktopAgentFollows(unittest.TestCase):
    """The desktop agent's wg_next: the key in its NetworkManager file, with a stand-in nmcli and ping."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.old, self.new = "O" * 43 + "=", "N" * 42 + "/="
        os.makedirs(os.path.join(self.t, "st"))
        os.makedirs(os.path.join(self.t, "bin"))
        self.kf = os.path.join(self.t, "kiwi-home.nmconnection")
        write(self.kf, "[connection]\nid=kiwi-home\n\n[wireguard-peer.%s]\nendpoint=192.0.2.1:51820\n" % self.old)
        write(os.path.join(self.t, "st", "vpn.name"), "kiwi-home\n")
        write(os.path.join(self.t, "st", "vpn-next"), "a 10.9.0.1 %s %s\n" % (self.old, self.new))
        nmcli = ('case "$*" in *FILENAME*) echo "kiwi-home:%s" ;; *) echo nmcli $* >> %s/log ;; esac' % (self.kf, self.t))
        for tool, body in {"nmcli": nmcli, "ping": '[ -f %s/answers ] && grep -q "$(cat %s/answers)" %s' % (self.t, self.t, self.kf)}.items():
            write(os.path.join(self.t, "bin", tool), "#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(self.t, "bin", tool), 0o755)
        self.funcs = _functions(clientagent.SCRIPT % {"dir": "/x", "version": clientagent.VERSION}, ["wg_next"])

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def run_next(self):
        env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"])
        script = "st=%s/st\nsay() { echo \"$*\" >> %s/said; }\n%s\nwg_next\n" % (self.t, self.t, self.funcs)
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_silent_for_150_s_its_connection_takes_the_other_key(self):
        write(os.path.join(self.t, "answers"), self.old)
        self.run_next()
        write(os.path.join(self.t, "answers"), self.new)
        self.run_next()
        write(os.path.join(self.t, "st", "wgn-silent.a"), str(int(time.time()) - 200))
        self.run_next()
        self.assertIn("[wireguard-peer.%s]" % self.new, util.read_text(self.kf))
        self.assertIn("endpoint=192.0.2.1:51820", util.read_text(self.kf))           # its other settings as they were
        log = util.read_text(os.path.join(self.t, "log"))
        self.assertIn("nmcli connection reload", log)
        self.assertIn("nmcli connection up kiwi-home", log)
        self.assertIn("takes the master's other WireGuard key now", util.read_text(os.path.join(self.t, "said")))

    def test_the_agent_checks_the_control_node_with_the_ca_its_profile_brings(self):
        script = clientagent.SCRIPT % {"dir": "/x", "version": clientagent.VERSION}
        self.assertIn('"$(cat "$d/ca.pem" 2>/dev/null)" != "$ca"', script)
        self.assertGreaterEqual(clientagent.VERSION, 19)


@unittest.skipUnless(_have_web(), "needs fastapi")
class TestRotationRowsOnThePage(WebBase):
    """Controllers, Lost controller: the CA and each master's WireGuard key, with what waits; the buttons start the
    command's steps."""

    def test_the_rows_and_their_steps(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        d = self.c.fleet_dir
        write(os.path.join(d, "secrets", "ca", "kiwiCA.pem"), "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n")
        write(os.path.join(d, "secrets", "wg-easy", "gate.json"), "{}")
        write(os.path.join(d, "secrets", "devices", "phone.conf"), "[Peer]\nPublicKey = %s\n" % ("O" * 43 + "="))
        body = self.ask("/controllers")[1]
        self.assertIn("CA certificate", body)
        self.assertIn('value="rotate-ca"', body)
        self.assertIn("Rotate CA", body)
        self.assertIn("Ed25519 (no browser)", body)
        self.assertIn("WireGuard keys of the masters", body)
        self.assertIn("Announce new key", body)
        write(os.path.join(d, "secrets", "ca", "kiwiCA.cross.pem"), "x")
        util.write_text(os.path.join(d, "secrets", "rotation.json"), json.dumps(
            {"ca": {"begun": "2026-12-09T01:00:00"},
             "wireguard": {"gate": {"address": "10.8.0.1", "old": "O" * 43 + "=", "new": "N" * 43 + "=",
                                    "begun": "2026-12-09T01:00:00", "switched": None}}}))
        rot = self.c.rotation()
        self.assertEqual(rot["wireguard"][0]["devices"], ["phone"])
        body = self.ask("/controllers")[1]
        self.assertIn("Under way since 2026-12-09", body)
        self.assertIn('kiwiCA.pem</a>', body)
        self.assertIn("Switch now", body)
        self.assertIn("After the switch, these need their new WireGuard config", body)
        self.assertEqual(self.c.argv("rotate-ca", [], "finish", ""), list(self.c.kiwi) + ["rotate", self.c.fleet_path, "ca", "--finish"])
        self.assertEqual(self.c.argv("rotate-ca", [], "", "ecdsa-p384"),
                         list(self.c.kiwi) + ["rotate", self.c.fleet_path, "ca", "--key-type", "ecdsa-p384"])
        self.assertEqual(self.c.argv("rotate-wireguard", [], "switch", "gate"),
                         list(self.c.kiwi) + ["rotate", self.c.fleet_path, "wireguard", "gate", "--switch"])
        with self.assertRaisesRegex(KiwiError, "which step"):
            self.c.argv("rotate-wireguard", [], "rm -rf", "gate")
        with self.assertRaisesRegex(KiwiError, "which kind of key"):
            self.c.argv("rotate-ca", [], "", "dsa")


class TestControllersFollowTheCa(unittest.TestCase):
    def test_a_pull_takes_the_ca_of_the_network_data(self):
        from kiwiserver import controlsync
        t = tempfile.mkdtemp()
        try:
            write(os.path.join(t, "control", "ca.pem"), "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n")
            both = "-----BEGIN CERTIFICATE-----\nNEW\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n"
            self.assertFalse(controlsync.follow_ca(t))                  # a closed store: nothing to take
            write(os.path.join(t, "secrets", "ca", "kiwiCA.pem"), both)
            self.assertTrue(controlsync.follow_ca(t))
            self.assertEqual(util.read_text(os.path.join(t, "control", "ca.pem")), both)
            self.assertFalse(controlsync.follow_ca(t))
        finally:
            shutil.rmtree(t, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
