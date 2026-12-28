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

from kiwiserver import certs, clientagent, config, linkinfo, machineagent, rotate, util  # noqa: E402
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


def constraint(pem):
    """The DNS entries of a CA certificate's name constraint, as they are written."""
    return re.findall(r"DNS:(\S+)", certs._openssl(["x509", "-noout", "-ext", "nameConstraints"], input=pem).stdout)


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

    def test_a_name_constraint_is_written_as_rfc_5280_does_without_a_leading_dot(self):
        """Android and older Java find no name inside `.lab`: a phone that trusted only the old CA refused every machine at the
        cross certificate. What OpenSSL, Go and Java accept: tests/drills/ca-constraint.py."""
        old = util.read_text(certs.ensure_ca(self.d, name_constraints=["lab", ".example"], key_type="ecdsa-p256")[1])
        certs.begin_rotation(self.d, "ecdsa-p256", name_constraints=["lab", ".example"])
        new, cross = certs.first_cert(util.read_text(os.path.join(self.d, "kiwiCA.pem"))), certs.chain(self.d)
        for pem in (old, new, cross):
            self.assertEqual((constraint(pem), certs.ca_permitted(pem)), (["lab", "example"], ["lab", "example"]))
        # the domain's own name and those below it, no other
        key, leaf = os.path.join(self.t, "leaf.key"), os.path.join(self.t, "leaf.pem")
        certs._new_key(key, "ecdsa-p256")
        for names, ok in (("web.lab", True), ("*.web.lab", True), ("lab", True), ("web.example", True), ("weblab", False),
                          ("web.lab.test", False), ("web.test", False), ("web.lab web.test", False)):
            util.write_text(leaf, certs.sign_for(self.d, key, names.split()))
            self.assertEqual((verify(old, leaf, cross), verify(new, leaf)), (ok, ok), names)

    def test_a_ca_with_a_leading_dot_is_read_and_rotated(self):
        with mock.patch.object(certs, "_permitted", lambda domains: ",".join("permitted;DNS:." + d for d in domains), create=True):
            _k, pem = certs.ensure_ca(self.d, name_constraints=["lab"], key_type="ecdsa-p256")
        old = util.read_text(pem)
        self.assertEqual((constraint(old), certs.ca_permitted(old)), ([".lab"], ["lab"]))
        certs.ensure_host_cert(self.d, "deb2.lab")
        certs.begin_rotation(self.d, "ecdsa-p256", name_constraints=["lab"])
        new, cross = certs.first_cert(util.read_text(pem)), certs.chain(self.d)
        self.assertEqual((constraint(new), constraint(cross)), (["lab"], ["lab"]))
        self.assertTrue(verify(old, os.path.join(self.d, "hosts", "deb2.lab", "cert.pem"), cross))
        self.assertEqual(linkinfo.next_ca(old, None, new, cross), (new, old))      # a linked network takes it: the same domain
        # the domain's own name: the old root still refuses it, the new one permits it
        leaf = os.path.join(self.t, "leaf.pem")
        util.write_text(leaf, certs.sign_for(self.d, os.path.join(self.d, "hosts", "deb2.lab", "privkey.pem"), ["lab"]))
        self.assertEqual((verify(old, leaf, cross), verify(new, leaf)), (False, True))

    def test_a_name_constraint_that_is_no_domain_is_refused_before_a_key_is_made(self):
        """`home,permitted;DNS:example.com` let the CA sign for example.com too, "  " made one without a constraint, and "." left
        a kiwiCA.key without its certificate behind."""
        self.assertEqual(certs.constraint_domains(["home", " .my.corp ", "Lab-2.home", "xn--bcher-kva.example"]),
                         ["home", "my.corp", "Lab-2.home", "xn--bcher-kva.example"])
        self.assertEqual((certs.constraint_domains([]), certs.constraint_domains(None)), ([], []))       # no constraint
        certs.ensure_ca(self.d, name_constraints=["lab"], key_type="ecdsa-p256")
        before = sorted(os.listdir(self.d))
        fresh = os.path.join(self.t, "fresh")
        for bad in ("", "  ", ".", "..home", "home.", "my..corp", "*.home", "*", "home,permitted;DNS:example.com", "home corp",
                    "home\nfoo=bar", "home\n.corp", "-home", "home-", "my_corp", "b\u00fccher", "a" * 64, "a." * 127 + "a", None, 7, ["home"]):
            for make in (lambda c: certs.ensure_ca(fresh, name_constraints=c), lambda c: certs.begin_rotation(self.d, name_constraints=c)):
                with self.assertRaisesRegex(KiwiError, "^tls.name_constraints: .* is not a domain like home", msg=repr(bad)):
                    make(["home", bad])
        with self.assertRaisesRegex(KiwiError, "must be a list of domains"):
            certs.ensure_ca(fresh, name_constraints="home")
        self.assertFalse(os.path.exists(os.path.join(fresh, "kiwiCA.key")))
        self.assertEqual(sorted(os.listdir(self.d)), before)

    def test_a_new_ca_is_of_the_kind_the_settings_name(self):
        _k, pem = certs.ensure_ca(self.d, key_type="ecdsa-p256")
        self.assertEqual(certs.key_kind(util.read_text(pem)), "ecdsa-p256")
        with self.assertRaisesRegex(KiwiError, "not a kind of key"):
            certs.ca_key_kind("dsa1024")


class TestCaRotationCommand(Base):
    def test_a_setting_that_is_no_list_is_no_request_for_no_constraint(self):
        """tls.name_constraints left out or an empty list: no constraint, on purpose. Anything else that is no list
        ("", false, 0, {}) is refused: it must never end as a CA that may sign any name."""
        self.assertEqual(certs.constraint_domains(None), [])
        self.assertEqual(certs.constraint_domains([]), [])
        for bad in ("", False, 0, {}, "home"):
            with self.assertRaises(KiwiError, msg=repr(bad)) as c:
                certs.constraint_domains(bad)
            self.assertIn("must be a list of domains", str(c.exception))
        d = os.path.join(tempfile.mkdtemp(), "ca")
        self.addCleanup(shutil.rmtree, os.path.dirname(d), True)
        with self.assertRaises(KiwiError):
            certs.ensure_ca(d, name_constraints=["home."])
        self.assertFalse(os.path.exists(os.path.join(d, "kiwiCA.key")))        # refused before a key is made: none is left behind

    def test_the_fleet_files_check_names_a_name_constraint_that_is_no_domain(self):
        def said(value):
            f = self.fleet({"defaults": dict(self.base_defaults(), tls={"name_constraints": value}), "hosts": {"papaya": {"role": "bare"}}})
            return [e for e in f.hosts["papaya"].validate(self.roles) if "name_constraints" in e]
        self.assertEqual([said(v) for v in ([], None, ["kiwi", ".my.corp"])], [[], [], []])
        self.assertEqual(said("kiwi"), ["papaya: tls.name_constraints must be a list of domains"])
        self.assertEqual(said(["kiwi", "kiwi,permitted;DNS:example.com"]),
                         ["papaya: tls.name_constraints: 'kiwi,permitted;DNS:example.com' is not a domain like home or my.corp (letters, digits "
                          "and hyphens between single dots; no wildcard, no dot at the end)"])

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
        # Kiwi Server's Rotate keys without a control node: what the network's folder says (rotate --porcelain)
        seen = rotate.overview(f)
        self.assertEqual((seen["ca"]["under_way"], seen["pending"], seen["wireguard"]), (True, [], []))
        self.assertEqual(rotate.under_way_words(os.path.dirname(f.path)), ["CA certificate"])
        rotate.ca(f, finish=True, say=said.append)
        self.assertFalse(rotate.ca_state(f)["under_way"])
        self.assertIn("rotated 20", str(rotate.plan(f)))
        self.assertEqual((rotate.overview(f)["ca"]["under_way"], rotate.under_way_words(os.path.dirname(f.path))), (False, []))

    def test_a_kind_of_key_that_does_not_exist_is_refused_in_the_settings(self):
        f = self.fleet({"defaults": dict(self.base_defaults(), tls={"ca_key": "dsa1024"}), "hosts": {"papaya": {"role": "bare"}}})
        self.assertTrue(any("tls.ca_key" in e for e in f.hosts["papaya"].validate(self.roles)))

    def test_ca_exceptions_need_an_active_rotation(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}}})
        with self.assertRaisesRegex(KiwiError, "no rotation of the CA"):
            rotate.ca_skip(f, ["other"])
        self.assertNotIn("ca", rotate.load(f))


class TestWireguardRotation(Base):
    """A master's WireGuard key: announced to the machines (their pieces) and desktops (their profile), switched on
    the master and in every config the network keeps, finished; back and cancel as the ways back."""

    def setUp(self):
        super().setUp()
        self.old_private = rotate.new_private_key()
        from kiwiserver import wgeasy
        self.old = wgeasy.public_key(self.old_private)
        self.f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": dict(self.master()["vpn-server"], server_ip="10.9.0.1")})}},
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
        self.assertEqual((e["address"], e["old"], e["switched"]), ("10.9.0.1", self.old, None))       # its vpn-server.server_ip
        self.assertEqual(oct(os.stat(self.f.resolve_path("secrets/wg-easy/gate.next.key")).st_mode & 0o777), "0o600")
        self.assertEqual(rotate.next_lines(self.f), "10.9.0.1 %s %s\n" % (self.old, e["new"]))
        self.assertIn("The WireGuard key of the master gate", dict((w, s) for w, s, _h in rotate.plan(self.f)))
        prof = clientagent.profile(config.Fleet.load(self.f.path), "desk").decode()
        self.assertIn("\nvpn_next a 10.9.0.1 %s %s\n" % (self.old, e["new"]), prof)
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

    def test_only_a_known_active_vpn_master_can_start(self):
        for name in ("unknown", "gate"):
            if name == "gate":
                self.f.hosts[name].standby_of = "another"
            with self.assertRaisesRegex(KiwiError, "not a master of this network"):
                rotate.wireguard(self.f, name)
        self.assertFalse(os.path.exists(self.f.resolve_path("secrets/rotation.d/wireguard-unknown")))
        self.assertFalse(rotate.wireguard_under_way(self.f))

    def test_announcement_needs_both_server_state_and_an_address(self):
        self.f.hosts["gate"].module_settings["vpn-server"]["server_ip"] = ""
        with self.assertRaisesRegex(KiwiError, "VPN address"):
            rotate.wireguard(self.f, "gate")
        os.remove(self.f.resolve_path("secrets/wg-easy/gate.json"))
        with self.assertRaisesRegex(KiwiError, "state is not in the network data"):
            rotate.wireguard(self.f, "gate")
        self.assertFalse(os.path.exists(self.f.resolve_path("secrets/wg-easy/gate.next.key")))

    def test_an_announcement_can_only_be_cancelled_before_switching(self):
        said = []
        path = self.f.resolve_path("secrets/wg-easy/gate.next.key")
        with self.assertRaisesRegex(KiwiError, "no rotation"):
            rotate.wireguard(self.f, "gate", cancel=True)
        rotate.wireguard(self.f, "gate", say=said.append)
        announced = util.read_bytes(path)
        rotate.wireguard(self.f, "gate", say=said.append)
        self.assertEqual(util.read_bytes(path), announced)
        with self.assertRaisesRegex(KiwiError, "nothing to go back from"):
            rotate.wireguard(self.f, "gate", back=True)
        rotate.wireguard(self.f, "gate", cancel=True, say=said.append)
        self.assertFalse(os.path.exists(path))

    def test_a_switched_key_is_neither_switched_twice_nor_cancelled(self):
        from kiwiserver import remote
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        with mock.patch.object(remote, "run", self.fake_run):
            rotate.wireguard(self.f, "gate", switch=True, reach=lambda h: "root@gate", say=lambda *a: None)
            self.scripts.clear()
            rotate.wireguard(self.f, "gate", switch=True, reach=lambda h: "root@gate", say=lambda *a: None)
            self.assertEqual(self.scripts, [])
        with self.assertRaisesRegex(KiwiError, "has its new WireGuard key already"):
            rotate.wireguard(self.f, "gate", cancel=True)
        self.assertTrue(rotate.wireguard_under_way(self.f)["gate"]["switched"])

    def test_an_unacknowledged_switch_keeps_the_old_config(self):
        from kiwiserver import remote
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        before = util.read_bytes(self.f.resolve_path("secrets/wg-easy/gate.json"))

        def silent(tgt, script, data=None, **kw):
            return b"" if data else self.fake_run(tgt, script, **kw)
        with mock.patch.object(remote, "run", silent), self.assertRaisesRegex(KiwiError, "did not take"):
            rotate.wireguard(self.f, "gate", switch=True, reach=lambda h: "root@gate")
        self.assertIsNone(rotate.wireguard_under_way(self.f)["gate"]["switched"])
        self.assertEqual(util.read_bytes(self.f.resolve_path("secrets/wg-easy/gate.json")), before)
        self.assertIn(self.old, util.read_text(self.f.resolve_path("secrets/devices/phone.conf")))

    def test_only_visible_device_configs_require_a_new_qr_code(self):
        for name in (".hidden.conf", "saved.conf.old"):
            write(self.f.resolve_path("secrets/devices/" + name), "[Peer]\nPublicKey = %s\n" % self.old)
        self.assertEqual(rotate.plain_devices(self.f, self.old), ["phone"])

    def test_only_saved_master_state_is_a_rotation_target(self):
        for name in (".hidden.json", "old.json.bak", "gate.next.key"):
            write(self.f.resolve_path("secrets/wg-easy/" + name), "not a master")
        self.assertEqual([m["name"] for m in rotate.overview(self.f)["wireguard"]], ["gate"])

    def test_the_announcement_warns_which_device_will_need_a_new_config(self):
        said = []
        rotate.wireguard(self.f, "gate", say=said.append)
        self.assertIn("after the switch, devices with a plain WireGuard app need their new WireGuard config: phone", said)

    def test_manual_configs_still_need_attention_if_the_desktop_list_is_invalid(self):
        self.f.raw["clients"] = ["invalid"]
        self.assertIn("phone", rotate.plain_devices(self.f, self.old))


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
        self.funcs = _functions(clientagent.SCRIPT % {"dir": "/x", "version": clientagent.VERSION, "cil": clientagent.CIL}, ["wg_next"])

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def run_next(self):
        env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"])
        script = "st=%s/st\nwst=%s/st\nsay() { echo \"$*\" >> %s/said; }\n%s\nwg_next\n" % (self.t, self.t, self.t, self.funcs)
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
        script = clientagent.SCRIPT % {"dir": "/x", "version": clientagent.VERSION, "cil": clientagent.CIL}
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
        self.assertIn("Master WireGuard keys", body)
        self.assertIn("Announce new key", body)
        write(self.c._seen_path(), "[]")                                # (kept from the start: no agent reported)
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
        self.assertIn("Finishes by itself on ", body)                   # nothing waits: a day from now
        self.assertIn(">Finish now</button>", body)
        # a machine applied once and silent since: Finish waits for it, and says why
        write(os.path.join(d, ".kiwi-state.json"), json.dumps({"applied": {"a": 1}}))
        body = self.ask("/controllers")[1]
        self.assertIn("Finish waits for: <strong>a</strong> (has not reported to the control node since it started)", body)
        self.assertIn('<button class="primary" disabled', body)
        with self.assertRaisesRegex(KiwiError, r"Finish waits for a \(has not reported"):
            self.c.argv("rotate-ca", [], "finish", "")
        os.remove(os.path.join(d, ".kiwi-state.json"))
        self.assertEqual(self.c.argv("rotate-ca", [], "finish", ""), list(self.c.kiwi) + ["rotate", self.c.fleet_path, "ca", "--finish"])
        self.assertEqual(self.c.argv("rotate-ca", [], "", "ecdsa-p384"),
                         list(self.c.kiwi) + ["rotate", self.c.fleet_path, "ca", "--key-type", "ecdsa-p384"])
        self.assertEqual(self.c.argv("rotate-wireguard", [], "switch", "gate"),
                         list(self.c.kiwi) + ["rotate", self.c.fleet_path, "wireguard", "gate", "--switch"])
        with self.assertRaisesRegex(KiwiError, "which step"):
            self.c.argv("rotate-wireguard", [], "rm -rf", "gate")
        with self.assertRaisesRegex(KiwiError, "which kind of key"):
            self.c.argv("rotate-ca", [], "", "dsa")


def _pem(t, name):
    """A small CA certificate of its own (a stand-in for a CA in an agent's copy)."""
    key, pem = os.path.join(t, name + ".key"), os.path.join(t, name + ".pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key,
                    "-out", pem, "-subj", "/CN=" + name, "-days", "2"], capture_output=True, check=True)
    return util.read_text(pem)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestAgentsSayWhatTheyHave(unittest.TestCase):
    """What a rotation waits for, in the agents' reports: the CA each checks the control node with, the master keys its
    tunnels name, the new ones announced to it, and a master's own VPN server key. Run for real with stand-ins."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.old, self.new, self.server = "O" * 43 + "=", "N" * 42 + "/=", "S" * 43 + "="
        self.both = _pem(self.t, "new") + _pem(self.t, "old")

    def test_the_machine_agent_says_its_ca_keys_and_its_vpn_servers_key(self):
        self.assertIn('echo "kiwi-engine agent 10"', machineagent.SCRIPT)
        stack, eng, d = (os.path.join(self.t, n) for n in ("stack", "eng", "agent"))
        write(os.path.join(d, "ca.pem"), self.both)
        write(os.path.join(eng, "current"), "p s\n")
        write(os.path.join(eng, "p-s", "kiwi", "wireguard-next"), "10.9.0.1 %s %s\n" % (self.old, self.new))
        write(os.path.join(stack, "kiwi", "mesh", "a.conf"), "[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = %s\n" % self.old)
        write(os.path.join(stack, "kn-vpn-client", "wg0.conf"), "[Peer]\nPublicKey = %s\n" % self.new)
        write(os.path.join(stack, "km-vpn-server", "wg0.json"), json.dumps(
            {"server": {"privateKey": "secret", "publicKey": self.server}, "clients": {"x": {"publicKey": self.old}}}, indent=2))
        env = os.path.join(self.t, "stack.env")
        write(env, 'STACK_DIR=%s\nSTACK_PREFIX=km\nSTACK_VPN_CONTAINER=kn-vpn-client\n' % stack)
        funcs = _functions(machineagent.SCRIPT, ["ca_prints", "rot_says"]).replace("/etc/kiwi-server/stack.env", env)
        ks = os.path.join(self.t, "kiwi-stack")         # its own keys: the ones its masters answered with
        write(ks, '#!/bin/sh\n[ "$*" = "wg-key state" ] && printf "mesh-a A= works\\nmesh-b B= trial\\nvpn-client  works\\n"\n')
        os.chmod(ks, 0o755)
        r = subprocess.run(["bash", "-c", "d=%s; eng=%s; stack=%s\n%s\nrot_says\n" % (d, eng, ks, funcs)], capture_output=True, text=True)
        self.assertIn("kiwi-engine own A=\n", r.stdout)
        self.assertEqual(r.returncode, 0, r.stderr)
        told = rotate.told("kiwi-engine agent 3\n" + r.stdout)
        self.assertEqual(told["ca"], rotate.pem_prints(self.both))
        self.assertEqual(len(told["ca"]), 2)
        self.assertEqual(told["wg"], [self.old, self.new])
        self.assertEqual(told["next"], [self.new])
        self.assertEqual(told["server"], self.server)
        self.assertNotIn("secret", r.stdout)                            # public things only
        self.assertEqual(told["agent"], 3)

    def test_the_desktop_agent_says_its_ca_and_the_keys_of_its_connections(self):
        self.assertGreaterEqual(clientagent.VERSION, rotate.DESK_SAYS)
        st, d = os.path.join(self.t, "st"), os.path.join(self.t, "agent")
        write(os.path.join(d, "ca.pem"), self.both)
        kf = os.path.join(self.t, "kiwi-home.nmconnection")
        write(kf, "[connection]\nid=kiwi-home\n\n[wireguard-peer.%s]\nendpoint=192.0.2.1:51820\n" % self.old)
        write(os.path.join(st, "vpn.name"), "kiwi-home\n")
        write(os.path.join(st, "vpn-next"), "a 10.9.0.1 %s %s\n" % (self.old, self.new))
        write(os.path.join(self.t, "bin", "nmcli"), '#!/bin/sh\necho "kiwi-home:%s"\necho "kiwi-home-b:/nowhere"\n' % kf)
        os.chmod(os.path.join(self.t, "bin", "nmcli"), 0o755)
        facts = clientagent.FACTS % {"version": clientagent.VERSION}
        part = facts[facts.index("# what a rotation"):].replace("/var/lib/kiwi-client", st)
        r = subprocess.run(["bash", "-c", "d=%s\n%s" % (d, part)], capture_output=True, text=True,
                           env=dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        said = clientagent.parse(r.stdout)
        self.assertEqual(said["ca"], rotate.pem_prints(self.both))
        self.assertEqual((said["wg"], said["next"], said["agent"]), ([self.old], [self.new], str(clientagent.VERSION)))
        t = rotate.desk_told(r.stdout)
        self.assertEqual((t["agent"], t["wg"], t["next"]), (clientagent.VERSION, [self.old], [self.new]))

    def test_only_machine_agent_records_can_claim_an_updated_key(self):
        facts = rotate.told("kiwi-engine agent 3\nkiwi-engine server old\nother server new\nother ca new\n")
        self.assertEqual(facts["server"], "old")
        self.assertIsNone(facts["ca"])

    def test_a_bad_certificate_body_cannot_stand_in_for_a_trusted_ca(self):
        bad = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n"
        self.assertEqual(rotate.pem_prints(bad + self.both), rotate.pem_prints(self.both))

    def test_empty_lines_in_a_desktop_report_do_not_hide_its_ca(self):
        report = rotate.desk_told("agent 20\n  \nca current\n")
        self.assertEqual((report["agent"], report["ca"]), (20, ["current"]))


class _Rotations(Base):
    """A network with a master (gate) and its standby master (gateb), machines that were applied (one of them without a
    report since), one never applied, a desktop that reported once and one never enrolled; a CA rotation under way."""

    def setUp(self):
        super().setUp()
        from kiwiserver import wgeasy
        self.old_private = rotate.new_private_key()
        self.old = wgeasy.public_key(self.old_private)
        vs = dict(self.master()["vpn-server"], server_ip="10.9.0.1")
        hosts = {"gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": vs}),
                          "standby": {"gateb": {"network": {"address": "203.0.113.9/24"}}}},
                 "ctl": {"role": "bare"}, "deb2": {"role": "bare"}, "off": {"role": "bare"}, "fresh": {"role": "bare"}}
        self.f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}), "hosts": hosts,
                             "clients": {"desk1": {}, "never": {}}})
        rolesmod = __import__("kiwiserver.roles", fromlist=["x"])
        for h in self.f.hosts.values():
            rolesmod.resolve_settings(self.roles[h.role], h, self.ms)
        write(self.f.resolve_path("secrets/wg-easy/gate.json"), json.dumps(
            {"server": {"privateKey": self.old_private, "publicKey": self.old, "address": "10.9.0.1"}, "clients": {}}))
        # applied once: "off" has no report (the control node started since); "fresh" was never applied nor reported
        write(os.path.join(self.tmp, ".kiwi-state.json"), json.dumps({"applied": {n: 1 for n in ("gate", "gateb", "ctl", "deb2", "off")}}))
        self.reports, self.seen = os.path.join(self.tmp, "reports"), os.path.join(self.tmp, "seen")
        write(self.seen, "[]")
        with mock.patch.object(util, "say", lambda *a, **k: None):
            certs.ensure_ca(rotate.ca_dir(self.f))
            certs.ensure_host_cert(rotate.ca_dir(self.f), "deb2.kiwi")
            self.old_ca = rotate.new_ca_print(self.f)
            rotate.ca(self.f, say=lambda *a: None)
        self.new_ca = rotate.new_ca_print(self.f)

    def report(self, name, *lines, desktop=False):
        write(os.path.join(self.reports, "clients" if desktop else "", name + ".txt"), "\n".join(lines) + "\n")

    def ca_line(self, *prints, desktop=False):
        return ("ca " if desktop else "kiwi-engine ca ") + " ".join(prints)

    def waits(self, kind="ca", step="finish", skip=()):
        m, d = rotate.agent_reports(self.f, self.reports, seen=["desk1"])
        return (dict(rotate.ca_waits(self.f, m, d, skip)) if kind == "ca" else
                dict(rotate.wireguard_waits(self.f, "gate", m, d, skip, step=step)))

@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestWhoARotationWaitsFor(_Rotations):
    """Finish is refused while a machine or desktop is behind (an agent before agent 2, one that has not reported the
    new CA or key, a standby master not switched), and the message names them."""

    def test_finishing_the_ca_waits_for_every_agent_and_names_them(self):
        self.assertNotEqual(self.old_ca, self.new_ca)
        self.report("ctl", "kiwi-engine agent 1")
        self.report("deb2", "kiwi-engine agent 3", self.ca_line(self.old_ca))
        self.report("gate", "kiwi-engine agent 2", "kiwi-engine runs a b")
        self.report("gateb", "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))
        self.report("desk1", "agent 19", desktop=True)
        w = self.waits()
        self.assertEqual(set(w), {"ctl", "deb2", "gate", "off", "desk1"})      # not "fresh", not "never", not gateb
        self.assertIn("older than agent 2", w["ctl"])
        self.assertIn("does not trust the new CA yet", w["deb2"])
        self.assertIn("does not say yet", w["gate"])
        self.assertIn("has not reported", w["off"])
        self.assertIn("Kiwi Agent does not say yet", w["desk1"])
        m, d = rotate.agent_reports(self.f, self.reports, seen=["desk1"])
        with self.assertRaisesRegex(KiwiError, r"not finished: it waits for ctl \(its machine agent is older than agent 2"):
            rotate.ca(self.f, finish=True, waits=rotate.ca_waits(self.f, m, d))
        self.assertTrue(certs.under_way(rotate.ca_dir(self.f)))       # nothing changed
        for n in ("ctl", "deb2", "gate"):
            self.report(n, "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))
        self.report("desk1", "agent 20", self.ca_line(self.new_ca, self.old_ca, desktop=True), desktop=True)
        self.assertEqual(self.waits(), {"off": "has not reported to the control node since it started"})
        self.assertEqual(self.waits(skip=("off",)), {})
        # an app that reads the CA or the proxy's certificate only at its start, its restart held for the window: it
        # still has the old one, so Finish waits for the window (or Now on its page)
        self.report("deb2", "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca), "kiwi-engine held kn-accounts kn-signup")
        self.assertEqual(self.waits(skip=("off",)), {"deb2": "accounts, signup restart in its maintenance window, Sunday from 03:30"})
        m, d = rotate.agent_reports(self.f, self.reports, seen=["desk1"])
        self.assertEqual(rotate.ca_waits(self.f, m, d, ("off",), parts={"deb2": {"kn-accounts": "accounts", "kn-signup": "accounts"}}),
                         [("deb2", "accounts restarts in its maintenance window, Sunday from 03:30")])
        self.assertNotEqual(self.cli("rotate", self.f.path, "ca", "--finish", "--skip", "off"), 0)
        self.report("deb2", "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))        # restarted (its window, or Now)
        # the command, as the control node runs it: the reports where its environment says
        rc = self.cli("rotate", self.f.path, "ca", "--finish")
        self.assertNotEqual(rc, 0)
        self.assertTrue(certs.under_way(rotate.ca_dir(self.f)))
        self.assertEqual(self.cli("rotate", self.f.path, "ca", "--finish", "--skip", "off"), 0)
        self.assertFalse(certs.under_way(rotate.ca_dir(self.f)))
        self.assertEqual(self.waits(), {})                              # no rotation: nothing waits

    def test_a_phones_config_says_the_announced_key(self):
        """GET /api/devices/NAME's vpn_next: the Kiwi app follows a master's new WireGuard key as the agents do."""
        import types
        from kiwiserver import control as controlmod
        ask = lambda conf: controlmod.Control.device_vpn_next(types.SimpleNamespace(fleet_path=self.f.path), conf)  # noqa: E731
        conf = "[Interface]\nAddress = 10.9.0.7/32\n[Peer]\nPublicKey = %s\nEndpoint = gate.example:51820\n" % self.old
        self.assertEqual(ask(conf), [])                                 # nothing announced
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        self.assertEqual(ask(conf), [{"address": rotate.wireguard_under_way(self.f)["gate"]["address"], "old": self.old, "new": new}])
        self.assertEqual(ask(conf.replace(self.old, new)), ask(conf))    # (after the switch: the same entry)
        self.assertEqual(ask(conf.replace(self.old, "someone-else")), [])

    def test_after_going_back_the_control_node_does_not_switch_again_by_itself(self):
        from kiwiserver import remote
        rotate.wireguard(self.f, "gate", say=lambda *a: None)

        def fake_run(tgt, script, data=None, runner=None, **kw):
            return (json.dumps({"server": {"privateKey": self.old_private, "publicKey": self.old}, "clients": {}}).encode()
                    if script.startswith("cat ") and data is None else b"given restored\n")
        with mock.patch.object(remote, "run", fake_run):
            rotate.wireguard(self.f, "gate", reach=lambda h: "root@x", switch=True, say=lambda *a: None)
            rotate.wireguard(self.f, "gate", reach=lambda h: "root@x", back=True, say=lambda *a: None)
        self.assertEqual(rotate.wireguard_under_way(self.f)["gate"]["switch"], "hand")

    def cli(self, *argv):
        from kiwiserver import cli
        with mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": self.reports, "KIWI_AGENTS_SEEN": self.seen,
                                          "KIWI_CONTROL_HOST": "ctl"}), \
                mock.patch.object(util, "say", lambda *a, **k: None):
            try:
                return cli.main(list(argv)) or 0
            except (SystemExit, KiwiError) as e:
                return getattr(e, "code", 1) or 1

    def test_the_switch_waits_for_the_announcement_and_finishing_for_the_new_key(self):
        from kiwiserver import remote
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        e = rotate.wireguard_under_way(self.f)["gate"]
        self.assertEqual(e["switch"], "window")                         # the control node switches it in the window
        new = e["new"]
        for n in ("gate", "gateb", "ctl"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine next", "kiwi-engine server " + self.old)
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next")
        self.report("off", "kiwi-engine agent 3", "kiwi-engine wg Z", "kiwi-engine next")       # no tunnel to gate
        self.report("desk1", "agent 20", "wg " + self.old, "next " + new, desktop=True)
        self.assertEqual(self.waits("wg", "switch"), {"deb2": "has not got the new WireGuard key of gate yet"})
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next " + new)
        self.assertEqual(self.waits("wg", "switch"), {})
        on_master = {"server": {"privateKey": self.old_private, "publicKey": self.old}, "clients": {}}

        def fake_run(tgt, script, data=None, runner=None, **kw):
            if data:
                on_master.update(json.loads(data))
            return json.dumps(on_master).encode() if script.startswith("cat ") and data is None else b"given restored\n"
        with mock.patch.object(remote, "run", fake_run):
            rotate.wireguard(self.f, "gate", reach=lambda h: "root@x", switch=True, say=lambda *a: None)
        w = self.waits("wg")
        self.assertIn("does not answer with the new WireGuard key yet", w["gate"])
        self.assertIn("standby master of gate", w["gateb"])
        self.assertEqual(w["deb2"], "its tunnel to gate still names the old WireGuard key")
        self.assertEqual(w["desk1"], "its tunnel to gate still names the old WireGuard key")
        self.assertNotIn("off", w)
        with self.assertRaisesRegex(KiwiError, "not finished: it waits for gate"):
            rotate.wireguard(self.f, "gate", finish=True, waits=list(w.items()))
        for n in ("gate", "gateb"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server " + new)
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + new, "kiwi-engine next " + new)
        self.report("desk1", "agent 20", "wg " + new, "next " + new, desktop=True)
        self.assertEqual(self.waits("wg"), {})
        self.assertEqual(self.cli("rotate", self.f.path, "wireguard", "gate", "--finish"), 0)
        self.assertEqual(rotate.wireguard_under_way(self.f), {})

    def test_switch_and_rollback_reach_only_the_master_and_its_standby(self):
        from kiwiserver import remote
        reached = []
        state = util.read_bytes(self.f.resolve_path("secrets/wg-easy/gate.json"))

        def run(tgt, script, data=None, **kw):
            return state if script.startswith("cat ") and data is None else b"given restored\n"

        def reach(h):
            reached.append(h.name)
            return "root@" + h.name
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        with mock.patch.object(remote, "run", run):
            for action in ("switch", "back"):
                reached.clear()
                rotate.wireguard(self.f, "gate", reach=reach, say=lambda *a: None, **{action: True})
                self.assertEqual(reached, ["gate", "gateb"])

    def test_wireguard_finish_waits_for_current_reports_even_from_the_standby(self):
        def waiting(**machines):
            return dict(rotate.wireguard_waits(self.f, "gate", machines, {}))
        self.assertEqual(waiting(), {})
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        old_agent = "kiwi-engine agent 1\nkiwi-engine server " + new
        blocked = waiting(gate=old_agent)
        self.assertIn("older than agent 2", blocked["gate"])
        self.assertIn("standby master has not reported", blocked["gateb"])
        good = "kiwi-engine agent 3\nkiwi-engine server " + new
        self.assertEqual(rotate.wireguard_waits(self.f, "gate", {"gate": good}, {}, skip=["gateb"]), [])

    def test_wireguard_switch_waits_for_unreported_and_outdated_clients(self):
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        reports = {"gate": None, "gateb": None, "off": None, "ctl": "kiwi-engine agent 1", "deb2": None}
        waiting = dict(rotate.wireguard_waits(self.f, "gate", reports, {"desk1": None}, skip=["deb2"], step="switch"))
        self.assertEqual(set(waiting), {"off", "ctl", "desk1"})
        self.assertIn("older than agent 2", waiting["ctl"])
        for name in ("off", "desk1"):
            self.assertIn("has not reported", waiting[name])

    def test_a_standby_that_cannot_follow_a_switch_or_rollback_is_named(self):
        from kiwiserver import remote
        state = util.read_bytes(self.f.resolve_path("secrets/wg-easy/gate.json"))

        def run(tgt, script, data=None, **kw):
            return state if script.startswith("cat ") and data is None else b"given restored\n"

        def reach(h):
            if h.name == "gateb":
                raise KiwiError("not reachable")
            return "root@" + h.name
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        with mock.patch.object(remote, "run", run):
            for action, warning in (("switch", "waits"), ("back", "still has the new WireGuard key")):
                said = []
                rotate.wireguard(self.f, "gate", reach=reach, say=said.append, **{action: True})
                self.assertIn("gateb (its standby master) %s: not reachable" % warning, "\n".join(said))

    def test_only_the_active_master_is_a_wireguard_rotation_target(self):
        targets = [how for _what, _when, how in rotate.plan(self.f) if how.startswith("rotate wireguard ")]
        self.assertEqual(targets, ["rotate wireguard gate"])

    NOT_KNOWN = (None, "", "{", "null", '{"desk1": 1}', "[1]", '["desk1", null]')

    def test_a_list_of_the_agents_that_is_lost_names_everybody_who_may_have_reported(self):
        """Never nobody: a desktop that is off now is on no other list; the machines are, once one was applied."""
        for text in self.NOT_KNOWN:
            os.remove(self.seen)
            if text is not None:
                write(self.seen, text)
            self.assertIsNone(rotate.seen_names(self.seen), text)
            self.assertEqual(rotate.agents_seen(self.f, self.seen), ["desk1", "never"], text)
            write(self.seen, "[]")
        self.assertEqual(rotate.agents_seen(self.f, self.tmp), ["desk1", "never"])          # (one that cannot be read)
        self.assertEqual(rotate.agents_seen(self.f, self.seen), [])
        state = os.path.join(self.tmp, ".kiwi-state.json")
        write(state, "{")                           # and the network's state lost too: every machine
        self.assertEqual(rotate.agents_seen(self.f, ""), sorted(["desk1", "never"] + list(self.f.hosts)))

    def test_a_finish_is_refused_while_it_is_not_known_who_reported(self):
        for n in ("ctl", "deb2", "gate", "gateb", "off"):
            self.report(n, "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))
        self.assertEqual(self.cli("rotate", self.f.path, "ca", "--finish", "--skip", "never"), 0)
        with mock.patch.object(util, "say", lambda *a, **k: None):
            rotate.ca(self.f, say=lambda *a: None)
        self.new_ca = rotate.new_ca_print(self.f)
        for n in ("ctl", "deb2", "gate", "gateb", "off"):
            self.report(n, "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))
        write(self.seen, "{")
        self.assertNotEqual(self.cli("rotate", self.f.path, "ca", "--finish"), 0)
        self.assertTrue(certs.under_way(rotate.ca_dir(self.f)))
        self.assertEqual(self.cli("rotate", self.f.path, "ca", "--finish", "--skip", "never", "--skip", "desk1"), 0)       # the way out

    def test_seen_agents_still_count_when_inventory_and_state_are_unreadable(self):
        from kiwiserver import fleetstate
        self.f.raw["clients"] = ["invalid"]
        self.report("gate", "kiwi-engine agent 3")
        with mock.patch.object(fleetstate, "read", side_effect=OSError("cannot read state")):
            machines, desktops = rotate.agent_reports(self.f, self.reports, seen=["deb2"])
            self.assertEqual(rotate.agent_reports(self.f, self.reports, seen=["deb2", "desk1"])[1], {"desk1": None})
        self.assertEqual(machines, {"gate": "kiwi-engine agent 3\n", "deb2": None})
        self.assertEqual(desktops, {})


class TestMaintenanceWindows(unittest.TestCase):
    def test_open_and_next_in_the_machines_time_zone(self):
        from kiwiserver import pieces
        import datetime
        sunday = datetime.datetime(2026, 12, 13, 3, 40, tzinfo=datetime.timezone.utc).timestamp()
        self.assertTrue(pieces.window_open("Sun@03:30+90", sunday))
        self.assertFalse(pieces.window_open("Sat@03:30+90", sunday))
        self.assertEqual(pieces.window_next("Sat@03:30+90", sunday),
                         datetime.datetime(2026, 12, 19, 3, 30, tzinfo=datetime.timezone.utc).timestamp())
        self.assertEqual(pieces.window_next("Sun@03:30+90", sunday), sunday)          # open: now
        self.assertTrue(pieces.window_open("Sun@03:30+90", sunday, "Europe/Vienna"))  # 04:40 there
        self.assertFalse(pieces.window_open("Sun@04:50+60", sunday, "Europe/Vienna"))
        self.assertIsNone(pieces.window_next("-", sunday))


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestTheControlNodeTakesTheSteps(_Rotations):
    """The control node finishes a rotation a day after nothing waits for it (audit line, notification), switches a
    master's new key in its maintenance window once everything has it, and refuses a finish that would cut one off."""

    def setUp(self):
        super().setUp()
        from kiwiserver import control as controlmod
        self.controlmod = controlmod
        for p in (mock.patch.object(controlmod.Control, "locked", lambda c: False),):
            p.start()
            self.addCleanup(p.stop)
        self.now = 1_800_000_000.0
        self.c = controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: self.now)
        self.reports = self.c.reports_dir
        self.phones = os.path.join(self.c.dir, self.c.PHONES)
        write(self.c._seen_path(), "[]")        # (its lists, kept since the network is there)
        write(self.phones, "{}")
        self.started = []
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(controlmod.Control, "start", lambda c, action, hosts=(), **kw: (
            self.started.append((action, kw.get("at"), kw.get("module", ""), kw.get("user"), kw.get("why"))) or "job")).start()

    def all_have_the_new_ca(self):
        for n in ("ctl", "deb2", "gate", "gateb", "off"):
            self.report(n, "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))
        self.report("desk1", "agent 20", self.ca_line(self.new_ca, desktop=True), desktop=True)

    def test_a_ca_rotation_finishes_by_itself_a_day_after_nothing_waits(self):
        self.report("ctl", "kiwi-engine agent 1")
        self.assertEqual(self.c.rotation_tick(), [])
        self.assertIn("ctl", [w["name"] for w in self.c.rotation()["ca"]["waits"]])
        with self.assertRaisesRegex(KiwiError, r"Finish waits for .*ctl \(its machine agent is older than agent 2"):
            self.c.argv("rotate-ca", [], "finish", "")
        self.all_have_the_new_ca()
        self.assertEqual(self.c.rotation_tick(), [])                    # nothing waits since now
        self.assertIn("desk1", self.c.agents_seen())                   # once reported: still waited for after a restart
        ca = self.c.rotation()["ca"]
        self.assertEqual((ca["waits"], ca["finishes"]), ([], self.now + 24 * 3600))
        self.assertTrue(ca["finishes_words"])
        self.now += 23 * 3600
        self.assertEqual(self.c.rotation_tick(), [])
        self.now += 3600
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][:4], ("rotate-ca", "finish", "", "control"))
        self.assertIn("every machine and desktop had the new CA for 24 hours", self.started[-1][4])
        self.assertIn("the rotation of the CA finishes by itself", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        self.assertEqual(self.c.rotation_tick(), [])                    # not again within half an hour
        argv = self.c.argv("rotate-ca", [], "finish", "", why="by itself")
        self.assertEqual(argv[-5:], ["ca", "--finish", "--why", "by itself", "--tell"])

    def test_held_restarts_hold_the_finish_back_until_they_ran(self):
        from kiwiserver import pieces
        self.all_have_the_new_ca()
        self.report("deb2", "kiwi-engine agent 3", self.ca_line(self.new_ca), "kiwi-engine held kn-accounts kn-signup")
        made = {"plain": b"p", "secret": b"s", "parts": {"kn-accounts": "accounts", "kn-signup": "accounts"}}
        pieces.keep(self.c.pieces_dir, "deb2", made, "k" * 32, "x", self.now)
        self.c.rotation_tick()
        ca = self.c.rotation()["ca"]
        self.assertEqual(ca["waits"], [{"name": "deb2", "why": "accounts restarts in its maintenance window, Sunday from 03:30"}])
        self.assertIsNone(ca["finishes"])
        with self.assertRaisesRegex(KiwiError, r"Finish waits for deb2 \(accounts restarts in its maintenance window"):
            self.c.argv("rotate-ca", [], "finish", "")
        self.now += 48 * 3600
        self.assertEqual(self.c.rotation_tick(), [])                    # never while it waits
        self.report("deb2", "kiwi-engine agent 3", self.ca_line(self.new_ca))        # restarted in its window
        self.c.rotation_tick()
        self.assertEqual(self.c.rotation()["ca"]["finishes"], self.now + 24 * 3600)

    def test_someone_falling_behind_starts_the_day_again_and_a_test_shortens_it(self):
        self.all_have_the_new_ca()
        self.c.rotation_tick()
        self.now += 20 * 3600
        self.report("deb2", "kiwi-engine agent 3", self.ca_line(self.old_ca))
        self.c.rotation_tick()
        self.all_have_the_new_ca()
        self.c.rotation_tick()
        self.assertEqual(self.c.rotation()["ca"]["finishes"], self.now + 24 * 3600)
        with mock.patch.dict(os.environ, {"KIWI_ROTATE_FINISH_AFTER": "120"}):
            self.now += 120
            self.assertEqual(self.c.rotation_tick(), ["job"])
            self.assertIn("for 2 minutes", self.started[-1][4])

    def test_a_masters_new_key_switches_in_its_window_and_finishes_by_itself(self):
        import datetime
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("gate", "gateb", "ctl", "off"):
            self.report(n, "kiwi-engine agent 3", self.ca_line(self.new_ca), "kiwi-engine wg", "kiwi-engine server " + self.old)
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next " + new)
        self.report("desk1", "agent 20", "wg " + self.old, "next " + new, desktop=True)
        # the master's window, as the fleet sets it (updates: days, time): Sunday 03:30 for 90 minutes in Europe/Berlin
        u = self.f.hosts["gate"].updates()
        window = __import__("kiwiserver.pieces", fromlist=["x"]).window_of(u)
        self.assertNotEqual(window, "-")
        nxt = __import__("kiwiserver.pieces", fromlist=["x"]).window_next(window, self.now, "Europe/Berlin")
        row = next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
        self.assertEqual(row["switches"], nxt)
        self.assertEqual(row["switch_waits"], [])
        if nxt > self.now:
            self.assertEqual(self.c.rotation_tick(), [])               # not before its window
        self.now = nxt + 60
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][:4], ("rotate-wireguard", "switch", "gate", "control"))
        self.assertIn("maintenance window", self.started[-1][4])
        # a machine without the announcement holds the switch back
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next")
        self.now += 3600
        self.assertEqual(self.c.rotation_tick(), [])
        row = next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
        self.assertEqual([w["name"] for w in row["switch_waits"]], ["deb2"])
        self.assertIsNone(row["switches"])
        # switched (as the job would): finished by itself a day after every agent answers through the new key
        st = rotate.load(self.f)
        st["wireguard"]["gate"]["switched"] = "2026-12-13T03:31:00"
        rotate._save(self.f, st)
        for n in ("gate", "gateb"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server " + new)
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + new, "kiwi-engine next " + new)
        self.report("desk1", "agent 20", "wg " + new, desktop=True)
        with self.assertRaisesRegex(KiwiError, "Finish waits for"):
            self.report("desk1", "agent 20", "wg " + self.old, desktop=True)
            self.c.argv("rotate-wireguard", [], "finish", "gate")
        self.report("desk1", "agent 20", "wg " + new, desktop=True)
        self.c.rotation_tick()
        self.now += 24 * 3600
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][:4], ("rotate-wireguard", "finish", "gate", "control"))

    def test_a_machines_own_key_goes_on_when_its_agent_says_the_next_one_works(self):
        st = rotate.load(self.f)
        st["machine_key"] = {"pending": {"deb2": {"begun": "2026-12-22", "done": [], "at": {
            "gate": {"old": "O=", "new": "N=", "here": False, "given": "2026-12-22"}}}}}
        rotate._save(self.f, st)
        with mock.patch.object(self.c, "fleet_info", lambda: {"hosts": [{"name": "deb2"}, {"name": "ctl"}]}):
            self.assertEqual(self.c.rotation()["machine_pending"], ["deb2"])
        self.report("deb2", "kiwi-engine agent 7", "kiwi-engine own O=")
        self.assertNotIn("job", self.c._machine_keys_tick(st, self.now))        # its restart waits for the window
        self.report("deb2", "kiwi-engine agent 7", "kiwi-engine own N=")
        self.assertEqual(self.c._machine_keys_tick(st, self.now), ["job"])
        self.assertEqual((self.started[-1][0], self.started[-1][3]), ("rotate-machine-key", "control"))
        self.assertEqual(self.c._machine_keys_tick(st, self.now + 60), [])      # one that failed: every half hour
        self.assertEqual(self.c._machine_keys_tick(st, self.now + 1800), ["job"])
        self.assertEqual(self.c.argv("rotate-machine-key", ["deb2"])[-4:], ["rotate", self.c.fleet_path, "machine-key", "deb2"])
        self.assertEqual(self.c.argv("rotate-machine-key", [])[-1], "machine-key")
        self.assertEqual(self.c.argv("rotate-machine-key", ["deb2"], "skip")[-3:], ["machine-key", "--waive", "deb2"])
        for hosts, at in (([], "skip"), (["deb2"], "now")):
            with self.assertRaises(KiwiError):
                self.c.argv("rotate-machine-key", hosts, at)

    def test_without_a_window_the_switch_comes_once_everything_has_the_key(self):
        y = yaml_load(self.f.path)
        y["hosts"]["gate"]["updates"] = {"enabled": False}
        write(self.f.path, __import__("yaml").safe_dump(y))
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("gate", "gateb", "ctl", "off"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server " + self.old)
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next")
        self.assertEqual(self.c.rotation_tick(), [])                    # deb2 has not got it yet
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next " + new)
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertNotIn("maintenance window", self.started[-1][4])

    def test_a_kiwi_phone_holds_the_switch_back_until_it_was_told(self):
        """A device Kiwi carries (it fetched its config through the API) and that has a tunnel to the master: the switch
        in the window waits until Kiwi fetched vpn_next with the new key; then it is no device to update. A phone not
        seen for 30 days holds nothing back (kiwi-app #100)."""
        y = yaml_load(self.f.path)
        y["hosts"]["gate"]["updates"] = {"enabled": False}
        write(self.f.path, __import__("yaml").safe_dump(y))
        conf = "[Interface]\nAddress = 10.8.0.7/32\n[Peer]\nPublicKey = %s\nEndpoint = gate.example:51820\n" % self.old
        write(self.f.resolve_path("secrets/devices/annas-pixel.conf"), conf)
        write(self.f.resolve_path("secrets/devices/old-tablet.conf"), conf)
        self.c.note_phone("annas-pixel", [])                            # Kiwi fetched its config before the announcement
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("gate", "gateb", "ctl", "off", "deb2"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server " + self.old)
        self.assertEqual(self.c.rotation_tick(), [])                    # annas-pixel has not been told
        row = next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
        self.assertEqual([w["name"] for w in row["switch_waits"]], ["annas-pixel"])
        self.assertEqual(row["devices"], ["annas-pixel", "old-tablet"])
        info = self.c.device_info("annas-pixel")                        # Kiwi asks again (GET /api/devices/NAME)
        self.assertEqual([x["new"] for x in info["vpn_next"]], [new])
        self.c.note_phone("annas-pixel", info["vpn_next"])
        row = next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
        self.assertEqual((row["switch_waits"], row["devices"]), ([], ["old-tablet"]))   # (a plain WireGuard app: to update)
        self.assertEqual(self.c.rotation_tick(), ["job"])
        # a phone Kiwi left long ago holds nothing back
        self.c.note_phone("old-tablet", [])
        self.now += 31 * 86400
        self.assertEqual(self.c.kiwi_phones(), {})
        self.assertEqual(self.c.phone_waits(self.old, new), [])

    def two_phones(self):
        """A master without a maintenance window whose new key every machine has; annas-pixel (Kiwi) and old-tablet (a plain WireGuard
        app, or not) have a tunnel to it, desk1's agent and mesh-tv have none."""
        y = yaml_load(self.f.path)
        y["hosts"]["gate"]["updates"] = {"enabled": False}
        write(self.f.path, __import__("yaml").safe_dump(y))
        conf = "[Interface]\nAddress = 10.8.0.7/32\n[Peer]\nPublicKey = %s\nEndpoint = gate.example:51820\n"
        for n, key in (("annas-pixel", self.old), ("old-tablet", self.old), ("desk1", self.old), ("mesh-tv", "Q" * 43 + "=")):
            write(self.f.resolve_path("secrets/devices/%s.conf" % n), conf % key)
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        for n in ("gate", "gateb", "ctl", "off", "deb2"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server " + self.old)
        return rotate.wireguard_under_way(self.f)["gate"]["new"]

    def switch_waits(self):
        return {w["name"]: w["why"] for w in self.c.rotation_steps()["wireguard"]["gate"]["switch_waits"]}

    def restart(self):
        self.c = self.controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: self.now)

    UNSURE = "it is not known whether Kiwi on it has the new WireGuard key"

    def test_a_lost_list_of_the_phones_is_never_nobody(self):
        """Missing, damaged or unreadable, and after a restart too: every device with a tunnel to that master may have Kiwi. The control
        node does not switch by itself then."""
        new = self.two_phones()
        for text in (None, "", "{", "null", "[]", "\x00" * 40, IsADirectoryError):
            os.remove(self.phones)
            if text is IsADirectoryError:
                os.makedirs(self.phones)
            elif text is not None:
                write(self.phones, text)
            self.assertEqual(self.switch_waits(), {"annas-pixel": self.UNSURE, "old-tablet": self.UNSURE}, text)
            if text is IsADirectoryError:
                os.rmdir(self.phones)
            self.restart()
            self.assertEqual(self.c.rotation_tick(), [], text)
            self.assertEqual(sorted(self.c.kiwi_phones()), ["annas-pixel", "mesh-tv", "old-tablet"])
            self.assertEqual(json.loads(util.read_text(self.phones))["old-tablet"], {"unsure": self.now})       # kept: the 30 days run
        # Kiwi asks: known again; the other one holds the switch back until it has not been heard of for 30 days
        self.c.note_phone("annas-pixel", [{"new": new}])
        self.assertEqual(self.switch_waits(), {"old-tablet": self.UNSURE})
        self.now += 29 * 86400
        self.assertEqual(self.c.rotation_tick(), [])
        self.now += 2 * 86400
        self.assertEqual((self.switch_waits(), self.c.rotation_tick()), ({}, ["job"]))

    def test_one_phone_that_asks_does_not_make_a_damaged_list_whole(self):
        new = self.two_phones()
        self.c.note_phone("annas-pixel", [])
        self.c.note_phone("old-tablet", [])
        for text in ("{", None):
            os.remove(self.phones)
            if text:
                write(self.phones, text)
            self.c.note_phone("annas-pixel", [{"new": new}])
            self.assertEqual(self.switch_waits(), {"old-tablet": self.UNSURE}, text)
            self.assertEqual(json.loads(util.read_text(self.phones))["annas-pixel"], {"seen": self.now, "told": [new]})
        write(self.phones, "{")                     # the store closed in that moment: nothing is written that knows no device
        with mock.patch.object(self.controlmod.Control, "locked", lambda c: True):
            self.c.note_phone("annas-pixel", [])
        self.assertEqual(util.read_text(self.phones), "{")

    def test_an_entry_of_a_phone_that_cannot_be_read_is_not_left_out(self):
        self.two_phones()
        for bad in ("null", "5", "{}", '{"seen": "yesterday", "told": []}', '{"seen": 1, "told": "abc"}', '{"seen": 1, "told": [1]}',
                    '{"seen": NaN}', '{"seen": true}', '{"told": []}'):
            write(self.phones, '{"old-tablet": %s}' % bad)
            self.assertEqual(self.switch_waits(), {"old-tablet": self.UNSURE}, bad)
            self.assertEqual(self.c.rotation_tick(), [], bad)
            self.assertEqual(json.loads(util.read_text(self.phones)), {"old-tablet": {"unsure": self.now}}, bad)

    def test_a_phone_that_only_asks_for_the_nodes_counts(self):
        """Kiwi in the background, its app not opened for 30 days: it is there, and was not told."""
        self.two_phones()
        self.c.note_phone("old-tablet", [])
        self.now += 31 * 86400
        self.c._phone_put("old-tablet", near=self.now, key="K", by="gate")
        self.assertEqual(self.switch_waits(), {"old-tablet": "Kiwi on it has not fetched the new WireGuard key yet: it does when Kiwi is opened"})

    def test_who_reported_is_noted_while_nothing_is_rotated(self):
        """desk1 was here once and is off when a rotation begins, after a restart of the control node."""
        with mock.patch.object(util, "say", lambda *a, **k: None):
            certs.undo_rotation(rotate.ca_dir(self.f))
        self.report("desk1", "agent 20", desktop=True)
        self.assertEqual(self.c.rotation_tick(), [])
        self.assertEqual(self.c.agents_seen(), ["desk1"])
        os.remove(os.path.join(self.reports, "clients", "desk1.txt"))
        self.two_phones()
        self.assertEqual(self.switch_waits(), {"desk1": "has not reported to the control node since it started"})
        # the list damaged: both desktops may have reported, and it is written so
        write(self.c._seen_path(), "[")
        self.assertEqual(sorted(self.switch_waits()), ["desk1", "never"])
        self.assertEqual(self.c.rotation_tick(), [])
        self.assertEqual(json.loads(util.read_text(self.c._seen_path())), ["ctl", "deb2", "desk1", "gate", "gateb", "never", "off"])


def yaml_load(path):
    import yaml
    with open(path) as fh:
        return yaml.safe_load(fh)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestTheControlNodeTells(Base):
    def test_a_step_it_took_by_itself_goes_to_the_notification_channels(self):
        from kiwiserver import cli, notify
        f = self.fleet({"defaults": dict(self.base_defaults(), notify={"ntfy": {"url": "https://ntfy.example.org/kiwi"}}), "hosts": {"papaya": {"role": "bare"}}})
        with mock.patch.object(util, "say", lambda *a, **k: None):
            certs.ensure_ca(rotate.ca_dir(f))
            rotate.ca(f, say=lambda *a: None)
        sent = []
        with mock.patch.object(notify, "send", lambda cfg, title, text, level, network: sent.append((title, text, level)) or []), \
                mock.patch.object(util, "say", lambda *a, **k: None):
            cli.main(["rotate", f.path, "ca", "--finish", "--why", "finished by the control node", "--tell"])
        self.assertFalse(certs.under_way(rotate.ca_dir(f)))
        self.assertEqual(sent[0][0], "Kiwi kiwi: the rotation of the CA is finished")
        self.assertIn("finished by the control node", sent[0][1])
        self.assertEqual(sent[0][2], "info")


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
