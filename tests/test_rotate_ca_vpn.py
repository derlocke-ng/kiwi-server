"""Rotating the network's CA and a master's WireGuard key (docs/design/rotate-ca-vpn.md): the CA with an overlap
(a new CA cross-signed by the old one, every machine's certificate issued again, both trusted until finish, a way
back); the CA's kind of key as a setting; a master's WireGuard key announced, switched and finished, with the
machine agent and the desktop's agent taking the other key by themselves when the master stays silent."""
import base64
import contextlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import fakemaster  # noqa: E402
from kiwiserver import certs, clientagent, config, linkinfo, machineagent, rotate, util, wgconf, wgplain  # noqa: E402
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
        from kiwiserver import wgconf
        self.old = wgconf.public_key(self.old_private)
        self.f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": dict(self.master()["vpn-server"], server_ip="10.9.0.1")})}},
            "clients": {"desk": {}}})
        rolesmod = __import__("kiwiserver.roles", fromlist=["x"])
        for h in self.f.hosts.values():
            rolesmod.resolve_settings(self.roles[h.role], h, self.ms)
        self.state = {"server": {"privateKey": self.old_private, "publicKey": self.old, "address": "10.9.0.1"},
                      "clients": {"a1": {"name": "phone", "address": "10.9.0.5", "publicKey": "P" * 43 + "="}}}
        write(self.f.resolve_path("secrets/wg-easy/gate.json"), json.dumps(self.state))
        peer = "[Peer]\nPublicKey = %s\nPresharedKey = x\nAllowedIPs = 10.9.0.0/16\nEndpoint = vpn.example.org:51820\n" % self.old
        for rel in ("secrets/papaya.kiwi.conf", "secrets/devices/phone.conf", "secrets/devices/desk.conf"):
            write(self.f.resolve_path(rel), "[Interface]\nPrivateKey = k\nAddress = 10.9.0.5/32\n\n" + peer)
        write(self.f.resolve_path("secrets/devices/other.conf"), "[Interface]\nPrivateKey = k\n\n[Peer]\nPublicKey = %s\n" % ("Q" * 43 + "="))
        self.gate = fakemaster.there(self, self.f, "gate")["gate"]

    def rotate(self, **kw):
        kw.setdefault("say", lambda *a: None)
        return rotate.wireguard(self.f, "gate", reach=fakemaster.at, **kw)

    def entry(self):
        return rotate.wireguard_under_way(self.f)["gate"]

    def test_announce_switch_back_and_finish(self):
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
        devices = self.rotate(switch=True, say=said.append)
        self.assertEqual(devices, ["phone"])
        self.assertEqual(self.gate.keys(), (e["new"], e["new"]))
        self.assertIn("PublicKey = " + "P" * 43 + "=", self.gate.text())
        self.assertEqual(json.loads(util.read_text(self.f.resolve_path("secrets/wg-easy/gate.json")))["server"]["publicKey"], e["new"])
        for rel in ("secrets/papaya.kiwi.conf", "secrets/devices/phone.conf", "secrets/devices/desk.conf"):
            self.assertIn("PublicKey = %s\n" % e["new"], util.read_text(self.f.resolve_path(rel)), rel)
        self.assertIn("PublicKey = %s" % ("Q" * 43 + "="), util.read_text(self.f.resolve_path("secrets/devices/other.conf")))
        self.assertIn("devices with a plain WireGuard app need their new WireGuard config (Devices, its QR code): phone", "\n".join(said))
        self.assertTrue(rotate.next_lines(self.f))                     # still announced: a machine that missed it can follow
        # back: the old key on the master and in the configs again
        self.rotate(back=True, say=said.append)
        self.assertEqual(self.gate.keys(), (self.old, self.old))
        self.assertIn("PublicKey = %s\n" % self.old, util.read_text(self.f.resolve_path("secrets/devices/phone.conf")))
        with self.assertRaisesRegex(KiwiError, "switch first"):
            rotate.wireguard(self.f, "gate", finish=True)
        self.rotate(switch=True)
        self.rotate(finish=True, say=said.append)
        self.assertEqual(rotate.next_lines(self.f), "")
        self.assertFalse(os.path.exists(self.f.resolve_path("secrets/wg-easy/gate.next.key")))
        self.assertFalse(os.path.exists(self.f.resolve_path("secrets/wg-easy/gate.old.key")))
        self.assertIn("rotated 20", dict((w, s) for w, s, _h in rotate.plan(self.f))["The WireGuard key of the master gate"])

    def test_cancel_before_the_switch_and_refusals(self):
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        self.rotate(cancel=True)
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
        self.rotate(cancel=True, say=said.append)
        self.assertFalse(os.path.exists(path))

    def test_cancel_asks_which_key_is_on_the_master(self):
        self.rotate()
        new = self.entry()["new"]
        self.gate.away = True
        with self.assertRaisesRegex(KiwiError, "gate"):
            self.rotate(cancel=True)
        self.gate.away = False
        write(os.path.join(self.gate.dir, "key"), new + "\n")       # changed by hand, only on the running interface
        with self.assertRaisesRegex(KiwiError, "old"):
            self.rotate(cancel=True)
        self.assertEqual(self.gate.keys(), (new, self.old))
        self.assertTrue(self.entry()["put"]["found"])               # (the control node does not end this one as a switch)
        self.rotate(back=True)
        self.assertEqual(self.gate.keys(), (self.old, self.old))
        self.rotate(cancel=True)

    def test_a_switch_that_stops_before_the_push_remembers_the_new_key_on_disk(self):
        self.rotate()
        private = util.read_text(self.f.resolve_path("secrets/wg-easy/gate.next.key")).strip()
        write(self.gate.conf, self.gate.text().replace(self.old_private, private))
        with self.assertRaises(OSError):
            self.rotate(switch=True, keep=mock.Mock(side_effect=OSError("the disk is full")))
        self.assertEqual(self.gate.keys(), (self.old, self.entry()["new"]))
        self.assertTrue(self.entry().get("put"))
        with self.assertRaises(KiwiError):
            self.rotate(cancel=True)
        self.rotate(back=True)
        self.assertEqual(self.gate.keys(), (self.old, self.old))

    def test_a_damaged_private_key_does_not_hide_the_rotations_copy(self):
        self.rotate()
        self.rotate(switch=True)
        path = self.f.resolve_path("secrets/wg-easy/gate.json")
        state = json.loads(util.read_text(path))
        state["server"]["privateKey"] = {"broken": True}
        write(path, json.dumps(state))
        self.rotate(back=True)
        self.assertEqual(self.gate.keys(), (self.old, self.old))
        self.assertEqual(json.loads(util.read_text(path))["clients"], state["clients"])

    def test_a_switched_key_is_neither_switched_twice_nor_cancelled(self):
        self.rotate()
        self.rotate(switch=True)
        there = self.gate.text()
        self.rotate(switch=True)
        self.assertEqual((self.gate.text(), self.gate.keys()), (there, (self.entry()["new"],) * 2))
        with self.assertRaisesRegex(KiwiError, "has its new WireGuard key already"):
            rotate.wireguard(self.f, "gate", cancel=True)
        self.assertTrue(rotate.wireguard_under_way(self.f)["gate"]["switched"])

    def data(self):
        """(the key the network's data name, the one a device's config names)"""
        return (json.loads(util.read_text(self.f.resolve_path("secrets/wg-easy/gate.json")))["server"]["publicKey"],
                re.search(r"(?m)^PublicKey = (\S+)$", util.read_text(self.f.resolve_path("secrets/devices/phone.conf"))).group(1))

    def test_a_master_that_loads_nothing_is_not_said_to_be_switched(self):
        """It has the file and runs with the old key: a restart would bring the new one. Nothing names the new key, the job fails, and
        only a change in either direction ends it (backlog 566)."""
        self.rotate()
        new = self.entry()["new"]
        self.gate.mark("stuck")
        with mock.patch.object(rotate, "TAKES", 0.1), self.assertRaisesRegex(KiwiError, "another WireGuard key.*may have either one"):
            self.rotate(switch=True)
        self.assertEqual((self.gate.keys(), self.data()), ((self.old, new), (self.old, self.old)))
        e = self.entry()
        self.assertEqual((e["switched"], e["put"]["to"]), (None, "new"))
        with self.assertRaisesRegex(KiwiError, "may have the new one"):
            self.rotate(cancel=True)
        with self.assertRaisesRegex(KiwiError, "did not end"):
            self.rotate(finish=True)
        self.gate.mark("stuck", False)
        self.rotate(back=True)
        self.assertEqual((self.gate.keys(), self.data()), ((self.old, self.old), (self.old, self.old)))
        self.assertGreater(wgplain.number_of(self.gate.text().encode())[0], e["put"]["number"])
        self.assertEqual((self.entry()["put"], self.entry()["switch"]), (None, "hand"))
        self.rotate(cancel=True)
        self.assertEqual(rotate.wireguard_under_way(self.f), {})

    def test_a_switch_whose_answer_is_lost_is_found_done_or_waits(self):
        self.rotate()
        new = self.entry()["new"]
        run, pushed = self.gate.run, []

        def cut(tgt, script, data=None, **kw):              # the key ends the connection, and the way there for a while
            if data and not pushed:
                pushed.append(1)
                self.gate.lost = 1
                try:
                    return run(tgt, script, data)
                finally:
                    self.gate.away = True
            return run(tgt, script, data)
        with mock.patch.object(self.gate, "run", cut), mock.patch.object(rotate, "AWAY", 0.2), self.assertRaisesRegex(KiwiError, "did not answer"):
            self.rotate(switch=True)
        self.assertEqual((self.gate.keys(), self.data()), ((new, new), (self.old, self.old)))
        with self.assertRaisesRegex(KiwiError, "may have the new one"):
            self.rotate(cancel=True)
        self.gate.away = False
        # a push of the peers with the old key changes nothing there now
        with self.assertRaisesRegex(KiwiError, "newer WireGuard key"):
            wgplain.push(self.f.hosts["gate"], "root@gate")
        number = self.entry()["put"]["number"]
        self.rotate(switch=True)                            # it has the key: only what follows is left
        self.assertEqual(wgplain.number_of(self.gate.text().encode())[0], number)
        self.assertEqual((self.gate.keys(), self.data()), ((new, new), (new, new)))
        self.assertTrue(self.entry()["switched"] and not self.entry()["put"])

    def cut(self, name, on=None, after=False):
        """A switch that the control node's restart ends at (`after`: right after) this step."""
        on = on or sys.modules["kiwiserver.rotate"]
        real = getattr(on, name)

        def stop(*a, **kw):
            if after:
                real(*a, **kw)
            raise SystemExit("cut off")
        with mock.patch.object(on, name, stop), self.assertRaises(SystemExit):
            self.rotate(switch=True)

    def test_a_switch_cut_off_on_the_new_key_is_ended_while_a_client_is_away(self):
        """The master runs with the new key and only the network's data do not know it: nobody more is cut off by ending it (backlog
        704). Whoever is away gets nothing sent: the wg0.conf there stays as it is until the data name the key."""
        behind, pushed, push = [("desk", "off")], [], wgplain.push
        for name, on, after in (("push", wgplain, True), ("_confirmed", rotate, False), ("_standbys", rotate, False),
                                ("set_server_key", wgplain.Peers, True), ("_rekey_configs", rotate, False), ("_rekey_configs", rotate, True)):
            with self.subTest(cut_at=name, after=after):
                self.rotate()
                new = self.entry()["new"]
                self.cut(name, on, after)
                number = self.entry()["put"]["number"]
                self.assertEqual((self.gate.keys(), self.entry()["switched"]), ((new, new), None))
                pushed.clear()
                with mock.patch.object(wgplain, "push", lambda *a, **kw: pushed.append(self.data()) or push(*a, **kw)):
                    self.rotate(switch=True, behind=lambda: behind)
                self.assertEqual(pushed, [(new, new)])          # (the peers, as after every switch)
                self.assertEqual((self.gate.keys(), wgplain.number_of(self.gate.text().encode())[0]), ((new, new), number))
                self.assertTrue(self.entry()["switched"] and not self.entry()["put"])
                self.rotate(back=True)
                self.rotate(cancel=True)

    def test_a_second_try_cut_off_before_its_push_is_ended_too(self):
        """The record counts one further than the master. The data take the record's number: a push on its way then is no newer key."""
        self.rotate()
        new = self.entry()["new"]
        self.cut("_confirmed")
        st = rotate.load(self.f)
        st["wireguard"]["gate"]["put"]["number"] += 1
        number = st["wireguard"]["gate"]["put"]["number"]
        rotate._save(self.f, st)
        self.rotate(switch=True, behind=lambda: [("desk", "off")])
        self.assertEqual((self.gate.keys(), self.data(), self.entry()["put"]), ((new, new), (new, new), None))
        self.assertEqual(wgplain.number_of(self.gate.text().encode())[0], number)

    def test_a_switch_cut_off_before_the_new_key_runs_asks_as_before(self):
        """Nothing is sent, and the record stays: the master has the old key, or the file alone, or says nothing."""
        behind = [("desk", "off")]
        for name, on, mark in (("push", wgplain, ""), ("_confirmed", rotate, "stuck"), ("_confirmed", rotate, "away")):
            with self.subTest(cut_at=name, mark=mark):
                self.rotate()
                new = self.entry()["new"]
                if mark == "stuck":
                    self.gate.mark("stuck")
                self.cut(name, on)
                self.gate.away = mark == "away"
                before = (self.gate.keys(), self.gate.text(), self.data(), self.entry())
                self.assertEqual(before[0], {"": (self.old, self.old), "stuck": (self.old, new), "away": (new, new)}[mark])
                with self.assertRaisesRegex(KiwiError, "Not fetched yet: .*desk"):
                    self.rotate(switch=True, behind=lambda: behind)
                self.assertEqual((self.gate.keys(), self.gate.text(), self.data(), self.entry()), before)
                self.gate.away = False
                self.gate.mark("stuck", False)
                self.rotate(back=True)
                self.rotate(cancel=True)

    def test_a_master_that_lost_the_new_key_meanwhile_gets_it_only_after_the_question(self):
        """It said the new key, then somebody put the old one back by hand: before anything is sent the clients are asked about."""
        self.rotate()
        old = self.gate.text()
        self.cut("_confirmed")
        entry, asked, ask = self.entry(), [], wgplain.ask

        def by_hand(*a):
            got = ask(*a)
            if not asked:
                write(self.gate.conf, old)
                write(os.path.join(self.gate.dir, "key"), self.old + "\n")
            asked.append(got)
            return got
        with mock.patch.object(wgplain, "ask", by_hand), self.assertRaisesRegex(KiwiError, "Not fetched yet: .*desk"):
            self.rotate(switch=True, behind=lambda: [("desk", "off")])
        self.assertEqual([x[:2] for x in asked], [(entry["new"],) * 2, (self.old,) * 2])
        self.assertEqual((self.gate.keys(), self.data(), self.entry()["put"]), ((self.old, self.old), (self.old, self.old), entry["put"]))

    def test_the_change_counts_from_the_moment_the_key_goes_out(self):
        """What comes before it (the store to the other control node) can take a minute; a report of that minute names the old key."""
        from kiwiserver import wgplain
        self.rotate()
        clock, seen, saved, push = ["2026-12-30T00:30:00+0100"], [], [], wgplain.push

        def later():
            saved.append(rotate.load(self.f)["wireguard"]["gate"]["put"]["at"])
            clock[0] = "2026-12-30T00:31:00+0100"

        def sent(*a, **kw):
            put = rotate.load(self.f)["wireguard"]["gate"]["put"]
            if put:
                seen.append((put["at"], saved[-1]))
            return push(*a, **kw)
        with mock.patch.object(rotate, "_stamp", lambda: clock[0]), mock.patch.object(wgplain, "push", sent):
            self.rotate(switch=True, keep=later)
        self.assertEqual(seen, [(clock[0], clock[0])])
        self.assertEqual(saved, ["2026-12-30T00:30:00+0100", "2026-12-30T00:31:00+0100"])

    def test_the_local_time_stays_current_even_when_every_save_to_the_spare_is_slow(self):
        from kiwiserver import wgplain
        self.rotate()
        clock, seen, push = [30], [], wgplain.push

        def later():
            clock[0] += 1

        def sent(*a, **kw):
            put = rotate.load(self.f)["wireguard"]["gate"]["put"]
            if put:
                seen.append((put["at"], rotate._stamp()))
            return push(*a, **kw)
        with mock.patch.object(rotate, "_stamp", lambda: "2026-12-30T00:%02d:00+0100" % clock[0]), mock.patch.object(wgplain, "push", sent):
            self.rotate(switch=True, keep=later)
        self.assertEqual(len(seen), 1)
        self.assertEqual(*seen[0])

    def test_no_key_goes_out_if_its_updated_time_cannot_be_saved(self):
        self.rotate()
        clock = ["2026-12-30T00:30:00+0100"]

        def keep():
            if clock[0].endswith("31:00+0100"):
                raise OSError("the disk is full")
            clock[0] = "2026-12-30T00:31:00+0100"
        with mock.patch.object(rotate, "_stamp", lambda: clock[0]), self.assertRaises(OSError):
            self.rotate(switch=True, keep=keep)
        self.assertEqual(self.gate.keys(), (self.old, self.old))
        self.assertFalse(self.entry().get("put"))

    def test_the_record_is_kept_before_the_master_is_touched(self):
        self.rotate()
        kept = []

        def keep():
            kept.append((rotate.wireguard_under_way(self.f)["gate"]["put"]["to"], self.gate.keys()[0], self.data()[0]))
        with mock.patch.object(rotate, "_stamp", return_value=rotate._stamp()):
            self.rotate(switch=True, keep=keep)
        self.assertEqual(kept, [("new", self.old, self.old)])
        with self.assertRaises(OSError):
            self.rotate(back=True, keep=mock.Mock(side_effect=OSError("the disk is full")))
        e = self.entry()
        self.assertEqual((self.gate.keys()[0], bool(e["switched"]), e["put"]), (e["new"], True, None))

    def test_a_master_that_is_not_clear_is_left_alone(self):
        self.rotate()
        for mark, why in (("broken", ""), ("off", "does not run")):
            self.gate.mark(mark)
            with self.assertRaisesRegex(KiwiError, "gate keeps its WireGuard key: .*" + why):
                self.rotate(switch=True)
            self.gate.mark(mark, False)
        other = wgconf.public_key(rotate.new_private_key())
        write(os.path.join(self.gate.dir, "key"), other + "\n")
        with self.assertRaisesRegex(KiwiError, "do not know"):
            self.rotate(switch=True)
        self.assertNotIn("put", self.entry())
        self.rotate(cancel=True)

    def test_a_change_that_did_not_end_goes_on_whatever_the_vpn_server_says(self):
        self.rotate()
        self.gate.mark("off")                               # stopped after the question, before the file came
        with mock.patch.object(wgplain, "ask", side_effect=[(self.old, self.old, 0), KiwiError("no answer")]), \
                mock.patch.object(rotate, "AWAY", 0), self.assertRaises(KiwiError):
            self.rotate(switch=True)
        with mock.patch.object(rotate, "TAKES", 0), self.assertRaisesRegex(KiwiError, "does not run"):
            self.rotate(back=True)
        self.gate.mark("off", False)                        # started: from the file it has
        subprocess.run([self.gate.runtime, "kill"], check=True)
        self.rotate(back=True)
        self.assertEqual((self.gate.keys(), self.data()), ((self.old, self.old), (self.old, self.old)))

    def test_a_key_that_was_never_announced_goes_nowhere(self):
        self.rotate()
        write(self.f.resolve_path("secrets/wg-easy/gate.next.key"), rotate.new_private_key() + "\n")
        with self.assertRaisesRegex(KiwiError, "new WireGuard key is not in the network's data"):
            self.rotate(switch=True)
        self.assertEqual(self.gate.keys(), (self.old, self.old))

    def test_a_device_added_while_it_switches_is_on_the_master_after_it(self):
        self.rotate()
        confirmed = rotate._confirmed

        def meanwhile(*a, **kw):
            wgplain.Peers(self.f, self.f.hosts["gate"]).create("a-laptop")
            return confirmed(*a, **kw)
        with mock.patch.object(rotate, "_confirmed", meanwhile):
            self.rotate(switch=True)
        self.assertIn("a-laptop", self.gate.text())
        self.assertEqual(self.gate.keys(), (self.entry()["new"],) * 2)

    def test_a_device_whose_push_was_cut_off_is_there_after_the_finish(self):
        """Added while the master was asked, and the last push of the switch did not arrive: Switch again and Finish left it out."""
        self.rotate()
        push, n = wgplain.push, []

        def cut(h, *a, **kw):
            n.append(1)
            if len(n) == 2:
                raise KiwiError("the connection was lost")
            return push(h, *a, **kw)
        confirmed = rotate._confirmed

        def meanwhile(*a, **kw):
            wgplain.Peers(self.f, self.f.hosts["gate"]).create("a-laptop")
            return confirmed(*a, **kw)
        with mock.patch.object(rotate, "_confirmed", meanwhile), mock.patch.object(wgplain, "push", cut):
            self.rotate(switch=True)
        self.assertNotIn("a-laptop", self.gate.text())
        self.rotate(finish=True)
        self.assertIn("a-laptop", self.gate.text())

    def test_who_comes_up_after_the_question_is_asked_about_too(self):
        self.rotate()
        later = []
        with self.assertRaisesRegex(KiwiError, "Not fetched yet: pixel"):
            self.rotate(switch=True, keep=lambda: later.append(("pixel", "Kiwi on it has not fetched it")), behind=lambda: list(later))
        self.assertEqual(self.gate.keys(), (self.old, self.old))
        self.assertFalse(self.entry().get("put"))
        self.rotate(cancel=True)

    def test_a_way_back_cut_off_before_the_standby_master_goes_on(self):
        self.rotate()
        self.rotate(switch=True)
        with mock.patch.object(rotate, "_standbys", return_value=["gate-b"]), \
                mock.patch.object(rotate, "_standbys_take", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.rotate(back=True)
        self.assertEqual((self.entry()["switched"], self.entry()["put"], self.entry()["standbys"]), (None, None, ["gate-b"]))
        with mock.patch.object(rotate, "_standbys_take", return_value=["gate-b"]), self.assertRaisesRegex(KiwiError, "gate-b may still have the new one"):
            self.rotate(back=True)
        self.rotate(back=True)                              # (gone from the network since: nobody is left)
        self.assertEqual(self.entry()["standbys"], [])
        with self.assertRaisesRegex(KiwiError, "nothing to go back from"):
            self.rotate(back=True)

    def test_a_finish_asks_the_master_itself(self):
        self.rotate()
        self.rotate(switch=True)
        write(os.path.join(self.gate.dir, "key"), self.old + "\n")             # (its report said the new one: started from another file since)
        with self.assertRaisesRegex(KiwiError, "not finished: gate does not run with its new WireGuard key"):
            self.rotate(finish=True)
        self.gate.away = True
        with self.assertRaisesRegex(KiwiError, "not finished: gate does not say"):
            self.rotate(finish=True)
        self.assertTrue(self.entry())
        self.rotate(finish=True, skip=["gate"])             # gone for good: a person's word
        self.assertEqual(rotate.wireguard_under_way(self.f), {})

    def test_a_switch_goes_on_only_for_those_a_person_confirmed(self):
        self.rotate()
        behind = [("a-phone", "Kiwi on it has not fetched it"), ("desk", "off")]
        for kw in ({}, {"named": ["a-phone"]}):
            with self.assertRaisesRegex(KiwiError, "Not fetched yet: .*a-phone.*desk.*They are cut off from the VPN until they have") as got:
                self.rotate(switch=True, behind=lambda: behind, **kw)
            self.assertEqual((got.exception.name, got.exception.waits, got.exception.page),
                             ("switch-waits", behind, "Not fetched yet: a-phone, desk. They are cut off from the VPN until they have it."))
        self.assertEqual(self.gate.keys(), (self.old, self.old))
        # (said before the control node switches: whoever asks from such a computer has no VPN afterwards, and no way to fetch the key)
        self.assertEqual(rotate.new_key_words(self.f, "gate"), "phone has a plain WireGuard app and no VPN after the switch until the "
                         "config there has %s's new key: PublicKey = %s" % ("gate", self.entry()["new"]))
        self.rotate(switch=True, behind=lambda: behind, named=["a-phone", "desk"])
        self.assertTrue(self.entry()["switched"])
        self.assertEqual(rotate.new_key_words(self.f, "gate"), "")
        self.rotate(back=True)
        self.rotate(switch=True, behind=lambda: self.fail("asked"), anyway=True)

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

    def test_a_phone_that_kiwi_carries_is_no_device_with_a_plain_wireguard_app(self):
        path = self.f.resolve_path("secrets/kiwi-phones.json")
        self.assertEqual(rotate.carried_by_kiwi("", self.f), [])
        write(path, json.dumps({"phone": {"unsure": time.time()}}))         # (a lost list: it only may be one)
        self.assertEqual(rotate.carried_by_kiwi(path, self.f), [])
        write(path, json.dumps({"phone": {"seen": time.time(), "told": []}}))
        kiwi, said = rotate.carried_by_kiwi(path, self.f), []
        self.assertEqual(kiwi, ["phone"])
        self.assertEqual(self.rotate(say=said.append, kiwi=kiwi), [])
        self.assertEqual(self.rotate(switch=True, say=said.append, kiwi=kiwi), [])
        self.assertEqual([x for x in said if "plain WireGuard app" in x], [])
        self.assertEqual(self.rotate(switch=True), ["phone"])

    def test_the_words_before_a_switch_leave_out_whom_the_control_node_does_not_list(self):
        self.rotate()
        self.assertIn("phone has a plain WireGuard app", rotate.new_key_words(self.f, "gate", ["phone"]))
        self.assertEqual(rotate.new_key_words(self.f, "gate", []), "")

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

    def api(self, path, body):
        """A controller's POST: (status, its JSON)."""
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer tok"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def test_a_switch_names_who_is_cut_off_and_does_it_all_the_same(self):
        from kiwiserver import ui
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        d, started = self.c.fleet_dir, []
        write(os.path.join(d, "secrets", "wg-easy", "gate.json"), "{}")
        write(os.path.join(d, "secrets", "devices", "a-phone.conf"), "[Peer]\nPublicKey = %s\n" % ("O" * 43 + "="))
        util.write_text(os.path.join(d, "secrets", "rotation.json"), json.dumps({"wireguard": {"gate": {
            "address": "10.8.0.1", "old": "O" * 43 + "=", "new": "N" * 43 + "=", "begun": "2026-12-09T01:00:00", "switched": None}}}))
        why = "Kiwi on it has not fetched the new WireGuard key yet: it does when Kiwi is opened"
        said = "Not fetched yet: a-phone. They are cut off from the VPN until they have it."
        # Kiwi for Android 0.1.663 reads exactly this
        answer = {"error": said, "reason": "switch-waits", "waits": [{"name": "a-phone", "why": why}]}
        real = self.c.argv

        def start(action, hosts, user="", at="", module="", **kw):
            argv = real(action, hosts, at, module)
            started.append(argv[argv.index("wireguard") + 1:])
            return "job1"
        steps = {"wireguard": {"gate": {"switch_waits": answer["waits"]}}}
        with mock.patch.object(self.c, "start", start), mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None), \
                mock.patch.object(self.c, "rotation_steps", lambda *a, **kw: steps):
            row = dict(self.c.rotation()["wireguard"][0])
            body = {"action": "rotate-wireguard", "module": "gate", "hosts": []}
            code, out = self.api("/api/jobs", dict(body, at="switch"))[:2]
            self.assertEqual((code, out, started), (400, answer, []))
            self.assertEqual(self.api("/api/jobs", dict(body, at="switch-anyway"))[0], 200)
            self.assertEqual(self.api("/api/jobs", dict(body, at="switch-anyway:a-phone"))[0], 200)
            self.assertEqual(started, [["gate", "--switch", "--named=a-phone"]] * 2)
            code, out = self.api("/api/jobs", dict(body, at="switch-anyway:somebody-else"))[:2]
            self.assertEqual((code, out["reason"]), (400, "switch-waits"))
            form = {"action": "rotate-wireguard", "module": "gate", "csrf": self.c.csrf(self.cookie.split("=", 1)[1])}
            status, to = self.ask("/run", dict(form, at="switch"))
            self.assertTrue(status == 303 and to.startswith("/controllers/lost?"), to)
            self.assertIn(said, html.unescape(self.ask(to)[1]))
            page = html.unescape(self.ask("/controllers/lost")[1])
            self.assertIn("switch-anyway:a-phone", page)
            self.assertIn(said, page)
        for cut in (False, True):                       # the app's row, and the page's shared look
            got = json.dumps(ui.rotate_keys({}, {"wireguard": [dict(row, cut_off=cut)]}), ensure_ascii=False)
            self.assertIn(said, got)
            self.assertIn("rotate:wireguard:gate:switch-anyway:a-phone", got)
            self.assertEqual(("rotate:wireguard:gate:back" in got, "rotate:wireguard:gate:cancel" in got), (cut, not cut))
        # a way back that did not end: both ways are offered, not only the way back once more
        got = json.dumps(ui.rotate_keys({}, {"wireguard": [dict(row, cut_off=True, switched=1, switch_waits=[])]}), ensure_ascii=False)
        self.assertTrue("rotate:wireguard:gate:switch" in got and "rotate:wireguard:gate:back" in got and ":finish" not in got, got)
        job = ui.rotate_job("wireguard:gate:switch-anyway:a-phone")
        self.assertEqual((job["fields"]["at"], job["argv"]), ("switch-anyway:a-phone", ["wireguard", "gate", "--switch", "--named=a-phone"]))

    def test_the_page_offers_finish_again_after_the_certificate_work(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        certs.ensure_ca(rotate.ca_dir(self.f))
        rotate.ca(self.f, say=lambda *a: None)
        certs.finish_rotation(rotate.ca_dir(self.f))
        page = self.ask("/controllers")[1]
        self.assertIn("Finish was interrupted", page)
        self.assertRegex(page, r'<details class="lf" open><summary class="li"><span><b>\d+\. CA certificate</b>')
        self.assertIn('name="at" value="finish"', page)
        self.assertNotIn('name="at" value="undo"', page)

    def test_the_rows_and_their_steps(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        d = self.c.fleet_dir
        write(self.c._seen_path(), "{}")      # nobody reported yet, and we know that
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
        # A file for gate alone says nothing about who can switch. Put the master in the network too.
        with self.assertRaisesRegex(KiwiError, "switch"):
            self.c.argv("rotate-wireguard", [], "switch", "gate")
        y = yaml_load(self.f.path)
        y["hosts"]["gate"] = {"role": "master", "target": "debian", "master": self.master()}
        write(self.f.path, __import__("yaml").safe_dump(y))
        write(self.c._phones_path(), "{}")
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
        self.assertIn('echo "kiwi-engine agent 13"', machineagent.SCRIPT)
        stack, eng, d = (os.path.join(self.t, n) for n in ("stack", "eng", "agent"))
        write(os.path.join(d, "ca.pem"), self.both)
        write(os.path.join(eng, "current"), "p s\n")
        write(os.path.join(eng, "p-s", "kiwi", "wireguard-next"), "10.9.0.1 %s %s\n" % (self.old, self.new))
        write(os.path.join(stack, "kiwi", "mesh", "a.conf"), "[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = %s\n" % self.old)
        write(os.path.join(stack, "kn-vpn-client", "wg0.conf"), "[Peer]\nPublicKey = %s\n" % self.new)
        write(os.path.join(stack, "km-vpn-server", "wg0.conf"),
              "# PublicKey = %s\n[Interface]\nPrivateKey = secret\n[Peer]\nPublicKey = %s\n" % (self.server, self.old))
        env = os.path.join(self.t, "stack.env")
        rt = os.path.join(self.t, "runtime")
        write(rt, '#!/bin/sh\n[ ! -e %s/dead ] || exit 1\ncase $1 in\n ps) [ -e %s/off ] || echo km-vpn-server ;;\n'
                  ' *) [ ! -e %s/off ] && echo %s ;;\nesac\n' % (self.t, self.t, self.t, self.old))
        os.chmod(rt, 0o755)
        write(env, 'STACK_DIR=%s\nSTACK_PREFIX=km\nSTACK_VPN_CONTAINER=kn-vpn-client\nSTACK_RUNTIME=%s\n' % (stack, rt))
        funcs = _functions(machineagent.SCRIPT, ["ca_prints", "vpn_runs", "rot_says"]).replace("/etc/kiwi-server/stack.env", env)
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
        self.assertEqual((told["server"], told["runs"]), (self.server, self.old))       # (what it runs with, and what its file has)
        for mark, runs in (("off", "off"), ("dead", None)):                             # (known not to run; not known)
            write(os.path.join(self.t, mark), "")
            r2 = subprocess.run(["bash", "-c", "d=%s; eng=%s; stack=%s\n%s\nrot_says\n" % (d, eng, ks, funcs)], capture_output=True, text=True)
            self.assertEqual((rotate.told(r2.stdout)["server"], rotate.told(r2.stdout)["runs"]), (self.server, runs))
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
        from kiwiserver import wgconf
        self.old_private = rotate.new_private_key()
        self.old = wgconf.public_key(self.old_private)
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
        self.reports = os.path.join(self.tmp, "reports")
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

    def test_finish_needs_an_answer_from_the_control_node(self):
        from kiwiserver import cli, controlsync
        args = mock.Mock(fleet=self.f.path, waive=["off"])
        with mock.patch.dict(os.environ), mock.patch.object(controlsync, "remote_of", return_value="ctl"), \
                mock.patch.object(controlsync, "rotation_api") as answer:
            os.environ.pop("KIWI_AGENT_REPORTS", None)
            for kind in ("ca", "wireguard"):
                for row in (None, {}, {"waits": None}, {"waits": {}}, {"waits": [{}]}):
                    with self.subTest(kind=kind, row=row):
                        answer.return_value = {"ca": row, "wireguard": [{"name": "other", "waits": []}] +
                                               ([dict(row, name="gate")] if row is not None else [])}
                        with self.assertRaisesRegex(KiwiError, "finish"):
                            cli._rotation_waits(args, self.f, kind, "gate")
                waits = []
                answer.return_value = {"ca": {"waits": waits}, "wireguard": [{"name": "gate", "waits": waits}]}
                self.assertEqual(cli._rotation_waits(args, self.f, kind, "gate"), [])
                waits.extend([{"name": "off", "why": "away"}, {"name": "ctl", "why": "old"}])
                self.assertEqual(cli._rotation_waits(args, self.f, kind, "gate"), [("ctl", "old")])

    def test_the_command_names_the_phones_without_vpn_at_finish(self):
        """As the page and Kiwi Server do; nothing when nobody is concerned, and the control node finishes either way (backlog 733)."""
        from kiwiserver import cli, controlsync
        for phones, words in ((["annas-pixel"], ["No VPN until Kiwi is opened there: annas-pixel."]), ([], [])):
            said, sent = [], []
            with self.subTest(phones=phones), mock.patch.object(cli, "to_control_node", lambda *a: True), \
                    mock.patch.object(cli, "forward_to_control", lambda _f, action, *a, **k: sent.append((action, k["at"])) or True), \
                    mock.patch.object(controlsync, "rotation_api", lambda *a: {"wireguard": [{"name": "gate", "phones": phones}]}), \
                    mock.patch.object(util, "warn", said.append):
                cli.main(["rotate", self.f.path, "wireguard", "gate", "--finish"])
            self.assertEqual((said, sent), (words, [("rotate-wireguard", "finish")]))

    def test_finish_and_switch_need_the_lists_of_machines_and_desktops(self):
        from kiwiserver import cli
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.reports):
            for state, clients, why in (("{", {}, "state"), ('{"applied": []}', {}, "state"), ("{}", ["bad"], "clients"), ("{}", [], "clients")):
                write(os.path.join(self.tmp, ".kiwi-state.json"), state)
                self.f.raw["clients"] = clients
                for kind in ("ca", "wireguard"):
                    with self.subTest(kind=kind, why=why), self.assertRaisesRegex(KiwiError, why):
                        cli._rotation_waits(mock.Mock(fleet=self.f.path, waive=[]), self.f, kind, "gate")
                with self.assertRaisesRegex(KiwiError, why):
                    cli._switch_waits(self.f, "gate")

    def test_the_control_node_has_the_step_when_machine_key_is_cut_off(self):
        from kiwiserver import cli, machinekey
        with mock.patch.object(cli, "forward_to_control", return_value=False), mock.patch.object(cli, "spread") as spread, \
                mock.patch.object(machinekey, "tunnels", return_value=[self.f.hosts["gate"]]), \
                mock.patch.object(machinekey.Rotation, "one", side_effect=KeyboardInterrupt):
            self.assertEqual(self.cli("rotate", self.f.path, "machine-key", "deb2"), 130)
        spread.assert_called_once_with(self.f.path)
        self.assertIn("deb2", machinekey.pending(self.f, rotate.load(self.f)))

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
        fakemaster.there(self, self.f, "gate", "gateb")
        for step in ({}, {"switch": True}, {"back": True}):
            rotate.wireguard(self.f, "gate", reach=fakemaster.at, say=lambda *a: None, **step)
        self.assertEqual(rotate.wireguard_under_way(self.f)["gate"]["switch"], "hand")

    def cli(self, *argv):
        from kiwiserver import cli
        write(os.path.join(self.tmp, "none"), "{}")
        with mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": self.reports, "KIWI_AGENTS_SEEN": os.path.join(self.tmp, "none"),
                                          "KIWI_PHONES": os.path.join(self.tmp, "none"),
                                          "KIWI_CONTROL_HOST": "ctl"}), \
                mock.patch.object(util, "say", lambda *a, **k: None):
            try:
                return cli.main(list(argv)) or 0
            except (SystemExit, KiwiError) as e:
                return getattr(e, "code", 1) or 1

    def test_the_switch_waits_for_the_announcement_and_finishing_for_the_new_key(self):
        from kiwiserver import remote
        there = fakemaster.there(self, self.f, "gate", "gateb")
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
        rotate.wireguard(self.f, "gate", reach=fakemaster.at, switch=True, say=lambda *a: None)
        w = self.waits("wg")
        self.assertIn("does not answer with the new WireGuard key yet", w["gate"])
        self.assertIn("standby master of gate", w["gateb"])
        self.assertEqual(w["deb2"], "its tunnel to gate still names the old WireGuard key")
        self.assertEqual(w["desk1"], "its tunnel to gate still names the old WireGuard key")
        self.assertNotIn("off", w)
        with self.assertRaisesRegex(KiwiError, "not finished: it waits for gate"):
            rotate.wireguard(self.f, "gate", finish=True, waits=list(w.items()))
        for n in ("gate", "gateb"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server %s %s" % (new, self.old))
        self.assertEqual({"gate", "gateb"} & set(self.waits("wg")), {"gate", "gateb"})          # (in the file, not loaded)
        for n, runs in (("gate", new), ("gateb", "off")):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server %s %s" % (new, runs))
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + new, "kiwi-engine next " + new)
        self.report("desk1", "agent 20", "wg " + new, "next " + new, desktop=True)
        self.assertEqual(self.waits("wg"), {})
        on = wgplain._conf_on       # (the command reads the network anew: the stand-ins' folders are in ours)
        with mock.patch.object(remote, "reach", fakemaster.at), mock.patch.object(wgplain, "_conf_on", lambda h: on(self.f.hosts[h.name])):
            self.assertEqual(self.cli("rotate", self.f.path, "wireguard", "gate", "--finish"), 0)
        self.assertEqual(rotate.wireguard_under_way(self.f), {})
        self.assertEqual(there["gateb"].keys(), (new, new))

    def test_the_command_refuses_with_the_names_and_anyway_does_it(self):
        from kiwiserver import cli, remote
        there, ask, conf = fakemaster.there(self, self.f, "gate", "gateb"), wgplain.ask, wgplain._conf_on
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        write(self.f.resolve_path("secrets/devices/a-phone.conf"), "[Peer]\nPublicKey = %s\n" % self.old)
        for n in ("gate", "gateb", "ctl", "off"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine next " + new)
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next")
        err = io.StringIO()
        with mock.patch.object(remote, "reach", fakemaster.at), mock.patch.object(wgplain, "_conf_on", lambda h: conf(self.f.hosts[h.name])), \
                mock.patch.object(cli, "spread", lambda *a: False), contextlib.redirect_stderr(err):
            for more in ([], ["--named=a-phone"]):
                self.assertNotEqual(self.cli("rotate", self.f.path, "wireguard", "gate", "--switch", *more), 0)
                self.assertEqual(there["gate"].keys(), (self.old, self.old))
            self.assertIn("Not fetched yet: ", err.getvalue())
            self.assertIn("deb2", err.getvalue())
            self.assertEqual(self.cli("rotate", self.f.path, "wireguard", "gate", "--switch", "--named", "deb2"), 0)
            self.assertEqual(there["gate"].keys(), (new, new))
            self.assertEqual(self.cli("rotate", self.f.path, "wireguard", "gate", "--back"), 0)
            self.assertEqual(self.cli("rotate", self.f.path, "wireguard", "gate", "--switch", "--anyway"), 0)
        self.assertEqual(there["gate"].keys(), (new, new))

    def test_a_computer_that_is_not_the_control_node_hands_the_step_over(self):
        from kiwiserver import cli
        sent = []
        with mock.patch.object(cli, "forward_to_control", lambda f, action, hosts, part, at="", away="": sent.append((action, part, at)) or True), \
                mock.patch.object(rotate, "wireguard", lambda *a, **k: self.fail("done here")):
            for argv in ([], ["--switch"], ["--switch", "--anyway"], ["--switch", "--named", "a,b"], ["--back"], ["--cancel"], ["--finish"]):
                self.assertEqual(self.cli("rotate", self.f.path, "wireguard", "gate", *argv), 0)
        self.assertEqual(sent, [("rotate-wireguard", "gate", at) for at in ("", "switch", "switch-anyway", "switch-anyway:a,b", "back", "cancel", "finish")])

    def test_switch_and_rollback_reach_only_the_master_and_its_standby(self):
        fakemaster.there(self, self.f, "gate", "gateb")
        reached = []

        def reach(h):
            reached.append(h.name)
            return "root@" + h.name
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        for action in ("switch", "back"):
            reached.clear()
            rotate.wireguard(self.f, "gate", reach=reach, say=lambda *a: None, **{action: True})
            self.assertEqual(set(reached), {"gate", "gateb"})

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
        good = "kiwi-engine agent 3\nkiwi-engine server %s %s" % (new, new)
        for runs in ("", " off", " " + self.old):
            self.assertIn("gate", waiting(gate="kiwi-engine agent 3\nkiwi-engine server " + new + runs))
        self.assertEqual(rotate.wireguard_waits(self.f, "gate", {"gate": good}, {}, skip=["gateb"]), [])

    def test_wireguard_switch_waits_for_unreported_and_outdated_clients(self):
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        reports = {"gate": None, "gateb": None, "off": None, "ctl": "kiwi-engine agent 1", "deb2": None}
        waiting = dict(rotate.wireguard_waits(self.f, "gate", reports, {"desk1": None}, skip=["deb2"], step="switch"))
        self.assertEqual(set(waiting), {"off", "ctl", "desk1"})
        self.assertIn("older than agent 2", waiting["ctl"])
        for name in ("off", "desk1"):
            self.assertIn("has not reported", waiting[name])

    def test_a_standby_that_cannot_follow_is_named_and_not_forgotten(self):
        """The switch goes on without it. From then on its pieces bring it the new key, which nobody sees here (codex-rev-wg1b, 10):
        it stays in the record until it says which key it has, and until then nothing is finished or cancelled (9)."""
        there = fakemaster.there(self, self.f, "gate", "gateb")
        there["gateb"].mark("off")                          # (a standby master's VPN server does not run)
        there["gateb"].away = True

        def step(**kw):
            said = []
            rotate.wireguard(self.f, "gate", reach=fakemaster.at, say=said.append, **kw)
            return "\n".join(said)

        def left():
            return rotate.wireguard_under_way(self.f)["gate"].get("standbys")
        step()
        step(switch=True)
        self.assertEqual(left(), ["gateb"])
        self.assertIn("gateb (its standby master) may have another WireGuard key", step(switch=True))
        with self.assertRaisesRegex(KiwiError, "not finished: gateb may still have the old WireGuard key"):
            step(finish=True)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        shutil.copy(wgplain.conf_path(self.f, "gateb"), there["gateb"].conf)            # its pieces
        self.assertIn("gateb (its standby master) may have another WireGuard key", step(back=True))
        with self.assertRaisesRegex(KiwiError, "is not forgotten: gateb may still have it"):
            step(cancel=True)
        self.assertIn(new, there["gateb"].text())
        there["gateb"].away = False
        self.assertIn("gateb (its standby master) has the same WireGuard key", step(cancel=True))
        self.assertIn(self.old, there["gateb"].text())
        self.assertEqual(rotate.wireguard_under_way(self.f), {})

    def test_a_standby_is_in_the_record_before_its_pieces_name_the_new_key(self):
        fakemaster.there(self, self.f, "gate", "gateb")
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        seen, real = [], wgplain.Peers.set_server_key

        def named(peers, *a):
            seen.append(rotate.wireguard_under_way(self.f)["gate"].get("standbys"))
            return real(peers, *a)
        with mock.patch.object(wgplain.Peers, "set_server_key", named):
            rotate.wireguard(self.f, "gate", reach=fakemaster.at, switch=True, say=lambda *a: None)
        self.assertEqual((seen, rotate.wireguard_under_way(self.f)["gate"]["standbys"]), ([["gateb"]], []))

    def test_only_the_active_master_is_a_wireguard_rotation_target(self):
        targets = [how for _what, _when, how in rotate.plan(self.f) if how.startswith("rotate wireguard ")]
        self.assertEqual(targets, ["rotate wireguard gate"])

    def test_seen_agents_still_count_when_inventory_and_state_are_unreadable(self):
        from kiwiserver import fleetstate
        self.f.raw["clients"] = ["invalid"]
        self.report("gate", "kiwi-engine agent 3")
        with mock.patch.object(fleetstate, "read", side_effect=OSError("cannot read state")):
            machines, desktops = rotate.agent_reports(self.f, self.reports, seen=["deb2"])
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
        self.started = []
        self.enterContext(mock.patch.object(controlmod.Control, "start", lambda c, action, hosts=(), **kw: (
            self.started.append((action, kw.get("at"), kw.get("module", ""), kw.get("user"), kw.get("why"))) or "job")))
        write(self.c._seen_path(), "{}")            # (nobody reported yet, and no phone asked: known, not lost)
        write(self.c._phones_path(), "{}")

    def all_have_the_new_ca(self):
        for n in ("ctl", "deb2", "gate", "gateb", "off"):
            self.report(n, "kiwi-engine agent 3", self.ca_line(self.new_ca, self.old_ca))
        self.report("desk1", "agent 20", self.ca_line(self.new_ca, desktop=True), desktop=True)

    def test_the_page_cannot_finish_without_the_rotation_steps(self):
        self.all_have_the_new_ca()
        for path in (self.f.path, self.f.resolve_path(rotate.STATE), self.f.resolve_path(".kiwi-state.json")):
            good = util.read_text(path)
            write(path, "{")
            for action, master in (("rotate-ca", ""), ("rotate-wireguard", "gate")):
                with self.subTest(action=action, path=path), self.assertRaisesRegex(KiwiError, "finish"):
                    self.c.argv(action, [], "finish", master)
            self.assertEqual(self.c.rotation_tick(), [])
            write(path, good)
        self.assertIn("--finish", self.c.argv("rotate-ca", [], "finish", ""))

    def test_an_offline_desktop_counts_for_ca_finish_when_the_list_is_lost(self):
        from kiwiserver import cli
        self.all_have_the_new_ca()
        os.remove(os.path.join(self.reports, "clients", "desk1.txt"))
        os.remove(self.c._seen_path())
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.reports, KIWI_AGENTS_SEEN=self.c._seen_path()):
            self.assertIn("desk1", dict(cli._rotation_waits(mock.Mock(fleet=self.f.path, waive=[]), self.f, "ca")))
        with self.assertRaisesRegex(KiwiError, "desk1"):
            self.c.argv("rotate-ca", [], "finish", "")
        self.assertEqual(self.c.rotation_tick(), [])
        self.assertIsNone(self.c.rotation()["ca"]["finishes"])
        self.assertIn("desk1", [w["name"] for w in self.c.rotation()["ca"]["waits"]])

    def test_only_the_finish_record_waits_even_with_an_unreadable_inventory(self):
        from kiwiserver import cli, ui
        certs.finish_rotation(rotate.ca_dir(self.f))
        local = rotate.overview(self.f)
        self.assertIn("rotate:ca:finish", json.dumps(ui.rotate_keys({}, local)))
        with self.assertRaises(KiwiError):
            rotate.ca(self.f)
        write(self.f.resolve_path(".kiwi-state.json"), '{"applied":[]}')
        with mock.patch.object(rotate, "agent_reports", side_effect=AssertionError("inventory was read")):
            self.assertIn("--finish", self.c.argv("rotate-ca", [], "finish", ""))
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.reports):
            self.assertEqual(cli._rotation_waits(mock.Mock(fleet=self.f.path, waive=[]), self.f, "ca"), [])
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][:2], ("rotate-ca", "finish"))
        self.assertEqual(self.c.rotation_tick(), [])

    def test_an_undo_just_before_cross_removal_also_preserves_finish(self):
        d = rotate.ca_dir(self.f)
        before = rotate.load(self.f)
        os.remove(os.path.join(d, certs.OLD_PEM))
        os.remove(os.path.join(d, certs.OLD_KEY))
        with self.assertRaises(KiwiError):
            rotate.ca(self.f, undo=True)
        self.assertEqual(rotate.load(self.f), before)
        rotate.ca(self.f, finish=True, say=lambda *a: None)
        self.assertFalse(rotate.load(self.f)["ca"])

    def test_undo_cannot_erase_a_finish_or_finish_without_a_key(self):
        certs.finish_rotation(rotate.ca_dir(self.f))
        before = rotate.load(self.f)
        with self.assertRaises(KiwiError):
            rotate.ca(self.f, undo=True)
        self.assertEqual(rotate.load(self.f), before)
        os.remove(self.f.resolve_path("secrets/ca/kiwiCA.key"))
        with self.assertRaises(KiwiError):
            rotate.ca(self.f, finish=True)
        self.assertEqual(rotate.load(self.f), before)

    def test_a_finish_that_was_cut_off_ends_whoever_waits(self):
        """The old CA is gone from what the machines trust already: a device that came since must not hold it half done for ever."""
        d = rotate.ca_dir(self.f)
        certs.ensure_ca(d)
        rotate.ca(self.f, say=lambda *a: None)
        with self.assertRaisesRegex(KiwiError, "waits for"):
            rotate.ca(self.f, finish=True, waits=[("pixel", "no new profile yet")], say=lambda *a: None)
        with mock.patch.object(certs, "_rechain", side_effect=OSError("cut")), self.assertRaises(OSError):
            rotate.ca(self.f, finish=True, say=lambda *a: None)
        for how in ({"undo": True}, {}):
            with self.assertRaisesRegex(KiwiError, "Run Finish again"):
                rotate.ca(self.f, say=lambda *a: None, **how)
        self.assertEqual(self.c.rotation_steps(now=self.now)["ca"], {"waits": [], "finishing": True})      # (the control node goes on by itself)
        rotate.ca(self.f, finish=True, waits=[("pixel", "no new profile yet")], say=lambda *a: None)
        self.assertTrue(certs.finished_rotation(d))

    def test_a_cut_off_finish_goes_on_beside_a_change_of_wireguard_keys(self):
        """The cross certificate is still there: the list then waited for everybody again, and nothing ended it."""
        d = rotate.ca_dir(self.f)
        os.remove(os.path.join(d, certs.OLD_KEY))
        self.assertTrue(certs.under_way(d) and certs.finish_begun(d))
        state = rotate.load(self.f)
        state["wireguard"] = {"gate": {"begun": self.now, "old": "o", "new": "n"}}
        rotate._save(self.f, state)
        with mock.patch.object(rotate, "switch_waits", return_value=[]), mock.patch.object(rotate, "finish_waits", return_value=[], create=True):
            self.assertEqual(self.c.rotation_steps(now=self.now)["ca"], {"waits": [], "finishing": True})

    def test_finish_cannot_claim_an_interrupted_undo(self):
        state = rotate.load(self.f)
        state["ca"]["undo"] = self.now
        rotate._save(self.f, state)
        certs.undo_rotation(rotate.ca_dir(self.f))
        with self.assertRaises(KiwiError):
            rotate.ca(self.f, finish=True)
        self.assertEqual(rotate.load(self.f), state)

    def test_null_told_means_no_keys_yet(self):
        kept = {"phone": {"seen": self.now, "told": None}}
        write(self.c._phones_path(), json.dumps(kept))
        write(self.f.resolve_path("secrets/devices/other.conf"), "other")
        self.assertEqual(rotate.phones_kept(self.c._phones_path(), self.f, self.now), kept)

    def test_a_finish_cut_off_after_the_cross_certificate_can_be_retried(self):
        from kiwiserver import ui
        self.all_have_the_new_ca()
        with mock.patch.object(rotate, "_save", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            rotate.ca(self.f, finish=True)
        self.assertFalse(certs.under_way(rotate.ca_dir(self.f)))
        self.assertIn("--finish", self.c.argv("rotate-ca", [], "finish", ""))
        self.assertEqual(self.c.rotation()["ca"]["waits"], [])
        self.assertIn("rotate:ca:finish", json.dumps(ui.rotate_keys({}, self.c.rotation())))
        key = self.f.resolve_path("secrets/ca/kiwiCA.key")
        os.rename(key, key + ".away")
        with self.assertRaisesRegex(KiwiError, "finish"):
            self.c.argv("rotate-ca", [], "finish", "")
        os.rename(key + ".away", key)
        state = rotate.load(self.f)
        path = self.f.resolve_path(rotate.STATE)
        for bad in (None, [], {"begun": [1]}, dict(state["ca"], undo=self.now)):
            write(path, json.dumps(dict(state, ca=bad)))
            with self.assertRaisesRegex(KiwiError, "finish"):
                self.c.argv("rotate-ca", [], "finish", "")
        write(path, json.dumps(state))
        rotate.ca(self.f, finish=True, say=lambda *a: None)
        self.assertFalse(rotate.load(self.f)["ca"])
        with self.assertRaisesRegex(KiwiError, "finish"):
            self.c.argv("rotate-ca", [], "finish", "")

    def test_a_phone_list_is_never_an_old_list_of_agents(self):
        write(self.c._seen_path(), '["desk1"]')
        write(self.c._phones_path(), '[]')
        write(self.f.resolve_path("secrets/devices/tablet.conf"), "[Peer]\nPublicKey = %s\n" % self.old)
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        waits = self.behind()
        self.assertIn("desk1", waits)
        self.assertIn("tablet", waits)
        data = yaml_load(self.f.path)
        data["clients"] = []
        write(self.f.path, __import__("yaml").safe_dump(data))
        with self.assertRaisesRegex(KiwiError, "switch"):
            self.c.argv("rotate-wireguard", [], "switch", "gate")
        os.remove(self.c._seen_path())
        self.c._keep_lists(self.now)
        self.assertFalse(os.path.exists(self.c._seen_path()))       # a list made without the desktops would outlive the bad settings

    def test_a_bad_phone_list_is_kept_before_either_writer_replaces_it(self):
        path = self.c._phones_path()
        write(self.f.resolve_path("secrets/devices/tablet.conf"), "[Peer]\nPublicKey = %s\n" % self.old)
        for bad, change in (("{", lambda: self.c.note_phone("pixel", [])), ('{"pixel": 2}', lambda: self.c._keep_lists(self.now))):
            write(path, bad)
            with mock.patch.object(util, "warn") as warn:
                change()
            self.assertIn("tablet", json.loads(util.read_text(path)))
            copies = [os.path.join(self.c.dir, f) for f in os.listdir(self.c.dir) if f.startswith(self.c.PHONES + ".unreadable-")]
            self.assertIn(bad, [util.read_text(p) for p in copies])
            self.assertIn(self.c.PHONES, str(warn.call_args))

    def test_a_bad_phone_list_is_never_written_as_empty(self):
        path = self.c._phones_path()
        write(path, "{")
        with mock.patch.object(util, "warn") as warn:
            self.c._keep_lists(self.now)
            self.c._keep_lists(self.now)
        self.assertEqual(util.read_text(path), "{")
        self.assertEqual(warn.call_count, 1)
        self.assertEqual(len([f for f in os.listdir(self.c.dir) if f.startswith(self.c.PHONES + ".unreadable-")]), 1)

    def test_a_full_disk_keeps_the_bad_phone_list_in_place(self):
        path = self.c._phones_path()
        write(path, "{")
        with mock.patch.object(util, "write_bytes", side_effect=OSError("disk full")), mock.patch.object(util, "warn") as warn:
            self.c.note_phone("pixel", [])
        self.assertEqual(util.read_text(path), "{")
        self.assertIn("disk full", str(warn.call_args))

    def test_a_way_back_of_the_ca_that_was_cut_off_goes_on_by_itself(self):
        """The control node's own finish was refused every half hour ("undo it again") until a person did."""
        from kiwiserver import certs
        self.all_have_the_new_ca()
        self.assertEqual(self.c.rotation_tick(), [])
        with mock.patch.object(certs, "reissue_all", side_effect=KiwiError("the power went")), self.assertRaises(KiwiError), \
                mock.patch("time.time", lambda: self.now):
            rotate.ca(self.f, undo=True, say=lambda *a: None)
        self.assertIsNone(self.c.rotation()["ca"]["finishes"])
        self.assertEqual(self.c.rotation_tick(), [])                    # (a person's own may still run)
        self.now += 900
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][:4], ("rotate-ca", "undo", "", "control"))
        self.assertEqual(self.c.rotation_tick(), [])                    # not again within half an hour
        self.now += 48 * 3600
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][1], "undo")                   # never its finish
        state = rotate.load(self.f)                                     # from before it was noted: the files say it
        state["ca"] = None
        rotate._save(self.f, state)
        self.now += 1800
        self.assertEqual((self.c.rotation_tick(), self.started[-1][1]), (["job"], "undo"))
        rotate.ca(self.f, undo=True, say=lambda *a: None)
        self.assertFalse(rotate.load(self.f).get("ca") or certs.under_way(rotate.ca_dir(self.f)))
        self.now += 1800
        self.assertEqual(self.c.rotation_tick(), [])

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
        # its answer was lost: it goes on after half an hour, not a week later in the next window
        st = rotate.load(self.f)
        st["wireguard"]["gate"]["put"] = {"to": "new", "number": 1, "at": "2026-12-13T03:31:00"}
        rotate._save(self.f, st)
        self.now += 6 * 3600
        jobs, self.c.jobs = self.c.jobs, lambda n=40: [{"id": "j", "action": "rotate-wireguard", "state": "running"}]
        self.assertEqual(self.c.rotation_tick(), [])                    # a person's Switch now runs at this moment: nothing was cut off
        self.assertNotIn("goes on with the switch", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        self.c.jobs = jobs                                              # (cut off now: at once, that look was no try)
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][4], "the switch was cut off: the control node goes on with it")       # (no window is open now)
        self.assertIn("gate goes on with the switch to its new WireGuard key that was cut off", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        st = rotate.load(self.f)
        st["wireguard"]["gate"]["put"] = None
        rotate._save(self.f, st)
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
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server %s %s" % (new, new))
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

    def test_a_switch_cut_off_on_the_new_key_goes_on_while_a_client_is_away(self):
        """The master says that it runs with the new key: the control node ends the switch, whoever is away (backlog 704). Without that word
        it waits as before: no job that fails every half hour."""
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("gateb", "ctl", "off"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg")
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next")
        self.report("desk1", "agent 20", "wg " + self.old, "next " + new, desktop=True)

        def says(put, *keys):
            st = rotate.load(self.f)
            st["wireguard"]["gate"]["put"] = put
            rotate._save(self.f, st)
            self.report("gate", "kiwi-engine agent 3", "kiwi-engine wg", " ".join(("kiwi-engine server",) + keys))
            self.now += 3600
            row = next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
            return self.c.rotation_tick(), [w["name"] for w in row["switch_waits"]]
        put = {"to": "new", "number": 1, "at": "2026-12-13T03:31:00"}
        for was, keys in ((None, (self.old, self.old)), (put, (self.old, self.old)), (put, (new, self.old)), (put, (new,)), (put, (new, "off")),
                          (None, (new, new)), (dict(put, to="old"), (new, new))):
            with self.subTest(was=was, keys=keys):
                self.assertEqual(says(was, *keys), ([], ["deb2"]))
                if was == put and len(keys) == 1:       # (it does not say which key it runs with: the job asks it)
                    self.assertEqual(self.c.argv("rotate-wireguard", [], "switch", "gate")[-2:], ["gate", "--switch"])
                    continue
                with self.assertRaisesRegex(KiwiError, "Not fetched yet"):
                    self.c.argv("rotate-wireguard", [], "switch", "gate")
        self.assertEqual(says(put, new, new), (["job"], []))
        self.assertEqual(self.started[-1][:4], ("rotate-wireguard", "switch", "gate", "control"))
        self.assertIn("cut off", self.started[-1][4])
        audit = json.dumps(self.c.audit_tail())
        self.assertIn("gate has its new WireGuard key already", audit)
        self.assertNotIn("every machine and desktop with a tunnel", audit)
        self.assertEqual([x for x in self.c.argv("rotate-wireguard", [], "switch", "gate") if "named" in x], [])

    def test_a_master_gets_no_pieces_with_the_other_key_while_its_change_did_not_end(self):
        """The pieces are made of the network's data, which name the key from before: one fetch put that back on the master, half a minute
        after the switch (a power cut of the control node in the lab, 29 Dec 2026). They wait until the master says which key it has."""
        from kiwiserver import pieces
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new, sent = rotate.wireguard_under_way(self.f)["gate"]["new"], time.time() - 600
        sums = {"plain": "1" * 64, "secret": "2" * 64, "how": "now", "window": "-"}
        kept = [mock.patch.object(self.c, "publish", lambda *a, **kw: None), mock.patch.object(pieces, "read_sums", lambda *a: sums),
                mock.patch.object(self.c, "_agent_keys", lambda: {"gate": "k", "gateb": "k"})]
        for k in kept:
            k.start()
            self.addCleanup(k.stop)

        def offered(put, came, *keys, made=None):
            st = rotate.load(self.f)
            st["wireguard"]["gate"]["put"] = put
            rotate._save(self.f, st)
            path = os.path.join(self.reports, "gate.txt")
            if came is None:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
            else:
                self.report("gate", "now=%d" % (sent + made) if made is not None else "", "kiwi-engine agent 3",
                            "kiwi-engine wg", " ".join(("kiwi-engine server",) + keys))
                os.utime(path, (sent + came, sent + came))
            return bool(self.c.want("gate"))
        at = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(sent))
        put, back = {"to": "new", "number": 1, "at": at}, {"to": "old", "number": 1, "at": at}
        for want, was, came, keys in (
                (True, None, 60, (new, new)), (False, put, None, ()), (False, put, -5, (self.old, self.old)), (False, put, 3, (self.old, self.old)),
                (False, put, 60, (new, new)), (False, put, 60, (new, self.old)), (False, put, 60, (new, "off")), (True, put, 60, (self.old, self.old)),
                (True, put, 60, (self.old, "off")), (False, back, 60, (self.old, self.old)), (True, back, 60, (new, new)),
                (False, put, 60, (self.old,)), (False, put, 60, ())):           # (its VPN server was just starting: it does not say)
            with self.subTest(put=was and was["to"], came=came, keys=keys):
                self.assertEqual(offered(was, came, *keys), want)
        for change, key in ((put, self.old), (back, new)):
            for made in (-5, 3, rotate.TAKES - 1, rotate.TAKES, 50):
                with self.subTest(made=made, to=change["to"]):
                    self.assertEqual(offered(change, 60, key, key, made=made), made >= rotate.TAKES)
        self.assertFalse(offered(put, None))
        with mock.patch.object(self.c, "jobs", lambda n=20: [{"id": "j", "action": "rotate-wireguard", "state": "running"}]):
            self.assertFalse(offered(put, 60, self.old, self.old))      # (the key goes out at this moment)
            self.assertTrue(offered(None, 60, self.old, self.old))
        self.assertTrue(self.c.want("gateb"))           # (the other master's pieces do not wait)

        # A report without probe lines still has its signed time. The file is written a minute after the switch.
        self.assertFalse(offered(put, None))
        self.now = int(sent) + 60
        body = ("kiwi-engine server %s %s\n" % (self.old, self.old)).encode()
        with mock.patch.object(self.c, "_back"):
            for made, want in ((-5, False), (30, True)):
                when = str(int(sent) + made)
                sign = machineagent.signature("k", "gate", when, "boot", body)
                self.assertIsNone(self.c.report("gate", when, "boot", sign, body))
                self.assertEqual(bool(self.c.want("gate")), want)

    def test_an_unreadable_list_of_desktops_refuses_no_step(self):
        self.f.raw["clients"] = ["invalid"]
        self.assertEqual(rotate.carried_by_kiwi(self.f.resolve_path("secrets/none.json"), self.f), [])

    def cut_off(self, hand=True, **put):
        """A switch that ended after the new key was sent, half an hour ago; deb2 is away, and the master runs with the new key."""
        import datetime
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("gateb", "ctl", "off"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg")
        self.report("deb2", "kiwi-engine agent 3", "kiwi-engine wg " + self.old, "kiwi-engine next")
        self.report("desk1", "agent 20", "wg " + self.old, "next " + new, desktop=True)
        self.report("gate", "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server %s %s" % (new, new))
        st = rotate.load(self.f)
        at = datetime.datetime.fromtimestamp(self.now - 1800, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S%z")
        st["wireguard"]["gate"].update({"put": dict({"to": "new", "number": 1, "at": at}, **put)}, switch="hand" if hand else "window")
        rotate._save(self.f, st)
        return new

    def test_switch_now_goes_on_while_no_report_says_which_key_the_master_has(self):
        """Cut off on the new key, and its last report is from before: the job asks the master (and refuses there as before, when it is
        not the new key: test_a_switch_cut_off_before_the_new_key_runs_asks_as_before). A report since that names the old one asks at once."""
        self.cut_off()
        path = os.path.join(self.reports, "gate.txt")
        self.report("gate", "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server %s %s" % (self.old, self.old))

        def argv(at="switch"):
            return self.c.argv("rotate-wireguard", [], at, "gate")
        for came, goes in ((self.now - 3600, True), (self.now - 60, False)):
            os.utime(path, (came, came))
            with self.subTest(goes=goes):
                if goes:
                    self.assertEqual(argv()[-2:], ["gate", "--switch"])        # (nobody named: the job's own question stands)
                    continue
                with self.assertRaisesRegex(KiwiError, "Not fetched yet: .*deb2") as e:
                    argv()
                self.assertEqual([n for n, _why in e.exception.waits], ["deb2"])
                self.assertIn("--named=deb2", argv("switch-anyway:deb2"))
        os.remove(path)
        self.assertEqual(argv()[-2:], ["gate", "--switch"])
        st = rotate.load(self.f)                                        # (not cut off, or on the way back: no such thing)
        for put in (None, dict(st["wireguard"]["gate"]["put"], to="old")):
            st["wireguard"]["gate"]["put"] = put
            rotate._save(self.f, st)
            with self.subTest(put=put), self.assertRaisesRegex(KiwiError, "Not fetched yet"):
                argv()

    def test_a_switch_by_hand_that_was_cut_off_on_the_new_key_ends_by_itself(self):
        """The master runs with the new key, and only the network's data do not know it. A quarter of an hour is for the job itself, and
        for a person who wants the old key back."""
        self.cut_off()
        self.now -= 1200                                                # (ten minutes after the cut)
        row = self.c.rotation_steps()["wireguard"]["gate"]
        self.assertEqual((row["switches"], row["switch_waits"]), (self.now + 300, []))
        self.assertEqual(self.c.rotation_tick(), [])
        self.now += 300
        self.assertEqual(self.c.rotation_tick(), ["job"])
        self.assertEqual(self.started[-1][:4], ("rotate-wireguard", "switch", "gate", "control"))
        self.assertIn("gate has its new WireGuard key already", json.dumps(self.c.audit_tail()))

    def test_only_a_cut_off_switch_ends_by_itself(self):
        """Not a new key that Cancel found on the master, not one on its way back, not a switch by hand whose master has the old key."""
        self.cut_off(found=True)
        self.assertEqual((self.c.rotation_tick(), self.c.rotation_steps()["wireguard"]["gate"]["switches"]), ([], None))
        for put in ({"to": "old"}, {"to": "new"}):
            st = rotate.load(self.f)
            st["wireguard"]["gate"]["put"] = dict(put, number=1, at="2026-12-13T03:31:00")
            rotate._save(self.f, st)
            if put["to"] == "new":
                self.report("gate", "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server %s %s" % (self.old, self.old))
            with self.subTest(put=put):
                self.assertEqual(self.c.rotation_tick(), [])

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
        self.assertEqual(row["phones"], [])
        # a phone Kiwi left long ago holds nothing back
        self.c.note_phone("old-tablet", [])
        self.now += 31 * 86400
        self.assertEqual(self.c.kiwi_phones(), {})
        self.assertEqual(rotate.switch_waits(self.f, "gate", self.reports, self.c._seen_path(), self.c._phones_path(), self.now), [])

    def test_a_phone_that_was_not_told_is_named_after_the_switch(self):
        """The master switched while a phone had not fetched the new key: it has no VPN until Kiwi is opened there. The page says so, and
        Finish asks with its name (key switch lab, 29 Dec 2026). A device with a plain WireGuard app needs its new config, as before."""
        from kiwiserver import ui
        conf = "[Interface]\nAddress = 10.8.0.7/32\n[Peer]\nPublicKey = %s\nEndpoint = gate.example:51820\n"
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("annas-pixel", "berts-pixel", "old-tablet"):
            write(self.f.resolve_path("secrets/devices/%s.conf" % n), conf % new)       # (the switch wrote the new key into them)
        write(self.f.resolve_path("secrets/devices/desk1.conf"), conf % self.old)
        self.c.note_phone("annas-pixel", [])
        self.c.note_phone("berts-pixel", [{"new": new}])

        def row():
            return next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
        self.assertEqual(row()["phones"], [])                           # (announced only: nobody is cut off yet)
        state = rotate.load(self.f)
        state["wireguard"]["gate"]["switched"] = "2026-12-29T03:30:00+0100"
        rotate._save(self.f, state)
        got = row()
        self.assertEqual((got["phones"], got["devices"]), (["annas-pixel"], ["annas-pixel", "old-tablet"]))

        def shown(w):
            net = {"machines": [], "info": {}, "side": "page"}
            rows = {r["title"]: r for p in ui.rotate_keys(net, dict(self.c.rotation(), wireguard=[dict(w, waits=[])]))["parts"]
                    if p["kind"] == "group" for r in p["rows"]}
            return (rows.get("gate: devices to update") or {}).get("sub"), rows["gate"]["buttons"][0]["ask"][1]
        self.assertEqual(shown(got), ("No VPN until Kiwi is opened there: annas-pixel. New WireGuard config: old-tablet",
                                      "No VPN until Kiwi is opened there: annas-pixel."))
        self.c.note_phone("annas-pixel", [{"new": new}])                # Kiwi was opened: nobody is concerned any more
        os.remove(self.f.resolve_path("secrets/devices/old-tablet.conf"))
        self.assertEqual(shown(row()), (None, "The announcement goes; every machine and desktop keeps the new key."))

    def behind(self):
        """Whom a switch now would cut off: as the page says it, and the same from the one place that decides it."""
        row = next(m for m in self.c.rotation()["wireguard"] if m["name"] == "gate")
        waits = [(w["name"], w["why"]) for w in row["switch_waits"]]
        self.assertEqual(waits, rotate.switch_waits(self.f, "gate", self.reports, self.c._seen_path(), self.c._phones_path(), self.now))
        return dict(waits)

    def test_a_list_that_was_lost_is_not_an_empty_one(self):
        """Whom it may have named counts, by name, until they are heard or for 30 days; one phone that asks does not write a list with
        itself alone."""
        conf = "[Interface]\nAddress = 10.8.0.7/32\n[Peer]\nPublicKey = %s\n" % self.old
        for n in ("a-phone", "a-tablet", "a-place-join", "desk1"):
            write(self.f.resolve_path("secrets/devices/%s.conf" % n), conf)
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        new = rotate.wireguard_under_way(self.f)["gate"]["new"]
        for n in ("gate", "gateb", "ctl", "off", "deb2"):
            self.report(n, "kiwi-engine agent 3", "kiwi-engine wg", "kiwi-engine server " + self.old)
        self.report("fresh", "kiwi-engine agent 3", "kiwi-engine wg")
        self.assertEqual(self.behind(), {})                             # (both lists there, and nobody in them)
        for bad in (None, "{", "[1", '"x"', '{"a-phone": 3}', '{"a-phone": {"seen": 1, "told": "x"}}', '{"a-phone": {"seen": "x"}}',
                    '{"a-phone": {"near": NaN}}', '{"a-phone": {"seen": 1, "told": {}}}'):
            for path in (self.c._seen_path(), self.c._phones_path()):
                write(path, bad) if bad else os.path.exists(path) and os.remove(path)
            with self.subTest(bad):
                w = self.behind()
                self.assertIn("not known whether Kiwi on it", w["a-phone"])
                self.assertIn("not known whether Kiwi on it", w["a-tablet"])
                self.assertNotIn("a-place-join", w)                     # (nobody's device)
        for bad in ("true", "NaN", '"x"'):
            write(self.c._seen_path(), '{"fresh": %s}' % bad)
            self.assertIn("has not reported", self.behind()["desk1"], bad)
        os.remove(self.c._phones_path())
        with mock.patch.object(config.Fleet, "load", side_effect=KiwiError("the store is busy")):
            self.c._keep_lists(self.now)                                # (nothing it could not read is written as empty)
            self.c._phone_put("a-phone", seen=self.now)
        self.assertFalse(os.path.exists(self.c._phones_path()))
        os.remove(self.c._seen_path())
        self.assertIn("has not reported", self.behind()["desk1"])       # a desktop that was off when the control node lost it
        with mock.patch.object(self.c, "start", side_effect=lambda *a, **k: self.fail("it switched")):
            self.c.rotation_tick()                                      # (writes the lists anew)
        since = self.now
        self.now += 3600
        self.c.note_phone("a-phone", [{"new": new}])
        self.report("desk1", "agent 20", "wg " + self.old, "next " + new, desktop=True)
        self.assertEqual(set(self.behind()), {"a-tablet", "never"})
        self.now = since + 30 * 86400
        self.assertEqual(self.behind(), {})
        self.assertEqual(self.c.agents_seen(), ["ctl", "deb2", "fresh", "gate", "gateb", "off"])        # (sure of these; desk1 at the next round)

    def test_a_phone_that_only_asks_for_its_gateway_is_there(self):
        write(self.f.resolve_path("secrets/devices/a-phone.conf"), "[Peer]\nPublicKey = %s\n" % self.old)
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        self.c._phone_put("a-phone", near=self.now, key="K", by="gate")
        self.assertIn("a-phone", self.behind())

    def test_who_reported_is_noted_while_nothing_is_rotated(self):
        rotate.ca(self.f, undo=True, say=lambda *a: None)
        self.report("desk1", "agent 20", desktop=True)
        self.c.rotation_tick()
        self.assertEqual(self.c.agents_seen(), ["desk1"])

    def test_without_a_control_node_everybody_with_a_tunnel_is_named(self):
        rotate.wireguard(self.f, "gate", say=lambda *a: None)
        for path in ("secrets/%s.conf" % self.f.hosts["deb2"].hostname, "secrets/devices/a-phone.conf"):
            write(self.f.resolve_path(path), "[Peer]\nPublicKey = %s\n" % self.old)
        self.assertEqual([n for n, _why in rotate.switch_waits(self.f, "gate", None, "", "")], ["a-phone", "deb2"])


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
