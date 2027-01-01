"""What the masters of two linked networks tell each other (linkinfo.py, docs/design/federation.md): a rotated CA reaches
the linked network before the old one goes, with the certificates each signed for the other one's machines, and the
rotation waits for it. Two made-up networks on this computer, `one` and `two`, both of the domain home (each is seen by
the other under a name of its own), and `corp`, a network of another domain."""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import certs, config, facts, federation, linkinfo, rotate, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

import yaml  # noqa: E402

KEY = "MLBjnnxAF67IAvxGPIkrDkC9hx4v2vomMzsp3qDWgU0="
MESH = {"one": "10.9.0.0/16", "two": "10.9.0.0/16", "corp": "10.12.0.0/16"}
DOMAIN = {"one": "home", "two": "home", "corp": "corp"}


def verify(trusted, pem):
    """Does a client that trusts these CAs (PEM text) take what a server sends (its certificate, then the chain)?"""
    with tempfile.TemporaryDirectory() as t:
        leaf, rest = certs.first_cert(pem), "".join(certs.certificates(pem)[1:])
        for n, text in (("ca", trusted), ("leaf", leaf), ("rest", rest)):
            write(os.path.join(t, n), text)
        return subprocess.run(["openssl", "verify", "-no-CApath", "-no-CAstore", "-CAfile", os.path.join(t, "ca")]
                              + (["-untrusted", os.path.join(t, "rest")] if rest else []) + [os.path.join(t, "leaf")],
                              capture_output=True).returncode == 0


class Net:
    """One network: its folder, a master and a machine web with a certificate, its links."""

    def __init__(self, base, name):
        self.name, self.dir, self.path = name, os.path.join(base, name), os.path.join(base, name, "fleet.yaml")
        write(self.path, yaml.safe_dump({
            "defaults": {"target": "debian", "role": "bare", "domain": DOMAIN[name], "timezone": "UTC",
                         "admin": {"user": "core", "password": "pw", "ssh_keys": ["ssh-ed25519 AAAA you@pc"]},
                         "tls": {"ca_key": "ecdsa-p256", "name_constraints": [DOMAIN[name]]}},
            "hosts": {"gate": {"role": "bare"}, "web": {"role": "bare"}}}))
        self.ca = os.path.join(self.dir, "secrets", "ca")
        self.heard = os.path.join(base, "ram-" + name, "links")
        certs.ensure_ca(self.ca, name_constraints=[DOMAIN[name]], key_type="ecdsa-p256")
        certs.ensure_host_cert(self.ca, "web." + DOMAIN[name])

    @property
    def fleet(self):
        return config.Fleet.load(self.path)

    def machines(self, *names):
        """More machines with a certificate (web's key: making one takes a second each)."""
        data = yaml.safe_load(util.read_text(self.path))
        for n in names:
            data["hosts"][n] = {"role": "bare"}
            os.makedirs(os.path.join(self.ca, "hosts", n + ".home"))
            shutil.copy(os.path.join(self.ca, "hosts", "web.home", "privkey.pem"), os.path.join(self.ca, "hosts", n + ".home"))
            certs.ensure_host_cert(self.ca, n + ".home")
        write(self.path, yaml.safe_dump(data))

    def reports(self, **shows):
        """Its control node's reports: each machine's, with the certificate it shows (PEM text; None: it shows none), or several."""
        for n, pem in shows.items():
            write(os.path.join(os.path.dirname(self.heard), "reports", n + ".txt"),
                  "now=1\n" + "".join("alias_cert=%s\n" % linkinfo.mark(x) for x in (pem if isinstance(pem, tuple) else (pem,)) if x))

    def tells(self):
        """linkinfo.told, on its control node when it has reports."""
        reports = os.path.join(os.path.dirname(self.heard), "reports")
        if not os.path.isdir(reports):
            return linkinfo.told(self.fleet)
        with mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": reports}), \
                mock.patch("kiwiserver.machineagent.control_host", lambda fleet: fleet.hosts["gate"]), \
                mock.patch("kiwiserver.fleetstate.read", lambda d, **_kw: {"applied": {n: "x" for n in self.fleet.hosts}}):
            return linkinfo.told(self.fleet)

    def link(self, other):
        same = DOMAIN[self.name] == DOMAIN[other.name]
        federation.write(self.dir, other.name, {
            "endpoint": "192.0.2.1", "public_key": KEY, "mesh": MESH[other.name], "domain": DOMAIN[other.name],
            "dns": MESH[other.name].replace(".0.0/16", ".0.1"), "ca": other.text("kiwiCA.pem"),
            "seen_as": {"mesh": "10.209.0.0/16", "domain": "%s.home" % other.name} if same else None}, our_name=self.name)

    def text(self, *path):
        return util.read_text(os.path.join(self.ca, *path))

    def entry(self, other):
        return federation.partners(self.dir)[other.name]

    def hears(self, other):
        """What the other one says now, over the link and in this one's master's report, as its control node keeps it."""
        said = base64.b64encode(json.dumps(other.tells()[self.name]).encode()).decode()
        for name, got in linkinfo.said(("now=1\nlink_info=%s %s\nluks=1\n" % (other.name, said)).encode()):
            linkinfo.keep(self.heard, name, got, 1)
        return linkinfo.heard(self.heard, other.name)

    def takes(self, other):
        return linkinfo.take(self.fleet, other.name, self.hears(other))

    def waits(self):
        return dict(linkinfo.waits(self.fleet, self.heard))

    def shows(self, other):
        """What web sends on the name the other network's devices know it by."""
        return self.text("hosts", "web.home", "alias-%s.pem" % other.name)

    def trusts_of(self, other):
        e = self.entry(other)
        return e["ca"] + (e["ca_was"] or "")


class Cut(Exception):
    pass


def cut_at(n):
    """The n-th write or removal does not happen, nor any after it: the power is gone. Counts in .n"""
    state = {"n": 0}

    def guard(real):
        def f(*a, **k):
            state["n"] += 1
            if state["n"] >= n:
                raise Cut()
            return real(*a, **k)
        return f
    ps = [mock.patch.object(util, "_write", guard(util._write)), mock.patch.object(util, "settle", guard(util.settle)),
          mock.patch.object(os, "unlink", guard(os.unlink)), mock.patch.object(os, "remove", guard(os.remove))]

    class Both:
        def __enter__(self):
            for p in ps:
                p.start()

        def __exit__(self, *exc):
            for p in ps:
                p.stop()
            return exc[0] is Cut
    both = Both()
    both.state = state
    return both


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestLinkedCa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.base, True)
        with mock.patch.object(util, "say", lambda *a, **k: None):
            nets = {n: Net(cls.base, n) for n in ("one", "two", "corp")}
        for a, b in (("one", "two"), ("two", "one"), ("one", "corp"), ("corp", "one")):
            nets[a].link(nets[b])

    def setUp(self):
        self.tmp = os.path.join(tempfile.mkdtemp(), "nets")
        shutil.copytree(self.base, self.tmp)
        self.addCleanup(shutil.rmtree, os.path.dirname(self.tmp), True)
        self.enterContext(mock.patch.object(util, "say", lambda *a, **k: None))
        self.one, self.two, self.corp = (self.net(n) for n in ("one", "two", "corp"))

    def net(self, name):
        n = Net.__new__(Net)
        n.name, n.dir = name, os.path.join(self.tmp, name)
        n.path, n.ca, n.heard = os.path.join(n.dir, "fleet.yaml"), os.path.join(n.dir, "secrets", "ca"), os.path.join(self.tmp, "ram-" + name, "links")
        return n

    def settle(self, *pairs):
        """The two tell each other until nobody has anything new."""
        for _ in range(8):
            if not any(a.takes(b)[0] for a, b in pairs):
                return
        self.fail("they never agree")

    def rotate(self, net, **how):
        return rotate.ca(net.fleet, say=lambda *a: None, **how)

    def test_a_web_server_with_a_certificate_for_each_linked_network_says_all_of_them(self):
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        old = one.shows(two)
        write(os.path.join(one.ca, "hosts", "web.home", "alias-corp.pem"), one.text("hosts", "web.home", "fullchain.pem"))     # another one's
        other = one.shows(self.corp)
        self.rotate(two)
        self.settle((one, two), (two, one))
        new = one.shows(two)
        self.assertNotEqual(linkinfo.mark(old), linkinfo.mark(new))
        for shown, want in (((other, new), new), ((new, other), new), ((other, old), old), ((old, other), old), ((other,), new), (None, new),
                            ((other, old, new), new)):
            one.reports(web=shown)
            self.assertEqual(one.tells()["two"]["serves"], {"web": linkinfo.short_mark(want)}, shown)
        # this network's own certificate, shown to a linked network of another domain under the same name
        os.unlink(os.path.join(one.ca, "hosts", "web.home", "alias-corp.pem"))
        for shown, want in (((other,), new), ((other, old), old), ((other, new), new)):
            one.reports(web=shown)
            self.assertEqual(one.tells()["two"]["serves"], {"web": linkinfo.short_mark(want)}, shown)

    # ---- the whole way ----
    def test_a_network_of_another_domain_learns_the_new_ca_and_the_rotation_waits_for_it(self):
        one, corp = self.one, self.corp
        old = one.text("kiwiCA.pem")
        self.assertEqual(corp.takes(one), ([], []))                     # nothing new
        self.rotate(one)
        new = certs.first_cert(one.text("kiwiCA.pem"))
        self.assertIn("has not answered", one.waits()["corp"])
        one.hears(corp)
        self.assertIn("does not know the new CA yet", one.waits()["corp"])
        done, refused = corp.takes(one)
        self.assertEqual((len(done), refused), (1, []))
        self.assertIn("the new CA of one is known here", done[0])
        e = corp.entry(one)
        self.assertEqual((e["ca"], e["ca_was"]), (new, certs.first_cert(old)))
        self.assertRegex(e["ca_since"], r"^\d{4}-\d\d-\d\d$")
        one.hears(corp)
        self.assertNotIn("corp", one.waits())
        for trusted in (old, new):                                      # what web sends, to devices of corp with either
            self.assertTrue(verify(trusted, one.text("hosts", "web.home", "fullchain.pem")))
        self.rotate(one, finish=True)
        self.assertIn("the one before is forgotten", corp.takes(one)[0][0])
        self.assertEqual((corp.entry(one)["ca"], corp.entry(one)["ca_was"]), (new, None))
        self.assertEqual(corp.takes(one), ([], []))
        self.assertTrue(verify(corp.entry(one)["ca"], one.text("hosts", "web.home", "fullchain.pem")))

    def test_an_undone_rotation_brings_the_ca_before_back(self):
        one, corp = self.one, self.corp
        old = certs.first_cert(one.text("kiwiCA.pem"))
        self.rotate(one)
        corp.takes(one)
        self.rotate(one, undo=True)
        done, refused = corp.takes(one)
        self.assertIn("went back to the CA it had", done[0])
        self.assertEqual((corp.entry(one)["ca"], corp.entry(one)["ca_was"], refused), (old, None, []))

    def test_undone_and_begun_again_before_the_linked_network_heard_of_it(self):
        one, corp = self.one, self.corp
        old = certs.first_cert(one.text("kiwiCA.pem"))
        self.rotate(one)
        corp.takes(one)
        first = corp.entry(one)["ca"]
        self.rotate(one, undo=True)
        self.rotate(one)                    # (another kind of key, say)
        new = certs.first_cert(one.text("kiwiCA.pem"))
        self.assertNotIn(new, (old, first))
        self.assertEqual(corp.takes(one)[1], [])
        self.assertEqual((corp.entry(one)["ca"], corp.entry(one)["ca_was"]), (new, old))
        one.hears(corp)
        self.assertNotIn("corp", one.waits())
        self.assertTrue(verify(corp.trusts_of(one), one.text("hosts", "web.home", "fullchain.pem")))

    def test_a_link_file_made_during_a_rotation_knows_both(self):
        one, corp = self.one, self.corp
        self.rotate(one)
        old = certs.first_cert(one.text("kiwiCA.old.pem"))
        corp.link(one)                                                  # the link file has kiwiCA.pem: both CAs
        done, refused = corp.takes(one)
        self.assertEqual(refused, [])
        self.assertNotIn("is over", " ".join(done))
        self.assertEqual(corp.entry(one)["ca_was"], old)
        self.rotate(one, undo=True)
        corp.takes(one)
        self.assertEqual(corp.entry(one)["ca"], old)

    def test_renewing_a_link_during_rotation_keeps_the_date_and_both_cas(self):
        one, corp = self.one, self.corp
        self.rotate(one)
        corp.takes(one)
        before = corp.entry(one)
        self.assertTrue(before["ca_since"])
        self.assertTrue(before["ca_was"])
        corp.link(one)
        self.assertEqual(corp.entry(one), before)
        self.assertEqual(corp.takes(one), ([], []))

    def test_a_network_away_until_finish_drops_the_old_ca_from_its_link_file(self):
        one, corp = self.one, self.corp
        self.rotate(one)
        corp.link(one)
        self.assertEqual(len(certs.certificates(corp.entry(one)["ca"])), 2)
        self.rotate(one, finish=True)
        self.assertEqual(corp.takes(one)[1], [])
        self.assertEqual(corp.trusts_of(one), one.text("kiwiCA.pem"))
        self.assertEqual(corp.takes(one), ([], []))

    def test_the_certificates_each_signed_for_the_other_follow(self):
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        for a, b in ((one, two), (two, one)):                           # linked: signed without a file to send back
            self.assertTrue(verify(b.text("kiwiCA.pem"), a.shows(b)))
            self.assertEqual(sorted(certs.cert_names(a.shows(b))), ["*.web.%s.home" % a.name, "web.%s.home" % a.name])
        before, old = two.shows(one), one.text("kiwiCA.pem")
        stamp = {f: util.read_text(os.path.join(one.ca, "linked", "two", f)) for f in ("web.pem",)}
        self.settle((one, two), (two, one))
        self.assertEqual(stamp["web.pem"], util.read_text(os.path.join(one.ca, "linked", "two", "web.pem")))   # not signed again
        self.rotate(one)
        one.hears(two)
        self.assertIn("does not know the new CA yet", one.waits()["two"])
        two.takes(one)                                                  # the CA; the certificate is still to be signed
        self.assertEqual(two.shows(one), before)
        self.assertTrue(verify(one.text("kiwiCA.pem"), two.shows(one)))     # one's devices trust both meanwhile
        one.hears(two)
        self.assertEqual(one.waits()["two"], "a linked network whose web has a certificate from the old CA")
        self.settle((one, two), (two, one))
        one.hears(two)
        self.assertNotIn("two", one.waits())
        for trusted in (old, certs.first_cert(one.text("kiwiCA.pem"))):
            self.assertTrue(verify(trusted, two.shows(one)))
        self.rotate(one, finish=True)
        self.assertTrue(verify(one.text("kiwiCA.pem"), two.shows(one)))     # at once, before two hears of it
        self.settle((one, two), (two, one))
        self.assertTrue(verify(one.text("kiwiCA.pem"), two.shows(one)))
        self.assertEqual(len(certs.certificates(two.shows(one))), 2)

    def test_a_rotation_is_not_finished_while_a_linked_network_is_behind(self):
        one, corp = self.one, self.corp
        self.rotate(one)
        with self.assertRaisesRegex(KiwiError, "not finished: it waits for corp .a linked network that has not answered"):
            self.rotate(one, finish=True, waits=linkinfo.waits(one.fleet, one.heard))
        linkinfo.keep(one.heard, "corp", None, 1)
        self.assertIn("give it a new link file, then skip it", one.waits()["corp"])   # too long for a report: not taken for a yes
        federation.set_ca(corp.dir, "one", "", None)                    # it never had this network's CA: nothing to lose
        one.hears(corp)
        self.assertNotIn("corp", one.waits())

    def test_the_rotation_waits_until_their_machines_show_the_new_certificates(self):
        """What their control node holds is on no machine yet: the ones that were off, or have not restarted their web server, count
        as they report."""
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        old = two.shows(one)
        two.reports(web=old, gate=None)
        self.rotate(one)
        self.settle((one, two), (two, one))
        self.assertNotEqual(certs.first_cert(two.shows(one)), certs.first_cert(old))       # it is there, and web shows the old one
        one.hears(two)
        self.assertEqual(one.waits()["two"], "a linked network whose web has a certificate from the old CA")
        two.reports(web=two.shows(one))
        one.hears(two)
        self.assertNotIn("two", one.waits())
        os.remove(os.path.join(os.path.dirname(two.heard), "reports", "web.txt"))           # not heard of since their control node's restart
        one.hears(two)
        self.assertIn("two", one.waits())
        two.reports(web=None)                                                               # it shows them none: nothing to lose
        one.hears(two)
        self.assertNotIn("two", one.waits())
        two.reports(web=one.text("kiwiCA.pem"))                                             # another one than is held for them
        one.hears(two)
        self.assertIn("two", one.waits())

    def test_without_a_control_node_a_machine_shows_it_once_it_was_applied(self):
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        self.rotate(one)
        self.settle((one, two), (two, one))
        came = os.path.getmtime(os.path.join(two.ca, "hosts", "web.home", "alias-one.pem"))
        for at, waits in ((came - 60, True), (came + 60, False)):
            write(os.path.join(two.dir, ".kiwi-state.json"), json.dumps({"applied": {"web": at}}))
            one.hears(two)
            self.assertEqual("two" in one.waits(), waits)

    def test_many_machines_follow_one_another(self):
        """More than one report holds: some at a time, the next ones when these are taken."""
        one, two = self.one, self.two
        two.machines("db", "mail", "wiki")
        for n in (one, two):
            n.reports(gate=None)
        with mock.patch.object(linkinfo, "ROOM", 4000):                 # (two requests of RSA-4096, or two certificates)
            for begin in (lambda: None, lambda: self.rotate(one)):
                begin()
                said, rounds = [], 0
                while one.takes(two)[0] or two.takes(one)[0] or not said:
                    rounds += 1
                    self.assertLess(rounds, 12)
                    said.append((len(two.tells()["one"]["requests"]), len(one.tells()["two"]["signed"])))
                self.assertGreater(rounds, 2)
                self.assertTrue(all(max(x) <= 3 for x in said), said)
                now = certs.first_cert(one.text("kiwiCA.pem"))
                for m in ("web", "db", "mail", "wiki"):
                    self.assertTrue(certs.signed_by(two.text("hosts", m + ".home", "alias-one.pem"), now), m)
                self.assertEqual((two.tells()["one"]["requests"], one.tells()["two"]["signed"]), ({}, {}))     # nothing left to say
        self.assertEqual(linkinfo.heard(one.heard, "two")["machines"], ["db", "mail", "web", "wiki"])

    def test_what_a_thousand_machines_say_fits_into_a_report(self):
        """RSA-4096 on both sides, every machine missing its certificate: the marks of all, and as many certificates as there is room for."""
        one = self.one
        names = ["a-machine-with-a-long-name-of-forty-%04d" % i for i in range(linkinfo.MACHINES)]
        more = {n: ["app-%02d" % i for i in range(20)] for n in names}
        pem = "-----BEGIN CERTIFICATE-----\n" + "A" * 2400 + "\n-----END CERTIFICATE-----\n"
        texts = dict.fromkeys(names, pem)
        with mock.patch.object(linkinfo, "_machines", lambda fleet: dict.fromkeys(names)), \
                mock.patch.object(linkinfo, "_missing", lambda *a: texts), mock.patch.object(linkinfo, "held", lambda *a: texts), \
                mock.patch.object(linkinfo, "signed", lambda *a: texts), \
                mock.patch.object(linkinfo, "services", lambda *a: more), \
                mock.patch.object(linkinfo, "_serves", lambda *a: {n: "0" * 16 for n in names}):
            said = linkinfo.tell(one.fleet, "two", federation.partners(one.dir)["two"])
        self.assertLessEqual(len(base64.b64encode(json.dumps(said).encode())), 300000)
        self.assertEqual((len(said["machines"]), len(said["has"]), len(said["serves"])), (1000, 1000, 1000))
        self.assertTrue(said["requests"])
        self.assertEqual(said["services"], {n: more[n] for n in said["requests"]})      # each request with its names
        alone = len(json.dumps(said["requests"])) + len(json.dumps(said["services"]))
        self.assertLessEqual(alone, linkinfo.ROOM + 100)

    # ---- what is not taken ----
    def test_only_a_ca_the_known_one_vouches_for_is_taken(self):
        one, corp = self.one, self.corp
        held = corp.entry(one)["ca"]
        foreign = os.path.join(self.tmp, "foreign")
        certs.ensure_ca(foreign, name_constraints=["home"], key_type="ecdsa-p256")
        other = util.read_text(os.path.join(foreign, "kiwiCA.pem"))
        self.rotate(one)
        new, cross = certs.first_cert(one.text("kiwiCA.pem")), one.text("kiwiCA.cross.pem")
        self.assertEqual(linkinfo.next_ca(held, None, new, cross)[0], new)
        for ca, x in ((other, ""), (other, other), (other, cross), (new, ""), (new, other)):
            self.assertIsNone(linkinfo.next_ca(held, None, ca, x))
        # a certificate the known CA gave a machine is no CA's: its key vouches for nothing
        key = os.path.join(one.ca, "hosts", "web.home", "privkey.pem")
        mine = os.path.join(self.tmp, "mine.pem")
        subprocess.run(["openssl", "req", "-x509", "-new", "-key", key, "-subj", "/CN=kiwiCA", "-days", "9", "-out", mine,
                        "-addext", "nameConstraints=critical,permitted;DNS:.home"], check=True, capture_output=True)
        leaf = os.path.join(self.tmp, "leaf.pem")
        write(leaf, certs.sign_for(os.path.join(self.net("one").ca), key, ["web.home"]))
        self.assertTrue(certs.signed_by(util.read_text(leaf), one.text("kiwiCA.pem")))
        self.assertIsNone(linkinfo.next_ca(one.text("kiwiCA.pem"), None, util.read_text(mine), util.read_text(leaf)))
        # one that may sign more names than the known one
        wide = os.path.join(self.tmp, "wide")
        shutil.copytree(self.net("corp").ca, wide)
        certs.begin_rotation(wide, "ecdsa-p256", name_constraints=["corp", "bank"])
        wide_new, wide_x = (util.read_text(os.path.join(wide, n)) for n in ("kiwiCA.pem", "kiwiCA.cross.pem"))
        self.assertIsNone(linkinfo.next_ca(corp.text("kiwiCA.pem"), None, wide_new, wide_x))
        # and it is said, once per kind: nothing changes here
        got = dict(linkinfo._clean({}), ca=other)
        self.assertEqual(linkinfo.take(corp.fleet, "one", got), ([], [linkinfo.OTHER % "one"]))
        self.assertEqual(corp.entry(one)["ca"], held)

    def test_what_a_linked_network_says_is_only_certificates(self):
        got = linkinfo._clean({"ca": 7, "cross": "x", "signed": {"web": "-----BEGIN CERTIFICATE-----\n", "../x": "-----BEGIN CERTIFICATE-----",
                                                                "big": "-----BEGIN CERTIFICATE-----" + "A" * 40000}, "requests": ["web"],
                               "has": None, "serves": {"web": 7}, "machines": {}, "trusts": "a" * 99, "chain": None})
        self.assertEqual((got["ca"], got["cross"], got["chain"], list(got["signed"]), got["requests"], got["machines"], got["has"], got["serves"], len(got["trusts"])),
                         ("", "", "", ["web"], {}, None, {}, {"web": "7"}, 64))
        self.assertEqual(linkinfo.said(b"link_info=two !!\nlink_info=two WzFd\nlink_info=two -\nxlink_info=two e30=\n"), [("two", None)])
        many = linkinfo._clean({"requests": {"m%d" % i: "-----BEGIN CERTIFICATE REQUEST-----" for i in range(1999)}})
        self.assertEqual(len(many["requests"]), linkinfo.MACHINES)

    def test_a_certificate_nginx_would_not_start_with_is_not_taken(self):
        one, two = self.one, self.two
        one.takes(two)
        got = two.hears(one)
        good = got["signed"]["web"]
        weak = os.path.join(self.tmp, "weak.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-subj", "/CN=x", "-days", "9", "-keyout", os.devnull,
                        "-out", weak], check=True, capture_output=True)
        for signed, chain in ((good, util.read_text(weak)), (one.text("hosts", "web.home", "cert.pem"), got["chain"])):
            done, refused = linkinfo.take(two.fleet, "one", dict(got, signed={"web": signed}, chain=chain))
            self.assertEqual((len(refused), [x for x in done if "one signed" in x]), (1, []))
        self.assertIn("a web server would not start with it",
                      linkinfo.take(two.fleet, "one", dict(got, signed={"web": good}, chain=util.read_text(weak)))[1][0])
        self.assertIn("no certificate in it", linkinfo.take(two.fleet, "one", dict(got, signed={"web": "-----BEGIN CERTIFICATE-----"}))[1][0])
        self.assertFalse(os.path.exists(linkinfo.alias_path(two.fleet, "one", "web")))
        self.assertIn("one signed what its devices call web", linkinfo.take(two.fleet, "one", got)[0][0])

    def test_the_names_signed_for_a_linked_network_are_only_its_own(self):
        one, two = self.one, self.two
        got = one.hears(two)
        linkinfo.take(one.fleet, "two", got)
        self.assertEqual(sorted(certs.cert_names(os.path.join(one.ca, "linked", "two", "web.pem"))), ["*.web.two.home", "web.two.home"])
        self.assertEqual(linkinfo.take(one.fleet, "corp", dict(got, trusts=""))[0], [])     # a network with its own domain: none
        self.assertFalse(os.path.isdir(os.path.join(one.ca, "linked", "corp")))
        linkinfo.take(one.fleet, "two", dict(got, requests={}, machines=[]))                # a machine it has no more
        self.assertEqual(os.listdir(os.path.join(one.ca, "linked", "two")), [])
        data = yaml.safe_load(util.read_text(os.path.join(one.dir, "federation.yaml")))
        del data["two"]
        write(os.path.join(one.dir, "federation.yaml"), yaml.safe_dump(data))
        self.assertEqual(linkinfo.forget(one.fleet), ["two"])
        self.assertFalse(os.path.isdir(os.path.join(one.ca, "linked", "two")))

    def test_the_names_of_apps_named_for_themselves_are_signed_too(self):
        """cloud.home is cloud.one.home for a linked network of this domain, once it may reach something on that machine."""
        one, two = self.one, self.two
        crt = os.path.join(one.ca, "hosts", "web.home", "cert.pem")
        certs.ensure_host_cert(one.ca, "web.home", aliases=["web.one.home"], names=["cloud.home", "vault.old.home", "cloud.one.home"])
        self.assertIn("cloud.home", certs.cert_names(crt))
        self.settle((one, two), (two, one))
        base = ["*.web.one.home", "web.one.home"]
        self.assertEqual(sorted(certs.cert_names(one.shows(two))), base)
        self.assertEqual(one.tells()["two"]["services"], {})            # nothing shared there: not even the app's name
        federation.set_share(one.dir, "two", ["cloud.web"])
        self.assertEqual(one.tells()["two"]["services"], {"web": ["cloud", "vault.old"]})
        self.assertEqual(list(one.tells()["two"]["requests"]), ["web"])
        self.settle((one, two), (two, one))
        self.assertEqual(sorted(certs.cert_names(one.shows(two))), sorted(base + ["cloud.one.home", "vault.old.one.home"]))
        self.assertTrue(verify(two.text("kiwiCA.pem"), one.shows(two)))
        self.assertEqual(one.tells()["two"]["requests"], {})
        # an app more
        certs.ensure_host_cert(one.ca, "web.home", names=["cloud.home", "vault.old.home", "paste.home"])
        self.settle((one, two), (two, one))
        self.assertIn("paste.one.home", certs.cert_names(one.shows(two)))
        # a name of two labels below the machine: the wildcard has one label only
        certs.ensure_host_cert(one.ca, "web.home", names=["docs.team.web.home", "docs.web.home"])
        self.assertEqual(linkinfo.services(one.fleet), {"web": ["docs.team.web"]})
        # one machine's own certificate is damaged: the others' names and every request go on
        one.machines("db")
        certs.ensure_host_cert(one.ca, "db.home", names=["wiki.home"])
        write(crt, "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
        self.assertEqual(linkinfo.services(one.fleet), {"db": ["wiki"]})
        self.assertEqual(list(one.tells()["two"]["requests"]), ["db"])

    def test_a_linked_network_on_an_earlier_release(self):
        """It signs a machine's two names and says no `services`: its certificate counts, and it is not asked for the names again and again."""
        one, two = self.one, self.two
        for n in (one, two):
            n.reports(gate=None)
        certs.ensure_host_cert(one.ca, "web.home", names=["cloud.home"])
        federation.set_share(one.dir, "two", ["cloud.web"])
        early = lambda net, other: {k: v for k, v in net.tells()[other.name].items() if k != "services"}        # noqa: E731
        def hears(a, b, old):
            linkinfo.keep(a.heard, b.name, early(b, a) if old else b.tells()[a.name], 1)
            return linkinfo.heard(a.heard, b.name)
        hears(one, two, True)
        self.assertEqual(list(one.tells()["two"]["requests"]), ["web"])             # it has none yet
        linkinfo.take(two.fleet, "one", dict(hears(two, one, False), services={}))
        linkinfo.take(one.fleet, "two", hears(one, two, True))
        self.assertEqual(sorted(certs.cert_names(one.shows(two))), ["*.web.one.home", "web.one.home"])
        self.assertEqual((one.tells()["two"]["requests"], one.tells()["two"]["services"]), ({}, {}))
        hears(one, two, False)                                                      # now it is on this release
        self.assertEqual((list(one.tells()["two"]["requests"]), one.tells()["two"]["services"]), (["web"], {"web": ["cloud"]}))

    def test_a_certificate_that_runs_out_goes_before_names_that_lack(self):
        one, two = self.one, self.two
        one.machines("db", "mail", "zz")
        for n in (one, two):
            n.reports(gate=None)
        self.settle((one, two), (two, one))
        for m in ("db", "mail", "web"):
            certs.ensure_host_cert(one.ca, m + ".home", names=["app-%s.home" % m])
        federation.set_share(one.dir, "two", ["x.db", "x.mail", "x.web", "x.zz"])
        kept, late = certs.kept, linkinfo.alias_path(one.fleet, "two", "zz")
        with mock.patch.object(certs, "kept", lambda p, *a, **kw: p != late and kept(p, *a, **kw)):
            self.assertEqual(list(one.tells()["two"]["requests"]), ["zz", "db", "mail", "web"])
            with mock.patch.object(linkinfo, "ROOM", 2000):
                said = one.tells()["two"]
                self.assertEqual(list(said["requests"]), ["zz"])
                self.assertEqual(said["services"], {})
        with mock.patch.object(linkinfo, "ROOM", 2000):         # the rest one after the other, each with its names
            self.settle((one, two), (two, one))
        for m in ("db", "mail", "web"):
            self.assertIn("app-%s.one.home" % m, certs.cert_names(one.text("hosts", m + ".home", "alias-two.pem")))

    def test_a_linked_network_gets_names_under_its_own_outside_name_only(self):
        one, two = self.one, self.two
        got = one.hears(two)
        evil = ["cloud", "x,DNS:web.home", "a\nsubjectAltName=DNS:web.home", "*.web", "web.home.", "", "A.b", "a.b.c.d", 7, ["x"], "-a", "x" * 64]
        clean = linkinfo._clean(dict(got, services={"web": evil, "no.label": ["a"], "gate": "abc", 5: ["a"]}))["services"]
        self.assertEqual(clean, {"web": ["cloud"]})
        self.assertEqual(linkinfo._clean(dict(got, services=["web"]))["services"], {})
        self.assertEqual(len(linkinfo._clean({"services": {"web": ["n%d" % i for i in range(500)]}})["services"]["web"]), linkinfo.SERVICES)
        linkinfo.take(one.fleet, "two", dict(got, services=clean))
        names = certs.cert_names(os.path.join(one.ca, "linked", "two", "web.pem"))
        self.assertEqual(sorted(names), ["*.web.two.home", "cloud.two.home", "web.two.home"])

    # ---- a cut between any two steps ----
    def fine(self, a, b):
        """The devices of both reach the other one's web, with what each trusts and each web sends now."""
        self.assertTrue(verify(a.text("kiwiCA.pem"), b.shows(a)), "%s's devices, %s's web" % (a.name, b.name))
        self.assertTrue(verify(b.text("kiwiCA.pem"), a.shows(b)), "%s's devices, %s's web" % (b.name, a.name))
        for x, y in ((a, b), (b, a)):
            self.assertTrue(verify(x.trusts_of(y), y.text("hosts", "web.home", "fullchain.pem")), "%s knows %s's CA" % (x.name, y.name))

    def copies(self, name):
        """This state of the networks, kept: each cut starts from it."""
        kept = os.path.join(os.path.dirname(self.tmp), name)
        shutil.rmtree(kept, ignore_errors=True)
        shutil.copytree(self.tmp, kept)

        def back():
            shutil.rmtree(self.tmp)
            shutil.copytree(kept, self.tmp)
        return back

    def test_a_cut_while_the_linked_network_takes_the_new_ca(self):
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        self.rotate(one)
        one.takes(two)
        back, n = self.copies("taking"), 0
        while True:
            n += 1
            back()
            got = two.hears(one)
            cut = cut_at(n)
            with cut:
                linkinfo.take(two.fleet, "one", got)
            whole = cut.state["n"] < n
            self.fine(one, two)
            self.settle((one, two), (two, one))                         # after the start it hears the same again
            self.fine(one, two)
            one.hears(two)
            self.assertNotIn("two", one.waits())
            if whole:
                break
        self.assertGreater(n, 2)

    def test_a_cut_while_the_rotating_network_begins_or_signs(self):
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        back = self.copies("beginning")
        for step in ("begin", "sign"):
            n = 0
            while True:
                n += 1
                back()
                if step == "sign":
                    self.rotate(one)
                    two.takes(one)                                      # (it asks for certificates from the CA it knows)
                    got = one.hears(two)
                cut = cut_at(n)
                with cut:
                    self.rotate(one) if step == "begin" else linkinfo.take(one.fleet, "two", got)
                two.takes(one)                                          # the linked network goes on hearing it
                self.fine(one, two)
                if step == "begin" and cut.state["n"] >= n and certs.under_way(one.ca):
                    self.rotate(one, undo=True)                         # as rotate-ca-vpn.md has it: back, then begin again
                    self.settle((one, two), (two, one))
                    self.fine(one, two)
                if not certs.under_way(one.ca):
                    self.rotate(one)
                self.settle((one, two), (two, one))
                self.fine(one, two)
                one.hears(two)
                self.assertNotIn("two", one.waits())
                if cut.state["n"] < n:
                    break
            self.assertGreater(n, 1)

    def test_a_cut_while_the_rotation_finishes(self):
        one, two = self.one, self.two
        self.settle((one, two), (two, one))
        self.rotate(one)
        self.settle((one, two), (two, one))
        back, n = self.copies("finishing"), 0
        while True:
            n += 1
            back()
            cut = cut_at(n)
            with cut:
                self.rotate(one, finish=True)
            two.takes(one)
            self.fine(one, two)
            if certs.under_way(one.ca):
                self.rotate(one, finish=True)
            self.assertFalse(os.path.exists(os.path.join(one.ca, "kiwiCA.old.key")), "cut %d: the old CA's key is still there" % n)
            self.settle((one, two), (two, one))
            self.fine(one, two)
            self.assertIsNone(two.entry(one)["ca_was"])
            if cut.state["n"] < n:
                break
        self.assertGreater(n, 3)

    def test_a_new_ca_names_the_networks_that_need_it(self):
        said = []
        rotate.ca(self.one.fleet, say=said.append)
        self.assertIn("linked networks (corp, two)", "\n".join(said))


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestTheControlNodeHears(Base):
    """The master's report brings what a linked network said; the loop takes it, keeps it encrypted and says so."""

    def setUp(self):
        super().setUp()
        from kiwiserver import control as controlmod
        self.f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}, domain="corp"), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master()}, "ctl": {"role": "bare"}}})
        self.far = os.path.join(self.tmp, "far")
        certs.ensure_ca(self.far, name_constraints=["home"], key_type="ecdsa-p256")
        certs.ensure_ca(os.path.join(self.tmp, "secrets", "ca"), name_constraints=["corp"], key_type="ecdsa-p256")
        federation.write(self.tmp, "one", {"endpoint": "192.0.2.1", "public_key": KEY, "mesh": "10.12.0.0/16", "domain": "home",
                                           "dns": "10.12.0.1", "ca": util.read_text(os.path.join(self.far, "kiwiCA.pem"))}, our_name="corp")
        for p in (mock.patch.object(controlmod.Control, "locked", lambda c: False),
                  mock.patch.object(controlmod.Control, "fleet_info", lambda c, fresh=False: {"domain": "corp", "hosts": [
                      {"name": "gate", "role": "master"}, {"name": "ctl", "role": "bare"}]})):
            p.start()
            self.addCleanup(p.stop)
        self.c = controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: 1_800_000_000.0)
        self.kept = []
        self.c.store.sync = lambda *a, **k: self.kept.append("sealed")
        self.c.save_fleet = lambda *a, **k: self.kept.append("fleet")

    def body(self, **said):
        return ("now=1\nlink_info=one %s\n" % base64.b64encode(json.dumps(said).encode()).decode()).encode()

    def test_the_masters_report_is_taken_and_no_other_machines(self):
        certs.begin_rotation(self.far, "ecdsa-p256", name_constraints=["home"])
        new, cross = certs.first_cert(util.read_text(os.path.join(self.far, "kiwiCA.pem"))), util.read_text(os.path.join(self.far, "kiwiCA.cross.pem"))
        self.c._links_heard("ctl", self.body(ca=new, cross=cross))
        self.assertEqual(self.c.links_tick(), [])
        with self.c.lock:                                               # a job has the network: it waits, and is not lost
            self.c._links_heard("gate", self.body(ca=new, cross=cross))
            self.assertEqual(self.c.links_tick(), [])
        self.assertEqual(self.c.links_tick(), ["one"])
        self.assertEqual(self.kept, ["fleet", "sealed"])
        self.assertEqual(federation.partners(self.tmp)["one"]["ca"], new)
        self.assertIn("the new CA of one is known here", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        self.assertEqual(self.c.links_tick(), [])                       # nothing heard since
        self.c._links_heard("gate", self.body(ca=new, cross=cross))
        self.assertEqual((self.c.links_tick(), len(self.kept)), ([], 2))        # the same again: nothing is written
        cas = self.c.partner_cas()["one"]
        self.assertEqual((cas["offered"], cas["other"], cas["pem"]), (True, False, new))
        self.assertRegex(cas["since"], r"^\d{4}-")

    def test_one_that_changes_all_the_time_does_not_write_the_store_each_time(self):
        """A linked network whose master says "ended" and is back, every minute (review of 2.448.0, 29 Dec 2026): a few writes an hour, and
        what it said last counts in the end: its end is said once, everything else again every ten minutes."""
        now = [1_800_000_000.0]
        self.c.clock = lambda: now[0]
        # (the machines' pieces are made within the minute, as in a network: here one lasted several of these minutes, and wrote the store too)
        publish = self.c.publish
        self.c.publish = lambda wait=True: publish(wait=True)
        last = {True: self.body(ended=True), False: self.body(trusts="a")}

        def ended():
            return bool(federation.partners(self.tmp)["one"].get("ended"))
        for minutes in (45, 46):                            # (its last word: the end, and that it is there again)
            self.kept.clear()
            for n in range(minutes):
                self.c._links_heard("gate", last[n % 2 == 0])
                self.c.links_tick()
                now[0] += 60
            self.assertLessEqual(self.kept.count("sealed"), self.c.LINKS_AN_HOUR + 1)
            if minutes % 2:
                self.assertTrue(ended())
                now[0] += 3600
        self.assertTrue(ended())                            # (not taken yet: too much within the hour)
        for name in ("the loop goes on", "the control node started anew: its memory is empty"):
            with self.subTest(name):
                if "anew" in name:
                    self.c._links_heard("gate", last[True])
                    self.c.links_tick()
                    self.assertTrue(ended())
                    self.c._links_took, self.c._links_new = {}, set()
                for _ in range(7):
                    now[0] += 600
                    self.c._links_heard("gate", last[False])
                    self.c.links_tick()
                self.assertFalse(ended())

    def test_what_it_did_not_take_at_the_limit_comes_with_the_next_report(self):
        """The same for its CA, and another linked network is not held back."""
        now = [1_800_000_000.0]
        self.c.clock = lambda: now[0]
        self.c._links_took = {"one": [now[0]] * self.c.LINKS_AN_HOUR}
        certs.begin_rotation(self.far, "ecdsa-p256", name_constraints=["home"])
        new, cross = certs.first_cert(util.read_text(os.path.join(self.far, "kiwiCA.pem"))), util.read_text(os.path.join(self.far, "kiwiCA.cross.pem"))
        for minutes, takes in ((0, []), (50, []), (10, ["one"])):
            now[0] += minutes * 60
            self.c._links_heard("gate", self.body(ca=new, cross=cross))
            self.assertEqual(self.c.links_tick(), takes)
        self.assertEqual(federation.partners(self.tmp)["one"]["ca"], new)

    def test_a_refusal_stays_while_nothing_more_is_taken(self):
        other = os.path.join(self.tmp, "other")
        certs.ensure_ca(other, name_constraints=["home"], key_type="ecdsa-p256")
        body = self.body(ca=util.read_text(os.path.join(other, "kiwiCA.pem")))
        self.c._links_heard("gate", body)
        self.c.links_tick()
        self.assertTrue(self.c.partner_cas()["one"]["other"])
        self.c._links_took = {"one": [self.c.clock()] * self.c.LINKS_AN_HOUR}
        self.c._links_heard("gate", body)
        self.c.links_tick()
        self.assertTrue(self.c.partner_cas()["one"]["other"])

    def test_a_ca_nothing_proves_is_said_once_and_asks_for_the_link_file(self):
        from kiwiserver import ui
        other = os.path.join(self.tmp, "other")
        certs.ensure_ca(other, name_constraints=["home"], key_type="ecdsa-p256")
        for _ in range(2):
            self.c._links_heard("gate", self.body(ca=util.read_text(os.path.join(other, "kiwiCA.pem"))))
            self.assertEqual(self.c.links_tick(), [])
        self.assertEqual(util.read_text(os.path.join(self.c.dir, "audit.jsonl")).count("take its link file again"), 1)
        cas = self.c.partner_cas()
        self.assertTrue(cas["one"]["other"])
        text = json.dumps(ui.linked_networks(self.c.federation(), cas))
        self.assertIn("Its CA changed: take its link file again", text)
        self.c._links_heard("gate", self.body(ca=util.read_text(os.path.join(self.far, "kiwiCA.pem"))))
        self.c.links_tick()
        self.assertFalse(self.c.partner_cas()["one"]["other"])

    def test_the_masters_pieces_are_made_anew_when_something_else_was_heard(self):
        made = []
        self.c.publish = lambda *a, **k: made.append(self.c._pieces_stamp)
        self.c._pieces_stamp = "as it was"
        for name, body, times in (("gate", b"now=1\n", 0), ("gate", self.body(trusts="a"), 1), ("gate", self.body(trusts="a"), 1),
                                  ("gate", self.body(trusts="b"), 2), ("ctl", b"alias_cert=" + b"a" * 64 + b"\n", 3),
                                  ("ctl", b"alias_cert=" + b"a" * 64 + b"\n", 3), ("ctl", b"now=1\n", 4)):
            self.c._links_heard(name, body)
            self.c.links_tick()
            self.assertEqual(made, [None] * times, body)

    def test_the_rotation_waits_for_it_on_the_page_and_in_the_command(self):
        rotate.ca(self.f, say=lambda *a: None)
        self.assertIn("one", [w["name"] for w in self.c.rotation_steps()["ca"]["waits"]])
        new = rotate.new_ca_print(self.f)
        ca = self.c.rotation_steps()["ca"]
        self.assertEqual(ca["linked"], ["one"])
        # it is left out, for good or until it takes a new link file: from the page (Skip) and the command line
        from kiwiserver import ui
        page = json.dumps(ui.rotate_keys({"side": "page"}, {"ca": dict(ca, under_way=True, begun="2026-12-22")}), ensure_ascii=False)
        self.assertIn('"do": "rotate:ca:skip:one"', page)
        job = ui.rotate_job("ca:skip:one")
        self.assertEqual(self.c.argv("rotate-ca", [], job["fields"]["at"], "")[1:], ["rotate", self.c.fleet_path] + job["argv"])
        with self.assertRaisesRegex(KiwiError, "nobody is no linked network .one"):
            rotate.ca_skip(self.f, ["nobody"])
        kept = json.dumps(rotate.load(self.f))
        from kiwiserver import cli
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "ctl"}), mock.patch.object(util, "say", lambda *a, **k: None):
            self.assertFalse(cli.main(["rotate", self.f.path] + job["argv"]))
        self.assertNotIn("one", [w["name"] for w in self.c.rotation_steps()["ca"]["waits"]])
        write(os.path.join(self.tmp, "secrets", "rotation.json"), kept)
        self.assertIn("one", [w["name"] for w in self.c.rotation_steps()["ca"]["waits"]])
        self.c._links_heard("gate", self.body(trusts=new))
        self.assertNotIn("one", [w["name"] for w in self.c.rotation_steps()["ca"]["waits"]])


    def test_the_masters_pieces_say_it(self):
        """The master's VPN server gets what each linked network is told (kiwi-modules' vpn-server 1.11.0)."""
        from kiwiserver import cli
        import argparse
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=self.f.path, roles_dir=None))
        r = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms)
        gate = fleet.hosts["gate"]
        files = r.bundle(gate, r.prepare(gate)).files
        self.assertEqual(gate.module_settings["vpn-server"]["link_info"], linkinfo.told(self.f))
        rows = json.loads(files["km-vpn-server/fed-link/fed-link.json"][0])
        self.assertEqual([(x["name"], x["at"], x["tell"]) for x in rows], [("one", "10.12.0.1", linkinfo.told(self.f)["one"])])


class TestTheReportCarriesIt(unittest.TestCase):
    """facts.sh asks the master's fed-link: what a linked network says goes whole into the report when it is new, then
    every ten minutes."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        begin = facts.PROBE.index("    # and what each linked network's master says over the link")
        part = facts.PROBE[begin:facts.PROBE.index('"$rt" ps -a --format', begin)]
        os.makedirs(os.path.join(self.t, "stack", "km-vpn-server", "fed-link"))
        write(os.path.join(self.t, "stack", "km-vpn-server", "fed-link", "fed-link.json"), "[]")
        write(os.path.join(self.t, "rt"), "#!/bin/sh\ncat %s/said\n" % self.t)
        os.chmod(os.path.join(self.t, "rt"), 0o755)
        self.script = ("kv() { printf '%%s=%%s\\n' \"$1\" \"$2\"; }\nrt=%s/rt STACK_DIR=%s/stack\n" % (self.t, self.t)
                       + part.replace("/run/kiwi-server/links", self.t + "/links"))

    def test_a_machine_says_which_certificate_its_web_server_has(self):
        begin = facts.PROBE.index("    # the certificates its nginx shows linked networks' devices")
        part = facts.PROBE[begin:facts.PROBE.index("    # the local AI", begin)]
        ca = os.path.join(self.t, "ca")
        certs.ensure_ca(ca, key_type="ecdsa-p256")
        write(os.path.join(self.t, "said"), util.read_text(os.path.join(ca, "kiwiCA.pem")))
        script = ("kv() { printf '%%s=%%s\\n' \"$1\" \"$2\"; }\nrt=%s/rt STACK_DIR=%s/stack STACK_PREFIX=kn\n" % (self.t, self.t)) + part
        self.assertEqual(subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout, "")        # it has none
        write(os.path.join(self.t, "stack", "kn-nginx", "alias-fullchain.pem"), "x")
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual((linkinfo.SERVES.findall(r.stdout), r.stderr), ([linkinfo.mark(util.read_text(os.path.join(ca, "kiwiCA.pem")))], ""))
        write(os.path.join(self.t, "stack", "kn-nginx", "alias-10.9.255.2.pem"), "x")       # one for each linked network of this one's domain
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual((len(linkinfo.SERVES.findall(r.stdout)), r.stderr), (2, ""))
        os.unlink(os.path.join(self.t, "stack", "kn-nginx", "alias-10.9.255.2.pem"))
        write(os.path.join(self.t, "said"), "")                         # the container does not answer: no certificate anybody holds
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(len(linkinfo.SERVES.findall(r.stdout)), 1)

    def says(self, *rows):
        write(os.path.join(self.t, "said"), "".join("%s %s\n" % r for r in rows))
        r = subprocess.run(["bash", "-c", self.script], capture_output=True, text=True)
        self.assertEqual(r.stderr, "")
        return [x[len("link_info="):].split(" ", 1) for x in r.stdout.splitlines()]

    def test_new_then_every_ten_minutes(self):
        self.assertEqual(self.says(("one", "AAAA"), ("two", "BBBB")), [["one", "AAAA"], ["two", "BBBB"]])
        self.assertEqual(self.says(("one", "AAAA"), ("two", "CCCC")), [["two", "CCCC"]])
        old = os.stat(os.path.join(self.t, "links", "one")).st_mtime - 700
        os.utime(os.path.join(self.t, "links", "one"), (old, old))
        self.assertEqual(self.says(("one", "AAAA"), ("two", "CCCC")), [["one", "AAAA"]])
        self.assertEqual(self.says(("../x", "AAAA")), [])

    def test_a_report_stays_within_what_the_control_node_takes(self):
        big = "A" * 200000
        self.assertEqual([(n, len(x)) for n, x in self.says(("one", big), ("two", big), ("three", "A" * 300001))], [("one", 200000), ("three", 1)])
        self.assertEqual([(n, len(x)) for n, x in self.says(("one", big), ("two", big))], [("two", 200000)])


if __name__ == "__main__":
    unittest.main()
