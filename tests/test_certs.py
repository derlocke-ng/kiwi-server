"""Stop at each write to the CA or a machine's certificate, then go on with the same command."""
import contextlib
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import certs, util  # noqa: E402
from kiwiserver.util import KiwiError


class Cut(BaseException):
    pass


def small_keys(openssl):
    """The same OpenSSL calls, with quick keys for the machines too."""
    def run(args, **kw):
        if args[0] == "genrsa":
            args = ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", args[2]]
        elif "rsa:4096" in args:
            args = ["ec" if a == "rsa:4096" else a for a in args] + ["-pkeyopt", "ec_paramgen_curve:P-256"]
        return openssl(args, **kw)
    return run


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class Certificates(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(util, "QUIET", True))
        self.enterContext(mock.patch.object(certs, "_openssl", small_keys(certs._openssl)))
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.ca = os.path.join(self.tmp, "ca")
        self.key, self.pem = certs.ensure_ca(self.ca, key_type="ecdsa-p256")
        self.old = util.read_text(self.pem)
        self.host = "fig.home"
        self.label = self.host + ".netboot"
        self.machine = certs.ensure_host_cert(self.ca, self.host)
        self.keys = {self.machine: util.read_bytes(self.machine[0])}

    def netboot(self):
        self.other = certs.ensure_names_cert(self.ca, self.label, ["10.1.1.1"])
        self.keys[self.other] = util.read_bytes(self.other[0])

    def cuts(self, command, check, undo=False, stopped=None):
        before = os.path.join(self.tmp, "before")
        shutil.copytree(self.ca, before)

        def stop(call):
            def run(*a, **kw):
                nonlocal left
                left -= 1
                if not left:
                    raise Cut
                return call(*a, **kw)
            return run

        for n in range(1, 200):
            shutil.rmtree(self.ca)
            shutil.copytree(before, self.ca)
            left = n
            with self.subTest(call=n):
                try:
                    with contextlib.ExitStack() as stack:
                        for obj, name in ((util, "settle"), (util, "write_text"), (util, "write_bytes"), (os, "unlink"), (certs, "_openssl")):
                            stack.enter_context(mock.patch.object(obj, name, stop(getattr(obj, name))))
                        command()
                except Cut:
                    if stopped:
                        stopped()
                    if undo:
                        # Before the first write there is nothing to undo.
                        if set(os.listdir(self.ca)) != set(os.listdir(before)):
                            certs.undo_rotation(self.ca)
                    else:
                        command()
                    check()
                else:
                    return
        self.fail("the command did not finish")

    def pair(self, pair, own=False):
        key, full = pair
        text = util.read_text(full)
        self.assertTrue(certs.loads(text, key))
        if own:
            self.assertEqual(text, certs.first_cert(text))
        else:
            crt = util.read_text(os.path.join(os.path.dirname(full), "cert.pem"))
            self.assertEqual(text, crt + certs.chain(self.ca))
            self.assertTrue(certs.signed_by(crt, certs.first_cert(util.read_text(self.pem))))

    def state(self, during=False, old=False):
        trusted = certs.certificates(util.read_text(self.pem))
        self.assertEqual(certs.under_way(self.ca), during)
        self.assertEqual(len(trusted), 2 if during else 1)
        self.assertEqual(trusted[0] == self.old, old)
        self.assertTrue(certs.loads(trusted[0], self.key))
        if during:
            self.assertEqual(trusted[1], self.old)
            self.assertTrue(certs.signed_by(certs.chain(self.ca), self.old))
            self.assertTrue(certs.loads(certs.chain(self.ca), self.key))
        else:
            self.assertEqual(certs.chain(self.ca), trusted[0])
        for path in os.listdir(self.ca):
            if os.path.isfile(os.path.join(self.ca, path)) and path != "kiwiCA.key":
                self.assertFalse(path.startswith("kiwiCA.next"), path)
                if during and path == certs.OLD_KEY:
                    self.assertTrue(certs.loads(self.old, os.path.join(self.ca, path)))
                else:
                    self.assertNotIn(b"PRIVATE KEY", util.read_bytes(os.path.join(self.ca, path)), path)
        for pair, key in self.keys.items():
            self.assertEqual(util.read_bytes(pair[0]), key)
            self.pair(pair)

    def begin(self):
        certs.begin_rotation(self.ca, "ecdsa-p256")

    def test_begin(self):
        self.cuts(self.begin, lambda: self.state(during=True))

    def test_undo_a_cut_begin(self):
        self.cuts(self.begin, lambda: self.state(old=True), undo=True)

    def test_undo(self):
        self.begin()
        self.cuts(lambda: certs.undo_rotation(self.ca), lambda: self.state(old=True))

    def test_finish(self):
        self.netboot()
        self.begin()
        new = certs.first_cert(util.read_text(self.pem))
        self.cuts(lambda: certs.finish_rotation(self.ca), self.state)
        self.assertEqual(util.read_text(self.pem), new)

    def test_a_cut_undo_is_never_finished(self):
        """The control node finishes a rotation by itself: after a cut undo that would leave the new CA without its key."""
        self.begin()

        def stopped():
            if certs.loads(self.old, self.key):
                before = util.read_text(self.pem)
                with self.assertRaises(KiwiError):
                    certs.finish_rotation(self.ca)
                self.assertEqual(util.read_text(self.pem), before)
        self.cuts(lambda: certs.undo_rotation(self.ca), lambda: self.state(old=True), stopped=stopped)

    def test_a_cut_finish_is_undone_or_goes_on(self):
        self.begin()
        beside = os.path.join(self.tmp, "beside")

        def stopped():
            shutil.copytree(self.ca, beside)
            try:
                certs.undo_rotation(self.ca)
            except KiwiError as e:
                self.assertRegex(str(e), "finish it again|nothing to undo")
            else:
                self.state(old=True)
            shutil.rmtree(self.ca)
            shutil.move(beside, self.ca)

        def finish():
            if certs.under_way(self.ca):        # (cut after its last step: nothing is left to do)
                certs.finish_rotation(self.ca)
        self.cuts(finish, self.state, stopped=stopped)

    def test_a_ca_of_ones_own_with_what_signed_it(self):
        _, other = certs.ensure_ca(self.ca + "-above", key_type="ecdsa-p256")
        own = self.old + util.read_text(other)
        util.write_text(self.pem, own, 0o644)

        def during():
            trusted = certs.certificates(util.read_text(self.pem))
            self.assertTrue(certs.under_way(self.ca))
            self.assertEqual(trusted[1:], certs.certificates(own))
            self.assertTrue(certs.loads(trusted[0], self.key))
            self.assertTrue(certs.signed_by(certs.chain(self.ca), self.old))
            self.pair(self.machine)

        def undone():
            self.assertFalse(certs.under_way(self.ca))
            self.assertEqual(util.read_text(self.pem), own)
            self.assertEqual(certs.chain(self.ca), self.old)
            self.assertTrue(certs.loads(self.old, self.key))
            self.pair(self.machine)
        self.cuts(self.begin, during)
        shutil.rmtree(os.path.join(self.tmp, "before"))
        self.cuts(lambda: certs.undo_rotation(self.ca), undone)
        self.begin()
        certs.finish_rotation(self.ca)
        self.state()

    def test_a_killed_copy_of_the_old_key(self):
        # A kill, unlike an exception in util._write, leaves the temporary file beside the next writer's.
        self.begin()
        old = os.path.join(self.ca, certs.OLD_KEY)
        shutil.copyfile(old, util.tmp_name(old))
        certs.finish_rotation(self.ca)
        self.state()

    def test_reissue(self):
        full = self.machine[1]
        before = util.read_text(full)

        def stopped():
            # cert.pem is what the renewal check sees. It must not get ahead of what the machine gets.
            if util.read_text(full) == before:
                self.assertEqual(util.read_text(os.path.join(os.path.dirname(full), "cert.pem")), certs.first_cert(before))

        self.cuts(lambda: certs.reissue_all(self.ca), lambda: self.state(old=True), stopped=stopped)

    def test_first_render(self):
        self.ca = os.path.join(self.tmp, "fresh")
        os.mkdir(self.ca)
        self.pem = os.path.join(self.ca, "kiwiCA.pem")

        def check():
            self.assertTrue(certs.loads(util.read_text(self.pem), os.path.join(self.ca, "kiwiCA.key")))
            folder = os.path.join(self.ca, "hosts", self.host)
            self.pair((os.path.join(folder, "privkey.pem"), os.path.join(folder, "fullchain.pem")))

        self.cuts(lambda: certs.ensure_host_cert(self.ca, self.host, key_type="ecdsa-p256"), check)

    def test_machine(self):
        def check():
            self.pair(self.machine)
            self.assertIn("more.home", certs.cert_names(self.machine[1]))
            self.assertEqual(util.read_bytes(self.machine[0]), self.keys[self.machine])
        self.cuts(lambda: certs.ensure_host_cert(self.ca, self.host, names=["more.home"]), check)

    def test_names(self):
        self.netboot()

        def stopped():
            if util.read_bytes(self.other[0]) != self.keys[self.other]:
                self.pair(self.other)

        def check():
            self.pair(self.other)
            self.assertEqual(certs.cert_names(self.other[1]), ["10.1.1.2"])
        self.cuts(lambda: certs.ensure_names_cert(self.ca, self.label, ["10.1.1.2"]), check, stopped=stopped)

    def test_own(self):
        label = self.host + ".onion-services"
        pair = certs.ensure_names_cert(self.ca, label, ["one.onion"], own=True)

        def check():
            self.pair(pair, own=True)
            self.assertEqual(certs.cert_names(pair[1]), ["two.onion"])
        self.cuts(lambda: certs.ensure_names_cert(self.ca, label, ["two.onion"], own=True), check)

    def test_an_onion_certificate_now_signed_by_itself_stays_so(self):
        label = self.host + ".onion-services"
        certs.ensure_names_cert(self.ca, label, ["one.onion"])
        pair = certs.ensure_names_cert(self.ca, label, ["one.onion"], own=True)
        self.pair(pair, own=True)
        before = util.read_bytes(pair[1])
        self.begin()
        self.assertEqual(util.read_bytes(pair[1]), before)

    def test_failed_signing_keeps_the_pair(self):
        self.netboot()
        run = certs._openssl

        def fail(args, **kw):
            if args[:2] == ["x509", "-req"]:
                raise util.KiwiError("could not sign")
            return run(args, **kw)
        with mock.patch.object(certs, "_openssl", fail), self.assertRaises(util.KiwiError):
            certs.ensure_names_cert(self.ca, self.label, ["10.1.1.2"])
        self.assertEqual(util.read_bytes(self.other[0]), self.keys[self.other])
        self.pair(self.other)

    def test_reuse_checks_chain_and_key(self):
        self.netboot()
        for pair, render in ((self.machine, lambda: certs.ensure_host_cert(self.ca, self.host)),
                             (self.other, lambda: certs.ensure_names_cert(self.ca, self.label, ["10.1.1.1"]))):
            key, full = pair
            util.write_text(full, certs.first_cert(util.read_text(full)))
            self.pair(render())
            certs._new_key(key, "ecdsa-p256")
            self.pair(render())
