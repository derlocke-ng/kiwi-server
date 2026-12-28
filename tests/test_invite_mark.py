"""A controller invite names the network's CA by 32 hex digits (128 bits) of its SHA-256, and a computer that joins
trusts the CA it is served only when the CA matches all of them (util.ca_mark, controlsync.invite_mark).

With 8 digits (32 bits, older releases), whoever answers in the control node's place on the Wi-Fi where a
controller joins (its router, its DNS) could serve a PEM that matches in minutes on a GPU, take the invite's code,
and use it at the real control node. The two PEMs below share their first 8 digits: found by trying, in a second."""
import hashlib
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

from kiwi_test import checkout as setUpModule  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import clientagent, controlsync, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

REAL = "-----BEGIN CERTIFICATE-----\nthe network's own CA 240453\n-----END CERTIFICATE-----\n"
FORGED = ("-----BEGIN CERTIFICATE-----\nthe router's CA\n-----END CERTIFICATE-----\n"
          "-----BEGIN CERTIFICATE-----\nfiller 39524\n-----END CERTIFICATE-----\n")
URL = "https://control.papaya.home"
RAW = "abcdefghjkmnpqrstuvw"


def sha(pem):
    return hashlib.sha256(pem.encode()).hexdigest()


class FakeApi:
    """The answers of whoever is at the control node's address: `served` as its CA; every call noted."""
    served, calls = "", []

    def __init__(self, url, ca_file=None, address=None, verify=True):
        self.url, self.ca_file, self.verify = url, ca_file, verify

    def call(self, method, path, body=None):
        FakeApi.calls.append((method, path, body, self.verify))
        if (method, path) == ("GET", "/api/ca"):
            return 200, {"ca": FakeApi.served, "store": "the-store"}
        return 403, {"error": "refused"}


class TestInviteMark(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-invite-mark-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        FakeApi.served, FakeApi.calls = REAL, []
        for patch in (mock.patch.object(controlsync, "Api", FakeApi),
                      mock.patch.object(controlsync.storemod, "keyring_held", lambda store_id: None),
                      mock.patch.object(controlsync.storemod, "keygen", lambda pq=False: ("SECRET", "age1public"))):
            patch.start()
            self.addCleanup(patch.stop)

    def join(self, mark):
        code = "%s.%s" % (RAW, mark)
        controlsync.join(os.path.join(self.tmp, "laptop"), "%s/#join=%s" % (URL, code), "laptop",
                         key_file=os.path.join(self.tmp, "laptop.key"))

    def sent(self):
        """What went to the control node's address with the invite's code in it."""
        return [c for c in FakeApi.calls if c[0] == "POST"]

    def test_the_two_pems_share_eight_digits_and_no_more(self):
        self.assertEqual(sha(REAL)[:8], sha(FORGED)[:8])            # what an invite of before named: forged in a second
        self.assertNotEqual(sha(REAL)[:util.CA_MARK_DIGITS], sha(FORGED)[:util.CA_MARK_DIGITS])

    def test_a_forged_ca_matching_eight_digits_is_refused(self):
        FakeApi.served = FORGED
        with self.assertRaisesRegex(KiwiError, "not the one this controller invite is from: nothing was sent"):
            self.join(util.ca_mark(REAL))
        self.assertEqual(self.sent(), [])                           # the code never left this computer
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "laptop.key")))

    def test_an_invite_of_eight_digits_is_refused_before_anything_is_asked(self):
        for served in (FORGED, REAL):                               # even when the real CA would answer
            FakeApi.served = served
            with self.assertRaisesRegex(KiwiError, "from an older kiwi-server and is not safe to use: make a new one"):
                self.join(sha(REAL)[:8])
        self.assertEqual(FakeApi.calls, [])                         # nobody was even asked for a CA
        with self.assertRaisesRegex(KiwiError, "from an older kiwi-server"):
            self.join(sha(REAL)[:31])                               # one digit short: the same

    def test_thirty_two_digits_or_more_are_compared_in_full(self):
        for mark in (sha(REAL)[:32], sha(REAL), sha(REAL)[:40].upper()):
            FakeApi.calls = []
            with self.assertRaisesRegex(KiwiError, "the controller invite did not work"):   # the stand-in refuses the code
                self.join(mark)
            (method, path, body, verify), = self.sent()
            self.assertEqual((method, path, body["code"], verify), ("POST", "/api/join", "%s.%s" % (RAW, mark), True))
        FakeApi.served = FORGED
        for mark in (sha(REAL)[:32], sha(REAL)):                    # a forged CA meets none of them
            with self.assertRaisesRegex(KiwiError, "not the one this controller invite is from"):
                self.join(mark)

    def test_what_it_keeps_comes_over_the_checked_connection(self):
        """Only the CA is checked in the first, unchecked answer: the store it names (which keyring entry the key goes to) and
        the kind of key come again over the connection that trusts that CA."""
        class Answers(FakeApi):
            def call(self, method, path, body=None):
                FakeApi.calls.append((method, path, body, self.verify))
                if (method, path) == ("GET", "/api/ca"):
                    return 200, {"ca": REAL, "store": "the-store" if self.verify else "another-network", "pq": not self.verify}
                return 200, {"name": "laptop"}
        asked, kinds, put = [], [], []
        # (into the keyring, not a key file: with a key file the keyring is not asked at all)
        with mock.patch.object(controlsync, "Api", Answers), mock.patch.object(controlsync, "pull_api", lambda *a, **k: None), \
                mock.patch.object(controlsync.storemod, "keyring_held", lambda store_id: asked.append(store_id)), \
                mock.patch.object(controlsync.storemod, "keyring_read", return_value=(None, True)), \
                mock.patch.object(controlsync.storemod, "keyring_put", lambda store_id, secret: put.append(store_id) or True), \
                mock.patch.object(controlsync.storemod, "keygen", lambda pq=False: kinds.append(pq) or ("SECRET", "age1public")):
            controlsync.join(os.path.join(self.tmp, "laptop"), "%s/#join=%s.%s" % (URL, RAW, util.ca_mark(REAL)), "laptop")
        self.assertEqual((asked, put, kinds), (["the-store"], ["the-store"], [False]))
        remote = controlsync.json.loads(util.read_text(os.path.join(self.tmp, "laptop", controlsync.REMOTE)))
        self.assertEqual(remote["store"], "the-store")

    def test_a_mark_that_is_no_mark_is_no_invite(self):
        for mark in ("", "z" * 32, sha(REAL) + "0"):
            with self.assertRaisesRegex(KiwiError, "that is not a controller invite"):
                controlsync.invite_mark("%s.%s" % (RAW, mark))
        self.assertEqual(controlsync.invite_mark("%s.%s" % (RAW, sha(REAL)[:32].upper())), sha(REAL)[:32])

    def test_every_mark_made_is_32_digits_or_more(self):
        self.assertEqual(util.CA_MARK_DIGITS, 32)
        self.assertEqual(util.ca_mark(REAL), sha(REAL)[:32])
        self.assertEqual(util.ca_mark(REAL.encode()), sha(REAL)[:32])
        self.assertEqual(util.ca_mark(""), "")
        # a desktop's (Kiwi Agent): the link carries all of the SHA-256, the code proves the CA by an HMAC-SHA256
        link = clientagent.join_link(URL, "abcdefghijklmnop_QRST", REAL)
        self.assertEqual(link.rsplit("#ca=", 1)[1], sha(REAL))
        code = clientagent.new_code()
        self.assertEqual(len(clientagent.code_mac(code, REAL)), 64)
        # a linked network's CA, as Linked networks and /api/federation show its fingerprint
        from kiwiserver import certs, control as controlmod, federation as fedmod
        node = types.SimpleNamespace(fleet_info=lambda: {"domain": "home"}, federation=lambda: {"kiwi2": {"ca": REAL}},
                                     _links_refused={})
        with mock.patch.object(certs, "ca_permitted", lambda pem: ["kiwi2"]), \
                mock.patch.object(fedmod, "ca_offer", lambda p, own, permitted, **_kw: (True, "its names only")):
            self.assertEqual(controlmod.Control.partner_cas(node)["kiwi2"]["mark"], sha(REAL)[:32])


if __name__ == "__main__":
    unittest.main()
