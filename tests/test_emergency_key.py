"""The emergency key (lib/kiwiserver/emergency.py, docs/design/emergency-recovery.md): a key of its own on the secret store's
list, of the store's kind, made from 32 bytes that are split into parts; the second signature on every network backup, made
with its copy key and checked at a restore with the key two parts give back."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from kiwiserver import backup, config, emergency, merge, parts, store as storemod, util
from kiwiserver.util import KiwiError
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")


def named(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except util.NamedError as e:
        return e.name, str(e)
    raise AssertionError("no NamedError")


class TestEmergencyKeyWithoutAge(unittest.TestCase):
    def test_32_bytes_are_the_identity_of_either_kind_and_nothing_else_is(self):
        secret = bytes(range(32))
        pq, classic = emergency.identity_of(secret, True), emergency.identity_of(secret, False)
        self.assertTrue(pq.startswith("AGE-SECRET-KEY-PQ-1") and storemod.is_identity(pq) and storemod.is_pq(pq))
        self.assertTrue(classic.startswith("AGE-SECRET-KEY-1") and storemod.is_identity(classic) and not storemod.is_pq(classic))
        self.assertEqual(emergency.identity_of(secret, True), pq)           # the same bytes, the same key: parts are enough
        for bad in (secret[:16], secret + b"x", "x" * 32, None):
            with self.assertRaises(KiwiError):
                emergency.identity_of(bad, True)

    def test_a_new_key_shows_nothing_of_its_parts(self):
        made = emergency.Made(["alpha beta"] * 3, "age1x", "0" * 64, 2, True, 1)
        self.assertNotIn("alpha", repr(made) + str(made) + "%s %r" % (made, [made]))
        self.assertFalse(hasattr(made, "__dict__"))

    def test_the_copy_key_file_counts_only_for_the_key_it_names(self):
        key = "ab" * 32
        data = json.dumps({"for": storemod.key_sum("age1new"), "key": key}).encode()
        self.assertEqual(storemod.emergency_copy_key(data, "age1new"), key)
        for public in ("age1old", "", None):
            self.assertIsNone(storemod.emergency_copy_key(data, public))
        for bad in (b"", b"{", b"[]", json.dumps({"for": storemod.key_sum("age1new"), "key": "short"}).encode()):
            self.assertIsNone(storemod.emergency_copy_key(bad, "age1new"))

    def test_it_is_no_controller_and_a_merge_keeps_it_as_the_recovery_key(self):
        self.assertIn(storemod.EMERGENCY, storemod.OWN_WAYS)
        self.assertIn(storemod.EMERGENCY, merge.NEVER_OUT)
        self.assertEqual(merge.WITH["secrets/" + storemod.EMERGENCY_COPY_KEY], storemod.EMERGENCY)
        self.assertEqual(merge.way_words(storemod.EMERGENCY), "the emergency key")

    def test_neither_signature_signs_the_other(self):
        manifest = {"format": 1, "files": []}
        one = backup._signature("k1", manifest)
        self.assertEqual(backup._signature("k1", dict(manifest, signature=one, emergency_signature="x")), one)


@unittest.skipUnless(AGE, "age not installed")
class TestEmergencyKey(StoreBase):
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        self.fleet = config.Fleet.load(self.f.path)
        self.st = storemod.Store.for_fleet(self.f.path)

    def made(self, needed=2, count=3):
        made = emergency.make(self.st.pq(), needed, count)
        self.st.take_emergency(made.public, made.copy_key)
        return made

    def test_a_new_key_is_of_the_stores_kind_and_two_parts_give_it_back(self):
        made = emergency.make(self.st.pq())
        self.assertEqual((len(made.parts), made.needed), (3, 2))
        self.assertEqual(storemod.is_pq(made.public), self.st.pq())
        self.assertEqual(len(made.parts[0].split()), parts.WORDS)
        for two in ([0, 1], [1, 2], [2, 0]):
            emergency.check(made, [made.parts[i] for i in two])
            identity = emergency.from_parts([made.parts[i] for i in two], made.pq)
            self.assertEqual(storemod.public_of(identity), made.public)
            self.assertEqual(storemod.copy_key_from(identity), made.copy_key)
        three = emergency.make(self.st.pq(), 3, 5)
        self.assertEqual(named(emergency.check, three, three.parts[:2])[0], "parts-few")
        emergency.check(three, three.parts[2:])

    def test_parts_of_another_set_change_nothing(self):
        made, other = emergency.make(self.st.pq()), emergency.make(self.st.pq())
        self.assertEqual(named(emergency.check, made, other.parts[:2])[0], "parts-other")
        self.assertEqual(named(emergency.checked, other.parts[:2], made.public, made.pq)[0], "parts-other")
        self.assertEqual(named(emergency.check, made, [made.parts[0], other.parts[1]])[0], "parts-sets")
        self.assertNotIn(storemod.EMERGENCY, dict(self.st.ways()))

    def test_it_goes_on_the_list_with_its_copy_key_and_new_parts_replace_it(self):
        before = dict(self.st.ways())
        made = self.made()
        ways = dict(self.st.ways())
        self.assertEqual(ways[storemod.EMERGENCY], made.public)
        self.assertEqual({n: k for n, k in ways.items() if n != storemod.EMERGENCY}, before)     # the recovery key stays
        self.assertEqual(self.st.emergency_signs(), made.copy_key)
        self.assertIn("# emergency (its secret key is in parts on paper", util.read_text(self.st.recipients))
        # the store opens with the identity the parts give, as with the recovery key
        identity = emergency.from_parts(made.parts[1:], made.pq)
        self.assertEqual(self.st._decrypt(identity), storemod.snapshot(self.st._tree()))
        again = self.made()
        self.assertEqual(dict(self.st.ways())[storemod.EMERGENCY], again.public)
        self.assertEqual([n for n, _k in self.st.ways()].count(storemod.EMERGENCY), 1)
        self.assertEqual(self.st.emergency_signs(), again.copy_key)
        with self.assertRaises(KiwiError):          # the parts of before open the store no more
            storemod.decrypt_file(identity, self.st.file)

    def test_a_key_of_the_other_kind_or_one_already_there_is_refused(self):
        made = emergency.make(not self.st.pq())
        with self.assertRaises(storemod.KindError):
            self.st.take_emergency(made.public, made.copy_key)
        recovery_public = dict(self.st.ways())["recovery"]
        with self.assertRaisesRegex(KiwiError, "already"):
            self.st.take_emergency(recovery_public, "0" * 64)
        with self.assertRaises(KiwiError):
            self.st.take_emergency(made.public, "not hex")
        self.assertNotIn(storemod.EMERGENCY, dict(self.st.ways()))

    def test_a_closed_store_changes_nothing(self):
        made = emergency.make(self.st.pq())
        self.st.lock()
        self.assertEqual(named(self.st.take_emergency, made.public, made.copy_key)[0], "store-locked")
        self.assertNotIn(storemod.EMERGENCY, dict(self.st.ways()))

    def test_a_list_that_age_refuses_leaves_the_copy_key_as_it_was(self):
        made = self.made()
        new = emergency.make(self.st.pq())
        with mock.patch.object(self.st, "_reencrypt", side_effect=KiwiError("age refused")), self.assertRaises(KiwiError):
            self.st.take_emergency(new.public, new.copy_key)
        self.assertEqual(dict(self.st.ways())[storemod.EMERGENCY], made.public)
        self.assertEqual(self.st.emergency_signs(), made.copy_key)

    def test_the_emergency_key_is_removed_nowhere(self):
        self.made()
        rc, _out, err = self.run_cli("secrets", "remove", self.f.path, storemod.EMERGENCY)
        self.assertNotEqual(rc, 0)
        self.assertIn("new parts replace it", err)
        self.assertIn(storemod.EMERGENCY, dict(self.st.ways()))

    # ---- the second signature ----

    def test_every_network_backup_gets_the_second_signature_and_either_key_checks_it(self):
        made = self.made()
        data = backup.create_copy(self.fleet)
        manifest, _files = backup.read_copy(data)
        self.assertIn("signature", manifest)
        self.assertIn(backup.SECOND, manifest)
        self.assertTrue(backup.signed_with(manifest, storemod.copy_key_from(self.recovery)))
        identity = emergency.from_parts(made.parts[:2], made.pq)
        with mock.patch.object(util, "warn") as warned:
            name, plain, _kept = backup.open_copy(data, identity)
            backup.open_copy(data, self.recovery)
        warned.assert_not_called()
        self.assertEqual(name, os.path.basename(self.f.path))
        self.assertIn(name, plain)

    def test_a_network_backup_from_before_the_parts_is_said_as_that(self):
        older = backup.create_copy(self.fleet)          # signed with the recovery key's copy key only
        made = self.made()
        identity = emergency.from_parts(made.parts[:2], made.pq)
        # its list has no emergency key: the parts do not open it at all
        self.assertEqual(named(backup.open_copy, older, identity)[0], "copy-key-wrong")
        # one made after, whose second signature was taken away (a release without emergency recovery, or a forgery)
        manifest, files = backup.read_copy(backup.create_copy(self.fleet))
        del manifest[backup.SECOND]
        stripped = backup.pack(manifest["fleet"], files, key=storemod.copy_key_from(self.recovery))
        name, text = named(backup.open_copy, stripped, identity)
        self.assertEqual(name, "unsigned-copy")
        self.assertIn("no signature for the emergency key", text)
        with mock.patch.object(util, "warn") as warned:
            backup.open_copy(stripped, identity, unsigned_ok=True)
        self.assertIn("no signature for the emergency key", warned.call_args[0][0])
        with mock.patch.object(util, "warn") as warned:
            backup.open_copy(stripped, self.recovery)        # the recovery key's signature is there: nothing to say
        warned.assert_not_called()

    def test_a_second_signature_that_does_not_match_is_refused(self):
        made = self.made()
        manifest, files = backup.read_copy(backup.create_copy(self.fleet))
        forged = backup.pack(manifest["fleet"], files, key=storemod.copy_key_from(self.recovery), second="cd" * 32)
        identity = emergency.from_parts(made.parts[:2], made.pq)
        with self.assertRaisesRegex(KiwiError, "does not match your emergency key"):
            backup.open_copy(forged, identity, unsigned_ok=True)
        backup.open_copy(forged, self.recovery)         # (its first signature is the network's own)

    def test_a_copy_key_for_another_key_signs_nothing_and_is_said(self):
        made = self.made()
        path = os.path.join(self.st._tree(), storemod.EMERGENCY_COPY_KEY)
        util.write_text(path, json.dumps({"for": storemod.key_sum("age1other"), "key": made.copy_key}) + "\n", 0o600)
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(self.fleet)
        self.assertIn("no second signature", warned.call_args[0][0])
        manifest, _files = backup.read_copy(data)
        self.assertNotIn(backup.SECOND, manifest)
        self.assertIn("signature", manifest)



@unittest.skipUnless(AGE, "age not installed")
class TestTheDrill(unittest.TestCase):
    def test_the_drill_passes_and_says_no_part(self):
        """tests/drills/emergency-backup.py: parts open a network backup, the second signature is checked at a restore, an
        older one is said as that. It prints facts, never a key or a word of a part."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as run:
            r = subprocess.run([sys.executable, os.path.join(root, "tests", "drills", "emergency-backup.py")], capture_output=True,
                               text=True, timeout=120, env=dict(os.environ, XDG_RUNTIME_DIR=run))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)
        self.assertNotIn("AGE-SECRET-KEY", (r.stdout + r.stderr).upper())
        words, run_, longest = set(parts.wordlist.WORDLIST), 0, 0
        for w in (r.stdout + r.stderr).lower().split():          # (a part is 33 words of the list in a row)
            run_ = run_ + 1 if w in words else 0
            longest = max(longest, run_)
        self.assertLess(longest, 5)


if __name__ == "__main__":
    unittest.main()
