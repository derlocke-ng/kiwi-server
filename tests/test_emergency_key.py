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

from kiwiserver import backup, config, control as controlmod, controlsync, emergency, fleetstate, merge, parts, store as storemod, util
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
        if self.st.pq() or storemod.makes_pq():
            made = emergency.make(not self.st.pq())
            other, copy_key = made.public, made.copy_key
        else:                   # (an age before 1.3 makes no hybrid key: one written as age writes it)
            other, copy_key = "age1pq1" + "q" * 1952, "0" * 64
        with self.assertRaises(storemod.KindError):
            self.st.take_emergency(other, copy_key)
        recovery_public = dict(self.st.ways())["recovery"]
        with self.assertRaisesRegex(KiwiError, "already"):
            self.st.take_emergency(recovery_public, "0" * 64)
        with self.assertRaises(KiwiError):
            self.st.take_emergency(other, "not hex")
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

    def test_a_closed_store_has_no_second_signature_to_warn_about(self):
        self.made()
        self.st.lock()
        with mock.patch.object(util, "warn") as warned:
            manifest, _files = backup.read_copy(backup.create_copy(self.fleet))
        self.assertNotIn(backup.SECOND, manifest)
        warned.assert_not_called()

    def test_every_network_backup_gets_the_second_signature_and_either_key_checks_it(self):
        made = self.made()
        data = backup.create_copy(self.fleet)
        manifest, _files = backup.read_copy(data)
        self.assertIn("signature", manifest)
        self.assertIn(backup.SECOND, manifest)
        self.assertTrue(backup.signed_with(manifest, storemod.copy_key_from(self.recovery)))
        identity = emergency.from_parts(made.parts[:2], made.pq)
        with mock.patch.object(util, "warn") as warned:
            name, plain, _kept = backup.open_copy(data, identity, emergency=True)
            backup.open_copy(data, self.recovery)
        warned.assert_not_called()
        self.assertEqual(name, os.path.basename(self.f.path))
        self.assertIn(name, plain)

    def test_a_network_backup_from_before_the_parts_is_said_as_that(self):
        older = backup.create_copy(self.fleet)          # signed with the recovery key's copy key only
        made = self.made()
        identity = emergency.from_parts(made.parts[:2], made.pq)
        # its list has no emergency key: the parts do not open it at all
        self.assertEqual(named(backup.open_copy, older, identity, emergency=True)[0], "copy-key-wrong")
        # one made after, whose second signature was taken away (a release without emergency recovery, or a forgery)
        manifest, files = backup.read_copy(backup.create_copy(self.fleet))
        del manifest[backup.SECOND]
        stripped = backup.pack(manifest["fleet"], files, key=storemod.copy_key_from(self.recovery))
        name, text = named(backup.open_copy, stripped, identity, emergency=True)
        self.assertEqual(name, "unsigned-copy")
        self.assertIn("no signature for the emergency key", text)
        with mock.patch.object(util, "warn") as warned:
            backup.open_copy(stripped, identity, unsigned_ok=True, emergency=True)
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
            backup.open_copy(forged, identity, unsigned_ok=True, emergency=True)
        backup.open_copy(forged, self.recovery)         # (its first signature is the network's own)
        alone = backup.pack(manifest["fleet"], files, second="cd" * 32)         # (and without the first one: not "unsigned")
        with self.assertRaisesRegex(KiwiError, "does not match your emergency key"):
            backup.open_copy(alone, identity, unsigned_ok=True, emergency=True)

    def test_the_backups_own_list_does_not_say_which_key_opened_it(self):
        """Whoever forges a network backup writes its list of keys too: the recovery key named as the emergency key there makes
        a forged signature no missing one, and each signature counts for its own key only."""
        manifest, files = backup.read_copy(backup.create_copy(self.fleet))
        files = dict(files, **{storemod.RECIPIENTS: files[storemod.RECIPIENTS] + (
            "# emergency\n%s\n" % storemod.public_of(self.recovery)).encode()})
        forged = backup.pack(manifest["fleet"], files, key="cd" * 32)
        with self.assertRaisesRegex(KiwiError, "does not match your recovery key"):
            backup.open_copy(forged, self.recovery, unsigned_ok=True)
        swapped = backup.pack(manifest["fleet"], files, second=storemod.copy_key_from(self.recovery))
        self.assertEqual(named(backup.open_copy, swapped, self.recovery)[0], "unsigned-copy")
        made = self.made()
        identity = emergency.from_parts(made.parts[:2], made.pq)
        manifest, files = backup.read_copy(backup.create_copy(self.fleet))
        swapped = backup.pack(manifest["fleet"], files, key=made.copy_key)
        self.assertEqual(named(backup.open_copy, swapped, identity, emergency=True)[0], "unsigned-copy")

    def test_a_missing_emergency_copy_key_is_said_and_only_the_recovery_key_signs(self):
        self.made()
        os.remove(os.path.join(self.st._tree(), storemod.EMERGENCY_COPY_KEY))
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(self.fleet)
        warned.assert_any_call(backup.NO_SECOND)
        manifest, _files = backup.read_copy(data)
        self.assertNotIn(backup.SECOND, manifest)
        self.assertIn("signature", manifest)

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

    def test_an_open_store_signs_the_second_time_whatever_the_first_is(self):
        """The emergency key's signature goes by its own copy key: a store without the recovery key's copy key still gives
        it, and one whose copy key names another recovery key gives that one alone, said as such."""
        made = self.made()
        identity = emergency.from_parts(made.parts[:2], made.pq)
        util.write_text(os.path.join(self.st._tree(), storemod.COPY_KEY_FOR), storemod.key_sum("age1other") + "\n", 0o600)
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(self.fleet)
        self.assertIn("no signature for the recovery key", warned.call_args[0][0])
        manifest, _files = backup.read_copy(data)
        self.assertEqual(("signature" in manifest, backup.SECOND in manifest), (False, True))
        backup.open_copy(data, identity, emergency=True)
        for name in (storemod.COPY_KEY, storemod.COPY_KEY_FOR):
            os.remove(os.path.join(self.st._tree(), name))
        manifest, _files = backup.read_copy(backup.create_copy(self.fleet))
        self.assertEqual(("signature" in manifest, backup.SECOND in manifest), (False, True))

    # ---- what fails on the way leaves nothing behind ----

    def test_a_list_that_age_refuses_leaves_the_folder_keys_as_they_were(self):
        self.made()
        self.st._folder_keys(self.st._tree(), util.read_text(self.st.recipients), first=True)
        self.st.sync()
        path = os.path.join(self.st._tree(), storemod.FOLDER_KEYS)
        before = util.read_bytes(path)
        new = emergency.make(self.st.pq())          # (the old key leaves the list: a removal, which a folder key is made for)
        with mock.patch.object(storemod.Store, "_encrypt", side_effect=KiwiError("age refused")), self.assertRaises(KiwiError):
            self.st.take_emergency(new.public, new.copy_key)
        self.assertEqual(util.read_bytes(path), before)
        self.st.take_emergency(new.public, new.copy_key)
        self.assertNotEqual(util.read_bytes(path), before)

    def test_a_copy_key_cut_off_while_written_leaves_no_half_file(self):
        made = emergency.make(self.st.pq())
        with mock.patch.object(util, "settle", side_effect=OSError("No space left on device")), self.assertRaises(OSError):
            self.st.take_emergency(made.public, made.copy_key)
        self.assertEqual([n for n in os.listdir(self.st._tree()) if n.endswith(".new")], [])
        self.assertNotIn(storemod.EMERGENCY, dict(self.st.ways()))

    # ---- no controller ----

    def control(self):
        c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))
        c.set_password("a long enough password")
        return c

    def test_a_push_brings_no_other_emergency_key(self):
        c = self.control()
        self.made()
        text, other = util.read_text(self.st.recipients), emergency.make(self.st.pq()).public
        here = dict(self.st.ways())[storemod.EMERGENCY]
        lines = text.splitlines()
        at = next(i for i, line in enumerate(lines) if line.startswith("# emergency"))
        for pushed in (text.replace(here, other), "\n".join(lines[:at] + lines[at + 2:]) + "\n"):
            self.assertEqual(named(c._push_checked, pushed.encode())[0], "push-emergency-key")
        self.assertEqual(c._push_checked(text.encode()), ([], []))

    def test_no_controller_gets_its_name(self):
        c = self.control()
        code = controlsync.parse_invite(c.new_invite("https://control.example"))[1]
        self.assertEqual(c.join(code, storemod.EMERGENCY, storemod.keygen(self.st.pq())[1]), "emergency-2")
        with self.assertRaisesRegex(KiwiError, "name of the secret store's emergency key"):
            self.st.add(storemod.EMERGENCY, storemod.keygen(self.st.pq())[1])
        self.made()
        self.assertEqual(named(c.set_person, storemod.EMERGENCY, "anna")[0], "no-such-controller")

    def test_it_logs_in_nowhere(self):
        c = self.control()
        self.made()
        self.assertIsNone(c.challenge(storemod.EMERGENCY))
        self.assertIsNone(c.controller(c._controller_token(storemod.EMERGENCY)))
        self.assertIsNotNone(c.challenge("desktop"))
        for fn in (lambda: c._kit(storemod.EMERGENCY), lambda: c.set_unlock_key(storemod.EMERGENCY, "ssh-ed25519 AAAA")):
            with self.assertRaisesRegex(KiwiError, "no such controller"):
                fn()

    # ---- what is kept of a set ----

    def test_its_numbers_are_kept_and_nothing_secret(self):
        made = self.made()
        emergency.record(os.path.dirname(self.f.path), made.public, 2, 3, 1766620800, "anna")
        state = fleetstate.read(os.path.dirname(self.f.path))
        self.assertEqual(emergency.status(self.fleet, state), {"parts": 3, "needed": 2, "at": 1766620800, "tried": 0})
        self.assertNotIn(made.parts[0].split()[2], json.dumps(state))
        state["emergency_tried"] = {"key": made.public, "at": 1766707200}
        self.assertEqual(emergency.status(self.fleet, state)["tried"], 1766707200)
        again = self.made()                         # (new parts this network did not note)
        self.assertEqual(emergency.status(self.fleet, state), {"parts": None, "needed": None, "at": 0, "tried": 0})
        self.assertNotEqual(again.public, made.public)



@unittest.skipUnless(AGE, "age not installed")
class TestEmergencyKeyClassic(StoreBase):
    """A classic store moved to hybrid keys: the emergency key stays behind, with its copy key; new parts make a hybrid one."""
    def setUp(self):
        super().setUp()
        with mock.patch.object(storemod, "makes_pq", lambda: False):
            self.init()
        self.st = storemod.Store.for_fleet(self.f.path)
        if not storemod.pq_possible():
            self.skipTest("this age makes no hybrid keys (before 1.3)")
        made = emergency.make(False)
        self.st.take_emergency(made.public, made.copy_key)

    def test_it_does_not_move_and_its_copy_key_goes(self):
        with self.assertRaisesRegex(KiwiError, "emergency key does not move"):
            self.st.move_pq(stay={storemod.EMERGENCY: storemod.keygen(True)[1]})
        self.assertFalse(self.st.pq())
        self.st.move_pq(stay={"desktop": storemod.keygen(True)[1]})
        self.assertNotIn(storemod.EMERGENCY, dict(self.st.ways()))
        self.assertFalse(os.path.exists(os.path.join(self.st._tree(), storemod.EMERGENCY_COPY_KEY)))
        made = emergency.make(True)
        self.st.take_emergency(made.public, made.copy_key)
        self.assertEqual(self.st.emergency_signs(), made.copy_key)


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
