"""The parts of emergency recovery (lib/kiwiserver/parts.py, docs/design/emergency-recovery.md): SLIP-39 as SatoshiLabs'
reference implementation does it, vendored unchanged (lib/shamir_mnemonic/SOURCE), with Kiwi's choices on top: 256 bits,
one group, no passphrase. Each error says which part and which word by their numbers, and never repeats a word."""
import hashlib
import itertools
import json
import os
import re
import unittest

from kiwiserver import parts, util
import shamir_mnemonic
from shamir_mnemonic import wordlist

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "lib", "shamir_mnemonic", "SOURCE")
SECRET = bytes(range(1, 33))


def named(fn, *args):
    """The name of the NamedError fn raises, and its text."""
    try:
        fn(*args)
    except util.NamedError as e:
        return e.name, str(e)
    raise AssertionError("no NamedError")


def swap_word(part, at):
    """The part with its word number `at` (from 1) replaced by another word of the list."""
    words = part.split()
    i = wordlist.WORD_INDEX_MAP[words[at - 1]]
    words[at - 1] = wordlist.WORDLIST[(i + 1) % len(wordlist.WORDLIST)]
    return " ".join(words)


class TestVendored(unittest.TestCase):
    def test_every_file_is_the_release(self):
        """Each vendored file, and the vectors, byte for byte as SOURCE lists them; nothing else lies beside them."""
        listed = {}
        with open(SOURCE) as f:
            for line in f:
                m = re.match(r"sha256\s+([0-9a-f]{64})\s+(\S+)$", line.strip())
                if m:
                    listed[m.group(2)] = m.group(1)
        self.assertGreaterEqual(len(listed), 12)
        for path, digest in listed.items():
            with self.subTest(path), open(os.path.join(ROOT, path), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest)
        here = os.path.join(ROOT, "lib", "shamir_mnemonic")
        there = {"lib/shamir_mnemonic/" + n for n in os.listdir(here) if n not in ("SOURCE", "__pycache__")}
        self.assertEqual(there, {p for p in listed if p.startswith("lib/shamir_mnemonic/")})

    def test_it_is_the_vendored_one(self):
        """The import is the copy beside kiwiserver, not a distribution's package of another version."""
        self.assertEqual(os.path.realpath(os.path.dirname(shamir_mnemonic.__file__)),
                         os.path.realpath(os.path.join(ROOT, "lib", "shamir_mnemonic")))

    def test_the_specifications_vectors(self):
        """vectors.json of the specification (passphrase "TREZOR"): each valid set gives its secret, each invalid one is
        refused, through the library itself."""
        with open(os.path.join(ROOT, "tests", "slip39", "vectors.json")) as f:
            vectors = json.load(f)
        self.assertEqual(len(vectors), 45)
        for what, mnemonics, secret, _xprv in vectors:
            with self.subTest(what):
                if secret:
                    self.assertEqual(shamir_mnemonic.combine_mnemonics(mnemonics, b"TREZOR").hex(), secret)
                else:
                    with self.assertRaises((shamir_mnemonic.MnemonicError, ValueError)):
                        shamir_mnemonic.combine_mnemonics(mnemonics, b"TREZOR")

    def test_kiwi_refuses_every_invalid_vector_by_name(self):
        """Every invalid set of the specification is refused by combine with one of its named errors, never another
        exception; a valid set of Kiwi's kind (one group, 256 bits, 2 or more needed) gives 32 bytes."""
        with open(os.path.join(ROOT, "tests", "slip39", "vectors.json")) as f:
            vectors = json.load(f)
        kinds = set()
        for what, mnemonics, secret, _xprv in vectors:
            with self.subTest(what):
                try:
                    got = parts.combine(mnemonics)
                except util.NamedError as e:
                    kinds.add(e.name)
                    continue
                self.assertTrue(secret, "an invalid set taken: %s" % what)
                self.assertEqual(len(got), 32)
        self.assertTrue({"part-length", "part-check", "part-kind"} <= kinds, kinds)


class TestSplit(unittest.TestCase):
    def test_two_of_three_by_default(self):
        made = parts.split(SECRET)
        self.assertEqual(len(made), 3)
        self.assertEqual({len(p.split()) for p in made}, {33})
        self.assertEqual(len({tuple(p.split()[:2]) for p in made}), 1)      # one set: the same first two words
        for two in itertools.permutations(made, 2):
            self.assertEqual(parts.combine(list(two)), SECRET)
        self.assertEqual(parts.combine(made), SECRET)

    def test_n_of_m(self):
        for needed, count in ((2, 2), (3, 5), (5, 5), (2, 16)):
            with self.subTest("%d of %d" % (needed, count)):
                made = parts.split(SECRET, needed, count)
                self.assertEqual(len(made), count)
                self.assertEqual(parts.combine(made[-needed:]), SECRET)
                self.assertEqual(named(parts.combine, made[:needed - 1])[0], "parts-few")

    def test_each_split_is_a_new_set(self):
        """The same secret twice: other words, and a part of each does not combine with the other."""
        a, b = parts.split(SECRET), parts.split(SECRET)
        self.assertNotEqual(a, b)
        while a[0].split()[:2] == b[0].split()[:2]:     # (one in 2^15 alike: the digest still refuses them)
            b = parts.split(SECRET)
        self.assertEqual(named(parts.combine, [a[0], b[1]])[0], "parts-sets")

    def test_what_it_refuses(self):
        for args in ((SECRET[:16],), (SECRET + b"x",), ("x" * 32,), (SECRET, 1, 3), (SECRET, 4, 3), (SECRET, 2, 17)):
            with self.subTest(repr(args[1:])), self.assertRaises(util.KiwiError):
                parts.split(*args)

    def test_a_256_bit_secret_is_kept_whole(self):
        """Random secrets come back unchanged, all 32 bytes, zeros at either end too."""
        for secret in (os.urandom(32), b"\0" * 32, b"\xff" * 32, b"\0" + os.urandom(31), os.urandom(31) + b"\0"):
            made = parts.split(secret)
            self.assertEqual(parts.combine(made[1:]), secret)


class TestCombine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.made = parts.split(SECRET)

    def test_four_letters_and_either_case(self):
        first = " ".join(w[:4].upper() for w in self.made[0].split())
        self.assertEqual(parts.combine(["  " + first + "\n", self.made[2].title()]), SECRET)

    def test_a_word_not_on_the_list(self):
        words = self.made[1].split()
        words[6] = "qqqq"
        name, text = named(parts.combine, [self.made[0], " ".join(words)])
        self.assertEqual(name, "part-word")
        self.assertIn("part 2, word 7 ", text)

    def test_a_word_that_starts_right_and_goes_on_wrong(self):
        words = self.made[0].split()
        words[9] = words[9] + "x"
        self.assertEqual(named(parts.combine, [" ".join(words), self.made[1]])[:1], ("part-word",))

    def test_fewer_than_four_letters(self):
        words = self.made[0].split()
        words[0] = words[0][:3]
        name, text = named(parts.combine, [" ".join(words), self.made[1]])
        self.assertEqual(name, "part-word")
        self.assertIn("first 4 letters", text)

    def test_a_word_missing_or_one_too_many(self):
        words = self.made[0].split()
        for wrong, count in ((words[:20] + words[21:], 32), (words + words[-1:], 34)):
            name, text = named(parts.combine, [self.made[1], " ".join(wrong)])
            self.assertEqual(name, "part-length")
            self.assertIn("part 2 has %d words" % count, text)

    def test_a_wrong_word_of_the_list(self):
        """Another word of the list in any place: the checksum finds it (up to three, always)."""
        for at in (1, 3, 8, 20, 31, 33):
            with self.subTest(word=at):
                name, text = named(parts.combine, [swap_word(self.made[0], at), self.made[1]])
                self.assertEqual((name, text[:7]), ("part-check", "part 1:"))
        three = swap_word(swap_word(swap_word(self.made[2], 5), 12), 27)
        self.assertEqual(named(parts.combine, [self.made[0], three])[0], "part-check")

    def test_two_words_swapped(self):
        words = self.made[0].split()
        words[10], words[11] = words[11], words[10]
        if words[10] != words[11]:
            self.assertEqual(named(parts.combine, [" ".join(words), self.made[1]])[0], "part-check")

    def test_the_same_part_twice(self):
        self.assertEqual(named(parts.combine, [self.made[1], self.made[1]]), ("parts-same", "parts 1 and 2 are the same part"))
        self.assertEqual(named(parts.combine, [self.made[0], self.made[2], self.made[0]])[0], "parts-same")

    def test_too_few(self):
        self.assertEqual(named(parts.combine, [self.made[2]]), ("parts-few", "2 parts are needed, and 1 is given"))
        self.assertEqual(named(parts.combine, [])[0], "parts-few")
        with self.assertRaises(util.KiwiError):
            parts.combine(self.made[0])             # one string, not a list of them

    def test_parts_of_another_kind(self):
        """A 128-bit part (20 words), one of several groups, and one that alone is the secret: not Kiwi's."""
        short = shamir_mnemonic.generate_mnemonics(1, [(2, 3)], SECRET[:16])[0]
        self.assertEqual(named(parts.combine, short[:2])[0], "part-length")
        groups = shamir_mnemonic.generate_mnemonics(2, [(2, 3), (2, 3)], SECRET)
        self.assertEqual(named(parts.combine, groups[0][:2])[0], "part-kind")
        alone = shamir_mnemonic.generate_mnemonics(1, [(1, 1)], SECRET)[0]
        self.assertEqual(named(parts.combine, alone)[0], "part-kind")

    def test_a_third_part_that_does_not_fit(self):
        """Three parts given where two do: the third has to give the same secret with the others."""
        from shamir_mnemonic.share import Share
        # this set's own first words and another value, as a forged part would be (its checksum is whole)
        a = Share.from_mnemonic(self.made[2])
        forged = Share(a.identifier, a.extendable, a.iteration_exponent, a.group_index, a.group_threshold, a.group_count,
                       a.index, a.member_threshold, bytes(32)).mnemonic()
        self.assertEqual(named(parts.combine, [self.made[0], self.made[1], forged])[0], "parts-wrong")
        self.assertEqual(named(parts.combine, [self.made[0], forged])[0], "parts-wrong")

    def test_no_error_repeats_a_word(self):
        """Whatever is wrong, the text names numbers, never a word of the part (a mistyped word is close to the real one)."""
        words = self.made[0].split()
        cases = [[swap_word(self.made[0], 4), self.made[1]], [" ".join(words[:-1]), self.made[1]], [self.made[0]],
                 [self.made[0], self.made[0]], [" ".join(words[:5] + [words[5] + "x"] + words[6:]), self.made[1]],
                 [" ".join(words[:5] + [words[5][:4] + "zz"] + words[6:]), self.made[1]]]
        with open(os.path.join(ROOT, "lib", "kiwiserver", "parts.py")) as f:
            own = set(re.findall(r"[a-z]+", f.read()))      # the module's own words may stand in its texts
        for i, case in enumerate(cases):
            with self.subTest(i):
                _name, text = named(parts.combine, case)
                typed = {w.lower() for c in case for w in c.split()}
                self.assertEqual([w for w in re.findall(r"[a-z]+", text) if w in typed and w not in own], [], text)


if __name__ == "__main__":
    unittest.main()
