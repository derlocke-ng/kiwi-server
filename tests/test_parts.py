"""The parts of emergency recovery (lib/kiwiserver/parts.py, docs/design/emergency-recovery.md): SLIP-39 as SatoshiLabs'
reference implementation does it, vendored unchanged (lib/shamir_mnemonic/SOURCE), with Kiwi's choices on top: 256 bits,
one group, no passphrase, and parts of no other kind. Each error says which part and which word by their numbers, and
never repeats a word."""
import contextlib
import hashlib
import itertools
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from kiwiserver import parts, util
import shamir_mnemonic
from shamir_mnemonic import cipher, constants as slip, rs1024, shamir, wordlist
from shamir_mnemonic.share import Share

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "lib", "shamir_mnemonic", "SOURCE")
SECRET = bytes(range(1, 33))


def named(fn, *args):
    """The name of the NamedError fn raises, and its text; nothing of the library hangs on it."""
    try:
        fn(*args)
    except util.NamedError as e:
        if e.__cause__ is not None or e.__context__ is not None:
            raise AssertionError("%s carries %r" % (e.name, e.__cause__ or e.__context__))
        return e.name, str(e)
    raise AssertionError("no NamedError")


def remade(part, **fields):
    """The part with some of its fields changed and its checksum made anew, as a forged part or other software's is."""
    s = Share.from_mnemonic(part)
    have = dict(identifier=s.identifier, extendable=s.extendable, iteration_exponent=s.iteration_exponent,
                group_index=s.group_index, group_threshold=s.group_threshold, group_count=s.group_count, index=s.index,
                member_threshold=s.member_threshold, value=s.value)
    have.update(fields)
    return Share(**have).mnemonic()


def vendored_faults(root):
    """What is wrong with the vendored copy under `root`: a file not as SOURCE lists it, a line twice, a link, a file
    SOURCE does not list (in lib/shamir_mnemonic or tests/slip39)."""
    faults, listed = [], {}
    with open(os.path.join(root, "lib", "shamir_mnemonic", "SOURCE")) as f:
        for line in f:
            m = re.match(r"sha256\s+([0-9a-f]{64})\s+(\S+)$", line.strip())
            if m:
                if m.group(2) in listed:
                    faults.append("twice in SOURCE: " + m.group(2))
                listed[m.group(2)] = m.group(1)
    if len(listed) < 12:
        faults.append("SOURCE lists %d files" % len(listed))
    for folder in ("lib/shamir_mnemonic", "tests/slip39"):
        here = os.path.join(root, folder)
        if os.path.islink(here):
            faults.append("a link: " + folder)
        # __pycache__ is left out: no test can prove bytecode (a .pyc of other code may sit beside an unchanged source);
        # install.sh removes it and compiles anew
        entries = {e.name: e for e in os.scandir(here)}
        faults += ["a link: %s/%s" % (folder, n) for n, e in entries.items() if e.is_symlink()]
        there = {folder + "/" + n for n in entries if n not in ("SOURCE", "__pycache__")}
        faults += ["not in SOURCE: " + p for p in sorted(there - set(listed))]
    for path, digest in listed.items():
        try:
            with open(os.path.join(root, path), "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != digest:
                    faults.append("not the release's: " + path)
        except OSError:
            faults.append("missing: " + path)
    return faults


def swap_word(part, at):
    """The part with its word number `at` (from 1) replaced by another word of the list."""
    words = part.split()
    i = wordlist.WORD_INDEX_MAP[words[at - 1]]
    words[at - 1] = wordlist.WORDLIST[(i + 1) % len(wordlist.WORDLIST)]
    return " ".join(words)


class TestVendored(unittest.TestCase):
    def test_every_file_is_the_release(self):
        """Each vendored file, and the vectors, byte for byte as SOURCE lists them; nothing else lies beside them."""
        self.assertEqual(vendored_faults(ROOT), [])

    def test_the_check_finds_each_fault(self):
        """A copy of the tree with one fault at a time: each is found (a link to a file or to the folder, a line twice,
        a changed file, a file more in either folder)."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)

        def tree(name):
            root = os.path.join(tmp, name)
            for folder in ("lib/shamir_mnemonic", "tests/slip39"):
                shutil.copytree(os.path.join(ROOT, folder), os.path.join(root, folder),
                                ignore=shutil.ignore_patterns("__pycache__"))
            return root
        self.assertEqual(vendored_faults(tree("whole")), [])
        root = tree("file-link")
        shamir_py = os.path.join(root, "lib", "shamir_mnemonic", "shamir.py")
        os.rename(shamir_py, os.path.join(tmp, "elsewhere.py"))
        os.symlink(os.path.join(tmp, "elsewhere.py"), shamir_py)
        self.assertEqual(vendored_faults(root), ["a link: lib/shamir_mnemonic/shamir.py"])
        root = tree("folder-link")
        os.rename(os.path.join(root, "lib", "shamir_mnemonic"), os.path.join(tmp, "folder"))
        os.symlink(os.path.join(tmp, "folder"), os.path.join(root, "lib", "shamir_mnemonic"))
        self.assertEqual(vendored_faults(root), ["a link: lib/shamir_mnemonic"])
        root = tree("twice")
        with open(os.path.join(root, "lib", "shamir_mnemonic", "SOURCE"), "a") as f:
            f.write("sha256     %s  lib/shamir_mnemonic/shamir.py\n" % ("0" * 64))
        self.assertEqual(vendored_faults(root), ["twice in SOURCE: lib/shamir_mnemonic/shamir.py",
                                                 "not the release's: lib/shamir_mnemonic/shamir.py"])
        root = tree("changed")
        with open(os.path.join(root, "lib", "shamir_mnemonic", "cipher.py"), "a") as f:
            f.write("\n")
        self.assertEqual(vendored_faults(root), ["not the release's: lib/shamir_mnemonic/cipher.py"])
        for folder in ("lib/shamir_mnemonic", "tests/slip39"):
            root = tree("more-" + folder.replace("/", "-"))
            open(os.path.join(root, folder, "more.py"), "w").close()
            self.assertEqual(vendored_faults(root), ["not in SOURCE: %s/more.py" % folder])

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

    def test_kiwi_refuses_every_vector_by_name(self):
        """No vector of the specification is of Kiwi's kind (each has another iteration exponent, or 128 bits, or groups,
        or 1 needed), so combine refuses every one with a named error, never another exception. The two valid sets of 256
        bits, one group and 2 of 3 (numbers 23 and 45), with our exponent and flag set to theirs, go through every other
        check and give what the library gives without a passphrase. (Numbers 25 to 32 say 256 bits and have 20 words:
        they reach part-length only; parts-sets, parts-same and parts-wrong are tried in TestCombine.)"""
        with open(os.path.join(ROOT, "tests", "slip39", "vectors.json")) as f:
            vectors = json.load(f)
        kinds = set()
        for what, mnemonics, _secret, _xprv in vectors:
            with self.subTest(what):
                kinds.add(named(parts.combine, mnemonics)[0])
        self.assertEqual(kinds, {"part-length", "part-check", "part-kind"})
        for number in (23, 45):
            what, mnemonics, secret, _xprv = vectors[number - 1]
            first = Share.from_mnemonic(mnemonics[0])
            with self.subTest(what), mock.patch.object(parts, "ITERATION_EXPONENT", first.iteration_exponent), \
                    mock.patch.object(parts, "EXTENDABLE", first.extendable):
                self.assertTrue(secret)
                self.assertEqual(parts.combine(mnemonics), shamir_mnemonic.combine_mnemonics(mnemonics, b""))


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
        """Never a TypeError of the library: whole numbers only (no float, str or bool)."""
        for args in ((SECRET[:16],), (SECRET + b"x",), ("x" * 32,), (bytearray(SECRET),), (SECRET, 1, 3), (SECRET, 4, 3),
                     (SECRET, 2, 17), (SECRET, 2.0, 3), (SECRET, 2.5, 3), (SECRET, "2", 3), (SECRET, 2, 3.0),
                     (SECRET, True, 3), (SECRET, 2, None)):
            with self.subTest(repr(args[1:])), self.assertRaises(util.KiwiError):
                parts.split(*args)

    def test_the_library_reads_them(self):
        """A second reader: the library's own combine gives the secret from our parts, and our combine reads the
        library's parts of our kind (its defaults: flag set, exponent 1)."""
        made = parts.split(SECRET, 3, 5)
        self.assertEqual(shamir_mnemonic.combine_mnemonics(made[1:4], b""), SECRET)
        theirs = shamir_mnemonic.generate_mnemonics(1, [(3, 5)], SECRET, b"")[0]
        self.assertEqual(parts.combine(theirs[2:]), SECRET)
        self.assertEqual({(s.extendable, s.iteration_exponent) for s in map(Share.from_mnemonic, made)},
                         {(parts.EXTENDABLE, parts.ITERATION_EXPONENT)})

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
        at = next(i for i in range(10, 32) if words[i] != words[i + 1])      # two that differ, from word 11 on
        words[at], words[at + 1] = words[at + 1], words[at]
        self.assertEqual(named(parts.combine, [" ".join(words), self.made[1]])[0], "part-check")

    def test_a_beginning_of_four_letters_or_more(self):
        """By design: a word is any beginning of at least 4 letters that fits one word of the list, so "plain" is
        "plains" (and a wrong one is still found by the checksum). Each word of the list has 4 letters of its own."""
        self.assertEqual(len(parts._BY_PREFIX), len(wordlist.WORDLIST))
        rest = " acid" * 29
        n = wordlist.WORD_INDEX_MAP
        self.assertEqual(parts._words(1, "acad acade academ ACADEMIC" + rest), [n["academic"]] * 4 + [n["acid"]] * 29)
        self.assertEqual(parts._words(1, "plain plan plains plai" + rest)[:4], [n["plains"], n["plan"], n["plains"], n["plains"]])
        for wrong in ("acadx", "academicx", "aca"):
            with self.subTest(wrong):
                self.assertEqual(named(parts._words, 1, wrong + rest)[0], "part-word")

    def test_letters_outside_ascii(self):
        """The Kelvin sign is no k, though lower() makes it one; nor is a dotted capital I an i."""
        for word in ("\u212aind", "\u0130tem", "kin\u0111"):
            with self.subTest(ascii(word)):
                words = self.made[0].split()
                words[6] = word
                self.assertEqual(named(parts.combine, [" ".join(words), self.made[1]]),
                                 ("part-word", "part 1, word 7 is not a word of the list: compare it with the sheet"))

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

    def test_only_our_kind_and_before_any_key_stretching(self):
        """Another iteration exponent (15 would be 4 runs of 82 million PBKDF2 rounds), the flag of the other kind, or a
        group number other than 0 in a set of one group: part-kind, in any place, and PBKDF2 has not run."""
        m = self.made
        theirs = {"exponent 15": [remade(p, iteration_exponent=15) for p in m],
                  "exponent 0": [remade(p, iteration_exponent=0) for p in m],
                  "flag not set": [remade(p, extendable=False) for p in m],
                  "group 1 of 1": [remade(p, group_index=1) for p in m],
                  "group 15 of 1": [remade(p, group_index=15) for p in m],
                  "2 groups of 1": [remade(p, group_threshold=2) for p in m]}
        lib = shamir_mnemonic.generate_mnemonics(1, [(2, 3)], SECRET, b"", extendable=False)[0]
        with mock.patch.object(cipher.hashlib, "pbkdf2_hmac") as pbkdf2:
            for what, other in theirs.items():
                with self.subTest(what):
                    self.assertEqual(named(parts.combine, other[:2]), ("part-kind", "part 1 is no part of emergency "
                                                                       "recovery: it is of another kind"))
                    self.assertEqual(named(parts.combine, [m[0], other[1]])[:1], ("part-kind",))
                    self.assertEqual(named(parts.combine, [m[0], m[1], other[2]])[:1], ("part-kind",))
                    self.assertEqual(named(parts.combine, other[:1])[:1], ("part-kind",))
            self.assertEqual(named(parts.combine, lib[:2])[0], "part-kind")
            self.assertEqual(pbkdf2.call_count, 0)

    def test_one_key_stretching_run(self):
        """All 16 parts of a set where 2 are needed: each further part is checked, and the decryption (4 PBKDF2
        rounds) runs once, not once for each."""
        made = parts.split(SECRET, 2, 16)
        with mock.patch.object(cipher.hashlib, "pbkdf2_hmac", wraps=hashlib.pbkdf2_hmac) as pbkdf2:
            self.assertEqual(parts.combine(made), SECRET)
        self.assertEqual(pbkdf2.call_count, 4)

    def test_wrong_types_and_too_much(self):
        """Never a TypeError and never a long scan: a list or tuple of strings, at most 16, each a part's length."""
        for given in (None, 123, b"x", bytearray(b"abc"), {"a": 1}, (p for p in self.made[:2]), [self.made[0].encode()],
                      [self.made[0], None], [1, 2], self.made[0]):
            with self.subTest(type(given).__name__), self.assertRaises(util.KiwiError):
                parts.combine(given)
        self.assertEqual(parts.combine(tuple(self.made[:2])), SECRET)
        self.assertEqual(named(parts.combine, list(self.made) * 6), ("parts-many", "18 parts are given, and a set has 16 at most"))
        self.assertEqual(named(parts.combine, [self.made[0], "acad " * 200_000]),
                         ("part-length", "part 2 is far longer than a part: a part has 33 words"))
        spaced = "\n".join(" ".join(w[:4] for w in line) for line in (self.made[1].split()[:17], self.made[1].split()[17:]))
        self.assertEqual(parts.combine([self.made[0], " " * (parts.LONGEST - len(spaced)) + spaced]), SECRET)

    def test_a_part_that_does_not_fit(self):
        """More parts given than needed: each has to give the same secret with the others, in any place, 2 of 3 and
        3 of 5. Also with the digest check taken out (a forged part that passes it is one in 2^32): then the comparison
        with the first ones finds it."""
        # this set's own first words and another value, as a forged part would be (its checksum is whole)
        forged = remade(self.made[2], value=bytes(32))
        five = parts.split(SECRET, 3, 5)
        forged5 = remade(five[4], value=bytes(32))
        sets = [list(p) for p in itertools.permutations([self.made[0], self.made[1], forged])]
        sets += [five[:3] + [forged5], [forged5] + five[:4], five[:2] + [forged5] + five[2:4]]
        without = mock.patch.object(shamir, "_recover_secret", lambda _need, s: shamir._interpolate(s, shamir.SECRET_INDEX))
        for digest in (True, False):
            with contextlib.nullcontext() if digest else without:
                for i, given in enumerate(sets):
                    with self.subTest(digest=digest, set=i):
                        self.assertEqual(named(parts.combine, given), ("parts-wrong", "these parts do not fit together, "
                                                                       "though each one is whole"))
        for given in ([self.made[0], forged], [forged5] + five[1:3]):      # as many as needed: the digest finds it
            self.assertEqual(named(parts.combine, given)[0], "parts-wrong")

    def test_parts_that_look_alike(self):
        """The same first two words and another number needed: other sets. Another set that drew the same identifier:
        they do not fit. The same part number with another value: the same part twice."""
        self.assertEqual(named(parts.combine, [self.made[0], remade(self.made[1], member_threshold=3)])[0], "parts-sets")
        other = parts.split(SECRET)
        same_id = remade(other[1], identifier=Share.from_mnemonic(self.made[0]).identifier)
        self.assertEqual(named(parts.combine, [self.made[0], same_id])[0], "parts-wrong")
        self.assertEqual(named(parts.combine, [self.made[0], self.made[1], remade(self.made[1], value=bytes(32))]),
                         ("parts-same", "parts 2 and 3 are the same part"))

    def test_no_error_repeats_a_word(self):
        """Whatever is wrong, the text is a fixed one with numbers, never a word of a part (a mistyped word is close to
        the real one), and nothing of the library hangs on the error (named() checks cause and context)."""
        m, words = self.made, self.made[0].split()
        wrong = "these parts do not fit together, though each one is whole"
        other = "part 2 is no part of emergency recovery: it is of another kind"
        cases = [
            ([swap_word(m[0], 4), m[1]], "part-check", "part 1: a word is wrong, its check does not match: compare each word with the sheet"),
            ([" ".join(words[:-1]), m[1]], "part-length", "part 1 has 32 words, and a part has 33: one is missing or one too many"),
            ([m[0], m[0] * 40], "part-length", "part 2 is far longer than a part: a part has 33 words"),
            ([m[0]], "parts-few", "2 parts are needed, and 1 is given"),
            ([m[0], m[0]], "parts-same", "parts 1 and 2 are the same part"),
            ([" ".join(words[:5] + [words[5] + "x"] + words[6:]), m[1]], "part-word",
             "part 1, word 6 is not a word of the list: compare it with the sheet"),
            ([" ".join(words[:5] + [words[5][:3]] + words[6:]), m[1]], "part-word",
             "part 1, word 6 is not a word of the list: compare it with the sheet (at least its first 4 letters)"),
            ([m[0], remade(m[1], group_threshold=2)], "part-kind", other),          # the library's own error, with words
            ([m[0], remade(m[1], extendable=False)], "part-kind", other),
            ([m[0], remade(m[1], iteration_exponent=15)], "part-kind", other),
            ([m[0], parts.split(SECRET)[1]], "parts-sets", "parts 1 and 2 are of different sets: all parts of one set "
                                                          "begin with the same two words"),
            ([m[0], remade(m[1], value=bytes(32))], "parts-wrong", wrong),
            ([m[0], m[1], remade(m[2], value=bytes(32))], "parts-wrong", wrong),
            (list(m) * 6, "parts-many", "18 parts are given, and a set has 16 at most"),
        ]
        for i, (given, name, text) in enumerate(cases):
            with self.subTest(name=name, case=i):
                self.assertEqual(named(parts.combine, given), (name, text))
        # a value too wide for 32 bytes (its padding bits set), with a whole checksum: the library's error has words
        idx = wordlist.mnemonic_to_indices(m[1])[:-3]
        idx[4] |= 1 << 9
        padding = wordlist.mnemonic_from_indices(idx + rs1024.create_checksum(idx, slip.CUSTOMIZATION_STRING_EXTENDABLE))
        self.assertEqual(named(parts.combine, [m[0], padding]), ("part-kind", other))

if __name__ == "__main__":
    unittest.main()
