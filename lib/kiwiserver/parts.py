"""The parts of emergency recovery: a secret split into words on paper, any `needed` of them giving it back
(docs/design/emergency-recovery.md, backlog 365).

SLIP-39 does the work, in SatoshiLabs' reference implementation (lib/shamir_mnemonic, vendored unchanged; its list of
files in lib/shamir_mnemonic/SOURCE). What is fixed here, because it stands on paper for years:

- 256 bits, so 33 words a part: the emergency key is a hybrid age identity, and age makes one from 32 bytes;
- one group: `needed` of `parts` (2 of 3 unless said otherwise, at most 16 parts, never fewer than 2 needed);
- no passphrase, the extendable flag set (a later set of the same secret could be made; the design makes a new
  secret instead), iteration exponent 1 (the encryption adds nothing without a passphrase: SLIP-39's default).

A word is known by its first 4 letters, as the sheet says. The errors name the part and the word by their numbers and never
repeat a word: a mistyped word is still close to the right one. The library's own messages and objects stay in here
(release 0.3.0 shows a part's value in a repr), so nothing of a part reaches a log or a traceback through this module.
"""
from shamir_mnemonic import constants as slip, rs1024, shamir, wordlist
from shamir_mnemonic.share import Share
from shamir_mnemonic.utils import MnemonicError

from . import util

SECRET_BYTES = 32
WORDS = 33              # a part of a 256-bit secret (SLIP-39: 7 words of its own, 26 of the value)
PREFIX = 4              # letters that tell a word (each word of the list is the only one with its first four)
NEEDED, PARTS = 2, 3
MOST = slip.MAX_SHARE_COUNT
EXTENDABLE = True
ITERATION_EXPONENT = 1


def split(secret, needed=NEEDED, parts=PARTS):
    """`parts` parts of a 32-byte secret, each a string of 33 words; any `needed` of them give it back."""
    if not isinstance(secret, bytes) or len(secret) != SECRET_BYTES:
        raise util.KiwiError("a secret to split is %d bytes" % SECRET_BYTES)
    if not 2 <= needed <= parts <= MOST:
        raise util.KiwiError("parts: from 2 to %d, and from 2 of them up to all needed (asked: %s of %s)" % (MOST, needed, parts))
    groups = shamir.generate_mnemonics(1, [(needed, parts)], secret, b"", extendable=EXTENDABLE,
                                       iteration_exponent=ITERATION_EXPONENT)
    return list(groups[0])


def _words(n, text):
    """The list's indices of one part's words, typed in full or by their first 4 letters, in either case."""
    out = []
    for i, typed in enumerate(str(text or "").lower().split(), 1):
        if typed in wordlist.WORD_INDEX_MAP:
            out.append(wordlist.WORD_INDEX_MAP[typed])
            continue
        found = [w for w in wordlist.WORDLIST if w.startswith(typed[:PREFIX])] if len(typed) >= PREFIX else []
        if len(found) != 1 or not found[0].startswith(typed):
            raise util.NamedError("part-word", "part %d, word %d is not a word of the list: compare it with the sheet%s"
                                  % (n, i, "" if len(typed) >= PREFIX else " (at least its first %d letters)" % PREFIX))
        out.append(wordlist.WORD_INDEX_MAP[found[0]])
    if len(out) != WORDS:
        raise util.NamedError("part-length", "part %d has %d words, and a part has %d: one is missing or one too many"
                              % (n, len(out), WORDS))
    return out


def _part(n, text):
    """One part read and checked: its words, its checksum, and that it is of Kiwi's kind (one group, 256 bits)."""
    idx = _words(n, text)
    id_exp = idx[0] << slip.RADIX_BITS | idx[1]
    extendable = bool(id_exp >> slip.ITERATION_EXP_LENGTH_BITS & 1)
    if not rs1024.verify_checksum(idx, slip.CUSTOMIZATION_STRING_EXTENDABLE if extendable else slip.CUSTOMIZATION_STRING_ORIG):
        raise util.NamedError("part-check", "part %d: a word is wrong, its check does not match: compare each word with the sheet" % n)
    try:
        share = Share.from_mnemonic(wordlist.mnemonic_from_indices(idx))
    except MnemonicError:
        share = None
    if (share is None or share.group_count != 1 or share.group_threshold != 1 or share.member_threshold < 2
            or len(share.value) != SECRET_BYTES):
        raise util.NamedError("part-kind", "part %d is no part of emergency recovery: it is of another kind" % n)
    return share


def combine(texts):
    """The secret back from parts (strings of words). NamedError with the first thing wrong: a word that is not on the
    list (part-word), a part too short or too long (part-length), a wrong word (part-check), a part of another kind
    (part-kind), parts of different sets (parts-sets), the same part twice (parts-same), too few (parts-few), or parts
    that do not fit together (parts-wrong)."""
    if isinstance(texts, (str, bytes)):
        raise util.KiwiError("parts are given as a list, one string of words each")
    shares = [_part(n, t) for n, t in enumerate(texts, 1)]
    if not shares:
        raise util.NamedError("parts-few", "no part given")
    first = shares[0]
    for n, s in enumerate(shares[1:], 2):
        if s.common_parameters() != first.common_parameters() or s.member_threshold != first.member_threshold:
            raise util.NamedError("parts-sets", "parts 1 and %d are of different sets: all parts of one set begin with the same "
                                  "two words" % n)
    seen = {}
    for n, s in enumerate(shares, 1):
        if s.index in seen:
            raise util.NamedError("parts-same", "parts %d and %d are the same part" % (seen[s.index], n))
        seen[s.index] = n
    need = first.member_threshold
    if len(shares) < need:
        raise util.NamedError("parts-few", "%d parts are needed, and %d %s given" % (need, len(shares), "is" if len(shares) == 1 else "are"))
    # the first `need` give the secret; each further part, with all but one of those, has to give the same
    secret = _secret(shares[:need])
    for extra in shares[need:]:
        if _secret(shares[:need - 1] + [extra]) != secret:
            raise util.NamedError("parts-wrong", "these parts do not fit together, though each one is whole")
    return secret


def _secret(shares):
    try:
        group = shamir.ShareGroup()
        for s in shares:
            group.add(s)
        return shamir.recover_ems({0: group}).decrypt(b"")
    except MnemonicError:
        pass
    raise util.NamedError("parts-wrong", "these parts do not fit together, though each one is whole")
