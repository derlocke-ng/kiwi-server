"""The emergency key: a key of its own on the secret store's list, whose secret exists whole only in memory while its parts
are made or put together (docs/design/emergency-recovery.md, backlog 365).

32 random bytes are the age identity itself: under the hybrid prefix when the store's keys are hybrid, under the classic one
when they are classic (the design's proof, tests/drills/emergency-key-pq.py). They are split into parts (parts.py), the
parts are shown once and printed on sheets, and the bytes are forgotten. What stays is the public half on the list, and the
copy key made from the identity, which gives every network backup its second signature (backup.SECOND). Before the key goes
on the list, two of the new parts are typed back: the key on the list is the one they give back, or nothing changes.

Nothing of a part or of the key reaches an argument list, the environment, a log, the audit log, a job's text or a file
on a disk; the sheets are the one thing a person saves or prints on purpose.
"""
import os
import time

from . import fleetstate, parts as partsmod, store as storemod, util
from .util import KiwiError

NAME = storemod.EMERGENCY
NEEDED, PARTS = partsmod.NEEDED, partsmod.PARTS


def identity_of(secret, pq):
    """The age identity 32 bytes are: hybrid (ML-KEM-768 with X25519) or classic (X25519)."""
    if not isinstance(secret, bytes) or len(secret) != partsmod.SECRET_BYTES:
        raise KiwiError("an emergency key is %d bytes" % partsmod.SECRET_BYTES)
    return storemod._bech32("age-secret-key-pq-" if pq else "age-secret-key-", secret).upper()


class Made:
    """A new emergency key, split: its parts, its public half and its copy key. The identity itself is not kept. Nothing of
    a part shows in its repr (a traceback, a log)."""
    __slots__ = ("parts", "public", "copy_key", "needed", "pq", "at")

    def __init__(self, parts, public, copy_key, needed, pq, at):
        self.parts, self.public, self.copy_key, self.needed, self.pq, self.at = list(parts), public, copy_key, needed, pq, at

    def __repr__(self):
        return "<emergency key: %d of %d parts>" % (self.needed, len(self.parts))

    __str__ = __repr__


def make(pq, needed=NEEDED, count=PARTS, now=None):
    """A new emergency key of the store's kind, split into `count` parts of which any `needed` give it back."""
    secret = os.urandom(partsmod.SECRET_BYTES)
    words = partsmod.split(secret, needed, count)
    identity = identity_of(secret, pq)
    public = storemod.public_of(identity)
    if storemod.is_pq(public) != bool(pq):
        raise KiwiError("age made a key of the other kind: nothing changed")
    return Made(words, public, storemod.copy_key_from(identity), needed, bool(pq), int(now or time.time()))


def from_parts(typed, pq):
    """The emergency key's identity from parts (strings of words): parts.combine's errors, each naming a part by its number."""
    return identity_of(partsmod.combine(list(typed)), pq)


def check(made, typed):
    """Two or more of the parts just made, typed back from the sheets: None when they give the key back. NamedError
    otherwise, and nothing changes: a word that is wrong, too few parts, or parts of another set."""
    identity = from_parts(typed, made.pq)
    if storemod.public_of(identity) != made.public:
        raise util.NamedError("parts-other", "these parts give another key: they are not of the set just made. Type two "
                                             "parts from the new sheets")


def checked(typed, public, pq):
    """The public half and the copy key that typed parts give, after checking that the public half is `public`: what goes
    on the list (a controller that made the parts and hands them over in one step, `secrets emergency --take`)."""
    identity = from_parts(typed, pq)
    got = storemod.public_of(identity)
    if got != public:
        raise util.NamedError("parts-other", "these parts give another key: they are not of the set just made. Type two "
                                             "parts from the new sheets")
    return got, storemod.copy_key_from(identity)


# ---- what is kept: the set's numbers and day, nothing secret (the network's state file) -------------------------------

def record(fleet_dir, public, needed, count, at, by=""):
    """The new set: its public half, how many parts, how many needed, the day, who made it."""
    fleetstate.change(fleet_dir, lambda state: state.update(emergency={
        "key": public, "needed": int(needed), "parts": int(count), "at": int(at), "by": str(by or "")[:60]}))


def status(fleet, state):
    """{"parts", "needed", "at", "tried"} of the emergency key on the store's list, None without one. A key on the list
    whose set this network did not note (made with a network backup of elsewhere): parts and needed are None."""
    st = storemod.Store.for_fleet(fleet.path)
    if not st.exists():
        return None
    public = dict(st.ways()).get(NAME)
    if not public:
        return None
    rec = state.get("emergency") if isinstance(state.get("emergency"), dict) else {}
    if rec.get("key") != public:
        return {"parts": None, "needed": None, "at": 0, "tried": 0}
    tried = state.get("emergency_tried") if isinstance(state.get("emergency_tried"), dict) else {}
    return {"parts": rec.get("parts"), "needed": rec.get("needed"), "at": rec.get("at") or 0,
            "tried": tried.get("at") if tried.get("key") == public else 0}
