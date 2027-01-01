"""Two copies of a fleet that both changed since they last agreed, made one.

Every sync leaves a base behind: what both sides held then (`control/base.age`, encrypted
for the store's keys like everything else at rest). With it each file is told apart:
changed here, changed there, or on both sides. A file one side changed is taken from that
side. A file both changed is merged when it is a list that only grows (the machines' host
keys), or the fleet file, key by key, when the two sides changed different keys (one machine's
setting on the page, another's in the app); so is the list of the store's keys (merge_ways). It is
named otherwise: then a person says which copy counts.
"""
import contextlib
import json
import hashlib
import difflib
import itertools
import os
import re
import shutil
import stat
import tempfile

from . import config, store as storemod, util
from .util import KiwiError

# (one for each other side: a sync with a folder says nothing about what the control node has)
BASE, FOLDER_BASE = os.path.join("control", "base.age"), os.path.join("control", "base-folder.age")
LISTS = ("secrets/known_hosts", "secrets/known_hosts.initramfs")    # lines; both sides' are kept
# YAML files merged key by key: the page changes one machine's setting, the app another's, and
# both are kept. Only a key both sides changed, to different values, needs a person.
YAMLS = ("fleet.yaml", "federation.yaml")
# The secret store's JSON maps, merged key by key as well (a machine's MAC on one side, a pin on
# the other); of one key both changed, the entry with the later "seen" or "at" counts.
PINS = "secrets/pins.json"
JSONS = ("secrets/macs.json", PINS, "secrets/unlock_controllers.installed.json")     # (the last: which keys each boot system has, by machine)
FOLDER_KEYS = "secrets/" + storemod.FOLDER_KEYS     # every key of both sides
# Files of the store that hold nothing secret: what differs in them is shown as it is.
OPEN = ("secrets/macs.json",)
_MISSING, _CONFLICT = object(), object()


def _is_token(path):
    return path.startswith("secrets/") and path.endswith(".token") and "/" not in path[len("secrets/"):]


def _token_at(data):
    """When a login token was kept, or a login's key made (its "at"), 0 when it does not say."""
    try:
        return int(json.loads(data.decode()).get("at") or 0)
    except (ValueError, AttributeError, TypeError):
        return 0


def _merge_value(b, h, t, keep=None):
    if h == t or t == b:
        return h
    if h == b:
        return t
    if isinstance(h, dict) and isinstance(t, dict) and isinstance(b, (dict, type(_MISSING))):
        base = b if isinstance(b, dict) else {}
        out = {}
        for k in list(h) + [k for k in t if k not in h] + [k for k in base if k not in h and k not in t]:
            v = _merge_value(base.get(k, _MISSING), h.get(k, _MISSING), t.get(k, _MISSING), keep)
            if v is _CONFLICT:
                return _CONFLICT
            if v is not _MISSING:
                out[k] = v
        return out
    return {"here": h, "there": t}.get(keep, _CONFLICT)        # (a person's answer, for this key alone)


def _when(v):
    """The time a JSON entry says it was seen or kept (seen, at), or None."""
    if isinstance(v, dict):
        for k in ("seen", "at"):
            if isinstance(v.get(k), (int, float)):
                return v[k]
    return None


def _seeds(d):
    """How many seeds the pins keep, every one the network had: who has more of them rotated last."""
    return len(config.old_seeds(d))


def _pin_is_over(k, base, lacks, has):
    """Is this pin of `has`, which `lacks` has not, one that is over? The app's database got another value there since (its
    `.given/`), or the app was moved away (`.moved/`). With it back the app would get a password its database does not take."""
    if k.startswith((".", "removed/")) or k.count("/") != 2:
        return False
    mark = next((m for m in (".moved/" + k, ".given/" + k) if m in lacks), None)
    if mark is None or base.get(mark) == lacks[mark]:
        return False            # (nothing said there, or nothing since the last sync: this pin is the newer word)
    if lacks[mark] == has[k]:
        return mark.startswith(".moved/")       # (the same value either way)
    if _seeds(lacks) != _seeds(has):
        return _seeds(lacks) > _seeds(has)
    # the same seeds: the pin is the newer one when `has` set that very value aside (a move onto a machine with an older copy)
    return lacks[mark] not in [v for x, v in has.items() if x.startswith("removed/") and x.endswith("/" + k)]


def merge_json(b, h, t, keep=None):
    """Three JSON maps (bytes; base may be None) merged key by key, as bytes, or None when a key
    changed on both sides and no time says which is newer."""
    try:
        bd = json.loads(b.decode()) if b is not None else {}
        hd, td = json.loads(h.decode()), json.loads(t.decode())
    except (ValueError, UnicodeDecodeError):
        return None
    if not all(isinstance(x, dict) for x in (bd, hd, td)):
        return None
    out = {}
    for k in list(hd) + [k for k in td if k not in hd] + [k for k in bd if k not in hd and k not in td]:
        hv, tv = hd.get(k, _MISSING), td.get(k, _MISSING)
        v = _merge_value(bd.get(k, _MISSING), hv, tv)
        if hv is _MISSING and v is tv and _pin_is_over(k, bd, hd, td) or tv is _MISSING and v is hv and _pin_is_over(k, bd, td, hd):
            continue
        if v is _CONFLICT and k.startswith((".given/", ".tried/", ".seed-given/")):      # (the pins: what a machine was given; its next apply notes it again)
            v = tv if hv is _MISSING or (tv is not _MISSING and _seeds(td) > _seeds(hd)) else hv
        if v is _CONFLICT:
            wh, wt = _when(hv), _when(tv)
            if wh is not None and wt is not None:
                v = hv if wh >= wt else tv
            elif not keep:
                return None
            else:
                v = hv if keep == "here" else tv
        if v is not _MISSING:
            out[k] = v
    if out == hd:
        return h
    if out == td:
        return t
    return (json.dumps(out, indent=1, sort_keys=True) + "\n").encode()


def _inner_comments(text):
    """The comment lines after the leading ones: a merge writes the file anew and would lose them."""
    lines = (text or b"").decode(errors="replace").splitlines()
    i = 0
    while i < len(lines) and lines[i].startswith("#"):
        i += 1
    return [ln for ln in lines[i:] if ln.lstrip().startswith("#") or " #" in ln]


def merge_yaml(b, h, t, keep=None):
    """Three YAML files (bytes; base may be None) merged key by key, as bytes, or None when a key
    changed on both sides to different values (or a side is no YAML). The text of the side whose
    data the result equals is kept as it is; a new text keeps here's leading comment lines. A file
    with comments of its own further down is not merged (they would be lost): a person decides,
    as before. The page writes the fleet file without them."""
    import yaml
    if any(_inner_comments(x) for x in (b, h, t)):
        return None
    try:
        bd = yaml.safe_load(b) if b is not None else _MISSING
        hd, td = yaml.safe_load(h), yaml.safe_load(t)
    except yaml.YAMLError:
        return None
    out = _merge_value(bd if bd is not None else _MISSING, hd, td, keep)
    if out is _CONFLICT or out is _MISSING:
        return None
    if out == hd:
        return h
    if out == td:
        return t
    return _head(h) + yaml.safe_dump(out, sort_keys=False, allow_unicode=True, width=1000).encode()


def _head(data):
    """The leading comment lines of a file."""
    lines = data.decode(errors="replace").splitlines()
    return "".join(x + "\n" for x in itertools.takewhile(lambda x: x.startswith("#"), lines)).encode()


WAYS, SALT = "secrets.recipients", "control/salt"
NEVER_OUT = ("control", "recovery", storemod.EMERGENCY)     # the network password's key, the recovery key, the emergency key: only their own commands replace them
# what is made together with one of the two, and good for nothing beside another one: it comes from the side whose key counts
COPY_LOGIN = "secrets/copy-login.json"
ANSWERS = "secrets/answers.age"         # the control node's alone (answers.py): no controller can open it, or has another one to say
ITS_OWN = (COPY_LOGIN, "secrets/controllers.json", ANSWERS, FOLDER_KEYS)     # what a control node or a sync writes itself: nothing a person added or misses
WITH = {SALT: "control", COPY_LOGIN: "control", "secrets/" + storemod.COPY_KEY: "recovery", "secrets/" + storemod.COPY_KEY_FOR: "recovery",
        "secrets/" + storemod.EMERGENCY_COPY_KEY: storemod.EMERGENCY}


OWN_KEY = "the control node's key"


def _own_key(*trees):
    """Is the control node's key its own in one of these trees' lists (storeopen.py), and not made by a network password?"""
    return any(storemod.CONTROL_OWN in _text(t) for t in trees if t)


def way_words(name, *trees):
    """A key of the list in words. `trees`: whose lists say whether the control node's key comes from a network password."""
    return {"control": OWN_KEY if _own_key(*trees) else "the network password", "recovery": "the recovery key", storemod.EMERGENCY: "the emergency key"}.get(
        name, "the controller key of %s" % name)


def late(here, there):
    """(here, there): whether that side lacks a key that signs the synced folder and that the other one has. Such a key is made when
    somebody is removed: a side without it did not know of that removal."""
    h, t = [set(storemod.folder_keys_in(x.get(FOLDER_KEYS))) for x in (here, there)]
    return bool(t - h), bool(h - t)


def merge_ways(base, here, there, keep=None):
    """The list of the store's keys, merged key by key: (its content, {"control", "recovery": the copy whose key it is, where
    the two differ}, [what both sides gave another key, in words]). A key that was removed on either side stays out, also when
    the copy of the last sync does not know it; one that joined again since is in."""
    texts = [(x.get(WAYS) or b"").decode(errors="replace") for x in (base, here, there)]
    b, h, t = [storemod.list_ways(x) for x in texts]
    hr, tr = [storemod.list_removed(x) for x in texts[1:]]
    # the removals either side knows; over, once one says the key joined again
    removed = {r: hr.get(r, False) or tr.get(r, False) for r in set(hr) | set(tr)}
    out_now = {k for (k, _tag), back in removed.items() if not back}

    def text(ways, lost=()):
        """The list; as the side has it which holds the same."""
        lines = storemod.list_removals(list(ways) + list(lost), ways, removed)
        for side, side_ways, its in ((here, h, hr), (there, t, tr)):
            if sorted(ways) == sorted(side_ways) and lines == its:
                return side[WAYS]
        return storemod.Store._ways_text(ways, storemod.list_id(texts[1]), lines, _own_key(here, there)).encode()

    of = lambda ways, name: [k for n, k in ways if n == name]           # noqa: E731

    def answer(ways, both, lost=()):
        sides = {name: here if of(ways, name) == of(h, name) else there for name in NEVER_OUT if of(h, name) != of(t, name)}
        return text(ways, lost), sides, both

    # a rekey on one side: age encrypts for one kind of key only, so the two lists cannot become one
    kinds = [{storemod.is_pq(k) for _n, k in ways} for ways in (b, h, t)]
    if kinds[1] != kinds[2]:
        moved, other = ((here, h), (there, t)) if kinds[1] != kinds[0] else ((there, t), (here, h))
        changed = [n for n, k in other[1] if (n, k) not in b and storemod.key_sum(k) not in out_now] + \
            [n for n, k in b if k not in {x for _n, x in other[1]} and n in {x for x, _k in moved[1]}]
        if not changed or keep:
            return answer(moved[1] if not changed else h if keep == "here" else t, [], h + t)
        return answer(h, ["the secret store's keys (hybrid on one side only, and the other side changed: %s)"
                          % ", ".join(sorted({way_words(n, here, there) for n in changed}))])

    names = [{k: n for n, k in ways} for ways in (b, h, t)]

    def stays(k):
        s = storemod.key_sum(k)
        if s in out_now:
            return False
        if k in names[1] and k in names[2]:
            return True
        # on one side only: it joined there. Known to both at the last sync, it joined again when the other still has the
        # removal that is over here; else the other's list has gone back to one from before it joined
        lacks = tr if k in names[1] else hr
        return k not in names[0] or any(r[0] == s and lacks.get(r) is False for r in removed)
    ways = []
    for k in list(names[1]) + [k for k in names[2] if k not in names[1]]:
        if stays(k):
            bn, hn, tn = [x.get(k) for x in names]
            ways.append((tn if hn in (None, bn) and tn else hn, k))
    both, lost = [], []
    for name in NEVER_OUT:
        if not of(ways, name):
            hk, tk, bk = of(h, name), of(t, name), of(b, name)
            ways += [(name, k) for k in (tk if not hk or hk == bk and tk else hk)]
    for name in sorted({n for n, _k in ways} - {"unnamed"}):
        if len(of(h, name)) != 1 or len(of(t, name)) != 1 or len(of(ways, name)) != 2:
            continue                        # (a name one side has twice names no one key: all of them stay)
        if not keep:
            both.append(way_words(name, here, there))
        drop = of(t, name)[0] if keep != "there" else of(h, name)[0]
        ways.remove((name, drop))
        lost.append((name, drop))
    return answer(ways, both, lost)


def _text(tree):
    return (tree.get(WAYS) or b"").decode(errors="replace")


def _keys_of(tree, *names):
    return [(n, k) for n, k in storemod.list_ways(_text(tree)) if n in names]


def folder_ways(here, there, last=b""):
    """The list of the store's keys that a merge with a synced folder ends with, as merge_ways gives it; None when both sides know the
    same removals (late): then merge_ways makes it. Else who knows more says who is in, and the other side's list does not count. When
    each side removed somebody, who is in both lists stays, and nobody whom one of the two removed; the recovery key and the network
    password are the other side's then, unless that one was replaced here. Who joined here since the last sync stays too: `last` is the
    list then (b"": not known)."""
    late_here, late_there = late(here, there)
    if not (late_here or late_there):
        return None
    h, t = [storemod.list_ways(_text(x)) for x in (here, there)]
    known, listed, names = {k for _n, k in storemod.list_ways(last.decode(errors="replace"))}, {k for _n, k in t}, {n for n, _k in t}
    kinds = [{storemod.is_pq(k) for _n, k in x} for x in (h, t)]        # (a rekey on one side gave everyone another key: by name then)
    joined = [(n, k) for n, k in h if known and k not in known | listed and n not in names and storemod.is_pq(k) in kinds[1]]
    side, says, ways = (there, [there], t + joined) if not late_there else (here, [here], h)
    if late_here and late_there:
        says, ways = [there, here], [(n, k) for n, k in h if n in NEVER_OUT or k in listed or (n, k) in joined or kinds[0] != kinds[1] and n in names]
    removed = {}
    for x in says:                          # (a side's removal of a key that it lists is over, whatever its line says)
        its = {storemod.key_sum(k) for _n, k in storemod.list_ways(_text(x))}
        removed.update({r: back or r[0] in its for r, back in storemod.list_removed(_text(x)).items()})
    out = {k for (k, _tag), back in removed.items() if not back}
    ways = [(n, k) for n, k in ways if n in NEVER_OUT or storemod.key_sum(k) not in out]
    if side is there or not late_here:
        # (one of the store's own keys that joined here, the first emergency key: what is made with it comes from here too)
        sides = {n: here if any(w[0] == n for w in joined) and side is there else side for n in NEVER_OUT}
        return _finished(ways, removed, sides, here, there)
    sides = {n: there if _keys_of(there, n) and not _replaced(here, there, n) and kinds[0] == kinds[1] else here for n in NEVER_OUT}
    now = [w for w in ways if w[0] not in NEVER_OUT] + [w for n in NEVER_OUT for w in _keys_of(sides[n], n)]
    return _finished(now, removed, sides, here, there, now + _keys_of(here, *NEVER_OUT))


def _replaced(here, there, name):
    """Whether the other side's recovery key (or network password, `name`) is one that was replaced here."""
    gone = {k for (k, _tag), back in storemod.list_removed(_text(here)).items() if not back}
    return any(storemod.key_sum(k) in gone for _n, k in _keys_of(there, name))


def not_known(here, there):
    """(what the other side did not know when it was saved, in words: who was removed here, or a new recovery key or network password;
    whether one that was removed may have saved it)."""
    h, t = [set(storemod.folder_keys_in(x.get(FOLDER_KEYS))) for x in (here, there)]
    new = [way_words(n, here, there).replace("the ", "the new ") for n in NEVER_OUT if _replaced(here, there, n)]
    if not new:
        return "who was removed here", True
    gone = {k for (k, _tag), back in storemod.list_removed(_text(here)).items() if not back} - {storemod.key_sum(k) for _n, k in _keys_of(there, *NEVER_OUT)}
    return " and ".join(new) + (", and maybe who was removed here" if len(h - t) > len(new) else ""), bool(gone)


def own_ways(merged, here, there):
    """The finished list again, with this side's recovery key and network password."""
    ways = storemod.list_ways(_text(merged))
    now = [w for w in ways if w[0] not in NEVER_OUT] + _keys_of(here, *NEVER_OUT)
    return _finished(now, storemod.list_removed(_text(merged)), dict.fromkeys(NEVER_OUT, here), here, there, ways)


def with_own_keys(tree, there):
    """The tree with the other side's network password, recovery key and emergency key, and what goes with each. A side that moved to
    another kind of key stays as it is: the two lists cannot become one (merge_ways asks)."""
    mine, theirs = [storemod.list_ways(_text(x)) for x in (tree, there)]
    if {storemod.is_pq(k) for _n, k in mine} != {storemod.is_pq(k) for _n, k in theirs}:
        return tree
    out = dict(tree)
    out[WAYS] = _finished([w for w in mine if w[0] not in NEVER_OUT] + _keys_of(there, *NEVER_OUT), storemod.list_removed(_text(tree)), {
        n: there for n in NEVER_OUT}, tree, there)[0]
    for path, name in WITH.items():
        if _keys_of(tree, name) != _keys_of(there, name):
            out.pop(path, None)
            if path in there:
                out[path] = there[path]
    return out


def _finished(ways, removed, sides, here, there, before=()):
    lines = storemod.list_removals(list(before) or ways, ways, removed)
    for x in (here, there):                         # (as the side has it which holds the same)
        if sorted(storemod.list_ways(_text(x))) == sorted(ways) and storemod.list_removed(_text(x)) == lines:
            text = x[WAYS]
            break
    else:
        text = storemod.Store._ways_text(ways, storemod.list_id(_text(here)), lines, _own_key(here, there)).encode()
    return text, {name: sides[name] for name in NEVER_OUT if _keys_of(here, name) != _keys_of(there, name)}, []


# ---- what came through a synced folder ---------------------------------------------------------
# A controller that did not know of a removal takes what the one who was removed saves. So it notes what came through the folder,
# setting by setting: when somebody who knew of the removal does not have it, a person says whether it stays (controlsync._reconcile).
def _sum(value):
    try:
        text = json.dumps(value, sort_keys=True, default=str)
    except TypeError:                   # (keys that do not sort)
        text = repr(value)
    return hashlib.sha256(text.encode()).hexdigest()


def _items(tree):
    """{(path, key, key …): a hash of the value}: the settings of a map one by one, the lines of a list, any other file whole."""
    import yaml
    out = {}

    def walk(value, at):
        if isinstance(value, dict) and value and len({str(k) for k in value}) == len(value):       # (80 and "80": as one)
            for k, v in value.items():
                walk(v, at + (str(k),))
        else:
            out[at] = _sum(value)
    for path, data in tree.items():
        if path in (WAYS, ANSWERS, FOLDER_KEYS, *WITH):
            continue
        if path in LISTS:
            out.update({(path, x): "" for x in data.decode(errors="replace").splitlines() if x.strip()})
            continue
        got = None
        if path in YAMLS + JSONS:
            with contextlib.suppress(ValueError, yaml.YAMLError):
                got = (json.loads if path in JSONS else yaml.safe_load)(data.decode())
        walk(got if isinstance(got, dict) else data.decode("latin-1"), (path,))
    return out


def came(before, after, had=None):
    """The note of what came through the folder (bytes), when this copy goes from the tree `before` to `after`; `had`: the note so far.
    What was noted and is in `before` stays in it: a cut may leave that here."""
    b, a = [set(_items(x).items()) for x in (before, after)]
    return json.dumps(sorted(a - b | set(_noted(had)) & (a | b))).encode()


def _noted(note):
    return [(tuple(k), v) for k, v in json.loads(note or b"[]")]


def in_doubt(note, here, there):
    """What came here through the folder (`note`), is here as it came, and is not on the other side: the keys of _items."""
    h, t = _items(here), _items(there)
    return [k for k, v in _noted(note) if h.get(k) == v and t.get(k) != v]


def doubt_words(doubt, here, there):
    """in_doubt in words: machines, devices and settings by name, files by theirs."""
    network, t = {p: here[p] for p in YAMLS if p in here}, _items(there)
    names = one_sided(_without(network, set(_items(network)) - set(doubt), {}), there) if doubt else []
    # (one_sided has what is not there at all; here is what has another value there, also one of another kind)
    known, empty = {k[:n] for k in t for n in range(2, len(k) + 1)}, _sum({})
    other = [".".join(k[2:] if k[1] in ("hosts", "clients") else k[1:]) for k in doubt if k[0] in YAMLS and len(k) > 1 and (
        k in known or any(t.get(k[:n], empty) != empty for n in range(2, len(k))))]
    files = sorted({k[0] for k in doubt if k[0] not in YAMLS or len(k) == 1}, key=lambda p: (p not in LISTS + JSONS, p))       # (whom a machine is, first)
    return names + (["the setting%s %s%s" % ("s" * (len(other) != 1), ", ".join(other[:12]), " and %d more" % (len(other) - 12) if len(other) > 12 else "")]
                    if other else []) + (
        files[:12] + (["%d more files" % (len(files) - 12)] if len(files) > 12 else []))


def without(here, doubt, there):
    """The tree `here` without what is in doubt."""
    return _without(here, set(doubt), _items(there)) if doubt else here


def _without(tree, gone, there):
    import yaml
    out = dict(tree)
    for path in {k[0] for k in gone}:
        if (path,) in gone:
            out.pop(path, None)
        elif path in LISTS:
            got = [x for x in tree[path].decode(errors="replace").splitlines() if (path, x) not in gone]
            out[path] = "".join(x + "\n" for x in got).encode()
        else:
            def left(value, at):
                kept = {k: left(v, at + (str(k),)) if isinstance(v, dict) and v else v for k, v in value.items() if at + (str(k),) not in gone}
                # (a map that is empty now goes with its last setting, unless the other side has it)
                return {k: v for k, v in kept.items() if v != {} or value[k] == {} or any(x[:len(at) + 1] == at + (str(k),) for x in there)}
            got = left((json.loads if path in JSONS else yaml.safe_load)(tree[path].decode()), (path,))
            out[path] = (json.dumps(got, indent=1, sort_keys=True) + "\n").encode() if path in JSONS else _head(tree[path]) + \
                yaml.safe_dump(got, sort_keys=False, allow_unicode=True, width=1000).encode()
        if path in out and not got and not any(k[0] == path for k in there):
            del out[path]                       # (as such a map: an empty file goes too)
    return out


def list_rules(merged, here, there, me):
    """The rules for a list of the store's keys that comes through a synced folder (docs/design/signed-folder.md), asked of the finished
    one before it is taken: (whether it leaves out this controller, whose public key is `me`: then it is never taken; the recovery key
    or the network password, when it has another one than here; whom a side that is late takes out; whom it lets in). What is not empty
    needs a person's yes, by name. A side without any signing key cannot say who is late: then the last two hold for both."""
    now, had = [{k: n for n, k in storemod.list_ways(_text(x))} for x in (merged, here)]
    asks = late(here, there)[1] or bool(there) and not storemod.folder_keys_in(here.get(FOLDER_KEYS))
    moved = [sorted(way_words(n) for k, n in x.items() if k not in y and n not in NEVER_OUT) if asks else [] for x, y in ((had, now), (now, had))]
    return (me in had and me not in now, [way_words(n, merged, here) for n in NEVER_OUT if _keys_of(merged, n) != _keys_of(here, n)], *moved)


def new_ways(now, before):
    """Who opens the store by the list of the tree `now` and did not by the one of `before`, in words; after a rekey, which gives everyone
    another key, by name."""
    n, b = [storemod.list_ways(_text(x)) for x in (now, before)]
    rekeyed = {storemod.is_pq(k) for _n, k in n} != {storemod.is_pq(k) for _n, k in b}
    had = {name if rekeyed else k for name, k in b}
    return sorted({way_words(name, now, before) for name, k in n if (name if rekeyed else k) not in had})


def ways_summary(here, there):
    """Who can open the store on one side only, in words: names, never a key."""
    h, t = [storemod.list_ways((x or b"").decode(errors="replace")) for x in (here, there)]
    lines = ["- %s (only on the other side)" % n for n, k in t if k not in {x for _n, x in h}] + \
        ["+ %s (only on this controller)" % n for n, k in h if k not in {x for _n, x in t}]
    return lines or ["  The same controllers and keys."]


def one_sided(merged, *sides):
    """What a merge holds that none of these sides (here, there) had, in words: names and numbers, never a value."""
    import yaml

    def data(path, *sections):
        """This file of each."""
        for tree in (merged,) + sides:
            try:
                d = yaml.safe_load(tree.get(path) or b"")
            except (yaml.YAMLError, ValueError):
                d = None
            d = dict(d) if isinstance(d, dict) else {}
            yield dict(d, **{x: d[x] if isinstance(d.get(x), dict) else {} for x in sections})

    def new(now, *was, at=()):
        """The keys that only `now` has."""
        for k, v in now.items():
            had = [w[k] for w in was if k in w]
            if not had:
                yield at + (str(k),)
            elif isinstance(v, dict) and all(isinstance(x, dict) for x in had):
                yield from new(v, *had, at=at + (str(k),))
    keys, links = list(new(*data("fleet.yaml", "hosts", "clients"))), list(new(*data("federation.yaml")))
    ways = [storemod.list_ways((x.get(WAYS) or b"").decode(errors="replace")) for x in (merged,) + sides]
    of = lambda section: [k[1] for k in keys if k[0] == section and len(k) == 2]         # noqa: E731
    more_set = [k[1:] if k[0] in ("hosts", "clients") else k for k in keys if k[0] not in ("hosts", "clients") or len(k) > 2]
    out = []
    for one, more, names in (
            ("the machine", "the machines", of("hosts")), ("the device", "the devices", of("clients")),
            ("the linked network", "the linked networks", [k[0] for k in links if len(k) == 1]),
            ("the controller", "the controllers", {n for n, k in ways[0] if k not in {x for w in ways[1:] for _n, x in w}} - set(NEVER_OUT)),
            ("the setting", "the settings", [".".join(k) for k in more_set + [k for k in links if len(k) > 1]])):
        names = sorted(names)
        most = 12 if one == "the setting" else len(names)       # (who and what may have come back: every one by name)
        if names:
            out.append("%s %s%s" % (one if len(names) == 1 else more, ", ".join(names[:most]),
                                    " and %d more" % (len(names) - most) if len(names) > most else ""))
    files = [p for p in merged if p.startswith("secrets/") and p not in ITS_OWN and not any(p in x for x in sides)]
    if files:
        out.append("%d file%s in the secret store" % (len(files), "" if len(files) == 1 else "s"))
    return out


def left_out(merged, *sides):
    """Whom one of these sides lists and the merge does not, by name."""
    now = {k for _n, k in storemod.list_ways(_text(merged))}
    return sorted({n for x in sides for n, k in storemod.list_ways(_text(x)) if k not in now and n not in NEVER_OUT})


def back_in(base, merged, here, there):
    """Who could open the store at the last sync, was removed on one side since, and is in the merged list: with another key, or
    by the answer which list counts. By name: a rekey gives everyone another key."""
    b, m, h, t = [{n for n, _k in storemod.list_ways((x.get(WAYS) or b"").decode(errors="replace"))} for x in (base, merged, here, there)]
    return sorted((m & b) - (h & t) - set(NEVER_OUT) - {"unnamed"})


def _shared(b, t, changed):
    both = lambda k: isinstance(b[k], dict) and isinstance(t[k], dict)          # noqa: E731
    return {k: _shared(b[k], t[k], changed) if both(k) else b[k] for k in b if k in t and (changed or b[k] == t[k] or both(k))}


def from_before(base, there, changed=False):
    """The base to merge with a copy from before the last sync: what the last sync and that copy have in common, the settings
    and pins key by key. Of the rest nothing says which side changed it. `changed`: also what that copy has with another value: it
    counts where this side changed nothing since the last sync."""
    import yaml
    out = {}
    for path in [p for p in base if p in there]:
        if base[path] == there[path] or changed and path not in YAMLS + JSONS:
            out[path] = base[path]
        elif path in YAMLS + JSONS:
            load = json.loads if path in JSONS else yaml.safe_load
            try:
                b, t = load(base[path].decode()), load(there[path].decode())
            except (ValueError, yaml.YAMLError):
                continue
            if isinstance(b, dict) and isinstance(t, dict):
                same = _shared(b, t, changed)
                out[path] = base[path] if changed and same == b else json.dumps(same).encode()          # (which is YAML too)
    return out


def base_of_late(base, here, there):
    """The base to merge with a copy saved without knowing who was removed here (late), when a person says that it counts: its changes come
    in, and the secrets that were changed here since stay. `base`: what both had at the last sync, {} when nothing says it."""
    if base and not late(base, there)[1]:
        return from_before(base, there, changed=True)
    # the removal came before the last sync, so the copy is not made from that one: of two values this side's is the one after it
    out = from_before(base, there)
    for path in [p for p in there if p.startswith("secrets/") and p in here]:
        if path == PINS:
            with contextlib.suppress(ValueError, AttributeError):
                h, t = json.loads(here[path].decode()), json.loads(there[path].decode())
                out[path] = json.dumps({k: v for k, v in t.items() if k in h}).encode()
        elif path not in LISTS + JSONS + (COPY_LOGIN,) and not _is_token(path):
            out[path] = there[path]
    return out


def merge(base, here, there, keep=None, ways=None):
    """({path: content} to hold from now on, paths taken from there, paths both changed).
    The three arguments are {path: bytes}; a path that is missing is a file that is not there.
    `ways`: the list of the store's keys as it is to be, as merge_ways gives it (folder_ways made it).
    `keep` ("here" or "there"): a file both changed is taken from that side, everything else is
    merged as always (a person's answer to "which counts?", for what both changed only)."""
    merged, theirs, both, sides = {}, [], [], {}
    if here.get(WAYS) and there.get(WAYS) and here[WAYS] != there[WAYS]:
        merged[WAYS], sides, both = ways or merge_ways(base, here, there, keep)
        theirs = [WAYS] if merged[WAYS] != here[WAYS] else []
    for path in sorted((set(base) | set(here) | set(there)) - set(merged)):
        b, h, t = base.get(path), here.get(path), there.get(path)
        if path == "fleet.yaml" and (h is None or t is None):       # (nobody removes it: a push was cut off there)
            merged[path] = t if h is None else h
            theirs += [path] if h is None else []
            continue
        if WITH.get(path) in sides:
            pick = sides[WITH[path]].get(path)
            if pick != h:
                theirs.append(path)
        elif path in (ANSWERS, FOLDER_KEYS):
            pick = storemod.folder_keys_of_both(h, t) if path == FOLDER_KEYS else h if t is None else t
            if pick != h:
                theirs.append(path)
        elif h == t or t == b:
            pick = h
        elif h == b:
            pick = t
            theirs.append(path)
        elif path in LISTS and h is not None and t is not None:
            lines = h.decode(errors="replace").splitlines()
            lines += [x for x in t.decode(errors="replace").splitlines() if x not in lines]
            pick = ("\n".join(lines) + "\n").encode()
            theirs.append(path)
        elif (_is_token(path) or path == COPY_LOGIN) and h is not None and t is not None:
            # a login both sides renewed (netcup's refresh token changes when it is used), or the key a login on the control
            # node made from the password and the recovery key (the next one makes it again when it is not theirs): the newer
            pick = h if _token_at(h) > _token_at(t) else t
            if pick is t:
                theirs.append(path)
        elif path in YAMLS and h is not None and t is not None and merge_yaml(b, h, t, keep) is not None:
            pick = merge_yaml(b, h, t, keep)
            theirs.append(path)
        elif path in JSONS and h is not None and t is not None and merge_json(b, h, t, keep) is not None:
            pick = merge_json(b, h, t, keep)
            theirs.append(path)
        elif keep == "there":
            pick = t
            theirs.append(path)
        elif keep == "here":
            pick = h
        else:
            both.append(path)
            pick = h
        if pick is not None:
            merged[path] = pick
    return merged, theirs, both


_SECRET_KEY = re.compile(r"(pass|secret|private|token|key|psk|salt|credential|hash)", re.I)
_YAML_PAIR = re.compile(r"^(\s*(?:#\s*)?-?\s*)([A-Za-z0-9_.-]+)(\s*[:=]\s*)(.+)$")
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")


def masked(line):
    """A line of the fleet file fit to show: the value of a key that sounds secret hidden, and
    any long token (a key, a hash) wherever it stands."""
    m = _YAML_PAIR.match(line)
    if m and _SECRET_KEY.search(m.group(2)) and m.group(4).strip() not in ("|", "|-", ">", "{}", "[]", '""', "''"):
        line = m.group(1) + m.group(2) + m.group(3) + "•••"
    return _LONG_TOKEN.sub("•••", line)


def _names(data):
    """The names in a secret file, never its values: the keys of a JSON or YAML mapping, the
    variables of KEY=value lines, the first word of other lines when it is no secret itself
    (a host in known_hosts). None when the file is not text of that kind."""
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return None
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return {str(k): hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest() for k, v in obj.items()}
    except ValueError:
        pass
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-----"):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*[=:]\s*(.*)$", line)
        if not m:
            return None                 # not a file of names and values: nothing of it is shown
        out[m.group(1)] = hashlib.sha256(m.group(2).encode()).hexdigest()
    return out or None


def secret_summary(here, there):
    """Lines a person may read about two versions of a secret file: how big each is, and, where
    the file is a list of names with values, which names were added, removed or changed. No
    value, and nothing a value could be worked out from."""
    def size(data):
        if data is None:
            return "not there"
        text = data.decode(errors="replace")
        return "%d bytes, %d line%s" % (len(data), len(text.splitlines()), "" if len(text.splitlines()) == 1 else "s")
    lines = ["  the other side:  %s" % size(there), "  this controller: %s" % size(here)]
    a, b = (_names(there) if there is not None else {}), (_names(here) if here is not None else {})
    if a is None or b is None:
        lines.append("  Its content is secret as a whole: only that the two differ can be said.")
        return lines
    for name in sorted(set(a) | set(b)):
        if name not in a:
            lines.append("+ %s (only on this controller)" % name)
        elif name not in b:
            lines.append("- %s (only on the other side)" % name)
        elif a[name] != b[name]:
            lines.append("@ %s has another value on each side" % name)
    if len(lines) == 2:
        lines.append("  The same names with the same values: the files differ only in their order or spacing.")
    return lines


def differences(base, here, there):
    """What differs between this copy and the other one, for a person to see before saying
    which counts: [{path, who, state, lines}]. who: here, there or both (who changed it since
    the last sync; unknown without a base). lines: of the fleet files a diff with every
    secret value hidden; of the known hosts which hosts each side has more; of the other
    secrets their sizes and the names that differ (secret_summary), never what they hold."""
    out = []
    for path in sorted(set(here) | set(there)):
        h, t = here.get(path), there.get(path)
        if h == t:
            continue
        if base is None:
            who = "unknown"
        else:
            b = base.get(path)
            who = "there" if h == b else "here" if t == b else "both"
        row = {"path": path, "who": who, "state": "only here" if t is None else "only there" if h is None else "changed",
               "lines": []}
        # does the next sync make one of the two by itself? Then there is nothing to decide about it
        of = (WAYS, *WITH) if path in (WAYS, *WITH) else (path,)      # (these go together)
        some = lambda tree: {p: tree[p] for p in of if tree.get(p) is not None}         # noqa: E731
        row["auto"] = not merge(some(base or {}), some(here), some(there))[2]
        if path in ("fleet.yaml", "federation.yaml"):
            old = [masked(x) for x in (t or b"").decode(errors="replace").splitlines()]
            new = [masked(x) for x in (h or b"").decode(errors="replace").splitlines()]
            row["lines"] = list(difflib.unified_diff(old, new, "the other side", "this controller", n=2, lineterm=""))[2:]
        elif path in LISTS:             # host keys are public: which hosts each side has more
            old = set((t or b"").decode(errors="replace").splitlines())
            new = set((h or b"").decode(errors="replace").splitlines())
            row["lines"] = (["- %s (only on the other side)" % " ".join(x.split()[:2]) for x in sorted(old - new)] +
                            ["+ %s (only on this controller)" % " ".join(x.split()[:2]) for x in sorted(new - old)])
        elif path in OPEN:
            row["lines"] = open_summary(h, t)
        elif path == WAYS:
            row["lines"] = ways_summary(h, t)
        else:
            row["lines"] = secret_summary(h, t)
        out.append(row)
    return out


def open_summary(here, there):
    """Of a JSON map of the store that holds nothing secret (the machines' MACs): each entry that
    differs, as it is on each side, and which side has it newer."""
    def load(data):
        try:
            v = json.loads(data.decode()) if data is not None else {}
            return v if isinstance(v, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}

    def said(v):
        if v is _MISSING:
            return "not there"
        if isinstance(v, dict):
            parts = ["%s %s" % (k, v[k]) for k in sorted(v) if k not in ("seen", "at")]
            w = _when(v)
            if w is not None:
                parts.append("seen %s" % util.at(w, "%d %b %H:%M"))
            return ", ".join(parts)
        return str(v)
    a, b = load(there), load(here)
    lines = []
    for k in sorted(set(a) | set(b)):
        tv, hv = a.get(k, _MISSING), b.get(k, _MISSING)
        if tv == hv:
            continue
        wt, wh = _when(tv), _when(hv)
        newer = "" if wt is None or wh is None else (" (newer: this controller)" if wh > wt else " (newer: the other side)" if wt > wh else "")
        lines.append("@ %s%s" % (k, newer))
        lines.append("    this controller: %s" % said(hv))
        lines.append("    the other side:  %s" % said(tv))
    return lines or ["  The same entries: the files differ only in their order or spacing."]


def read_tree(root):
    """{relative path: bytes} of every file below root (links are not followed), also while others write there (util.whole): one
    that is missing here counts as removed in a sync."""
    return util.whole(root, _files) if os.path.isdir(root) else {}


def _files(root):
    out = {}
    for dp, _dn, fns in util.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            if fn != ".kiwi-lock" and stat.S_ISREG(os.lstat(p).st_mode):        # (a writer's lock)
                out[os.path.relpath(p, root)] = util.read_bytes(p)
    return out


def _closed(secrets, st):
    """No open secrets/ here. (A plain folder beside the closed store's file is not the store: nothing is written into it.)"""
    return not os.path.isdir(secrets) or (os.path.islink(secrets) or st.exists()) and not st.is_open()


def local_tree(fleet_dir, fleet_name, plain, identity=None):
    """This computer's copy: the fleet files by their names on the node, the open store's
    files below secrets/. A locked store is opened in memory with `identity` (this computer's
    key): the sync runs while people are locked out (the owner, 22 Nov 2026)."""
    out = {}
    for name in plain:
        path = os.path.join(fleet_dir, fleet_name if name == "fleet.yaml" else name)
        if os.path.isfile(path):
            out[name] = util.read_bytes(path)
    secrets = os.path.join(fleet_dir, "secrets")
    if _closed(secrets, storemod.Store(fleet_dir)):
        store = os.path.join(fleet_dir, "secrets.age")
        if identity and os.path.isfile(store):
            out.update(store_tree(util.read_bytes(store), identity))
            return out
        raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open first", page=util.STORE_CLOSED)
    for rel, data in read_tree(secrets).items():
        out["secrets/" + rel] = data
    return out


def put_tree(fleet_dir, fleet_name, plain, tree, st=None):
    """Make this computer's copy the given one: fleet files and the open store's files; a
    locked store (`st`) gets them encrypted anew, and stays locked."""
    for name in plain:
        path = os.path.join(fleet_dir, fleet_name if name == "fleet.yaml" else name)
        if name in tree:
            util.write_bytes(path, tree[name], 0o600)
        elif os.path.isfile(path):
            os.remove(path)
    secrets = os.path.join(fleet_dir, "secrets")
    want = {p[len("secrets/"):]: d for p, d in tree.items() if p.startswith("secrets/")}
    if _closed(secrets, st or storemod.Store(fleet_dir)):
        if st is None or not st.exists():
            raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open first", page=util.STORE_CLOSED)
        util.write_bytes(st.file, storemod.encrypt_bytes(st.recipients, _pack(want)), 0o600)
        return
    for rel in read_tree(secrets):
        if rel not in want:
            os.remove(os.path.join(secrets, rel))
    for rel, data in want.items():
        path = os.path.join(secrets, rel)
        if os.path.isfile(path) and util.read_bytes(path) == data:
            continue
        util.make_folder(os.path.dirname(path))
        util.write_bytes(path, data, 0o600)


def _pack(tree):
    d = tempfile.mkdtemp(prefix="kiwi-base-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        for rel, data in tree.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            util.write_bytes(path, data, 0o600)
        return storemod.snapshot(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _unpack(data):
    d = tempfile.mkdtemp(prefix="kiwi-base-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        storemod.extract(data, os.path.join(d, "t"))
        return read_tree(os.path.join(d, "t"))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def save_base(fleet_dir, st, tree, name=BASE):
    """What both sides hold now, for the next time they differ."""
    path = os.path.join(fleet_dir, name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    util.write_bytes(path, storemod.encrypt_bytes(st.recipients, _pack(tree)), 0o600)


def load_base(fleet_dir, identity, name=BASE):
    """The tree of the last sync, or None when there was none yet (or it cannot be read)."""
    path = os.path.join(fleet_dir, name)
    if not os.path.isfile(path):
        return None
    try:
        return _unpack(storemod.decrypt_file(identity, path))
    except KiwiError:
        return None


def store_tree(blob, identity):
    """{path: bytes} below secrets/ of an encrypted store as it came from the other side."""
    d = tempfile.mkdtemp(prefix="kiwi-there-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        path = os.path.join(d, "secrets.age")
        util.write_bytes(path, blob, 0o600)
        return {"secrets/" + rel: data for rel, data in _unpack(storemod.decrypt_file(identity, path)).items()}
    finally:
        shutil.rmtree(d, ignore_errors=True)
