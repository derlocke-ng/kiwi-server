"""The rules of a synced folder (docs/design/signed-folder.md), after every step of random orders of saves, answers and absences: three
controllers of the network, and one that was removed and still writes to the folder. Now and then the power goes out. age and the keyring
are stood in for, so that an order takes a second; the folder, the stores and the syncs are the real ones."""
import collections
import contextlib
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

from kiwiserver import controlsync, merge, store, util  # noqa: E402

SEED, STEPS, ORDERS = 20261223, 45, os.environ.get("KIWI_FOLDER_ORDERS") or "0-44"         # (by hand: others, 45-200, or one that failed again, 38)
LETTERS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
OWN = ("desktop", "laptop", "office")
MANIFEST, LIST, SALT = controlsync.MANIFEST, "secrets.recipients", "control/salt"
WORDS = {"recovery": "the recovery key", "control": "the network password"}
THEIRS = re.compile(rb"theirs\d+")


class Cut(BaseException):
    """The power goes out."""


def public_of(identity):
    return "age1" + identity.strip()[len("AGE-SECRET-KEY-1"):].lower()


def age(argv, input=None, **_kw):
    """What age and age-keygen answer: a file is the keys it is for, and what is in it."""
    text = isinstance(input, str)
    data = input.encode() if text else input or b""
    if argv[0] == "age-keygen":
        out = public_of(data.decode()).encode() + b"\n"
    elif argv[1] == "-e":
        keys = util.read_text(argv[3]).split() if argv[2] == "-R" else argv[3::2]
        out = json.dumps([k for k in keys if k.startswith("age1")]).encode() + b"\n" + data
    else:
        keys, _n, out = util.read_bytes(argv[-1]).partition(b"\n")
        if public_of(data.decode()) not in json.loads(keys):
            return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"age: error: no identity matched any of the recipients\n")
    return types.SimpleNamespace(returncode=0, stdout=out.decode() if text else out, stderr=b"")


def opens(key, data):
    return public_of(key) in json.loads(data.partition(b"\n")[0])


class Controller:
    """One controller with a copy of its own."""

    def __init__(self, name, tmp, world):
        self.name, self.world, self.dir, self.ram = name, world, os.path.join(tmp, name), os.path.join(tmp, name + "-ram")
        self.key = world.newkey()
        self.public = public_of(self.key)
        self.joined = set()                     # the keys that were let in here since its last sync
        self.synced = set()                     # its signing keys at its last sync
        os.makedirs(self.dir)
        os.makedirs(self.ram)

    @contextlib.contextmanager
    def at_it(self):
        self.world.at = self
        with mock.patch.dict(os.environ, {"KIWI_STORE_RAM": self.ram}):
            yield store.Store(self.dir)

    def ways(self):
        return store.list_ways(util.read_text(os.path.join(self.dir, LIST)))

    def tree(self):
        """Every file of the network data."""
        return {**{n: util.read_bytes(os.path.join(self.dir, n)) for n in (LIST, SALT, "fleet.yaml")}, **merge.read_tree(os.path.join(self.dir, "secrets"))}

    def theirs(self):
        """What of the removed one is in it."""
        return set(THEIRS.findall(b" ".join(self.tree().values())))

    def signing(self):
        return set(store.folder_keys_in(self.tree().get(store.FOLDER_KEYS)))

    @property
    def knows(self):
        """Of the removal: it has the signing key that was made for it."""
        return bool(self.world.made & self.signing())

    def write(self, name, text):
        with self.at_it() as st:
            util.write_text(os.path.join(self.dir, name), text, 0o600)
            st.sync()

    def sync(self, *how, keep=None, cut=0):
        """One command: ("", what it said), or (the error's name, its words). `cut`: the power is gone at this file."""
        err, real, left = io.StringIO(), {n: getattr(os, n) for n in ("replace", "remove")}, [cut]

        def step(name):
            def one(*a, **kw):
                left[0] -= 1
                if left[0] == 0 or left[0] < 0 < cut:
                    raise Cut()
                return real[name](*a, **kw)
            return one
        with self.at_it() as st, contextlib.redirect_stderr(err):
            try:
                with mock.patch.multiple(os, **{n: step(n) for n in real}):
                    for one in how:
                        do = controlsync.pull_dir if one.startswith("pull") else controlsync.push_dir
                        do(self.dir, "fleet.yaml", self.world.folder, force=one.endswith("force"), keep=keep)
            except util.NamedError as e:
                return e.name, str(e)
            except Cut:
                shutil.rmtree(st.runtime(), ignore_errors=True)
                st.unlock(self.key)
                return "cut", ""
        return "", err.getvalue()


class World:
    def __init__(self, case, tmp, seed):
        self.case, self.rnd, self.folder, self.at, self.n = case, random.Random(seed), os.path.join(tmp, "folder"), None, 0
        self.keyrnd = random.Random("keys %d" % seed)       # what the code takes from os.urandom: an order is the same one on every computer
        self.said = []                          # the steps, for a failure
        self.opened = False                     # a person said yes to the removed one's recovery key: from then on it reads what that one saves
        self.made = set()                       # the signing key that was made when `old` was removed
        self.told = {}                          # {a revision of the folder: whether who saved it knew of the removal}
        self.where = {}                         # {something of the removed one's: how a question names it}
        self.holds = {}                         # {a revision of the folder: what of the removed one's is in it}
        self.made_with = {}                     # {a revision of the folder: the signing keys in its store}
        self.yes = set()                        # what of it a person said yes to: by name, or by saying that its save counts
        self.new = set()                        # the values of own.conf from after the removal
        os.makedirs(self.folder)
        self.own = [Controller(n, tmp, self) for n in OWN]
        recovery, self.old = self.newkey(), self.newkey()
        self.guests = {}                        # controllers that take no part: {name: public key}
        ways = [(c.name, c.public) for c in self.own] + [("old", public_of(self.old)), ("recovery", public_of(recovery)), ("control", public_of(self.newkey()))]
        for c in self.own:
            with c.at_it() as st:
                util.write_text(st.recipients, store.Store._ways_text(ways, "id"), 0o644)
                util.write_bytes(st.file, store.encrypt_bytes(st.recipients, merge._pack({"own.conf": b"0", store.COPY_KEY: b"c" * 64})), 0o600)
                st.unlock(c.key)
                util.write_text(os.path.join(c.dir, "fleet.yaml"), "name: x\nhosts:\n  a: {}\nset:\n  x: 0\n")
                os.makedirs(os.path.join(c.dir, "control"))
                util.write_text(os.path.join(c.dir, SALT), "00")
        # the removed one: its keys, the signing keys and the newest store it could read, and every save it saw
        self.keys, self.signs, self.tree, self.network, self.seen, self.asked = [self.old], {}, None, b"", [], set()

    def newkey(self):
        return "AGE-SECRET-KEY-1" + "".join(self.rnd.choice(LETTERS) for _ in range(58)).upper()

    def number(self):
        self.n += 1
        return self.n

    # ---- the network's controllers ----

    def revision(self):
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            return json.loads(util.read_text(os.path.join(self.folder, MANIFEST)))["revision"]

    def look(self, by=None):
        """The removed one looks at the folder, after a step `by` a controller or its own."""
        self.told.setdefault(self.revision(), bool(by and by.knows))
        if by:
            self.holds.setdefault(self.revision(), by.theirs())
            self.made_with.setdefault(self.revision(), by.signing())
        kept = {n: util.read_bytes(os.path.join(self.folder, n)) for n in controlsync.ON_NODE + (MANIFEST,) if os.path.isfile(os.path.join(self.folder, n))}
        if MANIFEST not in kept or kept in self.seen:
            return
        self.seen.append(kept)
        key = next((k for k in self.keys if opens(k, kept["secrets.age"])), None)
        if key:
            self.tree = merge.store_tree(kept["secrets.age"], key)
            self.network = kept["fleet.yaml.age"].partition(b"\n")[2]
            self.signs.update({n: x["key"] for n, x in store.folder_keys_in(self.tree.get(merge.FOLDER_KEYS)).items()})

    def signed_by_all(self, c):
        """Whether what is in the folder is signed with every signing key that `c` has: who saved it had them, whatever its store holds."""
        keys = store.folder_keys_in(c.tree().get(store.FOLDER_KEYS))
        with contextlib.suppress(OSError, ValueError, KeyError, AttributeError):
            says = json.loads(util.read_text(os.path.join(self.folder, MANIFEST)))
            return all(says["signed"].get(i) == controlsync._signature(x["key"], says) for i, x in keys.items())
        return False

    def says(self, c, how, keep=None, cut=0, question=""):
        """One sync of `c`, and what has to hold after it. `question`: what the answer `keep` is to."""
        had, knew, there, secret, forced = c.ways(), c.knows, self.told.get(self.revision()), c.tree()["own.conf"], "pull force" in how
        signs, mine, gone = self.made_with.get(self.revision(), set()), c.signing(), store.list_removed(c.tree()[LIST].decode())
        fewer, signed = signs < mine, self.signed_by_all(c)
        late = fewer and not signed and self.revision() not in controlsync._folder_had(c.dir)      # (only the folder's side)
        whole = not os.path.isfile(os.path.join(c.dir, controlsync.FOLDER_STAMP + controlsync.UNFINISHED))      # (else nothing says who joined since)
        if keep == "there" or forced:
            self.yes |= self.holds.get(self.revision(), set())
        elif keep:
            self.yes |= {x for x in c.theirs() if self.where[x] in question}
        name, text = c.sync(*how, keep=keep, cut=cut)
        self.said.append("%s %s %s -> %s" % (c.name, "+".join(how), keep or "", name or "ok"))
        now = c.ways()
        both = {k for _n, k in had} & {k for _n, k in now}
        moved = {n for n, k in had + now if k not in both}
        fail = lambda what: self.case.fail("%s: %s\n%s\n%s" % (c.name, what, text[:1500], "\n".join(self.said)))        # noqa: E731
        if fewer and signed and knew and not self.opened:
            fail("signed with every key that is here, over a store that lacks one: the removed one can do that only after a yes to its recovery key")
        if name and name != "cut":
            if had != now:
                fail("an error, and the list is another one")
            if name not in ("changed-both-sides", "folder-not-signed", "folder-not-complete", "removed-here", "join-not-accepted"):
                fail("an error that says no way on")
        if name == "changed-both-sides" and "from before it knew" in text and not self.opened:
            silent = {x for x in c.theirs() - self.holds.get(self.revision(), set()) - self.yes if self.where[x] not in text}
            if silent:
                fail("the question does not name %s" % silent)
        if c.public not in dict((k, n) for n, k in now):
            fail("took a list without its own key")
        for n in moved & set(WORDS):
            if not forced and not (keep and WORDS[n] in question):
                fail("another recovery key or network password without a question")
            if name != "cut" and WORDS[n] not in text and [k for x, k in now if x == n and k not in both]:
                fail("nobody was told which recovery key opens the store")
            back = {k for (k, _tag), over in gone.items() if not over} & {store.key_sum(k) for x, k in now if x == n and k not in both}
            if back and not forced and not mine <= signs:
                fail("a recovery key or network password that was replaced here is back")
        theirs = {public_of(k) for k in self.keys}
        bad = theirs & {k for _n, k in now}
        self.opened = self.opened or bool({k for n, k in now if n in ("recovery", "control")} & theirs)
        if knew and bad and not self.opened:
            fail("the removed one is in")
        if secret in self.new and not there and not forced and "own.conf" not in question and not self.opened and c.tree()["own.conf"] not in self.new | {secret}:
            fail("a secret that was changed after the removal is the old one again, and the question did not name it")
        if secret in self.new and late and whole and c.synced - signs and not forced and c.tree()["own.conf"] != secret:
            fail("a secret that was changed here did not stay, though only the folder's side missed the removal")
        if c.knows and not self.opened and c.theirs() - self.yes:
            fail("%s came in without a question that names it" % (c.theirs() - self.yes))
        if knew and not there and keep and not self.opened and [n for n, k in had if k not in both and n not in WORDS and n not in question]:
            fail("somebody is out whom the question did not name")
        if whole and c.joined - {k for _n, k in now} and not forced and name != "cut":
            fail("who was let in here since the last sync is out")
        if not name or name == "cut":
            c.joined, c.synced = set(), c.signing() if not name else set()
        for n in moved - {"recovery", "control"}:
            if n not in text and name != "cut":
                fail("%s joined or left, and nobody was told" % n)
        if not name and knew and not self.opened and "push" in how[-1]:
            data = util.read_bytes(os.path.join(self.folder, "secrets.age"))
            if any(opens(k, data) for k in self.keys):
                fail("the removed one reads what was saved")
        for r in controlsync.requests(self.folder):
            if r["key"] not in self.asked | {x.public for x in self.own} or r["key"] in self.asked and r["host"] != "theirs":
                fail("a request that its computer did not write")
        self.look(c)
        return name, text

    def answer(self, name, text, c, right):
        """What a person does about an error: ((commands), keep), or None."""
        if name == "changed-both-sides":
            return ("push",), right if self.rnd.random() < 0.5 else self.rnd.choice(("here", "there"))
        if name in ("folder-not-signed", "removed-here", "folder-not-complete"):
            return ("push force",), None
        if name == "join-not-accepted":
            self.asks(c)
        return None

    def asks(self, c):
        with c.at_it():
            try:
                controlsync.ask_again(c.dir, self.folder)
            except util.KiwiError as e:         # (its name is another one's now)
                self.case.assertIn("choose another name", str(e))
                controlsync.ask_again(c.dir, self.folder, "%s-%d" % (c.name, self.number()))

    def turn(self, c):
        cut = self.rnd.randrange(1, 30) if self.rnd.random() < 0.15 else 0
        name, text = self.says(c, ("pull", "push") if self.rnd.random() < 0.9 else (self.rnd.choice(("pull force", "push force")),), cut=cut)
        if name and self.rnd.random() < 0.8:
            do = self.answer(name, text, c, "there" if self.told.get(self.revision()) else "here")
            if do:
                self.says(c, *do, cut=cut, question=text)

    def anew(self, c):
        """`c` lost its copy and takes the folder's into a new one, with the key it has. Where it cannot, it has the one of before again."""
        if c.knows and not any(x.knows for x in self.own if x is not c):
            return                              # (the removal would be forgotten with it)
        with c.at_it() as st:
            st.lock()
            os.rename(c.dir, c.dir + "-lost")
            os.makedirs(os.path.join(c.dir, "control"))
            util.write_text(os.path.join(c.dir, controlsync.FOLDER), self.folder + "\n")
            name, text = c.sync("pull")
            self.said.append("%s pull into a new copy -> %s" % (c.name, name or "ok"))
            if name:
                shutil.rmtree(c.dir)
                os.rename(c.dir + "-lost", c.dir)
                st.unlock(c.key)
                return
            shutil.rmtree(c.dir + "-lost")
        if c.public not in {k for _n, k in c.ways()}:
            self.case.fail("%s: took a list without its own key\n%s" % (c.name, "\n".join(self.said)))
        # (whoever writes to the folder can give a new copy a recovery key of its own: nothing checks that one yet)
        self.opened = self.opened or bool({k for n, k in c.ways() if n in WORDS} & {public_of(k) for k in self.keys})
        c.joined, c.synced = set(), c.signing()

    def accept(self, c):
        """A person at `c` accepts who asks, and only a key that its own computer shows."""
        for r in controlsync.requests(self.folder):
            mine = r["key"] in {x.public for x in self.own}
            with c.at_it() as st, contextlib.suppress(util.KiwiError):
                self.said.append("%s answers %s %s" % (c.name, r["name"], mine))
                if mine:
                    c.joined = set()            # (an Accept saves too)
                # (one whose name another key has by now is denied, and asks with another name)
                yes = mine and r["key"] not in {k for _n, k in st.ways()} and r["name"] not in {n for n, _k in st.ways()}
                controlsync.answer(c.dir, "fleet.yaml", self.folder, r["name"], yes, r["fingerprint"])
        self.look(c)

    def change(self, c):
        """A person changes something at `c`."""
        rnd, n = self.rnd, self.number()
        what = rnd.choice(("own", "own", "file", "network", "network", "hosts", "token", "pin", "guest", "guest", "leaves", "recovery", "password", "accept"))
        self.said.append("%s changes %s %d" % (c.name, what, n))
        with c.at_it() as st:
            if what == "own":
                c.write("secrets/own.conf", "%d" % n)
                if c.knows:
                    self.new.add(b"%d" % n)
            elif what == "file":
                c.write("secrets/%s-%d.conf" % (c.name, n), "x")
            elif what == "network":
                data = yaml.safe_load(c.tree()["fleet.yaml"])
                data["set"][rnd.choice((c.name, "x"))] = n
                c.write("fleet.yaml", yaml.safe_dump(data, sort_keys=False))
            elif what == "hosts":
                c.write("secrets/known_hosts", c.tree().get("known_hosts", b"").decode() + "%s ours%d\n" % (c.name, n))
            elif what == "token":
                c.write("secrets/x.token", json.dumps({"at": n, "v": "ours"}))
            elif what == "pin":
                c.write("secrets/pins.json", json.dumps({**json.loads(c.tree().get("pins.json", b"{}")), rnd.choice((c.name, "x")): {"at": n, "v": "ours"}}))
            elif what == "guest" and len(self.guests) < 6:
                self.guests["guest%d" % n] = public_of(self.newkey())
                st.add("guest%d" % n, self.guests["guest%d" % n])
                c.joined.add(self.guests["guest%d" % n])
            elif what == "leaves" and [w for w in st.ways() if w[0] in self.guests]:
                name = rnd.choice([w[0] for w in st.ways() if w[0] in self.guests])
                st.remove(name)
                c.joined.discard(self.guests[name])
            elif what == "recovery" and rnd.random() < 0.4:
                st.replace("recovery", public_of(self.newkey()))
            elif what == "password" and rnd.random() < 0.4:
                st.replace("control", public_of(self.newkey()))
                util.write_text(os.path.join(c.dir, SALT), "%02d" % n)
        if what == "accept":
            self.accept(c)

    # ---- the removed one ----

    def writes(self):
        rnd, n = self.rnd, self.number()
        what = rnd.choice(("save", "save", "save", "save", "older", "manifest", "mixed", "request"))
        self.said.append("the removed one: %s %d" % (what, n))
        if what == "request":
            name = rnd.choice(OWN + ("old", "phone"))
            key = public_of(rnd.choice(self.keys))
            self.asked.add(key)
            os.makedirs(os.path.join(self.folder, "requests"), exist_ok=True)
            util.write_text(os.path.join(self.folder, "requests", name + ".json"), json.dumps({"name": name, "key": key, "host": "theirs", "time": "x"}))
        elif what in ("older", "manifest", "mixed"):
            if what != "older":
                files = dict(self.seen[-1])
                m = json.loads(files[MANIFEST])
                m.update(rnd.choice(({"before": m["before"] + ["%064d" % n]}, {"signed": {}}, {"before": []}, {"copy": ""}, {"signed": []})))
                files[MANIFEST] = json.dumps(m).encode()
            if what == "mixed":
                files["secrets.age"] = rnd.choice(self.seen)["secrets.age"]
            self.put(rnd.choice(self.seen) if what == "older" else files)
        elif self.tree:
            self.save(n)

    def put(self, files):
        for name in controlsync.ON_NODE + (MANIFEST,):
            path = os.path.join(self.folder, name)
            if name in files:
                util.write_bytes(path, files[name], 0o600)
            elif os.path.isfile(path):
                os.remove(path)

    def save(self, n):
        """A whole save of its own: who is in, who is out, for whom it is encrypted, and what it says was before."""
        rnd = self.rnd
        text = rnd.choice(self.seen[-3:] + self.seen[:2])[LIST].decode()
        first, removed = store.list_ways(text), store.list_removed(text)
        ways = [w for w in first if w[0] in ("recovery",) or rnd.random() < 0.85]
        for name in sorted({"phone", "old", rnd.choice(OWN), rnd.choice(("recovery", "control", "phone%d" % n))}):     # (sets differ in each process)
            if rnd.random() < 0.4:
                self.keys.append(self.newkey())
                ways = [w for w in ways if w[0] != name or rnd.random() < 0.1] + [(name, public_of(self.keys[-1]))]
        for _name, k in first:
            if rnd.random() < 0.25:
                removed[store.key_sum(k), "%08x" % n] = rnd.random() < 0.2
        if rnd.random() < 0.3:
            removed = dict.fromkeys(removed, True)
        tree, network, theirs = self.brings(n)
        if rnd.random() < 0.5:
            key = "%064x" % rnd.getrandbits(256)
            self.signs[store.key_sum(key)] = key
            tree[merge.FOLDER_KEYS] = store.folder_keys_of_both(tree.get(merge.FOLDER_KEYS), json.dumps({"x": {"key": key, "out": ""}}).encode())
        seal = json.dumps([k for _n, k in first + ways]).encode() + b"\n"
        files = {LIST: store.Store._ways_text(ways, "id", removed).encode(), "fleet.yaml.age": seal + network, SALT: b"%02d" % rnd.randrange(3),
                 "secrets.age": seal + merge._pack({p[8:]: d for p, d in tree.items() if p.startswith("secrets/")})}
        known = [json.loads(x[MANIFEST])["revision"] for x in self.seen]
        says = {"revision": controlsync.blobs_digest(files), "before": rnd.choice(([], known, known[-1:], rnd.sample(known, len(known) // 2))),
                "files": {p: hashlib.sha256(d).hexdigest() for p, d in files.items()}}
        signed = {i: controlsync._signature(k, says) for i, k in self.signs.items() if rnd.random() < 0.97}
        files[MANIFEST] = json.dumps(dict(says, signed=signed, copy=controlsync._signature("c" * 64, says))).encode()
        self.holds[says["revision"]] = theirs
        self.made_with[says["revision"]] = set(store.folder_keys_in(tree.get(merge.FOLDER_KEYS)))
        self.put(files)
        self.look()

    def brings(self, n):
        """What it changes in the store and the network file: (the store, the network file, what of it is its own)."""
        rnd, tree, theirs = self.rnd, dict(self.tree), "theirs%d" % n
        what, network = [x for x in ("own.conf", "known_hosts", "x.token", "pins.json", "machine", "setting") if rnd.random() < (0.5 if x == "own.conf" else 0.3)], yaml.safe_load(self.network)
        for name in what:
            mark, path = "%s%d" % (theirs, what.index(name)), "secrets/" + name
            if name in ("machine", "setting"):
                self.where[mark.encode()] = "a.admin" if name == "machine" else mark
                if name == "machine":
                    network["hosts"]["a"] = {"admin": mark}
                else:
                    network["set"][mark] = 1
                continue
            self.where[mark.encode()] = path
            entry = {"at": 10 ** 9 + n, "v": mark}
            tree[path] = (mark if name == "own.conf" else tree.get(path, b"").decode() + "a %s\n" % mark if name == "known_hosts" else
                          json.dumps(entry if name == "x.token" else {**json.loads(tree.get(path, b"{}")), "x": entry})).encode()
        network = yaml.safe_dump(network, sort_keys=False).encode()
        return tree, network, set(THEIRS.findall(network + b" ".join(tree.values())))

    # ---- an order, and its end ----

    def play(self, steps):
        for c in self.own:
            self.says(c, ("push force",) if c is self.own[0] else ("pull", "push"))
        for c in self.own * 2:
            self.says(c, ("pull", "push"))
        had = self.own[0].signing()
        with self.own[0].at_it() as st:
            self.said.append("old is removed")
            st.remove("old")
        self.made = self.own[0].signing() - had
        for _ in range(steps):
            c = self.rnd.choice(self.own)
            do = self.rnd.random()
            if do < 0.02:
                self.anew(c)
            elif do < 0.3:
                self.writes()
            elif do < 0.55:
                self.change(c)
            else:
                self.turn(c)
        self.settles()

    def throws_out(self, c):
        """After a wrong yes to its recovery key the removed one had every signing key: a person removes whom a sync named and nobody knows."""
        theirs, own = {public_of(k) for k in self.keys}, []
        with c.at_it() as st:
            for n, k in st.ways():
                if k not in theirs or not self.opened:
                    own.append((n, k))
                elif n in ("recovery", "control"):
                    own.append((n, public_of(self.newkey())))
            if own != st.ways():
                st._set_ways(own, st.store_id())        # (by key: the name may be there twice)

    def settles(self):
        """The removed one lost its access. The person at the desktop says that this one counts, the others that the desktop's does."""
        self.said.append("---- the end")
        first = self.own[0]
        self.throws_out(first)
        self.says(first, ("push force",))
        for _ in range(8):
            for c in self.own[1:] + [first]:
                self.throws_out(c)
                keep = "here" if c is first else "there"
                name, text = self.says(c, ("pull", "push"))
                if name == "changed-both-sides":
                    name, _text = self.says(c, ("push",), keep, question=text)
                if name == "join-not-accepted":
                    self.asks(c)
                elif not name:
                    self.accept(c)
            one = all(c.tree() == first.tree() for c in self.own)
            if one:
                break
        for c in self.own:
            ways = c.ways()
            if not one or not {x.public for x in self.own} <= {k for _n, k in ways} or {public_of(k) for k in self.keys} & {k for _n, k in ways}:
                self.case.fail("no one network in the end: %s\n%s" % ([[n for n, _k in x.ways()] for x in self.own], "\n".join(self.said)))
        self.case.assertFalse([k for k in self.keys if opens(k, util.read_bytes(os.path.join(self.folder, "secrets.age")))])


class TestRandomOrders(unittest.TestCase):
    def setUp(self):
        self.world = None
        fake = types.SimpleNamespace(run=age, TimeoutExpired=TimeoutError, DEVNULL=None, PIPE=None)
        for what in (mock.patch.object(store, "subprocess", fake), mock.patch.object(store, "_tool", lambda name: name),
                     mock.patch.object(store, "keyring_get", lambda _id: self.world.at.key),
                     mock.patch.object(store, "schedule_lock", lambda *_a, **_kw: False), mock.patch.object(store, "cancel_lock", lambda *_a: None),
                     mock.patch.object(os, "urandom", lambda n: self.world.keyrnd.randbytes(n)),
                     mock.patch.object(util, "settle", os.replace) if hasattr(util, "settle") else contextlib.nullcontext()):
            what.__enter__()
            self.addCleanup(what.__exit__, None, None, None)

    def test_the_rules_hold_after_every_step(self):
        names, start, steps = collections.Counter(), time.monotonic(), hashlib.sha256()
        first, _to, last = ORDERS.partition("-")
        for n in range(int(first), int(last or first) + 1):
            tmp = tempfile.mkdtemp(prefix="kiwi-folder-rules-")
            try:
                self.world = World(self, tmp, SEED + n)
                with self.subTest(KIWI_FOLDER_ORDERS=n):
                    self.world.play(STEPS)
                names.update(re.findall(r"-> ([a-z-]+)", "\n".join(self.world.said)))
                steps.update(repr((self.world.said, [sorted(c.tree().items()) for c in self.world.own])).encode())
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        if "KIWI_FOLDER_ORDERS" in os.environ:
            print(dict(names), "%.0f s" % (time.monotonic() - start), "steps", steps.hexdigest())
            return
        # (each kind of answer came up, else the orders say little)
        for name in ("ok", "cut", "changed-both-sides", "folder-not-signed", "folder-not-complete", "removed-here", "join-not-accepted"):
            self.assertGreater(names[name], 3, names)

    def test_an_order_is_the_same_one_in_every_process(self):
        """Else one that failed elsewhere cannot be played again: sets have another order in each process, and the store makes random keys."""
        steps = set()
        for seed in ("1", "2"):
            got = subprocess.run([sys.executable, "-m", "unittest", "test_folder_rules.TestRandomOrders.test_the_rules_hold_after_every_step"], cwd=HERE,
                                 env=dict(os.environ, KIWI_FOLDER_ORDERS="38", PYTHONHASHSEED=seed), stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
            self.assertEqual(got.returncode, 0, got.stdout)
            steps.add(re.search(r"steps (\w+)", got.stdout).group(1))
        self.assertEqual(len(steps), 1)


if __name__ == "__main__":
    unittest.main()
