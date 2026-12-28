"""The list of the secret store's keys (secrets.recipients) when two copies of it changed: merge.merge_ways, and what every
reader of the list makes of the lines for the keys that were removed."""
import json
import os
import sys
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import backup, controlsync, merge, store  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

LIST, SALT, LOGIN, SIGNS = "secrets.recipients", "control/salt", "secrets/copy-login.json", "secrets/" + store.COPY_KEY
SID = "0123456789abcdef"


def key(name, pq=False):
    text = "".join("qpzry9x8gf2tvdw0"[ord(c) % 16] for c in name)
    return "age1pq1" + (text * 1952)[:1952] if pq else "age1" + (text * 58)[:58]


class Copy:
    """One copy of the list, changed as the store changes it."""

    def __init__(self, *names, text=None, salt="s0"):
        self.text = text or store.Store._ways_text([(n, key(n)) for n in names], SID)
        self.salt, self.signs = salt, "k0"

    def again(self):
        new = Copy(text=self.text, salt=self.salt)
        new.signs = self.signs
        return new

    def set(self, ways):
        was = self.text
        self.text = store.Store._ways_text(ways, SID, store.list_removals(store.list_ways(was), ways, store.list_removed(was)))
        return self

    def add(self, name, public=None):
        return self.set(store.list_ways(self.text) + [(name, public or key(name))])

    def remove(self, name):
        return self.set([(n, k) for n, k in store.list_ways(self.text) if n != name])

    def password(self, which):
        self.salt = "salt of " + which
        return self.remove("control").add("control", key(which))

    def recovery(self, which):
        self.signs = "signs for " + which
        return self.remove("recovery").add("recovery", key(which))

    def before(self):
        """Without the lines for what was removed."""
        self.text = store.Store._ways_text(store.list_ways(self.text), SID)
        return self

    def tree(self):
        return {LIST: self.text.encode(), SALT: self.salt.encode(), LOGIN: b"login " + self.salt.encode(), SIGNS: self.signs.encode()}


def both_ways(base, here, there, **kw):
    """The merge, seen from each side: ({name: key}, salt, the question)."""
    out = []
    for a, b, keep in ((here, there, {"here": "here", "there": "there"}), (there, here, {"here": "there", "there": "here"})):
        merged, _theirs, both = merge.merge(base.tree() if base else {}, a.tree(), b.tree(), **{k: keep[v] for k, v in kw.items()})
        out.append((sorted(store.list_ways(merged[LIST].decode())), merged[SALT].decode(), both))
    return out


class TestMergedList(unittest.TestCase):
    FIRST = ("desktop", "recovery", "control", "laptop")

    def setUp(self):
        self.base = Copy(*self.FIRST)
        self.here, self.there = self.base.again(), self.base.again()

    def names(self, *more, without=()):
        return sorted((n, key(n)) for n in self.FIRST + more if n not in without)

    def is_(self, want, salt="s0", base=None, **kw):
        for got in both_ways(base or self.base, self.here, self.there, **kw):
            self.assertEqual(got, (want, salt, []))

    def test_joined_here_and_removed_there(self):
        self.here.add("tablet")
        self.there.remove("laptop")
        self.is_(self.names("tablet", without=("laptop",)))

    def test_joined_then_removed_while_the_last_sync_is_older(self):
        """A sync brought the new one here and was cut off: what both had last does not know it."""
        self.there.add("tablet")
        self.here = self.there.again()
        self.there.remove("tablet")
        self.is_(self.names())

    def test_the_same_key_joins_again(self):
        self.there.remove("laptop").add("laptop")
        self.is_(self.names())
        # the removal had reached the other side, or what both had last
        self.there = self.base.again().remove("laptop")
        self.here, gone = self.there.again(), self.there.again()
        self.there.add("laptop")
        self.is_(self.names())
        self.is_(self.names(), base=gone)
        # ... removed once more: out, whichever of these was the last sync
        self.here = self.there.again()
        self.there.remove("laptop")
        for base in (self.base, gone, self.here):
            self.is_(self.names(without=("laptop",)), base=base)
        # ... and in once more
        last = self.there.again()
        self.there.add("laptop")
        self.here = last.again().add("tablet")
        for base in (self.base, gone, last):
            self.is_(self.names("tablet"), base=base)

    def test_removed_on_both_sides_joined_again_on_one(self):
        self.here.remove("laptop")
        self.there.remove("laptop")
        self.is_(self.names(without=("laptop",)))
        self.there.add("laptop")            # (it knows nothing of the other removal: out, and it joins once more)
        self.is_(self.names(without=("laptop",)))

    def test_joined_again_with_another_key(self):
        self.there.remove("laptop").add("laptop", key("its new key"))
        self.is_(sorted(self.names(without=("laptop",)) + [("laptop", key("its new key"))]))

    def test_a_password_and_its_salt(self):
        self.there.password("new")
        self.here.add("tablet")
        want = sorted(self.names("tablet", without=("control",)) + [("control", key("new"))])
        self.is_(want, "salt of new")
        self.is_(want, "salt of new", keep="here")          # (nothing was asked: nothing to keep)
        self.is_(want, "salt of new", keep="there")

    def test_a_password_there_and_a_recovery_key_here(self):
        """Each with what is made with it, also when the last sync is older than what one side has."""
        self.there.password("new")
        self.here.recovery("new too")
        stale = self.there.again()
        for here, there in ((self.here, self.there), (stale, stale.again().password("newer")), (stale, stale.again().recovery("newer"))):
            for a, b in ((here, there), (there, here)):
                merged, _theirs, both = merge.merge(self.base.tree(), a.tree(), b.tree())
                self.assertEqual(both, [])
                ways, theirs, ours = dict(store.list_ways(merged[LIST].decode())), there.tree(), here.tree()
                salt = theirs if ways["control"] == dict(store.list_ways(there.text))["control"] else ours
                signs = theirs if ways["recovery"] == dict(store.list_ways(there.text))["recovery"] else ours
                self.assertEqual((merged[SALT], merged[LOGIN], merged[SIGNS]), (salt[SALT], salt[LOGIN], signs[SIGNS]))
                if here is stale:
                    self.assertEqual(merged[LIST].decode(), there.text)

    def test_the_key_a_login_made_is_nobodys_question(self):
        """The same two keys on both sides, and no last sync to go by (it was cut off): the login's key made last counts."""
        old, new = ({LIST: self.base.text.encode(), LOGIN: b'{"key": "%d", "at": %d}' % (n, n)} for n in (1, 2))
        for here, there in ((old, new), (new, old)):
            for base in ({}, {LOGIN: b'{"key": "0", "at": 0}'}):
                merged, theirs, both = merge.merge(base, here, there)
                self.assertEqual((merged[LOGIN], theirs, both), (new[LOGIN], [LOGIN] if there is new else [], []))

    def test_the_pair_that_signs_for_desktops_is_the_control_nodes(self):
        """No controller can open it, so nobody is asked: the control node's counts, whoever changed it last."""
        path = merge.ANSWERS
        for base in ({}, {path: b"0"}, {path: b"1"}, {path: b"2"}):
            merged, theirs, both = merge.merge(base, {path: b"1"}, {path: b"2"})
            self.assertEqual((merged[path], theirs, both), (b"2", [path], []))
            merged, theirs, both = merge.merge(base, {path: b"1"}, {})          # (it has none: this one, which its own file outranks)
            self.assertEqual((merged[path], theirs, both), (b"1", [], []))
        self.assertEqual(merge.merge({path: b"1"}, {}, {path: b"1"})[0][path], b"1")    # (gone here: it comes back)

    def test_one_name_and_another_key_on_each_side(self):
        for name, words, change in (("control", "the network password", lambda c, x: c.password(x)),
                                    ("recovery", "the recovery key", lambda c, x: c.recovery(x)),
                                    ("tablet", "the controller key of tablet", lambda c, x: c.add("tablet", key(x)))):
            with self.subTest(name):
                self.setUp()
                change(self.here, "of here")
                change(self.there, "of there")
                self.here.add("only-here")
                self.there.remove("laptop")
                for _ways, _salt, asked in both_ways(self.base, self.here, self.there):
                    self.assertEqual(asked, [words])
                for keep in ("here", "there"):
                    want = sorted(self.names("only-here", without=("laptop", name)) + [(name, key("of " + keep))])
                    self.is_(want, "salt of of " + keep if name == "control" else "s0", keep=keep)
                    # who lost it does not come back with the next sync
                    whole = merge.merge(self.base.tree(), self.here.tree(), self.there.tree(), keep=keep)[0]
                    kept = (self.here if keep == "here" else self.there).tree()
                    self.assertEqual([whole[p] for p in (SALT, LOGIN, SIGNS)], [kept[p] for p in (SALT, LOGIN, SIGNS)])
                    merged = whole[LIST].decode()
                    gone = Copy(text=merged)
                    self.assertIs(dict((k, b) for (k, _t), b in store.list_removed(merged).items())[
                        store.key_sum(key("of there" if keep == "here" else "of here"))], False)
                    old, self.there = self.there, gone
                    if name != "control":
                        for ways, _s, _asked in both_ways(self.base, gone, self.here if keep == "there" else old):
                            self.assertEqual([k for n, k in ways if n == name], [key("of " + keep)])
                    self.there = old

    def test_one_name_twice_and_keys_without_a_name(self):
        """Nobody is merged away because somebody else has the same name, or none."""
        self.base.set(store.list_ways(self.base.text) + [("laptop", key("second")), ("unnamed", key("x")), ("unnamed", key("y"))])
        self.here, self.there = self.base.again(), self.base.again()
        self.here.add("tablet")
        self.there.set(store.list_ways(self.there.text) + [("unnamed", key("z"))])
        want = sorted(self.names("tablet") + [("laptop", key("second")), ("unnamed", key("x")), ("unnamed", key("y")), ("unnamed", key("z"))])
        self.is_(want)
        self.here.set([(n, k) for n, k in store.list_ways(self.here.text) if k != key("x")])
        self.is_([w for w in want if w[1] != key("x")])
        # a third one of that name, on one side: all of them
        self.there.set(store.list_ways(self.there.text) + [("laptop", key("third"))])
        self.is_(sorted([w for w in want if w[1] != key("x")] + [("laptop", key("third"))]))
        # what is merged so is taken by the next controller that syncs, else nobody could fetch the network data again
        sent = {"secrets.age": b"x", LIST: self.there.text.encode()}
        self.assertEqual(controlsync._received(sent, whole=False), self.there.text)
        with self.assertRaisesRegex(KiwiError, "a name twice"):
            store.Store.ways_checked(self.there.text)

    def test_a_side_without_the_lines(self):
        self.there.add("tablet").before()
        self.here.add("phone")
        self.is_(self.names("tablet", "phone"))
        # what is gone there is gone here too, also when it had joined again before
        self.base.remove("laptop").add("laptop")
        self.here, self.there = self.base.again().add("phone"), self.base.again().remove("laptop").before()
        self.is_(self.names("phone", without=("laptop",)))

    def test_an_older_list_put_back(self):
        """Only a list that says so ends a removal, never one that does not know of it."""
        old = self.base.again()
        self.base.remove("laptop")
        self.here, self.there = self.base.again(), old
        self.is_(self.names(without=("laptop",)))
        self.here.add("phone")
        self.is_(self.names("phone", without=("laptop",)))

    def test_the_network_password_and_the_recovery_key_stay(self):
        for name in merge.NEVER_OUT:
            with self.subTest(name):
                self.setUp()
                self.there.remove(name)
                self.here.add("tablet")
                self.is_(self.names("tablet"))
                self.here.remove("tablet")
                self.is_(self.names())
                self.there.before()
                self.is_(self.names())
        # a removal of that very key noted on the other side
        self.setUp()
        self.there.password("new").password("newer")
        self.here.password("new")
        for ways, salt, both in both_ways(self.base, self.here, self.there):
            self.assertEqual((dict(ways)["control"], salt, both), (key("newer"), "salt of newer", []))

    def test_a_rekey_on_one_side(self):
        """age encrypts for one kind of key: the two lists cannot be one."""
        new = [("desktop", key("d", True)), ("control", key("c", True)), ("recovery", key("r", True))]
        self.here.set(new)
        self.here.salt = "s1"
        self.is_(sorted(new), "s1")
        self.there.remove("laptop")             # (it did not come along anyway)
        self.is_(sorted(new), "s1")
        self.there.add("tablet")
        for _ways, _salt, asked in both_ways(self.base, self.here, self.there):
            self.assertEqual(asked, ["the secret store's keys (hybrid on one side only, and the other side changed: "
                                     "the controller key of tablet)"])
        self.is_(sorted(new), "s1", keep="here")
        self.is_(self.names("tablet", without=("laptop",)), "s0", keep="there")
        # it was there for a moment only, and the last sync does not know it
        self.there, self.here = self.base.again().add("tablet"), self.base.again().add("tablet").set(new)
        self.here.salt = "s1"
        self.is_(sorted(new), "s1")

    def test_who_was_removed_and_is_in_again_is_named(self):
        def named(keep=None):
            """From either side, after the merge."""
            out = []
            for a, b, k in ((self.here, self.there, keep), (self.there, self.here, {"here": "there", "there": "here"}.get(keep))):
                merged = merge.merge(self.base.tree(), a.tree(), b.tree(), keep=k)[0]
                out.append(merge.back_in(self.base.tree(), merged, a.tree(), b.tree()))
            self.assertEqual(out[0], out[1])
            return out[0]
        self.there.remove("laptop")
        self.here.add("tablet")
        self.assertEqual(named(), [])
        self.here.remove("laptop").add("laptop", key("its new key"))
        self.assertEqual(named(), ["laptop"])
        # the keys were changed for hybrid ones on one side, and the other side's list is the one that counts
        self.setUp()
        self.here.remove("laptop").set([(n, key(n, True)) for n in ("desktop", "control", "recovery")])
        self.there.add("tablet")
        self.assertEqual((named("there"), named("here")), (["laptop"], []))
        # it has a hybrid one, and was removed on the other side
        self.setUp()
        self.here.set([(n, key(n, True)) for n in self.FIRST])
        self.there.remove("laptop")
        self.assertEqual((named("here"), named("there")), (["laptop"], []))
        # both have another recovery key and network password: nobody came back
        self.setUp()
        self.here.password("a").recovery("a")
        self.there.password("b").recovery("b")
        self.assertEqual(named("here"), [])

    def test_the_text_is_a_sides_own_where_nothing_was_merged(self):
        self.there.add("tablet")
        for a, b in ((self.here, self.there), (self.there, self.here)):
            merged, theirs, _both = merge.merge(self.base.tree(), a.tree(), b.tree())
            self.assertEqual(merged[LIST].decode(), self.there.text)
            self.assertEqual(theirs, [LIST] if a is self.here else [])

    def test_what_a_person_sees(self):
        self.here.add("tablet").password("a")
        self.there.remove("laptop").password("b")
        rows = {r["path"]: r for r in merge.differences(self.base.tree(), self.here.tree(), self.there.tree())}
        self.assertEqual([rows[p]["auto"] for p in (LIST, SALT)], [False, False])
        self.assertEqual(rows[LIST]["lines"], ["- control (only on the other side)", "+ laptop (only on this controller)",
                                               "+ tablet (only on this controller)", "+ control (only on this controller)"])
        self.assertNotIn("age1", repr(rows))
        self.setUp()
        self.here.add("tablet")
        self.there.password("b")
        self.assertTrue(all(r["auto"] for r in merge.differences(self.base.tree(), self.here.tree(), self.there.tree())))


class TestWithASyncedFolder(unittest.TestCase):
    """The finished list of a merge with a synced folder (merge.folder_ways), and what the rules say of it (merge.list_rules). `here` and
    `there` name the signing keys of each side: who lacks one of the other's did not know who was removed."""
    FIRST = TestMergedList.FIRST

    def setUp(self):
        self.base = Copy(*self.FIRST, "old")
        self.here, self.there = self.base.again(), self.base.again()

    def merged(self, here="a", there="a", last=True):
        """(who is in it, what the rules say)."""
        def tree(copy, keys):
            return {**copy.tree(), merge.FOLDER_KEYS: json.dumps({n: {"key": n * 64, "out": n} for n in keys}).encode()}
        self.h, self.t = tree(self.here, here), tree(self.there, there)
        ways = merge.folder_ways(self.h, self.t, self.base.text.encode() if last else b"")
        self.m, _theirs, both = merge.merge(tree(self.base, "a") if last else {}, self.h, self.t, ways=ways)
        self.assertEqual(both, [])
        self.assertEqual({v["key"][0] for v in store.folder_keys_in(self.m[merge.FOLDER_KEYS]).values()}, set(here + there))
        return dict(store.list_ways(self.m[LIST].decode())), merge.list_rules(self.m, self.h, self.t, key("desktop"))

    def is_(self, got, *names, asks=(), who=(), without=(), **other):
        want = {n: key(n) for n in self.FIRST + names if n not in without}
        self.assertEqual(got, ({**want, **other}, (False, list(asks), ["the controller key of %s" % n for n in who], [])))

    def test_the_other_side_did_not_know(self):
        """Its list does not count, whatever it says; not one byte of this one's changes."""
        self.here.remove("old").add("tablet")
        for change in (lambda c: c.add("phone"), lambda c: c.remove("laptop"), lambda c: c.remove("desktop"),
                       lambda c: c.recovery("new").password("newer"), lambda c: c.remove("laptop").add("laptop", key("another")),
                       lambda c: c.set([(n, key(n, True)) for n in self.FIRST]), lambda c: c.remove("old").add("old")):
            for last in (True, False):
                self.there = change(self.base.again())
                self.is_(self.merged("ab", "a", last), "tablet")
                self.assertEqual([self.m[p] for p in (LIST, SALT, SIGNS)], [self.h[p] for p in (LIST, SALT, SIGNS)])

    def test_a_first_emergency_key_made_here_comes_with_its_copy_key(self):
        """Made here while the other side removed somebody: it joined here, so what is made with it comes from here too."""
        copy = "secrets/" + store.EMERGENCY_COPY_KEY
        self.there.remove("old")
        self.here.add("emergency")
        h = {**self.here.tree(), merge.FOLDER_KEYS: json.dumps({"a": {"key": "a" * 64, "out": "a"}}).encode(), copy: b"its copy key"}
        t = {**self.there.tree(), merge.FOLDER_KEYS: json.dumps({n: {"key": n * 64, "out": n} for n in "ab"}).encode()}
        ways = merge.folder_ways(h, t, self.base.text.encode())
        m, _theirs, _both = merge.merge({**self.base.tree(), merge.FOLDER_KEYS: h[merge.FOLDER_KEYS]}, h, t, ways=ways)
        self.assertEqual(dict(store.list_ways(m[LIST].decode())).get("emergency"), key("emergency"))
        self.assertEqual(m.get(copy), b"its copy key")
        self.assertEqual(m[SALT], t[SALT])          # (the rest as the side that knew more has it)

    def test_this_side_did_not_know(self):
        """The other one's list, and who joined here since the last sync."""
        self.there.remove("old")
        self.is_(self.merged("a", "ab"))
        self.assertEqual(self.m[LIST], self.t[LIST])
        self.here.add("tablet").remove("laptop")            # (a removal without a key of its own is none)
        self.is_(self.merged("a", "ab"), "tablet")
        self.is_(self.merged("a", "ab", last=False))
        self.base.add("tablet")
        self.is_(self.merged("a", "ab"))
        self.assertEqual(merge.left_out(self.m, self.h, self.t), ["old", "tablet"])
        # another recovery key or network password needs a yes
        self.there.recovery("new").password("newer")
        self.is_(self.merged("a", "ab"), asks=["the network password", "the recovery key"], recovery=key("new"), control=key("newer"))
        self.assertEqual((self.m[SALT], self.m[SIGNS]), (b"salt of newer", b"signs for new"))
        ways, sides, both = merge.own_ways(self.m, self.h, self.t)
        self.assertEqual({n: k for n, k in store.list_ways(ways.decode())}, {n: key(n) for n in self.FIRST})
        self.assertEqual((sides, both), ({"control": self.h, "recovery": self.h}, []))

    def test_a_removal_on_each_side(self):
        """Who is in both lists stays; whom the other side takes out is asked about by name."""
        self.base.add("guest")
        self.here, self.there = self.base.again().remove("old").add("tablet"), self.base.again().add("phone").remove("laptop")
        self.is_(self.merged("ab", "ac"), "guest", "tablet", without=("laptop",), who=["laptop"])
        self.there = Copy("recovery", "control", "laptop", "desktop", "old", text=None)
        self.is_(self.merged("ab", "ac"), "tablet", who=["guest"])          # (it leaves guest out without saying so)
        self.assertEqual(merge.left_out(self.m, self.h, self.t), ["guest", "old"])

    def test_a_new_recovery_key_on_one_side_and_a_removal_on_the_other(self):
        """The new one, seen from either side: where it is not known it is asked about, by name; the one that was replaced does not come back."""
        self.here.remove("old")
        self.there.recovery("new").password("newer")
        new = {"recovery": key("new"), "control": key("newer")}
        self.is_(self.merged("ab", "ac"), asks=["the network password", "the recovery key"], **new)
        self.assertEqual((self.m[SALT], self.m[SIGNS]), (b"salt of newer", b"signs for new"))
        self.assertEqual(merge.not_known(self.h, self.t), ("who was removed here", True))
        self.here, self.there = self.there, self.here
        self.is_(self.merged("ac", "ab"), who=["old"], **new)
        self.assertEqual((self.m[SALT], self.m[SIGNS]), (b"salt of newer", b"signs for new"))
        self.assertEqual(merge.not_known(self.h, self.t), ("the new network password and the new recovery key", False))
        # one that was removed may say that it knows everything else; and with one signing key more nothing says what it was made for
        self.here.remove("old")
        self.merged("abc", "ab")
        self.assertEqual(merge.not_known(self.h, self.t), ("the new network password and the new recovery key", True))
        self.merged("abcd", "a")
        self.assertEqual(merge.not_known(self.h, self.t)[0], "the new network password and the new recovery key, and maybe who was removed here")
        self.here = self.base.again().recovery("new").password("newer")
        # one on each side: the answer says
        self.there.recovery("another")
        self.is_(self.merged("ac", "ab"), asks=["the recovery key"], who=["old"], recovery=key("another"), control=key("newer"))

    def test_no_signing_key_on_this_side(self):
        """Then nothing says who was removed: who comes in or goes out is asked about."""
        self.here.remove("old")
        got, rules = self.merged("", "a")
        self.assertEqual(rules, (False, [], [], ["the controller key of old"]))
        self.there = self.here.again().remove("laptop")
        self.assertEqual(self.merged("", "a")[1], (False, [], ["the controller key of laptop"], []))

    def test_listed_and_noted_as_removed(self):
        """The list counts: in both copies, and whichever has the note."""
        self.here.remove("old")
        note = "# removed: %s 0badf00d\n" % store.key_sum(key("desktop"))
        for keys in (("ab", "ac"), ("a", "ab"), ("ab", "a")):
            for here, there in ((note, ""), ("", note), (note, note)):
                self.here, self.there = Copy(text=self.here.text + here), Copy(text=self.base.again().remove("old").text + there)
                self.is_(self.merged(*keys))
                self.here = self.base.again().remove("old")

    def test_never_without_this_controller(self):
        self.here.remove("old")
        for change in (lambda c: c.remove("desktop"), lambda c: Copy("recovery", "laptop", "old")):
            self.there = change(self.base.again())
            self.assertTrue(self.merged("ab", "ac")[1][0])
            self.assertTrue(self.merged("a", "ab")[1][0])
            self.assertFalse(self.merged("ab", "a")[1][0])

    def test_both_know_the_same(self):
        """As with a control node, and another recovery key needs a yes."""
        self.here.add("tablet")
        self.there.add("phone").recovery("new")
        self.is_(self.merged("ab", "ab"), "old", "tablet", "phone", asks=["the recovery key"], recovery=key("new"))

    def test_what_changed_on_the_side_that_did_not_know(self):
        """Its changes come in. A secret that has another value on each side is this side's, when it was changed here since the removal."""
        def tree(keys, network, pins, **files):
            return {"fleet.yaml": network, merge.PINS: json.dumps(pins).encode(), LIST: b"", "secrets/a.token": b'{"at": %d}' % len(network),
                    merge.FOLDER_KEYS: json.dumps({n: {"key": n * 64, "out": n} for n in keys}).encode(),
                    **{"secrets/%s.conf" % n: v.encode() for n, v in files.items()}}
        first = tree("a", b"a: {b: 1, c: 1}\n", {"x": 1, "y": 1}, one="1", two="1", gone="1", left="1")
        there = tree("a", b"a: {b: 1, c: 3, d: 3}\n", {"x": 1, "y": 1, "z": 3}, one="1", two="3", gone="1", new="3")
        here = tree("ab", b"a: {b: 2, c: 1}\n", {"x": 2, "y": 1}, one="2", two="1", left="1")
        want = {"one": "2", "two": "3", "left": "1", "new": "3"}
        for base, two, network, gone in (
                (first, "3", {"b": 2, "c": 3, "d": 3}, None),               # removed since the last sync: it says who changed what
                (here, "1", {"b": 1, "c": 3, "d": 3}, "1"),                 # removed before it
                ({}, "1", {"b": 1, "c": 3, "d": 3}, "1")):                  # nothing says it
            m, _theirs, both = merge.merge(merge.base_of_late(base, here, there), here, there, keep="there")
            self.assertEqual(both, [])
            self.assertEqual({p[8:-5]: d.decode() for p, d in m.items() if p.endswith(".conf")},
                             {**want, "two": two, **({"gone": gone} if gone else {})})
            self.assertEqual(json.loads(m[merge.PINS]), {"x": 2, "y": 1, "z": 3})
            self.assertEqual(yaml.safe_load(m["fleet.yaml"]), {"a": network})
            self.assertEqual(m["secrets/a.token"], there["secrets/a.token"])            # (the newer login)

    def test_what_came_through_the_folder(self):
        """Noted setting by setting. What the other side does not have of it is named, and can be left out; what was changed here is not in it."""
        def tree(network, hosts, pins, **files):
            return {"fleet.yaml": yaml.safe_dump(network).encode(), "secrets/known_hosts": hosts.encode(), merge.PINS: json.dumps(pins).encode(),
                    **{"secrets/" + n.replace("_", "."): v.encode() for n, v in files.items()}}
        a, b, c = {"role": "node"}, {"role": "node", "port": 1}, {"role": "bare"}
        first = tree({"hosts": {"a": a}}, "a key\n", {"x": 1}, one_conf="1")
        after = tree({"hosts": {"a": {**a, "admin": {"keys": ["k"]}}, "b": b}, "dns": "x"}, "a key\nb key\n", {"x": 2, "y": 1}, one_conf="2", two_conf="1")
        note = merge.came(first, after)
        self.assertEqual(merge.in_doubt(note, after, after), [])
        words = ["the machine b", "the settings a.admin, dns", "secrets/known_hosts", "secrets/pins.json", "secrets/one.conf", "secrets/two.conf"]
        doubt = merge.in_doubt(note, after, first)
        self.assertEqual(merge.doubt_words(doubt, after, first), words)
        left = merge.without(after, doubt, first)
        self.assertEqual(yaml.safe_load(left["fleet.yaml"]), {"hosts": {"a": a}})
        self.assertEqual((left["secrets/known_hosts"], json.loads(left[merge.PINS])), (b"a key\n", {}))
        self.assertEqual(sorted(left), ["fleet.yaml", "secrets/known_hosts", merge.PINS])
        none = {"fleet.yaml": first["fleet.yaml"]}          # (nor an empty file where the other side has none)
        self.assertEqual(sorted(merge.without(after, merge.in_doubt(merge.came(none, after), after, none), none)), ["fleet.yaml"])
        # changed or made here since: not in doubt, and the note lasts over what comes next
        here = tree({"hosts": {"a": {**a, "admin": {"keys": ["k", "own"]}}, "b": b, "c": c}}, "a key\nb key\nc key\n", {"x": 2, "y": 3}, one_conf="own", two_conf="1")
        note = merge.came(here, {**here, "secrets/three.conf": b"1"}, note)
        doubt = merge.in_doubt(note, {**here, "secrets/three.conf": b"1"}, first)
        self.assertEqual(merge.doubt_words(doubt, {**here, "secrets/three.conf": b"1"}, first),
                         ["the machine b", "secrets/known_hosts", "secrets/pins.json", "secrets/three.conf", "secrets/two.conf"])
        left = merge.without(here, [k for k in doubt if k != ("secrets/three.conf",)], first)
        self.assertEqual(yaml.safe_load(left["fleet.yaml"]), {"hosts": {"a": {**a, "admin": {"keys": ["k", "own"]}}, "c": c}})
        self.assertEqual((left["secrets/known_hosts"], json.loads(left[merge.PINS])), (b"a key\nc key\n", {"y": 3}))
        # another value there: named, and a machine that the other side has stays, empty or not
        there = tree({"hosts": {"a": {}, "b": {"role": "node", "port": 2}}}, "", {})
        doubt = merge.in_doubt(merge.came(first, after), after, there)
        self.assertEqual(merge.doubt_words(doubt, after, there)[:2], ["the settings a.admin, dns", "the setting b.port"])
        self.assertEqual(yaml.safe_load(merge.without({"fleet.yaml": b"hosts: {a: {x: 1}}"}, [("fleet.yaml", "hosts", "a", "x")], there)["fleet.yaml"]), {"hosts": {"a": {}}})
        self.assertEqual(merge.without({"fleet.yaml": b"# mine\n# too\na: 1\nb: 2\n"}, [("fleet.yaml", "b")], there)["fleet.yaml"], b"# mine\n# too\na: 1\n")

    def test_the_note_of_what_came_through_the_folder(self):
        """Nothing is missing in it: not after a cut before the files came, not with odd keys, and not what a control node wrote."""
        one, two, there = [{"fleet.yaml": b"set: {x: %d}" % n} for n in (1, 2, 3)]
        note = merge.came(one, two, merge.came(there, one))
        for here in (one, two):                 # (the files came, or not)
            self.assertEqual(merge.in_doubt(note, here, there), [("fleet.yaml", "set", "x")])
        self.assertEqual(merge.in_doubt(merge.came(two, there, note), one, there), [])
        for more in ({"fleet.yaml": b"set: {80: theirs, '80': ours}"}, {"fleet.yaml": b"set: {80: ours, '80': theirs}"},
                     {"fleet.yaml": b"set: [{80: x, y: z}]"}, {"secrets/controllers.json": b"{}"}):
            there = {"fleet.yaml": b"set: {'80': ours}"}
            here = {**there, **more}
            doubt = merge.in_doubt(merge.came(there, here), here, there)
            self.assertTrue(doubt, more)
            self.assertNotIn(b"theirs", b"".join(merge.without(here, doubt, there).values()))
        here = {"fleet.yaml": yaml.safe_dump({"set": {"x%02d" % n: 1 for n in range(14)}}).encode()}
        there = {"fleet.yaml": here["fleet.yaml"].replace(b" 1", b" 2")}
        words = lambda h, t: merge.doubt_words(merge.in_doubt(merge.came({}, h), h, t), h, t)          # noqa: E731
        self.assertIn("x11 and 2 more", words(here, there)[0])
        # each is named, whatever kind of value the other side has
        for h, t, said in ((b"hosts: {a: {admin: {k: 1}}}", b"hosts: {a: {admin: x}}", ["the setting a.admin.k"]), (b"set: x", b"set: {y: 1}", ["the setting set"]),
                           (b"hosts: {a: {admin: {k: 1}}}", b"hosts: {a: {}}", ["the setting a.admin"]), (b"hosts: {a: {}}", b"hosts: {}", ["the machine a"]),
                           (b"hosts: {a: x}", b"hosts: {a: }", ["the setting a"]), (b"[]", b"set: {y: 1}", ["fleet.yaml"]), (b"{}", b"[]", ["fleet.yaml"])):
            self.assertEqual(words({"fleet.yaml": h}, {"fleet.yaml": t}), said, h)

    def test_who_is_new_in_words(self):
        was = self.base.tree()
        self.there.add("phone").recovery("new")
        self.assertEqual(merge.new_ways(self.there.tree(), was), ["the controller key of phone", "the recovery key"])
        self.assertEqual(merge.new_ways(was, was), [])
        self.there.set([(n, key(n, True)) for n in self.FIRST + ("phone",)])
        self.assertEqual(merge.new_ways(self.there.tree(), was), ["the controller key of phone"])


class TestReaders(unittest.TestCase):
    """Who else reads the list gets past the lines for removed keys."""

    def test_the_lines(self):
        c = Copy("desktop", "recovery", "control").add("laptop").remove("laptop").add("phone").remove("phone").add("phone")
        lines = [x for x in c.text.splitlines() if x.startswith("# removed: ")]
        self.assertEqual((len(lines), sum(x.endswith(" back") for x in lines)), (2, 1))
        self.assertNotIn(key("laptop"), c.text)
        self.assertEqual([n for n, _k in store.list_ways(c.text)], ["desktop", "recovery", "control", "phone"])
        self.assertEqual(store.list_id(c.text), SID)
        self.assertEqual(store.recovery_public(c.text), key("recovery"))
        backup._check_recipients(c.text.encode())
        # a release before reads each name from the comment right above its key
        rows = c.text.splitlines()
        self.assertEqual([rows[i - 1].split("(")[0].strip("# ") for i, x in enumerate(rows) if x.startswith("age1")],
                         ["desktop", "recovery", "control", "phone"])

    def test_a_damaged_line_removes_nobody(self):
        c = Copy("desktop", "recovery", "control", "laptop")
        c.text = c.text.replace("# desktop", "# removed: laptop\n# removed: %s\n# desktop" % store.key_sum(key("laptop")), 1)
        self.assertEqual(store.list_removed(c.text), {})
        self.assertEqual([n for n, _k in store.list_ways(c.text)], ["desktop", "recovery", "control", "laptop"])


if __name__ == "__main__":
    unittest.main()
