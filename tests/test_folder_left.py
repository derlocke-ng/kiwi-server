"""Somebody left a network that is kept in a synced folder (docs/design/signed-folder.md): who signs then, whom a save of one that does not
know it can let in or take out, and how a controller comes back. Two real copies, as in test_signed_folder."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import controlsync, merge, store, util  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
from test_signed_folder import AGE, ASKED, Case, Cut  # noqa: E402


@unittest.skipUnless(AGE, "age not installed")
class TestSomebodyLeft(Case):
    """The keys that sign are new once somebody left the list, and who saved without knowing it is asked about."""

    def setUp(self):
        super().setUp()
        self.both_joined()
        self.st.add("old", self.key())
        self.ok(self.here("push"))
        self.ok(self.laptop_does("pull"))

    def keys(self):
        return store.folder_keys_in(util.read_bytes(os.path.join(self.secrets, store.FOLDER_KEYS)))

    def test_a_new_key_when_somebody_left_and_none_when_somebody_joined(self):
        had = self.keys()
        self.st.add("tablet", self.key())
        self.assertEqual(self.keys(), had)
        self.st.remove("old")
        one = self.keys()
        self.assertEqual((len(one), {n: one[n] for n in had}), (len(had) + 1, had))
        self.st.replace("tablet", self.key())
        self.assertEqual(len(self.keys()), len(one) + 1)
        # two copies, somebody left on each: a key that neither had
        texts = [store.Store._ways_text([("desktop", "age1" + "q" * 58)], "id", {(c * 32, c * 8): False for c in who}) for who in ("a", "b", "ab")]
        sides = [store.folder_keys(None, t, first=True) for t in texts[:2]]
        both = store.folder_keys_of_both(*sides)
        self.assertEqual(store.folder_keys_in(both), {**store.folder_keys_in(sides[0]), **store.folder_keys_in(sides[1])})
        merged = store.folder_keys(both, texts[2])
        self.assertEqual(len(store.folder_keys_in(merged)), 3)
        self.assertIsNone(store.folder_keys(merged, texts[2]))
        # also when one of the two was made for the same removals, once the two were apart
        self.assertIsNone(store.folder_keys(both, texts[1]))
        self.assertEqual(len(store.folder_keys_in(store.folder_keys(both, texts[1], apart=True))), 3)
        self.assertEqual(store.folder_keys_of_both(sides[0], b"{"), sides[0])
        for other in (1, "x", [], {}, {"key": "x"}, {"key": None}):         # (one that is none does not take the others with it)
            self.assertEqual(store.folder_keys_in(json.dumps({"n": other, **json.loads(sides[0])})), store.folder_keys_in(sides[0]))
        self.assertEqual(store.folder_keys_of_both(None, sides[0]), sides[0])

    def before_it_left(self):
        """What `old` had, as save_there takes it; then it is removed here, and that is saved."""
        self.own_conf("older")
        tk.write(os.path.join(self.secrets, "only-here.conf"), "x")
        self.ok(self.here("push"))
        self.ok(self.laptop_does("pull"))
        m = self.manifest()
        had = self.store_here(), util.read_text(self.st.recipients), util.read_bytes(self.f.path), m["before"] + [m["revision"]]
        self.st.remove("old")
        self.own_conf("new")
        self.ok(self.here("push"))
        return had

    def test_every_key_here_has_to_have_signed(self):
        tree, listed, network, before = self.before_it_left()
        had, own = self.keys(), "ab" * 32
        self.assertEqual(len(had), 2)
        out = max(had.values(), key=lambda x: x["out"] != self.keys_of(tree)[0]["out"])["out"]
        newest = next(n for n in had if n not in store.folder_keys_in(tree[merge.FOLDER_KEYS]))
        # (with none of its own first: only this side has a removal, and the secrets that were changed here stay)
        for n, name in enumerate((None, "999999-ffffff", newest, "x")):
            with self.subTest(name=name):
                mine = {**json.loads(tree[merge.FOLDER_KEYS]), **({name: {"key": own, "out": out if n > 1 else "x"}} if name else {})}
                tree[merge.FOLDER_KEYS] = json.dumps(mine).encode()
                tree.pop("secrets/only-here.conf", None)
                self.save_there(tree, listed, network + b"# %d\n" % n, before)
                for way in ("pull", "push"):
                    err = self.here(way)[2]
                    self.assertIn(ASKED, err)
                    self.assertEqual("secrets/own.conf" in err, n == 1, err)
                out = self.ok(self.here("push", "--keep", "there"))
                self.assertIn("did not know who was removed here, so what only one side had is in both now", out)
                self.assertEqual("Another content there, and this controller's stays: 1 file in the secret store" in out, not n, out)
                self.assertTrue(os.path.isfile(os.path.join(self.secrets, "only-here.conf")))
                # nothing that was here is gone, and there is one more that only this controller knows once each side had one of its own
                keys, now = self.keys(), "older" if n else "new"            # (own.conf was named the second time, and answered)
                self.assertEqual({k: keys.get(k) for k in had}, had)
                self.assertEqual(len(set(keys) - set(had) - {store.key_sum(own)}), min(n, 1))
                self.assertEqual(self.own_conf()[0], now)
                self.assertEqual(set(self.manifest()["signed"]), set(keys))
                # so the next one from there is asked about again
                m = self.manifest()
                self.save_there({**tree, "secrets/own.conf": b"theirs"}, util.read_text(self.st.recipients), network, m["before"] + [m["revision"]])
                for way in ("pull", "push"):
                    self.assertIn(ASKED, self.here(way)[2])
                self.assertEqual(self.own_conf()[0], now)
                self.assertNotIn("old", dict(self.st.ways()))
        self.ok(self.here("push", "--keep", "here"))
        self.ok(self.laptop_does("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    @staticmethod
    def keys_of(tree):
        return list(store.folder_keys_in(tree[merge.FOLDER_KEYS]).values())

    def test_a_forced_pull_does_not_take_back_who_left(self):
        """Also of a save that this controller had before: only then is it looked at again."""
        tree, listed, network, before = self.before_it_left()
        there = self.save_there(tree, listed, network + b"# from there\n", before)
        kept = self.older("theirs")
        for n in range(2):
            with self.subTest(n=n):
                self.assertEqual(there in controlsync._folder_had(self.dir), bool(n))
                if n:
                    self.put(kept)
                    self.ok(self.here("pull"))                  # (nothing in it is new)
                    self.assertNotIn("# from there", util.read_text(self.f.path))
                    self.assertNotEqual(self.manifest()["revision"], there)
                self.put(kept)
                self.ok(self.here("pull", "--force"))
                self.assertIn("# from there", util.read_text(self.f.path))
                self.assertNotIn("old", dict(self.st.ways()))
                self.assertEqual(self.own_conf()[0], "new")
                self.ok(self.laptop_does("pull"))
                self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
                util.write_bytes(self.f.path, network, 0o600)
                self.ok(self.here("push"))
                self.ok(self.laptop_does("pull"))

    def test_who_is_new_is_named(self):
        for n, name in enumerate(("tablet", "phone")):
            self.st.add(name, self.key())
            self.ok(self.here("push"))
            if n:                               # (the two become one)
                tk.write(os.path.join(os.path.dirname(self.laptop), "secrets", "laptop.conf"), "x")
            out = self.ok(self.laptop_does("pull"))
            self.assertIn("new through the synced folder: can open the secret store: the controller key of %s. Remove who should not" % name, out)
            self.assertNotIn("warning", self.ok(self.laptop_does("pull")))
            self.ok(self.here("pull"))

    def secrets_there(self, *args):
        r = subprocess.run([sys.executable, "-m", "kiwiserver", "secrets", args[0], self.laptop, *args[1:]], capture_output=True, text=True,
                           env=self.env, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def add_there(self, name):
        self.secrets_there("add", name, self.key())

    def test_who_joined_where_a_removal_was_not_known(self):
        """Out and named, whichever side counts."""
        for keep in ("there", "here"):
            with self.subTest(keep=keep):
                name = "joined-" + keep
                if "old" not in dict(self.st.ways()):
                    self.st.add("old", self.key())
                    self.ok(self.here("push"))
                    self.ok(self.laptop_does("pull"))
                self.add_there(name)
                self.ok(self.laptop_does("push"))
                self.st.remove("old")
                self.assertIn(ASKED, self.here("pull")[2])
                out = self.ok(self.here("push", "--keep", keep))
                self.assertEqual("out of it now: %s, old. Who should be in asks again" % name in out, keep == "there", out)
                self.assertNotIn(name, dict(self.st.ways()))
                out = self.ok(self.laptop_does("pull"))
                self.assertIn("out of it now: %s, old. Who should be in asks again" % name, out)
                self.ok(self.here("pull"))
                self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
                self.assertEqual(controlsync.requests(self.folder), [])         # (it asks itself: nobody does for another one)

    def test_a_controller_that_is_out_asks_again(self):
        """With the key it has, and under its name; what it changed meanwhile comes with it."""
        self.st.remove("laptop")
        self.own_conf("new")
        self.ok(self.here("push"))
        tk.write(os.path.join(os.path.dirname(self.laptop), "secrets", "laptop.conf"), "x")
        for way in ("pull", "push"):
            rc, out = self.laptop_does(way)
            self.assertEqual((rc, "or it was removed" in out), (1, True), out)
        self.assertEqual(controlsync.requests(self.folder), [])
        self.assertIn("asks to join as controller laptop", self.ok(self.laptop_does("join", "--dir", self.folder)))
        self.assertEqual([r["name"] for r in controlsync.requests(self.folder)], ["laptop"])
        self.assertEqual(self.laptop_does("join", "--dir", self.folder)[0], 1)              # (it waits)
        self.ok(self.accept("laptop"))
        self.ok(self.laptop_does("pull"))
        self.ok(self.here("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "old", "recovery"])
        self.assertEqual(self.own_conf(), ["new", "new"])
        self.assertTrue(os.path.isfile(os.path.join(self.secrets, "laptop.conf")))
        # another one has the name meanwhile
        self.st.replace("laptop", self.key())
        self.ok(self.here("push"))
        self.assertIn("choose another name", self.laptop_does("join", "--dir", self.folder)[1])
        self.assertIn("asks to join as controller laptop2", self.ok(self.laptop_does("join", "--dir", self.folder, "--name", "laptop2")))

    def test_another_recovery_key_needs_a_yes(self):
        """Made on one controller, every other one is asked once: also with nothing changed there."""
        for keep in ("here", "there"):
            with self.subTest(keep=keep):
                was = dict(self.st.ways())["recovery"]
                self.st.replace("recovery", self.key())
                now = dict(self.st.ways())["recovery"]
                self.ok(self.here("push"))
                rc, out = self.laptop_does("pull")
                self.assertEqual((rc, "another value on each side: the recovery key. Which counts" in out), (1, True), out)
                self.ok(self.laptop_does("push", "--keep", keep))
                if keep == "here":
                    self.assertIn("another value on each side: the recovery key", self.here("pull")[2])
                    self.ok(self.here("push", "--keep", "there"))
                self.ok(self.here("pull"))
                self.ok(self.laptop_does("pull"))
                self.listed()
                self.assertEqual(dict(self.st.ways())["recovery"], was if keep == "here" else now)

    def without_this_one(self, own):
        """A save that leaves out this controller; the laptop takes it, which was off since before the removal. `own`: with a signing key
        that nobody else has."""
        tree, listed, network, before = self.before_it_left()
        mine = dict(self.st.ways())["desktop"]
        path = os.path.join(self.tmp, "all")
        util.write_text(path, listed, 0o644)
        without = "".join(x + "\n" for x in listed.splitlines() if x != mine and not x.startswith("# desktop"))
        if own:
            tree[merge.FOLDER_KEYS] = json.dumps({**json.loads(tree[merge.FOLDER_KEYS]), "x": {"key": "ab" * 32, "out": ""}}).encode()
        self.save_there(tree, without + "# removed: %s 0badf00d\n" % store.key_sum(mine), network, before, encrypt=path)
        self.assertIn("out of it now: desktop", self.ok(self.laptop_does("pull")))
        return mine

    def came_through(self, own=False, merged=False, first=False):
        """The laptop was off and takes a save with a setting of its own and another line of known hosts (`merged`: with changes of its own
        in one; `first`: into a new copy); this controller, which knows who was removed, does not. `own`: that save has a signing key that
        nobody else has."""
        tree, listed, network, before = self.before_it_left()
        data = yaml.safe_load(network)
        data["hosts"]["a"] = {"admin": {"ssh_keys": ["ssh-ed25519 AAAA theirs"]}}
        tree["secrets/known_hosts"] = b"a ssh-ed25519 theirs\n"
        if own:
            tree[merge.FOLDER_KEYS] = json.dumps({**json.loads(tree[merge.FOLDER_KEYS]), "x": {"key": "ab" * 32, "out": ""}}).encode()
        self.save_there(tree, listed, yaml.safe_dump(data, sort_keys=False).encode(), before)
        there, self.taken = os.path.dirname(self.laptop), self.older("taken")
        if merged:
            tk.write(os.path.join(there, "secrets", "laptop.conf"), "x")
            tk.write(os.path.join(there, "secrets", "known_hosts"), "b ssh-ed25519 ours\n")
        if first:
            shutil.rmtree(there)
            tk.write(os.path.join(there, controlsync.FOLDER), self.folder + "\n")
        self.ok(self.laptop_does("pull"))
        self.assertIn("theirs", util.read_text(self.laptop))
        self.assertIn(ASKED, self.here("pull")[2])
        self.ok(self.here("push", "--keep", "here"))
        for way in ("pull", "push"):
            rc, out = self.laptop_does(way)
            self.assertEqual((rc, "This controller has the setting a.admin, secrets/known_hosts from the folder, from before it knew who was "
                              "removed" in out, "laptop.conf" in out), (1, True, False), out)
        return [os.path.join(d, "secrets", n) for n in ("known_hosts", "laptop.conf") for d in (self.dir, there)]

    def left_out(self, **how):
        (hosts, hosts_there, conf, conf_there), merged = self.came_through(**how), how.get("merged", False)
        theirs = self.taken
        self.ok(self.laptop_does("push", "--keep", "there"))
        self.ok(self.here("pull"))
        for again in (False, True):             # (and that save put back once more: the laptop had it)
            if again:
                self.put(theirs)
                self.ok(self.laptop_does("pull"))
                self.ok(self.here("pull"))
            for p in (self.f.path, self.laptop):
                self.assertNotIn("theirs", util.read_text(p))
        self.assertEqual([os.path.isfile(p) for p in (conf, conf_there)], [merged] * 2)
        self.assertEqual([util.read_text(p) if os.path.isfile(p) else None for p in (hosts, hosts_there)], ["b ssh-ed25519 ours\n" if merged else None] * 2)
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_what_came_through_the_folder_is_left_out(self):
        self.left_out()

    def test_what_came_through_the_folder_with_a_signing_key_of_its_own(self):
        self.left_out(own=True)

    def test_what_came_through_the_folder_and_was_saved_with_changes_of_ones_own(self):
        self.left_out(merged=True)

    def test_what_came_through_the_folder_with_both(self):
        self.left_out(own=True, merged=True)

    def test_what_came_through_the_folder_into_a_new_copy(self):
        self.left_out(first=True)

    def test_what_came_through_the_folder_and_the_note_does_not_open(self):
        """Then everything here may have come through it."""
        real = os.path.join(os.path.dirname(self.laptop), controlsync.FOLDER_CAME)

        def laptop_does(*args):
            if os.path.isfile(real):
                tk.write(real, "not for this key")
            return Case.laptop_does(self, *args)
        with mock.patch.object(self, "laptop_does", laptop_does):
            self.left_out()

    def test_what_came_through_the_folder_stays_with_a_yes(self):
        self.came_through()
        self.ok(self.laptop_does("push", "--keep", "here"))
        self.ok(self.here("pull"))
        self.assertIn("theirs", util.read_text(self.f.path))
        self.assertIn("in sync", self.ok(self.laptop_does("pull")))

    def test_a_new_recovery_key_and_a_removal_elsewhere(self):
        """The new one opens the store on both in the end, whoever syncs first and whichever side counts the first time."""
        for first in ("here", "laptop"):
            for keep in ("there", "here"):
                with self.subTest(first=first, keep=keep):
                    if "old" not in dict(self.st.ways()):
                        self.st.add("old", self.key())
                    self.ok(self.here("push"))
                    self.ok(self.laptop_does("pull"))
                    new = self.key()
                    self.st.replace("recovery", new)
                    self.secrets_there("remove", "old")
                    said, asked, answers = "", 0, [keep]            # (every answer after the first: the folder's)
                    order = [lambda *a: (lambda r: (r[0], r[1] + r[2]))(self.here(*a)), self.laptop_does]
                    for _round in range(3):
                        for sync in order if first == "here" else order[::-1]:
                            for way in ("pull", "push"):
                                rc, out = sync(way)
                                said += out
                                if rc:
                                    self.assertIn("Which counts for that", out)
                                    said += self.ok(sync("push", "--keep", answers.pop() if answers else "there"))
                                    asked += 1
                    self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
                    self.assertEqual(dict(self.st.ways())["recovery"], new)
                    self.assertLessEqual(asked, 3)
                    self.assertIn("opens nothing that is saved from now on", said)

    def test_no_signing_key_here(self):
        """Lost or damaged: then nothing says who was removed, and a person is asked by name."""
        tree, listed, network, before = self.before_it_left()
        path = os.path.join(self.secrets, store.FOLDER_KEYS)
        for damage in (os.remove, lambda p: tk.write(p, "{")):
            damage(path)
            self.st.sync()
            self.save_there(tree, listed, network, before, copy=True)
            for way in ("pull", "push"):
                self.assertIn("signing keys are gone, so it cannot tell whether who saved the folder was removed; it lets in the controller key of old", self.here(way)[2])
            self.assertNotIn("old", dict(self.st.ways()))
            self.ok(self.here("push", "--keep", "here"))
            self.assertNotIn("old", dict(self.st.ways()))
        rc, out = self.laptop_does("pull")
        if rc:
            self.ok(self.laptop_does("push", "--keep", "there"))
        self.ok(self.here("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_a_list_without_this_controller_is_not_taken(self):
        """Not with an answer either; and the other controllers have it with their next sync."""
        self.without_this_one(own=False)
        self.assertIn(ASKED, self.here("pull")[2])
        self.ok(self.here("push", "--keep", "there"))
        self.assertIn("desktop", dict(self.st.ways()))
        self.ok(self.laptop_does("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_who_is_out_on_one_side_comes_back(self):
        """Each side has a removal that the other one does not know: both count, and this controller asks again."""
        mine = self.without_this_one(own=True)
        for args in (("pull",), ("push",), ("push", "--keep", "there"), ("pull", "--force")):
            self.assertIn("leaves out this controller, and nothing was taken", self.here(*args)[2])
            self.assertIn("desktop", dict(self.st.ways()))
        self.ok(self.here("push", "--force"))
        self.assertIn(ASKED, self.laptop_does("pull")[1])
        self.assertIn("out of it now: desktop, old. Who should be in asks again", self.ok(self.laptop_does("push", "--keep", "there")))
        self.assertIn("or it was removed", self.here("pull")[2])
        self.assertIn("asks to join as controller desktop", self.ok(self.here("join", "--dir", self.folder)))
        shown = controlsync.requests(self.folder)[0]
        self.assertEqual(shown["key"], mine)
        self.ok(self.laptop_does("accept", "desktop", "--fingerprint", shown["fingerprint"]))
        self.ok(self.here("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
        self.assertEqual(self.own_conf(), ["new", "new"])

    def test_what_a_controller_took_before_it_knew_of_a_removal(self):
        """It was off, and takes a save that lets somebody else in. With the first save of this controller that one is out again, on both."""
        tree, listed, network, before = self.before_it_left()
        self.save_there(tree, listed + "# phone (x)\n" + self.key() + "\n", network, before)
        self.assertIn("can open the secret store: the controller key of phone", self.ok(self.laptop_does("pull")))
        self.ok(self.here("push", "--keep", "here"))
        self.assertNotIn("phone", dict(self.st.ways()))
        out = self.ok(self.laptop_does("pull", "--keep", "there"))
        self.assertIn("out of it now: old, phone", out)
        self.assertNotIn("can open", self.ok(self.here("pull")))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
        self.assertEqual(self.own_conf(), ["new", "new"])

    def test_who_joined_here_since_the_last_sync_stays(self):
        self.add_there("tablet")
        self.st.remove("old")
        self.ok(self.here("push"))
        self.assertNotIn("tablet", self.ok(self.laptop_does("pull")))
        self.assertIn("the controller key of tablet", self.ok(self.here("pull")))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery", "tablet"])

    def test_a_controller_that_missed_saves_takes_the_newest(self):
        """The revisions before go from save to save, also past a removal and with the notes of this controller gone."""
        tk.write(os.path.join(os.path.dirname(self.laptop), "secrets", "gone.conf"), "x")
        self.ok(self.laptop_does("push"))
        self.ok(self.here("pull"))
        os.remove(os.path.join(self.secrets, "gone.conf"))
        self.own_conf("one")
        self.ok(self.here("push"))
        os.remove(os.path.join(self.dir, controlsync.FOLDER_HAD))
        self.st.remove("old")
        self.own_conf("two")
        self.ok(self.here("push"))
        out = self.ok(self.laptop_does("pull"))
        self.assertNotIn("one side", out)
        self.assertEqual(self.own_conf(), ["two", "two"])
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.laptop), "secrets", "gone.conf")))

    def saved_meanwhile(self, what):
        """`old` is removed here, and the laptop, which does not know it, saves a setting first."""
        with open(self.laptop, "a") as f:
            f.write("# %s\n" % what)
        self.ok(self.laptop_does("push"))
        self.st.remove("old")

    def test_the_other_sides_counts(self):
        self.saved_meanwhile("from the laptop")
        for way in ("push", "pull"):
            rc, _out, err = self.here(way)
            self.assertEqual(rc, 1)
            self.assertIn(ASKED, err)
        self.assertNotIn("# from the laptop", util.read_text(self.f.path))
        self.ok(self.here("push", "--keep", "there"))
        self.ok(self.laptop_does("pull"))
        self.assertIn("# from the laptop", util.read_text(self.f.path))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_this_sides_counts_and_the_other_one_loses_nothing(self):
        self.saved_meanwhile("from the laptop")
        self.ok(self.here("push", "--keep", "here"))
        self.assertNotIn("# from the laptop", util.read_text(self.f.path))
        self.assertIn("from before this controller's last sync", self.ok(self.laptop_does("pull", "--keep", "here")))
        self.assertIn("# from the laptop", util.read_text(self.laptop))
        self.ok(self.here("pull"))
        self.assertIn("# from the laptop", util.read_text(self.f.path))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_no_question_when_nobody_saved_meanwhile_and_an_older_copy_is_known(self):
        kept = self.older()
        self.st.remove("old")
        self.ok(self.here("push"))
        self.ok(self.laptop_does("pull"))
        self.put(kept)
        self.ok(self.here("pull"))
        self.ok(self.laptop_does("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def cuts(self, before, what, after, least):
        """what() with the power gone at its n-th write, for every n: a file's new name or its removal, in this copy, the open store
        and the folder. Every other time what was open in memory is gone too."""
        real = {k: getattr(os, k) for k in ("replace", "remove")}
        for n in range(1, 60):
            before(n)
            seen = [0]

            def step(k):
                def one(*a, **kw):
                    if "/kiwi-base-" not in a[-1] and "/kiwi-there-" not in a[-1]:       # (made in memory for one look)
                        seen[0] += 1
                        if seen[0] >= n:
                            raise Cut()
                    return real[k](*a, **kw)
                return one
            whole = False
            with mock.patch.multiple(os, **{k: step(k) for k in real}):
                try:
                    what()
                    whole = True
                except Cut:
                    pass
            with self.subTest(cut=n):
                if n % 2:
                    shutil.rmtree(self.st.runtime(), ignore_errors=True)
                    self.st.unlock(store.keyring_key(self.st.store_id()))
                after(n)
                self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
                keys = [store.folder_keys_in(util.read_bytes(os.path.join(d, store.FOLDER_KEYS))) for d in (
                    self.secrets, os.path.join(os.path.dirname(self.laptop), "secrets"))]
                self.assertEqual(keys[0], keys[1])
                self.assertIsNone(store.folder_keys(json.dumps(keys[0]).encode(), util.read_text(self.st.recipients)))      # (new since)
            if whole:
                self.assertGreater(n, least)
                return
        self.fail("more writes than expected")

    def test_a_cut_while_somebody_is_removed_and_it_is_saved(self):
        def before(n):
            if "old" not in dict(self.st.ways()):
                self.st.add("old", self.key())
            self.ok(self.here("push"))
            self.ok(self.laptop_does("pull"))
            tk.write(os.path.join(self.secrets, "own.conf"), "own %d" % n)
            self.st.sync()

        def what():
            self.st.remove("old")
            controlsync.push_dir(self.dir, self.name, self.folder)

        def after(n):
            if "old" in dict(self.st.ways()):
                self.st.remove("old")
            tk.write(os.path.join(os.path.dirname(self.laptop), "secrets", "laptop.conf"), "laptop %d" % n)
            self.ok(self.here("push"))
            self.ok(self.laptop_does("push"))
            self.ok(self.here("pull"))
            self.assertEqual([util.read_text(os.path.join(self.secrets, x)) for x in ("laptop.conf", "own.conf")], ["laptop %d" % n, "own %d" % n])
        self.cuts(before, what, after, 10)

    def test_a_cut_while_two_copies_become_one(self):
        there = os.path.join(os.path.dirname(self.laptop), "secrets")

        def before(n):
            if "old" not in dict(self.st.ways()):
                self.st.add("old", self.key())
            self.ok(self.here("push"))
            self.ok(self.laptop_does("pull"))
            self.st.remove("old")
            self.ok(self.here("push"))
            for d in (there, self.secrets):
                tk.write(os.path.join(d, "%s-%d.conf" % ("own" if d == self.secrets else "laptop", n)), "x")
            self.st.sync()              # (as every command does at its end)
            self.ok(self.laptop_does("push"))

        def after(n):
            self.ok(self.here("push"))
            self.ok(self.laptop_does("pull"))
            for d in (there, self.secrets):
                self.assertEqual([x for x in ("laptop-%d.conf" % n, "own-%d.conf" % n) if not os.path.isfile(os.path.join(d, x))], [])
        self.cuts(before, lambda: controlsync.push_dir(self.dir, self.name, self.folder), after, 10)

    def test_a_cut_while_the_answer_is_merged(self):
        """The laptop let somebody in without knowing who was removed here: after any cut that one is out, on both, and nothing else is."""
        def before(n):
            if "old" not in dict(self.st.ways()):
                self.st.add("old", self.key())
            self.ok(self.here("push"))
            self.ok(self.laptop_does("pull"))
            self.add_there("joined-%d" % n)
            tk.write(os.path.join(os.path.dirname(self.laptop), "secrets", "laptop-%d.conf" % n), "x")
            self.ok(self.laptop_does("push"))
            self.st.remove("old")
            self.own_conf("own %d" % n)

        def after(n):
            self.ok(self.here("push", "--keep", "there"))
            self.ok(self.laptop_does("pull"))
            self.assertEqual(self.own_conf(), ["own %d" % n] * 2)
            self.assertTrue(os.path.isfile(os.path.join(self.secrets, "laptop-%d.conf" % n)))
        self.cuts(before, lambda: controlsync.push_dir(self.dir, self.name, self.folder, keep="there"), after, 10)


if __name__ == "__main__":
    unittest.main()
