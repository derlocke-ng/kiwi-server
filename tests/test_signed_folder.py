"""The synced folder is signed (docs/design/signed-folder.md): a controller takes what one of the network saved there. Two real
copies, this one in the test's process and the laptop's as a process of its own."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import controlsync, merge, store, util  # noqa: E402
import test_kiwiserver as tk  # noqa: E402

AGE = tk.have("age") and tk.have("age-keygen")
MANIFEST = controlsync.MANIFEST
REFUSED = "is not signed by this network, and nothing was taken"
ASKED = "changed on both sides since the last sync: who can open the secret store"


class Cut(BaseException):
    """The power goes out."""


class Case(tk.StoreBase):
    laptop_does, both_joined = tk.TestFolderSync.laptop_does, tk.TestFolderSync.both_joined

    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        self.dir, self.name = os.path.dirname(self.f.path), os.path.basename(self.f.path)
        self.st = store.Store.for_fleet(self.f.path)
        self.folder = os.path.join(self.tmp, "Nextcloud", "kiwi")
        self.laptop = os.path.join(self.tmp, "laptop", "fleet.yaml")
        self.env = dict(os.environ, XDG_RUNTIME_DIR=os.path.join(self.tmp, "laptop-run"), FAKE_KEYRING=os.path.join(self.tmp, "laptop-keyring"),
                        PYTHONPATH=os.path.join(tk.ROOT, "lib"), PYTHONDONTWRITEBYTECODE="1")
        for d in ("laptop", "laptop-run", "laptop-keyring"):
            os.makedirs(os.path.join(self.tmp, d))

    def key(self):
        return store.keygen(self.st.pq())[1]

    def ok(self, got):
        self.assertEqual(got[0], 0, got[1:])
        return "".join(got[1:])

    def here(self, *args):
        return self.run_cli("control", args[0], self.f.path, *args[1:])

    def manifest(self):
        return json.loads(util.read_text(os.path.join(self.folder, MANIFEST)))

    def older(self, name="older"):
        """The folder as it is now, to put back later (put)."""
        to = os.path.join(self.tmp, name)
        shutil.rmtree(to, ignore_errors=True)
        shutil.copytree(self.folder, to)
        return to

    def put(self, kept):
        shutil.rmtree(self.folder)
        shutil.copytree(kept, self.folder)

    def write_there(self, files, **more):
        """These files into the folder, with a manifest that names them."""
        for n, data in files.items():
            util.write_bytes(os.path.join(self.folder, n), data, 0o600)
        m = self.manifest()
        got = controlsync._folder_files(self.folder)
        m.update(more, revision=controlsync.blobs_digest(got), files={n: hashlib.sha256(b).hexdigest() for n, b in got.items()})
        util.write_text(os.path.join(self.folder, MANIFEST), json.dumps(m), 0o644)
        return m

    def store_here(self):
        """This controller's store as {path: bytes}."""
        return merge.store_tree(util.read_bytes(self.st.file), store.keyring_key(self.st.store_id()))

    def save_there(self, tree, listed, network, before=(), keys=None):
        """A whole save: this store, list of keys and network file, signed with the keys in that store, or with `keys`."""
        shutil.rmtree(self.folder)
        os.makedirs(self.folder)
        path = os.path.join(self.folder, "secrets.recipients")
        util.write_text(path, listed, 0o644)
        util.write_text(os.path.join(self.folder, MANIFEST), "{}", 0o644)
        m = self.write_there({"secrets.age": store.encrypt_bytes(path, merge._pack({p[8:]: d for p, d in tree.items() if p.startswith("secrets/")})),
                              "fleet.yaml.age": store.encrypt_bytes(path, network)}, before=list(before))
        own = {n: x["key"] for n, x in store.folder_keys_in(tree.get(merge.FOLDER_KEYS)).items()} if keys is None else keys
        self.write_there({}, signed={n: controlsync._signature(k, m) for n, k in own.items()}, copy="")
        return m["revision"]

    def own_conf(self, *text):
        """A file of the store, in both copies: written here, or read."""
        if text:
            tk.write(os.path.join(self.secrets, "own.conf"), *text)
            self.st.sync()
        return [util.read_text(os.path.join(d, "secrets", "own.conf")) for d in (self.dir, os.path.dirname(self.laptop))
                if os.path.isfile(os.path.join(d, "secrets", "own.conf"))]

    def known(self):
        return controlsync._folder_known(self.dir)

    def listed(self):
        """Who opens the store, the same in both copies and the folder."""
        texts = [util.read_text(os.path.join(d, "secrets.recipients")) for d in (self.dir, os.path.dirname(self.laptop), self.folder)]
        self.assertEqual(texts, texts[:1] * 3)
        return sorted(n for n, _k in store.list_ways(texts[0]))


@unittest.skipUnless(AGE, "age not installed")
class TestSigned(Case):
    def test_what_the_network_signed_is_taken_and_nothing_else(self):
        self.both_joined()
        self.assertEqual(sorted(self.manifest()), ["before", "copy", "files", "revision", "signed"])
        right, other, at_laptop = self.older(), self.key(), util.read_text(self.laptop)
        listed = os.path.join(self.folder, "secrets.recipients")

        def another_setting():
            self.write_there({"fleet.yaml.age": store.encrypt_bytes(listed, b"# not from a controller\n")})

        def another_name():
            self.write_there({"secrets.recipients": util.read_bytes(listed) + b"# extra (x)\n" + other.encode() + b"\n"})

        def another_network():
            """Whole, for the same keys, signed with a key of its own."""
            keys = store.folder_keys(None, util.read_text(listed), first=True)
            tree = {"secrets/seed": b"other", merge.FOLDER_KEYS: keys}
            m = self.write_there({"secrets.age": store.encrypt_bytes(listed, merge._pack({p[8:]: d for p, d in tree.items()}))})
            says = {k: v for k, v in m.items() if k not in ("signed", "copy")}
            own = {n: x["key"] for n, x in store.folder_keys_in(keys).items()}
            self.write_there({}, signed={n: controlsync._signature(k, says) for n, k in own.items()}, copy="0" * 64)

        def another_history():
            self.write_there({}, before=["0" * 64], signed={}, copy=None)
            util.write_bytes(os.path.join(self.dir, "control", "folder-revisions"), b"")
            os.remove(os.path.join(self.dir, "control", "synced-folder"))
        for change in (another_setting, another_name, another_network, another_history):
            with self.subTest(change.__name__):
                self.put(right)
                change()
                self.assertIn(REFUSED, self.here("pull")[2])
                tk.write(os.path.join(self.secrets, "own.conf"), change.__name__)
                self.assertIn(REFUSED, self.here("push")[2])
                if change is not another_history:
                    rc, out = self.laptop_does("pull")
                    self.assertEqual((rc, REFUSED in out), (1, True), out)
                self.assertEqual(util.read_text(self.laptop), at_laptop)
                self.assertNotIn("extra", dict(self.st.ways()))
        # this controller's counts, and the laptop takes it; what was there before counts as little as it did, for both
        self.put(right)
        another_name()
        was = self.older("was")
        self.ok(self.here("push", "--force"))
        self.ok(self.laptop_does("pull"))
        now = self.older("now")
        self.put(was)
        for rc, out in ((lambda got: (got[0], got[2]))(self.here("pull")), self.laptop_does("pull")):
            self.assertEqual((rc, REFUSED in out), (1, True), out)
        self.put(now)
        self.ok(self.here("pull"))
        self.assertEqual(util.read_text(os.path.join(os.path.dirname(self.laptop), "secrets", "own.conf")), "another_history")
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_an_older_save_put_back_is_an_older_one_whatever_its_manifest_says(self):
        self.both_joined()
        self.own_conf("one")
        self.ok(self.here("push"))
        self.ok(self.laptop_does("pull"))
        kept = self.older()
        self.own_conf("two")
        with open(self.f.path, "a") as f:
            f.write("# two\n")
        self.ok(self.here("push"))
        self.ok(self.laptop_does("pull"))
        now = self.manifest()["revision"]
        for signed in (True, False):
            with self.subTest(signed=signed):
                self.put(kept)
                if not signed:
                    self.write_there({}, before=self.manifest()["before"] + [now], signed={}, copy="")
                for rc, out in ((lambda got: (got[0], got[2]))(self.here("pull")), self.laptop_does("pull")):
                    self.assertEqual((rc, "another value on each side" in out), (1, True), out)
                self.assertEqual(self.own_conf(), ["two", "two"])
                self.assertIn("# two", util.read_text(self.f.path))
                self.assertIn("# two", util.read_text(self.laptop))
                self.assertTrue(controlsync.other_copy(self.dir)[1])            # (what Compare goes by)

    def test_only_the_revision_that_was_there_is_known(self):
        """The ones before it that a signed manifest names go on into the next save, and are not taken for known."""
        self.both_joined()
        right = self.older()
        other = self.write_there({"fleet.yaml.age": store.encrypt_bytes(os.path.join(self.folder, "secrets.recipients"), b"# another\n")},
                                 signed={}, copy="")["revision"]
        another = self.older("another")
        self.put(right)
        with open(self.laptop, "a") as f:
            f.write("# from the laptop\n")
        self.ok(self.laptop_does("push"))
        m = {k: v for k, v in self.manifest().items() if k not in ("signed", "copy")}
        m["before"].insert(0, other)
        keys = {n: x["key"] for n, x in store.folder_keys_in(self.store_here()[merge.FOLDER_KEYS]).items()}
        self.write_there({}, before=m["before"], signed={n: controlsync._signature(k, m) for n, k in keys.items()})
        self.ok(self.here("pull"))
        self.assertIn("# from the laptop", util.read_text(self.f.path))
        self.assertIn(m["revision"], self.known())
        self.assertNotIn(other, self.known())
        with open(self.f.path, "a") as f:
            f.write("# next\n")
        self.ok(self.here("push"))
        self.assertEqual(self.manifest()["before"][-len(m["before"]) - 1:], m["before"] + [m["revision"]])
        self.assertNotIn(other, self.known())
        self.put(another)
        for way in ("pull", "push"):
            self.assertIn(REFUSED, self.here(way)[2])

    def test_a_manifest_with_anything_in_it(self):
        self.both_joined()
        ids = list(self.manifest()["signed"])
        right = self.older()
        for more in ({"signed": dict.fromkeys(ids, "\u00fc"), "copy": "\ud800"}, {"signed": [1], "copy": {}}, {"signed": dict.fromkeys(ids, [1])},
                     {"before": "x", "signed": {}}, {"before": [1, None, {"a": 1}, "a b"], "signed": {}}):
            with self.subTest(more=more):
                self.put(right)
                self.write_there({"fleet.yaml.age": store.encrypt_bytes(os.path.join(self.folder, "secrets.recipients"), b"# x\n")},
                                 **{"copy": "", **more})
                for way in ("pull", "push"):
                    self.assertIn(REFUSED, self.here(way)[2])
                self.ok(self.here("push", "--force"))
                self.ok(self.laptop_does("pull"))

    def test_a_computer_without_the_network(self):
        """One that asked to join takes what is signed in itself; another one checks it with the recovery key."""
        self.both_joined()
        right, key = self.older(), os.path.join(self.tmp, "key.txt")

        def pulls(identity, *more):
            shutil.rmtree(os.path.join(self.tmp, "new"), ignore_errors=True)
            os.makedirs(os.path.join(self.tmp, "new"))
            tk.write(key, identity + "\n")
            path, was = os.path.join(self.tmp, "new", "fleet.yaml"), self.laptop
            self.laptop, self.env = path, dict(self.env, XDG_RUNTIME_DIR=os.path.join(self.tmp, "new"), FAKE_KEYRING=os.path.join(self.tmp, "new"))
            try:
                rc, out = self.laptop_does("pull", "--dir", self.folder, "--identity", key, *more)
            finally:
                self.laptop = was
            return rc, out, os.path.isfile(path)
        laptop = util.read_text(os.path.join(self.env["FAKE_KEYRING"], "item")).strip()
        env = self.env
        self.assertEqual(pulls(self.recovery)[::2], (0, True))
        rc, out, there = pulls(laptop)
        self.assertEqual((rc, there), (1, False), out)
        self.assertIn("recovery key", out)
        self.assertEqual(pulls(laptop, "--force")[::2], (0, True))
        self.write_there({"fleet.yaml.age": store.encrypt_bytes(os.path.join(self.folder, "secrets.recipients"), b"# another\n")})
        for identity in (self.recovery, laptop):
            rc, out, there = pulls(identity, "--force")
            self.assertEqual((rc, there), (1, False), out)
            self.assertIn(REFUSED, out)
        self.put(right)
        self.env = env
        # one that asks to join
        self.laptop = os.path.join(self.tmp, "third", "fleet.yaml")
        self.env = dict(self.env, XDG_RUNTIME_DIR=os.path.join(self.tmp, "third-run"), FAKE_KEYRING=os.path.join(self.tmp, "third-keys"))
        for d in ("third", "third-run", "third-keys"):
            os.makedirs(os.path.join(self.tmp, d))
        self.ok(self.laptop_does("join", "--dir", self.folder, "--name", "third"))
        self.ok(self.here("accept", "third"))
        self.ok(self.laptop_does("join", "--dir", self.folder, "--name", "third"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery", "third"])

    def test_the_first_save_of_a_closed_store_is_signed(self):
        self.ok(self.run_cli("secrets", "lock", self.f.path))
        self.ok(self.here("push", "--dir", self.folder))
        self.assertFalse(self.st.is_open())
        self.st.unlock(store.keyring_key(self.st.store_id()))
        keys = store.folder_keys_in(util.read_bytes(os.path.join(self.secrets, store.FOLDER_KEYS)))
        self.assertEqual((len(keys), list(self.manifest()["signed"])), (1, list(keys)))
        self.assertEqual(util.read_bytes(self.st.file), util.read_bytes(os.path.join(self.folder, "secrets.age")))
        self.ok(self.here("pull"))

    def test_a_closed_store_signs_and_checks_with_the_controllers_key(self):
        self.both_joined()
        self.ok(self.run_cli("secrets", "lock", self.f.path))
        with open(self.f.path, "a") as f:
            f.write("# saved while closed\n")
        self.ok(self.here("push"))
        self.ok(self.laptop_does("pull"))
        self.assertIn("# saved while closed", util.read_text(self.laptop))
        with open(self.laptop, "a") as f:
            f.write("# and back\n")
        self.ok(self.laptop_does("push"))
        self.ok(self.here("pull"))
        self.assertIn("# and back", util.read_text(self.f.path))
        self.assertFalse(self.st.is_open())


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
        for n, name in enumerate(("999999-ffffff", newest, "x")):
            with self.subTest(name=name):
                mine = {**json.loads(tree[merge.FOLDER_KEYS]), name: {"key": own, "out": out if n else "x"}}
                tree[merge.FOLDER_KEYS] = json.dumps(mine).encode()
                tree.pop("secrets/only-here.conf", None)
                self.save_there(tree, listed, network + b"# %d\n" % n, before)
                for way in ("pull", "push"):
                    self.assertIn(ASKED, self.here(way)[2])
                out = self.ok(self.here("push", "--keep", "there"))
                self.assertIn("did not know who was removed here, so what only one side had is in both now", out)
                self.assertIn("Another content there, and this controller's stays: 1 file in the secret store", out)
                self.assertTrue(os.path.isfile(os.path.join(self.secrets, "only-here.conf")))
                # nothing that was here is gone, and there is one more that only this controller knows
                keys = self.keys()
                self.assertEqual({k: keys.get(k) for k in had}, had)
                self.assertEqual(len(set(keys) - set(had) - {store.key_sum(own)}), 1)
                self.assertEqual(self.own_conf()[0], "new")
                self.assertEqual(set(self.manifest()["signed"]), set(keys))
                # so the next one from there is asked about again
                m = self.manifest()
                self.save_there({**tree, "secrets/own.conf": b"theirs"}, util.read_text(self.st.recipients), network, m["before"] + [m["revision"]])
                for way in ("pull", "push"):
                    self.assertIn(ASKED, self.here(way)[2])
                self.assertEqual(self.own_conf()[0], "new")
                self.assertNotIn("old", dict(self.st.ways()))
        self.ok(self.here("push", "--keep", "here"))
        self.ok(self.laptop_does("pull"))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    @staticmethod
    def keys_of(tree):
        return list(store.folder_keys_in(tree[merge.FOLDER_KEYS]).values())

    def test_a_forced_pull_does_not_take_back_who_left(self):
        tree, listed, network, before = self.before_it_left()
        for known in (False, True):
            with self.subTest(known=known):
                there = self.save_there(tree, listed, network + b"# from there %d\n" % known, before)
                if known:
                    controlsync._note_folder(self.dir, self.known() + [there])
                self.ok(self.here("pull", "--force"))
                self.assertIn("# from there %d" % known, util.read_text(self.f.path))
                self.assertNotIn("old", dict(self.st.ways()))
                self.assertEqual(self.own_conf()[0], "older" if known else "new")          # (a known one is a copy that was put back)
                self.ok(self.laptop_does("pull"))
                self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_who_is_new_is_named(self):
        for n, name in enumerate(("tablet", "phone")):
            self.st.add(name, self.key())
            self.ok(self.here("push"))
            if n:                               # (the two become one)
                tk.write(os.path.join(os.path.dirname(self.laptop), "secrets", "laptop.conf"), "x")
            out = self.ok(self.laptop_does("pull"))
            self.assertIn("new here from the synced folder, and can open the secret store: the controller key of %s. Remove who should not" % name, out)
            self.assertNotIn("new here", self.ok(self.laptop_does("pull")))
            self.ok(self.here("pull"))

    def add_there(self, name):
        r = subprocess.run([sys.executable, "-m", "kiwiserver", "secrets", "add", self.laptop, name, self.key()], capture_output=True, text=True,
                           env=self.env, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_who_joined_where_a_removal_was_not_known(self):
        """Left out and named, whichever side counts, and one click away: it asks to join."""
        left = "did not know who was removed: the controller key of %s. Add again what is still needed"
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
                self.assertEqual(left % name in out, keep == "there", out)
                out = self.ok(self.laptop_does("pull"))
                self.assertEqual(left % name in out, keep == "here", out)
                self.ok(self.here("pull"))
                self.assertNotIn(name, self.listed())
                self.ok(self.here("accept", name))
                self.ok(self.laptop_does("pull"))
                self.assertIn(name, self.listed())

    def test_what_a_controller_took_before_it_knew_of_a_removal(self):
        """It was off, and takes a save that lets somebody else in. With the first save of this controller that one is out again, on both."""
        tree, listed, network, before = self.before_it_left()
        self.save_there(tree, listed + "# phone (x)\n" + self.key() + "\n", network, before)
        self.assertIn("new here from the synced folder, and can open the secret store: the controller key of phone", self.ok(self.laptop_does("pull")))
        self.ok(self.here("push", "--keep", "here"))
        self.assertNotIn("phone", dict(self.st.ways()))
        out = self.ok(self.laptop_does("pull", "--keep", "there"))
        self.assertIn("did not know who was removed: the controller key of phone. Add again what is still needed", out)
        self.assertNotIn("new here", self.ok(self.here("pull")))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
        self.assertEqual(self.own_conf(), ["new", "new"])

    def test_who_joined_here_since_the_last_sync_stays(self):
        self.add_there("tablet")
        self.st.remove("old")
        self.ok(self.here("push"))
        self.assertNotIn("left out", self.ok(self.laptop_does("pull")))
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
        os.remove(os.path.join(self.dir, controlsync.FOLDER_KNOWN))
        self.st.remove("old")
        self.own_conf("two")
        self.ok(self.here("push"))
        out = self.ok(self.laptop_does("pull"))
        self.assertNotIn("warning", out)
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
            self.assertIn("joined-%d" % n, [r["name"] for r in controlsync.requests(self.folder)])
        self.cuts(before, lambda: controlsync.push_dir(self.dir, self.name, self.folder, keep="there"), after, 10)


@unittest.skipUnless(AGE, "age not installed")
class TestNobodyIsLockedOut(Case):
    """A key that signs is lost, a folder was never signed, a controller is put back to an older copy: each ends with one network on
    both controllers, after one answer at most, and both go on without another."""

    def setUp(self):
        super().setUp()
        self.both_joined()
        self.there = os.path.dirname(self.laptop)
        self.keys = [os.path.join(self.secrets, store.FOLDER_KEYS), os.path.join(self.there, "secrets", store.FOLDER_KEYS)]

    def open_there(self):
        r = subprocess.run([sys.executable, "-m", "kiwiserver", "secrets", "open", self.laptop], capture_output=True, text=True, env=self.env,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def goes_on(self):
        """Both save something, one after the other, and each has the other's."""
        for n in range(2):
            with open(self.f.path, "a") as f:
                f.write("# desktop %d\n" % n)
            self.ok(self.here("push"))
            self.ok(self.laptop_does("pull"))
            tk.write(os.path.join(self.there, "secrets", "laptop-%d.conf" % n), "x")
            self.ok(self.laptop_does("push"))
            self.ok(self.here("pull"))
            self.assertTrue(os.path.isfile(os.path.join(self.secrets, "laptop-%d.conf" % n)))
            self.assertEqual(util.read_text(self.f.path), util.read_text(self.laptop))
        self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])
        self.assertEqual(len({util.read_bytes(k) for k in self.keys}), 1)

    def test_the_key_is_lost_or_damaged_on_one_controller(self):
        for n, damage in enumerate((os.remove, lambda p: tk.write(p, "{"), lambda p: tk.write(p, "{}"))):
            for keep in ("here", "there"):
                with self.subTest(n=n, keep=keep):
                    damage(self.keys[0])
                    self.ok(self.here("push"))
                    with open(self.laptop, "a") as f:
                        f.write("# laptop %d %s\n" % (n, keep))
                    rc, out = self.laptop_does("push")
                    if rc:
                        self.assertIn("changed on both sides", out)
                        self.ok(self.laptop_does("push", "--keep", keep))
                    rc, _out, err = self.here("pull")
                    if rc:
                        self.assertIn("changed on both sides", err)
                        self.ok(self.here("pull", "--keep", "there"))
                    self.assertIn("# laptop %d %s" % (n, keep), util.read_text(self.f.path))
                    self.goes_on()

    def never_signed(self):
        """Both had the folder before it was signed."""
        for key in self.keys:
            os.remove(key)
        self.st.sync()
        for d in (self.dir, self.there):
            os.remove(os.path.join(d, "control", "folder-revisions"))
        self.write_there({"secrets.age": util.read_bytes(self.st.file)}, signed={}, copy=None)

    def test_a_folder_that_was_never_signed(self):
        self.never_signed()
        self.assertIn(REFUSED, self.here("push")[2])
        rc, out = self.laptop_does("pull")
        self.assertEqual((rc, REFUSED in out), (1, True), out)
        self.ok(self.here("push", "--force"))
        rc, out = self.laptop_does("push")
        if rc:
            self.assertIn(ASKED, out)
            self.ok(self.laptop_does("push", "--keep", "there"))
        self.goes_on()

    def test_a_folder_that_was_never_signed_goes_on_with_who_saved_it_last(self):
        self.never_signed()
        util.write_text(os.path.join(self.dir, "control", "synced-folder"), "%s %s\n" % (
            controlsync.here_digest(self.dir, self.name), self.manifest()["revision"]))
        with open(self.f.path, "a") as f:
            f.write("# next\n")
        self.ok(self.here("push"))
        self.assertEqual(len(self.manifest()["signed"]), 1)

    def test_a_controller_put_back_to_an_older_copy(self):
        kept = os.path.join(self.tmp, "kept")
        for notes in (True, False):
            with self.subTest(notes=notes):
                shutil.rmtree(kept, ignore_errors=True)
                self.st.add("old", self.key())
                self.ok(self.here("push"))
                self.ok(self.laptop_does("pull"))
                shutil.copytree(self.there, kept, symlinks=True, ignore=None if notes else shutil.ignore_patterns("control"))
                for _ in range(2):              # two keys on, and more than one save
                    self.st.replace("old", self.key())
                    self.ok(self.here("push"))
                self.st.remove("old")
                self.ok(self.here("push"))
                self.ok(self.laptop_does("pull"))
                shutil.rmtree(self.there)
                shutil.copytree(kept, self.there, symlinks=True)
                shutil.rmtree(self.env["XDG_RUNTIME_DIR"])      # (that computer was off: nothing of it is open)
                os.makedirs(self.env["XDG_RUNTIME_DIR"], mode=0o700)
                if os.path.islink(os.path.join(self.there, "secrets")):
                    os.remove(os.path.join(self.there, "secrets"))
                self.ok(self.laptop_does("pull", *([] if notes else ["--dir", self.folder])))
                self.open_there()
                self.goes_on()


@unittest.skipUnless(AGE, "age not installed")
class TestWithoutAManifest(Case):
    def test_files_of_two_saves(self):
        """They never fit together: what a person puts there counts, and the other controller keeps what only it has."""
        self.both_joined()
        with open(self.f.path, "a") as f:
            f.write("# from the desktop\n")
        self.ok(self.here("push"))
        there = os.path.join(os.path.dirname(self.laptop), "secrets", "laptop.conf")
        kept = util.read_bytes(os.path.join(self.folder, "secrets.age"))
        tk.write(there, "x")
        self.ok(self.laptop_does("push"))
        self.ok(self.here("pull"))
        for n, content in enumerate((None, "", "{", "[]")):
            with self.subTest(content=content):
                tk.write(there, "%d" % n)
                self.ok(self.laptop_does("push"))
                if content is None:
                    util.write_bytes(os.path.join(self.folder, "secrets.age"), kept, 0o600)
                else:
                    util.write_text(os.path.join(self.folder, MANIFEST), content, 0o644)
                for args in (("push",), ("pull",), ("pull", "--force")):
                    self.assertEqual(self.here(*args)[0], 1)
                self.ok(self.here("push", "--force"))
                self.ok(self.laptop_does("pull", "--keep", "here"))
                self.ok(self.here("pull"))
                self.assertEqual(util.read_text(os.path.join(self.secrets, "laptop.conf")), "%d" % n)
                self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])

    def test_a_save_that_is_under_way_or_was_cut_off(self):
        self.both_joined()
        kept = self.older()
        os.remove(os.path.join(self.folder, MANIFEST))
        with open(self.f.path, "a") as f:
            f.write("# from the desktop\n")
        # another controller saves there: it waits
        for way in ("push", "pull"):
            self.assertIn("not complete yet (%s is missing)" % MANIFEST, self.here(way)[2])
        # the save ends
        self.put(kept)
        self.ok(self.here("push"))
        # this controller's own save was cut off: it goes on, and the laptop's last sync stays one the folder knows
        real = util.write_bytes
        with mock.patch.object(util, "write_bytes", mock.Mock(side_effect=lambda p, *a: real(p, *a) if self.folder not in p else (_ for _ in ()).throw(Cut()))), \
                self.assertRaises(Cut):
            with open(self.f.path, "a") as f:
                f.write("# once more\n")
            controlsync.push_dir(self.dir, self.name, self.folder)
        self.assertFalse(os.path.exists(os.path.join(self.folder, MANIFEST)))
        self.ok(self.here("push"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, controlsync.FOLDER_SAVING)))
        self.ok(self.laptop_does("pull"))
        self.assertIn("# from the desktop", util.read_text(self.laptop))
        # one that was cut off long ago and whose controller did not come back; and by the person's word at once
        for how in ("old", "--force"):
            os.remove(os.path.join(self.folder, MANIFEST))
            tk.write(os.path.join(self.secrets, how), "x")
            if how == "old":
                for n in controlsync.ON_NODE:
                    p = os.path.join(self.folder, n)
                    if os.path.isfile(p):
                        os.utime(p, (time.time() - 7200,) * 2)
            self.ok(self.here("push", *([how] if how == "--force" else [])))
            self.ok(self.laptop_does("pull"))
            self.assertEqual(self.listed(), ["desktop", "laptop", "recovery"])


if __name__ == "__main__":
    unittest.main()
