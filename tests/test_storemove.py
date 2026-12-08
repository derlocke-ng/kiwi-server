"""A classic secret store moved to combined keys (classic and post-quantum together): a choice a person
makes per network (`secrets move-pq`, the control page's Controllers, the app's Locking). Every way in gets
a new key, the copy key comes from the new recovery key, other computers join again, and a failure on the
way leaves the old store as it was (docs/security.md, docs/control.md)."""
import contextlib
import io
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, WebBase, _have_web, have  # noqa: E402
from kiwiserver import control as controlmod, controlsync, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PW = "a long enough password"


class Moves:
    def needs_pq(self):
        if not store.makes_pq():
            if os.environ.get("KIWI_TEST_PQ") == "must":        # CI's run in the control image: a skip is a failure
                self.fail("this age (%s) makes no combined keys: the move was not tested" % store.age_version())
            self.skipTest("this age makes no combined keys (before 1.3)")

    def init(self):
        """A classic store, however new stores are made by default."""
        with mock.patch.object(store, "makes_pq", lambda: False):
            recovery = super().init()
        self.assertFalse(store.is_pq(recovery))
        return recovery


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestStoreMove(Moves, StoreBase):
    def control(self):
        return controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))

    def cli_in(self, text, *args):
        with mock.patch.object(sys, "stdin", io.StringIO(text)):
            return self.run_cli(*args)

    def copy_key(self, st):
        return util.read_text(os.path.join(st._tree(), store.COPY_KEY)).strip()

    def test_every_way_opens_it_with_its_new_key_and_the_old_ones_no_longer(self):
        self.needs_pq()
        self.addCleanup(setattr, store.Store, "password_given", None)
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        laptop = store.keygen()
        st.add("laptop", laptop[1])
        self.control().set_password(PW)
        rc, _out, err = self.cli_in("pw-of-this-pc\npw-of-this-pc\n", "secrets", "password", self.f.path, "--password-stdin")
        self.assertEqual(rc, 0, err)
        old_desktop = store.unwrap(store.keyring_get(sid), "pw-of-this-pc")
        old_copy_key = self.copy_key(st)
        self.assertEqual(old_copy_key, store.copy_key_from(old_recovery))
        # what the app reads first
        rc, out, err = self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")
        self.assertEqual(rc, 0, err)
        plan = json.loads(out)
        self.assertEqual({k: plan[k] for k in ("keys", "can", "through", "this", "join_again", "control_password", "key_password")},
                         {"keys": "classic", "can": True, "through": "here", "this": "desktop", "join_again": ["laptop"],
                          "control_password": True, "key_password": True})
        new_recovery = store.keygen(True)[0]
        before = {p: util.read_bytes(p) for p in (st.file, st.recipients)}
        for given, why in (("wrong wrong wrong\npw-of-this-pc\n", "not the control node's password"),
                           (PW + "\nnot this one\n", "does not open this computer's key")):
            rc, out, err = self.cli_in(new_recovery + "\n" + given, "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
            self.assertEqual(rc, 1)
            self.assertIn(why, err)
            self.assertEqual({p: util.read_bytes(p) for p in before}, before)       # nothing changed
        rc, out, err = self.cli_in(new_recovery + "\n" + PW + "\npw-of-this-pc\n",
                                   "secrets", "move-pq", self.f.path, "--key-stdin", "--password-stdin")
        self.assertEqual(rc, 0, err)
        self.assertNotIn(new_recovery, out + err)
        self.assertIn("join again with an invite: laptop", out)
        self.assertIn("keys are combined now", out.strip().splitlines()[-1])
        self.assertNotIn("kiwi-server ", out)                     # the app shows these lines
        # every way in is combined, the store keeps its id, the laptop is gone
        self.assertTrue(st.pq())
        self.assertEqual(sorted(n for n, _k in st.ways()), ["control", "desktop", "recovery"])
        self.assertTrue(all(store.is_pq(k) for _n, k in st.ways()))
        self.assertEqual(st.store_id(), sid)
        data = store.snapshot(st._tree())
        held = store.keyring_get(sid)
        self.assertTrue(store.is_wrapped(held))                   # its password still guards it
        new_desktop = store.unwrap(held, "pw-of-this-pc")
        self.assertTrue(store.is_pq(new_desktop) and store.held_pq(held))
        self.assertEqual(store.keyring_key(sid), new_desktop)     # the open store's copy of it too
        for key in (new_desktop, new_recovery):
            self.assertEqual(store.decrypt_file(key, st.file), data)
        for key in (old_recovery, old_desktop, laptop[0]):
            with self.assertRaisesRegex(KiwiError, "does not open"):
                store.decrypt_file(key, st.file)
        self.assertEqual(self.copy_key(st), store.copy_key_from(new_recovery))
        self.assertNotEqual(self.copy_key(st), old_copy_key)
        # the store as it was, beside it until deleted: it opens with the old keys only
        status = json.loads(self.run_cli("secrets", "status", self.f.path, "--porcelain")[1])
        self.assertEqual(status["keys"], "post-quantum")
        self.assertEqual(status["old"], ["secrets.recipients.classic", "secrets.age.classic", "control/salt.classic"])
        self.assertTrue(store.decrypt_file(old_recovery, st.file + store.OLD))
        # the control node's password is the same, its key combined
        st.lock()
        c = self.control()
        self.assertTrue(c.login(PW))
        self.assertTrue(store.is_pq(dict(st.ways())["control"]))
        c.lock_store()
        # once is enough
        plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])
        self.assertEqual((plan["can"], plan["why"]), (False, "this store's keys are combined already"))
        rc, out, err = self.run_cli("secrets", "move-pq", self.f.path, "--delete-old")
        self.assertEqual(rc, 0, err)
        self.assertEqual(st.old_files(), [])
        self.assertFalse(any(os.path.exists(os.path.join(self.tmp, p)) for p in status["old"]))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, store.OLD_LIST)))

    def test_a_control_node_moves_its_fleet_file_with_the_store(self):
        """On a control node the fleet file rests encrypted for the store's keys too (fleet.yaml.age, a
        link into RAM while it is open): it is encrypted anew in the same step."""
        self.needs_pq()
        old_recovery = self.init()
        self.control().set_password(PW)
        st = store.Store.for_fleet(self.f.path)
        plain = util.read_bytes(self.f.path)
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(st.recipients, plain), 0o600)
        os.remove(self.f.path)
        st.lock()
        c = self.control()
        self.assertTrue(c.login(PW))
        self.assertTrue(os.path.islink(self.f.path))
        rec = store.keygen(True)[0]
        with self.assertRaisesRegex(KiwiError, "recovery key is missing"):       # one nobody would know
            c.keys_move(PW)
        got = c.keys_move(PW, recovery=rec)
        self.assertEqual(got["dropped"], ["desktop"])
        self.assertIn("fleet.yaml.age.classic", got["old"])
        self.assertFalse(c._pushed())
        for key in (rec, c._identity):
            self.assertEqual(store.decrypt_file(key, self.f.path + ".age"), plain)
        with self.assertRaisesRegex(KiwiError, "does not open"):
            store.decrypt_file(old_recovery, self.f.path + ".age")
        self.assertEqual(store.decrypt_file(old_recovery, self.f.path + ".age" + store.OLD), plain)
        c.lock_store()
        self.assertFalse(os.path.lexists(self.f.path))
        c = self.control()
        self.assertTrue(c.login(PW))
        self.assertEqual(util.read_bytes(self.f.path), plain)
        c.lock_store()

    def test_a_failure_in_the_middle_leaves_the_old_store_as_it_was(self):
        self.needs_pq()
        old_recovery = self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        c = self.control()
        c.set_password(PW)
        files = {p: util.read_bytes(p) for p in (st.file, st.recipients, c.salt_file)}
        held, copy_key = store.keyring_get(sid), self.copy_key(st)
        new = store.keygen(True)[0]
        stay = {"desktop": new, "control": store.password_identity(PW, "11" * 16, pq=True)}
        real = util.write_bytes

        def full(path, data, mode=0o644):
            if path == st.file:                 # the list of keys is replaced already: it goes back too
                raise OSError(28, "No space left on device")
            return real(path, data, mode)
        with mock.patch.object(util, "write_bytes", full):
            with self.assertRaisesRegex(OSError, "No space left"):
                st.move_pq(stay, keyring=new, writes={c.salt_file: b"11" * 16 + b"\n"})
        write_broken = os.path.join(self.keyring, "broken")     # a keyring that does not take the new key
        util.write_text(write_broken, "", 0o600)
        with self.assertRaisesRegex(KiwiError, "no keyring took"):
            st.move_pq(stay, keyring=new)
        os.remove(write_broken)
        self.assertEqual({p: util.read_bytes(p) for p in files}, files)
        self.assertEqual((store.keyring_get(sid), self.copy_key(st)), (held, copy_key))
        self.assertFalse(st.pq())
        self.assertEqual(st.old_files(), [])
        self.assertFalse([f for d in (self.tmp, c.dir) for f in os.listdir(d) if f.endswith(store.OLD) or f.startswith(".kiwi-move-")])
        # it works on as before: a change is saved, and the old keys open it
        util.write_text(os.path.join(self.secrets, "new-secret"), "x", 0o600)
        self.assertTrue(st.sync())
        self.assertEqual(store.decrypt_file(old_recovery, st.file), store.snapshot(st._tree()))
        st.lock()
        self.assertTrue(self.control().login(PW))

    def test_an_age_before_1_3_is_refused_and_nothing_changes(self):
        self.init()
        st = store.Store.for_fleet(self.f.path)
        with mock.patch.object(store, "makes_pq", lambda: False), mock.patch.object(store, "_container", lambda: None), \
                mock.patch.object(store, "age_version", lambda: "v1.2.1"):
            plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])
            self.assertFalse(plan["can"])
            self.assertIn("combined keys need age 1.3 or later, and this computer's age (v1.2.1)", plan["why"])
            for args in ((), ("--make",)):
                rc, out, err = self.cli_in("", "secrets", "move-pq", self.f.path, *args)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn("need age 1.3 or later", err)
                self.assertIn(store.TOOLCHAIN_BUILD, err)        # the app shows its button in place of it
            with self.assertRaises(store.AgeTooOld):
                st.move_pq({"desktop": "AGE-SECRET-KEY-PQ-1X"})
            c = self.control()
            c.set_password(PW)
            self.assertIn("bring its kiwi-server up to date", c.keys_move_plan()["why"])     # no command on the page
        self.assertFalse(st.pq())
        self.assertEqual(st.old_files(), [])

    def test_a_key_from_before_the_move_is_replaced_when_the_computer_joins_again(self):
        self.needs_pq()
        classic, pq = store.keygen()[0], store.keygen(True)[0]
        self.assertEqual([store.held_pq(x) for x in (classic, pq, store.wrap(classic, "pw123456"), store.wrap(pq, "pw123456"))],
                         [False, True, False, True])
        self.init()
        st = store.Store.for_fleet(self.f.path)
        got = st.move_pq({})                        # only the recovery key opens it now
        self.assertEqual((got["dropped"], [n for n, _k in st.ways()]), (["desktop"], ["recovery"]))
        self.assertTrue(store.is_pq(got["recovery"]))
        self.assertFalse(store.held_pq(store.keyring_get(st.store_id())))      # the key of before, opening nothing
        public = st.join()                          # replaced by one of the store's kind
        self.assertTrue(store.is_pq(public) and store.held_pq(store.keyring_get(st.store_id())))
        with self.assertRaisesRegex(KiwiError, "already holds a key for this store"):
            st.join()

    def test_a_joined_computer_asks_the_control_node_and_keeps_its_way(self):
        self.needs_pq()
        self.init()
        st = store.Store.for_fleet(self.f.path)
        sid = st.store_id()
        held = store.keyring_get(sid)
        util.write_text(os.path.join(self.tmp, controlsync.REMOTE),
                        json.dumps({"url": "https://control.example", "name": "desktop", "store": sid}), 0o600)
        plan = json.loads(self.run_cli("secrets", "move-pq", self.f.path, "--porcelain")[1])
        self.assertEqual((plan["through"], plan["this"], plan["control_password"], plan["join_again"]),
                         ("control node", "desktop", True, []))
        sent, pulled = [], []

        class Api:
            def __init__(self, answers):
                self.answers = answers

            def call(self, method, path, body=None):
                sent.append((method, path, body))
                answer = self.answers.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return answer
        rec = store.keygen(True)[0]

        def move(*answers):
            with mock.patch.object(controlsync, "push_api", lambda *a, **k: 0), \
                    mock.patch.object(controlsync, "api_for", lambda d, key=None: (Api(list(answers)), key)), \
                    mock.patch.object(controlsync, "pull_api", lambda d, n, force=False, key=None: pulled.append((force, key))):
                with contextlib.redirect_stderr(io.StringIO()):
                    return controlsync.move_api(self.tmp, "fleet.yaml", PW, rec)
        with self.assertRaisesRegex(KiwiError, "the password is not right"):
            move((400, {"error": "the password is not right: nothing changed"}))
        self.assertEqual(store.keyring_get(sid), held)                    # its old key back
        method, path, body = sent[-1]
        self.assertEqual((method, path, body["password"]), ("POST", "/api/store/move", PW))
        self.assertNotIn(rec, json.dumps(body))                           # never the recovery key itself
        self.assertEqual((body["recovery"], body["copy_key"]), (store.public_of(rec), store.copy_key_from(rec)))
        self.assertTrue(store.is_pq(body["key"]))
        with self.assertRaisesRegex(KiwiError, "older than this"):
            move((404, {}))
        with self.assertRaisesRegex(KiwiError, "does not answer"):       # no answer, and it did not move
            move(util.NamedError("control-node-silent", "the control node does not answer"), (200, {"pq": False}))
        self.assertEqual((store.keyring_get(sid), pulled), (held, []))
        # no answer, but its keys are combined now: the move went through, the new key stays and fetches it
        self.assertEqual(move(util.NamedError("control-node-silent", "the control node does not answer"), (200, {"pq": True})),
                         {"dropped": []})
        new = store.keyring_get(sid)
        self.assertTrue(store.is_pq(new))
        self.assertEqual(pulled, [(True, new)])
        self.assertEqual(store.public_of(new), sent[-2][2]["key"])
        store.keyring_put(sid, held)
        self.assertEqual(move((200, {"dropped": ["laptop", "phone"]})), {"dropped": ["laptop", "phone"]})


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestStoreMovePage(Moves, WebBase):
    def api(self, method, path, token=None, body=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def test_the_page_shows_the_key_first_and_moves_with_the_password(self):
        self.needs_pq()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        st = self.c.store
        st.add("laptop", store.keygen()[1])
        old_recovery_public = dict(st.ways())["recovery"]
        body = self.ask("/controllers")[1]
        self.assertIn("Keys: classic", body)
        self.assertIn('href="/controllers/move"', body)
        self.assertNotIn("recommended", body.lower())
        tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', body).group(1)
        body = self.ask("/controllers/move")[1]
        self.assertIn("<strong>desktop, laptop</strong>", body)          # they join again
        self.assertIn("Show the new recovery key", body)
        body = self.ask("/controllers/move-key", {"csrf": tok})[1]
        key = re.search(r"AGE-SECRET-KEY-PQ-1[0-9A-Z]+", body).group(0)
        self.assertFalse(st.pq())                                          # shown: nothing changed yet
        for form, why in (({"typed": "AAAAAAAA", "password": self.PW}, "not the last 8 characters"),
                          ({"typed": key[-8:], "password": "wrong wrong wrong"}, "the password is not right")):
            body = self.ask("/controllers/move", dict(form, csrf=tok))[1]
            self.assertIn(why, body)
            self.assertIn(key, body)                                        # the same key, still to be kept
            self.assertFalse(st.pq())
        body = self.ask("/controllers/move", {"csrf": tok, "typed": key[-8:].lower(), "password": self.PW})[1]
        self.assertIn("The keys are combined now", body)
        self.assertIn("<strong>desktop, laptop</strong>", body)
        self.assertNotIn(key, body)                                         # shown once, before
        after = self.ask("/controllers/move")[1]
        self.assertIn("The store's keys are combined", after)
        self.assertNotIn("Show the new recovery key", after)
        for page_body in (body, after):
            self.assertNotIn("kiwi-server ", page_body)
        self.assertTrue(st.pq())
        self.assertEqual(sorted(n for n, _k in st.ways()), ["control", "recovery"])
        self.assertNotEqual(dict(st.ways())["recovery"], old_recovery_public)
        self.assertEqual(store.decrypt_file(key, st.file), store.snapshot(st._tree()))
        self.assertEqual(util.read_text(os.path.join(st._tree(), store.COPY_KEY)).strip(), store.copy_key_from(key))
        self.assertIn("moved the store to combined keys", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))
        self.assertIsNone(self.c.keys_pending_key())
        self.c.lock_store()                                                 # the same password opens it
        self.assertIsNotNone(self.c.login(self.PW))
        body = self.ask("/controllers")[1]
        self.assertIn("Keys: combined (classic + post-quantum)", body)
        self.assertIn("Delete it", body)
        self.assertEqual(self.ask("/controllers/delete-old", {"csrf": tok}), (303, "/controllers"))
        self.assertEqual(st.old_files(), [])
        self.assertNotIn("Delete it", self.ask("/controllers")[1])

    def test_a_computer_moves_it_through_the_api_and_keeps_its_way(self):
        self.needs_pq()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        st = self.c.store
        st.add("laptop", store.keygen()[1])
        secret, public = store.keygen(True)
        rec = store.keygen(True)[0]
        body = {"password": self.PW, "key": public, "recovery": store.public_of(rec), "copy_key": store.copy_key_from(rec)}
        self.assertEqual(self.api("POST", "/api/store/move", body=body)[0], 401)
        with mock.patch.object(self.c, "controller", lambda t: "laptop" if t == "tok" else None):
            code, out = self.api("POST", "/api/store/move", "tok", dict(body, password="wrong wrong wrong"))
            self.assertEqual((code, out["error"]), (400, "the password is not right: nothing changed"))
            self.assertEqual(self.api("POST", "/api/store/move", "tok", dict(body, key=store.keygen()[1]))[0], 400)
            self.assertFalse(st.pq())
            self.assertEqual(self.api("POST", "/api/store/move", "tok", body), (200, {"dropped": ["desktop"]}))
        self.assertTrue(st.pq())
        self.assertEqual(dict(st.ways())["laptop"], public)
        self.assertEqual(sorted(n for n, _k in st.ways()), ["control", "laptop", "recovery"])
        data = store.snapshot(st._tree())
        for key in (secret, rec):
            self.assertEqual(store.decrypt_file(key, st.file), data)
        self.assertEqual(util.read_text(os.path.join(st._tree(), store.COPY_KEY)).strip(), store.copy_key_from(rec))


if __name__ == "__main__":
    unittest.main()
