"""Who opens the network's data after a push or a restore (Control.replace, docs/design/controllers.md): the control node's key and
the recovery key open it and log in as an admin whatever anybody's role is, so neither comes in by a push, and no name has two."""
import base64
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import backup, config, control as controlmod, controlsync, store as storemod, util  # noqa: E402

NEW = "the new node's password"


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class PushKeysTest(WebBase):
    def setUp(self):
        self.enterContext(mock.patch.dict(storemod.SCRYPT, n=2 ** 10))
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.secret, mine = storemod.keygen(self.c.store.pq())
        self.recovery, public = storemod.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, storemod.copy_key_from(self.recovery))
        self.c.store.add("lime", mine)
        self.c.has_accounts = lambda: True
        self.c._roles_put({"anna": {"admins"}, "olga": {"operators"}})
        self.c.look = lambda *a, **kw: None
        self.c.lock_store()                     # (the fleet file rests encrypted, as on a node)
        util.write_bytes(self.c.fleet_path + ".age", storemod.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.c.fleet_path)), 0o600)
        os.remove(self.c.fleet_path)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c.set_person("lime", "anna")

    def call(self, method, path, body=None, who="lime", token=None, person=""):
        req = urllib.request.Request(self.url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "Bearer " + (token or self.c._controller_token(who)), "Content-Type": "application/json"})
        if person:
            req.add_header("X-Kiwi-Person", person)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def push(self, change, store=None, person=""):
        """What an admin's controller can send: every file encrypted for the list `change` makes of the node's. `store`: a
        change of the files in the secret store."""
        rev, files = self.c.export()
        text = change(files["secrets.recipients"].decode())
        there = os.path.join(self.tmp, "recipients")
        util.write_text(there, text)
        out = dict(files, **{"secrets.recipients": text.encode()})
        for n in files:
            if n.endswith(".age"):
                util.write_bytes(os.path.join(self.tmp, "one.age"), files[n])
                plain = storemod.decrypt_file(self.secret, os.path.join(self.tmp, "one.age"))
                if store and n == "secrets.age":
                    tree = os.path.join(self.tmp, "tree")
                    storemod.extract(plain, tree)
                    store(tree)
                    plain = storemod.snapshot(tree)
                try:
                    out[n] = storemod.encrypt_bytes(there, plain)
                except util.KiwiError:          # (age itself refuses that list: sent as it was)
                    pass
        return self.call("PUT", "/api/fleet", {"base": rev, "files": {n: base64.b64encode(b).decode() for n, b in out.items()}}, person=person)

    def test_a_push_may_wait_for_the_spare(self):
        """A rotation on another controller asks with its push whether the spare control node has it too (cli.spread)."""
        asked = []
        self.c.spare_knows = lambda: asked.append(1) or {"machine": "quince", "why": "it does not answer"}
        for more, answer in (({}, None), ({"spare": True}, {"machine": "quince", "why": "it does not answer"})):
            rev, files = self.c.export()
            status, got = self.call("PUT", "/api/fleet", dict({"base": rev, "files": {n: base64.b64encode(b).decode() for n, b in files.items()}}, **more))
            self.assertEqual((status, got.get("spare")), (200, answer), got)
        self.assertEqual(asked, [1])

    def said(self, n=12):
        return [e["what"] for e in self.c.audit_tail(n)]

    def test_a_push_leaves_its_own_person_and_the_roles_alone(self):
        self.c.store.add("phone", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("phone", "anna")
        self.assertEqual(self.push(lambda t: t)[0], 200)
        for change in ("lime", "phone", "roles", "missing", "id", "keys", "key"):
            def changed(tree):
                path = os.path.join(tree, "controllers.json")
                got = json.loads(util.read_text(path))
                if change == "missing":
                    os.remove(path)
                    return
                if change == "roles":
                    got["roles"] = False
                elif change in ("id", "keys", "key"):
                    got["controllers"]["lime"][change] = "changed"
                else:
                    got["controllers"][change]["person"] = "olga"
                util.write_text(path, json.dumps(got))
            before = self.c.export()[0]
            status, out = self.push(lambda t: t, changed)
            self.assertEqual(status, 400, change)
            self.assertIn("Controller roles" if change in ("roles", "missing") else "Admin here", out["error"])
            self.assertEqual(self.c.export()[0], before)
            self.assertEqual(self.c.controller_persons(), {"lime": "anna", "phone": "anna"})
            self.assertTrue(self.c.roles_on())

    def test_a_shared_controller_leaves_admin_here_alone(self):
        self.c.set_person("lime", "*")
        self.c.set_admin_here("lime", True)
        def changed(tree):
            path = os.path.join(tree, "controllers.json")
            got = json.loads(util.read_text(path))
            del got["controllers"]["lime"]["admin"]
            util.write_text(path, json.dumps(got))
        self.assertEqual(self.push(lambda t: t, person="anna")[0], 200)
        self.assertEqual(self.push(lambda t: t, changed, person="anna")[0], 400)
        self.assertIn("lime", self.c.admin_here())

    def test_a_changed_store_is_checked_before_it_replaces_a_closed_one(self):
        self.c.lock_store()
        rev, files = self.c.export()
        body = {"base": rev, "files": {n: base64.b64encode(b).decode() for n, b in files.items()}}
        self.assertEqual(self.call("PUT", "/api/fleet", body)[0], 200)
        status, out = self.push(lambda t: t)       # encrypted anew: the node cannot read it yet
        self.assertEqual((status, out.get("closed"), out.get("why")), (423, True, "store-closed"))
        self.assertIn("send", out["error"])
        self.assertEqual(self.c.export()[0], rev)
        self.assertEqual(self.call("POST", "/api/store/open", {"password": self.PW})[0], 200)
        self.assertEqual(self.push(lambda t: t)[0], 200)

    def test_the_kept_roles_switch_when_closed(self):
        self.c.set_roles(False)
        self.c.lock_store()
        self.assertFalse(self.c.roles_on())
        before = self.c.revision()
        self.assertEqual(self.push(lambda t: t)[0], 200)
        self.assertNotEqual(before, self.c.revision())
        self.assertTrue(self.c.login(self.PW))
        self.assertFalse(self.c.roles_on())
        self.assertEqual(self.c.controller_persons()["lime"], "anna")

    def test_a_person_takes_out_their_own_lost_controller(self):
        for roles in (False, True):
            self.c.set_roles(roles)
            self.c.store.add("phone", storemod.keygen(self.c.store.pq())[1])
            self.c.set_person("phone", "anna")
            self.c.save_fleet()
            status, out = self.push(lambda t: self.without_way(t, "phone"),
                                    store=lambda tree: self.without(tree, "phone"))
            self.assertEqual(status, 200, out)
            self.assertNotIn("phone", dict(self.c.controllers()))
        status, out = self.push(lambda t: self.without_way(t, "lime"))
        self.assertEqual(status, 400)
        self.assertIn("computer asking", out["error"])
        self.assertIn("lime", dict(self.c.controllers()))

    def without_way(self, text, name):
        """The list of keys without one of them: its name's line and the key under it."""
        lines, key = text.splitlines(True), dict(storemod.list_ways(text))[name]
        at = next(i for i, x in enumerate(lines) if x.strip() == key)
        return "".join(lines[:at - 1] + lines[at + 1:])

    def without(self, tree, name):
        path = os.path.join(tree, self.c.WHOSE)
        got = json.loads(util.read_text(path))
        got["controllers"].pop(name, None)
        util.write_text(path, json.dumps(got))

    def test_an_open_store_without_its_key_takes_no_push(self):
        self.c.set_roles(True)
        before = self.c.revision()
        with mock.patch.object(self.c, "_key", return_value=None):
            status, out = self.push(lambda t: t)
        self.assertEqual((status, self.c.CANNOT_OPEN in out["error"], self.c.revision()), (400, True, before), out)
        self.assertEqual(self.push(lambda t: t)[0], 200)

    def test_bad_store_or_link_is_not_taken(self):
        rev, files = self.c.export()
        with tempfile.TemporaryDirectory(dir=self.c.store.runtime()) as tree:
            util.write_text(os.path.join(tree, "copy"), util.read_text(self.c._whose_file()))
            os.symlink("copy", os.path.join(tree, "controllers.json"))
            for plain, why in ((storemod.snapshot(tree), "must be a file"), (b"no tar", "Cannot read the files")):
                files["secrets.age"] = storemod.encrypt_bytes(self.c.store.recipients, plain)
                body = {"base": rev, "files": {n: base64.b64encode(b).decode() for n, b in files.items()}}
                status, out = self.call("PUT", "/api/fleet", body)
                self.assertEqual(status, 400)
                self.assertIn(why, out["error"])
                self.assertEqual(self.c.revision(), rev)

    def test_a_controller_key_changes_with_its_person_record(self):
        self.c.store.add("phone", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("phone", "anna")
        for name in ("phone", "lime"):
            old = dict(self.c.controllers())[name]
            secret, public = storemod.keygen(self.c.store.pq())
            before = self.c.revision()
            def listed(text):
                return text.replace(old, public)
            def rekey(tree):
                path = os.path.join(tree, "controllers.json")
                got = json.loads(util.read_text(path))
                got["controllers"][name]["keys"].append(self.c._key_sum(public))
                util.write_text(path, json.dumps(got))
            def other(tree):
                rekey(tree)
                path = os.path.join(tree, "controllers.json")
                got = json.loads(util.read_text(path))
                got["controllers"][name]["person"] = "olga"
                util.write_text(path, json.dumps(got))
            rev, files = self.c.export()
            files["secrets.recipients"] = listed(files["secrets.recipients"].decode()).encode()
            body = {"base": rev, "files": {n: base64.b64encode(b).decode() for n, b in files.items()}}
            self.assertEqual(self.call("PUT", "/api/fleet", body)[0], 400)    # a different list alone is no rekey
            self.assertEqual(self.c.revision(), before)
            for change in (None, other):
                self.assertEqual(self.push(listed, change)[0], 400)
                self.assertEqual(self.c.revision(), before)
            self.c.new_invite(self.url, name)
            prior = self.c._controller_token(name)
            status, out = self.push(listed, rekey)
            self.assertEqual(status, 200, out)
            self.assertIsNone(self.c.controller(prior))
            self.assertEqual(self.c.invites_out(), [])
            self.assertEqual(self.c.controller_persons()[name], "anna")
            self.assertTrue(storemod.decrypt_file(secret, self.c.store.file))
            api = controlsync.Api(self.url)
            api.login(name, secret, self.tmp)
            self.assertEqual(api.call("GET", "/api/me")[1]["role"], "admin")

    def test_approval_and_sync(self):
        self.c.join_approval = True
        self.c.new_invite(self.url, "lime")
        code = self.c.new_invite(self.url).partition("#join=")[2]
        self.assertTrue(self.call("POST", "/api/join", {"name": "tablet", "code": code, "key": storemod.keygen(self.c.store.pq())[1]})[1]["waits"])
        entered, go, replace, done = threading.Event(), threading.Event(), self.c._replace, []
        def syncing(*args):
            entered.set()
            go.wait(5)
            return replace(*args)
        with mock.patch.object(self.c, "_replace", syncing):
            push = threading.Thread(target=lambda: done.append(self.push(lambda t: t)[0]), daemon=True)
            fp = self.c.waiting_fingerprint("tablet")
            allow = threading.Thread(target=lambda: done.append(self.c.answer_join("tablet", True, fingerprint=fp)), daemon=True)
            push.start()
            self.assertTrue(entered.wait(5))
            allow.start()
            allow.join(0.1)
            self.assertTrue(allow.is_alive())
            go.set()
            for t in (push, allow):
                t.join(10)
                self.assertFalse(t.is_alive())
        self.assertCountEqual(done, [200, "tablet"])
        self.assertIn("tablet", dict(self.c.controllers()))
        self.assertEqual([x["by"] for x in self.c.invites_out()], ["lime"])

    def test_a_push_can_change_another_person_and_takes_back_their_invite(self):
        self.c.store.add("phone", storemod.keygen(self.c.store.pq())[1])
        self.c._roles_put({"anna": ["admins"], "bert": ["admins"], "olga": ["operators"]})
        self.c.set_person("phone", "bert")
        for controller in ("lime", "phone"):
            self.assertEqual(self.call("POST", "/api/invite", {}, controller)[0], 200)
        def changed(tree):
            path = os.path.join(tree, "controllers.json")
            got = json.loads(util.read_text(path))
            got["controllers"]["phone"]["person"] = "olga"
            util.write_text(path, json.dumps(got))
        self.assertEqual(self.push(lambda t: t, changed)[0], 200)
        self.assertEqual(self.c.controller_persons()["phone"], "olga")
        self.assertEqual([j["by"] for j in self.call("GET", "/api/invites")[1]["invites"]], ["lime"])

    def test_a_push_brings_no_second_key_for_a_kept_name(self):
        hidden, public = storemod.keygen(self.c.store.pq())
        other = storemod.keygen(self.c.store.pq())[1]
        ways, before = self.c.store.ways(), self.c.export()[0]
        at = lambda name: r"(?m)^(# %s \([^\n]*\n)\S+$" % name                                # noqa: E731
        lists = {
            "a second recovery key": lambda t: t + "# recovery\n%s\n" % public,
            "...in other words": lambda t: t + "# recovery (kept by the owner)\n%s\n" % public,
            "...before the first": lambda t: t.replace("# recovery", "# recovery\n%s\n# recovery" % public, 1),
            "a second control key": lambda t: t + "# control\n%s\n" % public,
            "another control key": lambda t: re.sub(at("control"), r"\g<1>" + public, t),
            "another recovery key": lambda t: re.sub(at("recovery"), r"\g<1>" + public, t),
            "no control key": lambda t: re.sub(at("control") + r"\n", "", t),
            "no recovery key": lambda t: re.sub(at("recovery") + r"\n", "", t),
            "a name twice": lambda t: t + "# fig (x)\n%s\n# fig (y)\n%s\n" % (public, other),
            "a key twice": lambda t: t + "# fig (x)\n%s\n# plum (y)\n%s\n" % (public, public),
            "an SSH key": lambda t: t + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7v3v9wXk0cVbOkm1pJcQmP2hVx1rYw7q8mXK1b9d3e\n",
            "a key with a space before it": lambda t: t + "# fig (x)\n %s\n" % public,
        }
        for what, change in lists.items():
            with self.subTest(what):
                self.assertNotEqual(change(util.read_text(self.c.store.recipients)), util.read_text(self.c.store.recipients))
                status, got = self.push(change)
                self.assertEqual(status, 400, got)
                self.assertRegex(got["error"], "nothing was taken|not one a secret store writes|twice")
                self.assertEqual((self.c.store.ways(), self.c.export()[0]), (ways, before))
        self.assertNotIn("pushed the network data", self.said())
        self.assertRaises(util.KiwiError, storemod.decrypt_file, hidden, self.c.store.file)

    def test_a_login_says_where_the_page_is_and_notes_where_it_was_asked(self):
        """Backlog 312: the control page's present address for a controller that knows another one, and at which one it asks."""
        noted = []
        self.c.client_at = lambda name, address, who="desktop_at", **_k: noted.append((name, address, who))
        for page, more in (("https://control.kiwi", {"page": "https://control.kiwi"}), ("", {})):
            with mock.patch.object(self.c, "fleet_info", lambda fresh=False: {"hosts": [{"name": "gate"}, {"name": "papaya", "control_url": page}]}):
                status, got = self.call("POST", "/api/controller/hello", {"name": "lime"})
            self.assertEqual((status, {k: v for k, v in got.items() if k != "challenge"}), (200, more))
        self.assertEqual(self.call("POST", "/api/controller/hello", {"name": "nobody"}), (404, {"error": "unknown"}))
        self.assertEqual(noted, [])                     # (anyone may ask that: only a login that worked counts)
        self.assertEqual(self.call("GET", "/api/me", token="x" * 40)[0], 401)
        self.assertEqual(noted, [])
        self.assertEqual(self.call("GET", "/api/me")[0], 200)
        self.assertEqual(noted, [("lime", self.url.split("//")[1], "controller_at")])
        self.c.lock_store()
        self.assertEqual(self.c.page_named(), "")

    def test_an_ordinary_push_is_taken_and_the_audit_log_says_what_changed(self):
        public = storemod.keygen(self.c.store.pq())[1]

        def whose(tree):
            path = os.path.join(tree, "controllers.json")
            got = json.loads(util.read_text(path))
            got["controllers"]["fig"] = {"person": "olga", "keys": [hashlib.sha256(public.encode()).hexdigest()]}
            util.write_text(path, json.dumps(got))
        self.assertEqual(self.push(lambda t: t)[0], 200)
        self.assertNotIn("new controller key", json.dumps(self.said()))
        self.assertEqual(self.push(lambda t: t + "# fig (its secret key is in that controller's keyring)\n%s\n" % public, whose)[0], 200)
        self.assertEqual(dict(self.c.controllers())["fig"], public)
        self.assertEqual(self.c.controller_persons(), {"lime": "anna", "fig": "olga"})
        for line in ("pushed the network data", "the pushed network data has a new controller key: fig", "fig: olga's"):
            self.assertIn(line, self.said())
        self.assertEqual({e["user"] for e in self.c.audit_tail(12) if "fig" in e["what"]}, {"lime"})
        gone = r"(?m)^# fig \([^\n]*\n\S+\n"
        self.assertEqual(self.push(lambda t: re.sub(gone, "", t))[0], 200)
        self.assertIn("the pushed network data no longer has the controller fig", self.said())

    def test_a_new_recovery_key_goes_its_own_way(self):
        secret, public = storemod.keygen(self.c.store.pq())
        body = {"password": "not the password", "recovery": public, "copy_key": storemod.copy_key_from(secret)}
        self.assertEqual(self.call("POST", "/api/store/recovery", body)[0], 400)
        self.assertIn("a new recovery key refused: the password is not right", self.said())
        for bad in ({"recovery": "age1nothing"}, {"copy_key": "x"}, {"recovery": dict(self.c.store.ways())["lime"]}):
            self.assertEqual(self.call("POST", "/api/store/recovery", dict(body, password=self.PW, **bad))[0], 400, bad)
        self.assertEqual(dict(self.c.store.ways())["recovery"], storemod.public_of(self.recovery))
        # the command line's part, with a controller's login
        api = controlsync.Api(self.url)
        api.token = self.c._controller_token("lime")
        with mock.patch.object(controlsync, "api_for", lambda d, key=None: (api, "key")), mock.patch.object(controlsync, "pull_api") as pulled:
            with self.assertRaisesRegex(util.KiwiError, "the old recovery key is still the one"):
                controlsync.recovery_api(self.tmp, "fleet.yaml", "wrong", secret)
            pulled.assert_not_called()
            controlsync.recovery_api(self.tmp, "fleet.yaml", self.PW, secret)
        pulled.assert_called_once()
        self.assertEqual([n for n, _k in self.c.store.ways()].count("recovery"), 1)
        self.assertEqual(dict(self.c.store.ways())["recovery"], public)
        self.assertEqual(self.said(1), ["a new recovery key"])
        self.assertTrue(storemod.decrypt_file(secret, self.c.store.file))
        self.assertRaises(util.KiwiError, storemod.decrypt_file, self.recovery, self.c.store.file)
        self.assertIsNone(backup.check_signature(backup.read_copy(self.c.network_copy()[1])[0], secret))
        self.c._roles_put({"anna": {"operators"}})                   # an admin's, as every way to the secret store
        self.assertEqual(self.call("POST", "/api/store/recovery", dict(body, password=self.PW)), (403, {"error": "role", "needs": "admin"}))

    def test_the_command_line_hands_it_to_the_control_node(self):
        path = os.path.join(self.tmp, "joined", "fleet.yaml")
        os.makedirs(os.path.dirname(path))
        with mock.patch.object(controlsync, "remote_of", lambda d: {"url": "x", "name": "lime", "store": "s"}), \
                mock.patch.object(controlsync, "recovery_api") as sent, mock.patch.object(storemod.Store, "exists", lambda s: True), \
                mock.patch.object(storemod.Store, "pq", lambda s: storemod.is_pq(self.recovery)), \
                mock.patch.object(sys, "stdin", io.StringIO(self.recovery + "\nthe password\n")):
            rc, _out, err = self.run_cli("secrets", "recovery", path, "--key-stdin")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent.call_args[0][1:], ("fleet.yaml", "the password", self.recovery))

    def test_a_network_backup_with_a_name_twice_comes_back_with_one(self):
        """Made while the list had a second recovery key: whoever restores it with the real one gets that one alone."""
        hidden, public = storemod.keygen(self.c.store.pq())
        self.c.store._set_ways([("recovery", public)] + self.c.store.ways(), self.c.store.store_id())
        with self.c.lock:
            self.c._for_the_keys_now()
        copy = self.c.network_copy()[1]
        self.assertEqual([n for n, _k in self.c.store.ways()].count("recovery"), 2)
        folder = os.path.join(self.tmp, "node")
        new = controlmod.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram2"), kiwi_cmd=[sys.executable, "-c", "print('ran')"])
        new.restore_run(new.setup_code(), NEW, copy, self.recovery, address="10.0.0.5")
        self.assertEqual(sorted(n for n, _k in new.store.ways()), ["control", "lime", "recovery"])
        self.assertEqual(dict(new.store.ways())["recovery"], storemod.public_of(self.recovery))
        self.assertIn("the network backup had two keys for recovery: one is left", [e["what"] for e in new.audit_tail(12)])
        for name in (new.store.file, new.fleet_path + ".age"):
            self.assertRaises(util.KiwiError, storemod.decrypt_file, hidden, name)
            self.assertTrue(storemod.decrypt_file(self.recovery, name))
        # ...and on a computer
        with open(os.path.join(self.tmp, "copy.tar"), "wb") as fh:
            fh.write(copy)
        util.write_text(os.path.join(self.tmp, "key"), self.recovery + "\n", 0o600)
        self.c.lock_store()
        shut = os.path.join(self.tmp, "there")
        with mock.patch.dict(os.environ, XDG_RUNTIME_DIR=os.path.join(self.tmp, "run3")):
            os.makedirs(os.environ["XDG_RUNTIME_DIR"])
            rc, _out, err = self.run_cli("restore", os.path.join(self.tmp, "copy.tar"), "--into", shut, "--recovery-file", os.path.join(self.tmp, "key"))
            self.assertEqual(rc, 0, err)
            self.assertIn("had two keys for recovery", err)
            self.assertEqual([n for n, _k in storemod.Store(shut).ways()].count("recovery"), 1)
            self.assertEqual(sorted(config.Fleet.load(os.path.join(shut, "fleet.yaml")).hosts), ["a"])

    def test_a_list_with_a_name_twice_is_put_right(self):
        """A copy put there over SSH, which nothing checks: the next step that follows the roles leaves one key for each name."""
        hidden, public = storemod.keygen(self.c.store.pq())
        for name in ("control", "recovery"):
            mine = dict(self.c.store.ways())
            self.c.store._set_ways(self.c.store.ways() + [(name, public)], self.c.store.store_id())
            with self.c.lock:
                self.c._for_the_keys_now()
            self.assertTrue(storemod.decrypt_file(hidden, self.c.store.file))
            self.c.keys_follow()
            self.assertEqual(dict(self.c.store.ways()), mine)
            for path in (self.c.store.file, self.c.fleet_path + ".age"):
                self.assertRaises(util.KiwiError, storemod.decrypt_file, hidden, path)
            self.assertIn("the secret store had two keys for %s: one is left" % name, self.said())
        self.c.lock_store()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))

    def test_the_record_of_the_persons_gives_no_kept_name_a_key(self):
        public = storemod.keygen(self.c.store.pq())[1]
        with self.c.lock:
            self.c._whose_put(lambda got: got["controllers"].update(recovery={"key": public, "keys": [self.c._key_sum(public)]}))
        self.assertNotEqual(dict(self.c.controllers())["recovery"], public)
        ways = [w for w in self.c.store.ways() if w[0] != "recovery"]
        with mock.patch.object(self.c.store, "ways", lambda: ways):
            self.assertNotIn("recovery", dict(self.c.controllers()))

    def test_the_recovery_key_is_told_by_its_whole_name(self):
        text = "# recovery-pc (its secret key is in that controller's keyring)\nage1first\n# recovery (kept by the owner)\nage1second\n"
        self.assertEqual(storemod.recovery_public(text), "age1second")


if __name__ == "__main__":
    unittest.main()
