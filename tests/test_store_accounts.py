"""Opening the control node without a network password, including a restart at every swap step."""
import base64
import concurrent.futures
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import backup, control, controlsync, copylogin, may, spare, store, storeopen, takeover, util

OLD = "these words open it"
NEW = "a different password"


class Cut(BaseException):
    pass


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class Accounts(tk.StoreBase):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(store.SCRYPT, n=1024))
        self.enterContext(mock.patch.object(control.Control, "arm_auto", return_value=None))
        self.enterContext(mock.patch.object(control.Control, "_disk_encrypted", return_value=False))
        self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False))
        self.recovery = self.init(combined=store.makes_pq())
        self.c = c = self.node(self.tmp)
        c.set_password(OLD)
        self.keys = {}
        for name in ("pixel", "laptop"):
            self.keys[name], public = store.keygen(c.store.pq())
            c.store.add(name, public)
        self.network = c.store.store_id()
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(c.store.recipients, util.read_bytes(self.f.path)), 0o600)
        os.remove(self.f.path)
        c.store.lock()
        self.login = c.login(OLD)
        self.assertTrue(self.login)
        c._roles_put({"mira": ["admins"], "anna": ["admins"], "max": ["operators"], "kai": ["viewers"]})
        c.set_person("pixel", "mira")
        c.set_person("laptop", "anna")
        self.assertTrue(c.login_person("mira", groups=["admins"]))
        self.assertTrue(c.try_recovery(self.recovery))

    def node(self, folder):
        c = control.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, "run-node"))
        c.accounts_answer = c.has_accounts = lambda: True
        c.set_unlock_key = mock.Mock()
        return c

    def request_key(self, c, name="pixel"):
        return storeopen.unwrap(c.open_blob(name), self.keys[name], self.network)

    def test_password_stays_a_password(self):
        c = self.c
        c.renew_open()
        c.lock_store()
        self.assertEqual(c.network_mode(), "password")
        self.assertTrue(c.ready())
        self.assertIsNone(c.open_blob("pixel"))
        self.assertFalse(c.open_with_key("pixel", "0" * 32, "0" * 64))
        self.assertTrue(c.login(OLD))
        self.assertEqual(c.network_mode(), "password")
        self.assertNotIn(storeopen.FILE, c.export()[1])
        self.assertFalse(os.path.exists(c.open_file))

    def test_switch_checks_before_writing(self):
        c = self.c
        before = c.export()
        with mock.patch.object(c, "accounts_answer", return_value=False), self.assertRaisesRegex(util.KiwiError, "Accounts"):
            c.switch_to_accounts()
        with mock.patch.object(c, "accounts_been", return_value=set()), self.assertRaisesRegex(util.KiwiError, "log in"):
            c.switch_to_accounts()
        with mock.patch("kiwiserver.fleetstate.read", return_value={}), self.assertRaisesRegex(util.KiwiError, "recovery"):
            c.switch_to_accounts()
        with mock.patch.object(c, "_open_devices", return_value={}), self.assertRaisesRegex(util.KiwiError, "device"):
            c.switch_to_accounts()
        self.assertEqual(before, c.export())
        c.lock_store()
        with self.assertRaisesRegex(util.KiwiError, "Open"):
            c.switch_to_accounts()

    def test_switch_and_recovery(self):
        c = self.c
        c.answers.ready(self.f)
        held = c.answers.held()
        c.switch_to_accounts()
        self.assertIsNone(c.session(self.login))
        self.assertFalse(os.path.exists(c.salt_file))
        self.assertEqual(c.network_mode(), "accounts")
        self.assertEqual(c.damaged(), [])
        self.assertEqual(util.read_bytes(c._persons_file()), util.read_bytes(c._whose_file()))
        got = copylogin.read(c.store.link)          # the line of the recovery key stays, the password's goes
        self.assertEqual((got["recovery"], got.get("key")), (copylogin.pair(store.copy_key_from(self.recovery))[1], None))
        self.assertEqual(self.node(self.tmp)._key(), c._key())
        c.lock_store()
        self.assertTrue(c.ready())
        self.assertFalse(c.password_shown())
        self.assertIsNone(c.login(OLD))
        self.assertIsNone(c.reset_password(self.recovery, NEW))
        self.assertFalse(c.open_with_recovery(self.keys["pixel"]))
        self.assertTrue(c.locked())
        old = c._control_key()
        self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(c.answers.held(), held)
        with self.assertRaisesRegex(util.KiwiError, "12"):
            c.switch_to_password("short")
        c.switch_to_password(NEW)
        self.assertFalse(os.path.exists(c.open_file))
        c.lock_store()
        self.assertEqual(c.network_mode(), "password")
        self.assertIsNone(c.login(OLD))
        self.assertTrue(c.login(NEW))
        self.assertEqual(c.answers.held(), held)

    def test_damage_is_not_a_password(self):
        c = self.c
        c.switch_to_accounts()
        self.assertEqual(stat.S_IMODE(os.stat(c.open_file).st_mode), 0o600)
        util.write_text(c._whose_file(), "{")
        with self.assertRaises(util.KiwiError):
            c.network_mode()
        util.write_bytes(c._whose_file(), util.read_bytes(c._persons_file()), 0o600)
        c.lock_store()
        data = storeopen.read(self.tmp)
        for bad in ({}, dict(data, gen=2), dict(data, v=True), dict(data, box="x"), dict(data, **{"for": {"pixel": "x"}})):
            util.write_text(c.open_file, json.dumps(bad), 0o600)
            self.assertEqual(c.damaged(), [storeopen.FILE])
        util.write_bytes(c.open_file, storeopen.encode(data), 0o644)
        self.assertEqual(c.damaged(), [storeopen.FILE])
        self.assertIsNone(c.open_blob("pixel"))
        util.write_text(c._persons_file(), '{"mode":"other","controllers":{}}')
        self.assertEqual(c.damaged(), [storeopen.COPY])
        with self.assertRaises(util.KiwiError):
            c.network_mode()

    def test_client_checks_both_plaintexts(self):
        c = self.c
        c.switch_to_accounts()
        reply = c.open_blob("pixel")
        api = controlsync.Api("https://node")
        api.call = mock.Mock(return_value=(200, {"challenge": reply["blob"]}))
        with self.assertRaises(util.KiwiError):
            api.login("pixel", self.keys["pixel"], self.tmp)
        self.assertIsNone(api.token)
        challenge = base64.b64encode(c.challenge("pixel")).decode()
        for bad, network in ((dict(reply, blob=challenge), self.network), (dict(reply, gen="0" * 32), self.network), (reply, "elsewhere")):
            api.call = mock.Mock(return_value=(200, bad))
            with self.assertRaises(util.KiwiError):
                api.open_store(self.keys["pixel"], network)
            api.call.assert_called_once_with("GET", "/api/store/open")

    def test_another_control_key_is_refused_before_opening(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        got = storeopen.read(self.tmp)
        c.lock_store()
        got["box"] = store.wrap(self.recovery, request["key"])
        util.write_bytes(c.open_file, storeopen.encode(got), 0o600)
        with mock.patch.object(c, "_open") as opened:
            self.assertFalse(c.open_with_key("pixel", **request))
            opened.assert_not_called()
        self.assertTrue(c.locked())
        self.assertEqual(len(c.failures["?"]), 1)

    def test_join_and_promotion(self):
        c = self.c
        c.switch_to_accounts()
        old = storeopen.read(self.tmp)
        self.keys["phone"], public = store.keygen(c.store.pq())
        with c.lock:
            c._let_in("phone", public)
        joined = storeopen.read(self.tmp)
        self.assertNotEqual(joined["gen"], old["gen"])
        self.assertNotIn("phone", joined["for"])
        c.set_person("phone", "max")
        self.assertNotIn("phone", storeopen.read(self.tmp)["for"])
        c.role_note("max", "admins", True)
        c.lock_store()
        self.assertTrue(c.open_with_key("phone", **self.request_key(c, "phone")))

    def test_only_personal_devices_and_only_once(self):
        c = self.c
        for n, p in (("desk", "*"), ("read", "kai"), ("work", "max"), ("unknown", ""), ("left", "-")):
            with c.lock:
                c._let_in(n, store.keygen(c.store.pq())[1])
            if p:
                c.set_person(n, p)
        c.set_admin_here("desk", True)
        c.switch_to_accounts()
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), set(self.keys))
        c.lock_store()
        for name in ("desk", "work", "read", "unknown", "left", "control", "recovery"):
            self.assertIsNone(c.open_blob(name, name))
        request = self.request_key(c)
        with mock.patch.object(c, "barred", return_value=({"pixel"}, set())):
            self.assertFalse(c.open_with_key("pixel", **request))
        with mock.patch.object(c, "barred", return_value=(set(), {"mira"})):
            self.assertFalse(c.open_with_key("pixel", **request))
        self.assertFalse(c.open_with_key("pixel", "1" * 32, request["key"]))
        self.assertFalse(c.open_with_key("pixel", request["gen"], "1" * 64))
        self.assertFalse(c.open_with_key("pixel", request["gen"], None))
        self.assertFalse(c.open_with_key("pixel", **request))
        self.assertEqual(len(c.failures["?"]), 5)
        self.assertTrue(c.locked())
        self.assertTrue(c.open_with_key("pixel", address="elsewhere", **request))
        self.assertNotEqual(request["key"], storeopen.unwrap(c.open_blob("laptop", "elsewhere"), self.keys["laptop"], self.network)["key"])
        c.lock_store()
        self.assertFalse(c.open_with_key("laptop", address="elsewhere", **request))
        self.assertTrue(c.locked())

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_two_devices_at_once(self):
        from kiwiserver import web
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        _, port = tk.serve_app(self, web.make_app(c), log_level="error")
        api = controlsync.Api("http://127.0.0.1:%d" % port)
        path = "/api/store/open"
        self.assertEqual(may.route_rule("GET", path), "controllers")
        self.assertFalse(may.frozen("POST", path))
        self.assertEqual(api.call("GET", path)[0], 401)
        api.login("pixel", self.keys["pixel"], self.tmp)
        other = controlsync.Api("http://127.0.0.1:%d" % port)
        other.login("laptop", self.keys["laptop"], self.tmp)
        request = self.request_key(c)
        self.assertEqual(api.call("POST", path, dict(request, key="x"))[0], 403)
        self.assertTrue(c.locked())
        with mock.patch.object(c, "_open", wraps=c._open) as opened, concurrent.futures.ThreadPoolExecutor(2) as pool:
            calls = [pool.submit(device.call, "POST", path, request) for device in (api, other)]
            self.assertEqual([x.result(20) for x in calls], [(200, {"open": True})] * 2)
            self.assertEqual(opened.call_count, 1)
        self.assertEqual(api.call("POST", path, request)[0], 403)
        self.assertEqual(api.call("POST", path, dict(request, key="1" * 64))[0], 403)
        row = next(r for r in c.audit_tail(10) if r["what"] == "opened the secret store")
        self.assertIn((row["user"], row["person"]), (("pixel", "mira"), ("laptop", "anna")))
        c.lock_store()
        with mock.patch.object(api, "call", wraps=api.call) as call:
            self.assertTrue(api.open_store(self.keys["pixel"], self.network))
            self.assertEqual(set(call.call_args.args[2]), {"gen", "key"})
            self.assertNotIn(self.keys["pixel"], str(call.call_args_list))
        c.role_note("mira")
        c.lock_store()
        self.assertEqual(api.call("POST", path, request)[0], 403)
        self.assertTrue(c.locked())

    def test_roles_and_removal(self):
        c = self.c
        c.switch_to_accounts()
        for action in (lambda: c.role_note("mira", "admins", False), lambda: c.set_person("pixel", "max"), lambda: c.remove("pixel")):
            old, request = storeopen.read(self.tmp), self.request_key(c)
            secret = storeopen.unseal(old, request["gen"], request["key"], c._control_key())
            action()
            for key in (secret, self.keys["pixel"]):
                for path in (c.store.file, c.fleet_path + ".age"):
                    with self.assertRaises(store.WrongKey):
                        store.decrypt_file(key, path)
            self.assertNotIn("pixel", storeopen.read(self.tmp)["for"])
            self.assertNotIn("pixel", dict(c.store.ways()))
            files, _digest = spare.bundle(self.tmp, os.path.join(self.tmp, "work"))
            self.assertEqual(files[storeopen.FILE], util.read_bytes(c.open_file))
            if "pixel" not in dict(c.controllers()):
                break
            c.role_note("mira", "admins", True)
            c.set_person("pixel", "mira")
        self.assertNotIn("pixel", dict(c.controllers()))

    def test_sync_and_backup(self):
        c = self.c
        c.switch_to_accounts()
        self.assertEqual(controlsync._store(self.tmp).store_id(), self.network)
        self.f.defaults["backup"] = {"extra": ["control/open.json"]}
        self.assertNotIn(storeopen.FILE, dict((n, p) for p, n in backup.copy_files(self.f)))
        archive = backup.create_copy(self.f)
        self.assertNotIn(b"control/open.json", archive)
        rev, files = c.export()
        self.assertNotIn("control/salt", files)
        with self.assertRaises(util.KiwiError):
            c.replace(rev, dict(files, **{storeopen.FILE: b"{}"}), "pixel")
        self.assertEqual(c.export(), (rev, files))
        with tempfile.TemporaryDirectory(dir=self.tmp) as folder:
            local = store.Store(folder, ram=folder)
            controlsync._take(folder, "fleet.yaml", local, files, self.keys["pixel"])
            self.assertEqual(storeopen.mode(local), "accounts")
            self.assertEqual(storeopen.read(folder), storeopen.read(self.tmp))
            c.switch_to_password(NEW)
            controlsync._take(folder, "fleet.yaml", local, c.export()[1], self.keys["pixel"], force=True)
            self.assertEqual(storeopen.mode(local), "password")
            self.assertFalse(os.path.exists(os.path.join(folder, storeopen.FILE)))
            local.lock()

    def test_auto_open_renews_and_rotation_rearms(self):
        c = self.c
        with mock.patch.object(control.Control, "_disk_encrypted", return_value=True):
            c.switch_to_accounts()
            old = storeopen.read(self.tmp)
            c.lock_store()
            after = self.node(self.tmp)
            self.assertTrue(after.try_auto())
            self.assertNotEqual(storeopen.read(self.tmp)["gen"], old["gen"])
            before = after._key()
            after.remove("laptop")
            self.assertNotEqual(after._key(), before)
            self.assertEqual(util.read_text(after.disk_key_file).strip(), after._key())

    def test_tang_follows_the_control_key(self):
        c = self.c
        util.write_bytes(c.auto_file, b"old binding", 0o600)
        kept, real = {}, subprocess.run

        def ring(cmd, **kw):
            if cmd[-3:-1] == ["control", "ring"]:
                return subprocess.CompletedProcess(cmd, 0, '{"url":"here","adv":{},"ring":"A","server":"one"}')
            if cmd[:2] == ["clevis", "encrypt"]:
                blob = os.urandom(16)
                kept[blob] = kw["input"]
                return subprocess.CompletedProcess(cmd, 0, blob)
            if cmd[:2] == ["clevis", "decrypt"]:
                return subprocess.CompletedProcess(cmd, 0, kept[kw["input"]])
            return real(cmd, **kw)

        with mock.patch.object(subprocess, "run", ring):
            c.switch_to_accounts()
            c.remove("laptop")
            key = c._key()
            self.assertEqual(kept[util.read_bytes(c.auto_file)], key.encode())
            c.lock_store()
            after = self.node(self.tmp)
            self.assertTrue(after.try_auto())
            self.assertEqual(after._key(), key)

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_spare_takes_the_right_copy(self):
        from kiwiserver import spareweb
        for accounts in (False, True):
            c = self.c
            if accounts:
                c.switch_to_accounts()
            work = os.path.join(self.tmp, "work")
            digest = spare.stage(self.tmp, work, c._key(), devices=c._open_devices())
            self.assertEqual(spare.stage(self.tmp, work, c._key(), devices=c._open_devices()), digest)
            gen = storeopen.read(self.tmp)["gen"] if accounts else None
            c.lock_store()
            for how in ("recovery", "device", "password"):
                with self.subTest(accounts=accounts, how=how), tempfile.TemporaryDirectory(dir=self.tmp) as folder:
                    dest = os.path.join(folder, "spare", digest)
                    shutil.copytree(os.path.join(work, "out"), dest)
                    util.write_text(os.path.join(folder, "spare", "now"), digest)
                    self.assertEqual(spare.received(folder)["wrong"], "")
                    self.assertEqual(os.path.isfile(os.path.join(dest, "control/salt")), not accounts)
                    self.assertEqual(os.path.isfile(os.path.join(dest, storeopen.FILE)), accounts)
                    done = threading.Event()
                    t = takeover.Taker(os.path.join(folder, "fleet.yaml"), "spare", again=done.set)
                    t._cli = lambda *a: {"state": "silent"}
                    if how == "device":
                        _, port = tk.serve_app(self, spareweb.make_app(t.path, taker=t), log_level="error")
                        api = controlsync.Api("http://127.0.0.1:%d" % port)
                        self.assertEqual(api.call("GET", "/api/spare/take")[0], 403)
                        api.login("pixel", self.keys["pixel"], self.tmp, spare=True)
                        controlsync.take_over(api, key=self.keys["pixel"], network=self.network)
                    elif how == "password" and accounts:
                        with self.assertRaises(util.KiwiError):
                            t.start(OLD)
                        self.assertFalse(t.done)
                        continue
                    elif how == "recovery":
                        with self.assertRaises(util.KiwiError):
                            t.start(recovery=self.keys["pixel"])
                        t.start(recovery=self.recovery)
                    else:
                        t.start(OLD)
                    self.assertTrue(done.wait(10), t.error)
                    new = self.node(folder)
                    self.assertFalse(new.locked())
                    self.assertEqual(new.network_mode(), "accounts" if accounts else "password")
                    if accounts:
                        self.assertNotEqual(storeopen.read(folder)["gen"], gen)
                    else:
                        self.assertFalse(os.path.exists(new.open_file))
                    new.lock_store()
            if not accounts:
                self.assertTrue(c.login(OLD))

    def test_spare_rechecks_the_newest_roles(self):
        c = self.c
        c.switch_to_accounts()
        folder = os.path.join(self.tmp, "other")
        digest = spare.stage(self.tmp, folder, c._key())
        shutil.copytree(os.path.join(folder, "out"), os.path.join(folder, "spare", digest))
        util.write_text(os.path.join(folder, "spare", "now"), digest)
        t = takeover.Taker(os.path.join(folder, "fleet.yaml"), "spare", again=lambda: None)
        token = store._decrypt_blob(self.keys["pixel"], t.challenge("pixel")).decode()
        request = storeopen.unwrap(t.blob(token), self.keys["pixel"], self.network)
        c.lock_store()

        def hand(net, what, *more):
            if what != "hand":
                return {}
            out = more[1]
            os.makedirs(out)
            for name in ("secrets.age", "secrets.recipients", "fleet.yaml.age"):
                shutil.copy(os.path.join(self.tmp, name), out)
            shutil.copytree(c.dir, os.path.join(out, "control"))
            util.write_text(os.path.join(out, "control/roles.json"), '{"groups":{"mira":["operators"]}}', 0o600)
            return {"state": "handed"}

        t._cli = hand
        t.start(token=token, **request).join(10)
        self.assertFalse(t.done)
        self.assertIn("newest", t.error)
        self.assertFalse(os.path.exists(os.path.join(folder, store.FILE)))

    def test_one_commit_at_every_cut(self):
        c = self.c
        c.answers.ready(self.f)
        c.store.sync()
        c.lock_store()
        self.cuts("accounts")
        self.assertTrue(c.login(OLD))
        c.switch_to_accounts()
        c.lock_store()
        for change in ("password", "renew", "remove", "demote"):
            self.cuts(change)

    def cuts(self, change):
        target = 0
        while True:
            with self.subTest(change=change, target=target), tempfile.TemporaryDirectory(dir=self.tmp) as folder:
                for name in ("fleet.yaml.age", "secrets.age", "secrets.recipients", ".kiwi-state.json"):
                    shutil.copy(os.path.join(self.tmp, name), folder)
                shutil.copytree(self.c.dir, os.path.join(folder, "control"))
                c = self.node(folder)
                if change == "accounts":
                    self.assertTrue(c.login(OLD))
                else:
                    self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
                    old = storeopen.read(folder)
                    request = self.request_key(c, "laptop")
                    secret = storeopen.unseal(old, request["gen"], request["key"], c._control_key())
                swap = os.path.join(folder, store.SWAP)
                journal = os.path.join(swap, "list")
                seen = []
                real, remove = util.settle, os.remove

                def step(name):
                    seen.append(name)
                    if len(seen) == target:
                        raise Cut()

                def put(tmp, dest):
                    if dest == journal:
                        step("before")
                    real(tmp, dest)
                    if dest == journal or os.path.dirname(tmp) == swap and os.path.dirname(dest) != swap:
                        step(dest)

                def drop(path, *args, **kwargs):
                    remove(path, *args, **kwargs)
                    if path == journal:
                        step("after")
                    elif isinstance(path, str) and path in (c.open_file, c.salt_file):
                        step(path)

                with mock.patch.object(util, "settle", put), mock.patch.object(os, "remove", drop):
                    try:
                        {"accounts": c.switch_to_accounts, "password": lambda: c.switch_to_password(NEW),
                         "renew": c.renew_open, "remove": lambda: c.remove("laptop"),
                         "demote": lambda: c.role_note("anna")}[change]()
                    except Cut:
                        pass
                if not target:
                    self.assertEqual(seen.count("before"), 1)
                    self.assertEqual(seen[:2], ["before", journal])
                    if change in ("accounts", "password"):
                        self.assertEqual(seen[-2], c.salt_file)
                    self.assertEqual(seen[-1], "after")
                    count = len(seen)
                else:
                    self.assertEqual(len(seen), target)
                after = self.node(folder)
                if not after.locked():
                    after.lock_store()
                committed = target != 1
                password = change == "accounts" and not committed or change == "password" and committed
                self.assertEqual(after.network_mode(), "password" if password else "accounts")
                self.assertTrue(after.ready())
                self.assertEqual(after.damaged(), [])
                self.assertEqual(os.path.isfile(after.salt_file), password)
                self.assertEqual(os.path.isfile(after.open_file), not password)
                self.assertTrue(store.decrypt_file(self.recovery, after.store.file))
                if change != "accounts" and not password:
                    self.assertEqual(storeopen.read(folder)["gen"] != old["gen"], committed)
                if committed and change in ("remove", "demote"):
                    self.assertNotIn("laptop", dict(after.store.ways()))
                    self.assertFalse(after.open_with_key("laptop", **request))
                    with self.assertRaises(store.WrongKey):
                        store.decrypt_file(secret, after.store.file)
                    if not target:
                        current = util.read_bytes(after.open_file)
                        util.write_bytes(after.open_file, storeopen.encode(old), 0o600)
                        self.assertFalse(after.open_with_key("pixel", **self.request_key(after)))
                        self.assertTrue(after.locked())
                        util.write_bytes(after.open_file, current, 0o600)
                if password:
                    self.assertTrue(after.login(OLD if change == "accounts" else NEW))
                else:
                    self.assertTrue(after.open_with_key("pixel", **self.request_key(after)))
                self.assertTrue(after.answers.held())
                after.lock_store()
            if target == count:
                break
            target += 1


if __name__ == "__main__":
    unittest.main()
