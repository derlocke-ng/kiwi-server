"""Credential reset (backlog 378): the network password and the recovery key are both lost, and a controller is still there.
It asks with its own key, everybody is told and can stop it for 24 hours, a second admin controller ends the wait, and the
same controller sets both anew in one step (kiwiserver/credreset.py, waitperiod.py; docs/design/controllers.md)."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import cli, control as controlmod, controlsync, credreset, may, notify, store, ui, util, waitperiod  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

HOUR = 3600
NEW = "another long password"


class Cut(BaseException):
    """The power goes."""


class TestWaitPeriod(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = os.path.join(d.name, "wait.json")
        self.at, self.wall = [1000.0], [1.7e9]
        self.w = self.made()

    def made(self):
        return waitperiod.WaitPeriod(self.path, clock=lambda: self.at[0], now=lambda: self.wall[0])

    def pass_(self, hours, who=None):
        for _ in range(int(hours * 60)):
            self.at[0] += 60
            got = self.w.tick(who or {"a": "ka", "b": "kb"})
            if got:
                return got
        return None

    def test_24_hours_that_count_on_after_a_restart(self):
        self.w.ask("a", "ka")
        self.assertIsNone(self.pass_(20))
        self.at[0] = 5.0                                    # another process, another monotonic clock
        self.w = self.made()
        self.assertAlmostEqual(self.w.left(), 4 * HOUR, delta=61)
        self.assertEqual(self.pass_(5)[0], "ready")
        self.assertEqual(self.w.left(), 0)
        self.assertIsNone(self.pass_(1))                    # said once

    def test_a_moved_clock_and_a_node_that_is_off_end_no_wait(self):
        self.w.ask("a", "ka")
        self.wall[0] += 400 * 86400
        self.assertIsNone(self.w.tick({"a": "ka"}))
        self.assertEqual(self.w.left(), 24 * HOUR)
        self.w = self.made()                                # off for a year: nobody could stop it meanwhile
        self.assertEqual(self.w.left(), 24 * HOUR)

    def test_one_at_a_time_and_a_new_one_waits_anew(self):
        self.w.ask("a", "ka")
        with self.assertRaises(KiwiError):
            self.w.ask("b", "kb")
        self.pass_(20)
        self.assertEqual(self.w.stop("b")["name"], "a")
        self.assertIsNone(self.w.stop("b"))
        self.assertEqual((self.w.last["how"], self.w.last["by"]), ("stopped", "b"))
        self.w.ask("a", "ka")
        self.assertEqual(self.w.left(), 24 * HOUR)

    def test_who_may_confirm(self):
        """Not the one that asked, not under a second name, and not a controller that came a day ago: who has one stolen
        controller could let another one in with it."""
        self.w.tick({"a": "ka", "b": "kb"})
        self.pass_(7 * 24)
        self.w.tick({"a": "ka", "b": "kb", "new": "kn"})
        self.pass_(24, {"a": "ka", "b": "kb", "new": "kn"})
        self.w.ask("a", "ka")
        for name, key in (("a", "ka"), ("c", "ka"), ("new", "kn"), ("b", "another key"), ("nobody", "kx")):
            with self.assertRaises(KiwiError, msg=name):
                self.w.confirm(name, key)
        self.w.confirm("b", "kb")
        self.assertEqual(self.w.left(), 0)

    def test_it_ends_with_its_controller_and_after_a_week(self):
        self.w.ask("a", "ka")
        self.assertEqual(self.w.tick({"a": "another key"})[0], "gone")
        self.assertIsNone(self.w.request)
        self.w.ask("a", "ka")
        self.assertEqual(self.pass_(25)[0], "ready")
        self.assertEqual(self.pass_(8 * 24)[0], "over")
        self.assertIsNone(self.w.request)

    def test_nothing_is_asked_that_is_not_on_the_disk(self):
        with mock.patch.object(util, "write_text", side_effect=OSError("full")), self.assertRaises(KiwiError):
            self.w.ask("a", "ka")
        self.assertIsNone(self.w.request)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestCredentialReset(WebBase):
    def setUp(self):
        cheap = mock.patch.dict(store.SCRYPT, n=2 ** 10)        # (many logins here; what a password costs is not the question)
        cheap.start()
        self.addCleanup(cheap.stop)
        super().setUp()
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.f.path)), 0o600)
        os.remove(self.f.path)
        self.assertIsNotNone(self.c.login(self.PW))
        self.keys = {}
        for n in ("laptop", "phone", "tablet"):
            self.keys[n], public = store.keygen(self.c.store.pq())
            self.c.store.add(n, public)
        self.c._for_the_keys_now()
        self.at = [0.0]
        self.r = self.c.cred_reset()
        self.r.wait.clock = lambda: self.at[0]
        self.r.wait.load()
        self.told = []
        self.r._tell = self.told.append
        self.r.look()
        self.at[0] += 8 * 86400                 # (all three have been controllers for a week)
        self.r.look()
        self.recovery = store.keygen(self.c.store.pq())[0]

    def api(self, method, path, who=None, body=None):
        headers = {"Authorization": "Bearer " + self.c._controller_token(who)} if who else {"Cookie": self.cookie}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data=data, headers=headers, method=method)) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def do(self, what, who, **body):
        return self.api("POST", "/api/credential-reset" + ("/" + what if what != "ask" else ""), who, body)

    def finish(self, who="laptop", **more):
        return self.do("finish", who, **dict({"password": NEW, "recovery": store.public_of(self.recovery),
                                              "copy_key": store.copy_key_from(self.recovery)}, **more))

    def audit(self):
        return [json.loads(x)["what"] for x in util.read_text(os.path.join(self.c.dir, "audit.jsonl")).splitlines()]

    def nothing_changed(self, before):
        self.assertEqual(self.c.store.ways(), before)
        self.assertIsNotNone(self.c.login(self.PW))

    def all_new(self, c=None):
        """The new password and the new recovery key open everything, the old password nothing."""
        c = c or self.c
        ways = dict(c.store.ways())
        self.assertEqual(ways["recovery"], store.public_of(self.recovery))
        self.assertEqual(set(ways), {"control", "recovery", "desktop", "laptop", "phone", "tablet"})
        if not c.locked():
            self.assertFalse(c.store.sync())            # (the open tree is the store on the disk)
            self.assertFalse(c._pushed())
            c._close()
        self.assertIsNone(c.login(self.PW, "9.9.9.9"))
        self.assertIsNotNone(c.login(NEW))
        self.assertFalse(os.path.exists(os.path.join(c.fleet_dir, store.SWAP)))
        for f in (c.store.file, c._fleet_file("fleet.yaml") + ".age"):
            for key in (self.recovery, self.keys["phone"]):
                self.assertTrue(store.decrypt_file(key, f))
        self.assertEqual(util.read_text(os.path.join(c.store._tree(), store.COPY_KEY)).strip(), store.copy_key_from(self.recovery))

    def test_a_controller_asks_waits_and_sets_both(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        before = self.c.store.ways()
        status, got = self.do("ask", "laptop")
        self.assertEqual((status, got["state"], got["by"], got["mine"], got["can"]), (200, "waiting", "laptop", True, ["stop"]))
        self.assertEqual(len(self.told), 1)
        self.assertIn("asked for a credential reset", self.audit())
        self.assertIn("asked to replace", self.c.odd("phone")[0]["text"])              # each controller's own notification
        self.assertEqual(self.finish()[0], 409)                                         # not yet
        self.assertEqual(self.do("ask", "phone")[0], 409)                               # one at a time
        self.at[0] += 23 * HOUR
        self.assertEqual(self.finish()[0], 409)
        self.nothing_changed(before)
        self.at[0] += HOUR + 1
        self.assertEqual(self.api("GET", "/api/credential-reset", "laptop")[1]["can"], ["finish", "stop"])
        self.assertEqual(self.finish("phone", key=self.keys["phone"])[0], 409)          # nobody else
        self.nothing_changed(before)
        self.assertEqual(self.finish(password="short")[0], 409)
        self.nothing_changed(before)
        self.assertEqual(self.api("GET", "/api/status")[0], 200)
        status, got = self.finish()
        self.assertEqual((status, got["state"], got["last"]["how"]), (200, "none", "done"))
        self.assertEqual(self.api("GET", "/api/status")[0], 401)                        # the page's logins ended
        self.assertIn("a credential reset set a new network password and recovery key", self.audit())
        self.all_new()

    def test_a_second_controller_ends_the_wait(self):
        self.do("ask", "laptop")
        self.assertEqual(self.do("confirm", "laptop")[0], 409)
        status, got = self.do("confirm", "phone")
        self.assertEqual((status, got["state"], got["confirmed"]), (200, "ready", "phone"))
        self.assertEqual(self.finish("phone")[0], 409)
        self.assertEqual(self.finish()[0], 200)
        self.all_new()

    def test_a_controller_let_in_yesterday_confirms_nothing(self):
        secret, public = store.keygen(self.c.store.pq())
        self.c.store.add("second", public)
        self.r.look()
        self.at[0] += 86400
        self.do("ask", "laptop")
        self.assertNotIn("confirm", self.api("GET", "/api/credential-reset", "second")[1]["can"])
        self.assertEqual(self.do("confirm", "second")[0], 409)

    def test_anybody_told_stops_it_and_the_next_one_waits_anew(self):
        self.do("ask", "laptop")
        self.at[0] += 23 * HOUR
        self.assertEqual(self.do("stop", "phone")[0], 200)
        self.assertIn("phone stopped", self.told[-1])
        self.assertIn("stopped the credential reset", self.audit())
        self.assertEqual(self.do("stop", "phone")[0], 409)
        self.assertEqual(self.do("ask", "laptop")[1]["left"], 24 * HOUR)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)             # the page: one click on Overview
        with mock.patch.dict(os.environ, KIWI_UI="shared"):
            body = self.ask("/")[1]
            self.assertIn("Asked by laptop", self.ask("/controllers")[1])
        self.assertIn("Asked by laptop", body)
        self.assertIn('action="/credential-reset/stop"', body)
        tok = body.split('name="csrf" value="')[1][:64]
        self.assertEqual(self.ask("/credential-reset/stop", {"csrf": tok})[0], 303)
        self.assertFalse(self.r.waits())
        self.assertEqual(self.api("POST", "/api/credential-reset/stop")[0], 409)

    def test_a_controller_without_a_role_stops_it_and_asks_for_nothing(self):
        real = self.c.role_of
        with mock.patch.object(self.c, "role_of", lambda who, controller=False, watch=False: "" if who == "tablet" else real(who, controller, watch)):
            self.assertIn(self.do("ask", "tablet")[0], (403, 409))
            self.do("ask", "laptop")
            self.assertEqual(self.do("confirm", "tablet")[0], 403)
            self.assertEqual(self.do("stop", "tablet")[0], 200)

    def test_nobody_logged_in_does_nothing(self):
        self.do("ask", "laptop")
        for what in ("ask", "stop", "confirm", "finish"):
            self.assertEqual(self.api("POST", "/api/credential-reset/" + what, body={})[0], 401, what)
        self.assertEqual(self.api("GET", "/api/credential-reset")[0], 401)
        self.assertTrue(self.r.waits())
        self.assertIn("Credential reset under way", self.ask("/login")[1])
        self.assertNotIn("laptop", self.ask("/login")[1])

    def test_nobodys_say_is_taken_away_meanwhile(self):
        self.do("ask", "laptop")
        ways = self.c.store.ways()
        for method, path, body in (("DELETE", "/api/controllers/phone", None), ("POST", "/api/controllers/phone/person", {"person": "-"}),
                                   ("POST", "/api/controllers/roles", {"on": True}), ("POST", "/api/store/close", {}), ("POST", "/api/invite", {}),
                                   ("PUT", "/api/fleet", {"base": "", "files": {}}), ("POST", "/api/accounts", {})):
            status, got = self.api(method, path, "laptop", body)
            self.assertEqual((status, got.get("reset") or "stop it first" in got.get("error", "")), (423 if method != "DELETE" else 400, True), path)
        with mock.patch.object(self.c, "start", return_value="1") as start:         # a job: by what it changes
            self.assertEqual(self.api("POST", "/api/jobs", "laptop", {"action": "rotate-seed"})[0], 423)
            start.assert_not_called()
            self.assertEqual(self.api("POST", "/api/jobs", "laptop", {"action": "status"})[0], 200)
        self.assertEqual(self.c.store.ways(), ways)
        self.assertFalse(self.c.locked())
        self.assertEqual(self.api("GET", "/api/controllers", "phone")[0], 200)
        # the one that asked can be removed: that ends it, however fast it would ask again
        self.assertEqual(self.api("DELETE", "/api/controllers/laptop", "phone")[0], 200)
        self.assertFalse(self.r.waits())
        self.assertNotIn("laptop", dict(self.c.store.ways()))

    def test_what_may_go_on_meanwhile(self):
        """Each exception is a route, and none of them is a job or a setting."""
        for method, path, what in may.UNFROZEN:
            self.assertFalse(may.frozen(method, path, {"what": what}), path)
            self.assertIn((method, path), may.ROUTES)
        self.assertTrue(may.frozen("POST", "/controllers/{what}", {"what": "invite"}))
        self.assertTrue(may.frozen("POST", "/api/store/rekey"))
        self.assertFalse(may.frozen("GET", "/controllers"))

    def test_the_password_or_the_recovery_key_ends_it(self):
        self.do("ask", "laptop")
        self.c.change_password(self.PW, NEW)
        self.assertFalse(self.r.waits())
        self.do("ask", "laptop")
        self.c.recovery_take(NEW, store.public_of(self.recovery), store.copy_key_from(self.recovery))
        self.assertFalse(self.r.waits())
        self.do("ask", "laptop")
        self.assertIsNotNone(self.c.reset_password(self.recovery, self.PW))
        self.assertEqual(self.r.wait.last["how"], "not needed")

    def test_the_store_closed_meanwhile(self):
        self.do("ask", "laptop")
        self.c._close()
        self.at[0] += 25 * HOUR
        status, got = self.api("GET", "/api/credential-reset", "laptop")
        self.assertEqual((status, got["state"], got["closed"]), (200, "ready", True))
        status, got = self.finish()
        self.assertEqual((status, got["closed"]), (409, True))
        self.assertEqual(self.finish(key=self.keys["phone"])[0], 409)
        self.assertTrue(self.c.locked())
        self.assertEqual(self.finish(key=self.keys["laptop"], password="short")[0], 409)
        self.assertTrue(self.c.locked())
        self.assertEqual(self.finish(key=self.keys["laptop"])[0], 200)
        self.all_new()

    def test_a_power_cut_at_every_step_changes_all_or_nothing(self):
        """The new password, the new recovery key, the store's keys and the end of the request go together: cut at each write
        and each rename of the change, the next start has all of it or none."""
        self.c.answers._hold(self.c.answers._put({"keys": {"x": "pem"}, "now": "seed half"}, self.c.answers._to()))
        kept = self.files()
        real, tidy, seen, n = util.settle, shutil.rmtree, [], 0
        while True:
            self.put(kept)
            c = self.started()
            self.assertIsNotNone(c.login(self.PW, "1.1.1.%d" % (n % 250)))
            r = c.cred_reset()
            r._tell = lambda text: None
            r.wait.request = {"name": "laptop", "key": store.public_of(self.keys["laptop"]), "ran": r.wait.ran, "at": 1, "confirmed": "phone"}
            r.wait._save()
            count = [0]

            def cut(tmp, path):
                if path.startswith(c.fleet_dir):
                    count[0] += 1
                    if count[0] == n + 1:
                        raise Cut()
                return real(tmp, path)

            def rmtree(path, *a, **kw):             # (nothing is tidied up after the power went)
                return None if count[0] > n else tidy(path, *a, **kw)
            try:
                with mock.patch.object(util, "settle", cut), mock.patch.object(shutil, "rmtree", rmtree):
                    r.finish("laptop", NEW, store.public_of(self.recovery), store.copy_key_from(self.recovery))
            except Cut:
                pass
            else:
                break
            after = self.started()
            new = dict(after.store.ways())["recovery"] == store.public_of(self.recovery)
            seen.append(new)
            self.assertEqual(after.cred_reset().waits(), not new, n)
            self.assertIsNotNone(after.login(NEW if new else self.PW, "2.2.2.%d" % (n % 250)), n)
            self.assertIsNone(after.login(self.PW if new else NEW, "3.3.3.%d" % (n % 250)), n)
            self.assertEqual(set(after.answers.held()), {"x"}, n)                       # (what signs for the desktops)
            n += 1
        self.assertIn(True, seen)
        self.assertIn(False, seen)
        self.assertEqual(seen, sorted(seen))            # nothing, then all

    def started(self):
        """Another process on what lies on the disk, after the machine's memory is gone."""
        self.c.store.finish_swap()
        c = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))
        if not c.locked():
            with mock.patch.object(store.Store, "sync", lambda s: False):
                c.store.lock()
        return c

    def files(self):
        if not self.c.locked():
            self.c._close()
        out = {}
        for d, _dirs, names in os.walk(self.c.fleet_dir):
            for n in names:
                p = os.path.join(d, n)
                if not os.path.islink(p):
                    out[p] = (util.read_bytes(p), os.stat(p).st_mode & 0o777)
        return out

    def put(self, kept):
        for p, (data, mode) in kept.items():
            util.write_bytes(p, data, mode)

    def cli(self, who, what="", stdin=""):
        """`kiwi-server control credential-reset` on a controller, its answers from this page."""
        from types import SimpleNamespace
        api = SimpleNamespace(call=lambda method, path, body=None: self.api(method, path, who, body))
        out = io.StringIO()
        with mock.patch.object(controlsync, "api_for", lambda *a, **kw: (api, self.keys[who])), mock.patch.object(controlsync, "pull_api"), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out):
            cli.control_credential_reset(SimpleNamespace(link=what, porcelain=False, fleet=self.f.path), self.c.fleet_dir, None)
        return out.getvalue()

    def test_the_command_line(self):
        self.assertIn("no credential reset is under way", self.cli("laptop"))
        self.assertIn("1 d left", self.cli("laptop", "ask"))
        with self.assertRaisesRegex(KiwiError, "laptop asked for it"):
            self.cli("phone", "finish")
        self.assertIn("stopped", self.cli("phone", "stop"))
        self.cli("laptop", "ask")
        self.assertIn("laptop can finish", self.cli("phone", "confirm"))
        self.c._close()                                                 # (its own key goes along only then)
        self.cli("laptop", "finish", "%s\n%s\n" % (self.recovery, NEW))
        self.all_new()

    def test_a_lost_answer(self):
        """The control node took them and its answer did not come: it is asked how the reset ended."""
        self.do("ask", "laptop")
        self.do("confirm", "phone")
        asked = self.r.wait.request["at"]

        class Api:
            def call(api, method, path, body=None):
                got = self.api(method, path, "laptop", body)
                if path.endswith("/finish"):
                    raise util.NamedError("control-node-silent", "timed out")
                return got
        with mock.patch.object(controlsync, "pull_api") as pull:
            controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", Api(), self.keys["laptop"], NEW, self.recovery, asked)
            pull.assert_called_once()
            with self.assertRaisesRegex(KiwiError, "nothing changed"):       # (an earlier one that was done does not count)
                controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", Api(), self.keys["laptop"], NEW, self.recovery, asked - 5)
        self.all_new()

    def test_told_on_the_channels_with_the_store_closed(self):
        """Who closes the store and asks then is told of all the same: asking takes its key, for the notification settings."""
        del self.r._tell
        sent = threading.Event()
        said = []

        def send(cfg, title, text, level="bad", network=""):
            said.append((cfg, text, level))
            sent.set()
            return [("ntfy", True, "")]
        util.write_text(os.path.join(self.c.store._tree(), "pins.json"), json.dumps({"notify/ntfy/token": "tk"}))
        self.c.store.sync()
        util.write_text(self.f.path, util.read_text(self.f.path).replace("defaults:", "defaults:\n  notify: { ntfy: { url: https://ntfy.example/x } }", 1))
        self.c.save_fleet()
        self.c._close()
        status, got = self.do("ask", "laptop")
        self.assertEqual((status, got.get("closed")), (409, True))
        self.assertFalse(self.r.waits())
        self.assertEqual(self.do("ask", "laptop", key=self.keys["phone"])[0], 409)
        with mock.patch.object(notify, "send", send), mock.patch.object(self.c, "_open", side_effect=AssertionError("opened")):
            self.assertEqual(self.do("ask", "laptop", key=self.keys["laptop"])[0], 200)
            self.assertTrue(sent.wait(20))
        self.assertTrue(self.c.locked())
        self.assertEqual(said[0][0]["ntfy"], {"url": "https://ntfy.example/x", "token": "tk"})
        self.assertIn("laptop asked", said[0][1])
        self.assertEqual(said[0][2], "emergency")
        self.assertNotIn(self.keys["laptop"], util.read_text(self.r.wait.path))

    def test_words(self):
        r = {"state": "waiting", "by": "laptop", "person": "anna", "left": 3 * HOUR, "can": ["confirm", "stop"]}
        part = ui.reset_part(r)
        self.assertEqual([b["do"] for b in part["rows"][0]["buttons"]], ["reset-confirm", "reset-stop"])
        self.assertIsNone(part["rows"][0]["buttons"][1]["ask"])                         # one click
        self.assertIn("3 h left", part["rows"][0]["sub"].replace(" hours", " h"))
        self.assertLessEqual(len(ui.RESET_INFO), 140)
        self.assertIn(credreset.FROZEN[:20], "a credential reset is under way")


if __name__ == "__main__":
    unittest.main()
