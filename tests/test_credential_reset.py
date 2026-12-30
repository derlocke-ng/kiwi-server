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
from kiwiserver import config, cli, control as controlmod, controlsync, credreset, may, notify, store, ui, util, waitperiod  # noqa: E402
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
            got = self.tick(who or {"a": "ka", "b": "kb"})
            if got and got[0] != "remind":
                return got
        return None

    def tick(self, who, may=None):
        return self.w.tick(who, list(who) if may is None else may)

    def which(self):
        return (self.w.request["name"], self.w.request["at"])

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
        self.tick({"a": "ka", "b": "kb"})
        self.pass_(7 * 24)
        self.tick({"a": "ka", "b": "kb", "new": "kn"})
        self.pass_(24, {"a": "ka", "b": "kb", "new": "kn"})
        self.w.ask("a", "ka")
        for name, key in (("a", "ka"), ("c", "ka"), ("new", "kn"), ("b", "another key"), ("nobody", "kx")):
            with self.assertRaises(KiwiError, msg=name):
                self.w.confirm(name, key, self.which())
        self.w.confirm("b", "kb", self.which())
        self.assertEqual(self.w.left(), 0)

    def test_the_7_days_count_from_when_it_may(self):
        """A controller for months, and an admin's since yesterday: no."""
        who = {"a": "ka", "b": "kb"}
        self.tick(who, ["a"])
        self.at[0] += 100 * 24 * HOUR
        self.tick(who)
        self.at[0] += 24 * HOUR
        self.tick(who)
        self.w.ask("a", "ka")
        with self.assertRaisesRegex(KiwiError, "7 days"):
            self.w.confirm("b", "kb", self.which())
        self.w.stop("a")
        self.at[0] += 6 * 24 * HOUR
        self.w.tick(who)                                    # (not known now who may: what was noted stays)
        self.w.ask("a", "ka")
        self.w.confirm("b", "kb", self.which())

    def test_an_answer_is_for_the_request_that_was_shown(self):
        """Stopped and asked anew in the same second, by another one or by the same: neither is the one that was shown."""
        self.tick({"a": "ka", "b": "kb"})
        self.pass_(8 * 24)
        self.w.ask("a", "ka")
        shown = self.which()
        for name in ("c", "a", "a"):
            self.w.stop("c")
            self.w.ask(name, "k" + name)
            for answer in (lambda: self.w.confirm("b", "kb", shown), lambda: self.w.stop("b", which=shown)):
                with self.assertRaises(util.NamedError) as e:
                    answer()
                self.assertEqual(util.error_name(e.exception), "wait-other")
        self.assertEqual(self.w.left(), 24 * HOUR)

    def test_said_again_before_it_is_over(self):
        self.w.ask("a", "ka")
        said = []
        for _ in range(25):
            self.at[0] += HOUR
            got = self.tick({"a": "ka"})
            said.append(got[0] if got else "")
            self.w = self.made() if _ == 6 else self.w      # (another process says it no second time)
        self.assertEqual([(i + 1, x) for i, x in enumerate(said) if x], [(6, "remind"), (21, "remind"), (24, "ready")])

    def test_a_full_disk(self):
        """What only looks gets its answer, and the time goes on; what is new is refused."""
        self.tick({"a": "ka", "b": "kb"})
        self.at[0] += 8 * 24 * HOUR
        self.tick({"a": "ka", "b": "kb"})
        self.w.ask("a", "ka")
        with mock.patch.object(util, "write_text", side_effect=OSError("full")), mock.patch.object(util, "warn") as warn:
            with self.assertRaisesRegex(KiwiError, "nothing was confirmed"):
                self.w.confirm("b", "kb", self.which())
            self.assertGreater(self.w.left(), 0)
            self.assertEqual(self.pass_(25)[0], "ready")
            self.assertEqual(self.w.left(), 0)
            warn.assert_called_once()
        self.pass_(1)
        self.assertEqual(self.made().left(), 0)             # (written down as soon as the disk takes it)

    def test_it_ends_with_its_controller_and_after_a_week(self):
        self.w.ask("a", "ka")
        self.assertEqual(self.tick({"a": "another key"})[0], "gone")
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
        headers = {"Authorization": "Bearer " + self.c._controller_token(who)} if who else {"Cookie": self.cookie, "Origin": self.url}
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
        if what in ("stop", "confirm") and "by" not in body:            # (the request as it is shown now)
            r = self.r.wait.request or {"name": "", "at": 0}
            body.update(by=r["name"], at=r["at"])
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
        # An account login in flight when the two keys change ends too, even if its answer reaches the page later.
        started, go, cookies = threading.Event(), threading.Event(), []
        issue = self.c._token
        def delayed(*args):
            token = issue(*args)
            started.set()
            go.wait(15)
            return token
        with mock.patch.object(self.c, "_token", delayed):
            t = threading.Thread(target=lambda: cookies.append(self.c.login_person("anna", groups=["admins"])))
            t.start()
            try:
                self.assertTrue(started.wait(5))
                status, got = self.finish()
            finally:
                go.set()
                t.join(5)
        self.assertEqual((status, got["state"], got["last"]["how"]), (200, "none", "done"))
        self.assertTrue(cookies[0])
        self.assertIsNone(self.c.refresh(cookies[0]))
        self.assertEqual(self.c.session(self.c.login_person("anna", groups=["admins"])), "account:anna")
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

    def test_nobody_is_offered_it_where_admins_have_accounts(self):
        self.assertEqual((self.api("GET", "/api/credential-reset", "laptop")[1]["can"]), ["ask"])
        with mock.patch.object(self.c, "network_mode", return_value="accounts"):
            status, got = self.api("GET", "/api/credential-reset", "laptop")
            self.assertEqual((status, got["state"], got["can"], got["why"]), (200, "none", [], "no-password"))
            self.assertEqual(self.do("ask", "laptop")[0], 409)
        with mock.patch.object(self.c, "network_mode", side_effect=KiwiError("damaged")):       # (a look fails for nothing)
            self.assertEqual(self.api("GET", "/api/credential-reset", "laptop")[1]["can"], ["ask"])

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
        at = self.r.wait.request["at"]
        self.assertIn('name="at" value="%d"' % at, body)
        for by, when in (("laptop", at - 1), ("phone", at), ("", "")):                  # (another request than the page shows)
            self.assertEqual(self.ask("/credential-reset/stop", {"csrf": tok, "by": by, "at": when})[0], 303)
            self.assertTrue(self.r.waits())
        self.assertEqual(self.ask("/credential-reset/stop", {"csrf": tok, "by": "laptop", "at": at})[0], 303)
        self.assertFalse(self.r.waits())
        self.assertEqual(self.api("POST", "/api/credential-reset/stop", body={"by": "laptop", "at": at})[0], 409)

    def test_a_controller_without_a_role_stops_it_and_asks_for_nothing(self):
        real = self.c.role_of
        with mock.patch.object(self.c, "role_of", lambda who, *a, **kw: "" if who == "tablet" else real(who, *a, **kw)):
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
        with mock.patch.object(self.c, "_pushed", return_value=True):
            self.assertEqual(self.finish(key=self.keys["laptop"])[0], 409)
        self.assertTrue(self.c.locked())
        self.assertEqual(self.finish(key=self.keys["laptop"])[0], 200)
        self.all_new()

    def test_a_power_cut_at_every_step_changes_all_or_nothing(self):
        """The new password, the new recovery key, the store's keys and the end of the request go together: cut at each write
        and each rename of the change, the next start has all of it or none."""
        self.c.answers.ready(config.Fleet.load(self.c.fleet_path))      # (a real pair: the next process may look after it at once)
        self.c.store.sync()
        signs = set(self.c.answers.held())
        self.assertEqual(len(signs), 1)
        kept = self.files()
        real, tidy, seen, n = util.settle, shutil.rmtree, [], 0
        while True:
            self.put(kept)
            c = self.started()
            self.assertIsNotNone(c.login(self.PW, "1.1.1.%d" % (n % 250)))
            r = c.cred_reset()
            r._tell = lambda text: None
            r.wait.request = {"name": "laptop", "said": 1, "key": store.public_of(self.keys["laptop"]), "ran": r.wait.ran, "at": 1, "confirmed": "phone"}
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
            self.assertEqual(set(after.answers.held()), signs, n)                       # (what signs for the desktops)
            n += 1
        self.assertIn(True, seen)
        self.assertIn(False, seen)
        self.assertEqual(seen, sorted(seen))            # nothing, then all

    def test_the_page_comes_up_while_a_change_of_the_keys_cannot_be_finished(self):
        for why in (util.LockBusy("busy"), KiwiError("the disk")):
            with mock.patch.object(store.Store, "finish_swap", side_effect=why):
                controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))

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

    def cli(self, who, what="", stdin="", more=(), porcelain=False):
        """`kiwi-server control credential-reset` on a controller, its answers from this page."""
        from types import SimpleNamespace
        api = SimpleNamespace(call=lambda method, path, body=None: self.api(method, path, who, body))
        out = io.StringIO()
        with mock.patch.object(controlsync, "api_for", lambda *a, **kw: (api, self.keys[who])), mock.patch.object(controlsync, "pull_api"), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out):
            cli.control_credential_reset(SimpleNamespace(link=what, porcelain=porcelain, fleet=self.f.path, more=list(more)), self.c.fleet_dir, None)
        return out.getvalue()

    def test_the_command_line(self):
        self.assertIn("no credential reset is under way", self.cli("laptop"))
        self.assertIn("1 d left", self.cli("laptop", "ask"))
        with self.assertRaisesRegex(KiwiError, "laptop asked for it"):
            self.cli("phone", "finish")
        self.assertIn("stopped", self.cli("phone", "stop"))
        self.cli("laptop", "ask")
        with self.assertRaisesRegex(KiwiError, "laptop asked for .*: confirm it with laptop@"):
            self.cli("phone", "confirm")                                # (nobody there to be asked)
        self.assertIn("laptop can finish", self.cli("phone", "confirm", more=["laptop@%d" % self.r.wait.request["at"]]))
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
            for lost in ((502, {}), (500, {}), (403, {}), (404, {})):       # (the proxy's word, or a crash: no word on what was done)
                with mock.patch.object(Api, "call", lambda api, m, path, body=None: lost if path.endswith("/finish") else self.api(m, path, "laptop")):
                    controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", Api(), self.keys["laptop"], NEW, self.recovery, asked)
            with mock.patch.object(Api, "call", lambda api, m, path, body=None: (502, {})), self.assertRaisesRegex(KiwiError, "^keep the new") as e:
                controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", Api(), self.keys["laptop"], NEW, self.recovery, asked)
            self.assertEqual(util.error_name(e.exception), "recovery-not-sent")
            with self.assertRaisesRegex(KiwiError, "nothing changed"):       # (an earlier one that was done does not count)
                controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", Api(), self.keys["laptop"], NEW, self.recovery, asked - 5)
        self.all_new()

    def test_a_lost_answer_while_the_step_still_waits(self):
        """It waits at the control node for a job to end, and is done after the first look: nobody may be told that nothing changed."""
        self.do("ask", "laptop")
        self.do("confirm", "phone")
        asked, looks = self.r.wait.request["at"], []

        def finish(late):
            looks.clear()

            def call(api, method, path, body=None):
                if path.endswith("/finish"):
                    self.sent = body
                    return 502, {}
                looks.append(path)
                if len(looks) == late:
                    self.assertEqual(self.api("POST", "/api/credential-reset/finish", "laptop", self.sent)[0], 200)
                return self.api(method, path, "laptop")
            with mock.patch.object(controlsync, "pull_api"), mock.patch.object(controlsync.time, "sleep"):
                controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", type("Api", (), {"call": call})(), self.keys["laptop"], NEW, self.recovery, asked)
        with self.assertRaisesRegex(KiwiError, "^keep the new recovery key and password: both may be new already") as e:
            finish(0)
        self.assertEqual(util.error_name(e.exception), "recovery-not-sent")
        finish(3)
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

    def persons(self, groups, persons):
        """The network's accounts ({name: groups}) and whose each controller is: roles count from now on."""
        c = self.c
        c._roles_put(groups)
        with c.lock:
            sums = c._key_sums()

            def put(got):
                got["roles"] = True
                for n, p in persons.items():
                    got["controllers"][n] = {"person": p, "keys": [sums[n]]}
            c._whose_put(put)

    def watch(self, who):
        """GET /api/watch as a phone asks it, with its watch token."""
        with urllib.request.urlopen(urllib.request.Request(self.url + "/api/watch", headers={"Authorization": "Bearer " + self.tokens[who]})) as r:
            return json.loads(r.read())

    def test_a_confirm_is_for_the_request_that_was_shown(self):
        """The laptop asked and the tablet is told to confirm it. A stolen phone stops that one and asks itself: no."""
        self.do("ask", "laptop")
        shown = self.api("GET", "/api/credential-reset", "tablet")[1]
        self.do("stop", "phone")
        self.assertEqual(self.do("ask", "phone")[0], 200)
        for what in ("confirm", "stop"):
            self.assertEqual(self.do(what, "tablet", by=shown["by"], at=shown["at"])[0], 409)
            self.assertEqual(self.api("POST", "/api/credential-reset/" + what, "tablet", {})[0], 409)
            with self.assertRaisesRegex(KiwiError, "phone asked meanwhile"):
                self.cli("tablet", what, more=["%s@%d" % (shown["by"], shown["at"])])
        self.assertEqual(self.api("GET", "/api/credential-reset", "phone")[1]["state"], "waiting")
        self.assertEqual(self.finish("phone")[0], 409)

    def test_an_admins_role_does_not_run_out(self):
        """With the store closed nobody reads the accounts' roles, and with the accounts silent nobody can: the two that help after
        7 days are the two that are lost."""
        c, now = self.c, self.c.clock()
        self.persons({"anna": ["admins"], "bob": ["admins"], "eve": ["viewers"]}, {"laptop": "anna", "phone": "bob", "tablet": "eve"})
        c.clock = lambda: now + 6.5 * 86400
        c._close()
        self.assertEqual(self.do("ask", "laptop", key=self.keys["laptop"])[0], 200)
        c.clock = lambda: now + 7.6 * 86400
        self.at[0] += 25 * HOUR
        self.assertEqual(self.api("GET", "/api/credential-reset", "laptop")[1]["can"], ["finish", "stop"])
        self.assertEqual(self.do("stop", "phone")[0], 200)
        self.assertEqual(self.do("ask", "laptop", key=self.keys["laptop"])[0], 200)
        self.assertEqual(self.do("stop", "phone")[0], 200)
        self.assertIsNotNone(c.login(self.PW))              # the store is open, and the accounts do not answer
        self.assertEqual(c.role_of("laptop", controller=True), "")
        self.assertEqual(self.do("ask", "tablet")[0], 403)
        self.assertEqual(self.do("ask", "laptop")[0], 200)
        self.assertEqual(c.role_of("laptop", controller=True), "admin")         # (while it is under way, for everything)
        self.at[0] += 25 * HOUR
        self.assertEqual(self.finish()[0], 200)
        self.all_new()

    def test_kiwi_server_asks_for_it_by_itself(self):
        """Not as a by-product of the look at the machines, which is old while the control node's store is closed."""
        self.do("ask", "laptop")
        self.c._close()
        got = json.loads(self.cli("phone", porcelain=True))
        self.assertEqual((got["state"], got["by"], got["can"]), ("waiting", "laptop", ["confirm", "stop"]))
        with open(os.path.join(os.path.dirname(cli.__file__), "..", "..", "gui", "kiwi-server-gui"), encoding="utf-8") as fh:
            app = fh.read()
        self.assertIn('ask(["control", "credential-reset", path, "--porcelain"]', app)
        self.assertNotIn('live.get("reset")', app)

    def test_a_full_disk_takes_no_page_away(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        real = util.write_text

        def full(path, *a, **kw):
            if path.endswith(credreset.FILE):
                raise OSError(28, "No space left on device")
            return real(path, *a, **kw)
        self.at[0] += HOUR + 1
        with mock.patch.object(util, "write_text", full):
            for look in ("", "shared"):
                with mock.patch.dict(os.environ, KIWI_UI=look):
                    for path in ("/", "/controllers", "/api/status", "/api/credential-reset"):
                        self.assertEqual(self.ask(path)[0], 200, path)
            self.assertEqual(self.do("ask", "laptop")[0], 409)
            self.assertEqual(self.api("DELETE", "/api/controllers/tablet", "phone")[0], 200)
        self.assertNotIn("tablet", dict(self.c.store.ways()))
        self.do("ask", "laptop")
        with mock.patch.object(util, "write_text", full), mock.patch.object(self.c, "audit", side_effect=OSError(28, "No space left on device")):
            self.at[0] += 25 * HOUR
            self.assertEqual(self.ask("/api/status")[0], 200)
            self.assertIn("can replace", self.told[-1])                                 # (said, though nothing could be written)
            self.assertEqual(self.do("stop", "phone")[0], 200)
            self.assertIn("phone stopped", self.told[-1])

    def test_a_viewers_controller_made_an_admins_confirms_nothing(self):
        """A stolen admin laptop says that a phone, a controller for months, is an admin's now."""
        self.persons({"anna": ["admins"], "eve": ["viewers"]}, {"laptop": "anna", "phone": "anna", "tablet": "eve"})
        self.r.look()
        self.at[0] += 30 * 86400
        self.r.look()
        self.c.set_person("tablet", "anna", "laptop", True)
        self.assertEqual(self.c.role_of("tablet", controller=True), "admin")
        self.do("ask", "laptop")
        self.assertEqual(self.do("confirm", "tablet")[0], 409)
        self.assertEqual(self.do("confirm", "phone")[0], 200)

    def failing(self, times):
        """The disk fails `times` times while the last step's files are put in place."""
        real, n = util.settle, [0, times]

        def settle(tmp, path):
            if os.sep + store.SWAP + os.sep in tmp and os.path.basename(tmp).isdigit():
                n[0] += 1
                if n[0] > 2 and n[1] > 0:
                    n[1] -= 1
                    raise OSError(5, "Input/output error")
            return real(tmp, path)
        return mock.patch.object(util, "settle", settle)

    def test_the_disk_fails_once_in_the_last_step(self):
        self.do("ask", "laptop")
        self.do("confirm", "phone")
        with self.failing(1):
            self.assertEqual(self.finish()[0], 200)
        self.assertFalse(self.r.waits())
        self.all_new()

    def test_the_disk_fails_in_the_last_step(self):
        """Both count from then on: nobody is told that nothing was replaced, no other two go on top, and it is finished later."""
        old = [self.c.login(self.PW), self.c.login_person("anna", groups=["admins"])]
        self.assertEqual([self.c.session(t) for t in old], ["admin", "account:anna"])
        self.do("ask", "laptop")
        self.do("confirm", "phone")
        asked = self.r.wait.request["at"]

        class Api:
            def call(api, method, path, body=None):
                got = self.api(method, path, "laptop", body)
                return lost if lost and path.endswith("/finish") else got
        with self.failing(10 ** 6):
            for lost in (None, (502, {})):          # (its own word, and a proxy's: then the state says it)
                with self.assertRaisesRegex(KiwiError, "keep the new recovery key and password: they count from now on") as e:
                    controlsync.reset_finish(self.c.fleet_dir, "fleet.yaml", Api(), self.keys["laptop"], NEW, self.recovery, asked)
                self.assertEqual(util.error_name(e.exception), "recovery-not-sent")
            self.assertTrue(self.api("GET", "/api/credential-reset", "laptop")[1]["begun"])
            self.assertEqual(self.do("stop", "phone")[0], 409)
        self.r = credreset.CredentialReset(self.c)
        self.r.wait.load()
        self.r.look()                               # (the disk takes it again)
        self.assertEqual((self.r.waits(), self.r.wait.last["how"]), (False, "done"))
        self.assertIsNotNone(self.c.login(NEW))     # a closed store alone would have refused them too
        for token in old:
            self.assertIsNone(self.c.session(token))
            self.assertIsNone(self.c.refresh(token))
        self.all_new()

    def test_a_look_while_it_is_finished(self):
        """Somebody asks how it stands in the middle of the last step: it waits for the end and leaves the open store alone."""
        self.do("ask", "laptop")
        self.do("confirm", "phone")
        real, looks = util.settle, []

        def settle(tmp, path):
            if os.sep + store.SWAP + os.sep in tmp and not looks:
                looks.append(threading.Thread(target=self.r.look))
                looks[0].start()
                looks[0].join(0.5)
            return real(tmp, path)
        with mock.patch.object(util, "settle", settle):
            self.assertEqual(self.finish()[0], 200)
        looks[0].join(20)
        self.assertFalse(self.c.locked())
        self.assertTrue(self.c._identity)
        self.all_new()

    def test_told_again_and_a_channel_that_failed(self):
        del self.r._tell
        sent, ok = [], {"ntfy": False, "mail": True}

        def send(cfg, title, text, level="bad", network="", only=None):
            got = [(w, ok[w], "no Internet") for w in ("ntfy", "mail") if not only or w in only]
            sent.append(([w for w, _o, _y in got], text))
            return got

        def looked(seconds, count):
            self.at[0] += seconds
            self.r.look()
            for t in [t for t in threading.enumerate() if t is not threading.current_thread() and "work" in t.name]:
                t.join(20)
            self.assertEqual(len(sent), count, sent)
        with mock.patch.object(notify, "send", send), mock.patch.object(self.r, "_channels", lambda key="": ({}, "example.org")):
            self.do("ask", "laptop")
            looked(1, 1)
            self.assertIn("in 24 hours, or once a second controller confirms", sent[0][1])
            looked(credreset.CredentialReset.RETRY - 60, 1)
            looked(61, 2)
            self.assertEqual(sent[1][0], ["ntfy"])                          # only the one that failed
            self.assertEqual(sum("could not tell by ntfy" in x for x in self.audit()), 1)
            ok["ntfy"] = True
            looked(601, 3)
            looked(601, 3)
            looked(6 * HOUR, 4)
            self.assertEqual(sent[3][0], ["ntfy", "mail"])
            looked(15 * HOUR, 5)
            self.assertIn("It can in 3 hours", sent[4][1])
            looked(3 * HOUR, 6)
            self.assertIn("can replace the network password and the recovery key now", sent[5][1])
            self.do("stop", "phone")
            looked(1, 7)

    def test_a_phone_is_told_as_long_as_it_waits(self):
        """By the request itself, not by a line of the audit log that others can push out of it; whatever its role, and with the
        store closed. A new key when it is told once more."""
        c = self.c
        self.persons({"anna": ["admins"], "eve": []}, {"laptop": "anna", "phone": "anna", "tablet": "eve"})
        self.tokens = {n: c.watch_token(n) for n in ("laptop", "phone", "tablet")}
        self.do("ask", "laptop")
        with mock.patch.object(c, "audit_tail", return_value=[]):           # (a flood of wrong invite codes: none of its lines left)
            first = self.watch("phone")["odd"]
            self.assertIn("asked to replace", first[0]["text"])
            self.assertEqual(self.watch("tablet")["odd"], first)
            self.assertEqual(self.watch("laptop")["odd"], [])
            self.at[0] += 7 * HOUR
            self.r.look()
            self.assertNotEqual(self.watch("phone")["odd"][0]["key"], first[0]["key"])
            c._close()
            self.assertIn("asked to replace", self.watch("phone")["odd"][0]["text"])
            self.do("confirm", "phone")
            self.assertIn("can replace", self.watch("tablet")["odd"][0]["text"])
            self.do("stop", "phone")
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.watch("tablet")
        with e.exception:
            self.assertEqual(e.exception.code, 403)

    def test_removed_while_the_store_is_closed(self):
        """Who asks again after every stop, and stops the others' requests, is out also when nobody can open the store."""
        c = self.c
        c.join_approval = True
        self.assertEqual(self.api("POST", "/api/invite", "phone", {})[0], 200)
        code = self.api("POST", "/api/invite", "phone", {})[1]["link"].partition("#join=")[2]
        self.assertTrue(self.api("POST", "/api/join", body={"code": code, "name": "lime", "key": store.keygen(c.store.pq())[1]})[1]["waits"])
        self.do("ask", "phone")
        c._close()
        self.do("stop", "laptop")
        self.assertEqual(self.do("ask", "phone", key=self.keys["phone"])[0], 200)
        token = c._controller_token("phone")
        self.assertEqual(self.api("DELETE", "/api/controllers/tablet", "laptop")[0], 400)       # (only one that asked, or stopped one)
        self.assertEqual([i["by"] for i in c.invites_out()], ["phone"])
        self.assertEqual(c.join_state("lime")[0], "waits")
        status, got = self.api("DELETE", "/api/controllers/phone", "laptop")
        self.assertEqual((status, "phone" in [x["name"] for x in got["controllers"]]), (200, False))
        self.assertEqual(c.invites_out(), [])
        self.assertEqual(c.join_state("lime"), ("refused", None))
        self.assertFalse(self.r.waits())
        self.assertIsNone(c.challenge("phone"))
        with mock.patch.object(c, "_controller_token", return_value=token):
            for what in ("ask", "stop", "finish"):
                self.assertEqual(self.do(what, "phone", key=self.keys["phone"])[0], 401, what)
        self.assertIn("removed controller phone: refused from now on, its key leaves the secret store when it opens", self.audit())
        again = controlmod.Control(self.f.path, kiwi_cmd=c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))
        self.assertIn("phone", again.barred()[0])                                               # (after a restart, too)
        self.assertEqual(self.do("ask", "laptop", key=self.keys["laptop"])[0], 200)
        self.do("stop", "laptop")
        self.assertIsNotNone(c.login(self.PW))
        for _ in range(100):
            self.r.look()
            if not self.r.wait.out:
                break
            threading.Event().wait(0.1)
        self.assertNotIn("phone", dict(c.store.ways()))
        self.assertNotIn("phone", c.barred()[0])

    def test_another_machine_is_the_control_node(self):
        """While this one holds, nothing counts, whoever asks how it stands."""
        self.do("ask", "laptop")
        with mock.patch.object(self.c.charge, "holds", return_value="another one"):
            for _ in range(100):
                self.at[0] += 60
                self.api("GET", "/api/credential-reset", "phone")
        self.assertGreater(self.r.wait.left(), 24 * HOUR - 1)

    def test_a_controllers_key_goes_nowhere_without_tls(self):
        for url, sent in (("http://control.example.org", 0), ("https://control.example.org", 1), ("http://127.0.0.1:8080", 1)):
            api = controlsync.Api(url, verify=False)
            with mock.patch.object(api, "call", side_effect=[(409, {"error": "closed", "closed": True}), (200, {"state": "waiting"})]) as call:
                with contextlib.suppress(KiwiError):
                    controlsync.reset_api(api, "ask", key="AGE-SECRET-KEY-1X")
            self.assertEqual(sum("key" in (c.args[2] or {}) for c in call.call_args_list), sent, url)

    def test_what_a_page_cannot_do_it_does_not_offer(self):
        """The recovery key is made by the program that asks: Kiwi Server. The page as Kiwi shows it says so, before 24 hours are lost."""
        mine = {"state": "ready", "by": "phone", "at": 5, "left": 0, "can": ["finish", "stop"]}
        row = ui.reset_part(mine, "page")["rows"][0]
        self.assertEqual([b["do"] for b in row["buttons"]], ["reset-stop:phone:5"])
        self.assertIn("Finish in Kiwi Server", row["sub"])
        rows = ui.reset_rows({"reset": {"state": "none", "can": ["ask"]}, "side": "page"})
        self.assertEqual((rows[0].get("buttons") or [], rows[0]["sub"]), ([], "Both lost: ask in Kiwi Server"))
        self.assertEqual(len(ui.reset_rows({"reset": {"state": "none", "can": ["ask"]}})[0]["buttons"]), 1)
        # a Kiwi with a screen of its own for it (X-Kiwi-Own: reset) is led there, and sent nowhere else
        row = ui.reset_part(mine, "page", ["recover", "reset"])["rows"][0]
        self.assertEqual([b["do"] for b in row["buttons"]], ["/credential-reset", "reset-stop:phone:5"])
        self.assertNotIn("Kiwi Server", row["sub"])
        own = {"reset": {"state": "none", "can": ["ask"]}, "side": "page", "viewer_own": ["reset"]}
        self.assertEqual([(b["do"], b["ask"]) for b in ui.reset_rows(own)[0]["buttons"]], [("/credential-reset", None)])
        own["reset"]["can"] = []                    # (somebody who may not ask is offered nothing)
        self.assertFalse(ui.reset_rows(own)[0].get("buttons"))
        for side in ("page", "app"):                # (nor is anybody where no network password is)
            self.assertEqual(ui.reset_rows({"reset": {"state": "none", "can": [], "why": "no-password"}, "side": side}), [])

    def test_words(self):
        r = {"state": "waiting", "by": "laptop", "person": "anna", "at": 5, "left": 3 * HOUR, "can": ["confirm", "stop"]}
        part = ui.reset_part(r)
        self.assertEqual([b["do"] for b in part["rows"][0]["buttons"]], ["reset-confirm:laptop:5", "reset-stop:laptop:5"])
        self.assertIsNone(part["rows"][0]["buttons"][1]["ask"])                         # one click
        self.assertIn("3 h left", part["rows"][0]["sub"].replace(" hours", " h"))
        self.assertLessEqual(len(ui.RESET_INFO), 140)
        self.assertIn(credreset.FROZEN[:20], "a credential reset is under way")


if __name__ == "__main__":
    unittest.main()
