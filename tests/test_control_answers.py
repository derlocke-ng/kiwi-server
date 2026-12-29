"""The control node answers while a job runs (backlog 547, 26 Dec 2026). On a test network nothing was answered for the two
minutes of a boot-keys job: the phone that had set its key asked for a watch token at once, and that route waited for the
network's lock on the page's one event loop, so every request after it waited too (/healthz, the agents' reports, the
page). What waits for the lock waits in one of the page's threads now, and only so many at once (control.Gate.WAITERS).
A join still waits for a running job, as before; a phone whose answer did not arrive gets it again with the same code and key."""
import contextlib
import io
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import config, control as controlmod, machineagent as agent, store, ui, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
import loopwalk  # noqa: E402
from test_job_queue import HOSTS, QueueBase  # noqa: E402
from test_kiwiserver import _have_web, eventually, have  # noqa: E402

KEYS = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9" + c for c in "qrst"]


class TestNothingWaitsOnTheLoop(unittest.TestCase):
    def test_no_route_waits_on_the_event_loop(self):
        """Every route, middleware and handler, through every helper it calls: none waits for the lock or runs a command on
        the loop. (The walk before this one looked at `control.NAME(...)` in the routes alone, and missed desk_install_put
        and accounts_act.)"""
        walk = loopwalk.Walk()
        self.assertGreater(len(walk.routes), 300)
        self.assertEqual(walk.faults(), [])

    def test_the_walk_follows_helpers_and_threads(self):
        web = '''
def make_app(control):
    def helper(name):
        control.set_x(name)

    def reads():
        return control.fleet()

    @app.post("/a")
    async def on_loop(request):
        reads()
        return helper("a")

    @app.post("/b")
    @in_a_thread
    async def threaded(request):
        return helper("b")

    @app.post("/c")
    async def given(request):
        return await run_in_threadpool(helper, "c")

    @app.post("/d")
    async def command(request):
        return control.accounts()

    @app.middleware("http")
    async def middle(request, call_next):
        return await call_next(request)
'''
        ctl = '''
import subprocess as sp
class Control:
    def set_x(self, name):
        self._save(name)

    def _save(self, name):
        with self.lock:
            pass

    def fleet(self):
        return {}

    def accounts(self):
        return sp.run(["kanidm"])
'''
        walk = loopwalk.Walk(sources={"web": web, "control": ctl})
        faults = walk.faults()
        self.assertEqual([f.split(" via")[0] for f in faults], ["web.py:12 on_loop: lock", "web.py:25 command: command"])
        self.assertIn("helper -> set_x -> _save -> control:8", faults[0])
        self.assertEqual(walk.waiting(), ["given", "on_loop", "threaded"])

    def test_a_watch_token_waits_for_no_job(self):
        walk = loopwalk.Walk()
        for name in ("watch_token", "watch_drop"):
            self.assertNotIn("lock", walk.reaches(walk.fns["control.Control"][name][0]), name)


class TestTheLine(unittest.TestCase):
    """Gate.WAITERS: the page's requests that wait for the lock, at most so many at once; a job's own thread always waits."""

    def setUp(self):
        self.gate = controlmod.Gate()
        self.gate.WAITERS = 2
        self.gate.acquire()                     # (a job holds it)
        self.addCleanup(lambda: self.gate.locked() and self.gate.release())

    def waiter(self, out, asks=True, timeout=None):
        def run():
            controlmod.ASKS.set(asks)
            try:
                got = self.gate.acquire(timeout=timeout)
                out.append(got)
                if got:
                    self.gate.release()
            except util.Busy:
                out.append("busy")
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def test_one_more_request_is_refused_at_once_and_a_job_waits(self):
        out = []
        ts = [self.waiter(out) for _i in range(2)]
        eventually(lambda: self.gate._asks, lambda n: n == 2)
        t0 = time.monotonic()
        self.waiter(out).join(5)
        self.assertEqual(out, ["busy"])
        self.assertLess(time.monotonic() - t0, 2)
        self.waiter(out, timeout=30).join(5)         # (where it gave a time: False, as when the time is up)
        self.assertEqual(out, ["busy", False])
        job = self.waiter(out, asks=False)            # a job's thread: never in line
        time.sleep(0.2)
        self.assertTrue(job.is_alive())
        self.gate.release()
        for t in ts + [job]:
            t.join(5)
        self.assertEqual(out[2:], [True, True, True])
        self.assertEqual(self.gate._asks, 0)

    def test_a_thread_a_request_starts_is_not_in_line(self):
        """What a request sets going in a thread of its own (a job, a follow-up) does not carry the request's mark."""
        got = []
        controlmod.ASKS.set(True)
        self.addCleanup(controlmod.ASKS.set, False)
        t = threading.Thread(target=lambda: got.append(controlmod.ASKS.get()), daemon=True)
        t.start()
        t.join(5)
        self.assertEqual(got, [False])

    def test_a_request_behind_one_that_waits_counts_too(self):
        """Control.join's lock: one join waits for the job under it, the next ones wait for it, in the same line."""
        lock, out = threading.Lock(), []
        lock.acquire()

        def behind():
            controlmod.ASKS.set(True)
            try:
                with self.gate.turn(lock):
                    out.append("in")
            except util.Busy:
                out.append("busy")
        ts = [threading.Thread(target=behind, daemon=True) for _i in range(3)]
        for t in ts:
            t.start()
        eventually(lambda: list(out), lambda o: o == ["busy"])
        self.assertEqual(self.gate._asks, 2)
        lock.release()
        for t in ts:
            t.join(5)
        self.assertEqual(sorted(out), ["busy", "in", "in"])
        self.assertEqual(self.gate._asks, 0)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestAnswersWhileAJobRuns(QueueBase):
    def setUp(self):
        super().setUp()
        self.tokens = {}
        real = self.c.controller
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: self.tokens.get(t) or real(t)))
        # (the page's list of machines, as GET /api/home reads it)
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "hostname": n, "role": "bare", "phase": "applied"} for n in HOSTS]}

    def call(self, method, path, body=None, headers=None, timeout=4):
        """(status, seconds, the answer); status "timeout" when nothing came within `timeout` seconds."""
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        h = dict(headers or {}, **({"Content-Type": "application/json"} if isinstance(body, dict) else {}))
        req = urllib.request.Request(self.url + path, data=data, headers=h, method=method)
        t = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, time.monotonic() - t, r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, time.monotonic() - t, e.read()
        except (TimeoutError, socket.timeout, urllib.error.URLError):
            return "timeout", time.monotonic() - t, b""

    def joined(self, name="pixel"):
        """A phone joins as a controller: (its name, its key, the code), and its token counts from now on."""
        code = self.c.new_invite("http://x", user="admin").split("#join=")[1]
        _secret, public = store.keygen(pq=self.c.store.pq())
        st, _took, got = self.call("POST", "/api/join", {"code": code, "name": name, "key": public, "client": "kiwi-app"})
        self.assertEqual(st, 200, got)
        self.tokens["tok-" + name] = name
        return json.loads(got)["name"], public, code

    def report(self, host="a"):
        fleet = config.Fleet.load(self.f.path)
        now, boot, body = str(int(time.time())), "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9", b"uptime=100\n"
        sign = agent.signature(agent.key(fleet, fleet.hosts[host]), host, now, boot, body)
        return self.call("POST", "/api/report", body, {"X-Kiwi-Host": host, "X-Kiwi-Time": now, "X-Kiwi-Boot": boot,
                                                         "X-Kiwi-Orders": "1", "X-Kiwi-Sign": sign})

    def quick(self, name):
        """/healthz, a report, GET /api/home and the bar: each 200, and at once."""
        auth = {"Authorization": "Bearer tok-" + name}
        for what, (st, took, _b) in (("health", self.call("GET", "/healthz")), ("report", self.report()),
                                     ("home", self.call("GET", "/api/home", headers=auth)),
                                     ("bar", self.call("GET", "/api/applying", headers=auth))):
            self.assertEqual(st, 200, what)
            self.assertLess(took, 3, what)

    def test_everything_is_answered_while_a_job_runs(self):
        """Kiwi asks for its watch token right after its key, while the boot-keys job that key started runs. The same with an
        apply. Before: nothing was answered until the job ended."""
        name, _public, _code = self.joined()
        for action, hosts, tag in (("boot-keys", [], "unlock"), ("apply", ["a"], "apply-a")):
            jid = self.c.start(action, hosts, user="control")
            self.began(*([] if action == "boot-keys" else ["unlock"]), tag)
            st, took, _b = self.call("POST", "/api/watch", {}, {"Authorization": "Bearer tok-" + name})
            self.assertEqual(st, 200, action)                           # the watch token itself waits for no job
            self.assertLess(took, 3)
            self.quick(name)
            self.assertEqual(self.state(jid), "running")
            self.let(tag)
            self.ended(jid)

    def test_many_wait_for_the_lock_and_the_rest_is_answered(self):
        """While a job runs, the requests that wait for the lock wait in the page's threads, Gate.WAITERS of them; one more is
        answered 503 at once. /healthz, the reports and the reads go on (before: the page's 40 threads filled up)."""
        self.enterContext(mock.patch("kiwiserver.cli.boot_systems", lambda fleet, names=(): []))
        name, _public, _code = self.joined()
        self.assertEqual(self.c.set_unlock_key(name, KEYS[0]), [])
        jid = self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        n, got = self.c.lock.WAITERS + 4, []
        ts = [threading.Thread(target=lambda: got.append(self.call("POST", "/api/unlock/key", {"public": KEYS[0]},
                                                                    {"Authorization": "Bearer tok-" + name}, timeout=60)),
                               daemon=True) for _i in range(n)]
        for t in ts:
            t.start()
        busy = eventually(lambda: [g for g in got if g[0] == 503], lambda b: len(b) == 4, seconds=20)
        self.assertEqual(self.c.lock._asks, self.c.lock.WAITERS)
        self.assertTrue(all(took < 3 and json.loads(b)["busy"] for _s, took, b in busy), busy)
        self.assertEqual(json.loads(busy[0][2])["error"], "A job is running: try again in a moment.")
        self.quick(name)
        self.let("apply-a")
        self.ended(jid)
        for t in ts:
            t.join(30)
        self.assertEqual(sorted(g[0] for g in got), [200] * self.c.lock.WAITERS + [503] * 4)
        self.assertEqual(self.c.lock._asks, 0)

    def test_an_order_result_waits_until_it_is_written(self):
        body = b"kiwi-done a1 0 done\n"
        with mock.patch.object(self.c, "client_report", return_value=None), mock.patch.object(self.c, "client_at"), \
                mock.patch.object(self.c, "_client_keys", return_value={"desk": {"answers": ["k"]}}), \
                mock.patch.object(self.c, "_client_profile", return_value=(b"", "x")), mock.patch.object(self.c, "_client_near", return_value=""), \
                mock.patch.object(self.c, "_client_tickets", return_value=[]), mock.patch.object(self.c, "_signed_for", return_value=(b"", "signed")), \
                mock.patch.object(self.c, "report", return_value=None), mock.patch.object(self.c, "_agent_keys", return_value={"a": "key"}):
            for name, path, headers in (("desk", "/api/client/report", {"X-Kiwi-Client": "desk", "X-Kiwi-Answers": "k"}),
                                        ("a", "/api/report", {"X-Kiwi-Host": "a", "X-Kiwi-Sign": "sign"})):
                headers["X-Kiwi-Orders"] = "1"
                self.c._keep_orders([{"host": name, "client": name == "desk", "id": "a1", "what": "update", "target": "-", "at": self.c.clock(), "state": "sent"}])
                with self.subTest(name=name, error="write"), mock.patch.object(self.c, "_keep_orders", side_effect=OSError("disk full")):
                    self.assertEqual(self.call("POST", path, body, headers)[0], 503)
                self.assertEqual(self.c.orders(name)[0]["state"], "sent")
                orders = util.read_text(self.c.orders_path)
                util.write_text(self.c.orders_path, "incomplete")
                with self.subTest(name=name, error="read"):
                    self.assertEqual(self.call("POST", path, body, headers)[0], 503)
                util.write_text(self.c.orders_path, orders)
                self.assertEqual(self.call("POST", path, body, headers)[0], 200)
                self.assertEqual(self.c.orders(name)[0]["state"], "ok")

    def test_a_hold_precedes_a_machine_report_and_key_errors_are_retryable(self):
        headers = {"X-Kiwi-Host": "a", "X-Kiwi-Orders": "1", "X-Kiwi-Sign": "sign"}
        with mock.patch.object(self.c, "report", return_value=None) as report, mock.patch.object(self.c, "answer", return_value=[]) as answer:
            with mock.patch.object(self.c.charge, "holds", return_value=True):
                self.assertEqual(self.call("POST", "/api/report", b"facts", headers)[0], 503)
                report.assert_not_called()
            with mock.patch.object(self.c, "_agent_keys", side_effect=OSError("busy")):
                self.assertEqual(self.call("POST", "/api/report", b"facts", headers)[0], 503)
                answer.assert_not_called()

    def test_the_machine_can_check_every_line_against_its_report(self):
        fleet = config.Fleet.load(self.f.path)
        key = agent.key(fleet, fleet.hosts["a"])
        when, boot = int(time.time()), "0a1b2c3d"
        replies = []
        with mock.patch.object(self.c, "answer", side_effect=lambda *a: ["order a1"]), mock.patch.object(self.c, "want", return_value="want abc"), \
                mock.patch.object(self.c, "near_line", return_value=None):
            for body in (b"uptime=100\n", b"uptime=101\n"):
                sign = agent.signature(key, "a", when, boot, body)
                headers = {"X-Kiwi-Host": "a", "X-Kiwi-Boot": boot, "X-Kiwi-Time": str(when), "X-Kiwi-Sign": sign.upper() + " ", "X-Kiwi-Orders": "1", "X-Kiwi-Engine": "1"}
                with urllib.request.urlopen(urllib.request.Request(self.url + "/api/report", data=body, headers=headers)) as r:
                    got, reply = r.read(), r.headers.get("X-Kiwi-Reply")
                self.assertEqual(got, b"order a1\nwant abc\n")
                self.assertTrue(reply)
                self.assertEqual(reply, agent.reply_signature(key, "a", sign, got))
                replies.append(reply)
        self.assertNotEqual(*replies)

    def test_a_long_desktop_update_still_reports_its_result(self):
        self.c._keep_orders([{"host": "desk", "client": True, "id": "a1", "what": "update", "target": "-", "at": 1, "state": "sent"}])
        self.c._orders_out("desk", b"", client=True)
        self.assertEqual(self.c.orders("desk")[0]["state"], "gone")
        self.c._orders_out("desk", b"kiwi-done a1 75 failed\n", client=True)
        self.assertEqual(self.c.orders("desk")[0]["state"], "failed")

    def test_the_desktop_can_check_the_whole_answer_to_its_own_request(self):
        import desktop_keys
        from kiwiserver import answers, clientagent
        public = desktop_keys.pair("control")[1]
        pem = os.path.join(self.tmp, "desk.pem")
        util.write_text(pem, desktop_keys.pair()[0], 0o600)
        with mock.patch.object(answers.Answers, "sign", side_effect=lambda key, text: desktop_keys.by_control(text)), \
                mock.patch.object(self.c, "_client_keys", return_value={"desk": {"public": desktop_keys.pair()[1], "answers": [clientagent.held_sum(public)]}}), \
                mock.patch.object(self.c, "_client_profile", return_value=(b"profile", "abc")), mock.patch.object(self.c, "_client_near", return_value="here"), \
                mock.patch.object(self.c, "_client_tickets", return_value=["home here"]), mock.patch.object(self.c, "client_at"), \
                mock.patch.object(clientagent, "install_script", return_value="installer"), mock.patch.object(self.c, "_modules", return_value={}), \
                mock.patch.object(agent, "url", return_value="https://control.test"):
            os.makedirs(os.path.join(self.c.fleet_dir, "secrets", "ca"), exist_ok=True)
            util.write_text(os.path.join(self.c.fleet_dir, "secrets", "ca", "kiwiCA.pem"), "ca", 0o600)
            for what in ("report", "profile", "near", "agent"):
                body = b"agent 63\n" if what == "report" else None
                when = int(time.time()) - 210
                h = desktop_keys.headers(pem, what, "desk", when, public, body)
                h["X-Kiwi-Orders"] = "1"
                with self.subTest(what=what), urllib.request.urlopen(urllib.request.Request(self.url + "/api/client/" + what, data=body, headers=h)) as r:
                    got, sig = r.read(), r.headers.get("X-Kiwi-Reply")
                    if what != "report":
                        self.assertTrue(clientagent.signed(public, clientagent.answer_text(what, "desk", got), r.headers["X-Kiwi-Sign"]))
                    else:
                        self.assertIn(b"home here", got)
                    self.assertTrue(sig)
                    self.assertTrue(clientagent.signed(public, clientagent.answer_text(what, "desk", got, h["X-Kiwi-Sign"]), sig))
                    self.assertFalse(clientagent.signed(public, clientagent.answer_text(what, "desk", got, "another"), sig))

    def test_a_hold_precedes_enrolment_and_downloads(self):
        for method, paths in (("GET", ["pieces/plain", "bundle/near", "netboot/aa", "client/code/abc", "client/join/" + "a" * 20,
                                      "desktops/enrol/" + "a" * 20, "client/profile", "client/near", "client/agent"]),
                              ("POST", ["client/report", "desktops/report", "client-report", "client/first-key", "agent/first-key"])):
            with mock.patch.object(self.c.charge, "holds", return_value="waiting"), mock.patch.object(self.c, "client_report", return_value=None) as report:
                for path in paths:
                    with self.subTest(path=path):
                        self.assertEqual(self.call(method, "/api/" + path)[0], 503)
                report.assert_not_called()

    def test_desktop_enrolment_tries_the_next_address(self):
        with mock.patch.object(self.c.charge, "over", (5, "other")):
            self.assertEqual(self.call("POST", "/api/client/first-key")[0], 421)

    def test_first_contacts_behind_the_proxy(self):
        with mock.patch.dict(os.environ, KIWI_PROXY="127.0.0.1"), mock.patch.object(self.c, "first_key", return_value=("ok", None)) as first, \
                mock.patch.object(self.c, "client_enrol", return_value=None) as enrol:
            headers = {"X-Real-IP": "192.168.1.8"}
            self.assertEqual(self.call("POST", "/api/agent/first-key", headers=headers)[0], 200)
            with self.subTest(machine=True):
                self.assertEqual(first.call_args.args[-1], "192.168.1.8")
            with mock.patch("kiwiserver.web.DESKTOP_QUEUE", 0):
                self.assertEqual(self.call("POST", "/api/client/first-key", headers=headers)[0], 429)
                enrol.assert_not_called()
            for _ in range(self.c.MEDIA_TRIES):
                self.assertEqual(self.call("POST", "/api/client/first-key", headers=headers)[0], 200)
            self.assertEqual(self.call("POST", "/api/client/first-key", headers=headers)[0], 429)
            self.assertEqual(enrol.call_count, self.c.MEDIA_TRIES)
            self.assertEqual(self.call("POST", "/api/client/first-key", headers={"X-Real-IP": "192.168.1.9"})[0], 200)

    def test_one_desktops_reports_wait_for_its_answer(self):
        first, release, second = threading.Event(), threading.Event(), threading.Event()

        def report(name, when, held, sign, body):
            if body == b"second":
                second.set()

        def answer(name, held, body):
            if body == b"first":
                first.set()
                release.wait(5)
            return []
        def send(body, name="desk"):
            return self.call("POST", "/api/client/report", body, {"X-Kiwi-Client": name, "X-Kiwi-Orders": "1"})[0]
        with mock.patch.object(self.c, "client_report", report), mock.patch.object(self.c, "client_answer", answer), mock.patch.object(self.c, "client_at"), \
                mock.patch.object(self.c, "_signed_for", return_value=(b"", "signature")):
            one, two = [threading.Thread(target=send, args=(body,)) for body in (b"first", b"second")]
            one.start()
            self.assertTrue(first.wait(3))
            two.start()
            try:
                self.assertEqual(send(b"other", "other"), 200)
                self.assertFalse(second.wait(0.2))
            finally:
                release.set()
                one.join(5)
                two.join(5)
            self.assertTrue(second.is_set())

    def test_a_partial_character_in_an_update_does_not_hide_the_desktops_facts(self):
        from kiwiserver import clientagent, rotate
        body = b"agent 64\nkiwi-done a1 1 update failed \xc3\n"
        folder = self.c.reports_dir
        clientagent.keep(folder, "desk", body)
        with self.subTest("page"):
            self.assertEqual(clientagent.rows(folder, ["desk"])[0]["facts"]["agent"], "64")
        with self.subTest("facts"):
            self.assertEqual(self.c._desk_facts("desk")["agent"], "64")
        with self.subTest("rotation"), mock.patch.object(clientagent, "names", return_value={"desk": {}}):
            self.assertIn("failed �", rotate.agent_reports(config.Fleet.load(self.f.path), folder)[1]["desk"])
        with self.subTest("next report"), mock.patch.object(self.c, "_client_asks", return_value=("key", None)), mock.patch.object(self.c, "_has_new"):
            self.c._reported_at["client:desk"] = self.c.clock()
            self.assertIsNone(self.c.client_report("desk", "", "", "", body))

    def test_what_changed_in_the_next_desktop_report(self):
        from kiwiserver import clientagent
        with mock.patch.object(self.c, "_client_asks", return_value=("key", None)), mock.patch.object(self.c, "_has_new"):
            body = b"agent 62\n"
            for line in (b"", b"profile abc\n", b"killswitch stopped\n", b"network_mode full\n", b"agent 63\n", b"kiwi-done a1 0 updated\n"):
                body += line
                self.assertIsNone(self.c.client_report("desk", "", "", "", body))
                with self.subTest(line=line):
                    self.assertEqual(util.read_text(clientagent.report_path(self.c.reports_dir, "desk")), body.decode())

    def test_one_machines_reports_keep_their_order(self):
        """They run in threads: the second of one machine begins when the first has ended; another machine's goes beside."""
        log, first = [], threading.Event()
        real = self.c.report

        def report(name, when, boot, sign, body, stale=None):
            n = len([x for x in log if x[0] == "in"]) + 1
            log.append(("in", name, n))
            if n == 1:
                first.wait(20)
            why = real(name, when, boot, sign, body, stale)
            log.append(("out", name, n))
            return why
        self.enterContext(mock.patch.object(self.c, "report", report))
        got = []
        one = threading.Thread(target=lambda: got.append(self.report()[0]), daemon=True)
        one.start()
        eventually(lambda: list(log), lambda x: x == [("in", "a", 1)])
        two = threading.Thread(target=lambda: got.append(self.report()[0]), daemon=True)
        two.start()
        other = next((h for h in config.Fleet.load(self.f.path).hosts if h != "a"), None)
        if other:                                               # another machine: beside it
            self.assertEqual(self.report(other)[0], 200)
        time.sleep(0.3)
        self.assertEqual([x for x in log if x[1] == "a"], [("in", "a", 1)])
        first.set()
        one.join(10)
        two.join(10)
        self.assertEqual(got, [200, 200])
        self.assertEqual([x[0] for x in log if x[1] == "a"], ["in", "out", "in", "out"])

    def test_a_join_waits_for_the_job_as_before_and_its_second_try_gets_its_answer(self):
        """A join waits for a running job (that it may not is a design of its own: branch joins-beside-jobs). The phone gave
        up and tried again with the same code and key: it gets its name, and there is one controller."""
        viewer, _p, _c = self.joined("viewer")
        jid = self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        code = self.c.new_invite("http://x", user="admin").split("#join=")[1]
        _s, public = store.keygen(pq=self.c.store.pq())
        body = {"code": code, "name": "pixel", "key": public, "client": "kiwi-app"}
        self.assertEqual(self.call("POST", "/api/join", body, timeout=1)[0], "timeout")      # (it waits for the job)
        got = []
        again = threading.Thread(target=lambda: got.append(self.call("POST", "/api/join", body, timeout=30)), daemon=True)
        again.start()
        self.quick(viewer)
        self.let("apply-a")
        self.ended(jid)
        again.join(30)
        self.assertEqual((got[0][0], json.loads(got[0][2])), (200, {"name": "pixel"}))
        self.assertEqual([n for n, _k in self.c.controllers()].count("pixel"), 1)
        self.assertIn("asked again with its used controller invite", util.read_text(os.path.join(self.c.dir, "audit.jsonl")))

    def test_a_used_invite_answers_its_own_key_alone(self):
        name, public, code = self.joined()
        self.assertEqual(self.c.join(code, name, public, address="10.0.0.9"), name)             # the same key: its name
        _s, other = store.keygen(pq=self.c.store.pq())
        self.assertIsNone(self.c.join(code, name, other, address="10.0.9.9"))                 # another: nothing, as before
        self.assertEqual(self.c._join_tries, {})                    # (no invite out: no wait, as before)
        self.c.new_invite("http://x", user="admin")                 # one out: then it is a wrong code
        self.assertIsNone(self.c.join(code, name, other, address="10.0.0.9"))
        self.assertIn("10.0.0.9", self.c._join_tries)
        self.assertIsNone(self.c.join(code, name, public, address="10.0.0.9"))                # (checked after the wait)
        self.c._join_tries.clear()
        self.c.remove(name)
        self.assertIsNone(self.c.join(code, name, public, address="10.0.0.8"))                # removed: nothing
        self.c._join_tries.clear()
        again, public2, code2 = self.joined(name)                   # the name again, with another key
        self.assertEqual(again, name)
        self.assertIsNone(self.c.join(code, name, public, address="10.0.0.7"))                # the old key: nothing
        self.c._join_tries.clear()
        self.assertEqual(self.c.join(code2, name, public2, address="10.0.0.7"), name)

    def test_a_used_invite_that_waits_for_a_yes_says_so_again(self):
        """Kiwi's ask: the second try of a join that waits for a yes gets what the first got, waits and the fingerprint."""
        self.c.join_approval = True
        code = self.c.new_invite("http://x", user="admin").split("#join=")[1]
        _s, public = store.keygen(pq=self.c.store.pq())
        body = {"code": code, "name": "tablet", "key": public, "client": "kiwi-app"}
        st, _t, first = self.call("POST", "/api/join", body)
        self.assertEqual(st, 200)
        first = json.loads(first)
        self.assertTrue(first["waits"])
        st, _t, again = self.call("POST", "/api/join", body)
        self.assertEqual((st, json.loads(again)), (200, first))
        self.assertEqual(len(self.c.joining()), 1)                  # no second request beside it
        self.c.answer_join("tablet", True, "admin", first["fingerprint"])
        st, _t, after = self.call("POST", "/api/join", body)
        self.assertEqual((st, json.loads(after)), (200, {"name": "tablet"}))
        code2 = self.c.new_invite("http://x", user="admin").split("#join=")[1]
        _s, public2 = store.keygen(pq=self.c.store.pq())
        self.assertEqual(self.c.join(code2, "slate", public2), "slate")
        self.c.answer_join("slate", False, "admin")
        self.assertIsNone(self.c.join(code2, "slate", public2))                                # refused: nothing

    def test_a_removed_controllers_watch_token_is_gone(self):
        name, _public, _code = self.joined()
        tok = self.c.watch_token(name)
        self.assertEqual(self.c.watch_of(tok), name)
        self.c.remove(name)
        self.assertNotIn(name, json.loads(util.read_text(os.path.join(self.c.dir, "watch.json"))))
        with self.assertRaises(KiwiError):
            self.c.watch_token(name)

    def test_who_still_has_a_removed_phones_key_is_in_the_answer(self):
        """DELETE /api/controllers, the page's Remove, and DELETE /api/devices after it: the machine that is away is named."""
        self.enterContext(mock.patch("kiwiserver.cli.boot_systems", lambda fleet, names=(): [fleet.hosts["a"]]))
        self.enterContext(mock.patch.object(self.c, "own_device", lambda n: {"name": n + "-vpn"}))
        asker, _public, _code = self.joined("tablet")
        still = "Its key is still in a's boot system."

        def phone(name, key):
            self.joined(name)
            self.c.set_unlock_key(name, key)
            fleet = config.Fleet.load(self.f.path)
            util.write_text(fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), json.dumps({"a": [unlock.key_print(k) for k in unlock.controller_keys(fleet).values()]}))
        for state, warns in (("down", {"warning": still}), ("ok", {})):
            phone("pixel", KEYS[0])
            with self.subTest(state=state), mock.patch.object(self.c, "status", lambda: {"hosts": [{"host": "a", "state": state}]}):
                st, _t, got = self.call("DELETE", "/api/controllers/pixel", None, {"Authorization": "Bearer tok-" + asker})
                got = json.loads(got)
                self.assertEqual((st, got["removed"], {k: v for k, v in got.items() if k == "warning"}), (200, "pixel", warns))
        phone("fig", KEYS[1])
        with mock.patch.object(self.c, "status", lambda: {"hosts": [{"host": "a", "state": "asleep"}]}):
            self.assertEqual(self.c.cred_reset().remove("fig", "admin"), still[:-1])

    def test_an_asker_that_hangs_up_is_one_line_and_no_traceback(self):
        err = io.StringIO()
        port = int(self.url.rsplit(":", 1)[1])
        with contextlib.redirect_stderr(err), self.assertNoLogs("uvicorn.error", level="ERROR"):
            for line in (b"POST /api/report", b"PUT /api/devices/x%0awarning:%20made%20up"):
                with socket.create_connection(("127.0.0.1", port)) as s:
                    s.sendall(line + b" HTTP/1.1\r\nHost: x\r\nContent-Length: 500\r\nX-Kiwi-Host: a\r\n\r\npart of it")
                    time.sleep(0.3)
            said = eventually(err.getvalue, lambda x: x.count("hung up") >= 2, seconds=10)
        lines = [ln for ln in said.splitlines() if "hung up" in ln or "made up" in ln]
        self.assertEqual(lines[0], "warning: control: POST /api/report: the asker hung up before its request was read")
        # (the asker's path: one line, without control characters, whatever it sent)
        self.assertEqual(len(lines), 2, lines)
        self.assertRegex(lines[1], r"^warning: control: PUT /api/devices/x.?warning: made up: the asker hung up before its request was read$")
        self.assertTrue(lines[1].isprintable())
        self.assertNotIn("Traceback", said)


class TestBootKeysWords(unittest.TestCase):
    def test_the_bar_says_what_the_job_does(self):
        """Not "Applying · 6 of 7" (Kiwi's Overview on the test network): the words of the unlock kit, three at most."""
        bar = ui.applying([{"id": "j1", "action": "boot-keys", "state": "running", "hosts": []}])
        self.assertEqual((bar["title"], bar["count"]), ("Boot SSH keys", ""))
        self.assertLessEqual(len(bar["title"].split()), 3)
        waits = ui.applying([{"id": "j1", "action": "boot-keys", "state": "waiting", "hosts": []}])
        self.assertEqual((waits["title"], waits["count"]), ("Boot SSH keys", "waiting"))


if __name__ == "__main__":
    unittest.main()
