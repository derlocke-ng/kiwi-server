"""The control node answers while a job runs (backlog 547, 26 Dec 2026). On a test network nothing was answered for the two
minutes of a boot-keys job: the phone that had set its key asked for a watch token at once, and that route waited for the
network's lock on the page's one event loop, so every request after it waited too (/healthz, the agents' reports, the
page). A join waited for the lock in a thread of its own: four minutes for an apply, while its phone gave up after one. Three
phones that joined made three boot-keys jobs, one after the other."""
import ast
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

from kiwiserver import config, machineagent as agent, store, ui  # noqa: E402
from test_job_queue import QueueBase  # noqa: E402
from test_kiwiserver import _have_web, eventually, have  # noqa: E402

LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib", "kiwiserver")
KEYS = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9" + c for c in "qrst"]


def waits_for_the_lock():
    """The Control methods that can wait for the network's lock (self.lock), through the methods of Control they call."""
    tree = ast.parse(open(os.path.join(LIB, "control.py")).read())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Control")
    methods = {f.name: f for f in cls.body if isinstance(f, ast.FunctionDef)}

    def is_lock(e):
        return isinstance(e, ast.Attribute) and e.attr == "lock" and isinstance(e.value, ast.Name) and e.value.id == "self"
    takes, calls = set(), {}
    for name, f in methods.items():
        calls[name] = set()
        for n in ast.walk(f):
            if isinstance(n, ast.withitem) and is_lock(n.context_expr):
                takes.add(name)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and is_lock(n.func.value):
                quick = any(k.arg == "blocking" and isinstance(k.value, ast.Constant) and k.value.value is False for k in n.keywords)
                if n.func.attr in ("acquire", "anyway", "beside", "whole", "machines") and not quick:
                    takes.add(name)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                    and n.func.value.id == "self" and n.func.attr in methods:
                calls[name].add(n.func.attr)
    found, more = set(takes), True
    while more:
        more = False
        for name, c in calls.items():
            if name not in found and c & found:
                found.add(name)
                more = True
    return found


def on_the_loop(fn, names):
    """(line, method) of each call `control.NAME(...)` an async route makes itself, not through run_in_threadpool."""
    out = []

    def walk(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and node is not fn:
            return                          # (runs elsewhere: in a thread, or as a stream's own steps)
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id == "run_in_threadpool":
                for a in list(node.args[1:]) + [k.value for k in node.keywords]:
                    walk(a)
                return
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "control" and f.attr in names:
                out.append((node.lineno, f.attr))
        for c in ast.iter_child_nodes(node):
            walk(c)
    for s in fn.body:
        walk(s)
    return out


class TestNothingWaitsOnTheLoop(unittest.TestCase):
    def test_no_async_route_waits_for_the_networks_lock(self):
        """What can wait for a job runs in a thread: on the event loop it holds up every request until the job ends."""
        slow = waits_for_the_lock()
        self.assertTrue({"start", "set_unlock_key", "remove_computer"} <= slow, sorted(slow))     # (the walk finds them)
        tree = ast.parse(open(os.path.join(LIB, "web.py")).read())
        found = ["web.py:%d %s: control.%s" % (ln, fn.name, m) for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef)
                 for ln, m in on_the_loop(fn, slow)]
        self.assertEqual(found, [])

    def test_a_watch_token_waits_for_no_job(self):
        self.assertNotIn("watch_token", waits_for_the_lock())
        self.assertNotIn("watch_drop", waits_for_the_lock())


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestAnswersWhileAJobRuns(QueueBase):
    def setUp(self):
        super().setUp()
        self.tokens = {}
        real = self.c.controller
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: self.tokens.get(t) or real(t)))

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
        """A phone joins as a controller: (its name, its key), and its token counts from now on."""
        code = self.c.new_invite("http://x", user="admin").split("#join=")[1]
        _secret, public = store.keygen(pq=self.c.store.pq())
        st, took, got = self.call("POST", "/api/join", {"code": code, "name": name, "key": public, "client": "kiwi-app"})
        self.assertEqual(st, 200, got)
        self.tokens["tok-" + name] = name
        return json.loads(got)["name"], public, code, took

    def report(self):
        fleet = config.Fleet.load(self.f.path)
        now, boot, body = str(int(time.time())), "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9", b"uptime=100\n"
        sign = agent.signature(agent.key(fleet, fleet.hosts["a"]), "a", now, boot, body)
        return self.call("POST", "/api/report", body, {"X-Kiwi-Host": "a", "X-Kiwi-Time": now, "X-Kiwi-Boot": boot,
                                                         "X-Kiwi-Orders": "1", "X-Kiwi-Sign": sign})

    def test_everything_is_answered_while_a_job_runs(self):
        """Kiwi asks for its watch token right after its key, while the boot-keys job that key started runs. The same with an
        apply. Before: nothing was answered until the job ended."""
        name, _public, _code, _took = self.joined()
        for action, hosts, tag in (("boot-keys", [], "unlock"), ("apply", ["a"], "apply-a")):
            jid = self.c.start(action, hosts, user="control")
            self.began(*([] if action == "boot-keys" else ["unlock"]), tag)
            got = {}
            t = threading.Thread(target=lambda: got.update(watch=self.call("POST", "/api/watch", {}, {"Authorization": "Bearer tok-" + name})))
            t.start()
            time.sleep(0.3)
            for what, (st, took, _b) in (("health", self.call("GET", "/healthz")), ("report", self.report()),
                                         ("bar", self.call("GET", "/api/applying", headers={"Authorization": "Bearer tok-" + name}))):
                self.assertEqual(st, 200, (action, what))
                self.assertLess(took, 3, (action, what))
            t.join(5)
            self.assertEqual(got["watch"][0], 200, action)          # the watch token itself waits for no job
            self.assertEqual(self.state(jid), "running")
            self.let(tag)
            self.ended(jid)

    def test_a_join_is_answered_while_an_apply_runs_and_once_more_when_its_answer_was_lost(self):
        jid = self.c.start("apply", ["a"], user="admin")
        self.began("apply-a")
        for roles in (False, True):         # (its key joins the store; or, once roles count, the controllers' record alone)
            if roles:
                with self.c.lock.beside():          # (the test's own change: the job holds the lock until the test lets it go)
                    self.c._whose_put(lambda got: got.update(roles=True))
            self.assertEqual(self.c.roles_on(), roles)
            name, public, code, took = self.joined("pixel-%d" % roles)
            self.assertLess(took, 3)
            self.assertIn(name, dict(self.c.controllers()))
            self.assertEqual(self.c.invites_out(), [])                              # used: gone from the list
            self.assertEqual(self.state(jid), "running")                            # it went on beside the join
            # the answer did not reach the phone: the same code with the same key gets it again; another key nothing
            st, _t, got = self.call("POST", "/api/join", {"code": code, "name": name, "key": public, "client": "kiwi-app"})
            self.assertEqual((st, json.loads(got)), (200, {"name": name}))
            _s, other = store.keygen(pq=self.c.store.pq())
            self.assertEqual(self.call("POST", "/api/join", {"code": code, "name": name, "key": other})[0], 403)
            self.assertEqual([n for n, _k in self.c.controllers()].count(name), 1)
            self.assertEqual(self.c._join_tries, {})        # (with no invite out, nothing to wait for before the next one)
        self.let("apply-a")
        self.ended(jid)
        self.assertTrue({"pixel-0", "pixel-1"} <= set(dict(self.c.controllers())))       # still in after the job saved

    def test_keys_close_together_make_one_job(self):
        """Three phones joined, three jobs ran one after the other. A job that has not begun takes every key set before it begins."""
        self.c.BOOT_KEYS_GATHER = 2
        self.enterContext(mock.patch("kiwiserver.cli.boot_systems", lambda fleet, names=(): [1]))
        names = [self.joined(n)[0] for n in ("p1", "p2", "p3")]
        first = self.c.set_unlock_key(names[0], KEYS[0])
        self.assertEqual(self.c.set_unlock_key(names[1], KEYS[1]), first)          # within its moment: the same job
        self.assertEqual(eventually(lambda: self.c.job(first).get("waits"), bool), "a few seconds for more keys")
        self.began("unlock")                                                        # it began: what comes now is the next one's
        second = self.c.set_unlock_key(names[2], KEYS[2])
        self.assertNotEqual(second, first)
        self.assertEqual(self.c.set_unlock_key(names[0], None), second)
        self.let("unlock")
        self.ended(first)
        self.ended(second)
        self.assertEqual(sorted(j["id"] for j in self.c.jobs() if j["action"] == "boot-keys"), sorted([first, second]))

    def test_a_key_is_answered_while_its_job_runs(self):
        self.enterContext(mock.patch("kiwiserver.cli.boot_systems", lambda fleet, names=(): [1]))
        self.c.BOOT_KEYS_GATHER = 0
        names = [self.joined(n)[0] for n in ("p1", "p2")]
        first = self.c.set_unlock_key(names[0], KEYS[0])
        self.began("unlock")
        st, took, got = self.call("POST", "/api/unlock/key", {"public": KEYS[1]}, {"Authorization": "Bearer tok-" + names[1]})
        self.assertEqual(st, 200, got)
        self.assertLess(took, 3)
        second = json.loads(got)["job"]
        self.assertNotEqual(second, first)                                          # (it waits: the first read the keys)
        self.let("unlock")
        self.ended(first)
        self.ended(second)

    def test_an_agent_that_hangs_up_is_one_line_and_no_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertNoLogs("uvicorn.error", level="ERROR"):
            with socket.create_connection(("127.0.0.1", int(self.url.rsplit(":", 1)[1]))) as s:
                s.sendall(b"POST /api/report HTTP/1.1\r\nHost: x\r\nContent-Length: 500\r\nX-Kiwi-Host: a\r\n\r\npart of it")
                time.sleep(0.3)
            said = eventually(err.getvalue, lambda x: "hung up" in x, seconds=10)
        self.assertEqual([ln for ln in said.splitlines() if "hung up" in ln],
                         ["warning: control: POST /api/report: the asker hung up before its request was read"])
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
