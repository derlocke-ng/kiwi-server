"""Does the control node answer while a boot-keys job runs (backlog 547, 26 Dec 2026)? A throwaway control node on
127.0.0.1 and a stand-in for the job that takes PROBE_SECONDS (120). A phone joins and sets its key, which starts the job;
once the job runs, it asks for its watch token as Kiwi does, a second phone joins, WAITERS + 4 requests wait for the lock
at once, and GET /healthz, GET /api/home and a signed POST /api/report go once a second. It ASSERTS: every one of those
three and the watch token answered 200 within 2 s while the job runs; the requests over the line answered 503 at once, the
others 200 after the job; the second join answered 200 after the job (a join waits for a job, as before). Prints each
request's time and the slowest of every 5 s. As a test file, in a container with --network none (PYTHONPATH=lib:tests):
  PROBE_SECONDS=40 python3 -m unittest drills.answers_while_a_job_runs
Before the repair (2.441.0): every request waited until the job ended (healthz 120 s). After: well under a second."""
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import config, machineagent as agent, store, util  # noqa: E402

S = int(os.environ.get("PROBE_SECONDS", "120"))
STANDIN = '''import os, sys, time
if "--boot-keys" in sys.argv:
    print("stand-in: the boot systems' keys, %d s", flush=True); time.sleep(%d); print("done"); sys.exit(0)
os.execv(sys.executable, [sys.executable, "-m", "kiwiserver"] + sys.argv[1:])
''' % (S, S)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class Probe(WebBase):
    def req(self, method, path, body=None, headers=None, timeout=S + 60):
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        h = dict(headers or {})
        if data is not None and not isinstance(body, bytes):
            h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.url + path, data=data, headers=h, method=method)
        t = time.monotonic()
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return resp.status, time.monotonic() - t, resp.read()[:200]
        except urllib.error.HTTPError as e:
            with e:
                return e.code, time.monotonic() - t, e.read()[:200]
        except Exception as e:      # noqa: BLE001
            return repr(e)[:60], time.monotonic() - t, b""

    def test_probe(self):
        standin = os.path.join(self.tmp, "standin.py")
        util.write_text(standin, STANDIN)
        self.c.kiwi = [sys.executable, standin]
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        end = time.time() + 60
        while self.c.looking and time.time() < end:
            time.sleep(0.05)
        tokens = {}
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: tokens.get(t)))
        self.enterContext(mock.patch("kiwiserver.cli.boot_systems", lambda fleet, names=(): [1]))
        fleet = config.Fleet.load(self.f.path)
        akey = agent.key(fleet, fleet.hosts["a"])
        t0 = time.monotonic()
        rows = []           # (sent at, kind, status, seconds)

        def report():
            now, boot, n = str(int(time.time())), "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9", int(time.monotonic() * 10)
            body = ("uptime=%d\n" % n).encode()
            return self.req("POST", "/api/report", body, {"X-Kiwi-Host": "a", "X-Kiwi-Time": now, "X-Kiwi-Boot": boot,
                                                          "X-Kiwi-Orders": "1", "X-Kiwi-Engine": "1",
                                                          "X-Kiwi-Sign": agent.signature(akey, "a", now, boot, body)})

        def sent(kind, fn):
            at = time.monotonic() - t0
            st, took, b = fn()
            rows.append((at, kind, st, took))
            return st, took, b

        def join(name):
            code = self.c.new_invite("http://x", user="admin").split("#join=")[1]
            _sec, public = store.keygen(pq=self.c.store.pq())
            st, _took, b = sent("join " + name, lambda: self.req("POST", "/api/join", {"code": code, "name": name, "key": public,
                                                                                      "client": "kiwi-app"}))
            got = json.loads(b or b"{}").get("name") if st == 200 else None
            if got:
                tokens["tok-" + got] = got
            return got
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"
        p1 = join("p1")
        self.assertTrue(p1)
        st, _t, b = sent("key p1", lambda: self.req("POST", "/api/unlock/key", {"public": key}, {"Authorization": "Bearer tok-p1"}))
        self.assertEqual(st, 200, b)
        jid = json.loads(b)["job"]
        self.assertTrue(jid)
        end = time.time() + 30
        while (self.c.job(jid) or {}).get("state") != "running" and time.time() < end:
            time.sleep(0.1)
        self.assertEqual(self.c.job(jid)["state"], "running")
        began = time.monotonic() - t0
        kinds = {"healthz": lambda: self.req("GET", "/healthz"),
                 "home": lambda: self.req("GET", "/api/home", headers={"Authorization": "Bearer tok-p1"}),
                 "report": report}
        stop = threading.Event()

        def sample(kind, fn):
            while not stop.is_set():
                threading.Thread(target=sent, args=(kind, fn), daemon=True).start()
                time.sleep(1)
        for k, fn in kinds.items():
            threading.Thread(target=sample, args=(k, fn), daemon=True).start()
        # as Kiwi does right after its key: a watch token
        threading.Thread(target=sent, args=("watch", lambda: self.req("POST", "/api/watch", {}, {"Authorization": "Bearer tok-p1"})),
                         daemon=True).start()
        second = threading.Thread(target=join, args=("p2",), daemon=True)
        second.start()
        time.sleep(1)
        # many at once that wait for the lock: the same key again (nothing changes, after the lock)
        many = [threading.Thread(target=sent, args=("waits", lambda: self.req("POST", "/api/unlock/key", {"public": key},
                                                                                {"Authorization": "Bearer tok-p1"})), daemon=True)
                for _i in range(getattr(self.c.lock, "WAITERS", 16) + 4)]
        for t in many:
            t.start()
        while self.c.job(jid)["state"] == "running" and time.monotonic() - t0 < S + 120:
            time.sleep(0.2)
        ended = time.monotonic() - t0
        stop.set()
        second.join(S + 60)
        for t in many:
            t.join(S + 60)
        time.sleep(3)
        print("==== the job ran from %.1f s to %.1f s" % (began, ended))
        print("==== per request: sent at, kind, status, seconds (periodic ones: the slowest of each 5 s)")
        for at, kind, st, took in sorted(rows):
            if kind not in kinds:
                print("%6.1f %-10s %s %6.2f" % (at, kind, st, took))
        for k in kinds:
            line = []
            for b in range(0, int(max(r[0] for r in rows)) + 1, 5):
                got = [r[3] for r in rows if r[1] == k and b <= r[0] < b + 5]
                line.append("%2d:%5.1f" % (b, max(got)) if got else "%2d:  -  " % b)
            print("%-8s" % k, " ".join(line))
        during = [r for r in rows if (r[1] in kinds or r[1] == "watch") and began <= r[0] < ended - 3]
        slow = [r for r in during if r[2] != 200 or r[3] > 2]
        print("while the job ran: %d of %d periodic requests and the watch token not 200 within 2 s" % (len(slow), len(during)))
        waits = [r for r in rows if r[1] == "waits"]
        print("waiting for the lock: %s" % sorted((r[2], round(r[3], 1)) for r in waits))
        self.assertGreater(len(during), 3 * (ended - began - 5) * 0.8)
        self.assertEqual(slow, [])
        self.assertEqual(len(waits), getattr(self.c.lock, "WAITERS", 16) + 4)
        over = [r for r in waits if r[2] == 503]
        self.assertGreaterEqual(len(over), 3)       # (the second join waits in the same line)
        self.assertTrue(all(r[3] < 2 for r in over), over)
        self.assertTrue(all(r[2] == 200 and r[0] + r[3] >= ended - 1 for r in waits if r[2] != 503), waits)
        joined = [r for r in rows if r[1] == "join p2"]
        self.assertEqual([r[2] for r in joined], [200])
        self.assertGreaterEqual(joined[0][0] + joined[0][3], ended - 1)       # (after the job: a join waits, as before)
