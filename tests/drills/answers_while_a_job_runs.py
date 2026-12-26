"""Does the control node answer while a boot-keys job runs (backlog 547, 26 Dec 2026)? A throwaway control node on
127.0.0.1, a stand-in for the job that takes PROBE_SECONDS (120), and once a second GET /healthz, GET /api/home and a
signed POST /api/report; two phones join, set their keys and ask for a watch token, as Kiwi does. Prints each request's
time, the slowest of every 5 s, and the threads' stacks while it runs. As a test file, in a container with --network none
(PYTHONPATH=lib:tests), about five minutes:
  python3 -m unittest drills.answers_while_a_job_runs
Before the repair (2.441.0): every request waited until the job ended (healthz 120 s). After: well under a second."""
import json
import os
import sys
import threading
import time
import traceback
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
        rows = []

        def report():
            now, boot, n = str(int(time.time())), "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9", int(time.monotonic() * 10)
            body = ("uptime=%d\n" % n).encode()
            return self.req("POST", "/api/report", body, {"X-Kiwi-Host": "a", "X-Kiwi-Time": now, "X-Kiwi-Boot": boot,
                                                          "X-Kiwi-Orders": "1", "X-Kiwi-Engine": "1",
                                                          "X-Kiwi-Sign": agent.signature(akey, "a", now, boot, body)})
        kinds = {"healthz": lambda: self.req("GET", "/healthz"),
                 "home": lambda: self.req("GET", "/api/home", headers={"Authorization": "Bearer tok0"}),
                 "report": report}
        tokens["tok0"] = "control" if "control" in dict(self.c.controllers()) else None
        stop = threading.Event()

        def sample(kind, fn):
            while not stop.is_set():
                at = time.monotonic() - t0
                def one(at=at):
                    st, took, _b = fn()
                    rows.append((at, kind, st, took))
                threading.Thread(target=one, daemon=True).start()
                time.sleep(1)
        for k, fn in kinds.items():
            threading.Thread(target=sample, args=(k, fn), daemon=True).start()

        def join(name):
            link = self.c.new_invite("http://x", user="admin")
            code = link.split("#join=")[1]
            _sec, public = store.keygen(pq=self.c.store.pq())
            at = time.monotonic() - t0
            st, took, b = self.req("POST", "/api/join", {"code": code, "name": name, "key": public, "client": "kiwi-app"})
            rows.append((at, "join " + name, st, took))
            print("join", name, st, round(took, 2), b, flush=True)
            got = json.loads(b or b"{}").get("name") if st == 200 else None
            if got:
                tokens["tok-" + got] = got
                at = time.monotonic() - t0
                st, took, b = self.req("POST", "/api/unlock/key", {"public": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9%s" % ("q" if name == "p1" else "r")},
                                       {"Authorization": "Bearer tok-" + got})
                rows.append((at, "key " + name, st, took))
                print("key", name, st, round(took, 2), b, flush=True)
                at = time.monotonic() - t0           # as Kiwi does right after its key: a watch token
                st, took, b = self.req("POST", "/api/watch", {}, {"Authorization": "Bearer tok-" + got})
                rows.append((at, "watch " + name, st, took))
                print("watch", name, st, round(took, 2), flush=True)

        time.sleep(3)
        threading.Thread(target=join, args=("p1",), daemon=True).start()
        time.sleep(4)
        threading.Thread(target=join, args=("p2",), daemon=True).start()
        time.sleep(4)
        # the stacks while it runs
        names = {t.ident: t.name for t in threading.enumerate()}
        print("==== stacks at %.1f s" % (time.monotonic() - t0))
        for ident, frame in sys._current_frames().items():
            st = traceback.extract_stack(frame)
            mine = [f for f in st if "kiwiserver" in f.filename or "starlette" in f.filename or "asyncio" in f.filename or "anyio" in f.filename]
            if any("kiwiserver" in f.filename for f in st) or any("asyncio" in f.filename and f.name == "run_forever" for f in st):
                print("-- thread", names.get(ident))
                for f in mine[-9:]:
                    print("   %s:%d %s | %s" % (os.path.basename(f.filename), f.lineno, f.name, (f.line or "")[:90]))
        time.sleep(S * 2 + 10)
        stop.set()
        time.sleep(3)
        print("==== jobs")
        for j in self.c.jobs():
            print(j["id"], j["action"], j["state"], j.get("started") and round(j["started"] - (time.time() - (time.monotonic() - t0)), 1),
                  j.get("ended") and round(j["ended"] - (time.time() - (time.monotonic() - t0)), 1))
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
        slow = [r for r in rows if r[3] > 2]
        print("slow (> 2 s): %d of %d" % (len(slow), len(rows)))
