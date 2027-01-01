"""A controller's watch (backlog 74, the owner's yes 18 Dec 2026): Kiwi notifies when a machine waits for its unlock,
also while it is locked, with a read-only token of its own (POST /api/watch, GET /api/watch, DELETE /api/watch)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class WatchTest(WebBase):
    def call(self, method, path, token=None, body=None):
        import urllib.error
        import urllib.request
        req = urllib.request.Request(self.url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers=dict({"Content-Type": "application/json"}, **({"Authorization": "Bearer " + token} if token else {})))
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def test_a_watch_token_reads_the_waiting_machines_only(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)       # (the store open, as on a node)
        keys = {"phone": "KEY-1"}
        tokens = {"tok": "phone"}
        with mock.patch.object(self.c, "controllers", lambda: list(keys.items())), \
                mock.patch.object(self.c, "controller", lambda t: tokens.get(t)):
            self.assertEqual(self.call("POST", "/api/watch")[0], 401)
            status, got = self.call("POST", "/api/watch", "tok", {})
            self.assertEqual(status, 200)
            watch = got["token"]
            self.assertNotIn(watch, open(os.path.join(self.c.dir, "watch.json")).read())     # only its sum is kept
            status, got = self.call("GET", "/api/watch", watch)
            self.assertEqual((status, got), (200, {"waiting": [], "waiting_pcs": [], "down": [], "emergencies": [], "odd": [], "joining": [], "restarted": []}))
            # ?device=NAME: that device's next master key too, noted as told (backlog 213); no such device: left out
            told = []
            nxt = [{"master": "a", "address": "203.0.113.7", "old": "OLD=", "new": "NEW="}]
            with mock.patch.object(self.c, "device_info", lambda n: {"name": n, "vpn_next": nxt} if n == "pixel" else None), \
                    mock.patch.object(self.c, "note_phone", lambda n, v: told.append((n, v))):
                self.assertEqual(self.call("GET", "/api/watch?device=Pixel", watch), (200, {"waiting": [], "waiting_pcs": [], "down": [], "emergencies": [], "odd": [], "joining": [], "restarted": [], "vpn_next": nxt}))
                self.assertEqual(told, [("pixel", nxt)])
                for role, notes in (("viewer", 1), ("operator", 1), ("admin", 2)):  # (a master's switch goes by the note: read by all, noted
                    with mock.patch.object(self.c, "role_of", lambda *_a, **_kw: role):     # noqa: B023     for an admin's controller only)
                        self.assertEqual(self.call("GET", "/api/watch?device=pixel", watch)[1]["vpn_next"], nxt)
                    self.assertEqual(len(told), notes, role)
                self.assertEqual(self.call("GET", "/api/watch?device=nobody", watch), (200, {"waiting": [], "waiting_pcs": [], "down": [], "emergencies": [], "odd": [], "joining": [], "restarted": []}))
            # the watch token reads the list, and nothing else: it is no controller's token
            self.assertEqual(self.call("POST", "/api/watch", watch, {})[0], 401)
            self.assertEqual(self.call("GET", "/api/accounts", watch)[0], 401)
            self.assertEqual(self.call("GET", "/api/watch", "tok")[0], 401)                  # and a controller's is no watch token
            # a new token replaces the one before; a new key of the controller ends it; DELETE withdraws it
            again = self.call("POST", "/api/watch", "tok", {})[1]["token"]
            self.assertEqual(self.call("GET", "/api/watch", watch)[0], 401)
            self.assertEqual(self.call("GET", "/api/watch", again)[0], 200)
            keys["phone"] = "KEY-2"
            self.assertEqual(self.call("GET", "/api/watch", again)[0], 401)
            keys["phone"] = "KEY-1"
            self.assertEqual(self.call("DELETE", "/api/watch", "tok")[1], {"dropped": True})
            self.assertEqual(self.call("GET", "/api/watch", again)[0], 401)
        whats = [e["what"] for e in self.c.audit_tail(10)]
        self.assertIn("watch token made", whats)
        self.assertIn("watch token withdrawn", whats)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class PageNotifiesTest(WebBase):
    """The control page: a browser notification for each new wait, from the event stream's `waiting` event."""

    def test_the_stream_says_who_waits_and_the_page_notifies(self):
        import urllib.request
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        status, body = self.ask("/")
        self.assertIn('es.addEventListener("waiting"', body)
        self.assertIn('" waits for unlock", {body: "Tap to unlock."', body)
        req = urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": self.cookie})
        with mock.patch.object(controlmod.Control, "waiting_since", lambda c, names, now=None: {"quince": 1766000000}):
            with urllib.request.urlopen(req, timeout=10) as r:
                got = ""
                while "event: waiting" not in got or not got.endswith("\n\n"):
                    got += r.readline().decode()
        self.assertIn('data: {"waiting": [{"name": "quince", "since": 1766000000}], "waiting_pcs": []}', got)


class WaitingSinceTest(unittest.TestCase):
    def test_a_wait_keeps_its_start_and_a_new_wait_is_new(self):
        c = controlmod.Control.__new__(controlmod.Control)
        self.assertEqual(c.waiting_since(["quince"], now=100), {"quince": 100})
        self.assertEqual(c.waiting_since(["quince", "fig"], now=160), {"quince": 100, "fig": 160})
        self.assertEqual(c.waiting_since(["fig"], now=220), {"fig": 160})              # quince's wait ended
        self.assertEqual(c.waiting_since(["quince", "fig"], now=280), {"quince": 280, "fig": 160})


if __name__ == "__main__":
    unittest.main()
