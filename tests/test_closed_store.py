"""The secret store closed: every GET route of the page and the API says so, or answers without it, and none ends with 500
(the Kiwi app's session, 30 Dec 2026: GET /devices and GET /api/control/where did, with a traceback)."""
import contextlib
import json
import logging
import os
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_api_forms import FormsBase  # noqa: E402
from test_may import NoRedirect, filled  # noqa: E402
from kiwiserver import store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

APP = {"Authorization": "Bearer tok", "Accept": "application/json"}
BROWSER = {"Accept": "text/html", "Cookie": "kiwi_session=x"}
CLOSED = {"error": "the secret store is closed: open it first", "closed": True}


class TestClosedStore(FormsBase):
    def setUp(self):
        super().setUp()
        self.log_in()
        self.errors = []                    # the server's own errors, each a traceback in its log
        catch = logging.Handler(logging.ERROR)
        catch.emit = self.errors.append
        logging.getLogger("uvicorn.error").addHandler(catch)
        self.addCleanup(logging.getLogger("uvicorn.error").removeHandler, catch)

    def close(self):
        """Closed as on a node: the network's file rests encrypted too, and nothing of it is there to read."""
        self.c.lock_store()
        if os.path.isfile(self.c.fleet_path):
            util.write_bytes(self.c.fleet_path + ".age", store.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.c.fleet_path)), 0o600)
            os.remove(self.c.fleet_path)

    def get(self, path, headers):
        """(status, Location or body) of one GET, as it is answered."""
        try:
            with NoRedirect.open(urllib.request.Request(self.url + path, headers=headers), timeout=20) as r:
                # (an event stream goes on for as long as somebody reads it)
                return r.status, "" if r.headers.get_content_type() == "text/event-stream" else r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or e.read().decode(errors="replace")

    def began_before(self):
        """Requests whose login and role were looked at before the store closed."""
        self.enterContext(mock.patch.object(self.c, "role_of", lambda *a, **k: "admin"))
        self.enterContext(mock.patch.object(self.c, "session", lambda token: "admin" if token else None))

    def walk(self):
        paths = sorted({filled(r.path) for r in self.server.config.app.routes if "GET" in getattr(r, "methods", ())})
        self.assertGreater(len(paths), 150)
        for headers in (APP, BROWSER):
            for path in paths:
                status, body = self.get(path, headers)
                self.assertNotEqual(status, 500, (path, headers, body[:200]))
        self.assertEqual([r.getMessage() for r in self.errors], [])
        self.assertFalse([w for w in self.said if "/devices" in w or "/api/control/where" in w or " reports: " in w])

    def lies(self):
        """Every file and folder of the network and of the store's place in memory: what a request while it is closed must not add to.
        A folder made there again keeps every key out (kiwi2, 30 Dec 2026)."""
        return sorted(os.path.join(at, n) for top in (self.c.fleet_dir, self.c.run, self.ram) for at, dirs, files in os.walk(top) for n in dirs + files)

    def test_no_get_route_ends_with_500(self):
        self.ram = os.path.dirname(self.c.store.runtime())
        self.close()
        before = self.lies()
        self.said = []              # what is asked while it is closed is no fault to log
        self.enterContext(mock.patch.object(util, "warn", self.said.append))
        self.walk()
        self.began_before()
        self.walk()
        self.assertEqual([p for p in self.lies() if p not in before and not p.startswith(self.c.dir + os.sep)], [])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))          # (nothing they left keeps the key out)
        self.close()
        for path in ("/devices", "/api/control/where", "/api/client/ca", "/api/hosts/olive/rescue-password"):       # (the four that did)
            status, body = self.get(path, APP)
            self.assertEqual((status, json.loads(body)), (403, CLOSED), path)
        self.assertEqual(self.get("/devices", BROWSER), (303, "/login"))
        with mock.patch.object(self.c, "network_mode", lambda: "accounts"):
            status, body = self.get("/devices", BROWSER)
        self.assertEqual(status, 200)
        self.assertIn("Open secret store", body)

    def test_closed_under_a_route_that_began_before(self):
        self.began_before()
        where, windows, rows = self.c.where, self.c.update_windows, self.c.device_rows

        def closes(then):
            def run(*a):
                self.close()
                return then(*a)
            return run
        said = self.enterContext(mock.patch.object(util, "warn"))
        with mock.patch.object(self.c, "where", closes(where)):
            status, body = self.get("/api/control/where", APP)
        self.assertEqual((status, json.loads(body)), (403, CLOSED))
        said.assert_called_once()
        self.assertRegex(said.call_args[0][0], r"^control: GET /api/control/where: the secret store is closed \(KiwiError, \w+\.py:\d+\)$")      # (and where)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        with mock.patch.object(self.c, "update_windows", closes(windows)):
            status, body = self.get("/devices", APP)
        self.assertEqual((status, json.loads(body)), (403, CLOSED))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))

        def gone():
            self.close()
            return rows() or util.read_text(self.c.fleet_path)
        with mock.patch.object(self.c, "device_rows", gone):        # (a browser: where a closed store leads it)
            self.assertEqual(self.get("/devices", BROWSER), (303, "/login"))
        self.assertEqual(self.errors, [])

    def test_an_error_while_the_store_is_open_stays_one(self):
        with mock.patch.object(self.c, "where", side_effect=KiwiError("another fault")):
            self.assertEqual(self.get("/api/control/where", APP)[0], 500)

    def test_a_fault_while_the_store_is_closed_is_not_said_as_closed(self):
        self.began_before()

        def faulty():
            self.close()
            raise RuntimeError("another fault")
        with mock.patch.object(self.c, "where", faulty):
            self.assertEqual(self.get("/api/control/where", APP)[0], 500)

    def hello(self, name):
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + "/api/controller/hello", data=json.dumps({"name": name}).encode(),
                                                               headers={"Content-Type": "application/json"}), timeout=20) as r:
                return r.status, sorted(json.loads(r.read()))
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def test_a_device_that_cannot_be_read_now_was_not_removed(self):
        """A phone takes a 404 there for its removal, and its VPN page said so until the store opened."""
        def ask(method, path, body=None):
            req = urllib.request.Request(self.url + path, method=method, headers=dict(APP, **{"Content-Type": "application/json"}),
                                         data=None if body is None else json.dumps(body).encode())
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.loads(e.read())
        self.assertEqual(ask("GET", "/api/devices/nobody")[0], 404)
        self.close()
        self.began_before()
        for method, path, body in (("GET", "/api/devices/phone", None), ("GET", "/api/devices/phone/seen", None), ("PUT", "/api/devices/phone", {"split": True}),
                                   ("DELETE", "/api/devices/phone", None), ("GET", "/api/clients", None), ("POST", "/api/client/invite", {"name": "laptop"}),
                                   ("POST", "/api/orders", {"host": "lime", "what": "restart", "target": "cloud"})):
            with self.subTest(method=method, path=path):
                self.assertEqual(ask(method, path, body), (403, CLOSED))

    def test_a_controller_is_not_told_that_it_was_removed(self):
        """Whose a controller is that opens no store stands in the store: closed, right after a start, the control node cannot say that it
        does not know it (spare lab, 25 Dec 2026). With the record's copy it can."""
        self.assertEqual(self.hello("pixel"), (404, {"error": "unknown"}))
        self.close()
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.c._persons_file())
        self.assertEqual(self.hello("pixel"), (503, {"error": "store-closed", "closed": True}))
        known = [n for n, _k in self.c.store.ways() if n != store.EMERGENCY][0]
        self.assertEqual(self.hello(known)[0], 200)
        util.write_text(self.c._persons_file(), json.dumps({"controllers": {}}))
        self.assertEqual(self.hello("pixel"), (404, {"error": "unknown"}))
        os.remove(self.c._persons_file())
        with mock.patch.object(self.c.store, "ways", return_value=[]):      # (its copy is lost: the command offers what repairs it)
            self.assertEqual(self.hello("pixel"), (404, {"error": "unknown"}))

    def test_a_store_that_opens_between_the_two_looks(self):
        """Its ring opened it after the control node had looked for the controller, and before it asked whether it could know."""
        self.close()
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.c._persons_file())
        looks = []

        def challenge(name, can=None):
            looks.append(name)
            if len(looks) == 1:
                self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
                return None
            return b"for its key"
        with mock.patch.object(self.c, "challenge", challenge):
            self.assertEqual(self.hello("pixel")[0], 200)
        self.assertEqual(looks, ["pixel"] * 2)
        self.assertEqual(self.hello("pixel"), (404, {"error": "unknown"}))
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.c._persons_file())
        with mock.patch.object(self.c.store, "_digest_file", lambda: "/nothing"):       # (being opened: not every file is there yet)
            self.assertEqual(self.hello("pixel")[0], 503)


if __name__ == "__main__":
    unittest.main()
