"""The first-run setup for the Kiwi app: GET/POST /api/setup and the hosting provider's sign-in under
/api/setup/hoster, on a machine with nothing on it. The page's questions and the page's code path, as JSON;
the phone's controller key becomes the secret store's first controller (docs/design/starter.md, From the
Kiwi app). And the starter's QR code: the page certificate's whole SHA-256, which the app pins."""
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import FakeNetcup, StoreBase, _have_web, have, write  # noqa: E402
from kiwiserver import control as controlmod, remote, starter, store, util  # noqa: E402

PW = "a long enough password"
CLASSIC = {"master_where": "vps", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.1.0/24",
           "lan_gateway": "192.168.1.1", "nodes": [{"preset": "cloud", "address": "192.168.1.30"}]}


@unittest.skipUnless(_have_web(), "fastapi or uvicorn not installed")
class TestFirstRunApi(StoreBase):
    def setUp(self):
        super().setUp()
        import uvicorn
        from kiwiserver import web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", "print('ran')"])
        port = remote.free_port()
        self.server = uvicorn.Server(uvicorn.Config(web.make_app(self.c), host="127.0.0.1", port=port, log_level="error"))
        t = threading.Thread(target=self.server.run, daemon=True)
        t.start()
        self.addCleanup(lambda: (setattr(self.server, "should_exit", True), t.join(5)))
        self.url = "http://127.0.0.1:%d" % port
        for _ in range(600):
            if self.server.started:
                break
            time.sleep(0.05)

    def call(self, method, path, body=None, kind="application/json", headers=None):
        """(status, the answer as JSON, its headers)."""
        data = None if body is None else (json.dumps(body) if kind == "application/json" else str(body)).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers=dict({"Content-Type": kind} if data is not None else {}, **(headers or {})))
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read()), r.headers
        except urllib.error.HTTPError as e:
            with e:
                raw = e.read()
                return e.code, json.loads(raw) if raw[:1] == b"{" else raw.decode(), e.headers

    def page(self, form):
        req = urllib.request.Request(self.url + "/setup", data=urllib.parse.urlencode(form).encode())
        with urllib.request.urlopen(req) as r:
            return r.read().decode()

    def setup(self, answers=None, key="", name="phone", code=None, **more):
        body = {"code": self.c.setup_code() if code is None else code, "answers": dict(CLASSIC, **(answers or {})),
                "password": PW, "controller": {"name": name, "key": key}}
        body.update(more)
        return self.call("POST", "/api/setup", body)

    def nothing_made(self):
        self.assertTrue(self.c.fresh())
        self.assertEqual(sorted(os.listdir(self.dir)), ["control"])        # (its folder for the salt and the log)

    def needs_pq(self):
        if not store.makes_pq():
            if os.environ.get("KIWI_TEST_PQ") == "must":        # CI's run in the control image: a skip is a failure
                self.fail("this age (%s) makes no post-quantum keys: the post-quantum tests did not run" % store.age_version())
            self.skipTest("this age makes no post-quantum keys (before 1.3)")

    def test_the_questions_as_the_page_asks_them_and_nothing_secret(self):
        from kiwiserver import setup as setupmod
        st, out, headers = self.call("GET", "/api/setup")
        self.assertEqual(st, 200, out)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(set(out), {"found", "steps", "code_state", "starter", "this_machine", "free"})
        self.assertEqual((out["code_state"], out["starter"], out["this_machine"]), ("waiting", False, None))
        self.assertEqual(out["free"]["names"], setupmod.NODES)
        # the steps of setup.questions, with what the page changes (a machine that may sit in a container)
        want = setupmod.questions(setupmod.detect(probe=False))
        self.assertEqual([s["id"] for s in out["steps"]], [s["id"] for s in want])
        for got, made in zip(out["steps"], want):
            self.assertEqual([q["id"] for q in got["questions"]], [q["id"] for q in made["questions"]])
            for g, m in zip(got["questions"], made["questions"]):
                for k in ("label", "type", "options", "when", "fields", "lookup", "secret", "required"):
                    self.assertEqual(g.get(k), m.get(k), (g["id"], k))
        qs = {q["id"]: q for s in out["steps"] for q in s["questions"]}
        self.assertEqual(qs["store_keys"]["default"], "classic")                     # hybrid keys: an option, never the default
        self.assertFalse(qs["lan_subnet"]["advanced"])
        self.assertTrue(qs["lan_subnet"]["help"].startswith("Check that it is your home's."))
        self.assertEqual(qs["exit_key"]["secret"], True)
        text = json.dumps(out)
        self.assertNotIn(self.c.setup_code(), text)
        self.assertNotIn("AGE-SECRET-KEY", text)
        self.assertEqual(self.call("GET", "/api/v1/setup")[0], 200)                 # the versioned name too

    def test_on_a_starter_this_machine_is_the_first_node(self):
        from kiwiserver import setup as setupmod
        real = setupmod.detect

        def detect(probe=True):
            return dict(real(probe=False), subnet="192.168.1.0/24", gateway="192.168.1.1", this="192.168.1.57", addresses=[])
        _secret, public = store.keygen(False)
        with mock.patch.object(setupmod, "detect", detect), mock.patch.dict(os.environ, {"KIWI_STARTER": "1"}):
            st, out, _h = self.call("GET", "/api/setup")
            self.assertEqual((out["starter"], out["this_machine"]), (True, {"address": "192.168.1.57", "name": "papaya"}))
            # leaving it out of the machines is what the page refuses too
            st, out, _h = self.setup({"nodes": [{"preset": "cloud", "address": "192.168.1.30"}]}, public)
            self.assertEqual(st, 400)
            self.assertIn("cannot be left out", out["wrong"]["nodes"])
            # without `nodes`: the machines the page starts with, this one
            answers = {k: v for k, v in CLASSIC.items() if k != "nodes"}
            st, out, _h = self.call("POST", "/api/setup", {"code": self.c.setup_code(), "answers": answers, "password": PW,
                                                          "controller": {"name": "phone", "key": public}})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["network"]["control_url"], "https://control.papaya.home")
        self.assertEqual(out["network"]["domain"], "home")

    def test_a_classic_network_with_the_phone_as_its_controller(self):
        secret, public = store.keygen(False)
        pq_secret, pq_public = (None, None)
        if store.makes_pq():
            pq_secret, pq_public = store.keygen(True)
        # what is wrong is said by field, and nothing is made
        self.assertEqual(self.call("POST", "/api/setup", "code=x", kind="application/x-www-form-urlencoded")[0], 415)
        st, out, _h = self.call("POST", "/api/setup", {"code": self.c.setup_code(), "answers": CLASSIC, "password": PW})
        self.assertEqual(st, 400)
        self.assertIn("controller", out["wrong"])
        st, out, _h = self.setup({"nonsense": "x", "master_address": "192.168.1.9"}, public)
        self.assertEqual(st, 400)
        self.assertEqual(out["wrong"]["nonsense"], "There is no such question.")
        st, out, _h = self.setup({"master_address": "192.168.1.9"}, public)
        self.assertIn("inside a home network", out["wrong"]["master_address"])          # setup.check's words
        self.assertEqual(out["error"], out["wrong"]["master_address"])
        st, out, _h = self.setup(None, public, name="control")
        self.assertIn("one of the secret store's own keys", out["wrong"]["controller.name"])
        st, out, _h = self.setup(None, "age1nonsense")
        self.assertIn("not an age public key", out["wrong"]["controller.key"])
        st, out, _h = self.call("POST", "/api/setup", {"code": self.c.setup_code(), "answers": CLASSIC, "password": "short",
                                                      "controller": {"name": "phone", "key": public}})
        self.assertIn("12 characters", out["wrong"]["password"])
        if pq_public:                                   # a key of the other kind: refused before anything is made
            st, out, _h = self.setup(None, pq_public)
            self.assertEqual(st, 400)
            self.assertIn("post-quantum", out["wrong"]["controller.key"])
            self.assertIn("classic keys", out["wrong"]["controller.key"])
        self.assertEqual(self.c.failures.get("127.0.0.1") or [], [])          # no code was tried yet
        self.nothing_made()
        # a wrong code counts as on the page
        st, out, _h = self.setup(None, public, code="0000-0000")
        self.assertEqual(st, 400)
        self.assertIn("not the setup code", out["wrong"]["code"])
        self.assertEqual(len(self.c.failures["127.0.0.1"]), 1)
        self.nothing_made()
        # the network, with the phone as its first controller
        st, out, headers = self.setup(None, public)
        self.assertEqual(st, 200, out)
        self.assertEqual(headers.get("Cache-Control"), "no-store")                 # the recovery key: shown once
        self.assertEqual(set(out), {"recovery_key", "token", "network"})
        self.assertRegex(out["recovery_key"], r"^AGE-SECRET-KEY-1[0-9A-Z]+$")
        self.assertFalse(self.c.fresh())
        self.assertEqual([n for n, _k in self.c.store.ways()], ["recovery", "control", "phone"])
        self.assertEqual(dict(self.c.store.ways())["phone"], public)
        self.assertFalse(self.c.store.pq())
        on_disk = sorted(n for n in os.listdir(self.dir) if not os.path.islink(os.path.join(self.dir, n)))
        self.assertEqual(on_disk, ["control", "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        # the phone's key opens the secret store and the fleet file: it manages the network at once
        self.assertIn(b"hosts:", store.decrypt_file(secret, os.path.join(self.dir, "fleet.yaml.age")))
        self.assertTrue(store.Store(self.dir)._decrypt(secret))
        st, ctl, _h = self.call("GET", "/api/controllers", headers={"Authorization": "Bearer " + out["token"]})
        self.assertEqual(st, 200, ctl)
        self.assertEqual([r["name"] for r in ctl["controllers"] if r["me"]], ["phone"])
        net = out["network"]
        self.assertEqual(net["domain"], "home")
        if have("openssl"):                                                       # the CA, made with the network
            self.assertTrue(net["ca"].startswith("-----BEGIN CERTIFICATE-----"), net)
            self.assertEqual(self.call("GET", "/api/ca")[1]["ca"], net["ca"])
        # the recovery key and the token are in no log, and the first run is over
        audit = json.dumps(self.c.audit_tail(100))
        self.assertIn("with phone as its controller", audit)
        for secret_text in (out["recovery_key"], out["token"], secret):
            self.assertNotIn(secret_text, audit)
        for path in ("/api/setup", "/api/setup/hoster/x"):
            st, said, _h = self.call("GET", path)
            self.assertIn(st, (404, 409), path)
        st, said, _h = self.setup(None, public)
        self.assertEqual((st, said["error"]), (409, "this machine has a network already: log in"))
        self.c.lock_store()
        self.assertTrue(self.c.login(PW))

    def test_a_combined_store_takes_a_post_quantum_controller_key(self):
        self.needs_pq()
        _secret, classic = store.keygen(False)
        secret, public = store.keygen(True)
        st, out, _h = self.setup({"store_keys": "combined"}, classic)
        self.assertEqual(st, 400)
        self.assertIn("classic", out["wrong"]["controller.key"])
        self.assertIn("hybrid keys", out["wrong"]["controller.key"])
        self.nothing_made()
        st, out, _h = self.setup({"store_keys": "combined"}, public)
        self.assertEqual(st, 200, out)
        self.assertRegex(out["recovery_key"], r"^AGE-SECRET-KEY-PQ-1[0-9A-Z]+$")
        self.assertTrue(self.c.store.pq())
        self.assertEqual(dict(self.c.store.ways())["phone"], public)
        self.assertIn(b"hosts:", store.decrypt_file(secret, os.path.join(self.dir, "fleet.yaml.age")))

    def test_five_wrong_codes_wait_ten_minutes_counted_with_the_page(self):
        _secret, public = store.keygen(False)
        now = time.time()
        self.c.failures["127.0.0.1"] = [now - 30, now - 20, now - 10]          # three wrong ones before
        body = self.page(dict({k: v for k, v in CLASSIC.items() if k != "nodes"}, **{
            "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30"}, password=PW, again=PW, code="0000-0000"))
        self.assertIn("That is not the setup code", body)                         # the page's: the fourth
        st, out, headers = self.setup(None, public, code="1111-1111")             # the app's: the fifth
        self.assertEqual(st, 429, out)
        self.assertEqual(out["locked_until"], int(-(-(now - 30 + 600) // 1)))
        self.assertIn("next try is taken at", out["wrong"]["code"])
        self.assertTrue(0 < int(headers["Retry-After"]) <= 600)
        st, got, _h = self.call("GET", "/api/setup")
        self.assertEqual(got["code_state"], {"locked_until": out["locked_until"]})
        self.assertEqual(self.setup(None, public)[0], 429)                         # the right code too, for now
        self.assertEqual(self.call("POST", "/api/setup/hoster", {"code": self.c.setup_code(), "hoster": "netcup"})[0], 429)
        self.assertTrue(self.c.fresh())
        self.c.clock = lambda: time.time() + 601                                  # ten minutes later
        self.assertEqual(self.call("GET", "/api/setup")[1]["code_state"], "waiting")
        self.assertEqual(self.setup(None, public)[0], 200)

    def test_the_hosting_provider_from_the_app(self):
        _secret, public = store.keygen(False)
        api = FakeNetcup()
        self.addCleanup(api.close)
        self.assertEqual(self.call("POST", "/api/setup/hoster", "x", kind="text/plain")[0], 415)
        st, out, _h = self.call("POST", "/api/setup/hoster", {"code": self.c.setup_code(), "hoster": "elsewhere"})
        self.assertEqual(st, 400)
        self.assertIn("hoster", out["wrong"])
        st, out, _h = self.call("POST", "/api/setup/hoster", {"code": "0000-0000", "hoster": "netcup"})
        self.assertEqual(st, 400)
        self.assertIn("not the setup code", out["wrong"]["code"])
        with mock.patch.dict(os.environ, {"KIWI_NETCUP_API": api.url}):
            st, out, headers = self.call("POST", "/api/setup/hoster", {"code": self.c.setup_code(), "hoster": "netcup"})
            self.assertEqual(st, 200, out)
            self.assertEqual(headers.get("Cache-Control"), "no-store")
            self.assertEqual((out["url"], out["user_code"], out["state"]), ("https://login.example/x", "WDJB-MJHT", "signing-in"))
            handle = out["handle"]
            for _ in range(200):
                st, s, _h = self.call("GET", "/api/setup/hoster/" + handle)
                if s["state"] in ("listed", "failed"):
                    break
                time.sleep(0.1)
        self.assertEqual((s["state"], s["error"]), ("listed", ""), s)
        self.assertEqual(s["servers"], [{"id": 7, "name": "crumble", "address": "203.0.113.9"}])
        self.assertNotIn("token", json.dumps(s))                                  # the login stays on the machine
        self.assertNotIn(self.c.setup_code(), json.dumps(s))
        self.assertEqual(self.call("GET", "/api/setup/hoster/made-up")[0], 404)
        answers = {"master_where": "netcup", "provider_server": 7, "master_address": "203.0.113.9"}
        st, out, _h = self.setup(answers, public, hoster="made-up")
        self.assertIn("sign in there again", out["error"])
        self.assertTrue(self.c.fresh())
        st, out, _h = self.setup(answers, public, hoster=handle)
        self.assertEqual(st, 200, out)
        import yaml
        fleet = yaml.safe_load(util.read_text(os.path.join(self.dir, "fleet.yaml")))
        master = next(h for h in fleet["hosts"].values() if "master" in h)
        self.assertEqual(master["vps"], {"provider": "netcup", "server": 7})
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "secrets", "netcup.token")))   # sealed with the others


@unittest.skipUnless(_have_web() and have("openssl"), "fastapi, uvicorn or openssl not installed")
class TestStarterFingerprint(StoreBase):
    """The starter's screen: the first 8 pairs of the page certificate's SHA-256 for a person, all of it in
    the QR code for the Kiwi app (https://ADDR/#fp=<64 hex>), and both are the certificate the page serves."""

    def test_the_qr_code_carries_the_certificate_the_page_serves(self):
        import uvicorn
        from kiwiserver import web
        key, cert, fp = web.self_signed(os.path.join(self.tmp, "tls"))
        said = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256"],
                              capture_output=True, text=True).stdout.strip().split("=", 1)[-1]
        self.assertEqual(fp, said)                                                 # as openssl and a browser show it
        # the certificate the page serves, as serve() serves it: the files the fingerprint was said of
        port = remote.free_port()
        server = uvicorn.Server(uvicorn.Config(web.redirect_app(8743), host="127.0.0.1", port=port, log_level="error",
                                               ssl_keyfile=key, ssl_certfile=cert))
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        self.addCleanup(lambda: (setattr(server, "should_exit", True), t.join(5)))
        for _ in range(600):
            if server.started:
                break
            time.sleep(0.05)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, ctx.wrap_socket(raw) as tls:
            served = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
        self.assertEqual(served, fp.replace(":", "").lower())
        # the screen script, with the machine's tools stood in for: what it shows and what its QR code holds
        fake, issue = os.path.join(self.tmp, "fake"), os.path.join(self.tmp, "issue", "50-kiwi.issue")
        tools = {
            "systemctl": 'case "$1" in show) echo inv1 ;; *) exit 0 ;; esac',
            "journalctl": 'echo "serving /fleet/fleet.yaml on https://0.0.0.0:8743 (http://0.0.0.0:8740 sends the browser '
                          'there). Its page\'s certificate: %s"; echo "no network here yet: the page sets one up. Its setup '
                          'code: abcd-1234"' % fp,
            "ip": 'echo "192.0.2.1 via 192.168.1.1 dev eth0 src 192.168.1.57 uid 0"',
            "cryptsetup": "exit 1",
            "podman": 'eval "url=\\${$#}"; echo "QR[$url]"',
            "sleep": 'kill -TERM "$PPID"',
        }
        for name, body in tools.items():
            write(os.path.join(fake, name), "#!/bin/bash\n%s\n" % body)
            os.chmod(os.path.join(fake, name), 0o755)
        script = os.path.join(self.tmp, "screen.sh")
        write(script, starter.screen_script().replace(starter.ISSUE, issue))
        subprocess.run(["bash", script], env=dict(os.environ, PATH=fake + os.pathsep + os.environ["PATH"]),
                       capture_output=True, text=True, timeout=60)
        shown = util.read_text(issue)
        self.assertIn("QR[https://192.168.1.57/#fp=%s]" % served, shown)
        self.assertIn("It is the right one when it begins %s" % ":".join(fp.split(":")[:8]), shown)
        self.assertIn("Setup code: abcd-1234", shown)
        self.assertEqual(len(re.search(r"#fp=([0-9a-f]+)\]", shown).group(1)), 64)


if __name__ == "__main__":
    unittest.main()
