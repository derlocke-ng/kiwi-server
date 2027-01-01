"""The first-run setup for the Kiwi app: GET/POST /api/setup and the hosting provider's sign-in under
/api/setup/hoster, on a machine with nothing on it. The page's questions and the page's code path, as JSON;
the phone's controller key becomes the secret store's first controller (docs/design/starter.md, From the
Kiwi app). And the starter's QR code: the page certificate's whole SHA-256, which the app pins."""
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import FakeNetcup, StoreBase, _have_web, have, needs_setup_keys, serve_app, write  # noqa: E402
from kiwiserver import rotate, config, control as controlmod, modules as modmod, roles as rolesmod, starter, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PW = "a long enough password"
# a VPN provider's key, its pre-shared key and the offsite password, as the questions take them (made up); the
# password with spaces at both ends: kept as typed; the key with blanks around it: a key is letters and digits, they go
KEY, PSK, OFFSITE = "eXhpdC1rZXktb2YtYS10ZXN0LW5ldHdvcmstb25seQ=", "cHJlLXNoYXJlZC1rZXktb2YtYS10ZXN0LW5ldHdvcms=", " offsite pass "
SECRET_ANSWERS = {"exit": "airvpn", "exit_key": " %s " % KEY, "exit_psk": PSK, "exit_address": "10.66.1.2/32", "backup": "outside",
                  "backup_url": "sftp://u12345.example.org:23/kiwi", "backup_user": "u12345", "backup_password": OFFSITE}
CLASSIC = {"master_where": "vps", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.1.0/24",
           "lan_gateway": "192.168.1.1", "nodes": [{"preset": "cloud", "address": "192.168.1.30"}]}


@unittest.skipUnless(_have_web(), "fastapi or uvicorn not installed")
class TestFirstRunApi(StoreBase):
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", "print('ran')"])
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port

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

    def closed(self):
        """(status, error) of each setup route, as docs/control-reference.md says them: 409 once there is no first run here."""
        _secret, public = store.keygen(False)
        said = [self.call("GET", "/api/setup"), self.setup(None, public),
                self.call("POST", "/api/setup/hoster", {"code": self.c.setup_code(), "hoster": "netcup"}),
                self.call("GET", "/api/setup/hoster/x")]
        return [(st, out.get("error") if isinstance(out, dict) else out) for st, out, _h in said]

    def kept_in_the_store(self, recovery):
        """The answers' passwords and keys are in the secret store as typed and in no fleet data: each file decrypted on
        its own with the recovery key, right after the first run (not through the open copy); and after the store was
        closed and opened again, the machines' settings resolve to them."""
        fleet = store.decrypt_file(recovery, os.path.join(self.dir, "fleet.yaml.age")).decode()
        for value in (KEY, PSK, OFFSITE.strip()):
            self.assertNotIn(value, fleet)
        with tarfile.open(fileobj=io.BytesIO(store.decrypt_file(recovery, os.path.join(self.dir, "secrets.age")))) as tar:
            pins = json.loads(tar.extractfile("pins.json").read())
        wanted = [("backup-server/offsite_password", OFFSITE), ("vpn-client/wireguard_preshared_key", PSK),
                  ("vpn-client/wireguard_private_key", KEY)]
        self.assertEqual(sorted((k.split("/", 1)[1], v) for k, v in pins.items() if v in (KEY, PSK, OFFSITE)), wanted)
        self.c.lock_store()
        self.assertTrue(self.c.login(PW))
        fleet, ms, roles, got = config.Fleet.load(self.c.fleet_path), modmod.discover(), rolesmod.discover(), []
        for h in fleet.hosts.values():
            rolesmod.resolve_settings(roles[h.role], h, ms)
            got += [("%s/%s" % (m, k), v) for m, vals in h.module_settings.items() for k, v in vals.items() if v in (KEY, PSK, OFFSITE)]
        self.assertEqual(sorted(got), wanted)

    @needs_setup_keys
    def test_the_answers_passwords_go_into_the_store_from_the_phone(self):
        """The first run kept the VPN provider's keys and the offsite password in the fleet data, which every controller
        of the network gets (two reviews of #1296, Dec 2026); the page and the phone cut spaces off the password."""
        _secret, public = store.keygen(False)
        st, out, _h = self.setup(SECRET_ANSWERS, public)
        self.assertEqual(st, 200, out)
        self.kept_in_the_store(out["recovery_key"])

    @needs_setup_keys
    def test_the_answers_passwords_go_into_the_store_from_the_page(self):
        form = {"master_where": "vps", "master_address": "203.0.113.7", "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1",
                "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30", "code": self.c.setup_code(), "password": PW, "again": PW}
        body = self.page(dict(form, **SECRET_ANSWERS))
        self.kept_in_the_store(re.search(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+", body).group(0))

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
        self.assertEqual(next(iter(qs)), "network_label")
        self.assertFalse(qs["network_label"].get("advanced"))
        self.assertTrue(qs["domain"]["advanced"])
        self.assertIn(".internal", qs["domain"]["help"])
        self.assertIn("home", qs["domain"]["help"])
        from kiwiserver import store as storemod
        self.assertEqual(qs["store_keys"]["default"], "combined" if storemod.pq_possible() else "classic")   # (hybrid: the default, 12 Dec 2026)
        self.assertFalse(qs["lan_subnet"]["advanced"])
        self.assertTrue(qs["lan_subnet"]["help"].startswith("Check that it is your site's."))
        self.assertEqual(qs["exit_key"]["secret"], True)
        text = json.dumps(out)
        self.assertNotIn(self.c.setup_code(), text)
        self.assertNotIn("AGE-SECRET-KEY", text)
        self.assertEqual(self.call("GET", "/api/v1/setup")[0], 200)                 # the versioned name too

    def test_the_vpn_providers_stand_under_a_heading_of_their_own(self):
        """Eleven ways to the Internet in a row were too many for a first network (Kiwi's session, 16 Dec 2026): the two that
        need no account come first, the providers follow under one heading. The values stay as they were."""
        _st, got, _h = self.call("GET", "/api/setup")
        ways = next(q for st in got["steps"] for q in st["questions"] if q["id"] == "exit")["options"]
        self.assertEqual([o["value"] for o in ways if "group" not in o], ["direct", "riseup"])
        self.assertEqual({o["group"] for o in ways[2:]}, {"Through a VPN provider (more private; needs an account there)"})
        self.assertEqual([(o["value"], o["short"]) for o in ways[2:4]], [("mullvad", "Mullvad"), ("protonvpn", "Proton VPN")])
        with urllib.request.urlopen(self.url + "/setup") as r:
            body = r.read().decode()
        select = body[body.index('name="exit"'):]
        select = select[:select.index("</select>")]
        self.assertLess(select.index('value="direct"'), select.index("<optgroup"))
        self.assertEqual(select.count("<optgroup"), 1)
        self.assertIn(">Mullvad</option>", select)

    @needs_setup_keys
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
        self.assertEqual(out["network"]["control_url"], "https://control.home")
        self.assertEqual(out["network"]["domain"], "home")

    def test_three_slow_fetches_leave_the_page_to_the_others(self):
        """Each waits in one of the server's 40 threads for a machine or host that does not answer: with all of them taken the page
        answered nobody."""
        go, inside, got = threading.Event(), threading.Semaphore(0), []

        def slow(*_a, **_k):
            inside.release()
            go.wait(30)
            raise KiwiError("it does not answer")
        body = {"code": self.c.setup_code(), "machine": "10.0.0.9", "recovery": "x", "password": PW, "controller_name": "phone",
                "controller_key": "age1x"}
        with mock.patch.object(self.c, "restore_from", slow), mock.patch.object(self.c, "restore_offsite", slow):
            threads = [threading.Thread(target=lambda: got.append(self.call("POST", "/api/setup/fetch", body))) for _ in range(3)]
            for t in threads:
                t.start()
            try:
                self.assertTrue(all(inside.acquire(timeout=20) for _ in threads))
                st, out, _h = self.call("POST", "/api/setup/fetch", body)
                self.assertEqual((st, out["reason"]), (400, "setup-busy"), out)
                st, out, _h = self.call("POST", "/api/setup/offsite", dict(body, url="https://dav.example.org/kiwi", user="me", again=PW))
                self.assertEqual((st, out["reason"]), (400, "setup-busy"), out)
            finally:
                go.set()
                for t in threads:
                    t.join(30)
            self.assertEqual([(st, out["reason"]) for st, out, _h in got], [(400, "")] * 3, got)
            self.assertEqual(self.call("POST", "/api/setup/fetch", body)[1]["reason"], "")      # (and there is room again)

    @needs_setup_keys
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
        self.assertIn("inside a local network", out["wrong"]["master_address"])          # setup.check's words
        self.assertEqual(out["error"], out["wrong"]["master_address"])
        st, out, _h = self.setup(None, public, name="control")
        self.assertIn("one of the secret store's own keys", out["wrong"]["controller.name"])
        st, out, _h = self.setup(None, "age1nonsense")
        self.assertIn("not an age public key", out["wrong"]["controller.key"])
        st, out, _h = self.call("POST", "/api/setup", {"code": self.c.setup_code(), "answers": CLASSIC, "password": "short",
                                                      "controller": {"name": "phone", "key": public}})
        self.assertIn("12 characters", out["wrong"]["password"])
        if pq_public:                                   # a key of the other kind than chosen: refused before anything is made
            st, out, _h = self.setup({"store_keys": "classic"}, pq_public)
            self.assertEqual(st, 400)
            self.assertIn("hybrid", out["wrong"]["controller.key"])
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
        self.assertEqual(set(out), {"recovery_key", "token", "network", "error"})
        self.assertEqual(out["error"], "")
        self.assertRegex(out["recovery_key"], r"^AGE-SECRET-KEY-1[0-9A-Z]+$")
        self.assertFalse(self.c.fresh())
        self.assertEqual([n for n, _k in self.c.store.ways()], ["recovery", "control", "phone"])
        self.assertEqual(dict(self.c.store.ways())["phone"], public)
        self.assertFalse(self.c.store.pq())
        on_disk = sorted(n for n in os.listdir(self.dir) if n != ".push.lock" and not os.path.islink(os.path.join(self.dir, n)))
        self.assertEqual(on_disk, ["control", "fleet.yaml.age", "secrets.age", "secrets.recipients"])
        # the phone's key opens the secret store and the fleet file: it manages the network at once
        self.assertIn(b"hosts:", store.decrypt_file(secret, os.path.join(self.dir, "fleet.yaml.age")))
        self.assertTrue(store.Store(self.dir)._decrypt(secret))
        st, ctl, _h = self.call("GET", "/api/controllers", headers={"Authorization": "Bearer " + out["token"]})
        # the Controllers place as Kiwi draws it says who it is (backlog 142): the phone's key, and no page login to end
        st, place, _h = self.call("GET", "/controllers", headers={"Authorization": "Bearer " + out["token"], "Accept": "application/json"})
        said = json.dumps(place)
        self.assertEqual(st, 200)
        self.assertIn("logged in with its controller key", said)
        self.assertIn("this controller", said)
        self.assertNotIn("logged in with the network password", said)
        self.assertNotIn('"logout"', said)
        self.assertEqual(st, 200, ctl)
        self.assertEqual([r["name"] for r in ctl["controllers"] if r["me"]], ["phone"])
        self.assertEqual([(r["kind"], r["words"]) for r in ctl["controllers"] if r["me"]], [("phone", "Kiwi")])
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
        self.assertEqual(self.closed(), [(409, "this machine has a network already: log in")] * 4)
        self.c.lock_store()
        self.assertTrue(self.c.login(PW))

    @needs_setup_keys
    def test_the_new_network_trusts_its_ssh_ca(self):
        """The second review of the SSH logins, 2: the first run made the SSH CA's key and not the line that says ssh may
        believe it (sshca.trust), so a machine's host certificate counted for nothing at an address it was not known at."""
        _secret, public = store.keygen(False)
        st, out, _h = self.setup(None, public)
        self.assertEqual(st, 200, out)
        secrets = os.path.join(self.dir, "secrets")
        with open(os.path.join(secrets, "known_hosts")) as fh, open(os.path.join(secrets, "ssh_ca.pub")) as pub:
            line = fh.read().strip().split(" ", 2)
            self.assertEqual((line[0], line[2]), ("@cert-authority", pub.read().strip()))
        self.assertIn("*.home", line[1].split(","))
        self.assertIn("192.168.1.30", line[1].split(","))
        # and it is in the secret store: there after the store was closed and opened again
        self.c.lock_store()
        self.assertFalse(os.path.exists(os.path.join(secrets, "known_hosts")))
        self.assertTrue(self.c.login(PW))
        with open(os.path.join(secrets, "known_hosts")) as fh:
            self.assertTrue(fh.read().startswith("@cert-authority "))

    @unittest.skipUnless(have("ssh-keygen"), "ssh-keygen not installed")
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

    def test_the_setup_code_has_twelve_characters_however_it_is_typed_and_a_stick_from_before_shows_its_eight(self):
        code = self.c.setup_code()
        self.assertRegex(code, r"^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$")
        for typed in (code, " %s " % code.upper(), code.replace("-", ""), code.replace("-", " "), code.replace("-", ".")):
            self.assertTrue(self.c.setup_code_ok(typed), typed)
            self.assertEqual(controlmod.join_mac(typed, "x"), controlmod.join_mac(code, "x"))
        for wrong in (code[:-1], code[:9], "", None, "-", code + "a"):
            self.assertFalse(self.c.setup_code_ok(wrong, address=str(wrong)), wrong)
        for env, want in (({"KIWI_STARTER": "1"}, r"^[0-9a-f]{4}-[0-9a-f]{4}$"), ({"KIWI_STARTER": "1", "KIWI_LONG_CODE": "1"}, r"^(\S{4}-){2}\S{4}$")):
            self.c._setup_code = None
            with mock.patch.dict(os.environ, env):
                self.assertRegex(self.c.setup_code(), want)

    @needs_setup_keys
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

    def test_first_run_waits_for_the_login_address(self):
        ready = {"state": "signing-in", "url": "https://login.example/x", "user_code": "WDJB-MJHT"}
        with mock.patch.object(self.c, "hoster_start", return_value="mine"), mock.patch.object(self.c, "hoster_state", side_effect=[{"state": "starting"}, ready]):
            st, out, _h = self.call("POST", "/api/setup/hoster", {"code": self.c.setup_code(), "hoster": "netcup"})
        self.assertEqual((st, out), (200, dict(ready, handle="mine", error="")))

    @needs_setup_keys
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
            self.assertEqual((out["url"], out["user_code"]), ("https://login.example/x", "WDJB-MJHT"))
            handle = out["handle"]
            for _ in range(200):
                st, s, _h = self.call("GET", "/api/setup/hoster/" + handle)
                if s["state"] in ("listed", "failed"):
                    break
                time.sleep(0.1)
        self.assertEqual((s["state"], s["error"]), ("listed", ""), s)
        self.assertEqual((s["url"], s["user_code"]), ("https://login.example/x", "WDJB-MJHT"))
        self.assertEqual(s["servers"], [{"id": 7, "name": "crumble", "address": "203.0.113.9"}])
        self.assertNotIn("token", json.dumps(s))                                  # the login stays on the machine
        self.assertNotIn(self.c.setup_code(), json.dumps(s))
        self.assertEqual(self.call("GET", "/api/setup/hoster/made-up")[0], 404)
        answers = {"master_where": "netcup", "provider_server": 7, "master_address": "203.0.113.9"}
        st, out, _h = self.setup(answers, public, hoster="made-up")
        self.assertIn("log in there again", out["error"])
        self.assertTrue(self.c.fresh())
        st, out, _h = self.setup(answers, public, hoster=handle)
        self.assertEqual(st, 200, out)
        import yaml
        fleet = yaml.safe_load(util.read_text(os.path.join(self.dir, "fleet.yaml")))
        master = next(h for h in fleet["hosts"].values() if "master" in h)
        self.assertEqual(master["vps"], {"provider": "netcup", "server": 7})
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "secrets", "netcup.token")))   # sealed with the others
        st, out, _h = self.call("GET", "/api/setup/hoster/" + handle)          # the sign-in's state is over too
        self.assertEqual((st, out), (409, {"error": "this machine has a network already: log in"}))

    # ---- the network is made: the recovery key goes back, whatever fails after that ----------------
    @needs_setup_keys
    def test_the_recovery_key_comes_back_when_the_networks_details_fail(self):
        _secret, public = store.keygen(False)
        with mock.patch.object(self.c, "first_network", side_effect=OSError("the fleet file went away")):
            st, out, headers = self.setup(None, public)
        self.assertEqual(st, 200, out)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertRegex(out["recovery_key"], r"^AGE-SECRET-KEY-1[0-9A-Z]+$")
        self.assertIsNone(out["network"])
        self.assertTrue(out["token"])
        self.assertIn("Write down the recovery key now", out["error"])
        self.assertIn("log in on the control page with the password", out["error"])
        self.assertNotIn("fleet file", out["error"])                              # what to do, not what broke
        self.assertFalse(self.c.fresh())
        self.assertEqual(self.setup(None, public)[0], 409)                         # a retry: the network is there
        self.c.lock_store()
        self.assertTrue(self.c.login(PW))

    @needs_setup_keys
    def test_the_recovery_key_comes_back_when_the_token_fails(self):
        _secret, public = store.keygen(False)
        with mock.patch.object(self.c, "controller_token", side_effect=KeyError("phone")):
            st, out, _h = self.setup(None, public)
        self.assertEqual(st, 200, out)
        self.assertRegex(out["recovery_key"], r"^AGE-SECRET-KEY-1[0-9A-Z]+$")
        self.assertIsNone(out["token"])
        self.assertEqual(out["network"]["domain"], "home")
        self.assertIn("log in on the control page with the password", out["error"])
        self.assertEqual([n for n, _k in self.c.store.ways()], ["recovery", "control", "phone"])

    @needs_setup_keys
    def test_the_recovery_key_comes_back_when_the_login_after_it_fails(self):
        _secret, public = store.keygen(False)
        with mock.patch.object(self.c, "login", side_effect=OSError("No space left on device")):
            st, out, _h = self.setup(None, public)
        self.assertEqual(st, 200, out)
        self.assertRegex(out["recovery_key"], r"^AGE-SECRET-KEY-1[0-9A-Z]+$")
        self.assertFalse(self.c.fresh())
        self.assertTrue(self.c.login(PW))                                          # the page's login, later

    # ---- a take-in by another network's control node and a first run here: one of the two -----------
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEdz2mt5tnUD kiwi-fleet"

    def starter(self):
        """This machine as a starter (KIWI_STARTER=1); the questions find no address of its own, so the
        machines of CLASSIC stand as they are."""
        from kiwiserver import setup as setupmod
        real = setupmod.detect

        def detect(probe=True):
            return {k: v for k, v in real(probe=False).items() if k != "this"}
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(setupmod, "detect", detect))
        stack.enter_context(mock.patch.dict(os.environ, {"KIWI_STARTER": "1"}))
        return stack

    def take_in(self, said, network="home", nonce="ab" * 16):
        """A thread that takes this starter in as a control node does (Control.join_as_starter): the proof
        of the code, never the code. What it gave, or why not, lands in `said`."""
        mac = controlmod.join_mac(self.c.setup_code(), "kiwi-join-1", nonce, network, self.KEY)

        def run():
            try:
                said.append(self.c.join_as_starter(nonce, mac, self.KEY, network, "192.168.1.2"))
            except util.KiwiError as e:
                said.append(str(e))
        return threading.Thread(target=run)

    @needs_setup_keys
    def test_a_first_run_is_refused_while_a_take_in_is_under_way(self):
        _secret, public = store.keygen(False)
        inside, go, said, ran = threading.Event(), threading.Event(), [], []
        real_run = subprocess.run

        def ssh(argv, *a, **kw):                    # the slow step: the starter key lets the control node's key in
            if argv[0] != "ssh":
                return real_run(argv, *a, **kw)
            ran.append(argv)
            inside.set()
            go.wait(30)
            return subprocess.CompletedProcess(argv, 255, "", "Connection refused")
        with self.starter(), mock.patch.object(controlmod.subprocess, "run", ssh):
            t = self.take_in(said)
            t.start()
            self.assertTrue(inside.wait(10))
            self.assertEqual(self.c.joined(), "home")                                 # marked before the slow step
            again = []
            second = self.take_in(again, network="other")
            second.start()
            second.join(10)
            self.assertEqual(again, ["this machine is being adopted into home already"])
            # every first run: the API's, the page's, and one that got past the API's check just before
            self.assertEqual(self.closed(), [(409, "this machine is being taken into home")] * 4)
            body = self.page(dict({k: v for k, v in CLASSIC.items() if k != "nodes"}, **{
                "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30"}, password=PW, again=PW, code=self.c.setup_code()))
            self.assertIn("this machine is being adopted into home", body)
            for run in (lambda: self.c.first_run(self.c.setup_code(), PW, dict(CLASSIC), "127.0.0.1"),
                        lambda: self.c.restore_run(self.c.setup_code(), PW, b"copy", "AGE-SECRET-KEY-1X", "127.0.0.1")):
                with self.assertRaises(util.KiwiError) as e:
                    run()
                self.assertEqual(str(e.exception), "this machine is being adopted into home")
            self.nothing_made()
            go.set()
            t.join(30)
        self.assertEqual(said, ["this machine could not add the SSH key: Connection refused"])
        self.assertEqual(len(ran), 1)
        self.assertEqual(self.c.joined(), "")                                          # it failed: the mark is gone
        with self.starter():
            st, out, _h = self.setup(None, public)
        self.assertEqual(st, 200, out)

    @needs_setup_keys
    def test_a_first_run_that_stopped_while_it_wrote_its_files_is_made_again(self):
        """A full disk or a power cut between two of its files: the page asked for a password that opened nothing, and nobody had seen
        the recovery key."""
        real_write, real_unlink = util.write_bytes, os.unlink
        names = ("salt", store.RECIPIENTS, store.FILE, "fleet.yaml.age", controlmod.FIRST_RUN)
        full = []
        with mock.patch.object(self.c, "first_run", side_effect=lambda code, pw, answers, *_a: full.append(answers) or ("", "")):
            self.setup(None, store.keygen(False)[1])        # (the answers as the page and the API complete them)
        run = lambda: self.c.first_run(self.c.setup_code(), PW, copy.deepcopy(full[0]), "127.0.0.1")     # noqa: E731
        for stop in names:
            def no_room(path, *a, stop=stop, **kw):
                if os.path.basename(path) == stop and os.path.dirname(path) in (self.c.fleet_dir, self.c.dir):
                    raise OSError(28, "No space left on device")
                return (real_unlink if stop == controlmod.FIRST_RUN else real_write)(path, *a, **kw)
            where = (controlmod.os, "unlink") if stop == controlmod.FIRST_RUN else (controlmod.util, "write_bytes")
            with self.subTest(stop=stop):
                with mock.patch.object(*where, no_room), self.assertRaises(OSError):
                    run()
                self.c = controlmod.Control(self.c.fleet_path, run_dir=self.c.run)          # (it starts again)
                self.assertTrue(self.c.fresh())
        recovery, session = run()
        self.assertTrue(session and recovery.startswith("AGE-SECRET-KEY-"))
        self.assertFalse(self.c.fresh())
        self.assertFalse(os.path.exists(os.path.join(self.c.fleet_dir, controlmod.FIRST_RUN)))
        # a new CA or WireGuard key waits for no machine that was never installed
        fleet = config.Fleet.load(self.c.fleet_path)
        self.assertTrue(fleet.hosts)
        self.assertEqual(rotate.agents_seen(self.c._seen_path(), fleet, 1000.0), [])
        # a record that came back does not open a network that is not the one it names
        util.write_text(os.path.join(self.c.fleet_dir, controlmod.FIRST_RUN), json.dumps({store.FILE: "0" * 64, "fleet.yaml.age": "0" * 64}))
        self.assertFalse(self.c.fresh())

    @needs_setup_keys
    def test_a_take_in_waits_for_a_first_run_under_way_and_is_refused(self):
        _secret, public = store.keygen(False)
        inside, go, said, got, ran = threading.Event(), threading.Event(), [], [], []
        real_ca, real_run = controlmod._first_ca, subprocess.run

        def slow_ca(*a, **kw):                      # the first run, in the middle of making the network
            inside.set()
            go.wait(30)
            return real_ca(*a, **kw)
        with self.starter(), mock.patch.object(controlmod, "_first_ca", slow_ca), \
                mock.patch.object(controlmod.subprocess, "run",
                                  lambda argv, *a, **kw: ran.append(argv) if argv[0] == "ssh" else real_run(argv, *a, **kw)):
            first = threading.Thread(target=lambda: got.append(self.setup(None, public)))
            first.start()
            self.assertTrue(inside.wait(30))
            t = self.take_in(said)
            t.start()
            t.join(0.5)
            self.assertTrue(t.is_alive())                                              # it waits for the first run
            go.set()
            first.join(60)
            t.join(30)
        self.assertEqual(got[0][0], 200, got)
        self.assertEqual(said, ["this machine is no starter stick waiting to be adopted"])
        self.assertEqual((ran, self.c.joined()), ([], ""))


def b64url(hex_digest):
    """The #fp of the starter's QR code: the SHA-256's 32 bytes in base64url without padding, 43 characters."""
    return base64.urlsafe_b64encode(bytes.fromhex(hex_digest)).rstrip(b"=").decode()


def run_screen(tmp, fp, address="192.168.1.57", encrypted=False, qr_code=False, code="abcd-efgh-2345"):
    """The starter's screen script once, with the machine's tools stood in for: (the issue file it wrote,
    the URLs it put into QR codes). `qr_code`: the real QR code (kiwi-server's, as the control image has
    it), else QR[url] on one line. An empty `fp`, `address` or `code`: the machine does not know it yet."""
    fake, issue = os.path.join(tmp, "fake"), os.path.join(tmp, "issue", "50-kiwi.issue")
    urls = os.path.join(tmp, "qr-urls")
    lib = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib")
    tools = {
        "systemctl": 'case "$1" in show) echo inv1 ;; *) exit 0 ;; esac',
        "journalctl": 'echo "serving /fleet/fleet.yaml on https://0.0.0.0:8743 (http://0.0.0.0:8740 sends the browser '
                      'there). Its page\'s certificate: %s"; echo "no network here yet: the page sets one up. Its setup '
                      'code: %s"' % (fp, code),
        "ip": 'echo "192.0.2.1 via 192.168.1.1 dev eth0 src %s uid 0"' % address if address else "exit 0",
        "cryptsetup": "exit %d" % (0 if encrypted else 1),
        # podman exec kn-control python3 -c CODE URL
        "podman": 'eval "url=\\${$#}"; printf "%%s\\n" "$url" >> %s; ' % urls
                  + ('shift 2; PYTHONPATH=%s exec "$@"' % lib if qr_code else 'echo "QR[$url]"'),
        "sleep": 'kill -TERM "$PPID"',
    }
    for name, body in tools.items():
        write(os.path.join(fake, name), "#!/bin/bash\n%s\n" % body)
        os.chmod(os.path.join(fake, name), 0o755)
    script = os.path.join(tmp, "screen.sh")
    write(script, starter.screen_script().replace(starter.ISSUE, issue))
    subprocess.run(["bash", script], env=dict(os.environ, PATH=fake + os.pathsep + os.environ["PATH"]),
                   capture_output=True, text=True, timeout=60)
    return util.read_text(issue), util.read_text(urls).split() if os.path.exists(urls) else []


@unittest.skipUnless(_have_web() and have("openssl"), "fastapi, uvicorn or openssl not installed")
class TestStarterFingerprint(StoreBase):
    """The starter's screen: the first 8 pairs of the page certificate's SHA-256 for a person, all of it in
    the QR code for the Kiwi app (https://ADDR/#fp=<43 characters base64url>), and both are the certificate
    the page serves."""

    def test_the_qr_code_carries_the_certificate_the_page_serves(self):
        from kiwiserver import web
        key, cert, fp = web.self_signed(os.path.join(self.tmp, "tls"))
        said = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256"],
                              capture_output=True, text=True).stdout.strip().split("=", 1)[-1]
        self.assertEqual(fp, said)                                                 # as openssl and a browser show it
        # the certificate the page serves, as serve() serves it: the files the fingerprint was said of
        _server, port = serve_app(self, web.redirect_app(8743), log_level="error", ssl_keyfile=key, ssl_certfile=cert)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, ctx.wrap_socket(raw) as tls:
            served = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
        self.assertEqual(served, fp.replace(":", "").lower())
        # the screen script: what it shows and what its QR code holds
        shown, urls = run_screen(self.tmp, fp)
        self.assertEqual(urls, ["https://192.168.1.57/#fp=%s" % b64url(served)])
        self.assertIn("QR[https://192.168.1.57/#fp=%s]" % b64url(served), shown)
        self.assertRegex(urls[0], r"#fp=[A-Za-z0-9_-]{43}$")                       # base64url, no padding
        # what the Kiwi app does with it: the 32 bytes back, compared with the certificate it is served
        fp_text = urls[0].split("#fp=", 1)[1]
        self.assertEqual(base64.urlsafe_b64decode(fp_text + "="), bytes.fromhex(served))
        self.assertIn("the SHA-256 fingerprint begins %s" % ":".join(fp.split(":")[:8]), shown)
        self.assertIn("Setup code: abcd-efgh-2345", shown)


class TestStarterScreen(StoreBase):
    """The starter's screen on a console of 80 x 24 (a serial console; a VGA text screen has 25 lines): agetty
    shows a blank line, the issue files and the login prompt, and only the last 24 lines stay. The whole QR code,
    the address, the fingerprint and the setup code are among them; no line wraps."""
    FP = ":".join("%02X" % b for b in hashlib.sha256(b"the page's certificate").digest())
    ANSI = re.compile(r"\x1b\[[0-9;]*m")

    def console(self, shown):
        """The console's lines as agetty leaves them: its blank line, the issue, the login prompt."""
        return [""] + shown.split("\n")[:-1] + ["kiwi login: "]

    def test_everything_that_matters_fits_on_24_lines(self):
        from kiwiserver import qr
        hexed = self.FP.replace(":", "").lower()
        for address in ("192.168.100.200", "10.0.0.5"):
            for encrypted in (True, False):
                with self.subTest(address=address, encrypted=encrypted):
                    tmp = os.path.join(self.tmp, "%s-%s" % (address, encrypted))
                    shown, urls = run_screen(tmp, self.FP, address, encrypted, qr_code=True)
                    url = "https://%s/#fp=%s" % (address, b64url(hexed))
                    self.assertEqual(urls, [url])
                    block = qr.text_blocks(url).split("\n")
                    self.assertEqual(len(block), 19)                                    # version 4: 33 modules + the border
                    lines = self.console(shown)
                    at = lines.index(block[0])
                    self.assertEqual(lines[at:at + len(block)], block)                  # the real QR code, whole
                    last = lines[-24:]
                    self.assertIn(block[0], last)                                       # its top row is still on the screen
                    self.assertEqual(len(lines) - at, 24, lines[at:])                   # the QR code to the prompt: 24 lines
                    after = "\n".join(lines[at + len(block):])
                    self.assertIn("Scan with the Kiwi app, or open https://kiwi.local or https://%s\n" % address, after)
                    self.assertIn("the SHA-256 fingerprint begins %s\n" % ":".join(self.FP.split(":")[:8]), after)
                    self.assertIn("Setup code: abcd-efgh-2345\n", after)
                    for line in lines:
                        self.assertLess(len(self.ANSI.sub("", line)), 80, line)         # none wraps on 80 columns
        # the longest address there is still makes a QR code of version 4 (19 lines); 64 hex digits made it 5 (21)
        self.assertEqual(qr.version_for(len("https://255.255.255.255/#fp=" + b64url(hexed))), 4)
        self.assertEqual(qr.version_for(len("https://10.0.0.5/#fp=" + hexed)), 5)

    def test_without_an_address_a_code_or_a_fingerprint_no_line_wraps(self):
        for case, fp, address, code, urls_made, says in (
                ("no address", self.FP, "", "abcd-efgh-2345", [], "is the network cable in?"),
                ("no code", self.FP, "192.168.100.200", "", [], "on a phone or computer in this local network."),
                ("no fingerprint", "", "192.168.100.200", "abcd-efgh-2345", ["https://192.168.100.200/"], "Setup code: abcd-efgh-2345")):
            with self.subTest(case):
                shown, urls = run_screen(os.path.join(self.tmp, case.replace(" ", "-")), fp, address, code=code)
                self.assertEqual(urls, urls_made)
                self.assertIn(says, shown)
                for line in shown.split("\n"):
                    self.assertLess(len(self.ANSI.sub("", line)), 80, line)


if __name__ == "__main__":
    unittest.main()
