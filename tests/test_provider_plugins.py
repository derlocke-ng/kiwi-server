"""The hosting providers of kiwi-providers (providers/): how they are loaded, asked and shown. No company is ever asked: the
programs talk to a stand-in on this machine, or are stand-ins themselves."""
import ast
import contextlib
import html
import http.server
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import addflow, cli, config, providers, setup, store, ui, util  # noqa: E402
import kiwi_test  # noqa: E402
import test_api_provision as provision  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
from test_names import FLEET  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SECRET = "very-private-value"
SHIPPED = {"aws": "Amazon EC2", "contabo": "Contabo", "digitalocean": "DigitalOcean", "hetzner": "Hetzner Cloud", "ionos": "IONOS Cloud"}
NETWORK = FLEET.replace("    role: master", "    role: master\n    vps: {provider: pear, server: '7'}")
YAML = """name: pear
title: Pear Hosting
version: 0.1.0
kind: hosting
status: %s
sign_in: keys
fields: [{"key": "token", "title": "Project token", "secret": true, "help": "Made in the panel."}, {"key": "user", "title": "User", "secret": false, "help": "Your login."}]
ids: "[0-9]+"
iso: {"way": "ISO by pigeon", "how": "Send it by pigeon.", "cost": "The pigeon costs extra."}
can: [servers, power, snapshots, rescue, create]
api: []
"""
# What each method answers stands in a file beside it; what it was asked goes into another.
PROGRAM = r'''
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
q = json.loads(sys.stdin.readline())
with open(os.path.join(here, "asked"), "a") as f:
    f.write(json.dumps(dict(q, env=sorted(os.environ), argv=sys.argv[1:], cwd=os.getcwd(), there=os.listdir("."))) + "\n")
for line in json.load(open(os.path.join(here, "answers"))).get(q["do"], [{"ok": None}]):
    print(line if isinstance(line, str) else json.dumps(line), flush=True)
sys.stderr.write("Traceback: " + str(q["token"]))
'''
SERVER = {"id": "7", "name": "west", "addresses": ["203.0.113.7"], "state": "on", "arch": "x86_64", "memory_mb": 4096, "login": "admin",
          "disks": [{"name": "primary", "size_gb": 40, "key": ["7"]}], "raw": {"secret": SECRET}}


def pear(folder, status="untested"):
    """A plug-in of our own in `folder`/pear, loaded as a shipped one."""
    d = os.path.join(folder, "pear")
    os.makedirs(d)
    util.write_text(os.path.join(d, "provider.yaml"), YAML % status)
    util.write_text(os.path.join(d, "provider.py"), PROGRAM)
    util.write_text(os.path.join(d, "answers"), "{}")
    return providers.shipped(folder)["pear"], d


class TestShipped(unittest.TestCase):
    def test_every_shipped_one_loads_and_is_untested(self):
        there = {n for n in os.listdir(os.path.join(ROOT, "providers")) if os.path.isdir(os.path.join(ROOT, "providers", n))}
        self.assertEqual({k: p.name for k, p in providers.shipped().items()}, SHIPPED)
        self.assertEqual(there, set(SHIPPED))
        self.assertEqual(list(providers.hosters()), ["netcup", "aws", "contabo", "digitalocean", "hetzner", "ionos"])
        for name in SHIPPED:
            p = providers.get(name)
            self.assertTrue(p.untested and p.fields)
            # DigitalOcean: no user data for a server that exists (kiwi-providers, digitalocean/README.md)
            self.assertEqual((bool(providers.installs(name)), providers.reinstalls(name)), (name != "digitalocean",) * 2)
            self.assertTrue(p.is_id({"aws": "i-0abc", "ionos": "/".join(["11111111-1111-4111-8111-111111111111"] * 2)}.get(name, "7")))
            self.assertFalse(p.is_id("203.0.113.7") or p.is_id("west"))
        self.assertFalse(providers.get("netcup").untested or providers.get("netcup").fields)

    def test_pinned_by_a_whole_commit_or_a_tag(self):
        pin = re.search(r"^kiwi-providers=(.+)$", util.read_text(os.path.join(ROOT, "VENDORED")), re.M).group(1)
        self.assertRegex(pin, r"^(v\d+\.\d+\.\d+|[0-9a-f]{40})$")

    def test_a_broken_or_planned_folder_is_no_provider(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("odd", "name: odd\n"), ("plum", YAML.replace("name: pear", "name: plum") % "planned"), ("fig", "[")):
                os.makedirs(os.path.join(d, name))
                util.write_text(os.path.join(d, name, "provider.yaml"), text)
            self.assertEqual(providers.shipped(d), {})
        self.assertEqual(providers.shipped("/nowhere"), {})

    def test_hetzner_against_a_stand_in(self):
        asked = []

        class Api(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                asked.append((self.path.partition("?")[0], self.headers.get("Authorization")))
                ok = self.headers.get("Authorization") == "Bearer " + SECRET
                server = {"id": 7, "name": "west", "status": "running", "locked": False, "public_net": {"ipv4": {"ip": "203.0.113.7"}, "ipv6": None}, "private_net": [],
                          "server_type": {"architecture": "x86", "memory": 4, "disk": 40}, "primary_disk_size": 40}
                data = json.dumps({"servers": [server], "meta": {"pagination": {"next_page": None}}} if ok else
                                  {"error": {"code": "unauthorized", "message": "unable to authenticate"}}).encode()
                self.send_response(200 if ok else 401)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=api.serve_forever, kwargs={"poll_interval": .01}, daemon=True).start()
        self.addCleanup(api.server_close)
        self.addCleanup(api.shutdown)
        with tempfile.TemporaryDirectory() as d:
            p = providers.session(providers.get("hetzner"), os.path.join(d, "login"), "http://127.0.0.1:%d" % api.server_port)
            with self.assertRaisesRegex(util.KiwiError, "Hetzner Cloud: .*401.*unable to authenticate") as wrong:
                providers.login(p, None, keys={"token": "another-value"})
            self.assertEqual(wrong.exception.kind, "sign-in")
            self.assertFalse(os.path.exists(p.token_path))
            providers.login(p, None, keys={"token": SECRET})
            self.assertEqual(os.stat(p.token_path).st_mode & 0o777, 0o600)
            self.assertEqual([r["address"] for r in providers.choices(p)], ["203.0.113.7"])
        self.assertEqual({a for _p, a in asked}, {"Bearer " + SECRET, "Bearer another-value"})


class TestLoader(unittest.TestCase):
    def setUp(self):
        kiwi_test.own_network(self)
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.pear, self.folder = pear(tmp)
        self.enterContext(mock.patch.dict(providers.PROVIDERS, pear=self.pear))
        self.path = os.path.join(tmp, "net", "fleet.yaml")
        os.makedirs(os.path.dirname(self.path))
        util.write_text(self.path, NETWORK)
        self.token = os.path.join(tmp, "net", "secrets", "pear.token")
        self.p = providers.session(self.pear, self.token)
        self.p._keep({"token": SECRET, "user": "ann"})

    def answers(self, **what):
        util.write_text(os.path.join(self.folder, "answers"), json.dumps(what))
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(self.folder, "asked"))

    def asked(self):
        return [json.loads(x) for x in util.read_text(os.path.join(self.folder, "asked")).splitlines()]

    def kept(self):
        return json.loads(util.read_text(self.token))["login"]

    def command(self, *args, typed=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf), mock.patch.object(sys, "stdin", io.StringIO(typed or "")):
            rc = cli.main(list(args))
        self.assertNotIn(SECRET, buf.getvalue())
        return rc, buf.getvalue()

    def test_the_login_goes_in_on_standard_input_only(self):
        self.answers(account=[{"ok": "ann"}])
        with mock.patch.dict(os.environ, {"KIWI_PRIVATE": SECRET}):
            self.assertEqual(self.p.account(), "ann")
        (q,) = self.asked()
        self.assertEqual((q["do"], q["token"], q["argv"], q["there"]), ("account", {"token": SECRET, "user": "ann"}, [], []))
        self.assertLessEqual(set(q["env"]), {"PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "LC_CTYPE"})
        self.assertFalse(os.path.exists(q["cwd"]))

    def test_a_renewed_token_is_kept_before_the_call_fails(self):
        self.answers(power=[{"token": {"token": "the-next-value", "user": "ann"}}, {"error": {"kind": "busy", "text": "Busy: %s the-next-value" % SECRET}}])
        with mock.patch.object(store.Store, "exists", return_value=True), mock.patch.object(store.Store, "sync") as sync, \
                self.assertRaisesRegex(util.KiwiError, "Pear Hosting: Busy: … …") as e:
            self.p.power("7", True)
        self.assertEqual(e.exception.kind, "busy")
        self.assertEqual(self.kept()["token"], "the-next-value")
        sync.assert_called_once_with()              # into the sealed store in the same moment
        self.answers(account=[{"ok": "ann"}])
        self.p.account()
        self.assertEqual(self.asked()[0]["token"]["token"], "the-next-value")

    def test_progress_and_odd_answers(self):
        said = []
        self.p._say = said.append
        self.answers(power=[{"say": "waiting with %s" % SECRET}, "no JSON", [1], {"ok": None}], state=[], servers=[{"ok": {"no": "list"}}], find=[{"ok": {"id": 7}}])
        self.p.power("7", False)
        self.assertEqual(said, ["Pear Hosting: waiting with …"])
        for ask in (lambda: self.p.state("7"), self.p.servers, lambda: self.p.find("west")):
            with self.assertRaises(util.KiwiError) as e:
                ask()
            self.assertEqual(e.exception.kind, "away")

    def test_one_question_at_a_time_per_login(self):
        with self.p._turn(), mock.patch.object(providers, "WAITS", 0), self.assertRaisesRegex(util.KiwiError, "still under way"):
            self.p.account()
        self.answers(account=[{"ok": "ann"}])
        self.assertEqual(self.p.account(), "ann")

    def test_a_renewed_token_reaches_the_real_sealed_store_during_the_call(self):
        # (the store locks its folder itself: a lock of ours on it kept the token out until the end of the command)
        st = store.Store(os.path.dirname(self.path))
        st.init()
        sealed = os.path.join(st.dir, store.FILE)
        before, seen = util.read_bytes(sealed), []
        self.p._say = lambda _t: seen.append(util.read_bytes(sealed) != before)
        self.answers(power=[{"token": {"token": "the-next-value"}}, {"say": "waiting"}, {"ok": None}])
        self.p.power("7", True)
        self.assertEqual(seen, [True])

    def test_the_command_signs_in_with_keys_from_standard_input(self):
        os.unlink(self.token)
        self.answers(sign_in=[{"ok": {"token": {"token": SECRET, "user": "ann"}}}])
        rc, said = self.command("vps", "login", self.path, "--provider", "pear", typed="nothing")
        self.assertNotEqual(rc, 0)
        self.assertIn("Pear Hosting asks for: Project token, User", said)
        rc, said = self.command("vps", "login", self.path, "--provider", "pear", typed=json.dumps({"token": SECRET + "\n", "user": "ann", "more": "x"}))
        self.assertEqual(rc, 0, said)
        self.assertIn("untested", said)
        self.assertEqual(self.asked()[0]["args"], {"token": SECRET, "user": "ann"})
        self.assertEqual(self.kept(), {"token": SECRET, "user": "ann"})

    def test_a_server_without_an_address_says_so(self):
        card = "It has no network card yet. Add one in the panel."
        self.answers(servers=[{"ok": [{"id": "7", "name": "west", "address": "203.0.113.7", "label": "west", "login": "admin"},
                                      {"id": "8", "name": "new", "address": "", "label": "new", "note": card}, {"id": "9", "name": "off", "address": None, "label": "off"}]}])
        rows = providers.choices(self.p)
        self.assertEqual([setup.picked_words(r) for r in rows],
                         ["west: its address is 203.0.113.7. Its login user is admin", "new: " + card, "off: It has no IP address yet."])
        rc, said = self.command("vps", "list", self.path, "--provider", "pear")
        self.assertEqual(rc, 0, said)
        self.assertIn(card, said)

    def test_only_addresses_come_through_as_addresses(self):
        """They go into known_hosts, and a fixed network into the machine's settings."""
        odd = ["203.0.113.7", "203.0.113.8\n@cert-authority * ssh-ed25519 AAAA", "*", "west.example", "", 7, "2001:db8::7"]
        net = {"address": "203.0.113.7/24", "gateway": "203.0.113.1", "dns": ["203.0.113.2"]}
        self.answers(server=[{"ok": dict(SERVER, addresses=odd, network=net)}])
        got = self.p.server("7")
        self.assertEqual((got["addresses"], got["network"]), (["203.0.113.7", "2001:db8::7"], net))
        for wrong in ({"address": "west"}, {"gateway": "203.0.113.1\nhosts:"}, {"gateway": None}, {"dns": ["one"]}):
            self.answers(server=[{"ok": dict(SERVER, network=dict(net, **wrong))}])
            with self.subTest(wrong=wrong), self.assertRaisesRegex(util.KiwiError, "answer of another form"):
                self.p.server("7")

    def test_offers_say_what_the_provider_does_not_name(self):
        self.answers(offers=[{"ok": [{"id": "a", "title": "Small", "price": None, "memory_mb": None, "disk_gb": 75, "arch": None, "places": ["EU"]},
                                     {"id": "b", "title": "Large", "price": {"west": "3.79", "east": "5.2"}, "memory_mb": 4096, "disk_gb": None},
                                     {"id": "c", "title": "Odd", "price": 6.0, "memory_mb": 0, "disk_gb": 0}]}])
        rc, said = self.command("vps", "offers", self.path, "--provider", "pear")
        self.assertEqual(rc, 0, said)
        a, b, c = said.splitlines()[-4:-1]
        self.assertRegex(a, r"RAM not named +75 GB disk +price not named$")
        self.assertRegex(b, r"4 GB RAM +disk not named +3\.79 to 5\.20 by place a month$")
        self.assertRegex(c, r"RAM not named +disk not named +6\.00 a month$")
        self.assertNotRegex(said, r"\b0 GB")
        rc, said = self.command("vps", "offers", self.path, "--provider", "pear", "--porcelain")
        self.assertEqual([o["price"] for o in json.loads(said)], [None, {"west": "3.79", "east": "5.2"}, 6.0])
        self.assertNotEqual(self.command("vps", "offers", self.path)[0], 0)         # netcup's API rents nothing

    def test_probe_names_the_login_user_and_the_disks_it_knows(self):
        self.answers(find=[{"ok": SERVER}])
        rc, said = self.command("vps", "probe", self.path, "gate")
        self.assertEqual(rc, 0, said)
        self.assertIn("login:      admin", said)
        self.assertIn("primary, 40960 MiB", said)

    def test_the_rescue_password_is_the_one_rescue_on_answers(self):
        path = os.path.join(os.path.dirname(self.path), "secrets", "rescue", "gate.password")
        ok = {"find": [{"ok": SERVER}], "state": [{"ok": "on"}], "rescue": [{"ok": {"active": True}}]}
        self.answers(rescue_on=[{"ok": {"active": True, "password": "once-only"}}], **ok)
        rc, said = self.command("vps", "rescue", self.path, "gate", "--name", "on", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertEqual(util.read_text(path), "once-only\n")
        self.assertNotIn("once-only", said)
        self.assertNotIn("rescue", [q["do"] for q in self.asked()])
        # Kept at once: the power-on after it may fail, and nobody says the password again.
        os.unlink(path)
        self.answers(rescue_on=[{"ok": {"password": "once-only"}}], **dict(ok, power=[{"error": {"kind": "away", "text": "No reply."}}], state=[{"ok": "off"}]))
        self.assertNotEqual(self.command("vps", "rescue", self.path, "gate", "--name", "on", "--yes")[0], 0)
        self.assertEqual(util.read_text(path), "once-only\n")
        os.unlink(path)
        self.answers(rescue_on=[{"ok": {"active": True, "password": None, "note": "Log in with your SSH key."}}], **ok)
        rc, said = self.command("vps", "rescue", self.path, "gate", "--name", "on", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("Log in with your SSH key.", said)
        self.assertNotIn("panel", said)
        self.assertFalse(os.path.exists(path))


class TestWords(unittest.TestCase):
    def test_each_untested_one_is_marked_wherever_it_is_listed(self):
        ways = {w["key"]: w for w in addflow.ways("rented", True)}
        self.assertEqual(list(ways), ["netcup", "aws", "contabo", "digitalocean", "hetzner", "ionos", "elsewhere"])
        self.assertEqual({k for k, w in ways.items() if w.get("untested")}, set(SHIPPED))
        rows = ui.add_machine_place("rented", None, True)["parts"][0]["rows"]
        self.assertEqual({r["title"]: r["pills"] for r in rows if r["pills"]}, {t: [("untested", "warn")] for t in SHIPPED.values()})
        where = next(q for s in setup.questions() if s["id"] == "master" for q in s["questions"] if q["id"] == "master_where")
        self.assertEqual({o["value"] for o in where["options"] if "untested" in o["label"]}, set(SHIPPED))
        self.assertEqual(where["default"], "netcup")
        for key, way in ways.items():
            fields = addflow.fields("master", provider=(key, way["title"]) if key != "elsewhere" else None)
            place = json.dumps(ui.add_machine_place("rented", way, True, fields=fields))
            self.assertEqual("Untested: nobody has tried %s" % way["title"] in place, key in SHIPPED)

    def test_the_way_of_an_iso_is_the_providers_own(self):
        text = {w["key"]: w["text"] for w in addflow.ways("rented", True)}
        self.assertEqual(text, {"netcup": "Installed for you", "aws": "Installed for you", "contabo": "Installed for you", "digitalocean": "No install yet",
                                "hetzner": "Installed for you", "ionos": "Installed for you", "elsewhere": "ISO to upload"})
        self.assertEqual({w["key"] for w in addflow.ways("rented", True) if w.get("untested")}, set(SHIPPED))
        self.assertTrue(all(len(t) <= 50 for t in text.values()))
        for name in ("digitalocean",):
            self.assertRegex(providers.iso_words(name), r"^Kiwi lists and restarts your servers at .+ and takes server snapshots\. It cannot install a master there yet\.$")
        self.assertEqual([providers.iso_words(x) for x in ("netcup", "hetzner", "", None, "nowhere")], [""] * 5)
        questions = next(s for s in setup.questions() if s["id"] == "master")["questions"]
        labels = {o["value"]: o["label"] for o in questions[0]["options"]}
        self.assertEqual(labels["aws"], "A rented server at Amazon EC2 (untested). Kiwi Server installs it for you")
        self.assertEqual(labels["digitalocean"], "A rented server at DigitalOcean (untested). No install yet")
        self.assertEqual(next(q for q in questions if q["id"] == "provider_server")["installs"], {"digitalocean": providers.iso_words("digitalocean")})
        for key, says in ((k, providers.iso_words(k) or "It is erased.") for k in SHIPPED):
            way = addflow.way("rented", key, True)
            place = ui.add_machine_place("rented", way, True, fields=addflow.fields("master", provider=(key, way["title"])))
            self.assertIn(says, place["parts"][0]["parts"][0]["desc"])
            self.assertEqual("its install" in place["parts"][0]["note"], not providers.takes_no_iso(key))

    def test_the_next_step_leads_to_no_iso_that_cannot_be_used(self):
        m = dict(name="gate", role="master", phase="build", provider="digitalocean", target="coreos")
        (r,) = ui.first_step(m)["rows"]
        self.assertEqual((r["sub"], r["buttons"][0]["label"]), ("No install at DigitalOcean yet", "Settings"))
        (r,) = ui.first_step(dict(m, provider="hetzner"))["rows"]
        self.assertEqual(r["sub"], "Waits for its provider")

    def test_the_app_gives_the_keys_on_standard_input(self):
        tree = ast.parse(util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui")))
        sub, listed = mock.Mock(), json.dumps([{"id": "7"}])
        env = {"subprocess": sub, "json": json, "run_cli": lambda *a, **kw: (0, listed, "")}
        exec(compile(ast.Module([f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == "hoster_login"], []), "app", "exec"), env)
        sub.Popen.return_value.stdout, sub.Popen.return_value.wait.return_value = ["https://example.org/login\n"], 0
        opened = []
        self.assertEqual(env["hoster_login"]("kiwi-server", "pear", "/run/x.token", {"token": SECRET}, opened.append), ([{"id": "7"}], ""))
        self.assertNotIn(SECRET, str(sub.Popen.call_args))
        sub.Popen.return_value.stdin.write.assert_called_once_with(json.dumps({"token": SECRET}))
        env["hoster_login"]("kiwi-server", "netcup", "/run/x.token", None, opened.append)
        self.assertIs(sub.Popen.call_args.kwargs["stdin"], sub.DEVNULL)
        self.assertEqual(opened, ["https://example.org/login"] * 2)
        sub.Popen.return_value.wait.return_value = 1
        sub.Popen.return_value.stderr.read.return_value = "error: Pear Hosting: no\n"
        self.assertEqual(env["hoster_login"]("kiwi-server", "pear", "/run/x.token", {"token": "x"}, opened.append), (None, "Pear Hosting: no"))


class TestPage(tk.WebBase):
    call = provision.TestProvisionApi.call

    def setUp(self):
        super().setUp()
        self.pear, self.folder = pear(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.dict(providers.PROVIDERS, pear=self.pear))
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.enterContext(mock.patch.object(self.c, "fleet_info", return_value={"hosts": []}))
        self.enterContext(mock.patch.object(self.c, "schema", return_value={}))

    def test_the_list_and_the_login_with_keys(self):
        body = self.ask("/machines/add?kind=rented")[1]
        for name in SHIPPED.values():
            self.assertIn(name, body)
        self.assertGreaterEqual(body.count("untested"), 6)
        body = self.ask("/machines/add?kind=rented&way=pear")[1]
        self.assertIn("Project token", body)
        self.assertIn("nobody has tried Pear Hosting", body)
        rented = next(k for k in self.call("GET", "/api/machines/add")[1]["kinds"] if k["kind"] == "rented")
        ways = {w["way"]: w for w in rented["ways"]}
        self.assertEqual((ways["pear"]["text"], ways["pear"]["untested"]), ("Untested. ISO by pigeon", True))
        self.assertEqual((ways["netcup"]["text"], ways["netcup"]["untested"]), ("Installed for you", False))
        self.assertEqual([k["key"] for k in ways["pear"]["fields"][0]["keys"]], ["token", "user"])
        self.assertNotIn("keys", ways["netcup"]["fields"][0])
        self.assertIn("Send it by pigeon. The pigeon costs extra.", body)
        self.assertIn('class="hoster-go">Log in</button>', body)
        status, said, _ = self.call("POST", "/api/hosters/pear/login", {})
        self.assertEqual(status, 400)
        self.assertIn("Project token", said["error"])
        util.write_text(os.path.join(self.folder, "answers"), json.dumps({
            "sign_in": [{"ok": {"token": {"token": SECRET}}}],
            "servers": [{"ok": [{"id": "7", "name": "west", "address": "", "label": "west", "note": "No network card yet.", "raw": SECRET}]}]}))
        status, login, _ = self.call("POST", "/api/hosters/pear/login", {"keys": {"token": SECRET}})
        self.assertEqual(status, 200)
        for _ in range(100):
            got = self.call("GET", "/api/hosters/pear/login/" + login["handle"])[1]
            if got["state"] in ("listed", "failed"):
                break
            threading.Event().wait(0.05)
        self.assertEqual(got["servers"], [{"id": "7", "name": "west", "address": "", "note": "No network card yet."}])
        self.assertNotIn(SECRET, json.dumps(got) + str(self.c._hoster))

    def test_the_card_of_a_machine_at_a_provider(self):
        gate = dict(name="gate", hostname="gate.kiwi", role="master", modules=[], sites=[], phase="build", target="coreos", address="203.0.113.7")
        with mock.patch.object(self.c, "media", return_value=None):
            for provider, words, acts in (("digitalocean", "It cannot install a master there yet.", ["Open settings"]),
                                          ("hetzner", "", ["Install at Hetzner Cloud"])):
                with mock.patch.object(self.c, "fleet_info", return_value={"hosts": [dict(gate, provider=provider)]}):
                    (card,) = self.call("GET", "/api/steps")[1]["steps"]
                    page = html.unescape(self.ask("/hosts/gate")[1])
                self.assertIn(words, card["title"] + " " + card["text"])
                self.assertEqual([a["label"] for a in card["actions"]], acts)
                self.assertIn(words, page)
                self.assertNotIn("Make install media</button>", page)


if __name__ == "__main__":
    unittest.main()
