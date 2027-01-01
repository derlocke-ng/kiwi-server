"""Add machine, install media and hosting providers for Kiwi (the Android app): the control page's flow as JSON,
on the page's own functions. GET/POST /api/machines/add, /api/machines/take-in, /api/machines/adopt, /api/routers,
/api/hosters/{provider}/login, the install media of machines and desktops (streamed, with Range and their SHA-256),
a desktop's install settings. Each read against the page: the same fields, the same functions, the same audit."""
import base64
import contextlib
import functools
import hashlib
import io
import inspect
import json
import logging
import lzma
import os
import re
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import ROOT, FakeNetcup, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import addflow, control as controlmod, fleettext, thin, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PW = "a long enough password"
WITH_MASTER = {"master_where": "vps", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.1.0/24",
               "lan_gateway": "192.168.1.1", "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30"}
NO_MASTER = {"master_where": "none", "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1",
             "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30", "nodes.0.name": "mango"}
# the commands the control node runs: the ones that only read (the list, the catalogue) for real; every other
# one, a job's above all, says what it was asked and does nothing (no machine is reached from a test)
KIWI = ("import sys\nif sys.argv[1:2] in (['list'], ['roles'], ['targets'], ['validate']):\n"
        "    sys.path.insert(0, %r)\n    from kiwiserver import cli\n    sys.exit(cli.main(sys.argv[1:]))\n"
        "print('ran', *sys.argv[1:])\n" % os.path.join(ROOT, "lib"))
SECRET = "Pw-once-7q2x"


def yaml_load(path):
    import yaml
    return yaml.safe_load(util.read_text(os.path.realpath(path))) or {}          # a machine's login password: used once, never kept, never logged


def starter(code="abcd-1234"):
    """A machine the starter stick runs, whose screen shows `code` (the code itself never comes over)."""
    def ask(address, body):
        if body["mac"] != controlmod.join_mac(code, "kiwi-join-1", body["nonce"], body["network"], body["key"]):
            raise KiwiError("that is not the code on this machine's screen")      # (as a starter says it)
        keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGs4vbpNsh2Aj9dKc6cTz1lMvqyhSTQh7aY0n8b2qJ3M"]
        return {"host_keys": keys, "hostname": "kiwi",
                "mac": controlmod.join_mac(code, "kiwi-join-2", body["nonce"], "\n".join(keys), "kiwi")}
    return ask


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestProvisionApi(StoreBase):
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", KIWI])
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.cookie = ""

    # ---- asking ---------------------------------------------------------------------------------------------
    def page(self, path, form=None):
        """(status, body or Location) of a page, with the login of the network made."""
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        req = urllib.request.Request(self.url + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                     headers={"Cookie": self.cookie} if self.cookie else {})
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                set_cookie = (r.headers.get("set-cookie") or "").split(";")[0]
                return r.status, r.read().decode(), set_cookie
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or e.read().decode(), (e.headers.get("set-cookie") or "").split(";")[0]

    def call(self, method, path, body=None, token="tok", cookie=False, headers=None, raw=False):
        """(status, the answer as JSON (or bytes with `raw`), its headers)."""
        h = dict(headers or {})
        if token:
            h["Authorization"] = "Bearer " + token
        if cookie:
            h["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                out = r.read()
                return r.status, out if raw else json.loads(out or b"null"), r.headers
        except urllib.error.HTTPError as e:
            with e:
                out = e.read()
                return e.code, json.loads(out) if out[:1] == b"{" else out, e.headers

    def network(self, form=WITH_MASTER):
        """A network made on the page's first run, its login kept; the fleet file's machines."""
        _s, _b, self.cookie = self.page("/setup", dict(form, password=PW, again=PW, code=self.c.setup_code()))
        self.assertTrue(self.cookie)
        self.c.fleet_info(fresh=True)
        return self.hosts()

    def hosts(self):
        import yaml
        return yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))["hosts"]

    def audit(self, n=10):
        return self.c.audit_tail(n)

    def caught(self):
        """Everything a job, a log and the audit log hold, and the fleet file: where a password must never be."""
        texts = [util.read_text(os.path.join(self.c.dir, "audit.jsonl")), util.read_text(os.path.realpath(self.c.fleet_path))]
        for f in os.listdir(self.c.jobs_dir):
            texts.append(util.read_text(os.path.join(self.c.jobs_dir, f)))
        return "\n".join(texts)

    # ---- the choices ------------------------------------------------------------------------------------------
    def test_no_token_no_provisioning(self):
        self.network()
        for method, path in (("GET", "/api/machines/add"), ("POST", "/api/machines/add"), ("POST", "/api/machines/take-in"),
                             ("POST", "/api/machines/adopt"), ("POST", "/api/routers"), ("POST", "/api/hosters/netcup/login"),
                             ("GET", "/api/hosters/netcup/login/x"), ("GET", "/api/machines/x/media"),
                             ("POST", "/api/machines/x/media"), ("GET", "/api/desktops/x/media"),
                             ("POST", "/api/desktops/x/media"), ("GET", "/api/desktops/x/install"),
                             ("PUT", "/api/desktops/x/install")):
            for token in (None, "not-a-token"):
                st, out, _h = self.call(method, path, {} if method != "GET" else None, token=token)
                self.assertEqual(st, 401, (method, path, token, out))
        # the page's login reads what Add machine offers, a media's state and a desktop's settings; it changes nothing here
        self.assertEqual(self.call("GET", "/api/machines/add", token=None, cookie=True)[0], 200)
        self.assertEqual(self.call("GET", "/api/v1/machines/add", token=None, cookie=True)[0], 200)
        for path in ("/api/machines/add", "/api/routers", "/api/machines/adopt"):
            self.assertEqual(self.call("POST", path, {}, token=None, cookie=True)[0], 401, path)
        master = next(n for n, h in self.hosts().items() if h.get("role") == "master")
        self.assertEqual(self.call("GET", "/api/machines/%s/media?info=1" % master, token=None, cookie=True)[0], 200)
        self.assertEqual(self.call("GET", "/api/machines/%s/media" % master, token=None, cookie=True)[0], 401)   # the file: a controller

    def test_the_choices_are_the_pages_forms(self):
        """Every kind and way of the page, each with its form's fields: every input of the page's form is a field,
        every field is on the page's form, with its label."""
        self.network()
        st, got, headers = self.call("GET", "/api/machines/add")
        self.assertIs(got["fingerprint"], True)
        self.assertEqual(st, 200, got)
        self.assertEqual(got["steps"], addflow.ASK)
        self.assertEqual([k["kind"] for k in got["kinds"]], [k for k, _t, _x in addflow.KINDS])
        master = next(n for n, h in self.hosts().items() if h.get("role") == "master")
        self.assertEqual(got["master"], master)
        self.assertEqual(got["default_gateway"], "192.168.1.1")
        self.assertEqual(got["boards"], list(addflow.BOARDS))
        self.assertEqual(got["providers"][0], {"provider": "netcup", "name": "netcup", "login_kept": False})
        self.assertEqual({p["provider"] for p in got["providers"][1:] if p["untested"]}, {"aws", "contabo", "digitalocean", "hetzner", "ionos"})
        self.assertIn("cloud", [p["preset"] for p in got["presets"]])
        self.assertIn("git", [a["name"] for c in got["apps"] for a in c["apps"]])
        self.assertIn("ucore", [t["target"] for t in got["targets"]])
        self.assertIn("home", got["sites"])
        ways = {(k["kind"], w["way"]): w for k in got["kinds"] for w in k["ways"]}
        self.assertEqual(sorted(ways), sorted([("home", "stick"), ("home", "media"), ("home", "debian"), ("home", "bare"),
                                               ("rented", "standby"), ("board", "image"), ("board", "debian"),
                                               ("desktop", "desktop"), ("router", "openwrt")]))
        hidden = {"csrf", "parts_shown", "then", "kind", "way", "back"}
        for (kind, way), w in ways.items():
            # (a desktop: Add device's form, which can also make it a controller)
            body = self.page("/add?kind=pc&way=desktop" if kind == "desktop" else "/machines/add?kind=%s&way=%s" % (kind, way))[1]
            form = body.split("<main", 1)[1].split('<form class="adw-sheet', 1)[1].split("</form>", 1)[0]
            on_page = set(re.findall(r'\sname="([a-z_]+)"', form)) - hidden - ({"manage", "managed"} if kind == "desktop" else set())
            self.assertEqual({f["name"] for f in w["fields"]}, on_page, (kind, way))
            for f in w["fields"]:
                if f["type"] not in ("sign-in", "server", "apps"):
                    self.assertIn(">%s" % f["label"], form, (kind, way, f["name"]))
            self.assertEqual(addflow.ROUTES[w["form"]], re.search(r'action="([^"]+)"', form).group(1))
            # ...and the route that form posts to takes each of its fields (At boot was shown and dropped on three, 25 Dec 2026)
            if kind != "desktop":
                route = next(r for r in self.server.config.app.routes if getattr(r, "path", "") == addflow.ROUTES[w["form"]]
                             and "POST" in getattr(r, "methods", ()))
                taken = set(inspect.signature(route.endpoint).parameters) | {"modules"}       # (the app picker: request.form())
                self.assertEqual({f["name"] for f in w["fields"]} - taken, set(), (kind, way))
        # the router's address is on record: no field asks for it where the page asks only without one
        self.assertNotIn("gateway", [f["name"] for f in ways[("home", "media")]["fields"]])
        self.assertEqual(next(f for f in ways[("home", "debian")]["fields"] if f["name"] == "gateway")["default"], "192.168.1.1")

    def test_a_network_without_a_master_offers_netcup(self):
        self.network(NO_MASTER)
        got = self.call("GET", "/api/machines/add")[1]
        rented = next(k for k in got["kinds"] if k["kind"] == "rented")
        self.assertEqual([w["way"] for w in rented["ways"]], ["netcup", "aws", "contabo", "digitalocean", "hetzner", "ionos", "elsewhere"])
        netcup = rented["ways"][0]
        self.assertEqual([(f["name"], f["type"]) for f in netcup["fields"]],
                         [("hoster", "sign-in"), ("provider_server", "server"), ("address", "text"), ("name", "text"),
                          ("at_boot", "choice"), ("auto_data_disk", "check")])  # (asked wherever a machine is added: docs/design/unlock.md)
        body = self.page("/machines/add?kind=rented&way=netcup")[1]
        form = body.split("<main", 1)[1].split('<form class="adw-sheet', 1)[1].split("</form>", 1)[0]
        self.assertEqual(set(re.findall(r'\sname="([a-z_]+)"', form)) - {"csrf", "way", "then"}, {f["name"] for f in netcup["fields"]})
        csrf = re.search(r'name="csrf" value="([^"]+)"', form).group(1)
        self.assertEqual(self.page("/machines/add-master", dict(csrf=csrf, name="tart", address="203.0.113.1"))[0], 303)
        self.assertNotIn("auto_data_disk", self.hosts()["tart"])

    # ---- adding ---------------------------------------------------------------------------------------------
    def test_empty_disk_on_the_page_and_api(self):
        self.network()
        body = self.page("/machines/add?kind=home&way=media")[1]
        self.assertIn('name="auto_data_disk" value="yes" checked', body)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        self.assertEqual(self.page("/machines/board", dict(name="lime", csrf=csrf, board="odroidm1", plain="yes"))[0], 303)
        self.assertNotIn("auto_data_disk", self.hosts()["lime"])
        for name, switch in (("apple", {"auto_data_disk": "yes"}), ("pear", {})):
            self.assertEqual(self.page("/machines/add", dict(name=name, csrf=csrf, **switch))[0], 303)
            self.assertIs(self.hosts()[name].get("auto_data_disk", False), bool(switch))
        for name, switch in (("papaw", {"auto_data_disk": False}), ("plum", {})):
            status, out, _ = self.call("POST", "/api/machines/add", dict(name=name, kind="home", way="media", **switch))
            self.assertEqual(status, 200, out)
            self.assertIs(self.hosts()[name].get("auto_data_disk", False), not switch)
        for name, value in (("fig", "no"), ("date", "false")):
            with self.subTest(value=value):
                body = dict(name=name, kind="home", way="media", auto_data_disk=value)
                status, out, _ = self.call("POST", "/api/machines/add", body)
                self.assertEqual(status, 200, out)
                self.assertNotIn("auto_data_disk", self.hosts()[name])
        for value in (None, "yes", 1):
            with self.subTest(value=value):
                body = dict(name="melon", kind="home", way="media", auto_data_disk=value)
                status, out, _ = self.call("POST", "/api/machines/add", body)
                self.assertEqual(status, 400, out)
                self.assertEqual(out["wrong"], {"auto_data_disk": "auto_data_disk must be true or false."})

    def test_a_node_with_install_media(self):
        self.network()
        st, made, headers = self.call("POST", "/api/machines/add", {"kind": "home", "way": "media", "preset": "cloud",
                                                                     "address": "192.168.1.31", "name": "lychee",
                                                                     "modules": ["git", "backup"], "at_boot": "on-demand"})
        self.assertEqual(st, 200, made)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual((made["kind"], made["name"], made["machine"], made["job"]), ("machine", "lychee", "lychee", None))
        self.assertEqual(made["next"]["machine"], "lychee")                    # its card under Setup steps
        self.assertEqual(made["next"]["media"]["state"], "none")
        lychee = self.hosts()["lychee"]
        # (tang: the second machine on site runs a Tang server for the first one, setup.second_tang)
        self.assertEqual([m for m in lychee["node"]["modules"] if m != "mesh"], ["git", "backup", "tang"])
        self.assertEqual(lychee["target"], "ucore")
        self.assertEqual(lychee["unlock"]["at_boot"], "on-demand")              # (it was taken and dropped, 25 Dec 2026)
        self.assertEqual((self.audit(1)[0]["user"], self.audit(1)[0]["what"], self.audit(1)[0]["hosts"]),
                         ("phone", "machine added", ["lychee"]))
        # what the page would say on its step, by field
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "home", "way": "media", "address": "no"})
        self.assertEqual((st, list(out["wrong"])), (400, ["address"]), out)
        self.assertIn("An address looks like", out["wrong"]["address"])
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "home", "way": "media", "name": "lychee"})
        self.assertEqual((st, list(out["wrong"])), (409, ["name"]), out)
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "home", "way": "media", "colour": "red", "modules": ["nonsense"]})
        self.assertEqual((st, sorted(out["wrong"])), (400, ["colour", "modules"]), out)
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "home", "way": "media", "target": "windows"})
        self.assertEqual((st, list(out["wrong"])), (400, ["target"]), out)
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "spaceship", "way": "media"})
        self.assertEqual((st, list(out["wrong"])), (400, ["kind"]), out)
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "netcup"})
        self.assertEqual((st, list(out["wrong"])), (400, ["way"]), out)     # the network has its master: a standby master only
        self.assertEqual(self.call("POST", "/api/machines/add", ["not", "an", "object"])[0], 400)

    def test_bare_board_standby(self):
        self.network()
        st, made, _h = self.call("POST", "/api/machines/add", {"kind": "home", "way": "bare", "name": "guava", "target": "debian"})
        self.assertEqual((st, made["name"]), (200, "guava"), made)
        self.assertEqual((self.hosts()["guava"]["role"], self.hosts()["guava"]["target"]), ("bare", "debian"))
        # a board is encrypted, as every machine: built on a machine of the network that has the room (backlog 539)
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "OdroidM1",
                                                               "address": "192.168.1.34", "name": "medlar", "preset": "minimal"})
        self.assertEqual((st, list(out["wrong"])), (400, ["builder"]), out)
        self.assertIn("None of this network has 4 GB RAM and 30 GB free yet", out["error"])
        st, made, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "OdroidM1", "plain": True,
                                                                "address": "192.168.1.34", "name": "medlar", "preset": "minimal"})
        self.assertEqual((st, made["name"]), (200, "medlar"), made)
        self.assertIs(self.hosts()["medlar"]["auto_data_disk"], True)
        self.assertEqual((self.hosts()["medlar"]["target"], self.hosts()["medlar"]["armbian"]), ("armbian", {"board": "odroidm1"}))
        node = next(n for n, h in self.hosts().items() if h.get("role") == "node" and n != "medlar")
        can = {"builders": [{"value": node, "label": node, "sub": "8 GB RAM · 90 GB free"}], "unlock": "Tang on %s" % node,
               "gateway": "192.168.1.1", "dns": "192.168.1.30"}
        with mock.patch.object(self.c, "board_context", lambda: can):
            st, got, _h = self.call("GET", "/api/machines/add")
            board = next(w for k in got["kinds"] if k["kind"] == "board" for w in k["ways"] if w["way"] == "image")
            flds = {f["name"]: f for f in board["fields"]}
            self.assertEqual(([c["value"] for c in flds["builder"]["choices"]], flds["dns"]["default"]), ([node], "192.168.1.30"))
            self.assertIn("orangepi4-lts", got["boards"])
            st, out, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "orangepi4-lts",
                                                                   "builder": "nobody", "name": "loquat"})
            self.assertEqual((st, list(out["wrong"])), (400, ["builder"]), out)        # not one that can
            st, made, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "orangepi4-lts",
                                                                    "address": "192.168.1.35", "name": "loquat", "preset": "minimal",
                                                                    "auto_data_disk": False})
        self.assertEqual((st, made["name"]), (200, "loquat"), made)
        opi = self.hosts()["loquat"]
        self.assertNotIn("auto_data_disk", opi)
        self.assertEqual(opi["armbian"], {"board": "orangepi4-lts", "encrypt": True, "builder": node})
        self.assertEqual(opi["network"]["dns"], ["192.168.1.30"])
        self.assertNotIn("ssh", opi["unlock"])          # (Tang opens it: Boot SSH is there by itself until a start has shown that)
        self.assertEqual(opi["unlock"]["rings"], ["home"])
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image"})
        self.assertEqual((st, list(out["wrong"])), (400, ["board"]), out)
        st, made, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "standby", "address": "203.0.113.8"})
        self.assertEqual(st, 200, made)
        master = next(n for n, h in self.hosts().items() if h.get("role") == "master")
        self.assertEqual(made["name"], master + "-b")
        self.assertEqual(self.audit(1)[0]["what"], "a standby master added")
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "standby", "address": "203.0.113.9"})
        self.assertEqual((st, list(out["wrong"])), (409, ["name"]), out)       # the same name again
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "standby", "address": "a.b"})
        self.assertEqual((st, list(out["wrong"])), (400, ["address"]), out)

    def test_a_starter_stick_by_its_setup_code(self):
        self.network()
        with mock.patch.object(controlmod, "_ask_starter", starter()):
            st, out, _h = self.call("POST", "/api/machines/take-in", {"address": "192.168.1.40", "code": "wxyz-0000",
                                                                       "preset": "cloud", "name": "fig"})
            self.assertEqual((st, list(out["wrong"])), (400, ["code"]), out)
            self.assertNotIn("fig", self.hosts())
            st, out, _h = self.call("POST", "/api/machines/take-in", {"address": "192.168.1.40"})
            self.assertEqual((st, list(out["wrong"])), (400, ["code"]), out)        # needed
            st, made, _h = self.call("POST", "/api/machines/take-in", {"address": "192.168.1.40", "code": "abcd-1234",
                                                                        "preset": "cloud", "name": "fig", "at_boot": "planned"})
        self.assertEqual(st, 200, made)
        self.assertNotIn("auto_data_disk", self.hosts()["fig"])
        self.assertEqual(self.hosts()["fig"]["unlock"]["at_boot"], "planned")
        self.assertEqual((made["machine"], made["name"]), ("fig", "fig"))
        self.assertEqual(self.c.job(made["job"])["action"], "adopt")
        self.assertEqual(self.c.job(made["job"])["hosts"], ["fig"])
        self.assertIn({"user": "phone", "what": "a waiting starter stick adopted", "hosts": ["fig"]},
                      [{k: e.get(k) for k in ("user", "what", "hosts")} for e in self.audit()])
        # the same through Add machine
        with mock.patch.object(controlmod, "_ask_starter", starter("kkkk-2222")):
            st, made, _h = self.call("POST", "/api/machines/add", {"kind": "home", "way": "stick", "address": "192.168.1.41",
                                                                    "code": "kkkk-2222"})
        self.assertEqual(st, 200, made)
        # an adopt job again (the first one broke off): its address is taken; the ones with a password are not jobs here
        st, out, _h = self.call("POST", "/api/jobs", {"action": "adopt", "hosts": ["fig"], "at": "192.168.1.40"})
        self.assertEqual(st, 200, out)
        self.assertIn("core@192.168.1.40", " ".join(self.c.argv("adopt", ["fig"], "192.168.1.40")))
        for action, route in (("adopt-debian", "/api/machines/adopt"), ("router", "/api/routers")):
            st, out, _h = self.call("POST", "/api/jobs", {"action": action, "hosts": ["fig"], "at": "root@192.168.1.40"})
            self.assertEqual(st, 400)
            self.assertIn(route, out["error"])

    def test_a_running_machine_and_a_router_by_a_password_given_once(self):
        """The password goes to the job's input, and nowhere else: not on its command line, not in a file, a log,
        the audit log or the answer."""
        self.network()
        ran = []

        def run(meta, argv, secret=None):
            ran.append((meta["action"], list(argv), secret))
        self.enterContext(mock.patch.object(self.c, "_run", run))
        self.enterContext(mock.patch.object(controlmod.Control, "router_script", lambda _c, name, full=False, user="": (name, "script")))
        said = logging.getLogger()
        seen = io.StringIO()
        catch = logging.StreamHandler(seen)
        said.addHandler(catch)
        self.addCleanup(said.removeHandler, catch)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            st, out, _h = self.call("POST", "/api/machines/adopt", {"kind": "home", "address": "192.168.1.34", "login": "odroid",
                                                                     "name": "lime"})
            self.assertEqual((st, out.get("machine")), (200, "lime"), out)
            st, made, _h = self.call("POST", "/api/machines/adopt", {"kind": "home", "address": "192.168.1.32", "login": "odroid",
                                                                      "password": SECRET, "name": "quince", "plain": True})
            self.assertEqual(st, 200, made)
            st, board, _h = self.call("POST", "/api/machines/adopt", {"kind": "board", "address": "192.168.1.33", "login": "odroid",
                                                                       "password": SECRET, "name": "sloe"})
            self.assertEqual(st, 200, board)
            st, routed, _h = self.call("POST", "/api/routers", {"name": "router", "address": "192.168.1.1", "password": SECRET,
                                                                 "full": True})
            self.assertEqual(st, 200, routed)
            st, out, _h = self.call("POST", "/api/routers", {"name": "router", "address": "192.168.1.1"})
            self.assertEqual((st, list(out["wrong"])), (400, ["password"]), out)
            st, out, _h = self.call("POST", "/api/machines/adopt", {"kind": "router", "address": "router.lan", "password": SECRET})
            self.assertEqual((st, list(out["wrong"])), (400, ["address"]), out)
        self.assertEqual((made["machine"], board["machine"], routed["kind"], routed["name"]), ("quince", "sloe", "device", "router"))
        self.assertNotIn("auto_data_disk", self.hosts()["quince"])
        self.assertEqual(self.hosts()["quince"]["target"], "debian")
        self.assertEqual(self.hosts()["quince"]["quiet"], ["disk-plain"])     # ticked: its plain disk accepted, with the machine
        self.assertNotIn("quiet", self.hosts()["sloe"])
        for _ in range(100):
            if len(ran) == 4:
                break
            time.sleep(0.05)
        self.assertEqual([s for a, argv, s in ran if "odroid@192.168.1.34" in argv], [""])
        ran = [r for r in ran if "odroid@192.168.1.34" not in r[1]]
        jobs = {a: (argv, secret) for a, argv, secret in ran}
        self.assertEqual(sorted(a for a, _v, _s in ran), ["adopt-debian", "adopt-debian", "router"])
        for action, (argv, secret) in jobs.items():
            self.assertEqual(secret, SECRET, action)
            self.assertNotIn(SECRET, " ".join(argv), action)
            self.assertIn("--password-stdin", argv, action)
        self.assertIn("--full", jobs["router"][0])
        # a wrong password, say: the same machine once more. It was "already a machine called quince", and its card offered
        # install media only, which erase it (the first-use walk, 15 Dec 2026)
        self.c.fleet_info(fresh=True)
        with contextlib.redirect_stderr(err):
            st, again, _h = self.call("POST", "/api/machines/adopt", {"kind": "home", "address": "192.168.1.32", "login": "odroid",
                                                                       "password": SECRET, "name": "quince", "plain": True})
        self.assertEqual((st, again["machine"]), (200, "quince"), again)
        st, _out, _h = self.call("POST", "/api/machines/adopt", {"kind": "home", "address": "192.168.1.99", "login": "odroid",
                                                                  "password": SECRET, "name": "quince"})
        self.assertEqual(st, 409)                                           # the name at another address is another machine
        self.assertIn("odroid@192.168.1.3", " ".join(jobs["adopt-debian"][0]))
        for where, text in (("files", self.caught()), ("answers", json.dumps([made, board, routed])),
                            ("logs", seen.getvalue()), ("stderr", err.getvalue())):
            self.assertNotIn(SECRET, text, where)
        lines = [(e["user"], e["what"]) for e in self.audit(10)]
        self.assertIn(("phone", "a running Debian machine adopted"), lines)

    def test_confirm_host_key_in_the_adopt_job(self):
        self.network(NO_MASTER)
        self.enterContext(mock.patch.object(self.c, "start", functools.partial(self.c.start, wait=True)))
        # Use the real command and job, with a machine that answers only under its own key.
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGs4vbpNsh2Aj9dKc6cTz1lMvqyhSTQh7aY0n8b2qJ3M"
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key.split()[1])).digest()).decode().rstrip("=")
        self.c.kiwi = [sys.executable, "-c", """
import sys
if sys.argv[1] == "adopt":
    sys.path.insert(0, %r)
    from kiwiserver import adopt, cli, remote, util
    remote.host_keys = lambda *a, **kw: [("host " + %r, %r + " (ED25519)")]
    cli.cmd_apply = lambda args: None
    remote.run_ok = lambda tgt: True
    def login(*args, **kw):
        import subprocess
        assert "--new-host-key" not in sys.argv
        assert kw["password"]
        def ssh(argv, **kwargs):
            if argv[0] == "ssh-keygen":
                return subprocess.run(argv, **kwargs)
            assert "StrictHostKeyChecking=yes" in argv
            if "HostKeyAlias=192.168.1.34" in argv:      # (the key on record: another machine had this address)
                return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed.")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return original(*args, runner=ssh, **kw)
    original, adopt.run = adopt.run, login
    sys.exit(cli.main(sys.argv[1:]))
""" % (os.path.join(ROOT, "lib"), key, fp) + KIWI]
        form = dict(name="lime", address="192.168.1.34", login="odroid", password=SECRET, kind="board", plain="yes")
        page = self.page("/machines/add?kind=board&way=debian")[1]
        self.assertIn('"title": "SSH host key"', page)      # (the form's own question, tests/drills/adopt-question.py clicks it)
        csrf = lambda body: re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        st, where, _ = self.page("/machines/adopt", dict(form, csrf=csrf(page)))
        self.assertEqual(st, 303)
        job = self.call("GET", "/api" + where)[1]
        self.assertEqual(job.get("reason"), "host-key-new", self.caught())
        self.assertEqual(job["error"], "Compare the SSH host key %s and send it again." % fp)
        self.assertEqual(job["fingerprints"], [fp + " (ED25519)"])
        body = self.page(where)[1]
        for words in ("Adopting lime", "SSH host key", fp + " (ED25519)", "Compare it with the one on the machine.",
                      "On the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub. A hosting provider shows it in its console.",
                      'name="fingerprint" value="%s"' % fp, "Continue"):
            self.assertIn(words, body)
        self.assertNotIn(SECRET, body + json.dumps(job) + self.caught())
        # The names are the control node's. A reader gets the log without them, also in pieces.
        jid = where.split("/")[-1]
        with open(self.c._log_path(jid), "rb") as f:
            raw = f.read()
        self.assertIn(b"kiwi-note: fingerprint " + fp.encode(), raw)
        whole = self.call("GET", "/api" + where + "/log")[1]["text"]
        self.assertIn("error: Compare the SSH host key", whole)
        self.assertNotIn("kiwi-", whole)
        made, pieces, offset = dict(self.c.job(jid)), "", 0
        with mock.patch.object(self.c, "_log_path", return_value=os.path.join(self.tmp, "growing.log")), \
                mock.patch.object(self.c, "job", return_value=made):
            del made["ended"]
            for end in range(1, len(raw) + 1, 7):
                with open(self.c._log_path(jid), "wb") as f:
                    f.write(raw[:end])
                text, offset = self.c.log(jid, offset)
                pieces += text
            with open(self.c._log_path(jid), "wb") as f:
                f.write(raw)
            self.assertEqual(pieces + self.c.log(jid, offset)[0], whole)
        st, out, _ = self.call("POST", "/api/machines/adopt", dict(form, plain=True, fingerprint="SHA256:" + "B" * 43))
        self.assertEqual(st, 200, out)
        other = self.call("GET", "/api/jobs/" + out["job"])[1]
        self.assertEqual(other["reason"], "host-key-new")
        self.assertIn("It shows another key now.", other["error"])
        changed = self.page("/jobs/" + out["job"])[1]
        self.assertIn("Compare it with the one on the machine. It shows another key now.", changed)
        self.assertNotIn(SECRET, changed)
        known = os.path.join(self.c.fleet_dir, "secrets", "known_hosts")
        with open(known, "a", encoding="utf-8") as f:
            f.write("192.168.1.34 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ\n")
        st, where, _ = self.page("/machines/adopt", dict(form, csrf=csrf(body)))
        self.assertIn("Compare it with the one on the machine. Kiwi knew another key at this address.", self.page(where)[1])
        st, where, _ = self.page("/machines/adopt", dict(form, csrf=csrf(body), fingerprint=fp))
        self.assertEqual(st, 303)
        self.assertEqual(self.c.job(where.split("/")[-1])["state"], "ok", self.call("GET", "/api" + where + "/log")[1]["text"])
        with open(known, encoding="utf-8") as f:
            self.assertEqual([ln for ln in f.read().splitlines() if ln.startswith("192.168.1.34 ")], ["192.168.1.34 " + key])
        self.assertNotIn(SECRET, self.caught())

    def test_a_board_that_asks_after_all_gets_a_password_field(self):
        self.network()
        # As adopt reports it to the job. The password on the second try goes only to that job's stdin.
        ask = ("import sys\nif sys.argv[1] == 'adopt':\n"
               "    if sys.stdin.readline() == '\\n': sys.exit('error: Enter the login password for sudo.')\n"
               "    sys.exit(0)\n")
        self.c.kiwi = [sys.executable, "-c", ask + KIWI]
        self.enterContext(mock.patch.object(self.c, "start", functools.partial(self.c.start, wait=True)))
        form = {"address": "192.168.1.34", "name": "lime", "login": "odroid", "fingerprint": "SHA256:" + "C" * 43}
        st, out, _h = self.call("POST", "/api/machines/add", dict(form, kind="board", way="debian", password=""))
        self.assertEqual(st, 200, out)
        body = self.page("/jobs/" + out["job"])[1]
        self.assertIn("Enter the login password for sudo.", body)
        retry = body.split('action="/machines/adopt"', 1)[1].split("</form>", 1)[0]
        self.assertIn('name="password"', retry)
        for k, v in form.items():
            self.assertIn('name="%s" value="%s"' % (k, v), retry)
        st, where, _c = self.page("/machines/adopt", dict(form, csrf=re.search(r'name="csrf" value="([^"]+)"', retry).group(1), password=SECRET))
        self.assertEqual(st, 303)
        self.assertEqual(self.c.job(where.split("/")[-1])["state"], "ok")
        self.assertNotIn(SECRET, self.caught())

    def test_add_with_account_and_audit(self):
        self.network()
        self.c.has_accounts = lambda: True
        self.c.accounts_wait = lambda: ""
        # Exercise Control's actual account and enrolment commands with the two machines' answers.
        self.c.kiwi = [sys.executable, "-c", """
import json, sys
if sys.argv[1] == "accounts":
    if sys.argv[3] == "list":
        try:
            print(open("people").read())
        except FileNotFoundError:
            print("[]")
    elif sys.argv[3] == "create":
        name, display = sys.argv[4:6]
        open("people","w").write(json.dumps([{"name":[name],"displayname":[display]}]))
        print(json.dumps({"name":name,"link":"https://id.example/reset?t=secret-code"}))
elif sys.argv[1] == "enroll":
    import os
    os.makedirs("secrets/devices", exist_ok=True)
    open("secrets/devices/mobile.conf","w").write("[Interface]\\nPrivateKey = x\\n")
"""]
        for ask in ("", "?can=", "?can=something-later"):      # a Kiwi of before draws every choice it gets: it is offered no new account
            got = self.call("GET", "/api/add" + ask)[1]
            self.assertEqual((got["new_account"], got["roles"]), (False, []), ask)
            self.assertNotIn("+", [c["value"] for side in got["person"].values() for f in side for c in f["choices"]], ask)
            self.assertEqual({f["name"] for side in got["person"].values() for f in side} - {"person"}, set(), ask)
            self.assertFalse((self.call("GET", "/api/persons" + ask)[1]["choices"]["controller"] or {}).get("new_account"), ask)
        for where, body in (("/api/add", dict(kind="phone", name="mobile", person="+")), ("/api/invite", dict(person="+"))):
            status, out, _h = self.call("POST", where, body)
            self.assertIn(status, (400, 409), out)
            self.assertIn("name of the new account", out["error"])
        got = self.call("GET", "/api/add?can=something-later,new-account")[1]
        self.assertTrue(got["new_account"])
        for url in ("/controllers/add", "/add?kind=phone"):         # a place that Kiwi draws from its JSON: the word in a header
            for can, there in ((None, False), ("something-later", False), ("something-later, new-account", True)):
                place = self.call("GET", url, headers=dict({"Accept": "application/json"}, **({"X-Kiwi-Can": can} if can else {})))[1]
                text = json.dumps(place, ensure_ascii=False)
                self.assertEqual(("New account…" in text, '"new_account"' in text, '"when"' in text), (there,) * 3, (url, can))
        self.assertEqual({r["label"] for r in got["roles"]}, {"Admin", "Tech", "Viewer", "Operator"})
        self.assertEqual(got["person"]["device"][0]["choices"][-1]["label"], "New account…")
        self.assertTrue(self.call("GET", "/api/persons?can=new-account")[1]["choices"]["controller"]["new_account"])
        body = dict(kind="phone", name="mobile", new_account="dora", display="Dora Bell")
        status, out, headers = self.call("POST", "/api/add", body)
        self.assertEqual(status, 200, out)
        self.assertEqual((headers.get("Cache-Control"), out["reset_link"]), ("no-store", "https://id.example/reset?t=secret-code"))
        self.assertEqual(self.c.persons().of_devices()["mobile"], "dora")
        self.assertEqual(self.c.persons().accounts()[0]["display"], "Dora Bell")
        self.assertEqual(self.call("POST", "/api/add", body)[0], 409)
        events = [(r["user"], r["what"]) for r in self.audit()]
        self.assertEqual(events.count(("phone", "accounts: create")), 1)
        self.assertEqual(events.count(("phone", "added the device mobile")), 1)
        self.assertNotIn("secret-code", self.caught())

    def test_account_api_and_controller_invite(self):
        self.network()
        self.c.has_accounts = lambda: True
        self.c.accounts_wait = lambda: ""
        self.c.accounts_read = lambda *a: []
        self.c.accounts = mock.Mock(return_value={"name": "dora", "link": SECRET})
        st, out, _h = self.call("POST", "/api/accounts", dict(op="create", name="dora", display="Dora Bee"))
        self.assertEqual((st, out["shown"]["value"]), (200, SECRET))
        self.c.accounts.assert_called_with("create", "dora", "Dora Bee", user="phone")
        self.assertEqual(self.call("POST", "/api/accounts", dict(op="update", name="dora", display="Dora B"))[0], 200)
        self.c.accounts.assert_called_with("update", "dora", "Dora B", user="phone")
        self.c.accounts.reset_mock()
        self.c.accounts.side_effect = [{"name": "tom", "link": SECRET}, {"member": "on"}, {"role": "viewer"}]
        st, out, _h = self.call("POST", "/api/accounts", dict(op="create", name="tom", role="tech"))
        self.assertEqual((st, out["shown"]["value"]), (200, SECRET))
        self.assertEqual([x.args for x in self.c.accounts.call_args_list], [("create", "tom"), ("member", "tech", "tom", "on")])
        self.c.accounts.reset_mock()
        self.c.invite_for = mock.Mock(return_value="https://control/#join=abcd.ef")
        self.c.accounts.side_effect = [{"name": "eva", "link": SECRET}, {"member": "on"}, {"role": "viewer"}]
        st, out, _h = self.call("POST", "/api/invite", dict(new_account="eva", role="tech"))
        self.assertEqual((st, out["reset_link"], self.c.invite_for.call_args.args[1]), (200, SECRET, "eva"))
        self.assertEqual([x.args for x in self.c.accounts.call_args_list],
                         [("create", "eva"), ("member", "tech", "eva", "on"), ("role", "eva", "viewer")])
        self.c.accounts.side_effect = [{"name": "li", "link": SECRET}]
        self.c.add_one = mock.Mock(side_effect=KiwiError("No master answered."))
        st, out, headers = self.call("POST", "/api/add", dict(kind="vpn", name="pc", new_account="li"))
        self.assertEqual((st, out["person"], headers.get("Cache-Control")), (400, "li", "no-store"))
        self.assertIn("The account li was created.", out["error"])
        self.assertNotIn(SECRET, out["error"] + self.caught())
        self.c.accounts.reset_mock()
        for bad in [dict(new_account="eve", person="li"), dict(new_account="eve", role="admin"),
                    dict(new_account="eve", manage=True, role=[]), dict(new_account=42), dict(new_account="eve", manage=True)]:
            self.assertEqual(self.call("POST", "/api/add", dict(bad, kind="phone", name="pc"))[0], 400)
        self.c.accounts.assert_not_called()

    def test_a_desktop_from_add_machine(self):
        self.network()

        def added(control, name, **_k):          # as add_computer writes it, without Kiwi Agent's invite
            path = os.path.realpath(control.fleet_path)
            util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {name: {}}), 0o600)
            control.audit(_k.get("user") or "", "added the desktop %s" % name)
            return "curl join %s" % name, "link", "control.test.home/AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"
        with mock.patch.object(controlmod.Control, "add_computer", added):
            st, made, headers = self.call("POST", "/api/machines/add", {"kind": "desktop", "way": "desktop", "name": "Desk"})
        self.assertEqual(st, 200, made)
        self.assertEqual(made, {"kind": "desktop", "name": "desk", "join_code": "control.test.home/AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
                                "job": None, "next": None})
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(self.audit(1)[0]["user"], "phone")
        # whose it is, as on the page's form: one of the accounts
        from kiwiserver import persons
        with mock.patch.object(controlmod.Control, "add_computer", added), \
                mock.patch.object(persons.Persons, "accounts", lambda _s: [{"name": "anna", "display": "Anna Example"}]):
            got = self.call("GET", "/api/machines/add")[1]
            person = [f for k in got["kinds"] if k["kind"] == "desktop" for f in k["ways"][0]["fields"] if f["name"] == "person"]
            self.assertEqual([c["value"] for c in person[0]["choices"]], ["", "anna"], person)
            st, made, _h = self.call("POST", "/api/machines/add", {"kind": "desktop", "way": "desktop", "name": "lap", "person": "anna"})
            self.assertEqual((st, made.get("name")), (200, "lap"), made)
            st, out, _h = self.call("POST", "/api/machines/add", {"kind": "desktop", "way": "desktop", "name": "lap2", "person": "bob"})
            self.assertEqual((st, list(out["wrong"])), (400, ["person"]), out)
            whose = self.c.persons()
            self.assertEqual((whose.of_devices(), "lap2" in whose.there()), ({"lap": "anna"}, False))
            got = self.call("GET", "/api/add?can=new-account")[1]["person"]         # (a phone or PC with its VPN: Kiwi's own form)
            self.assertEqual([c["value"] for c in got["device"][0]["choices"]], ["", "anna", "+"], got)
            self.assertEqual([c["value"] for c in got["controller"][0]["choices"]], ["*", "-", "+"], got)      # (anna has no role: nobody to choose)
            self.assertEqual((got["controller"][0]["required"], got["controller"][0]["default"]), (False, "-"))
        with mock.patch.object(persons.Persons, "accounts", lambda _s: [{"name": "anna", "role": "admin"}]):
            got = self.call("GET", "/api/add?can=new-account")[1]["person"]["controller"][0]
            self.assertEqual(([c["value"] for c in got["choices"]], got["required"], got["default"]), (["", "anna", "*", "-", "+"], True, ""))
        with mock.patch.object(persons.Persons, "accounts", lambda _s: None), mock.patch.object(persons.Persons, "named", lambda _s: []):
            got = self.call("GET", "/api/add")[1]["person"]                       # (the accounts are not up yet)
            self.assertEqual((got["device"], got["controller"][0]["default"]), ([], "-"))
        with mock.patch.object(persons.Persons, "choices", lambda *_a, **_k: None):       # (one admin without accounts: not asked)
            self.assertEqual(self.call("GET", "/api/add")[1]["person"], {"device": [], "controller": []})
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "desktop", "way": "desktop"})
        self.assertEqual((st, list(out["wrong"])), (400, ["name"]), out)
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "desktop", "way": "desktop", "name": "x", "vpn": "yes"})
        self.assertEqual((st, list(out["wrong"])), (400, ["vpn"]), out)

    # ---- a hosting provider, for a network that runs ---------------------------------------------------------
    def test_the_first_answer_has_the_login_address(self):
        self.network(NO_MASTER)
        ready = {"state": "signing-in", "url": "https://login.example/x", "user_code": "WDJB-MJHT"}
        with mock.patch.object(self.c, "hoster_start", return_value="mine"), \
                mock.patch.object(self.c, "hoster_state", side_effect=[{"state": "starting"}, ready]):
            st, out, _h = self.call("POST", "/api/hosters/netcup/login", {})
        self.assertEqual((st, out), (200, dict(ready, handle="mine", error="")))
        with mock.patch.object(self.c, "hoster_start", return_value="mine"), mock.patch.object(self.c, "hoster_state", return_value={"state": "starting"}), \
                mock.patch("kiwiserver.web.asyncio") as clock:
            clock.sleep = mock.AsyncMock()
            st, out, _h = self.call("POST", "/api/hosters/netcup/login", {})
        self.assertEqual((st, out["state"], out["handle"]), (200, "starting", "mine"))
        self.assertAlmostEqual(sum(c.args[0] for c in clock.sleep.await_args_list), 15)

    def test_a_failed_snapshot_lookup_ends_the_wait(self):
        name = next(iter(self.network()))
        url = "/hosts/%s/server" % name
        from kiwiserver import providers
        with mock.patch.object(self.c, "_vps_snapshots", side_effect=ValueError("bad reply")), \
                mock.patch.object(providers, "confirmed", return_value="netcup:7"):
            for _ in range(20):
                _st, body, headers = self.call("GET", url, headers={"Accept": "application/json"})
                if "Waiting for" not in str(body):
                    break
                time.sleep(0.05)
        self.assertIn("bad reply", str(body))
        self.assertNotIn("Refresh", headers)

    def test_the_server_page_does_not_wait_for_snapshots(self):
        import threading
        name = next(iter(self.network()))
        asked, go = threading.Event(), threading.Event()
        run = controlmod.subprocess.run

        def wait(argv, *args, **kw):
            if "snapshots" not in argv:
                return run(argv, *args, **kw)
            asked.set()
            go.wait(10)
            return mock.Mock(returncode=0, stdout='[{"name":"before-the-install"}]')

        url = "/hosts/%s/server" % name
        from kiwiserver import providers
        with mock.patch.object(controlmod.subprocess, "run", wait), mock.patch.object(providers, "confirmed", return_value="netcup:7"):
            try:
                body = self.page(url)[1]
                self.assertTrue(asked.wait(2))
                self.assertIn("Waiting for", body)
                self.assertNotIn("before-the-install", body)
                st, place, headers = self.call("GET", url, headers={"Accept": "application/json"})
                self.assertEqual(st, 200)
                self.assertIn("Waiting for", str(place))
                self.assertEqual(headers.get("Refresh"), "3;url=?auto=1")      # (the page's own look is no use of it: the page lock)
            finally:
                go.set()
            for _ in range(20):
                body = self.page(url)[1]
                if "before-the-install" in body:
                    break
                time.sleep(0.05)
            self.assertIn("before-the-install", body)

    def test_a_master_at_netcup_from_the_phone(self):
        api = FakeNetcup()
        self.addCleanup(api.close)
        self.network(NO_MASTER)
        self.assertEqual(self.call("POST", "/api/hosters/elsewhere/login", {})[0], 404)
        with mock.patch.dict(os.environ, {"KIWI_NETCUP_API": api.url}):
            st, out, headers = self.call("POST", "/api/hosters/netcup/login", {})
            self.assertEqual(st, 200, out)
            self.assertEqual(headers.get("Cache-Control"), "no-store")
            self.assertEqual((out["url"], out["user_code"]), ("https://login.example/x", "WDJB-MJHT"))
            handle = out["handle"]
            for _ in range(200):
                st, s, _h = self.call("GET", "/api/hosters/netcup/login/" + handle)
                if s["state"] in ("listed", "failed"):
                    break
                time.sleep(0.1)
        self.assertEqual((s["state"], s["error"], s["provider"]), ("listed", "", "netcup"), s)
        self.assertEqual((s["url"], s["user_code"]), ("https://login.example/x", "WDJB-MJHT"))
        self.assertEqual(s["servers"], [{"id": 7, "name": "crumble", "address": "203.0.113.9"}])
        self.assertNotIn("token", json.dumps(s))                        # the login stays on the control node
        self.assertEqual(self.call("GET", "/api/hosters/netcup/login/made-up")[0], 404)
        self.assertEqual(self.call("GET", "/api/hosters/other/login/" + handle)[0], 404)
        self.assertEqual(self.call("GET", "/api/hosters/netcup/login/" + handle, token=None, cookie=True)[0], 200)
        self.assertIn(("phone", "signing in at the hosting provider netcup"), [(e["user"], e["what"]) for e in self.audit()])
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "netcup", "hoster": "made-up",
                                                               "provider_server": 7})
        self.assertEqual((st, list(out["wrong"])), (400, ["hoster"]), out)
        st, made, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "netcup", "hoster": handle,
                                                                "provider_server": 7, "name": "trifle", "auto_data_disk": False})
        self.assertEqual(st, 200, made)
        trifle = self.hosts()["trifle"]
        self.assertNotIn("auto_data_disk", trifle)
        self.assertEqual(trifle["vps"], {"provider": "netcup", "server": 7})
        self.assertEqual(trifle["master"]["vpn-server"]["wg_host"], "203.0.113.9")
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "secrets", "netcup.token")))     # sealed with the others
        self.assertEqual(self.audit(1)[0]["user"], "phone")
        # its next step is the page's: installed there by a job, after the question that it erases the server
        install = next(a for a in made["next"]["actions"] if a.get("job"))
        self.assertTrue(install["job"].pop("confirmed"))
        self.assertEqual(install["job"], {"action": "setup", "hosts": ["trifle"], "again": True})     # (Install at …: by name)
        self.assertIn("EVERYTHING ON THAT SERVER IS ERASED", install["confirm"])
        got = self.call("GET", "/api/machines/add")[1]
        self.assertEqual(got["providers"][0], {"provider": "netcup", "name": "netcup", "login_kept": True})
        self.assertFalse(any(p["login_kept"] for p in got["providers"][1:]))
        st, out, _h = self.call("POST", "/api/machines/add", {"kind": "rented", "way": "netcup", "address": "203.0.113.8"})
        self.assertEqual((st, list(out["wrong"])), (400, ["way"]), out)        # a master now: only a standby master

    def test_a_changed_server_needs_a_new_yes_on_the_page_and_in_the_api(self):
        import yaml
        self.network()
        data = yaml_load(self.c.fleet_path)
        name = next(n for n, h in data["hosts"].items() if h.get("role") == "master")
        data["hosts"][name]["vps"] = {"provider": "netcup", "server": 7}
        util.write_text(self.c.fleet_path, yaml.safe_dump(data))
        self.c.fleet_info(fresh=True)
        page = self.page("/")[1]
        form = next(f for f in page.split("<form ") if ">Install at netcup</button>" in f)
        fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', form.split("</form>")[0]))
        step = self.call("GET", "/api/steps?machine=" + name)[1]["steps"][0]
        install = next(a for a in step["actions"] if a["label"] == "Install at netcup")
        data["hosts"][name]["vps"]["server"] = 8
        util.write_text(self.c.fleet_path, yaml.safe_dump(data))
        with mock.patch.object(self.c, "media_join_group", return_value=None) as made:
            self.assertNotIn("/jobs/", self.page("/run", fields)[1])
            self.assertEqual(self.call("POST", "/api/jobs", install["job"])[0], 400)
            self.assertEqual(self.call("POST", "/api/jobs", {"action": "setup", "hosts": [name], "again": True})[0], 400)
            made.assert_not_called()
        self.assertIn("7", install["confirm"])
        self.assertEqual(fields["confirmed"], install["job"]["confirmed"])
        self.c.fleet_info(fresh=True)
        step = self.call("GET", "/api/steps?machine=" + name)[1]["steps"][0]
        new = next(a for a in step["actions"] if a["label"] == "Install at netcup")
        self.assertIn("8", new["confirm"])
        self.assertEqual(self.call("POST", "/api/jobs", new["job"])[0], 200)

    def test_a_boards_build_settings(self):
        self.network(NO_MASTER)
        can = {"builders": [{"value": "mango", "label": "mango"}], "gateway": "192.168.1.1"}
        with mock.patch.object(self.c, "board_context", lambda: can):
            st, made, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "rockpi-e",
                                                                    "address": "192.168.1.35", "name": "loquat", "preset": "minimal"})
        self.assertEqual(st, 200, made)

        def fields(host):
            groups = self.call("GET", "/api/settings?host=" + host)[1]["groups"]
            return {f["name"]: f for g in groups if g["title"] == "Armbian" for f in g["fields"]}

        got = fields("loquat")
        self.assertFalse(fields("mango"))
        for key, kind, default in (("armbian.build_ref", "string", "release"), ("armbian.kernel_build", "bool", False)):
            self.assertIn(key, got, list(got))
            self.assertEqual((got[key]["type"], got[key]["inherited"]), (kind, default))
            self.assertLessEqual(len(got[key]["help"]), 140)
        values = {"armbian.build_ref": "ab" * 20, "armbian.kernel_build": True}
        st, out, _h = self.call("POST", "/api/settings", {"host": "loquat", "values": values})
        self.assertEqual(st, 200, out)
        for key, value in (("armbian.build_ref", "--upload-pack=x"), ("armbian.kernel_build", "perhaps")):
            st, out, _h = self.call("POST", "/api/settings", {"host": "loquat", "values": {key: value}})
            self.assertEqual((st, list(out["wrong"])), (400, [key]), out)
        saved = fields("loquat")
        self.assertEqual({k: saved[k]["value"] for k in values}, values)

    def test_an_object_setting_comes_as_the_text_post_takes(self):
        """GET /api/settings gives a setting of the kind object also as the YAML the page's form shows (`text`,
        `inherited_text`), and POST takes that text back: Kiwi could show such a setting and not change it (backlog 596)."""
        from kiwiserver import form as formmod
        self.network(NO_MASTER)

        def objects(host):
            groups = self.call("GET", "/api/settings?host=" + host)[1]["groups"]
            return {f["name"]: f for g in groups for f in g["fields"] if f["type"] == "object"}

        got = objects("mango")
        self.assertIn("network.vlans", got, list(got))
        for name, f in got.items():                 # each one the machine's form has: the text is the value, read back by the form
            self.assertEqual(f["text"], formmod.to_text("object", f["value"]), name)
            self.assertEqual(f["inherited_text"], formmod.to_text("object", f["inherited"]), name)
            self.assertEqual(formmod.from_text("object", f["text"]), f["value"] or None, name)
        text = "- id: 20\n  address: 192.168.20.5/24\n  name: iot"
        st, out, _h = self.call("POST", "/api/settings", {"host": "mango", "values": {"network.vlans": text}})
        self.assertEqual(st, 200, out)
        saved = objects("mango")["network.vlans"]
        self.assertEqual(saved["value"], [{"id": 20, "address": "192.168.20.5/24", "name": "iot"}])
        self.assertEqual(saved["text"], text)
        st, out, _h = self.call("POST", "/api/settings", {"host": "mango", "values": {"network.vlans": saved["text"]}})
        self.assertEqual((st, bool(out["saved"])), (200, False), out)          # sent back as it came: nothing changed
        self.assertEqual(self.hosts()["mango"]["network"]["vlans"], saved["value"])
        secret = [f["name"] for g in self.call("GET", "/api/settings?host=mango")[1]["groups"] for f in g["fields"]
                  if f.get("secret") and ("text" in f or "inherited_text" in f)]
        self.assertEqual(secret, [])                # a secret never as text either

    def test_every_object_setting_reads_back_from_its_text(self):
        """Every setting of the kind object, the form's own and each module's: its default and the examples below, as
        the text GET /api/settings gives (form.to_text), read by what POST uses (form.from_text), is the value again."""
        import glob
        import yaml
        from kiwiserver import form as formmod
        found = [(".".join(f["path"]), f.get("default")) for _title, fields in formmod.BASE_GROUPS for f in fields
                 if f.get("type") == "object"]
        for path in sorted(glob.glob(os.path.join(ROOT, "modules", "*", "module.yaml"))):
            mod = yaml.safe_load(util.read_text(path)) or {}
            found += [("%s.%s" % (os.path.basename(os.path.dirname(path)), s["key"]), s.get("default"))
                      for s in mod.get("settings") or [] if isinstance(s, dict) and s.get("type") == "object"]
        self.assertGreaterEqual(len(found), 15, found)          # Tagged VLANs and the modules' (15 when this was written)
        more = [[{"id": 20, "address": "192.168.20.5/24", "name": "iot"}], {"vault": "medlar"},
                {"names": {"cloud.example.org": {"allow": ["10.9.0.0/24"], "deny": []}}, "shut": ["other"]},
                {"mc": {"game": "minecraft", "port": 25565, "public": True, "env": {"MOTD": "a: b # c"}, "args": ["--x", "1"]}}]
        for name, value in found + [("example", v) for v in more]:
            text = formmod.to_text("object", value)
            self.assertEqual(formmod.from_text("object", text), value or None, name)

    def test_a_boards_flow_ends_in_its_image_ready_with_a_download(self):
        """Add machine > Board to its end (backlog 539; the owner, 26 Dec 2026: "just build the image so that we can write it ...
        downloadable through the app"): after its build, Image ready with the file, its size and SHA-256, Download on the
        page and for Kiwi (with its token, size and sum), and the three lines; nothing written to a card."""
        self.network()
        node = next(n for n, h in self.hosts().items() if h.get("role") == "node")
        can = {"builders": [{"value": node, "label": node, "sub": "8 GB RAM · 90 GB free"}], "unlock": "Tang on %s" % node,
               "gateway": "192.168.1.1", "dns": ""}
        with mock.patch.object(self.c, "board_context", lambda: can):
            st, made, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "orangepi4-lts",
                                                                    "address": "192.168.1.35", "name": "loquat", "preset": "minimal"})
        self.assertEqual(st, 200, made)
        domain = (yaml_load(self.c.fleet_path).get("defaults") or {}).get("domain") or "home"
        write(os.path.join(self.c.fleet_dir, "secrets", "loquat.%s.conf" % domain), "[Interface]\nPrivateKey = x\nAddress = 10.8.0.9/24\n")
        self.c.fleet_info(fresh=True)
        step = self.call("GET", "/api/steps?machine=loquat")[1]["steps"][0]
        self.assertEqual((step["phase"], step["title"]), ("build", "Next: its encrypted disk image, built on %s." % node), step)
        self.assertIn("newest commit", step["info"])
        self.assertEqual([a.get("job") for a in step["actions"]], [{"action": "build", "hosts": ["loquat"]}])
        self.assertEqual(step["actions"][0]["label"], "Build image")
        self.assertIn("minutes", step["text"])
        self.assertLessEqual(len(step["text"]), 50)
        self.assertIn("stops", step["info"])
        self.assertIn(step["info"], self.page("/hosts/loquat")[1])
        st, out, _h = self.call("POST", "/api/settings", {"host": "loquat", "values": {"armbian.kernel_build": True}})
        self.assertEqual(st, 200, out)
        step = self.call("GET", "/api/steps?machine=loquat")[1]["steps"][0]
        self.assertIn("hours", step["text"])
        self.assertNotIn("stops", step["info"])
        data = os.urandom(300000)
        image = os.path.join(self.c.media_dir(), "loquat", "loquat.img.xz")
        os.makedirs(os.path.dirname(image), exist_ok=True)
        util.write_bytes(image, data, 0o600)
        sha = hashlib.sha256(data).hexdigest()
        self.assertEqual(self.call("GET", "/api/machines/loquat/media?info=1")[1]["sha256"], sha)     # (a build's end takes it)
        self.c.fleet_info(fresh=True)
        step = self.call("GET", "/api/steps?machine=loquat")[1]["steps"][0]
        self.assertEqual((step["phase"], step["title"]), ("install", "Image ready"), step)
        lines = step["text"].split("\n")
        self.assertEqual(lines[0], "loquat.img.xz, 0 MB, SHA-256 %s" % sha)
        self.assertEqual(lines[1:], addflow.board_steps(node))
        down = step["actions"][0]
        shape = {"download": "/api/machines/loquat/media", "name": "loquat.img.xz", "size": len(data), "sha256": sha}
        self.assertEqual({k: down[k] for k in shape}, shape)
        self.assertEqual((down["label"], down["do"]), ("Download", "media-file:loquat"))
        self.assertEqual(step["actions"][-1]["job"], {"action": "setup", "hosts": ["loquat"], "only": True})
        self.assertNotIn("USB stick", step["text"])
        # the place's Download as an act (one shape for every file a controller downloads)
        st, act, _h = self.call("POST", "/api/act", {"do": "media-file:loquat", "here": "/hosts/loquat/install-media"})
        self.assertEqual((st, {k: act.get(k) for k in shape}, act.get("type")), (200, shape, "download"), act)
        st, place, _h = self.call("GET", "/hosts/loquat/install-media", headers={"Accept": "application/json"})
        self.assertEqual(place["acts"]["media-file:loquat"]["download"], shape["download"], place.get("acts"))
        st, body, headers = self.call("GET", act["download"], raw=True)        # what Kiwi fetches with its token
        self.assertEqual((st, hashlib.sha256(body).hexdigest(), headers["X-Content-SHA256"]), (200, sha, sha))
        self.assertEqual(headers["Content-Length"], str(len(data)))
        self.assertIn("loquat.img.xz", headers["Content-Disposition"])
        self.assertEqual(headers["Content-Type"], "application/x-xz")
        st, part, headers = self.call("GET", act["download"], headers={"Range": "bytes=1000-"}, raw=True)    # resumed
        self.assertEqual((st, part, headers["Content-Length"]), (206, data[1000:], str(len(data) - 1000)))
        self.assertIsNone(self.call("POST", "/api/act", {"do": "media-file:nobody"})[1].get("download"))
        # Remove image removes: the act media-drop of its Install media, not a page to open
        drop = next(a for a in step["actions"] if a["label"] == "Remove image")
        st, act, _h = self.call("POST", "/api/act", {"do": "media-drop:loquat", "here": "/hosts/loquat/install-media"})
        self.assertEqual((drop["do"], drop["post"], drop["fields"]), ("media-drop:loquat", act["post"], act["fields"]), drop)
        self.assertNotIn("href", drop)
        # the page: the same place
        st, page, _c = self.page("/hosts/loquat")
        for words in ("Image ready", "loquat.img.xz", sha, 'href="/hosts/loquat/media"', "Remove image") + tuple(addflow.board_steps(node)):
            self.assertIn(words.replace("'", "&#39;"), page)
        self.assertNotIn("Fedora Media Writer", page)
        st, page, _c = self.page("/hosts/loquat/install-media")
        for words in ("Image ready", sha, "Download", "Build again"):
            self.assertIn(words, page)

    def test_write_card_beside_the_download_lists_the_machines_cards_and_writes_one_as_shown(self):
        """Write card… (backlog 542): beside Download, the SD cards in the network's machines as they reported them (the lab's
        card reader, lsblk's own output), the network's own disks refused, one drive before it is written, its Write a job
        `card` with the mark of what was shown; Download stays."""
        from kiwiserver import card
        self.network()
        node = next(n for n, h in self.hosts().items() if h.get("role") == "node")
        can = {"builders": [{"value": node, "label": node, "sub": "8 GB RAM · 90 GB free"}], "unlock": "Tang on %s" % node,
               "gateway": "192.168.1.1", "dns": ""}
        with mock.patch.object(self.c, "board_context", lambda: can):
            st, made, _h = self.call("POST", "/api/machines/add", {"kind": "board", "way": "image", "board": "orangepi4-lts",
                                                                    "address": "192.168.1.35", "name": "loquat", "preset": "minimal"})
        self.assertEqual(st, 200, made)
        domain = (yaml_load(self.c.fleet_path).get("defaults") or {}).get("domain") or "home"
        write(os.path.join(self.c.fleet_dir, "secrets", "loquat.%s.conf" % domain), "[Interface]\nPrivateKey = x\nAddress = 10.8.0.9/24\n")
        raw = os.urandom(2 << 20)
        image = os.path.join(self.c.media_dir(), "loquat", "loquat.img.xz")
        os.makedirs(os.path.dirname(image), exist_ok=True)
        util.write_bytes(image, lzma.compress(raw, format=lzma.FORMAT_XZ), 0o600)
        util.write_text(image + ".sha256", util.sha256_file(image) + "\n", 0o600)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "lsblk", "vm-plain.txt")) as fh:
            cards = card.drives(*card.parse_probe(fh.read()))
        sd = cards[0]
        backup = dict(sd, name="sdb", id="/dev/disk/by-id/usb-Made_Up_Backup_0001-0:0", seen="ab" * 8,
                      parts=[{"name": "sdb1", "size": 10 ** 9, "fstype": "ext4", "label": "backup", "uuid": "1111", "mounts": [], "type": "part"}])
        said = {"hosts": [{"host": node, "facts": {"cards": [sd, backup]}}, {"host": "loquat", "facts": {"cards": [sd]}}]}
        path = os.path.realpath(self.c.fleet_path)          # (a disk of the network's record)
        util.write_text(path, fleettext.put(util.read_text(path), ["hosts", node, "mounts"], ["LABEL=backup /mnt/backup"]), 0o600)
        self.c.fleet_info(fresh=True)
        step = self.call("GET", "/api/steps?machine=loquat")[1]["steps"][0]
        self.assertEqual([a["label"] for a in step["actions"]][:3], ["Download", "Write card…", "Remove image"])
        self.assertEqual(step["actions"][1]["href"], "/hosts/loquat/card")
        with mock.patch.object(self.c, "status", lambda *a, **k: said):
            st, page, _c = self.page("/hosts/loquat")
            self.assertIn('href="/hosts/loquat/card"', page)
            st, place, _h = self.call("GET", "/hosts/loquat/card", headers={"Accept": "application/json"})
            self.assertEqual(st, 200, place)
            groups = {p["title"]: p for p in place["place"]["parts"] if p.get("kind") == "group" and p["title"]}
            self.assertEqual(list(groups), [node])          # (the board's own reader is not offered for its own card)
            rows = {r["mark"][1]: r for r in groups[node]["rows"]}
            self.assertEqual((rows["sda"]["title"], rows["sdb"]["sub"]), ("2.1 GB SD card", "A disk of the network (%s)" % node))
            self.assertIsNone(rows["sdb"].get("go"))
            go = rows["sda"]["go"]
            self.assertEqual(place["acts"][go]["href"], "/hosts/loquat/card?" + urllib.parse.urlencode({"on": node, "drive": sd["id"]}))
            st, one, _h = self.call("GET", place["acts"][go]["href"], headers={"Accept": "application/json"})
            self.assertEqual(st, 200, one)
            text = json.dumps(one["place"])
            for words in ("Generic SD/MMC", "C542CARD", "OLDBOOT", "rootfs", "Type sda"):       # (something is on it: its name is typed)
                self.assertIn(words, text)
            do = "card:loquat:%s:%s:%s" % (node, sd["seen"], sd["id"])
            self.assertEqual(one["acts"][do], dict(one["acts"][do], post="/hosts/loquat/card",
                                                   fields={"on": node, "drive": sd["id"], "seen": sd["seen"]}))
            st, body, _c = self.page("/hosts/loquat/card?" + urllib.parse.urlencode({"on": node, "drive": sd["id"]}))
            self.assertIn("Type sda", body)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts, **kw: started.append((action, hosts, kw)) or "j1"):
            req = urllib.request.Request(self.url + "/hosts/loquat/card", data=urllib.parse.urlencode(
                {"on": node, "drive": sd["id"], "seen": sd["seen"], "typed": "sda"}).encode(), headers={"Authorization": "Bearer tok"})
            try:
                urllib.request.urlopen(req).close()
            except urllib.error.HTTPError as e:
                e.close()
        self.assertEqual(started, [("card", ["loquat", node], {"user": "phone", "at": sd["id"], "module": "seen-%s,typed-sda" % sd["seen"]})])
        failed = {"id": "j1", "hosts": ["loquat", node], "action": "card", "state": "failed", "user": "phone", "ask": {}, "rc": 1}
        with mock.patch.object(self.c, "job", return_value=failed):
            st, page, _c = self.page("/jobs/j1")
            self.assertEqual(st, 200)
            self.assertIn("Not written, or only in part", page)
            self.assertNotIn("Not written:", page)          # (a card cut off half way is not "not written")
        # its job: kiwi-server card, the drive as shown, its build's SHA-256, never without its mark
        argv = self.c.argv("card", ["loquat", node], sd["id"], "seen-" + sd["seen"])
        pairs = [argv[i:i + 2] for i in range(len(argv))]
        self.assertEqual(argv[argv.index("card"):argv.index("card") + 4], ["card", self.c.fleet_path, "loquat", sd["id"]])
        with open(image, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        for x in (["--on", node], ["--seen", sd["seen"]], ["--file", image], ["--sha256", sha]):
            self.assertIn(x, pairs)
        self.assertIn("--erase", argv)
        typed = self.c.argv("card", ["loquat", node], sd["id"], "seen-%s,typed-sdb" % sd["seen"])
        self.assertIn(["--typed", "sdb"], [typed[i:i + 2] for i in range(len(typed))])
        for hosts, at, module in ((["loquat", node], sd["id"], ""), (["loquat"], sd["id"], "seen-" + sd["seen"]),
                                  (["loquat", "loquat"], sd["id"], "seen-" + sd["seen"]), (["loquat", node], "/dev/sda", "seen-" + sd["seen"]),
                                  (["loquat", node], sd["id"], "seen-%s,typed-sd;b" % sd["seen"]), ([node, "loquat"], sd["id"], "seen-" + sd["seen"])):
            with self.assertRaises(KiwiError, msg=(hosts, at, module)):
                self.c.argv("card", hosts, at, module)

    # ---- install media ----------------------------------------------------------------------------------------
    def test_listing_ten_machines_opens_no_image(self):
        import yaml
        from kiwiserver import config, install
        self.network(NO_MASTER)
        data = yaml_load(self.c.fleet_path)
        data["hosts"] = {"node%d" % i: dict(data["hosts"]["mango"]) for i in range(10)}
        util.write_text(self.c.fleet_path, yaml.safe_dump(data))
        fleet = config.Fleet.load(self.c.fleet_path)
        images = set()
        for name, h in fleet.hosts.items():
            path = os.path.join(self.c.media_dir(), name, name + ".iso")
            images.add(path)
            util.write_text(path, "iso")
            util.write_text(path + ".id", name)
            install.made(h, path)
        self.c.fleet_info(fresh=True)
        opened, real = [], open

        def count(path, *args, **kw):
            if path in images:
                opened.append(path)
            return real(path, *args, **kw)

        with mock.patch("builtins.open", count):
            self.assertEqual(self.page("/machines")[0], 200)
            hosts = self.call("GET", "/api/machines")[1]["hosts"]
            self.assertEqual([h["media"]["size"] for h in hosts], [3] * 10)
            steps = self.call("GET", "/api/steps")[1]["steps"]
            self.assertEqual([s["media"]["state"] for s in steps], ["ready"] * 10)
            self.assertEqual(opened, [])
            self.assertEqual(self.call("GET", "/api/machines/node0/media?info=1")[1]["state"], "ready")
            self.assertEqual(opened, [os.path.join(self.c.media_dir(), "node0", "node0.iso")])
        with mock.patch.object(thin, "open_media", return_value=io.BytesIO(b"bad")):
            self.assertTrue(self.call("GET", "/api/machines/node1/media?info=1")[1]["outdated"])

    def test_thin_download_keeps_the_size_it_checked(self):
        from kiwiserver import config, install
        self.network(NO_MASTER)
        stock = os.path.join(self.c.media_dir(), "stock.iso")
        iso = os.path.join(self.c.media_dir(), "mango", "mango.iso")
        util.write_text(stock, "original")
        proc = mock.Mock(stdout=io.BytesIO(b"original"), stderr=io.BytesIO())
        proc.wait.return_value = 0
        thin.write(["make"], stock, iso, popen=mock.Mock(return_value=proc))
        util.write_text(iso + ".id", "fresh")
        install.made(config.Fleet.load(self.c.fleet_path).hosts["mango"], iso)
        check = install.checked_media

        def replace(path, sha):
            f = check(path, sha)
            os.unlink(path)
            return f
        with mock.patch.object(install, "checked_media", replace):
            st, body, headers = self.call("GET", "/api/machines/mango/media", raw=True, headers={"Range": "bytes=3-"})
        self.assertEqual((st, body, headers.get("Content-Range")), (206, b"ginal", "bytes 3-7/8"))

    def test_expiry_on_machine_page_and_media_page(self):
        from kiwiserver import config, install, mediaexpiry
        hosts = self.network()
        name = next(n for n, h in hosts.items() if h.get("role") == "master")
        iso = os.path.join(self.c.media_dir(), name, name + ".iso")
        util.write_text(iso, "iso")
        util.write_text(iso + ".id", "0123456789abcdef")
        install.made(config.Fleet.load(self.c.fleet_path).hosts[name], iso)
        mediaexpiry.record(self.c.media_dir(), name, iso, [iso + ".id", iso + ".install"])
        self.c.fleet_info(fresh=True)
        url = "/api/machines/%s/media?info=1" % name
        info = self.call("GET", url)[1]
        self.assertEqual(info["state"], "ready")
        line = mediaexpiry.line(info["made"], 7)
        for page in ("/hosts/%s/install-media", "/hosts/%s"):
            html = self.page(page % name)[1]
            self.assertTrue(line in html, page)
        self.c.media_tick(info["made"] + 7 * mediaexpiry.DAY)
        self.assertEqual(self.call("GET", url)[1]["state"], "ready")
        self.c.media_tick(info["made"] + 7 * mediaexpiry.DAY + 3600)
        self.assertEqual(self.call("GET", url)[1]["state"], "none")
        html = self.page("/hosts/%s/install-media" % name)[1]
        self.assertTrue(line not in html and "Make" in html)

    def test_only_matching_media_are_offered_by_hand(self):
        import yaml
        from kiwiserver import config, install
        self.network()
        data = yaml_load(self.c.fleet_path)
        name = next(n for n, h in data["hosts"].items() if h.get("role") == "master")
        host = data["hosts"][name]
        host.update(target="ucore", disk="/dev/sda", vps={"server": "west", "provider": "netcup"})
        iso = os.path.join(self.c.media_dir(), name, name + ".iso")
        url = "/api/machines/%s/media" % name
        page = "/hosts/%s/media" % name
        util.write_text(iso, "iso")
        util.write_text(iso + ".id", "fresh")
        def save():
            util.write_text(self.c.fleet_path, yaml.safe_dump(data))
            self.c.fleet_info(fresh=True)
            return config.Fleet.load(self.c.fleet_path).hosts[name]
        install.made(save(), iso)
        self.assertEqual(self.call("GET", url, raw=True)[:2], (200, b"iso"))
        host.update(target="coreos-ram", unlock={"rings": []})
        h = save()
        for what in ("target", "scratch", "missing", "bytes"):
            if what == "scratch":
                h.cfg["ram"] = {"scratch_disk": "/dev/vda"}
                install.made(h, iso)
            elif what == "missing":
                os.remove(iso + ".install")
            elif what == "bytes":
                install.made(save(), iso)
                util.write_text(iso, "bad")
            with self.subTest(what=what):
                step = self.call("GET", "/api/steps?machine=" + name)[1]["steps"][0]
                self.assertIn("again", step["title"] + step["text"])
                self.assertNotIn("disk stays", step["text"])
                self.assertNotIn("Fetch install media", [a["label"] for a in step["actions"]])
                self.assertNotEqual(step["media"]["state"], "ready")
                self.assertNotIn('href="%s"' % page, self.page("/")[1])
                self.assertNotIn('href="%s"' % page, self.page("/hosts/%s/install-media" % name)[1])
                self.assertNotEqual(self.page(page)[0], 200)
                self.assertNotEqual(self.call("GET", url, raw=True)[0], 200)
        install.made(save(), iso)
        step = self.call("GET", "/api/steps?machine=" + name)[1]["steps"][0]
        self.assertIn("disk stays", step["text"])
        self.assertEqual(self.call("GET", url, raw=True)[:2], (200, b"bad"))
        state = self.c.media_state

        def replaced(*args, **kw):
            checked = state(*args, **kw)
            util.write_text(iso, "another installer")
            return checked
        with mock.patch.object(self.c, "media_state", replaced):
            self.assertEqual(self.call("GET", url, raw=True)[0], 409)
            util.write_text(iso, "iso")
            install.made(save(), iso)
            st, back, _c = self.page(page)
            self.assertEqual((st, back.split("?")[0]), (303, "/hosts/" + name))
        self.assertIn("Make them again", self.page(back)[1])

    def test_a_page_does_not_look_up_a_nickname(self):
        import yaml
        from kiwiserver import netcup
        self.network()
        data = yaml_load(self.c.fleet_path)
        name = next(n for n, h in data["hosts"].items() if h.get("role") == "master")
        data["hosts"][name]["vps"] = {"provider": "netcup", "server": "west"}
        util.write_text(self.c.fleet_path, yaml.safe_dump(data))
        util.write_text(os.path.join(self.dir, "secrets", "netcup.token"), "{}")
        with mock.patch.object(netcup.Netcup, "find", return_value={"id": 7}) as find:
            self.c.fleet_info(fresh=True)
            self.assertIn("west", self.page("/")[1])
            action = self.call("GET", "/api/steps?machine=" + name)[1]["steps"][0]["actions"][-1]
            self.assertIn("west", action["confirm"])
            self.assertTrue(action["job"]["confirmed"])
            find.assert_not_called()
            self.assertEqual(self.call("POST", "/api/jobs", action["job"])[0], 200)
            find.assert_called_once()               # (the click pins the server the name means now: the job changes no other)

    def test_a_controller_has_them_made_and_fetches_them(self):
        """kiwi-server build on a computer without the programs for it (a Flatpak): the job, its log, the file, checked (backlog 150)."""
        from kiwiserver import controlsync
        self.network()
        master = next(n for n, h in self.hosts().items() if h.get("role") == "master")
        folder = os.path.join(self.c.media_dir(), master)
        os.makedirs(folder, exist_ok=True)
        data = os.urandom((2 << 20) + 5)
        from kiwiserver import config, install
        iso = os.path.join(folder, master + ".iso")
        util.write_bytes(iso, data, 0o600)
        util.write_text(iso + ".id", "fresh")
        util.write_text(iso + ".bare", "bare")
        install.made(config.Fleet.load(self.c.fleet_path).hosts[master], iso)
        api = controlsync.Api(self.url)
        api.token = "tok"
        here = os.path.join(self.tmp, "here")
        with mock.patch.object(controlsync, "api_for", lambda *_a, **_k: (api, "key")), mock.patch.object(controlsync, "push_api", lambda *_a, **_k: 0), \
                mock.patch.object(controlsync, "pull_api", lambda *_a, **_k: 0):
            path, size = controlsync.media_api(self.dir, "fleet.yaml", master, here)
        self.assertEqual((path, size), (os.path.join(here, master, master + ".iso"), len(data)))
        with open(path, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).digest(), hashlib.sha256(data).digest())
        self.assertEqual(install.media_id(path), "fresh")
        self.assertEqual(install.built(path), install.built(iso))
        self.assertTrue(install.saved_media(self.c.fleet_path, master, path))
        self.assertTrue(os.path.isfile(path + ".bare"))
        self.assertIn("build", [j["action"] for j in self.c.jobs()])
        self.assertIn("install media fetched", str(self.c.audit_tail(5)))

    def test_install_media_stream_with_range_and_sha256(self):
        self.streamed(lambda iso, data: util.write_bytes(iso, data, 0o600))

    def test_media_kept_thin_stream_the_same(self):
        """What a control node keeps of Fedora CoreOS' image is its difference from the stock one (thin.py)."""
        def keep(iso, data):
            stock = os.path.join(self.c.media_dir(), "stock.iso")
            util.write_bytes(stock, data[:99990] + b"-" * 20 + data[100010:])           # (the range below starts in the machine's own)
            whole = os.path.join(self.c.media_dir(), "whole")
            util.write_bytes(whole, data)
            thin.write(["cat", whole], stock, iso)
            os.remove(whole)
        self.streamed(keep)
        self.assertEqual([x for _d, _s, f in os.walk(self.c.media_dir()) for x in f if x.endswith((".iso", ".thin"))], ["stock.iso"])

    def streamed(self, keep):
        from kiwiserver import config, install
        self.network()
        master = next(n for n, h in self.hosts().items() if h.get("role") == "master")
        data = os.urandom(300000)
        iso = os.path.join(self.c.media_dir(), master, master + ".iso")
        os.makedirs(os.path.dirname(iso), exist_ok=True)
        keep(iso, data)
        util.write_text(iso + ".id", "fresh")
        install.made(config.Fleet.load(self.c.fleet_path).hosts[master], iso)
        self.assertEqual(b"".join(iter(lambda f=thin.open_media(thin.find(iso)): f.read(70001), b"")), data)
        sha = hashlib.sha256(data).hexdigest()
        st, info, headers = self.call("GET", "/api/machines/%s/media?info=1" % master)
        self.assertEqual(st, 200, info)
        self.assertEqual(info, {"state": "ready", "size": len(data), "kind": "iso", "file": master + ".iso", "sha256": sha,
                                "install": install.built(iso), "media_id": "fresh",
                                "outdated": False, "url": "/api/machines/%s/media" % master})
        before = len(self.audit(5000))
        st, body, headers = self.call("GET", "/api/machines/%s/media" % master, raw=True)
        self.assertEqual((st, body), (200, data))
        self.assertEqual(headers["Content-Length"], str(len(data)))
        self.assertEqual(headers["X-Content-SHA256"], sha)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers.get("Accept-Ranges"), "bytes")
        self.assertIn(master + ".iso", headers["Content-Disposition"])
        # a phone goes on where its download broke off
        st, part, headers = self.call("GET", "/api/machines/%s/media" % master, headers={"Range": "bytes=100000-"}, raw=True)
        self.assertEqual((st, part), (206, data[100000:]))
        self.assertEqual(headers["Content-Range"], "bytes 100000-%d/%d" % (len(data) - 1, len(data)))
        st, part, _h = self.call("GET", "/api/machines/%s/media" % master, headers={"Range": "bytes=10-19"}, raw=True)
        self.assertEqual((st, part), (206, data[10:20]))
        st, part, headers = self.call("GET", "/api/machines/%s/media" % master, headers={"Range": "bytes=-5"}, raw=True)
        self.assertEqual((st, part, headers["Content-Length"]), (206, data[-5:], "5"))
        st, out, headers = self.call("GET", "/api/machines/%s/media" % master, headers={"Range": "bytes=999999-"}, raw=True)
        self.assertEqual((st, headers["Content-Range"]), (416, "bytes */%d" % len(data)))
        # made anew meanwhile (another ETag than the phone's part is of): the whole file again
        st, body, _h = self.call("GET", "/api/machines/%s/media" % master, raw=True,
                                 headers={"Range": "bytes=10-19", "If-Range": '"%s"' % ("0" * 64)})
        self.assertEqual((st, body), (200, data))
        st, part, _h = self.call("GET", "/api/machines/%s/media" % master, raw=True,
                                 headers={"Range": "bytes=10-19", "If-Range": '"%s"' % sha})
        self.assertEqual((st, part), (206, data[10:20]))
        st, body, headers = self.call("HEAD", "/api/machines/%s/media" % master, raw=True)
        self.assertEqual((st, body, headers["Content-Length"], headers["X-Content-SHA256"]), (200, b"", str(len(data)), sha))
        fetched = [e for e in self.audit(5000)[::-1][before:] if e["what"] == "install media fetched"]
        self.assertEqual([(e["user"], e["hosts"], e.get("range")) for e in fetched],
                         [("phone", [master], None), ("phone", [master], "bytes=100000-"), ("phone", [master], "bytes=10-19"),
                          ("phone", [master], "bytes=-5"), ("phone", [master], None), ("phone", [master], "bytes=10-19")])
        # on /api/steps and /api/machines too
        machine = next(h for h in self.call("GET", "/api/machines")[1]["hosts"] if h["name"] == master)
        self.assertEqual(machine["media"], {"state": "ready", "size": len(data)})
        # while a job makes them anew: not fetched half written
        job = {"id": "20991231-000000-aaaaaa", "action": "build", "hosts": [master], "user": "phone", "state": "running",
               "started": 1, "ended": None, "rc": None}
        util.write_text(os.path.join(self.c.jobs_dir, job["id"] + ".json"), json.dumps(job))
        self.assertEqual(self.call("GET", "/api/machines/%s/media?info=1" % master)[1]["state"], "building")
        st, out, _h = self.call("GET", "/api/machines/%s/media" % master)
        self.assertEqual((st, out["state"]), (409, "building"))
        self.assertEqual(self.call("GET", "/api/machines/nobody/media?info=1")[0], 404)
        os.remove(os.path.join(self.c.jobs_dir, job["id"] + ".json"))
        # made by a job, removed from here, as the machine's page does
        st, out, _h = self.call("POST", "/api/machines/%s/media" % master, {"what": "drop"})
        self.assertEqual((st, out["media"]["state"]), (200, "none"), out)
        self.assertFalse(os.path.exists(iso))
        self.assertEqual((self.audit(1)[0]["user"], self.audit(1)[0]["what"]), ("phone", "install media removed"))
        st, out, _h = self.call("GET", "/api/machines/%s/media" % master)
        self.assertEqual((st, out["state"]), (404, "none"))
        st, out, _h = self.call("POST", "/api/machines/%s/media" % master, {"what": "make"})
        self.assertEqual(st, 200, out)
        self.assertEqual(self.c.job(out["job"])["action"], "build")
        for _ in range(200):                # (the job's end, before the test's folder goes)
            if self.c.job(out["job"])["state"] in ("ok", "failed"):
                break
            time.sleep(0.05)
        self.assertEqual(self.call("POST", "/api/machines/%s/media" % master, {"what": "burn"})[0], 400)
        self.assertEqual(self.call("POST", "/api/machines/nobody/media", {"what": "make"})[0], 404)

    def test_a_desktops_install_media_and_settings(self):
        self.network()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {"pentest-1": {}}), 0o600)
        self.c.save_fleet()
        made = []

        def build(meta, argv, secret=None):
            out = argv[argv.index("--output") + 1]
            os.makedirs(os.path.dirname(out), exist_ok=True)
            write(out, "an iso")
            from kiwiserver import mediaexpiry
            mediaexpiry.record(self.c.media_dir(), "pentest-1", out)
            meta.update(state="ok", rc=0)
            self.c._write(meta)
            made.append((list(argv), secret))
        self.enterContext(mock.patch.object(self.c, "_run", build))
        from kiwiserver import machineagent
        self.enterContext(mock.patch.object(machineagent, "url", lambda fleet, ms: "https://control.test.home"))
        st, inst, headers = self.call("GET", "/api/desktops/pentest-1/install")
        self.assertEqual(st, 200, inst)
        self.assertEqual(inst["install"]["system"], "bluefin")
        self.assertIn({"value": "phoenix", "label": "Phoenix Desktop"}, inst["systems"])
        st, inst, _h = self.call("PUT", "/api/desktops/pentest-1/install", {
            "system": "phoenix", "keymap": "de", "disk": "/dev/nvme0n1", "network": {"address": "192.168.1.40/24",
                                                                                    "gateway": "192.168.1.1", "dns": "192.168.1.1"},
            "wifi": {"ssid": "Home", "password": "wifi-pass-1"}})
        self.assertEqual(st, 200, inst)
        self.assertEqual(inst["install"]["wifi"], {"ssid": "Home", "password_set": True})
        self.assertNotIn("wifi-pass-1", json.dumps(inst))
        self.assertNotIn("wifi-pass-1", json.dumps(self.call("GET", "/api/desktops/pentest-1/install", token=None, cookie=True)[1]))
        st, inst, _h = self.call("PUT", "/api/desktops/pentest-1/install", {"keymap": "fr", "wifi": {"ssid": "Home", "password": ""}})
        block = __import__("yaml").safe_load(util.read_text(path))["clients"]["pentest-1"]["install"]
        self.assertEqual((block["keymap"], block["system"], block["wifi"]), ("fr", "phoenix", {"ssid": "Home", "password": "wifi-pass-1"}))
        st, out, _h = self.call("PUT", "/api/desktops/pentest-1/install", {"system": "windows"})
        self.assertEqual((st, list(out["wrong"])), (400, ["system"]), out)
        st, out, _h = self.call("PUT", "/api/desktops/pentest-1/install", {"colour": "red"})
        self.assertEqual((st, list(out["wrong"])), (400, ["colour"]), out)
        self.assertEqual(self.call("GET", "/api/desktops/nobody/install")[0], 404)
        # its install media: a desk-build with its enrolment code on the job's input, then the file
        st, out, _h = self.call("POST", "/api/desktops/pentest-1/media", {"what": "make"})
        self.assertEqual(st, 200, out)
        for _ in range(100):
            if made:
                break
            time.sleep(0.05)
        argv, secret = made[0]
        self.assertIn("--join-stdin", argv)
        self.assertIn("/api/client/join/", secret)
        self.assertFalse(any("/api/client/join/" in a for a in argv))
        st, info, _h = self.call("GET", "/api/desktops/pentest-1/media?info=1")
        self.assertEqual((info["state"], info["kind"], info["sha256"]), ("ready", "iso", hashlib.sha256(b"an iso").hexdigest()))
        self.assertEqual(info["url"], "/api/desktops/pentest-1/media")
        self.assertTrue(info["deletion"] in self.page("/desktops/pentest-1")[1])
        self.assertEqual(self.page("/desktops/pentest-1/media")[0], 200)
        st, body, headers = self.call("GET", "/api/desktops/pentest-1/media", raw=True)
        self.assertEqual((st, body, headers["X-Content-SHA256"]), (200, b"an iso", hashlib.sha256(b"an iso").hexdigest()))
        st, part, _h = self.call("GET", "/api/desktops/pentest-1/media", headers={"Range": "bytes=3-"}, raw=True)
        self.assertEqual((st, part), (206, b"iso"))
        # a desk-build through POST /api/jobs is made the same way, with its code
        st, out, _h = self.call("POST", "/api/jobs", {"action": "desk-build", "hosts": ["pentest-1"]})
        self.assertEqual(st, 200, out)
        for _ in range(100):
            if len(made) == 2:
                break
            time.sleep(0.05)
        self.assertIn("/api/client/join/", made[1][1])
        # the desktop installed with them joins: their code is used up, and so are they (17 Dec 2026)
        code = re.search(r"/api/client/join/([^);\s]+)", made[1][1]).group(1)
        self.assertEqual(self.call("GET", "/api/desktops/pentest-1/media?info=1")[1]["state"], "ready")
        self.assertEqual(self.call("GET", "/api/client/join/" + code, raw=True)[0], 200)
        self.assertEqual(self.call("GET", "/api/desktops/pentest-1/media")[1]["state"], "none")
        st, out, _h = self.call("POST", "/api/desktops/pentest-1/media", {"what": "drop"})
        self.assertEqual((st, out["media"]["state"]), (200, "none"))
        self.assertEqual(self.call("GET", "/api/desktops/nobody/media?info=1")[0], 404)


if __name__ == "__main__":
    unittest.main()
