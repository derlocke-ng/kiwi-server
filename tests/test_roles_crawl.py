"""Nothing a viewer or an operator reads carries a secret (docs/design/controllers.md, Roles), on a network as `init` makes it,
with the real command line behind the page and the real secret store: every page and API route they may read is asked over
a socket and searched for every secret value the network has (compliance.secret_values: the fleet file's, each module's,
all key material in secrets/). tests/test_may.py does the same with made-up marks; this one finds what nobody thought of
marking. No machine exists and none is asked."""
import json
import os
import re
import shutil
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, WebBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import cli, compliance, config, control as controlmod, may, store as storemod  # noqa: E402

WG = "kPq3mV0lYw1b2c3d4e5f6g7h8i9j0kLmNoPqRsTuVwX="       # made up; in the fleet file as a master's exit key
ANSWERS = {"store": False, "admin_key": "generate", "domain": "home", "master_where": "vps", "master_address": "203.0.113.10",
           "master_name": "trifle", "exit": "custom", "exit_key": WG, "exit_address": "10.66.1.2/32", "exit_country": "Germany",
           "exit_psk": WG, "exit_peer": WG, "exit_endpoint": "185.65.135.1:51820", "lan_subnet": "192.168.1.0/24",
           "lan_gateway": "192.168.1.1",
           "nodes": [{"name": "plum", "preset": "cloud", "address": "192.168.1.30"},
                     {"name": "lime", "preset": "gateway", "address": "192.168.1.31"}]}
PEOPLE = {"anna": "admins", "olga": "operators", "vik": "viewers"}
JOB = "20261222-101010-abcdef"
# what the store holds that is public: certificates, the public halves of keys, who can open it
PUBLIC = re.compile(r"\.pub$|\.crt$|cert.*\.pem$|CA\.pem$|public|known_hosts|fingerprint|recipients|controllers\.json$")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class CrawlTest(WebBase):
    def setUp(self):
        StoreBase.setUp(self)
        # (PYTHONPATH: the page asks the command line, `python -m kiwiserver`, from the network's folder)
        home = mock.patch.dict(os.environ, {"HOME": os.path.join(self.tmp, "home"), "PYTHONPATH": os.pathsep.join(
            [os.path.dirname(os.path.dirname(cli.__file__))] + [x for x in [os.environ.get("PYTHONPATH")] if x])})
        home.start()
        self.addCleanup(home.stop)
        os.makedirs(os.environ["HOME"])
        path = self.f.path
        os.remove(path)
        shutil.rmtree(self.secrets, ignore_errors=True)
        answers = os.path.join(self.tmp, "answers.json")
        with open(answers, "w") as fh:
            json.dump(ANSWERS, fh)
        rc, _out, err = self.run_cli("init", path, "--answers", answers)
        self.assertEqual(rc, 0, err)
        with open(path, "a") as fh:
            fh.write("clients:\n  office-pc: {kind: desktop, managed: true}\n")
        self.assertEqual(self.run_cli("list", path, "--porcelain")[0], 0)           # (makes the seed, as a first look does)
        self.f = config.Fleet.load(path)
        os.makedirs(os.path.join(self.secrets, "devices"), exist_ok=True)
        with open(os.path.join(self.secrets, "devices", "annas-phone.conf"), "w") as fh:
            fh.write("[Interface]\nPrivateKey = 4Dev1ceK3yMadeUpForThisTestOnly0000000000000=\nAddress = 10.9.3.7/32\n")
        self.init()
        self.c = controlmod.Control(path, run_dir=os.path.join(self.tmp, "ram"))
        self.c.set_password(self.PW)
        self.server, port = serve_app(self, __import__("kiwiserver.web", fromlist=["web"]).make_app(self.c), log_level="error")
        self.url, self.cookie = "http://127.0.0.1:%d" % port, ""
        storemod.Store.for_fleet(path).lock()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.c.has_accounts = lambda: True
        self.c.accounts_read = mock.Mock(side_effect=controlmod.KiwiError("no answer"))
        self.c._roles_put({p: {g} for p, g in PEOPLE.items()})
        for name, person in (("annas-laptop", "anna"), ("olgas-phone", "olga"), ("viks-phone", "vik")):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.c.set_person(name, person)

    def fetch(self, path, headers):
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        try:
            with urllib.request.build_opener(Stay).open(urllib.request.Request(self.url + path, headers=headers), timeout=60) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read()

    def secrets_of(self):
        fleet = config.Fleet.load(self.f.path)
        out = compliance.secret_values(fleet, fleet.hosts, cli.modset(fleet))
        out = {v: w for v, w in out.items() if not PUBLIC.search(w) and len(v) >= 8}
        out[self.PW] = "the network password"
        return {v.encode(): w for v, w in out.items()}

    def test_every_page_they_may_read(self):
        secret = self.secrets_of()
        self.assertGreater(len(secret), 10)
        self.assertIn(WG.encode(), secret)
        token = lambda who: {"Authorization": "Bearer " + self.c._controller_token(who), "Accept": "application/json"}   # noqa: E731
        page = lambda who: {"Cookie": "kiwi_session=" + self.c.login_person(who, "127.0.0.1", [PEOPLE[who]])}             # noqa: E731
        machines = [h["name"] for h in self.c.fleet_info()["hosts"]]
        self.assertEqual(sorted(machines), ["lime", "plum", "trifle"])
        found, answered = {}, 0
        for (method, path), rule in sorted(may.ROUTES.items()):
            if method != "GET" or rule not in ("read", "jobs") or path == "/api/v1/events":     # (a stream: it never ends)
                continue
            names = ["office-pc"] if "desktops" in path else ["annas-phone"] if "devices" in path else machines if "{name}" in path else [""]
            for name in names:
                url = re.sub(r"\{[^}]+\}", lambda m: JOB if m.group(0) == "{jid}" else name, path)       # noqa: B023
                for who, headers in (("vik", token("viks-phone")), ("olga", token("olgas-phone"))) if path.startswith("/api/") else \
                        (("vik", page("vik")), ("olga", page("olga"))):
                    status, body = self.fetch(url, headers)
                    answered += status == 200
                    self.assertNotEqual(status, 500, url)
                    for value, where in secret.items():
                        if value in body:
                            found.setdefault("%s as %s" % (url, who), []).append(where)
        self.assertEqual(found, {})
        self.assertGreater(answered, 100)
        # the way round: an admin's answer has one, and this finds it
        status, body = self.fetch("/api/devices/annas-phone", token("annas-laptop"))
        self.assertEqual((status, [w for v, w in secret.items() if v in body]), (200, ["secrets/devices/annas-phone.conf"]))


if __name__ == "__main__":
    unittest.main()
