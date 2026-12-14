"""The control node's side of the changes a computer sends it (authority.md §1b, step 2; backlog 5): a new group with
its own rules and a LAN group's subnet (POST /api/access: `access --new`, `access … --lan`), and a desktop's settings
(GET and PUT /api/desktops/NAME/settings: `desktop set`, and Kiwi Server's Save as form.doc_changes makes its bodies).
The commands behind them run for real, on a network made by the page's first run in a folder of the test's own (as
tests/test_api_link.py). The computer's side: tests/test_node_writes.py."""
import json
import os
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_kiwiserver import ROOT, StoreBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import control as controlmod, fleettext, util  # noqa: E402

PW = "a long enough password"
WITH_MASTER = {"master_where": "vps", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.1.0/24",
               "lan_gateway": "192.168.1.1", "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30"}
# the commands that read or write only the network's own files run for real; any other one says what it was asked
KIWI = ("import sys\nif sys.argv[1:2] in (['list'], ['roles'], ['targets'], ['access'], ['client'], ['desktop']):\n"
        "    sys.path.insert(0, %r)\n    from kiwiserver import cli\n    sys.exit(cli.main(sys.argv[1:]))\n"
        "print('ran', *sys.argv[1:])\n" % os.path.join(ROOT, "lib"))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class NodeApi(StoreBase):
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
        self.network()

    def call(self, method, path, body=None, token="tok", cookie=False):
        """(status, the answer as JSON)."""
        h = {"Authorization": "Bearer " + token} if token else {}
        if cookie:
            h["Cookie"] = self.cookie
        data = None
        if body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            with e:
                out = e.read()
                return e.code, json.loads(out) if out[:1] == b"{" else out

    def network(self):
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        form_ = dict(WITH_MASTER, password=PW, again=PW, code=self.c.setup_code())
        req = urllib.request.Request(self.url + "/setup", data=urllib.parse.urlencode(form_).encode())
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                cookie = r.headers.get("set-cookie") or ""
        except urllib.error.HTTPError as e:
            with e:
                cookie = e.headers.get("set-cookie") or ""
        self.cookie = cookie.split(";")[0]
        self.assertTrue(self.cookie)
        self.c.fleet_info(fresh=True)

    def fleet_file(self):
        return yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))

    def put_fleet(self, keys, value):
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), keys, value), 0o600)
        self.c.save_fleet()

    def audit(self, n=1):
        return [(e["user"], e["what"]) for e in self.c.audit_tail(n)]


class TestAccessApi(NodeApi):
    """POST /api/access makes a new group with its own rules when `who` names it too (`access --new` on a computer), and
    changes a LAN group's subnet at home (`access … --lan`)."""

    def rules(self):
        st, out = self.call("GET", "/api/access")
        self.assertEqual(st, 200, out)
        return {x["name"]: x for x in out["who"]}

    def test_a_new_group_with_its_rules(self):
        st, out = self.call("POST", "/api/access", {"new": "kids", "who": {"kids": {"reach": ["apps"], "peers": True}}})
        self.assertEqual((st, out), (200, {"saved": ["kids"]}))
        kids = self.rules()["kids"]
        self.assertEqual((kids["kind"], kids["reach"], kids["peers"], kids["admin"]), ("group", ["apps"], True, False))
        self.assertEqual(self.audit(), [("phone", "access rules changed")])
        # what is not named takes what `access --new` gives: a new group reaches the Internet, not the others
        self.assertEqual(self.call("POST", "/api/access", {"new": "guests2", "who": {"guests2": {}}})[0], 200)
        g = self.rules()["guests2"]
        self.assertEqual((g["reach"], g["peers"], g["internet"]), ([], False, True))
        st, out = self.call("POST", "/api/access", {"who": {"nobody": {}}})          # without `new`: none
        self.assertEqual(st, 400)
        self.assertIn("no group or linked network called nobody", out["error"])

    def test_a_lan_group_and_its_subnet(self):
        st, out = self.call("POST", "/api/access", {"new": "lab", "new_lan": "192.168.30.0/24",
                                                    "who": {"lab": {"reach": ["nothing"], "admin": True}}})
        self.assertEqual(st, 200, out)
        lab = self.rules()["lab"]
        self.assertEqual((lab["kind"], lab["range"], lab["admin"]), ("lan", "192.168.30.0/24", True))
        self.assertEqual(self.call("POST", "/api/access", {"who": {"lab": {"subnet": "192.168.31.0/24"}}}), (200, {"saved": ["lab"]}))
        self.assertEqual(self.fleet_file()["defaults"]["lan"]["groups"]["lab"]["subnet"], "192.168.31.0/24")
        vpn = next(n for n, x in self.rules().items() if x["kind"] == "group")
        st, out = self.call("POST", "/api/access", {"who": {vpn: {"subnet": "192.168.40.0/24"}}})
        self.assertEqual(st, 400)
        self.assertIn("only a LAN group has a subnet", out["error"])
        st, out = self.call("POST", "/api/access", {"who": {"lab": {"subnet": "--all"}}})
        self.assertEqual(st, 400)


if __name__ == "__main__":
    unittest.main()
