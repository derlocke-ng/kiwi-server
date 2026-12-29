"""The control node's side of the changes a computer sends it (authority.md §1b, step 2; backlog 5): a new group with
its own rules and a LAN group's subnet (POST /api/access: `access --new`, `access … --lan`), and a desktop's settings
(GET and PUT /api/desktops/NAME/settings: `desktop set`, and Kiwi Server's Save as form.doc_changes makes its bodies).
The commands behind them run for real, on a network made by the page's first run in a folder of the test's own (as
tests/test_api_link.py). The computer's side: tests/test_node_writes.py."""
import copy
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
from test_app_changes import TARGETS, schema  # noqa: E402
from kiwiserver import control as controlmod, fleettext, form, machtable, util  # noqa: E402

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
    changes a LAN group's subnet on site (`access … --lan`)."""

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

    def test_access_with_devices_rolls_back_a_late_refusal(self):
        self.c.kiwi[-1] = KIWI.replace("['access'],", "['access'], ['device'],")
        groups = self.c.fleet_info()["groups"]
        folder = os.path.join(self.dir, "secrets", "devices")
        for name, group in (("anna", "family"), ("bert", "devices")):
            address = groups[group].rsplit(".", 1)[0] + ".42"
            util.write_text(os.path.join(folder, name + ".conf"), "[Interface]\nAddress = %s/32\n" % address)
        before, audit = self.fleet_file(), self.audit()
        body = {"who": {"family": {"block": ["internet", "admin"]}}, "devices": {"anna": ["guests"], "bert": []}}
        code, result = self.call("POST", "/api/access", body)
        self.assertEqual(code, 400, result)
        self.assertIn("last device", result["error"])
        self.assertEqual((self.fleet_file(), self.audit()), (before, audit))
        self.assertFalse(os.path.exists(os.path.join(folder, "groups-wait.json")))
        del body["devices"]["bert"]
        code, result = self.call("POST", "/api/access", body)
        self.assertEqual(code, 200, result)
        self.assertEqual(result["saved"], ["family", "anna"])
        self.assertEqual(result["blocks"], {"family": ["internet", "admin"]})
        self.assertEqual(result["groups_wait"]["anna"]["less"], ["family"])
        self.assertEqual(self.rules()["family"]["block"], ["internet", "admin"])
        self.assertEqual(self.audit(2), [("phone", "anna: VPN groups guests"), ("phone", "access rules changed")])

    def test_a_group_name_is_text_in_the_request(self):
        before = self.rules()
        for value in (123, True, 0, False, [], {}):
            st, out = self.call("POST", "/api/access", {"new": value})
            self.assertEqual(st, 400, out)
            self.assertIn("name", out["error"])
        self.assertEqual(self.rules(), before)

    def test_an_unset_group_name_still_edits_the_rules(self):
        before = self.rules()
        name = next(n for n, x in before.items() if x["kind"] == "group")
        for new in ({}, {"new": ""}, {"new": None}):
            peers = not self.rules()[name]["peers"]
            got = self.call("POST", "/api/access", dict(new, who={name: {"peers": peers}}))
            self.assertEqual(got, (200, {"saved": [name]}))
            self.assertEqual(self.rules()[name]["peers"], peers)
        self.assertEqual(set(self.rules()), set(before))

    def test_what_is_no_rule_is_refused_with_its_field(self):
        """Review of #750: a switch that is not true or false, and a subnet for a VPN group, were taken as false and as
        nothing (200, a VPN range). 400 with `wrong` now, and nothing is changed."""
        before = self.rules()
        vpn = next(n for n, x in before.items() if x["kind"] == "group")
        for body, field in (({"new": "x2", "who": {"x2": {"reach": ["all"], "admin": "yes"}}}, "x2.admin"),
                            ({"who": {vpn: {"peers": 1}}}, "%s.peers" % vpn),
                            ({"new": "kids", "who": {"kids": {"reach": ["apps"], "subnet": "192.168.50.0/24"}}}, "kids.subnet"),
                            ({"new": "lab", "new_lan": "192.168.30.0/24", "who": {"lab": {"subnet": "192.168.31.0/24"}}},
                             "lab.subnet"),
                            ({"who": {vpn: {"subnet": "192.168.40.0/24"}}}, "%s.subnet" % vpn)):
            st, out = self.call("POST", "/api/access", body)
            self.assertEqual((st, list(out.get("wrong") or {})), (400, [field]), body)
        self.assertEqual(self.rules(), before)
        st, out = self.call("POST", "/api/access", {"new": "lab", "new_lan": "192.168.30.0/24",       # its own, again: fine
                                                    "who": {"lab": {"subnet": "192.168.30.0/24"}}})
        self.assertEqual((st, out), (200, {"saved": ["lab"]}))

    def test_a_lan_group_and_its_subnet(self):
        st, out = self.call("POST", "/api/access", {"new": "lab", "new_lan": "192.168.30.0/24",
                                                    "who": {"lab": {"reach": ["nothing"], "admin": True}}})
        self.assertEqual(st, 200, out)
        lab = self.rules()["lab"]
        self.assertEqual((lab["kind"], lab["range"], lab["admin"]), ("lan", "192.168.30.0/24", True))
        self.assertEqual(self.call("POST", "/api/access", {"who": {"lab": {"subnet": "192.168.31.0/24"}}}), (200, {"saved": ["lab"]}))
        self.assertEqual(self.fleet_file()["defaults"]["lan"]["groups"]["lab"]["subnet"], "192.168.31.0/24")
        st, out = self.call("POST", "/api/access", {"who": {"lab": {"subnet": "--all"}}})
        self.assertEqual(st, 400)


class TestDesktopSettingsApi(NodeApi):
    """GET and PUT /api/desktops/NAME/settings: a desktop's settings as its Settings on the page show and save them
    (control.set_computer: machtable.desk_settings' checks, the audit log under the controller)."""

    def setUp(self):
        super().setUp()
        self.put_fleet(["clients"], {"annas-laptop": {}, "office": {"kind": "managed"}})

    def test_who_may(self):
        for method, body in (("GET", None), ("PUT", {"managed": True})):
            self.assertEqual(self.call(method, "/api/desktops/office/settings", body, token=None)[0], 401)
            self.assertEqual(self.call(method, "/api/desktops/office/settings", body, token="nope")[0], 401)
        self.assertEqual(self.call("GET", "/api/desktops/office/settings", token=None, cookie=True)[0], 200)   # the page reads
        self.assertEqual(self.call("PUT", "/api/desktops/office/settings", {}, token=None, cookie=True)[0], 401)
        self.assertEqual(self.call("GET", "/api/desktops/nobody/settings")[0], 404)
        self.assertEqual(self.call("PUT", "/api/desktops/mango/settings", {})[0], 404)           # a machine is no desktop

    def test_as_its_settings_show_them(self):
        st, out = self.call("GET", "/api/desktops/office/settings")
        self.assertEqual(st, 200, out)
        self.assertEqual(out, {"desktop": "office", "settings": {"managed": True, "tunnel": "full", "tunnel_choice": False, "rings": [], "apps": [],
                                                                "auto_connect": True},
                               "rings": machtable.rings_of(self.fleet_file())})
        self.assertEqual(self.call("GET", "/api/desktops/annas-laptop/settings")[1]["settings"],
                         {"managed": False, "tunnel": "", "tunnel_choice": False, "rings": [], "apps": [], "auto_connect": True})

    def test_saved_as_its_settings_save_them(self):
        st, out = self.call("PUT", "/api/desktops/annas-laptop/settings", {"managed": True, "tunnel": "split", "tunnel_choice": True})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["settings"], {"managed": True, "tunnel": "split", "tunnel_choice": True, "rings": [], "apps": [],
                                           "auto_connect": True})
        self.assertEqual(self.fleet_file()["clients"]["annas-laptop"], {"kind": "managed", "tunnel": "split", "tunnel_choice": True})
        self.assertEqual(self.audit(), [("phone", "changed the settings of the desktop annas-laptop")])
        self.assertEqual(self.call("PUT", "/api/desktops/annas-laptop/settings", {"tunnel": "full", "tunnel_choice": False})[1]["settings"]
                         ["tunnel"], "full")
        self.assertEqual(self.fleet_file()["clients"]["annas-laptop"], {"kind": "managed"})
        # Auto-connect (backlog 196, 18 Dec 2026): on unless turned off, and only off is written
        self.assertIs(self.call("PUT", "/api/desktops/annas-laptop/settings", {"auto_connect": False})[1]["settings"]["auto_connect"], False)
        self.assertEqual(self.fleet_file()["clients"]["annas-laptop"], {"kind": "managed", "auto_connect": False})
        self.call("PUT", "/api/desktops/annas-laptop/settings", {"auto_connect": True})
        self.assertEqual(self.fleet_file()["clients"]["annas-laptop"], {"kind": "managed"})
        before = self.fleet_file()
        for body, field, why in (({"colour": "red"}, "colour", "There is no such setting."),
                                 ({"managed": "yes"}, "managed", "true or false"),
                                 ({"auto_connect": "on"}, "auto_connect", "true or false"),
                                 ({"rings": "infra"}, "rings", "a list"),
                                 ({"managed": False, "tunnel": "off"}, "tunnel", "the tunnel of an unmanaged desktop"),
                                 ({"tunnel_choice": "yes"}, "tunnel_choice", "true or false"),
                                 ({"tunnel": "off", "tunnel_choice": True}, "tunnel_choice", "no user choice"),
                                 ({"tunnel": "half"}, "tunnel", "full, split or off"),
                                 ({"rings": ["away"]}, "rings", "no Tang server called away"),
                                 ({"apps": "org.gimp.GIMP"}, "apps", "a list of Flatpak app ids"),
                                 ({"apps": ["gimp"]}, "apps", "'gimp' is not a Flatpak app id")):
            st, out = self.call("PUT", "/api/desktops/annas-laptop/settings", body)
            self.assertEqual((st, list(out["wrong"])), (400, [field]), body)
            self.assertIn(why, out["wrong"][field])
        self.assertEqual(self.fleet_file(), before)

    def test_kiwi_servers_save_comes_out_as_its_page_saves_it(self):
        """Kiwi Server changes a desktop with the page's own functions and sends what changed (form.doc_changes): the
        node's copy is then what Kiwi Server has."""
        old = self.fleet_file()
        rings = machtable.rings_of(old)
        new = copy.deepcopy(old)
        new["clients"]["annas-laptop"] = machtable.desk_install(machtable.desk_settings(
            new["clients"]["annas-laptop"], managed=True, tunnel="split", choice=True, rings=rings[:1], network_rings=rings),
            keymap="de", wifi={"ssid": "Home", "password": "a wifi password"}, network={"address": "192.168.1.40/24",
                                                                                        "gateway": "192.168.1.1"})
        new["clients"]["office"] = machtable.desk_settings(new["clients"]["office"], managed=False, network_rings=rings)
        bodies, rest = form.doc_changes(schema(), TARGETS, old, new)
        self.assertEqual(rest, [])
        self.assertEqual([(b["desktop"], "settings" in b) for b in bodies], [("annas-laptop", True), ("annas-laptop", False),
                                                                             ("office", True)])
        for b in bodies:
            what = "settings" if "settings" in b else "install"
            st, out = self.call("PUT", "/api/desktops/%s/%s" % (b["desktop"], what), b[what])
            self.assertEqual(st, 200, out)
        self.assertEqual(self.fleet_file()["clients"], new["clients"])
        # and back: a Wi-Fi taken away is null, a setting taken away "", there as here
        back = copy.deepcopy(new)
        back["clients"]["annas-laptop"] = machtable.desk_install(back["clients"]["annas-laptop"], keymap="", wifi={}, network="")
        bodies, rest = form.doc_changes(schema(), TARGETS, new, back)
        self.assertEqual(bodies[0]["install"], {"keymap": "", "network": "", "wifi": None})
        self.assertEqual(self.call("PUT", "/api/desktops/annas-laptop/install", bodies[0]["install"])[0], 200)
        self.assertEqual(self.fleet_file()["clients"], back["clients"])


if __name__ == "__main__":
    unittest.main()
