"""Remove a desktop and link a network by its link file, for Kiwi (the Android app): the control page's own
functions as JSON. DELETE /api/desktops/{name} is a desktop's *Remove…* (control.remove_computer);
POST /api/federation/invite and /api/federation/accept are Linked networks' *Download link file* and *Link network*
(control.federation_card, control.take_card). The commands behind them run for real, on a network made by the page's
first run in a folder of the test's own."""
import base64
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import ROOT, StoreBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import control as controlmod, federation as fedmod, fleettext, store, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PW = "a long enough password"
WITH_MASTER = {"master_where": "vps", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.1.0/24",
               "lan_gateway": "192.168.1.1", "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30"}
NO_MASTER = {"master_where": "none", "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1",
             "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30", "nodes.0.name": "mango"}
# the commands that read or write only the network's own files run for real (the list, link, desktop remove); any
# other one says what it was asked and does nothing (no machine is reached from a test)
KIWI = ("import sys\nif sys.argv[1:2] in (['list'], ['roles'], ['targets'], ['federate'], ['link'], ['client'], ['desktop']):\n"
        "    sys.path.insert(0, %r)\n    from kiwiserver import cli\n    sys.exit(cli.main(sys.argv[1:]))\n"
        "print('ran', *sys.argv[1:])\n" % os.path.join(ROOT, "lib"))


def key(n):
    """A WireGuard public key's form (44 letters and digits ending in =)."""
    return base64.b64encode(bytes([n]) * 32).decode()


def said_cli_only(lines):
    """The lines of Link network's answer that name a file, a folder or a command (backlog 97): none may."""
    return [x for x in lines if "kiwi-server" in x or "federation.yaml" in x or re.search(r"(?<![\w.])(?:~|\.{1,2})?/[A-Za-z_.~]", x)]


def their_card(name="kiwi2", **change):
    """Another network's link file, as `link --invite` writes it there."""
    entry = dict({"endpoint": "198.51.100.9", "public_key": key(7), "mesh": "10.77.0.0/16", "domain": "internal",
                  "dns": "10.77.0.1", "groups": {"devices": "10.77.3.0/24"}}, **change)
    return fedmod.card_text(name, entry)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestLinkApi(StoreBase):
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

    def page(self, path, form=None):
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        req = urllib.request.Request(self.url + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                     headers={"Cookie": self.cookie} if self.cookie else {})
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, r.read().decode(), (r.headers.get("set-cookie") or "").split(";")[0]
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or e.read().decode(), (e.headers.get("set-cookie") or "").split(";")[0]

    def call(self, method, path, body=None, token="tok", cookie=False):
        """(status, the answer as JSON, its headers)."""
        h = {"Authorization": "Bearer " + token} if token else {}
        if cookie:
            h["Cookie"] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"null"), r.headers
        except urllib.error.HTTPError as e:
            with e:
                out = e.read()
                return e.code, json.loads(out) if out[:1] == b"{" else out, e.headers

    def network(self, form=WITH_MASTER):
        # (its VPN subnet is drawn at random, the partner's here is 10.77.0.0/16: never the same one by chance)
        with mock.patch("kiwiserver.setup.free_mesh", lambda *a, **k: "10.141.0.0/16"):
            _s, _b, self.cookie = self.page("/setup", dict(form, password=PW, again=PW, code=self.c.setup_code()))
        self.assertTrue(self.cookie)
        self.c.fleet_info(fresh=True)

    def fleet_file(self):
        return yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))

    def saved_name(self):
        data = store.decrypt_file(self.c._key(), os.path.join(self.dir, "fleet.yaml.age"))
        return yaml.safe_load(data)["defaults"].get("outside_name")

    def audit(self, n=1):
        return [(e["user"], e["what"]) for e in self.c.audit_tail(n)]

    def no_leftovers(self):
        self.assertFalse([f for f in os.listdir(self.c.run) if f.startswith("tmp")])     # the pasted text is not kept

    # ---- who may ----------------------------------------------------------------------------------------------
    def test_a_controllers_token_only(self):
        self.network()
        for method, path in (("DELETE", "/api/desktops/x"), ("POST", "/api/federation/invite"),
                             ("POST", "/api/federation/accept")):
            self.assertEqual(self.call(method, path, {}, token=None)[0], 401, path)
            self.assertEqual(self.call(method, path, {}, token="nope")[0], 401, path)
            self.assertEqual(self.call(method, path, {}, token=None, cookie=True)[0], 401, path)   # the page has its forms

    # ---- a desktop enrolled from a joined controller -----------------------------------------------------------
    def test_desktop_install_runs_the_control_nodes_script(self):
        """`desktop install`: the control node's own enrolment script, on the stdin of `sudo sh` (or of the other computer's
        shell), never on a command line; a computer that is no controller is told what to do."""
        import contextlib
        import io
        import subprocess
        from kiwiserver import cli, controlsync, machineagent, remote
        self.network()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {"annas-laptop": {}}), 0o600)
        self.c.save_fleet()
        ran, real = [], subprocess.run

        def run(argv, *a, **kw):
            if argv[0] != "sudo":
                return real(argv, *a, **kw)
            ran.append((argv, kw["input"].decode()))
            return subprocess.CompletedProcess(argv, 0)

        def install(*where):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                return cli.main(["desktop", "install", path, "annas-laptop", *where]), err.getvalue()
        with mock.patch.object(controlsync, "remote_of", lambda _d: None):
            rc, said = install("--here")
        self.assertEqual(rc, 1)
        self.assertIn("join it as a controller first", said)
        api = controlsync.Api(self.url)
        api.token = "tok"
        with mock.patch.object(controlsync, "remote_of", lambda _d: {"url": self.url}), \
                mock.patch.object(controlsync, "api_for", lambda *a, **k: (api, None)), \
                mock.patch.object(machineagent, "url", lambda *a: "https://control.home"), \
                mock.patch.object(subprocess, "run", run), \
                mock.patch.object(remote, "run", lambda target, script, data=None, **kw: ran.append(([target, script], data.decode()))):
            self.assertEqual(install("--here"), (0, ""))
            self.assertEqual(install("--ssh", "anna@192.0.2.7"), (0, ""))
        self.assertEqual([argv for argv, _s in ran], [["sudo", "sh"], ["anna@192.0.2.7", "sh"]])
        brought = [re.search(r"^key='([A-Za-z0-9]+) [A-Za-z0-9+/=]+'$", script, re.M).group(1) for _argv, script in ran]
        self.assertNotEqual(*brought)                                   # an enrolment of its own each time
        pins = json.loads(util.read_text(os.path.join(self.dir, "secrets", "pins.json")))
        self.assertEqual(pins[".enrol/desktop/annas-laptop"].split(" ")[1], brought[1])

    # ---- a desktop's Remove… -----------------------------------------------------------------------------------
    def test_a_desktop_is_removed_as_its_page_removes_it(self):
        self.network()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {"annas-laptop": {}, "desk2": {}}), 0o600)
        self.c.save_fleet()
        from desktop_keys import pair
        from kiwiserver import clientagent, config
        config.Fleet.load(self.c.fleet_path).change_pins(lambda pins: pins.update({clientagent.SIGNING % n: pair(n)[1] for n in ("annas-laptop", "desk2")}))
        was, kept = self.c._client_keys()["annas-laptop"], self.c._client_keys()["desk2"]
        self.assertEqual(was["public"], pair("annas-laptop")[1])
        clientagent.keep(self.c.reports_dir, "annas-laptop", b"agent 26\n")
        st, out, _h = self.call("DELETE", "/api/desktops/Annas-Laptop")
        self.assertEqual(st, 200, out)
        self.assertFalse(os.path.exists(clientagent.report_path(self.c.reports_dir, "annas-laptop")))
        # her next one, under the same name: the lost one's key reads nothing of it (17 Dec 2026)
        before = util.read_text(path)
        util.write_text(path, fleettext.put(before, ["clients"], {"annas-laptop": {}, "desk2": {}}), 0o600)
        now = self.c._client_keys()
        self.assertEqual(now["annas-laptop"]["public"], "")             # no key of hers counts before an enrolment of its own
        self.assertEqual(now["desk2"], kept)
        util.write_text(path, before, 0o600)
        self.assertEqual(out["removed"], "annas-laptop")
        self.assertEqual([d["name"] for d in out["desktops"]], ["desk2"])               # as GET /api/desktops lists them
        self.assertEqual(out["desktops"], self.call("GET", "/api/desktops")[1]["clients"])
        self.assertEqual(sorted(self.fleet_file()["clients"]), ["desk2"])
        self.assertEqual(self.audit(), [("phone", "removed the desktop annas-laptop")])
        st, out, _h = self.call("DELETE", "/api/desktops/annas-laptop")
        self.assertEqual((st, out["error"]), (404, "there is no desktop called annas-laptop"))
        self.assertEqual(self.call("DELETE", "/api/desktops/mango")[0], 404)       # a machine is no desktop
        # the page's refusals and errors, said as the page says them
        with mock.patch.object(self.c, "locked", lambda: True):
            st, out, _h = self.call("DELETE", "/api/desktops/desk2")
        self.assertEqual((st, out["error"]), (400, "the secret store is closed: log in"))
        with mock.patch.object(controlmod.Control, "remove_computer", side_effect=KiwiError("the desktop was not removed")):
            st, out, _h = self.call("DELETE", "/api/desktops/desk2")
        self.assertEqual((st, out), (400, {"error": "the desktop was not removed"}))
        self.assertEqual(sorted(self.fleet_file()["clients"]), ["desk2"])
        # the last one: the fleet file has no clients any more, the list is empty
        self.assertEqual(self.call("DELETE", "/api/desktops/desk2")[1], {"removed": "desk2", "desktops": []})
        self.assertNotIn("clients", self.fleet_file())

    # ---- this network's link file ------------------------------------------------------------------------------
    def test_equal_networks_exchange_files_and_sign_both_ways(self):
        import copy
        import subprocess
        from kiwiserver import certs, config, linkinfo, web

        other = copy.copy(self)
        other.dir = os.path.join(self.tmp, "other", "node")
        os.makedirs(other.dir)
        other.c = controlmod.Control(os.path.join(other.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "other-ram"),
                                     kiwi_cmd=[sys.executable, "-c", KIWI])
        self.enterContext(mock.patch.object(other.c, "controller", lambda t: "phone" if t == "tok" else None))
        other.server, port = serve_app(self, web.make_app(other.c), log_level="error")
        other.url = "http://127.0.0.1:%d" % port

        def post(node, path, body=None):
            code, out, _headers = node.call("POST", "/api/federation/" + path, body)
            self.assertEqual(code, 200, out)
            return out

        for node in (self, other):
            node.network(dict(WITH_MASTER, domain="home", network_label="Hütte", **{"nodes.0.name": "mango"}))
            self.assertEqual(node.page("/federation")[0], 200)
            self.assertEqual(node.call("GET", "/api/federation")[0], 200)
            self.assertNotIn("outside_name", node.fleet_file()["defaults"])
            f = config.Fleet.load(node.c.fleet_path)
            certs.ensure_host_cert(linkinfo.ca_dir(f), "mango.home")
            node.card = post(node, "invite")["card"]
            node.name = node.fleet_file()["defaults"]["outside_name"]
            self.assertEqual(yaml.safe_load(node.card)["name"], node.name)
            self.assertRegex(node.name, r"^huette-[a-z2-9]{4}$")
        self.assertNotEqual(self.name, other.name)
        for node, peer in ((self, other), (other, self)):
            row = post(node, "accept", {"card": peer.card})
            saved = node.call("GET", "/api/federation")[1][peer.name]
            for data in (row, saved):
                self.assertEqual((data["domain"], data["mesh"], data["ca"]), ("home", "10.141.0.0/16", ""))
            mesh, domain = fedmod.seen(node.c.federation()[peer.name])
            self.assertEqual(domain, peer.name + ".home")
            self.assertNotEqual(mesh, row["mesh"])
            peer.reply = row["signed"]["text"]
            self.assertEqual(set(yaml.safe_load(peer.reply)), {"federation-signed", "by", "for", "certs"})
        for node, peer in ((self, other), (other, self)):
            post(node, "accept", {"card": node.reply})
            f = config.Fleet.load(node.c.fleet_path)
            self.assertEqual(linkinfo.told(f)[peer.name]["requests"], {})
            ca = os.path.join(peer.dir, "secrets", "ca", "kiwiCA.pem")
            pem = linkinfo.alias_path(f, peer.name, "mango")
            subprocess.run(["openssl", "verify", "-no-CApath", "-no-CAstore", "-CAfile", ca,
                            "-verify_hostname", "mango." + node.name + ".home", pem], check=True, capture_output=True)
            post(node, "end", {"name": peer.name})
            self.assertFalse(node.c.federation())
            self.assertEqual(yaml.safe_load(post(node, "invite")["card"])["name"], node.name)
            post(node, "accept", {"card": peer.card})
            self.assertEqual(fedmod.seen(node.c.federation()[peer.name])[1], peer.name + ".home")

    def test_the_link_file_is_the_pages(self):
        self.network()
        before = self.c.audit_tail(50)
        st, out, headers = self.call("POST", "/api/federation/invite")
        self.assertEqual(st, 200, out)
        self.assertEqual(sorted(out), ["card", "qr", "until"])
        self.assertIsNone(out["until"])
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        card = yaml.safe_load(out["card"])
        self.assertEqual((card["federation"], card["name"], card["endpoint"]), (1, self.fleet_file()["defaults"]["outside_name"], "203.0.113.7"))
        self.assertEqual(self.saved_name(), card["name"])
        self.assertEqual(fedmod.field_problems(card["name"], card), [])
        self.assertNotIn("PRIVATE", out["card"])
        self.assertNotIn("secret", out["card"].split("\n", 1)[1].lower())                # the link key's public half
        self.assertEqual(out["qr"], self.c.qr_svg(out["card"]))                          # "" when too long for one
        self.assertEqual(self.page("/federation/card.yaml")[1], out["card"])             # the page's download, the same
        self.assertEqual(self.call("POST", "/api/federation/invite", {})[0], 200)
        st, out, _h = self.call("POST", "/api/federation/invite", {"name": "x", "share": ["mango"]})
        self.assertEqual((st, sorted(out["wrong"])), (400, ["name", "share"]))
        self.assertEqual(self.c.audit_tail(50), before)
        self.no_leftovers()

    def test_a_running_job_holds_up_only_the_first_link_file(self):
        """The first one writes the network's outside name, under the lock. Every later one comes at once, also in an update of 25 minutes."""
        import threading
        self.network()

        def asked(wait):
            got, held, done = [], threading.Event(), threading.Event()

            def job():
                with self.c.lock:
                    held.set()
                    done.wait(120)
            work = threading.Thread(target=job)
            ask = threading.Thread(target=lambda: got.append(self.call("POST", "/api/federation/invite")[1]["card"]))
            work.start()
            self.assertTrue(held.wait(30))
            ask.start()
            ask.join(wait)
            before = list(got)
            done.set()
            work.join(60)
            ask.join(60)
            return before, got
        before, first = asked(2)
        self.assertEqual((before, len(first)), ([], 1))
        self.assertEqual(self.saved_name(), yaml.safe_load(first[0])["name"])
        self.assertEqual(asked(60), (first, first))

    def test_a_network_without_a_master_has_no_link_file(self):
        self.network(NO_MASTER)
        st, out, _h = self.call("POST", "/api/federation/invite")
        self.assertEqual(st, 409, out)
        self.assertIn("needs exactly one master", out["error"])

    # ---- their link file ---------------------------------------------------------------------------------------
    def test_a_taken_name_tells_the_controller_which_network_has_it(self):
        self.network()
        path, domain = "/api/federation/accept", self.fleet_file()["defaults"]["domain"]
        self.assertEqual(self.call("POST", path, {"card": their_card("My_Net", domain=domain)})[0], 200)
        third = their_card("my-net", domain=domain, mesh="10.78.0.0/16", endpoint="192.0.2.4", public_key=key(9))
        st, out, _h = self.call("POST", path, {"card": third, "again": True})
        self.assertEqual(st, 400, out)
        self.assertIn("My_Net", out["wrong"]["card"])
        self.assertIn("my-net." + domain, out["error"])
        self.assertIn("different name", out["error"])
        self.assertNotIn(self.dir, out["error"])
        self.assertEqual(list(self.c.federation()), ["My_Net"])

    def test_an_empty_list_turns_a_groups_exit_off(self):
        self.network()
        path = "/api/federation"
        self.assertEqual(self.call("POST", path + "/accept", {"card": their_card()})[0], 200)
        self.assertEqual(self.call("POST", path, {"kiwi2": {"exit": ["family"]}})[0], 200)
        self.assertEqual(self.call("POST", path, {"kiwi2": {"exit": [], "share": ["mango"]}})[0], 200)
        row = self.call("GET", path)[1]["kiwi2"]
        self.assertEqual((row["exit"], row["share"]), (False, ["mango"]))

    def test_their_link_file_is_taken_as_the_page_takes_it(self):
        self.network()
        st, out, headers = self.call("POST", "/api/federation/accept", {"card": their_card()})
        self.assertEqual(st, 200, out)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual((out["network"], out["domain"], out["mesh"], out["share"], out["from"], out["again"]),
                         ("kiwi2", "internal", "10.77.0.0/16", [], [], False))
        row = self.call("GET", "/api/federation")[1]["kiwi2"]
        self.assertEqual({k: out[k] for k in row}, row)                                    # its row, as Linked networks has it
        # in words: no file to edit, no command to type (backlog 97: "share and from in /…/federation.yaml, then apply
        # the master"); the master here was never applied, so it takes the link with its first apply: no Apply offered
        self.assertEqual((out["said"], out["apply"]), (["kiwi2 linked: nothing shared. Set access."], []))
        said = "\n".join(out["said"])
        self.assertNotIn(self.c.run, said)                       # the file the command wrote beside it is gone: not named
        self.assertNotIn("--accept", said)
        self.assertNotIn(self.c.fleet_dir, said)
        self.assertEqual(said_cli_only(out["said"]), [])
        self.assertEqual(self.audit(), [("phone", "linked with another network (its link file taken)")])
        outside = self.fleet_file()["defaults"]["outside_name"]
        self.assertEqual(self.saved_name(), outside)
        self.assertRegex(outside, "^home-[a-z2-9]{4}$")
        self.assertEqual(fedmod.network_name(self.c.fleet_dir), outside)
        self.assertEqual(fedmod.partners(self.c.fleet_dir)["kiwi2"]["endpoint"], "198.51.100.9")
        self.no_leftovers()
        # linked already: said, nothing taken; with again, its link file again (a new address), what is set here kept
        group = sorted((self.c.fleet_info() or {}).get("groups") or {})[0]
        self.assertEqual(self.call("POST", "/api/federation", {"kiwi2": {"exit": [group]}})[0], 200)
        moved = their_card(endpoint="198.51.100.10")
        st, out, _h = self.call("POST", "/api/federation/accept", {"card": moved})
        self.assertEqual((st, out["network"]), (409, "kiwi2"), out)
        self.assertEqual(fedmod.partners(self.c.fleet_dir)["kiwi2"]["endpoint"], "198.51.100.9")
        st, out, _h = self.call("POST", "/api/federation/accept", {"card": moved, "again": True})
        self.assertEqual((st, out["network"], out["again"], out["exit"]), (200, "kiwi2", True, [group]), out)
        self.assertEqual(fedmod.partners(self.c.fleet_dir)["kiwi2"]["endpoint"], "198.51.100.10")
        # the same network after its folder was renamed: linked already, under the name it has here
        st, out, _h = self.call("POST", "/api/federation/accept", {"card": their_card("kiwi-two", endpoint="198.51.100.10")})
        self.assertEqual((st, out["network"]), (409, "kiwi2"), out)
        st, out, _h = self.call("POST", "/api/federation/accept",
                                {"card": their_card("kiwi-two", endpoint="198.51.100.10"), "again": True})
        self.assertEqual((st, out["network"]), (200, "kiwi2"), out)
        self.assertEqual(list(fedmod.partners(self.c.fleet_dir)), ["kiwi2"])
        # another network with that VPN subnet: the link could not tell them apart
        st, out, _h = self.call("POST", "/api/federation/accept",
                                {"card": their_card("kiwi3", endpoint="192.0.2.4", public_key=key(9))})
        self.assertEqual(st, 409, out)
        self.assertIn("two linked networks of one VPN subnet cannot share the link", out["error"])
        self.assertEqual(list(fedmod.partners(self.c.fleet_dir)), ["kiwi2"])
        self.no_leftovers()

    def test_the_master_that_waits_for_its_apply_is_offered_it(self):
        """Backlog 97: the master takes the link with its apply, and the control node does not apply it by itself
        after a link. The answer names the master (`apply`, its line last): Kiwi starts its apply as any (POST /api/jobs
        {action: apply}), the page puts its Apply beside the line (test_page_link_files)."""
        self.network()
        master, node = (next(h["name"] for h in self.c.fleet_info()["hosts"] if (h.get("role") == "master") is m) for m in (True, False))
        real = self.c.fleet_info

        def waits(fresh=False):
            info = real(fresh=fresh)
            return dict(info, changed=[master]) if info else info
        with mock.patch.object(self.c, "fleet_info", waits):
            st, out, _h = self.call("POST", "/api/federation/accept", {"card": their_card()})
            self.assertEqual(st, 200, out)
            self.assertEqual(out["apply"], [master])
            self.assertEqual(out["said"], ["kiwi2 linked: nothing shared. Set access.",
                                           "%s: at next apply." % master])
            self.assertIn("apply", controlmod.ACTIONS)          # what POST /api/jobs {action: apply, hosts} starts
            # its link file again: what is shared with it stays, and is said so
            self.assertEqual(self.call("POST", "/api/federation", {"kiwi2": {"share": [node]}})[0], 200)
            st, out, _h = self.call("POST", "/api/federation/accept", {"card": their_card(endpoint="198.51.100.10"), "again": True})
        self.assertEqual((st, out["said"], out["share"]), (200, ["kiwi2 linked; shares kept.",
                                                                 "%s: at next apply." % master], [node]), out)
        self.assertEqual(said_cli_only(out["said"]), [])

    def test_the_words_of_link_network(self):
        """control.link_said without a node: the command line's sentence about the link and every line that names a
        file, a folder or a command are left out; the rest (a translated network's alias, the certificates sent back)
        is said as it is."""
        card = {"federation": 1, "name": "kiwi2", "mesh": "10.77.0.0/16", "endpoint": "198.51.100.9"}
        found = {"kiwi2": {"share": [], "mesh": "10.77.0.0/16", "endpoint": "198.51.100.9"}}
        info = {"hosts": [{"name": "sorbet", "role": "master"}, {"name": "sorbet-b", "role": "master", "standby_of": "sorbet"},
                          {"name": "papaya", "role": "node"}], "changed": ["sorbet", "sorbet-b", "papaya"]}
        lines = ["kiwi2 has this network's own VPN subnet: it is seen here as 10.94.0.0/16, translated at the link",
                 "kiwi2 is a linked network of node now; nothing is shared yet: share and from in /fleet/federation.yaml, "
                 "then apply the master",
                 "node's link file: ~/kiwi/node.card.yaml. The other network's admin takes it with: kiwi-server link X --accept y",
                 "node's CA signed what its devices call kiwi2's machines (papaya): ./node.signed-for-kiwi2.yaml. Send it back"]
        said, apply = controlmod.link_said(lines, card, found, info, ("/fleet",))
        self.assertEqual(said, ["kiwi2 linked: nothing shared. Set access.", lines[0],
                                "sorbet: at next apply."])
        self.assertEqual(apply, ["sorbet"])                     # the master, not its standby nor a node
        self.assertEqual(said_cli_only(said), [])
        # under the name it has here (its folder renamed since), nothing waits: no Apply
        said, apply = controlmod.link_said(lines[1:2], dict(card, name="kiwi-two"), found, dict(info, changed=[]))
        self.assertEqual((said, apply), (["kiwi2 linked: nothing shared. Set access."], []))
        # the certificates a linked network sent back: its line, as said
        back = "kiwi2's names for papaya are trusted by its devices once papaya are applied"
        self.assertEqual(controlmod.link_said([back], {"federation-signed": 1, "by": "kiwi2"}, found, info), ([back], []))

    def test_a_link_file_that_is_not_one(self):
        self.network()
        for body, field in (({}, "card"), ({"card": "  "}, "card"), ({"card": 5}, "card"), ({"card": "x", "share": []}, "share")):
            st, out, _h = self.call("POST", "/api/federation/accept", body)
            self.assertEqual((st, field in out["wrong"]), (400, True), (body, out))
        own = self.call("POST", "/api/federation/invite")[1]["card"]
        mine = yaml.safe_load(own)["name"]
        for text, said in (("something else", "not a link file"),
                           (their_card(endpoint="203.0.113.7;id"), "endpoint is its master's address or name"),
                           ("federation: 1\nname: kiwi2\nmesh: 10.77.0.0/16\n", "the link file lacks endpoint, public_key"),
                           (own, "This link file is your own network's. Take the other network's."),
                           (their_card(mine), "Both networks have the same outside name."),
                           (yaml.safe_dump({"federation-signed": 1, "by": "nobody", "for": mine, "certs": {}}),
                            "nobody is not a linked network of " + mine)):
            st, out, _h = self.call("POST", "/api/federation/accept", {"card": text})
            self.assertEqual(st, 400, (text, out))
            self.assertIn(said, out["error"])
            self.assertEqual(out["wrong"], {"card": out["error"]})
            self.assertNotIn(self.c.run, out["error"])           # said of the pasted text, not of a file it was put in
            self.assertNotIn("partner.card.yaml", out["error"])
        self.assertEqual(fedmod.partners(self.c.fleet_dir), {})
        self.assertNotIn(("phone", "linked with another network (its link file taken)"), self.audit(20))
        self.no_leftovers()


if __name__ == "__main__":
    unittest.main()
