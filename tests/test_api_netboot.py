"""Reinstall over the network for Kiwi and the page (GET, POST, DELETE /api/machines/{name}/netboot): a machine's
state (none, waiting, held, fetched, failed), whether it can be asked for as things are with the CLI's reason when
not (netboot.check, the checks `kiwi-server netboot` makes), and the control node's netboot job to start or cancel
it, in the audit log under the controller asking. Nothing here reaches a machine: the jobs' command says what it
was asked and does nothing."""
import contextlib
import io
import json
import os
import re
import sys
import time
import unittest

from kiwi_test import own_network
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import KEY, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import cli, config, control as controlmod, netboot, roles as rolesmod, store, timeline  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PW = "a long enough password"
MAC = "52:54:00:81:00:21"
HOSTS = {
    "fig": {"target": "coreos", "network": {"mac": MAC}},                               # can be reinstalled
    "kiwi": {},                                                                         # no MAC known
    "plum": {"network": {"mac": "52:54:00:81:00:22", "site": "office"}},                # no netboot node at its site
    "ctl": {"network": {"mac": "52:54:00:81:00:23"}},                                   # the control node itself
    "lime": {"modules": ["netboot"], "debian": {"encrypt": True}, "unlock": {"rings": ["home"], "threshold": 1},
             "network": {"dhcp": False, "address": "10.81.0.10/24", "gateway": "10.81.0.1", "mac": "52:54:00:81:00:24"}},
}
MODULES = {"lime": ["netboot"]}


def rec(name="fig", mac=MAC, via="lime", queued=1000, expires=5000, **more):
    return dict({"mac": mac, "name": name, "id": "abc", "via": via, "sha": "s", "made": queued, "queued": queued,
                 "expires": expires, "held": False}, **more)


def job(jid, state, host="fig", what="", ended=None, action="netboot"):
    return {"id": jid, "action": action, "hosts": [host], "user": "phone", "state": state, "started": 1, "ended": ended,
            "rc": None, "module": what}


class TestStates(unittest.TestCase):
    """netboot.states: what a machine's reinstall is at, from what waits (the book), the control node's last word
    of it and its jobs."""

    def test_what_waits_and_what_its_netboot_node_said(self):
        st = netboot.states({MAC: rec()}, {}, [], clock=lambda: 2000)
        self.assertEqual(st, {"fig": {"state": "waiting", "until": 5000, "node": "lime", "mac": MAC, "why": None, "at": 1000,
                                      "job": None}})
        self.assertEqual(netboot.states({MAC: rec(held=True)}, {}, [], clock=lambda: 2000)["fig"]["state"], "held")
        failed = netboot.states({MAC: rec(failed="the netboot app: no TLS certificate here")}, {}, [], clock=lambda: 2000)
        self.assertEqual((failed["fig"]["state"], failed["fig"]["why"]), ("failed", "the netboot app: no TLS certificate here"))
        self.assertEqual(netboot.states({}, {}, [], clock=lambda: 2000), {})
        # fetched: for an hour; then nothing to say
        said = {"fig": netboot.said_entry("fetched", rec(), "lime", clock=lambda: 3000)}
        self.assertEqual(netboot.states({}, said, [], clock=lambda: 3100)["fig"]["state"], "fetched")
        self.assertEqual(netboot.states({}, said, [], clock=lambda: 3000 + netboot.FETCHED_SHOWN), {})
        # gone or lost: failed, with its reason, until the time it would have waited
        for what, why in (("gone", "lime no longer holds its installer"), ("lost", "the control node restarted before lime")):
            said = {"fig": netboot.said_entry(what, rec(), "lime", clock=lambda: 3000)}
            got = netboot.states({}, said, [], clock=lambda: 3100)["fig"]
            self.assertEqual((got["state"], got["node"], got["mac"]), ("failed", "lime", MAC))
            self.assertTrue(got["why"].startswith(why), got["why"])
            self.assertEqual(netboot.states({}, said, [], clock=lambda: 5000), {})
        # expired: its time ran out, as asked: nothing to say
        said = {"fig": netboot.said_entry("expired", rec(), "lime", clock=lambda: 5001)}
        self.assertEqual(netboot.states({}, said, [], clock=lambda: 5002), {})

    def test_its_jobs(self):
        # a job makes its installer: waiting, with the job; also when one waited before (a new request replaces it)
        st = netboot.states({}, {}, [job("j2", "running")], clock=lambda: 2000)["fig"]
        self.assertEqual((st["state"], st["job"], st["until"]), ("waiting", "j2", None))
        st = netboot.states({MAC: rec(held=True)}, {}, [job("j2", "waiting")], clock=lambda: 2000)["fig"]
        self.assertEqual((st["state"], st["job"], st["node"]), ("waiting", "j2", "lime"))
        # a cancel under way: the state as it is, with the job
        st = netboot.states({MAC: rec(held=True)}, {}, [job("j3", "running", what="cancel")], clock=lambda: 2000)["fig"]
        self.assertEqual((st["state"], st["job"]), ("held", "j3"))
        # the job that makes it failed: its log's last line, for a day
        said = {"fig": netboot.said_entry("lost", rec(), "lime", clock=lambda: 1500)}
        jobs = [job("j4", "failed", ended=1800)]
        st = netboot.states({}, said, jobs, clock=lambda: 2000, job_said=lambda jid: "fig: no Ignition config")["fig"]
        self.assertEqual((st["state"], st["why"], st["job"]), ("failed", "fig: no Ignition config", "j4"))
        self.assertEqual(netboot.states({}, {}, jobs, clock=lambda: 1800 + netboot.JOB_FAILED_SHOWN), {})
        # a cancel after a lost one: nothing to say any more; a word after the job: the word
        self.assertEqual(netboot.states({}, said, [job("j5", "ok", what="cancel", ended=1600)], clock=lambda: 2000), {})
        st = netboot.states({}, said, [job("j6", "ok", ended=1400)], clock=lambda: 2000)["fig"]
        self.assertEqual(st["state"], "failed")
        # other machines' and other actions' jobs: not this one's
        self.assertEqual(netboot.states({}, {}, [job("j7", "running", host="kiwi", action="apply")], clock=lambda: 2000), {})

    def test_the_cli_and_the_api_check_the_same(self):
        """netboot.check: the CLI's reasons, the machine as its own netboot node among them."""
        import tempfile
        import yaml
        tmp = tempfile.mkdtemp(prefix="kiwi-netboot-")
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        own_network(self)
        path = os.path.join(tmp, "fleet.yaml")
        write(path, yaml.safe_dump({"defaults": {"target": "debian", "role": "bare", "domain": "kiwi", "disk": "/dev/sda",
                                                 "admin": {"user": "core", "password": "pw", "ssh_keys": [KEY]}},
                                    "hosts": HOSTS}))
        f = config.Fleet.load(path)
        of = lambda h: MODULES.get(h.name, [])     # noqa: E731
        node, mac = netboot.check(f, f.hosts["fig"], of)
        self.assertEqual((node.name, mac), ("lime", MAC))
        for name, why in (("kiwi", "its MAC address is not known: set it in its settings"),
                          ("plum", "no machine at its site (office) runs the netboot app"),
                          ("lime", "lime runs the netboot app itself: a machine cannot install itself")):
            with self.assertRaisesRegex(KiwiError, re.escape(why)):
                netboot.check(f, f.hosts[name], of)
        with self.assertRaisesRegex(KiwiError, "fig runs the netboot app itself"):
            netboot.check(f, f.hosts["fig"], of, via="fig")
        with self.assertRaisesRegex(KiwiError, "opens only with a typed LUKS password"):
            netboot.check(f, f.hosts["fig"], of, said=lambda n: ("key", "ok"))
        with self.assertRaisesRegex(KiwiError, "swaps to a disk in the clear"):
            netboot.check(f, f.hosts["fig"], of, said=lambda n: ("bound", "plain /dev/sda3"))
        self.assertEqual(netboot.check(f, f.hosts["fig"], of, said=lambda n: ("bound", "ok"))[0].name, "lime")
        # the CLI's dry run says the same, and does nothing (the role gives lime its netboot app)
        self.enterContext(mock.patch.object(rolesmod, "resolve_settings",
                                            lambda _r, h, _ms: setattr(h, "modules", MODULES.get(h.name, []))))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["netboot", path, "fig"])
        self.assertEqual(rc or 0, 0, err.getvalue())
        self.assertIn("fig (%s): at its next network boot (PXE) lime installs it again" % MAC, out.getvalue() + err.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(["netboot", path, "lime"])
            except SystemExit as e:
                rc = e.code
        self.assertNotEqual(rc, 0)
        self.assertIn("lime runs the netboot app itself", err.getvalue())

    def test_the_history_says_it(self):
        items = timeline.merge(jobs=[job("j1", "ok", ended=2), job("j2", "ok", what="cancel", ended=3)])
        self.assertEqual(sorted(i["what"] for i in items),
                         ["Cancelled a reinstall over the network", "Started a reinstall over the network"])
        logged = timeline.merge(log=[{"time": "2026-12-09T10:00:00+0100", "user": "phone", "what": "netboot", "hosts": ["fig"],
                                      "netboot": "cancel"}])
        self.assertEqual(logged[0]["what"], "Cancelled a reinstall over the network")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestNetbootApi(StoreBase):
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.f = self.fleet({"defaults": self.base_defaults(target="debian"), "hosts": HOSTS})
        self.init()
        fake = [sys.executable, "-c", "import sys; print('ran', *sys.argv[1:])"]
        self.c = controlmod.Control(self.f.path, kiwi_cmd=fake, run_dir=os.path.join(self.tmp, "ram"))
        self.c.set_password(PW)
        store.Store.for_fleet(self.f.path).lock()
        self.assertTrue(self.c.login(PW))
        info = {"hosts": [{"name": n, "hostname": n + ".kiwi", "role": "bare", "phase": "applied", "modules": MODULES.get(n, []),
                           "sites": []} for n in HOSTS]}
        self.enterContext(mock.patch.object(self.c, "fleet_info", lambda *a, **kw: info))
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "ctl"}))
        self.said("lime", "luks=2\nswap=ok\n")
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port

    def said(self, name, report):
        """The netboot node's last report: what it says of its disk and its swap."""
        os.makedirs(self.c.reports_dir, exist_ok=True)
        write(os.path.join(self.c.reports_dir, name + ".txt"), report)

    def call(self, method, path, body=None, token="tok"):
        h = {"Authorization": "Bearer " + token} if token else {}
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def ended(self, jid):
        for _ in range(200):
            j = self.c.job(jid)
            if j["state"] in ("ok", "failed"):
                return j
            time.sleep(0.05)
        self.fail("the job did not end")

    def test_what_a_machine_can_and_cannot(self):
        st, got = self.call("GET", "/api/machines/fig/netboot")
        self.assertEqual(st, 200, got)
        self.assertEqual(got, {"state": "none", "until": None, "node": "lime", "mac": MAC, "why": None, "at": None, "job": None,
                               "can": True, "cant_why": None, "cant_line": None})
        self.assertEqual(self.call("GET", "/api/hosts/fig/netboot")[1], got)                    # the old name too
        for name, why in (("kiwi", "its MAC address is not known"), ("plum", "no machine at its site (office)"),
                          ("lime", "lime runs the netboot app itself"), ("ctl", "ctl runs this control node")):
            st, got = self.call("GET", "/api/machines/%s/netboot" % name)
            self.assertEqual((st, got["can"], got["state"]), (200, False, "none"), got)
            self.assertIn(why, got["cant_why"])
        # its netboot node says its disk opens only with a typed password: no installer goes there
        self.said("lime", "luks=0\nswap=ok\n")
        got = self.call("GET", "/api/machines/fig/netboot")[1]
        self.assertEqual(got["can"], False)
        self.assertIn("opens only with a typed LUKS password", got["cant_why"])
        self.said("lime", "")
        self.assertIn("is not known yet", self.call("GET", "/api/machines/fig/netboot")[1]["cant_why"])
        self.assertEqual(self.call("GET", "/api/machines/nobody/netboot")[0], 404)
        self.assertEqual(self.call("GET", "/api/machines/fig/netboot", token=None)[0], 401)
        # the secret store closed: nothing to say
        self.c.lock_store()
        self.assertEqual(self.call("GET", "/api/machines/fig/netboot")[0], 503)

    def test_reinstall_and_cancel(self):
        self.assertEqual(self.call("POST", "/api/machines/fig/netboot", {"restart": True}, token=None)[0], 401)
        for bad in ({"hours": 30}, {"hours": 0}, {"hours": "x"}):
            st, got = self.call("POST", "/api/machines/fig/netboot", bad)
            self.assertEqual(st, 400, got)
            self.assertIn("at most 24 hours", got["error"])
        for bad in ({"restart": "yes"}, {"when": 1}, {"hours": True}, b"[1]"):
            self.assertEqual(self.call("POST", "/api/machines/fig/netboot", bad)[0], 400, bad)
        st, got = self.call("POST", "/api/machines/kiwi/netboot", {})
        self.assertEqual(st, 409)
        self.assertIn("its MAC address is not known", got["error"])
        self.assertEqual(self.call("POST", "/api/machines/nobody/netboot", {})[0], 404)
        self.assertEqual(self.call("DELETE", "/api/machines/fig/netboot")[0], 409)          # nothing waits
        # a job makes its installer here, as `kiwi-server netboot NETWORK fig --yes --restart --hours 2`
        st, got = self.call("POST", "/api/machines/fig/netboot", {"restart": True, "hours": 2})
        self.assertEqual(st, 200, got)
        jid = got["job"]
        self.ended(jid)
        ran = self.c.log(jid)[0]
        self.assertIn("ran netboot %s fig --queue %s --book %s --hours 2 --yes --restart"
                      % (self.c.fleet_path, self.c.netboot_dir, self.c.netboot_book), ran)
        self.assertIn({"user": "phone", "what": "netboot", "hosts": ["fig"], "job": jid, "netboot": "restart"},
                      [{k: e.get(k) for k in ("user", "what", "hosts", "job", "netboot")} for e in self.c.audit_tail(10)])
        self.assertEqual(self.c.job(jid)["module"], "restart")
        # what the job would have done: its installer waits here, then its netboot node holds it
        piece = {"boot.ipxe": "#!ipxe\n", "grub.cfg": "boot\n", "id": "abc", "loader": "fedora", "https": "https://10.81.0.10:8443",
                 "efi": {}, "public": {}, "secret": {"live.ign": b"secret"}, "fetch": []}
        data = netboot.tar(self.f.hosts["fig"], piece, hours=2, mac=MAC, via="lime")
        netboot.enqueue(self.c.netboot_dir, MAC, data, self.c.netboot_book)
        got = self.call("GET", "/api/machines/fig/netboot")[1]
        self.assertEqual((got["state"], got["node"], got["mac"], got["can"]), ("waiting", "lime", MAC, True))
        self.assertAlmostEqual(got["until"], time.time() + 2 * 3600, delta=60)
        self.c.netboot_answer("lime", ("kiwi-netboot listed\nkiwi-netboot waits %s abc fig\n" % MAC).encode())
        self.assertEqual(self.call("GET", "/api/machines/fig/netboot")[1]["state"], "held")
        machine = next(h for h in self.call("GET", "/api/machines")[1]["hosts"] if h["name"] == "fig")
        self.assertEqual({k: machine["netboot"][k] for k in ("state", "node", "why", "job")},
                         {"state": "held", "node": "lime", "why": None, "job": None})
        self.assertNotIn("netboot", next(h for h in self.call("GET", "/api/machines")[1]["hosts"] if h["name"] == "kiwi"))
        # cancelled: a job, as `kiwi-server netboot NETWORK fig --cancel`, in the audit log
        st, got = self.call("DELETE", "/api/machines/fig/netboot")
        self.assertEqual(st, 200, got)
        self.ended(got["job"])
        self.assertTrue(self.c.log(got["job"])[0].strip().endswith("--cancel"))
        self.assertEqual((self.c.audit_tail(1)[0]["netboot"], self.c.audit_tail(1)[0]["user"]), ("cancel", "phone"))
        # Kiwi tells a cancel from a reinstall by the job's module (kiwi-app #97)
        self.assertEqual(self.call("GET", "/api/jobs/%s" % got["job"])[1]["module"], "cancel")
        self.assertEqual({j["id"]: j["module"] for j in self.call("GET", "/api/activity")[1]["jobs"]},
                         {jid: "restart", got["job"]: "cancel"})
        self.assertEqual(self.call("DELETE", "/api/machines/fig/netboot", token=None)[0], 401)
        # its machine fetched it: said for an hour
        netboot.enqueue(self.c.netboot_dir, MAC, data, self.c.netboot_book)
        self.c.netboot_answer("lime", ("kiwi-netboot listed\nkiwi-netboot waits %s abc fig\n" % MAC).encode())
        self.c.netboot_answer("lime", ("kiwi-netboot listed\nkiwi-netboot fetched %s abc fig 1\n" % MAC).encode())
        got = self.call("GET", "/api/machines/fig/netboot")[1]
        self.assertEqual((got["state"], got["node"], got["can"]), ("fetched", "lime", True))
        self.assertNotIn("secret", json.dumps(got))
        # asked for again after it went, and another one refused (the scan of 20 Dec 2026): said once each, also when
        # the netboot node says it at every report; what the node says of a name or an address is checked
        said = ("kiwi-netboot listed\nkiwi-netboot fetched %s abc fig 1\nkiwi-netboot again %s abc fig 1700000100 192.168.2.99\n"
                "kiwi-netboot refused %s abc fig 1700000050 192.168.2.98\nkiwi-netboot again %s abc $(x) 1700000200 a;b\n"
                "kiwi-netboot again %s abc fig 1700000160 192.168.2.99\n"            # the same day again: said once
                % (MAC, MAC, MAC, MAC, MAC))
        for _ in range(2):
            self.c.netboot_answer("lime", said.encode())
        alarms = [e for e in self.c.audit_tail(50) if e["what"].startswith("install file")]
        self.assertEqual(sorted((e["what"], e.get("address"), tuple(e["hosts"])) for e in alarms),
                         [("install file asked for again", "192.168.2.99", ("fig", "lime")),
                          ("install file refused to another device", "192.168.2.98", ("fig", "lime"))])
        self.assertEqual(sorted(x["text"] for x in self.c.odd("laptop")),
                         ["Another device asked for fig's install file and was refused",
                          "Somebody else may have fig's install file: it was asked for again after it went"])
        self.assertEqual(self.call("GET", "/api/machines/fig/netboot")[1]["state"], "fetched")     # its reinstall's word stays

    def form(self, path, fields, cookie=""):
        """(status, Location) of a page's form, posted as a browser posts it."""
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        req = urllib.request.Request(self.url + path, data=urllib.parse.urlencode(fields).encode(),
                                     headers=dict({"Origin": "null"}, **({"Cookie": cookie} if cookie else {})))
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, ""
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or "", (e.headers.get("set-cookie") or "").split(";")[0]

    def test_a_machine_from_install_media_asks_for_its_key_once(self):
        """POST /api/agent/first-key, as its agent asks: no login, signed with the media's own key; once per media
        (the security scan of 20 Dec 2026)."""
        import hashlib
        import hmac
        from kiwiserver import config, machineagent as agent
        fleet = config.Fleet.load(self.f.path)
        media, boot = "%08xabcd1234" % int(time.time()), "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"
        key = agent.media_key(fleet, fleet.hosts["fig"], media)
        now = str(int(time.time()))

        def ask(boot):
            sign = agent.first_key_signature(key, "fig", now, boot, media)
            req = urllib.request.Request(self.url + "/api/agent/first-key", data=b"", method="POST", headers={
                "X-Kiwi-Host": "fig", "X-Kiwi-Time": now, "X-Kiwi-Boot": boot, "X-Kiwi-Media": media, "X-Kiwi-Sign": sign})
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.read().decode()
        st, text = ask(boot)
        self.assertEqual(st, 200, text)
        self.assertRegex(text, r"^kiwi-key \d+ [0-9a-f]{64} \S+ [0-9a-f]{64}\n$")
        _, at, old, sealed, bound = text.split()
        self.assertEqual(old, hmac.new(key.encode(), ("kiwi-key\nfig\n%s\n%s" % (at, sealed)).encode(), hashlib.sha256).hexdigest())    # what older media read
        nonce = agent.first_key_signature(key, "fig", now, boot, media)
        self.assertEqual(bound, hmac.new(key.encode(), ("kiwi-key\nfig\n%s\n%s\n%s\n%s" % (at, boot, nonce, sealed)).encode(), hashlib.sha256).hexdigest())
        self.assertNotIn(agent.key(fleet, fleet.hosts["fig"]), text)          # sealed
        st, text = ask("ffffffff-4e5f-6071-8293-a4b5c6d7e8f9")
        self.assertEqual(st, 403)
        self.assertIn("used already", text)
        self.assertEqual(self.c.audit_tail(1)[0]["what"], "install media used again")

    def test_the_pages_forms(self):
        """The ⋮ entry's question (restart=1 when its switch is on) and the banner's Cancel: the API's functions."""
        _st, _to, cookie = self.form("/login", {"password": PW})
        self.assertTrue(cookie.startswith("kiwi_session="), cookie)
        csrf = self.c.csrf(cookie.split("=", 1)[1])
        self.assertEqual(self.form("/hosts/fig/netboot", {"restart": "1", "csrf": "wrong"}, cookie)[1], "/login")
        st, to, _c = self.form("/hosts/fig/netboot", {"restart": "1", "csrf": csrf}, cookie)
        self.assertEqual(st, 303)
        jid = to.rsplit("/", 1)[1]
        self.ended(jid)
        self.assertIn("--yes --restart", self.c.log(jid)[0])
        self.assertEqual(self.c.audit_tail(1)[0]["user"], "admin")
        for path in ("/hosts/kiwi/netboot", "/hosts/fig/netboot/cancel"):       # (its MAC is not known; nothing waits)
            st, to, _c = self.form(path, {"csrf": csrf}, cookie)
            self.assertEqual((st, "?answer=" in to), (303, True), path)         # why is said on the page it leads to
        piece = {"boot.ipxe": "", "grub.cfg": "", "id": "abc", "loader": "fedora", "https": "", "efi": {}, "public": {},
                 "secret": {}, "fetch": []}
        netboot.enqueue(self.c.netboot_dir, MAC, netboot.tar(self.f.hosts["fig"], piece, mac=MAC, via="lime"), self.c.netboot_book)
        st, to, _c = self.form("/hosts/fig/netboot/cancel", {"csrf": csrf}, cookie)
        self.assertEqual(st, 303)
        self.ended(to.rsplit("/", 1)[1])
        self.assertTrue(self.c.log(to.rsplit("/", 1)[1])[0].strip().endswith("--cancel"))

    def test_a_job_under_way_and_one_that_failed(self):
        busy = job("20991231-000000-aaaaaa", "running")
        write(os.path.join(self.c.jobs_dir, busy["id"] + ".json"), json.dumps(busy))
        got = self.call("GET", "/api/machines/fig/netboot")[1]
        self.assertEqual((got["state"], got["job"]), ("waiting", busy["id"]))
        st, got = self.call("POST", "/api/machines/fig/netboot", {})
        self.assertEqual(st, 409)
        self.assertIn("its installer is being made already", got["error"])
        os.remove(os.path.join(self.c.jobs_dir, busy["id"] + ".json"))
        failed = job("20991231-000000-bbbbbb", "failed", ended=time.time())
        write(os.path.join(self.c.jobs_dir, failed["id"] + ".json"), json.dumps(failed))
        write(os.path.join(self.c.jobs_dir, failed["id"] + ".log"), "fig: making it\nerror: fig: no Ignition config: butane is needed\n")
        got = self.call("GET", "/api/machines/fig/netboot")[1]
        self.assertEqual((got["state"], got["why"], got["job"], got["can"]),
                         ("failed", "fig: no Ignition config: butane is needed", failed["id"], True))


if __name__ == "__main__":
    unittest.main()
