"""The Accounts page and its jobs as a browser and Kiwi ask for them."""
import fcntl
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from unittest import mock

from test_api_node_writes import NodeApi
from kiwiserver import util


class TestAccounts(NodeApi):
    def setUp(self):
        super().setUp()
        self.c.has_accounts = lambda: True
        self.c.accounts_wait = lambda *a: ""
        self.c.accounts_read = lambda what, *a: [{"name": ["dora"]}] if what == "list" else []
        self.c.has_public_accounts = lambda: True

    def test_accounts_offers_sign_in_for_cleanup_copies(self):
        from kiwiserver import cli, config, fleetstate, oauth
        fleet = config.Fleet.load(self.c.fleet_path)
        name = next(h["name"] for h in self.c.fleet_info()["hosts"] if "cloud" in h["modules"])
        for public in (False, True):
            util.write_text(cli.accounts_file(fleet, name, "cloud", public), json.dumps({"client": "cloud-old"}), 0o600)
        actions = {"sso:cloud:" + name, "sso-public:cloud:" + name}
        self.assertFalse(actions.intersection(self.call("GET", "/accounts?format=json")[1]["acts"]))
        fleetstate.change(fleet.dir, lambda state: state.update({oauth.LEFT: {name + "/cloud": [], name + "/cloud/public": ["pear"]}}))
        self.assertTrue(actions.issubset(self.call("GET", "/accounts?format=json")[1]["acts"]))

    def test_from_the_account_to_one_download(self):
        place = self.call("GET", "/accounts?format=json")[1]
        rows = next(g["rows"] for g in place["place"]["parts"] if g.get("title") == "Accounts")
        act = place["acts"][next(b["do"] for b in rows[0]["buttons"] if b["label"] == "Download their data")]
        self.assertEqual((act["type"], act["fields"]), ("job", {"action": "export", "at": "dora"}))
        self.assertEqual([d for d in place["acts"] if d.startswith("account-export:")], ["account-export:dora"])
        for look in ("shared", "classic"):
            req = urllib.request.Request(self.url + "/accounts?look=" + look, headers={"Cookie": self.cookie})
            with urllib.request.urlopen(req) as r:
                form = next(f for f in r.read().decode().split("</form>") if "Download their data" in f)
                self.assertIn('name="at" value="dora"', form)
                self.assertIn('name="action" value="export"', form)
        # A stand-in for the command: the download proves which password came on stdin.
        self.c.kiwi = [sys.executable, "-c", """import hashlib, os, sys
if '--password-stdin' in sys.argv:
    path = sys.argv[sys.argv.index('--out') + 1]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, 'wb').write(hashlib.sha256(sys.stdin.readline().strip().encode()).digest())
"""]
        fields = dict(act["fields"], csrf=self.c.csrf(self.cookie.split("=", 1)[1]))
        req = urllib.request.Request(self.url + act["post"] + "?look=shared", data=urllib.parse.urlencode(fields).encode(), headers={"Cookie": self.cookie})
        with urllib.request.urlopen(req) as r:
            self.assertEqual(r.headers["Cache-Control"], "no-store")
            body = r.read().decode()
        password = re.search(util.TYPED_PASSWORD, body)[0]
        jid = re.search(r'href="/jobs/([^"]+)"', body)[1]
        for _ in range(200):
            if self.c.job(jid)["state"] not in ("waiting", "running"):
                break
            time.sleep(0.05)
        job = "/api/jobs/" + jid
        state = self.call("GET", job, token="", cookie=True)[1]
        self.assertEqual(state["state"], "ok", self.c.log(jid))
        self.assertNotIn(password, str(state) + str(self.c.job(jid)) + str(self.c.audit_tail(10)) + self.c.log(jid)[0])
        path = state["file"]["download"]
        with urllib.request.urlopen(urllib.request.Request(self.url + "/jobs/" + jid, headers={"Cookie": self.cookie})) as r:
            body = r.read().decode()
            self.assertIn('href="%s"' % path, body)
            self.assertNotIn(password, body)
        self.assertEqual(self.call("GET", path, token="")[0], 401)
        with mock.patch.object(self.c, "role_of", return_value="operator"):
            self.assertEqual(self.call("GET", path, token="", cookie=True)[0], 403)
            self.assertNotIn("file", self.call("GET", job, token="", cookie=True)[1])
        with urllib.request.urlopen(urllib.request.Request(self.url + path, headers={"Cookie": self.cookie})) as r:
            self.assertEqual((r.headers["Content-Type"], r.headers["Cache-Control"]), ("application/zip", "no-store"))
            self.assertNotIn("dora", r.headers["Content-Disposition"])
            self.assertEqual(r.read(), hashlib.sha256(password.encode()).digest())
        self.assertEqual(self.call("GET", path, token="", cookie=True)[0], 404)

    def test_only_the_requester_can_take_a_partial_export(self):
        jid = self.c.job_id()
        with mock.patch.object(self.c, "start", return_value=jid) as start:
            req = urllib.request.Request(self.url + "/run", data=b"action=export&at=dora",
                                         headers={"Authorization": "Bearer tok", "Accept": "application/json"})
            with urllib.request.urlopen(req) as r:
                got = json.loads(r.read())
                self.assertEqual(r.headers["Cache-Control"], "no-store")
            self.assertEqual((got["job"], got["shown_once"][0]["code"]), (jid, start.call_args.kwargs["secret"]))
        job = {"action": "export", "id": jid, "hosts": [], "state": "running", "user": "phone"}
        folder = os.path.join(self.c.dir, "exports")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, jid + ".zip")
        with open(path, "wb") as fh:
            fh.write(b"PK")
        url = "/api/jobs/" + jid
        with mock.patch.object(self.c, "job", return_value=job):
            for action, state in (("export", "running"), ("erase", "ok"), ("export", "stopped")):
                job.update(action=action, state=state)
                self.assertEqual(self.call("GET", url + "/export.zip")[0], 404)
            job.update(state="failed")
            act = self.call("GET", url)[1]["file"]
            self.assertEqual(self.call("GET", act["download"], token="", cookie=True)[0], 404)
            job.update(person="anna")
            self.assertEqual(self.call("GET", act["download"])[0], 404)
            job.update(person="")
            with open(path, "rb") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                self.assertEqual(self.call("GET", act["download"])[0], 404)
            with urllib.request.urlopen(urllib.request.Request(self.url + "/jobs/" + jid, headers={"Authorization": "Bearer tok"})) as r:
                self.assertIn("incomplete", r.read().decode())
            with urllib.request.urlopen(urllib.request.Request(self.url + act["download"], headers={"Authorization": "Bearer tok"})) as r:
                self.assertEqual(r.read(), b"PK")
        self.assertIn("a person's data downloaded", [e["what"] for e in self.c.audit_tail(50)])
        # one nobody fetches does not stay on the disk for ever
        for name, age in (("20261227-100000-aaaaaa.zip", 86500), ("20261228-100000-bbbbbb.zip", 60)):
            with open(os.path.join(folder, name), "wb"):
                pass
            os.utime(os.path.join(folder, name), (self.c.clock() - age,) * 2)
        self.c._sweep_jobs()
        self.assertEqual(sorted(os.listdir(folder)), ["20261228-100000-bbbbbb.zip"])

    def test_account_jobs_take_the_name_and_chosen_apps(self):
        def start(action, hosts=(), **kw):
            self.c.argv(action, hosts, kw["at"], kw["module"])
            return "the-job"
        with mock.patch.object(self.c, "start", side_effect=start) as run:
            for action in ("erase", "export"):
                ask = {"action": action, "at": "dora", "module": "accounts@lychee,cloud@lime"}
                for wrong in ({"hosts": ["lime"]}, {"at": "!"}, {"module": "cloud"}, {"only": True}, {"again": True}):
                    self.assertEqual(self.call("POST", "/api/jobs", dict(ask, **wrong))[0], 400)
                status, got = self.call("POST", "/api/jobs", ask)
                self.assertEqual(status, 200, got)
                kw = run.call_args.kwargs
                self.assertEqual((got["job"], kw["user"], kw["at"], kw["module"]), ("the-job", "phone", "dora", ask["module"]))
                self.assertEqual(run.call_args.args[0], action)
                if action == "export":
                    self.assertTrue(re.fullmatch(util.TYPED_PASSWORD, got["password"]))
                    self.assertEqual(kw["secret"], got["password"])
                else:
                    self.assertEqual(got, {"job": "the-job"})

    def test_account_answers_name_the_change(self):
        with mock.patch.object(self.c, "accounts", return_value={}):
            for op, note, word in (("role", "operator", "operator"), ("role", "none", "no role"),
                                   ("operators", "off", "operators"), ("viewers", "on", "viewers"),
                                   ("public-disable", "", "disabled"), ("public-enable", "", "enabled"),
                                   ("public-delete", "", "deleted"), ("public-accept", "", "accepted"),
                                   ("public-deny", "", "declined"), ("public-revoke", "", "revoked")):
                st, got = self.call("POST", "/api/accounts", {"op": op, "name": "Dora", "note": note})
                self.assertEqual(st, 200)
                self.assertIn(word, got["said"], op)
                self.assertIn("public" if op.startswith("public-") else "dora", got["said"])

    def test_kiwi_can_download_both_languages_from_settings(self):
        with mock.patch.object(self.c, "audit_documents", side_effect=lambda lang, user: ("audit.zip", b"PK" + lang.encode())) as made:
            out = self.call("GET", "/settings?format=json")[1]
            items = next(p["items"] for p in out["place"]["parts"] if p["kind"] == "pages")
            docs = next(i["parts"][0] for i in items if i.get("key") == "base:Documents")
            made.assert_not_called()
            for b, lang in zip(docs["buttons"], ("de", "en"), strict=True):
                act = out["acts"][b["do"]]
                self.assertEqual(act["type"], "download")
                req = urllib.request.Request(self.url + act["download"], headers={"Authorization": "Bearer tok"})
                with urllib.request.urlopen(req) as r:
                    self.assertEqual(r.headers["Content-Type"], "application/zip")
                    self.assertEqual(r.read(), b"PK" + lang.encode())
                made.assert_called_with(lang, "phone")
        self.assertEqual(self.call("GET", "/settings/documents.zip?lang=fr")[0], 400)
