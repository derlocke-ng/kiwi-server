"""A place on the VPN is made even when one master does not answer. What the page, Kiwi and the logs say then."""
import contextlib
import io
import json
import os
import re
import sys
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_kiwiserver as base  # noqa: E402
from kiwiserver import control, jobsummary, ui  # noqa: E402


class TestPushWarnings(unittest.TestCase):
    def test_one_line_per_master_and_the_reasons_in_words(self):
        a = "warning: gate: its VPN server gets the new peers with its next update (not reached now: core@gate: ssh: No route to host)"
        b = "warning: spare: its VPN server gets the new peers with its next update (not reached now: no answer)"
        lines = [a, b, a]
        with contextlib.redirect_stderr(io.StringIO()) as log:
            said = control.Control._enroll_said("anna", lines)
        self.assertEqual(len(log.getvalue().splitlines()), 2)
        self.assertIn("core@gate: ssh: No route to host", log.getvalue())
        why = "gate was not told: gate is unreachable. spare was not told: no answer."
        self.assertEqual(said, "anna was added to the VPN. " + why)
        self.assertTrue(all(jobsummary.counts(x) for x in lines))       # also kept when a long job's log is cut
        self.assertEqual(ui.job_ended("Connecting anna to the VPN…", True, "\n".join(lines)), "Connecting anna to the VPN: " + why)


@unittest.skipUnless(base.have("age") and base.have("age-keygen") and base._have_web(), "age, fastapi or uvicorn not installed")
class TestEnroll(base.WebBase):
    def init(self):
        def master(name, mesh):
            vpn = {"wg_host": name + ".example.org"}
            return {"role": "master", "master": self.master(mesh_subnet=mesh, **{"vpn-server": vpn})}
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": master("gate", "10.8.0.0/16"),
                                                                         "gate-b": master("gate-b", "10.9.0.0/16"),
                                                                         "sh3": {"role": "node", "node": {"preset": "minimal"}}}})
        return super().init()

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.c.controller = lambda t: "phone" if t == "tok" else None
        self.c.look = lambda: None
        self.c.fleet_info = lambda **kw: {"masters": [{"name": n, "wg_host": n + ".example.org"} for n in ("gate", "gate-b")]}
        self.c.qr_svg = lambda config: "<svg></svg>"

    def enroll(self, away=(), extra="", waits=(), push=""):
        # The real enroll and its last line of JSON. Only the way to each master is stood in for.
        self.c.kiwi = [sys.executable, "-c", """import sys
sys.argv[1] == 'enroll' or sys.exit(0)
sys.path.insert(0, %r)
from kiwiserver import cli, remote
remote.answering = lambda h: None if h.name in %r else h.name
remote.run = lambda tgt, *a, **kw: b'put\\nwaits\\n' if tgt in %r else b'put\\nloaded\\n'
sys.stderr.write(%r)
%s
sys.exit(cli.main(sys.argv[1:]))
""" % (os.path.join(base.ROOT, "lib"), away, waits, extra, push)]

    def add(self):
        req = urllib.request.Request(self.url + "/api/devices", data=b'{"name":"anna"}',
                                     headers={"Authorization": "Bearer tok", "Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            self.assertEqual((r.status, r.headers.get("Cache-Control")), (200, "no-store"))
            return r.read()

    def test_only_the_master_that_did_not_answer_is_named(self):
        self.enroll(["gate-b"])
        with contextlib.redirect_stderr(io.StringIO()) as log:
            got = json.loads(self.add())
        self.assertEqual(got["masters"], [{"name": "gate", "ready": True}, {"name": "gate-b", "ready": False}])
        self.assertEqual(got["config"].count("[Peer]"), 2)
        self.assertEqual(got["said"], "anna was added to the VPN. gate-b was not told: no address of it answers.")
        self.assertEqual(log.getvalue(), "warning: control: adding anna to the VPN: gate-b was not told: no address of it answers\n")
        tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', self.ask("/devices")[1]).group(1)
        for path, name in (("/devices/add?look=shared", "bert"), ("/devices/add?look=classic", "cara"), ("/add/phone", "dan")):
            with contextlib.redirect_stderr(io.StringIO()) as log:
                code, page = self.ask(path, {"csrf": tok, "name": name})
            self.assertEqual(code, 200)
            self.assertEqual(page.count(got["said"].replace("anna", name)), 1)
            self.assertIn("<svg></svg>", page)
            self.assertEqual(len(log.getvalue().splitlines()), 1)

    def slow_first(self, fail=False):
        # A cold SSH connection to gate waits until the other master has its peers.
        self.enroll(push="""
import os, threading
os.environ["KIWI_AT_ONCE"] = "2"
second = threading.Event()
def send(tgt, *a, **kw):
    if tgt == "gate":
        loaded = second.wait(3)
    else:
        second.set()
        loaded = False
    if %r:
        raise cli.KiwiError("no answer")
    return b"put\\nloaded\\n" if loaded else b"put\\nwaits\\n"
remote.run = send
""" % fail)

    def test_the_first_push_does_not_hold_up_the_second(self):
        self.slow_first()
        got = json.loads(self.add())
        self.assertEqual(got["masters"], [{"name": "gate", "ready": True}, {"name": "gate-b", "ready": False}])
        self.assertNotIn("said", got)
        self.assertEqual(got["config"].count("[Peer]"), 2)

    def test_concurrent_failures_are_reported_in_master_order(self):
        self.slow_first(fail=True)
        with contextlib.redirect_stderr(io.StringIO()) as log:
            got = json.loads(self.add())
        self.assertEqual(got["said"], "anna was added to the VPN. gate was not told: no answer. gate-b was not told: no answer.")
        self.assertEqual(len(log.getvalue().splitlines()), 2)

    def test_both_masters_took_it(self):
        self.enroll()
        with contextlib.redirect_stderr(io.StringIO()) as log:
            answer = self.add()
        expected = {"name": "anna", "config": self.c.device_config("anna"), "qr": "<svg></svg>", "dns_search": "", "split": False,
                    "may_split": True, "masters": [{"name": n, "ready": True} for n in ("gate", "gate-b")]}
        self.assertEqual(answer, json.dumps(expected, separators=(",", ":")).encode())
        self.assertEqual(log.getvalue(), "")

    def test_a_warning_on_success_is_logged_without_saying_a_master_failed(self):
        self.enroll(extra="warning: gate: its VPN server was restarted\n", waits=["gate-b"])
        with contextlib.redirect_stderr(io.StringIO()) as log:
            got = json.loads(self.add())
        self.assertNotIn("said", got)
        self.assertEqual(got["masters"][1], {"name": "gate-b", "ready": False})
        self.assertIn("gate: its VPN server was restarted", log.getvalue())

    def test_the_machine_job_keeps_what_enroll_said(self):
        line = "warning: gate-b: its VPN server gets the new peers with its next update (not reached now: no address of it answers)\n"
        for stderr in ("", line):
            self.c.kiwi = [sys.executable, "-c", "import sys; sys.stderr.write(%r); print(':: done')" % stderr]
            with contextlib.redirect_stderr(io.StringIO()) as log:
                jid = self.c.start("setup", ["sh3"], wait=True)
            self.assertEqual(self.c.log(jid)[0], stderr + ":: done\n")
            self.assertEqual(self.ask("/api/jobs/%s/log?text=1&show=errors" % jid)[1], stderr or "\n")
            got = json.loads(self.ask("/api/jobs/" + jid)[1])
            self.assertEqual((got["state"], got["rc"]), ("ok", 0))
            if stderr:
                self.assertEqual(got["said"], "sh3 was added to the VPN. gate-b was not told: no address of it answers.")
                self.assertIn(got["said"], self.ask("/jobs/" + jid)[1])
                self.assertEqual(json.loads(self.ask("/api/applying?job=" + jid)[1])["toast"], got["said"])
                self.assertEqual(len(log.getvalue().splitlines()), 1)
                self.assertIn("gate-b", log.getvalue())
            else:
                self.assertNotIn("said", got)
                self.assertEqual(log.getvalue(), "")
