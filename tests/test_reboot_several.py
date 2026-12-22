"""Several machines restarted with one click (the owner, 20 Dec 2026: "would be nice to restart multiple machines"): one after the
other, a master only while the other one is up, the ones nobody can wait for at the end, the control node last."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver as tk  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import careful, config, jobsummary, power, ui, uihtml, util  # noqa: E402
from kiwiserver.control import Control  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

ROLES = {"master": types.SimpleNamespace(node_type="master"), "node": types.SimpleNamespace(node_type="node")}


def host(name, role="node", target="debian", person=False, modules=()):
    return types.SimpleNamespace(name=name, hostname=name + ".home", domain="home", role=role, modules=list(modules), target=target,
                                 standby_of=None, role_settings_raw={"modules": list(modules)}, cfg={}, person=person)


class Machines:
    """The machines as remote.run finds them: their boot ids, and what is off, silent or not well."""
    def __init__(self, *hosts, off=(), stays=(), silent=(), sick=None):
        self.hosts, self.off, self.stays, self.silent = list(hosts), set(off), set(stays), set(silent)
        self.sick = sick or (lambda name, boots: "")
        self.boots, self.rebooted, self.now, self.slept = {h.name: 1 for h in hosts}, [], 0.0, []

    def reach(self, h, ssh=None):
        return h.name

    def sleep(self, s):
        self.now += s
        self.slept.append(s)

    def run(self, tgt, script, *a, **kw):
        if tgt in self.off:
            raise KiwiError("ssh %s: no route to host" % tgt)
        if "systemctl reboot" in script:
            self.rebooted.append(tgt)
            self.boots[tgt] += tgt not in self.stays
            return b""
        if script == careful.NEEDS_SCRIPT:
            return b"fine\nboot-%d\n" % self.boots[tgt]
        if script == "cat /proc/sys/kernel/random/boot_id":
            return b"boot-%d\n" % self.boots[tgt]
        if "NAMES=" in script:
            return ("bad %s\n" % self.sick(tgt, self.boots[tgt])).encode()
        if script == "true":
            return b""
        return b"rings-silent\n" if tgt in self.silent else b""         # (its guards)

    def go(self, me=None):
        """(what it said, how it ended)"""
        fleet = types.SimpleNamespace(hosts={h.name: h for h in self.hosts}, masters=lambda: [h for h in self.hosts if h.role == "master"])
        said, err = io.StringIO(), ""
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                mock.patch("kiwiserver.unlock._way", lambda h: "by a person" if h.person else "by itself"), \
                mock.patch("kiwiserver.unlock.wanted", lambda h: False), mock.patch("kiwiserver.unlock.ssh_only", lambda h: False), \
                mock.patch.object(careful, "to_ask", lambda r, roles, h: ([], h.role == "master")), \
                mock.patch.object(careful, "network_names", lambda r: ["vault.papaya.home"]):
            try:
                careful.reboot(fleet, ROLES, self.asked(), types.SimpleNamespace(vip_pair=lambda h: []), me=me, run=self.run,
                               reach=self.reach, sleep=self.sleep, holds=lambda h, a: None, clock=lambda: self.now)
            except KiwiError as e:
                err = str(e)
        return said.getvalue(), err

    def asked(self):
        return self.hosts


class TestOneAfterTheOther(unittest.TestCase):
    def test_the_order_and_that_each_is_back_before_the_next(self):
        m = Machines(host("sorbet", "master"), host("compote", "master"), host("papaya", modules=["control"]), host("lychee", person=True),
                     host("mango"), host("lime", modules=["dns"]))
        said, err = m.go(me="papaya")
        self.assertEqual(err, "")
        # leaves, the ones others lean on, the masters; the one that waits for a person; the control node last
        self.assertEqual(m.rebooted, ["mango", "lime", "sorbet", "compote", "lychee", "papaya"])
        for a, b in zip(["mango", "lime", "sorbet"], ["lime", "sorbet", "compote"]):
            self.assertLess(said.index("%s: back from its reboot" % a), said.index(":: %s: rebooting" % b))
        self.assertIn("lychee: not waited for: its disk opens only when someone unlocks it", said)
        self.assertEqual(m.slept[-1], careful.TOLD)             # the apps hear of the control node's restart before it goes

    def test_never_both_masters_down(self):
        m = Machines(host("sorbet", "master"), host("compote", "master"), off=["compote"])
        said, err = m.go()
        self.assertEqual(m.rebooted, [])
        self.assertIn("sorbet: not rebooted: compote is not up, and the network has no other master", said)
        self.assertIn("not rebooted: sorbet", err)
        self.assertIn("were unreachable and skipped: compote", err)
        # two in RAM: nobody waits for the first (the control node sets it up again), so the second stays up
        m = Machines(host("sorbet", "master", "coreos-ram"), host("compote", "master", "coreos-ram"))
        said, err = m.go()
        self.assertEqual(m.rebooted, ["sorbet"])
        self.assertIn("compote: not rebooted: sorbet is not up", said)
        # the network's only one: it may
        m = Machines(host("sorbet", "master"), host("mango"))
        self.assertEqual(m.go()[1], "")
        self.assertEqual(m.rebooted, ["mango", "sorbet"])

    def test_it_stops_at_one_that_is_not_back_or_not_well(self):
        m = Machines(host("apple"), host("mango"), host("quince"), stays=["mango"])
        said, err = m.go()
        self.assertEqual(m.rebooted, ["apple", "mango"])
        self.assertRegex(err, r"^mango failed: .*waiting for unlock.*Stopped here\. Not touched: quince$")
        m = Machines(host("apple"), host("mango"), sick=lambda n, boots: "kn-vault:unhealthy" if n == "apple" and boots > 1 else "")
        said, err = m.go()
        self.assertEqual(m.rebooted, ["apple"])
        self.assertEqual(err, "apple is back from its reboot, and not well: kn-vault:unhealthy. Stopped here. Not touched: mango")

    def test_what_was_not_well_before_does_not_stop_it(self):
        m = Machines(host("apple"), host("mango"), sick=lambda n, boots: "kn-vault:unhealthy" if n == "apple" else "")
        said, err = m.go()
        self.assertEqual((m.rebooted, err), (["apple", "mango"], ""))
        self.assertIn("not well before it either, not asked: kn-vault", said)

    def test_a_disk_whose_tang_servers_are_silent_stays_up(self):
        m = Machines(host("apple"), host("mango"), silent=["apple"])
        said, err = m.go()
        self.assertEqual(m.rebooted, ["mango"])
        self.assertIn("apple: not rebooted: the Tang servers that open its disk do not answer now", said)


class TestTheJob(unittest.TestCase):
    LOG = [":: one after the other, each asked before the next: mango, sorbet, lychee, papaya", ":: mango: rebooting",
           ":: mango: back from its reboot, its services and containers well"]

    def steps(self, lines, state="running"):
        return [(s["name"], s["state"]) for s in jobsummary.summarize(["lychee", "mango", "papaya", "sorbet"], lines, state)["steps"]]

    def test_its_log_says_how_far_it_is(self):
        self.assertEqual(self.steps(self.LOG[:2]), [("mango", "running"), ("sorbet", "waiting"), ("lychee", "waiting"), ("papaya", "waiting")])
        more = self.LOG + ["warning: sorbet: not rebooted: compote is not up, and the network has no other master", ":: lychee: rebooting",
                           ":: lychee: not waited for: its disk opens only when someone unlocks it", ":: papaya: rebooting"]
        self.assertEqual(self.steps(more), [("mango", "ok"), ("sorbet", "failed"), ("lychee", "ok"), ("papaya", "running")])

    def test_retry_goes_on_with_the_rest(self):
        summary = jobsummary.summarize(["mango", "sorbet"], [":: one after the other, each asked before the next: mango, sorbet"] + self.LOG[1:] + [
            "warning: sorbet: not rebooted: compote is not up, and the network has no other master", "error: not rebooted: sorbet"], "failed")
        job = {"action": "reboot", "hosts": ["mango", "sorbet"], "state": "failed", "ask": {}, "summary": summary}
        got = Control.retry(job)
        self.assertEqual(got["hosts"], ["sorbet"])              # alone it goes without a look at the other: asked first
        self.assertEqual(got["ask"], "Reboot sorbet now? Last time: compote is not up, and the network has no other master.")
        summary = jobsummary.summarize(["apple", "mango", "quince"], [":: one after the other, each asked before the next: apple, mango, quince",
                                                                      ":: apple: rebooting", "error: apple failed: not back. Stopped here. Not touched: mango, quince"], "failed")
        got = Control.retry(dict(job, hosts=["apple", "mango", "quince"], summary=summary))
        self.assertEqual((got["hosts"], got["skip"], got["ask"]), (["apple", "mango", "quince"], ["mango", "quince"], ""))


class TestTheCommand(Base):
    network = tk.TestRecovery.network
    run_cli = tk.TestRecovery.run_cli

    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)

    def test_several_machines(self):
        f = self.network()
        with mock.patch.object(careful, "reboot") as went:
            rc, out, err = self.run_cli("power", f.path, "quince", "papaya", "restart")
            self.assertEqual(rc, 1)
            self.assertIn("add --yes to reboot quince, papaya", err)
            self.assertIn("quince, papaya: one after the other, the next when the one before is back.", out)
            rc, out, err = self.run_cli("power", f.path, "quince", "papaya", "off", "--yes")
            self.assertIn("one machine at a time", err)
            rc, out, err = self.run_cli("power", f.path, "quince", "papaya", "restart", "--porcelain")
            self.assertEqual(json.loads(out)["hosts"], ["quince", "papaya"])
            went.assert_not_called()
            rc, out, err = self.run_cli("power", f.path, "quince", "papaya", "quince", "restart", "--yes")
            self.assertEqual(rc, 0, err)
            self.assertEqual([h.name for h in went.call_args.args[2]], ["quince", "papaya"])

    def test_the_words(self):
        self.assertEqual(power.several(["apple"]), "apple: away for a few minutes.")
        self.assertEqual(power.several(["apple", "lychee"], ["lychee"], control=True),
                         "apple, lychee: one after the other, the next when the one before is back. LUKS password needed after the "
                         "reboot: lychee. The control page is away for a few minutes at the end.")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestTheControlNode(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.names = [*config.Fleet.load(self.c.fleet_path).hosts, "quince"]
        self.ran = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ran")

    def test_each_goes_down_at_its_turn(self):
        a, b = self.names
        self.c.kiwi = [sys.executable, "-c", "import sys; open(%r, 'a').write(' '.join(sys.argv[1:]) + chr(10)); "
                                             "print(':: %s: rebooting', flush=True)" % (self.ran, a)]
        seen = []
        with mock.patch.object(self.c, "TOLD_TICK", 0.2), mock.patch.object(self.c, "_goes_down", lambda *x, **kw: seen.append((x, kw))):
            jid = self.c.start("reboot", [a, b], user="pixel-10a", wait=True)
        self.assertEqual(seen, [((a, "reboot"), {"by": "pixel-10a"})])          # not the one whose turn has not come
        self.assertIn(" %s %s restart --yes" % (a, b), util.read_text(self.ran))
        job = self.c.job(jid)
        self.assertEqual([s["name"] for s in job["summary"]["steps"]], [a, b])
        with self.assertRaisesRegex(KiwiError, "which machine"):
            self.c.start("poweroff", [a, b], user="x")

    def test_the_page_and_the_api_take_several(self):
        a, b = self.names
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts, **kw: started.append((action, list(hosts))) or "20261222-100000-abc"):
            token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
            code, where = self.ask("/run-many", [("csrf", token), ("action", "reboot"), ("host", a), ("host", b)])
            self.assertEqual((code, where), (303, "/jobs/20261222-100000-abc"))
            code, said = self.ask("/run", [("csrf", token), ("action", "poweroff"), ("host", a), ("host", b)])
            self.assertEqual(code, 400)
        self.assertEqual(started, [("reboot", [a, b])])


class TestThePage(unittest.TestCase):
    def net(self):
        def m(name, modules, opens):
            return ui.machine(name, {"role": "node", "modules": modules, "phase": "applied", "applied": time.time(), "opens": opens},
                              {"state": "ok", "ok": True})
        return {"machines": [m("papaya", ["control"], "by itself"), m("lychee", [], "by a person (auto-unlock off)")], "info": {}, "locked": False,
                "checked": time.time()}

    def test_the_question_names_the_ones_that_wait(self):
        table = ui.machines(self.net())["parts"][0]
        rows = {r["name"]: r for g in table["groups"] for r in g["rows"]}
        self.assertEqual((rows["papaya"]["waits"], rows["papaya"]["control"]), (False, True))
        self.assertEqual((rows["lychee"]["waits"], rows["lychee"]["control"]), (True, False))
        button = next(b for b in table["bar"]["machines"] if b["do"] == "ticked:reboot")
        self.assertEqual(button["label"], "Reboot")

        class Ctx:
            tok, open_details = "", False

            @staticmethod
            def act(do, label=""):
                return {"href": do} if do.startswith("/") else {"post": "/run"}
        html = str(uihtml.table(table, Ctx()))
        self.assertRegex(html, r'value="lychee"[^>]* data-waits>')
        self.assertRegex(html, r'value="papaya"[^>]* data-control>')
        self.assertRegex(html, r'value="reboot"[^>]* data-ask="[^"]*Reboot the ticked machines\?')
        self.assertRegex(html, r'value="update"[^>]* data-ask="[^"]*Update the ticked machines\?')     # (its question was never shown)
        self.assertRegex(html, r'value="desk-restart"[^>]* data-ask="[^"]*Restart the ticked desktops\?')


if __name__ == "__main__":
    unittest.main()
