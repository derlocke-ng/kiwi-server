"""Several machines restarted with one click (the owner, 20 Dec 2026: "would be nice to restart multiple machines"): one after the
other, a master only while the other one is up, the ones nobody can wait for at the end, the control node last."""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver as tk  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import careful, config, jobsummary, power, ui, uihtml, util  # noqa: E402
from kiwiserver.control import Control  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

ROLES = {"master": types.SimpleNamespace(node_type="master"), "node": types.SimpleNamespace(node_type="node")}
BOOT = "eb9b11cf-e322-4bbd-8171-d7f7391ff027"


def host(name, role="node", target="debian", person=False, modules=(), ip="", rings=(), threshold=1):
    """`ip`: its fixed address; `rings`: the Tang servers that open its disk."""
    cfg = {"network": {"dhcp": not ip, "address": ip and ip + "/24"}, "unlock": {"rings": list(rings), "threshold": threshold}} if ip else {}
    return types.SimpleNamespace(name=name, hostname=name + ".home", domain="home", role=role, modules=list(modules), target=target,
                                 standby_of=None, role_settings_raw={"modules": list(modules)}, cfg=cfg, person=person)


class Machines:
    """The machines as remote.run finds them: their boot ids, and what is off, silent or not well. One that waits for a person
    goes down DOWN seconds after its reboot began, and is back when it is unlocked (`unlocked`: {name: seconds after that})."""
    DOWN = 40

    def __init__(self, *hosts, off=(), stays=(), silent=(), sick=None, unlocked=None, poor=""):
        self.hosts, self.off, self.stays, self.silent = list(hosts), set(off), set(stays), set(silent)
        self.unlocked, self.down_at, self.guards = unlocked or {}, {}, {}
        self.sick, self.poor = sick or (lambda name, boots: ""), poor           # `poor`: a master whose VPN server is not up
        self.boots, self.rebooted, self.now, self.slept = {h.name: 1 for h in hosts}, [], 0.0, []
        self.mute = ""                  # one whose answer about its reboot is cut off
        self.turns, self.window = [], ""                        # what a master is told of its turn (turns.py); one whose own window runs

    def reach(self, h, ssh=None):
        return h.name

    def sleep(self, s):
        self.now += s
        self.slept.append(s)

    def down(self, name):
        """Is it down and waiting for a person now?"""
        at = self.down_at.get(name)
        return at is not None and self.now >= at and not self.now >= at + self.unlocked.get(name, 10 ** 9)

    def run(self, tgt, script, *a, **kw):
        if tgt in self.off or self.down(tgt):
            raise KiwiError("ssh %s: no route to host" % tgt)
        if tgt in self.down_at and self.now >= self.down_at[tgt]:
            self.boots[tgt] = 2
        if "systemctl reboot" in script:
            self.rebooted.append(tgt)
            self.turns.append("reboots " + tgt)
            if next(h for h in self.hosts if h.name == tgt).person:
                self.down_at[tgt] = self.now + self.DOWN
            else:
                self.boots[tgt] += tgt not in self.stays
            return b""
        if "URLS=" in script:               # which Tang servers answer it: the ones of machines that are not down
            at = {h.cfg["network"]["address"].split("/")[0]: h.name for h in self.hosts if h.cfg}
            return "".join(u + "\n" for u in re.search(r"URLS='?([^'\n]*)", script).group(1).split()
                           if not self.down(at[u.split("/")[2].split(":")[0]])).encode()
        if script == careful.NEEDS_SCRIPT:
            return b"" if tgt == self.mute else b"fine\n" + self.run(tgt, "cat /proc/sys/kernel/random/boot_id")
        if script == "cat /proc/sys/kernel/random/boot_id":
            return b"eb9b11cf-e322-4bbd-8171-%012d\n" % self.boots[tgt]
        if "NAMES=" in script:
            return ("bad %s\nbusy -\n" % self.sick(tgt, self.boots[tgt])).encode()
        if script == careful.HEARD_SCRIPT:
            return b"started boot-%d\nheard peer=\n" % self.boots[tgt]
        if careful.BACK_SCRIPT in script:
            return ("bad%s\nstarted boot-%d\nshook 1\n" % (" vpn-server:down" if tgt == self.poor else "", self.boots[tgt])).encode()
        if script.endswith(careful.TURN_SCRIPT):
            self.turns.append("asked " + tgt)
            return b"turn\n" if tgt == self.window else b""
        if "master-turn.sh claim 90 job-" in script or "master-turn.sh done job-" in script:
            self.turns.append(("done " if "master-turn.sh done job-" in script else "claims ") + tgt)
            return b""
        self.guards[tgt] = self.now
        return b"rings-silent\nasked\n" if tgt in self.silent else b"asked\n"         # (its guards)

    def go(self, me=None):
        """(what it said, how it ended)"""
        fleet = types.SimpleNamespace(resolve_path=lambda rel: "/nowhere/" + rel, hosts={h.name: h for h in self.hosts}, masters=lambda: [h for h in self.hosts if h.role == "master"])
        said, err = io.StringIO(), ""
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), \
                mock.patch("kiwiserver.unlock._way", lambda h: "by a person" if h.person else "by itself"), \
                mock.patch("kiwiserver.unlock.wanted", lambda h: bool((h.cfg.get("unlock") or {}).get("rings"))), \
                mock.patch("kiwiserver.unlock.ssh_only", lambda h: False), mock.patch("kiwiserver.unlock._site", lambda h: "home"), \
                mock.patch.object(careful, "to_ask", lambda r, roles, h: ([], h.role == "master")), \
                mock.patch.object(careful, "names_through", lambda r, fleet, h: ["vault.papaya.home"]):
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
        self.assertIn("sorbet: not rebooted: compote is unreachable, and sorbet carries the network alone", said)
        self.assertIn("not rebooted: sorbet", err)
        self.assertIn("were unreachable and skipped: compote", err)
        # two in RAM: nobody waits for the first (the control node sets it up again), so the second stays up
        m = Machines(host("sorbet", "master", "coreos-ram"), host("compote", "master", "coreos-ram"), poor="sorbet")
        said, err = m.go()
        self.assertEqual(m.rebooted, ["sorbet"])
        self.assertIn("compote: not rebooted: sorbet is not well (its VPN server is not up), and compote carries the network alone", said)
        # one that was sent down a moment ago still answers, and well: it is the boot id that says so
        m = Machines(host("sorbet", "master", person=True), host("compote", "master", person=True))
        said, err = m.go()
        self.assertEqual(m.rebooted, ["sorbet"])
        self.assertIn("compote: not rebooted: sorbet is not back from its reboot, and compote carries the network alone", said)
        # the network's only one: it may
        m = Machines(host("sorbet", "master"), host("mango"))
        self.assertEqual(m.go()[1], "")
        self.assertEqual(m.rebooted, ["mango", "sorbet"])

    def test_a_short_boot_id_cannot_send_both_masters_down(self):
        m = Machines(host("sorbet", "master", person=True), host("compote", "master", person=True))
        run = m.run
        m.run = lambda tgt, script: b"fine\neb9b11cf" if script == careful.NEEDS_SCRIPT else run(tgt, script)
        said, err = m.go()
        self.assertEqual(m.rebooted, [], said)
        self.assertIn("boot ID", err)

    def test_a_restart_during_the_checks_does_not_count_as_the_reboot(self):
        for during in ("services", "other master", "not waited for"):
            with self.subTest(during=during):
                m = Machines(*(host(name, "master", person=during == "not waited for") for name in ("sorbet", "compote")))
                run = m.run

                def answer(tgt, script):
                    out = run(tgt, script)
                    if not m.rebooted and (("NAMES=" in script and during == "services") or
                                           (script.endswith(careful.TURN_SCRIPT) and m.turns.count("asked compote") == 2 and during != "services")):
                        m.boots["sorbet"] = 2       # restarted by somebody else, and already answering again
                        m.hosts[0].person = True    # its requested reboot takes time to go down and it stays down
                    return out
                m.run = answer
                said, err = m.go()
                self.assertEqual(m.boots["sorbet"], 2, said)
                self.assertEqual(m.rebooted, ["sorbet"], said)
                self.assertTrue(err, said)

    def test_the_other_master_can_go_away_during_the_checks(self):
        for person in (False, True):
            with self.subTest(person=person):
                m = Machines(host("sorbet", "master", person=person), host("compote", "master", person=person))
                run = m.run

                def answer(tgt, script):
                    if script == careful.NEEDS_SCRIPT and tgt == "sorbet":
                        m.poor = "compote"
                    return run(tgt, script)
                m.run = answer
                said, err = m.go()
                self.assertNotIn("sorbet", m.rebooted, said)
                self.assertIn("compote is not well", said + err)
        m = Machines(host("sorbet", "master"), host("compote", "master"))
        m.asked = lambda: m.hosts[:1]
        m.sleep = lambda seconds: setattr(m, "poor", "compote")     # while it tells the page it is going
        said, err = m.go(me="sorbet")
        self.assertEqual(m.rebooted, [], said + err)

    def test_lost_restart_reply_with_and_without_waiting(self):
        for person in (False, True):
            for unopened in (False, True):
                m = Machines(host("lime", person=person), host("pear", person=person))
                usual = m.run

                def run(tgt, script):
                    if "systemctl reboot" not in script:
                        return usual(tgt, script)
                    if not unopened:
                        usual(tgt, script)
                    error = KiwiError("SSH stopped")
                    error.status, error.unopened = 255, unopened
                    raise error

                m.run = run
                with self.subTest(person=person, unopened=unopened):
                    said, err = m.go()
                    self.assertEqual(bool(err), unopened, said + err)
                    self.assertEqual(m.rebooted, [] if unopened else ["lime", "pear"])

    def test_unconfirmed_master_restart_keeps_the_turn(self):
        for person in (False, True):
            m = Machines(host("sorbet", "master", person=person), host("compote", "master"), stays=["sorbet"])
            m.asked = lambda: m.hosts[:1]
            m.go()
            self.assertIn("reboots sorbet", m.turns)
            self.assertNotIn("done sorbet", m.turns)

    def test_master_must_be_well_after_restart(self):
        m = Machines(host("sorbet", "master"), host("compote", "master"), poor="sorbet")
        m.asked = lambda: m.hosts[:1]
        self.assertIn("VPN server", m.go()[1])
        self.assertNotIn("done sorbet", m.turns)

    def test_the_masters_own_windows_wait_meanwhile(self):
        """Each master says that it goes before the other one is looked at, so that one's own maintenance window waits (turns.py)."""
        m = Machines(host("sorbet", "master"), host("compote", "master"), host("mango"))
        self.assertEqual(m.go()[1], "")
        self.assertEqual(m.turns, ["reboots mango", "claims sorbet", "asked compote", "claims sorbet", "asked compote", "reboots sorbet", "done sorbet",
                                   "claims compote", "asked sorbet", "claims compote", "asked sorbet", "reboots compote", "done compote"])
        m = Machines(host("sorbet", "master"), host("compote", "master"))           # compote's own window has begun: both stay as they are
        m.window = "compote"
        said, err = m.go()
        self.assertIn("sorbet: not rebooted: compote has a turn to restart or update and has not yet been confirmed back, and sorbet carries the network alone", said)
        self.assertNotIn("sorbet", m.rebooted)
        self.assertEqual(m.turns[:3], ["claims sorbet", "asked compote", "done sorbet"])

    def test_it_stops_at_one_that_is_not_back_or_not_well(self):
        m = Machines(host("apple"), host("mango"), host("quince"), stays=["mango"])
        said, err = m.go()
        self.assertEqual(m.rebooted, ["apple", "mango"])
        self.assertRegex(err, r"^mango failed: .*waiting for unlock.*Stopped here\. Not touched: quince$")
        m = Machines(host("apple"), host("mango"), sick=lambda n, boots: "kn-vault:unhealthy" if n == "apple" and boots > 1 else "")
        said, err = m.go()
        self.assertEqual(m.rebooted, ["apple"])
        self.assertEqual(err, "apple is back from its reboot, and not well: kn-vault:unhealthy. Stopped here. Not touched: mango")

    def test_one_that_does_not_say_its_boot_id_is_not_rebooted(self):
        for person in (False, True):
            m = Machines(host("apple"), host("mango", person=person), host("quince", person=True))
            m.mute = "mango"
            said, err = m.go()
            self.assertEqual(m.rebooted, ["apple"], said)
            self.assertRegex(err, r"^mango failed: .*boot ID.*Stopped here\. Not touched: quince$")
            self.assertNotIn("mango: rebooting", said)
            self.assertEqual([s["state"] for s in jobsummary.summarize(["apple", "mango", "quince"], (said + "error: " + err).splitlines(), "failed")["steps"]],
                             ["ok", "failed", "left"])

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


    def lime(self):
        """It waits at boot for a person, and serves the Tang server `infra`."""
        return host("lime", person=True, modules=["tang"], ip="192.0.2.12")

    def test_the_control_node_stays_up_when_the_machine_that_opens_it_waits(self):
        """The Tang server of a machine that was just sent down answered for some seconds more: the control node went down after it
        and waited at boot for a machine that waited for a person, and the page that could unlock it was gone (22 Dec 2026)."""
        m = Machines(host("mango"), self.lime(), host("papaya", modules=["control"], ip="192.0.2.10", rings=["infra"]))
        said, err = m.go(me="papaya")
        self.assertEqual(m.rebooted, ["mango", "lime"])
        self.assertIn("papaya: not rebooted: its disk opens with the Tang server of lime, which is not back from its reboot", said)
        self.assertEqual(err, "not rebooted: papaya")
        # it was unlocked meanwhile: it is there again
        m = Machines(self.lime(), host("quince", person=True), host("papaya", modules=["control"], ip="192.0.2.10", rings=["infra"]),
                     unlocked={"lime": 0})
        with mock.patch.object(m, "DOWN", 0):
            said, err = m.go(me="papaya")
        self.assertEqual((m.rebooted, err), (["quince", "lime", "papaya"], ""), said)

    def test_the_guards_are_asked_when_that_tang_server_is_off(self):
        """Another Tang server opens it too: whether that one does is asked only when the one that goes answers no more."""
        def net(**kw):
            return Machines(self.lime(), host("fig", modules=["tang"], ip="192.0.2.11"),
                            host("papaya", modules=["control"], ip="192.0.2.10", rings=["infra", "home"]), **kw)
        m = net()
        m.hosts[1].role_settings_raw["tang"] = {"rings": {"home": "7501"}}
        said, err = m.go(me="papaya")
        self.assertEqual((m.rebooted, err), (["fig", "lime", "papaya"], ""), said)
        self.assertGreaterEqual(m.guards["papaya"], m.down_at["lime"])
        self.assertIn("papaya: waiting until the Tang server of lime is off", said)
        # one that never goes down: not guessed
        m = net()
        m.hosts[1].role_settings_raw["tang"] = {"rings": {"home": "7501"}}
        with mock.patch.object(m, "DOWN", 10 ** 6):
            said, err = m.go(me="papaya")
        self.assertEqual(m.rebooted, ["fig", "lime"])
        self.assertIn("papaya: not rebooted: the Tang server of lime still answers", said)

    def test_a_master_that_has_not_started_its_containers_is_not_up(self):
        """It answers SSH before its stack's service has its turn: nothing was unhealthy yet, no Pi-hole was there to ask through,
        and the second master went down with it (22 Dec 2026). The scripts themselves, on a machine that starts."""
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d)
        for name, body in (("systemctl", 'echo "$STACK" | tr " " "\\n"'),
                           ("podman", 'case "$*" in "ps --format {{.Names}}") [ -z "$UP" ] || printf "kn-vpn-server\\nkn-pihole\\n" ;; '
                                      '"ps --filter health=starting"*) [ "$UP" != starting ] || echo kn-vpn-server ;; '
                                      '*"wg show interfaces") echo wg0 ;; *latest-handshakes) echo "wg0 peer= $(date +%s)" ;; '
                                      'inspect*) echo "$AT" ;; *pi.hole*) echo 10.8.0.1 ;; '
                                      '*curl*) printf 200 ;; esac'),
                           ("curl", "printf 000; exit 7")):
            write(os.path.join(d, name), "#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(d, name), 0o755)
        took = {}

        class Starts(Machines):
            def run(self, tgt, script, *a, **kw):
                if "NAMES=" not in script and "$rt" not in script:
                    if "systemctl reboot" in script:
                        took[tgt] = self.now
                    return super().run(tgt, script, *a, **kw)
                for_ = self.now - took.get(tgt, -10 ** 6)       # seconds since its reboot began
                stack, up = (("ActiveState=inactive Job=212", "") if for_ < 60 else ("ActiveState=activating Job=212", "") if for_ < 90 else
                             ("ActiveState=active Job=", "starting") if for_ < 110 else ("ActiveState=active Job=", "yes"))
                return subprocess.run(["sh", "-c", script], capture_output=True,
                                      env={"PATH": d + ":" + os.environ["PATH"], "STACK": stack, "UP": up, "AT": str(took.get(tgt))}).stdout
        m = Starts(host("sorbet", "master", modules=["vpn-server", "dns"]), host("compote", "master", modules=["vpn-server", "dns"]))
        said, err = m.go()
        self.assertEqual((m.rebooted, err), (["sorbet", "compote"], ""), said)
        self.assertGreaterEqual(took["compote"] - took["sorbet"], 110)
        # the other one was rebooted by somebody a moment ago, and has not started its containers either
        m = Starts(host("sorbet", "master", modules=["vpn-server", "dns"]), host("compote", "master", modules=["vpn-server", "dns"]))
        took.clear()
        took["compote"] = -30
        said, err = m.go()
        self.assertEqual(m.rebooted, ["compote"], said)
        self.assertIn("sorbet: not rebooted: compote is not well (its VPN server is not up, its Pi-hole does not run), and sorbet "
                      "carries the network alone", said)
        # one whose VPN server ends again and again: nothing starts and nothing is unhealthy, and it carries nothing
        m = Machines(host("sorbet", "master"), host("compote", "master"), poor="compote")
        with mock.patch.object(m, "asked", lambda: m.hosts[:1]):
            said, err = m.go()
        self.assertEqual(m.rebooted, [], said)

    def test_a_master_that_was_not_well_before_leaves_the_other_one_up(self):
        """What was not well before does not stop the ones after it; the other master still goes only when this one carries."""
        m = Machines(host("sorbet", "master", modules=["vpn-server", "dns"]), host("compote", "master", modules=["vpn-server", "dns"]),
                     host("mango"), poor="compote")
        with mock.patch.object(m, "asked", lambda: [m.hosts[1], m.hosts[0]]):
            said, err = m.go()
        self.assertEqual(m.rebooted, ["compote"], said)
        self.assertNotIn("done compote", m.turns)
        self.assertIn("compote: back from its reboot", said)
        self.assertIn("sorbet: not rebooted: compote is not well (its VPN server is not up)", said)

    def test_the_only_master_is_up_before_the_next_goes(self):
        m = Machines(host("sorbet", "master", modules=["vpn-server", "dns"]), host("mango"))
        m.poor = ""
        run = m.run
        with mock.patch.object(m, "run", lambda tgt, script, *a, **kw: b"bad vpn-server:down\nstarted -\nshook 0\n"
                               if careful.BACK_SCRIPT in script and m.boots[tgt] > 1 else run(tgt, script, *a, **kw)):
            said, err = m.go()
        self.assertIn("sorbet is back from its reboot, and not well: its VPN server is not up. Stopped here.", err)


class TestTheJob(unittest.TestCase):
    LOG = [":: one after the other, each asked before the next: mango, sorbet, lychee, papaya", ":: mango: rebooting",
           ":: mango: back from its reboot, its services and containers well"]

    def steps(self, lines, state="running"):
        return [(s["name"], s["state"]) for s in jobsummary.summarize(["lychee", "mango", "papaya", "sorbet"], lines, state)["steps"]]

    def test_its_log_says_how_far_it_is(self):
        self.assertEqual(self.steps(self.LOG[:2]), [("mango", "running"), ("sorbet", "waiting"), ("lychee", "waiting"), ("papaya", "waiting")])
        more = self.LOG + ["warning: sorbet: not rebooted: compote is unreachable, and sorbet carries the network alone", ":: lychee: rebooting",
                           ":: lychee: not waited for: its disk opens only when someone unlocks it", ":: papaya: rebooting"]
        self.assertEqual(self.steps(more), [("mango", "ok"), ("sorbet", "failed"), ("lychee", "ok"), ("papaya", "running")])
        self.assertTrue(all(jobsummary.counts(x) for x in more))        # (kept when a long log is cut)

    def test_retry_goes_on_with_the_rest(self):
        summary = jobsummary.summarize(["mango", "sorbet"], [":: one after the other, each asked before the next: mango, sorbet"] + self.LOG[1:] + [
            "warning: sorbet: not rebooted: compote is unreachable, and sorbet carries the network alone", "error: not rebooted: sorbet"], "failed")
        job = {"action": "reboot", "hosts": ["mango", "sorbet"], "state": "failed", "ask": {}, "summary": summary}
        got = Control.retry(job)
        self.assertEqual(got["hosts"], ["sorbet"])              # alone it goes without a look at the other: asked first
        self.assertEqual(got["ask"], "Reboot sorbet now? Last time: compote is unreachable, and sorbet carries the network alone.")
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

    def test_a_wrong_setting_keeps_no_machine_from_a_reboot(self):
        """Nothing of the settings is written: one machine alone was rebooted, several were refused (22 Dec 2026)."""
        f = self.network()
        data = yaml.safe_load(util.read_text(f.path))
        data["hosts"]["quince"]["ssh_port"] = 99999
        data["hosts"]["papaya"].setdefault("network", {})["mtu"] = "no number"
        write(f.path, yaml.safe_dump(data, sort_keys=False))
        rc, out, err = self.run_cli("power", f.path, "quince", "papaya", "restart", "--porcelain")
        self.assertEqual((rc, json.loads(out)["hosts"]), (0, ["quince", "papaya"]), err)
        asked = []

        def went(fleet, roles, hosts, renderer, me=None, opened=None):
            asked.extend((h.name, careful.to_ask(renderer, roles, h)) for h in careful.order(fleet, roles, hosts, renderer))
            careful.network_names(renderer)
        with mock.patch.object(careful, "reboot", went):
            rc, out, err = self.run_cli("power", f.path, "quince", "papaya", "restart", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(n for n, _ask in asked), ["papaya", "quince"])
        self.assertIn("ssh_port", err)                      # said, and no reason to stop

    def test_the_words(self):
        self.assertEqual(power.several(["apple"]), "apple: away for a few minutes.")
        self.assertEqual(power.several(["apple", "lychee"], ["lychee"], control=True),
                         "apple, lychee: one after the other, the next when the one before is back. LUKS password needed after the "
                         "reboot: lychee. The control page is away for a few minutes at the end.")


class TestAnUpdateThatReboots(Base):
    manage_fleet = tk.TestManage.manage_fleet
    run_cli = tk.TestRecovery.run_cli

    def test_a_masters_network_sites_are_asked_through_its_pihole_only(self):
        """After an update's reboot they were asked on the master's own system too, where the network's names lead nowhere."""
        from kiwiserver import connect, remote
        write(os.path.join(self.tmp, "secrets", "sh3.kiwi.conf"),
              "[Interface]\nPrivateKey = k\nAddress = 10.8.0.7/24\n\n[Peer]\nPublicKey = p\nAllowedIPs = 0.0.0.0/0\nEndpoint = v:51820\n")
        f, asked = self.manage_fleet(), []

        def answers(host, tgt, names, script=None, **kw):
            asked.append((host.name, list(names), "pihole" if script is careful.MESH_SCRIPT else "itself"))
            return []
        with mock.patch.object(remote, "run", lambda *a, **k: b""), mock.patch.object(remote, "answering", lambda h: remote.target(h)), \
                mock.patch.object(remote, "run_apart", tk.apart(lambda *a, **k: 0)), mock.patch.object(connect, "resolves", lambda n, s: True), \
                mock.patch.object(careful, "names_through", lambda r, fleet, h: ["cloud.sh3.kiwi"]), mock.patch.object(careful, "answers", answers), \
                mock.patch.object(careful, "master_back", lambda *a, **k: []), \
                mock.patch.object(careful, "needs_restart", lambda *a, **k: (True, BOOT)), \
                mock.patch.object(careful, "kept_from_restart", lambda *a, **k: ""), \
                mock.patch.object(careful, "restart_and_wait", lambda h, *a, **k: asked.append((h.name, "rebooted"))):
            rc, out, err = self.run_cli("apply", f.path, "--careful", "--reboot", "gate")
        self.assertEqual(rc, 0, err)
        after = asked[asked.index(("gate", "rebooted")) + 1:]
        self.assertEqual(after, [("gate", [], "itself"), ("gate", ["cloud.sh3.kiwi"], "pihole")])


    def test_one_whose_boot_system_is_not_as_set_is_not_rebooted(self):
        """The boot system of the kernel it starts was not made at its apply (a full /boot): an update rebooted it all the same
        (the outside reviews of #1277, 26 Dec 2026). Now its reboot waits; one where only another kernel's was not made is rebooted.
        Both end as not all applied."""
        from kiwiserver import connect, remote, unlock
        write(os.path.join(self.tmp, "secrets", "sh3.kiwi.conf"),
              "[Interface]\nPrivateKey = k\nAddress = 10.8.0.7/24\n\n[Peer]\nPublicKey = p\nAllowedIPs = 0.0.0.0/0\nEndpoint = v:51820\n")
        f, asked = self.manage_fleet(), []

        def go(left):
            asked.clear()
            with mock.patch.object(remote, "run", lambda *a, **k: b""), mock.patch.object(remote, "answering", lambda h: remote.target(h)), \
                    mock.patch.object(remote, "run_apart", tk.apart(lambda *a, **k: 0)), mock.patch.object(connect, "resolves", lambda n, s: True), \
                    mock.patch.object(careful, "names_through", lambda r, fleet, h: []), mock.patch.object(careful, "answers", lambda *a, **k: []), \
                    mock.patch.object(careful, "master_back", lambda *a, **k: []), \
                    mock.patch.object(careful, "needs_restart", lambda *a, **k: (True, BOOT)), \
                    mock.patch.object(careful, "kept_from_restart", lambda *a, **k: ""), \
                    mock.patch.object(unlock, "images_left", lambda h: left, create=True), \
                    mock.patch.object(careful, "restart_and_wait", lambda h, *a, **k: asked.append((h.name, "rebooted"))):
                return self.run_cli("apply", f.path, "--careful", "--reboot", "gate")
        rc, out, err = go((["6.12"], True))
        self.assertEqual(rc, 1, err)
        self.assertEqual(asked, [])
        self.assertIn("gate: its OS update waits for a reboot, but the boot system of the kernel it starts is not as set: not "
                      "rebooted", out + err)
        self.assertIn("not all boot systems are as set on gate: the next apply tries again", err)
        rc, out, err = go((["6.1"], False))
        self.assertEqual((rc, asked), (1, [("gate", "rebooted")]), err)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestTheControlNode(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.names = [*config.Fleet.load(self.c.fleet_path).hosts, "quince"]
        self.ran = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ran")

    def test_the_page_and_api_keep_the_choice_of_one_machine(self):
        import urllib.request
        from kiwiserver import cli
        token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
        name = self.names[0]
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": name, "phase": "applied"}, {"name": "quince", "phase": "install"}]}
        self.c.controller = lambda tok: "phone" if tok == "good" else None
        jobs = {}
        self.c._run = lambda meta, argv, secret=None: jobs.update({meta["id"]: cli.build_parser().parse_args(argv[len(self.c.kiwi):])})
        for names in ([], [name]):
            code, where = self.ask("/run", [("csrf", token), ("action", "update")] + [("host", n) for n in names])
            self.assertEqual(code, 303)
            req = urllib.request.Request(self.url + "/api/jobs", json.dumps({"action": "update", "hosts": names}).encode(),
                                         {"Authorization": "Bearer good", "Content-Type": "application/json"})
            with urllib.request.urlopen(req) as reply:
                api = json.load(reply)["job"]
            for jid in (where.split("/")[-1], api):
                args = tk.eventually(lambda: jobs.get(jid))
                self.assertEqual((args.hosts, args.network_update), ([name], not names))
                self.assertEqual(json.loads(self.ask("/api/jobs/" + jid)[1])["network_update"], not names)
                self.assertIn("Updating " + (name if names else "the network"), self.ask("/jobs/" + jid)[1])

    def test_a_self_update_cannot_cancel_or_start_anothers_timer(self):
        from kiwiserver import selfupdate
        c = self.c
        for stopped in (False, True):
            with self.subTest(stopped=stopped):
                jid = c.job_id()
                selfupdate.hand_over(c.dir, "admin", "2.1.0", "2.2.0", time.time(), self_job="other")
                if stopped:
                    c._stopped[jid] = "admin"     # stopped before its turn came
                c.start("self-update", [self.names[0]], job=jid, wait=True)
                self.assertEqual(c.job(jid)["state"], "stopped" if stopped else "ok")
                got = selfupdate.read(c.dir)
                self.assertIsNotNone(got)
                self.assertEqual((got["self_job"], got["ended"]), ("other", None))

    def test_the_jobs_api_names_the_self_update(self):
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": self.names[0], "phase": "applied"}]}
        self.c._run = mock.Mock()
        jid = self.c.start("update", self_first=False, self_job="first", wait=True)
        jobs = json.loads(self.ask("/api/jobs")[1])["jobs"]
        self.assertEqual(next(j for j in jobs if j["id"] == jid)["self_job"], "first")
        self.assertEqual(json.loads(self.ask("/api/jobs/" + jid)[1])["self_job"], "first")

    def test_each_goes_down_at_its_turn(self):
        a, b = self.names
        self.c.kiwi = [sys.executable, "-c", "import sys; open(%r, 'a').write(' '.join(sys.argv[1:]) + chr(10)); "
                                             "print(':: %s: rebooting', flush=True)" % (self.ran, a)]
        seen = []
        with mock.patch.object(self.c, "TOLD_TICK", 0.2), mock.patch.object(self.c, "_goes_down", lambda *x, **kw: seen.append((x, kw))):
            jid = self.c.start("reboot", [a, b], user="pixel-10a", wait=True)
        self.assertEqual(seen, [((a, "reboot"), {"by": "pixel-10a", "several": jid})])       # not the one whose turn has not come
        self.assertIn(" %s %s restart --yes" % (a, b), util.read_text(self.ran))
        job = self.c.job(jid)
        self.assertEqual([s["name"] for s in job["summary"]["steps"]], [a, b])
        with self.assertRaisesRegex(KiwiError, "which machine"):
            self.c.start("poweroff", [a, b], user="x")

    def test_after_the_control_nodes_own_restart_only_those_not_back_are_down(self):
        """It restarts last, and what it kept of the job named every machine of it: each was down on purpose again for a minute."""
        lines = [":: gate: rebooting", ":: gate: back from its reboot, its services and containers well", ":: lychee: rebooting",
                 ":: lychee: not waited for: its disk opens only when someone unlocks it", ":: damson: rebooting"]
        self.c.kiwi = [sys.executable, "-c", "import time\nfor x in %r: print(x, flush=True); time.sleep(0.3)" % (lines,)]
        with mock.patch.object(self.c, "TOLD_TICK", 0.1), mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "damson"}):
            jid = self.c.start("reboot", ["gate", "lychee", "mango", "damson"], user="pixel-10a", wait=True)
            job = json.loads(util.read_text(os.path.join(self.c.dir, "jobs", jid + ".json")))
            self.assertEqual((sorted(job["went"]), sorted(job["came"])), (["damson", "gate", "lychee"], ["gate"]))
            self.c._down.clear()
            self.c._down_from_jobs()
            self.assertEqual([(d["name"], d["by"]) for d in self.c.down()], [("lychee", "pixel-10a")])

    def test_the_audit_log_says_how_each_went(self):
        lines = [":: one after the other, each asked before the next: gate, mango", ":: gate: rebooting",
                 ":: gate: back from its reboot, its services and containers well",
                 "warning: mango: not rebooted: the Tang servers that open its disk do not answer now", "error: not rebooted: mango"]
        self.c.kiwi = [sys.executable, "-c", "print(chr(10).join(%r)); raise SystemExit(1)" % (lines,)]
        jid = self.c.start("reboot", ["gate", "mango"], user="pixel-10a", wait=True)
        self.assertEqual({(e["result"], *e["hosts"]) for e in self.c.audit_tail(20) if e.get("job") == jid and e.get("result")},
                         {("ok", "gate"), ("failed", "mango")})

    def test_the_other_master_waits_for_one_among_several(self):
        """Its turn comes in the middle of the job: the other one's own restart, begun meanwhile, took both away at once."""
        info = {"masters": [{"name": "gate"}, {"name": "sorbet"}]}
        with mock.patch.object(self.c, "fleet_info", lambda *a, **kw: info):
            for action, hosts, mine in (("reboot", ["gate", "quince"], {"gate", "sorbet", "quince"}), ("reboot", ["gate"], {"gate"}),
                                        ("reboot", ["mango", "quince"], {"mango", "quince"}), ("status", ["gate", "quince"], {"gate", "quince"})):
                self.assertEqual(self.c._machines_of({"action": action, "hosts": hosts}), mine)

    def test_the_page_and_the_api_take_several(self):
        a, b = self.names
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts, **kw: started.append((action, list(hosts))) or "20261222-100000-abc"):
            token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
            code, where = self.ask("/run-many", [("csrf", token), ("action", "reboot"), ("host", a), ("host", b)])
            self.assertEqual((code, where), (303, "/jobs/20261222-100000-abc"))
            code, where = self.ask("/run", [("csrf", token), ("action", "poweroff"), ("host", a), ("host", b)])
            self.assertEqual((code, where.split("?answer=")[0]), (303, "/machines"))           # back, with why not
            self.assertIn("one machine at a time, not 2", self.ask(where)[1])
        self.assertEqual(started, [("reboot", [a, b])])

    def test_unlock_it_too_turned_off_goes_with_the_job(self):
        """The switch of Reboot's question, and of Power on's for one machine: no-unlock is what the form carries with it off."""
        (a, b), started = self.names, []

        def start(action, hosts, **kw):
            started.append((action, list(hosts), kw.get("at")))
            return "20261222-100000-abc"
        with mock.patch.object(self.c, "start", start):
            token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
            for where, hosts in (("/run", [a]), ("/run-many", [a, b])):
                for action in ("reboot", "wake"):
                    for off in ((), (("no-unlock", "1"),)):
                        self.assertEqual(self.ask(where, [("csrf", token), ("action", action), *(("host", h) for h in hosts), *off])[0], 303)
                        self.assertEqual(started.pop(), (action, hosts, "no-unlock" if off else ""))
            # (Reboot with Self-unlock keeps its own word, and no other job takes it)
            self.ask("/run", [("csrf", token), ("action", "reboot"), ("host", a), ("at", "self"), ("no-unlock", "1")])
            self.ask("/run", [("csrf", token), ("action", "status"), ("host", a), ("no-unlock", "1")])
        self.assertEqual(started, [("reboot", [a], "self"), ("status", [a], "")])


class TestThePage(unittest.TestCase):
    def net(self):
        def m(name, modules, opens, **more):
            return ui.machine(name, {"role": "node", "modules": modules, "phase": "applied", "applied": time.time(), "opens": opens, **more},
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
        # (Kiwi draws the bar from the model: its switch with the name of the rows' field it needs)
        self.assertEqual({b["do"]: b["switch"] for b in table["bar"]["machines"] if b.get("switch")},
                         dict.fromkeys(("ticked:wake", "ticked:reboot"), dict(ui.UNLOCK_SWITCH, when="too")))
        # (and the app's own question for several: no switch that would change nothing)
        self.assertEqual([ui.power_on_ask(["fig"], [], too)["switch"] for too in (True, False)], ["Unlock it too", ""])
        self.assertEqual((rows["papaya"]["too"], rows["lychee"]["too"]), (False, False))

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
        self.assertNotIn(" data-too", html)
        for m in table["groups"][0]["rows"]:
            m["too"] = m["name"] == "lychee"        # (cli._unlocks_too: the script puts Unlock it too into the question of Reboot)
        html = str(uihtml.table(table, Ctx()))
        self.assertRegex(html, r'value="lychee"[^>]* data-too>')
        self.assertNotRegex(html, r'value="papaya"[^>]* data-too')
        self.assertRegex(html, r'value="reboot"[^>]* data-several="[^"]*Unlock it too')

    def test_the_question_for_one_machine(self):
        self.assertIsNone(ui.power_on_one({"name": "papaya"}))
        asked = ui.power_on_one({"name": "papaya", "unlock_too": True})
        self.assertEqual((asked[0], asked[2], asked[3]), ("Power on papaya?", "Power on", ui.UNLOCK_SWITCH))
        said = json.loads(re.search(r'data-ask="([^"]*)"', uihtml.asks(None, " ".join(asked[:2]), asked[2], asked[3])).group(1).replace("&quot;", '"'))
        self.assertEqual(said, ["Power on papaya?", "Another machine of its LAN wakes it.", "Power on", False, ui.UNLOCK_SWITCH])
        # (a switch of a model's own question stays as it was: off until a person turns it on)
        said = uihtml.asks(["Reinstall?", "", "Reinstall", {"name": "restart", "label": "Restart now"}])
        self.assertNotIn("&quot;off&quot;", said)


if __name__ == "__main__":
    unittest.main()
