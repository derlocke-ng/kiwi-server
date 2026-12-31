"""Two masters in use, taken one after the other (backlog 211, docs/design/two-masters.md): an update's second master
has its turn only when the first is back (its VPN server, its Pi-hole, its peers, its report), and a master is left alone
while the other is away or not well. Never both away at once."""
import contextlib
import functools
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import careful, cli, connect as connectmod, control as controlmod, jobsummary, masters, remote, ui, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_careful import host  # noqa: E402
from test_orders import REPLY  # noqa: E402
from test_kiwiserver import Base, StoreBase, eventually, have  # noqa: E402

A, B = "k" * 43 + "=", "p" * 42 + "/="            # two peers' public keys
BOOT = "eb9b11cf-e322-4bbd-8171-d7f7391ff027"


def answers(*outs):
    """A stand-in for remote.run: what the master says, one look after the other (the last one from then on); a KiwiError
    is raised. The scripts it was sent are in `.sent`."""
    left, sent = list(outs), []

    def run(tgt, script):
        sent.append(script)
        out = left.pop(0) if len(left) > 1 else left[0]
        if isinstance(out, Exception):
            raise out
        return out.encode()
    run.sent = sent
    return run


class Clock:
    def __init__(self):
        self.now, self.slept, self.said = 0.0, [], []

    def kw(self):
        return {"sleep": lambda s: (self.slept.append(s), setattr(self, "now", self.now + s)), "clock": lambda: self.now,
                "say": self.said.append}


class TestAMasterIsBack(unittest.TestCase):
    m = host("gate", role="master")

    def test_who_shook_hands_before(self):
        run = answers("started 2026-12-22T17:00:01+0100CET\nheard %s %s \n" % (A, B))
        self.assertEqual(careful.heard(self.m, "core@gate", run=run), ("2026-12-22T17:00:01+0100CET", [A, B]))
        self.assertIn("wg show all latest-handshakes", run.sent[0])
        self.assertEqual(careful.heard(self.m, "t", run=answers("started -\nheard\n")), ("-", []))
        self.assertEqual(careful.heard(self.m, "t", run=answers("heard $(rm -rf /) %s\n" % A))[1], [A])        # keys only
        self.assertEqual(careful.heard(self.m, "t", run=answers(KiwiError("gate: no route to host"))), ("", None))

    def test_a_failed_first_look_waits_for_one_peer(self):
        m, node = host("gate", role="master"), host("lime")
        m.fleet = mock.Mock(hosts={m.name: m, node.name: node}, masters=lambda: [m])
        podman = 'case "$1" in ps) echo km-vpn-server ;; inspect) echo old ;; exec) exit 1 ;; esac\n'
        before = careful.heard(m, "t", run=answers("\n".join(self.run_script(podman, script=careful.HEARD_SCRIPT))))
        nobody = "bad\nstarted new\nshook 0\n"
        c = Clock()
        self.assertEqual(careful.master_back(m, "t", before, run=answers(nobody), **c.kw()), ["nobody shook hands with its VPN server again"])
        self.assertEqual(sum(c.slept), careful.GRACE)
        c = Clock()
        podman = ('case "$*" in ps*) echo km-vpn-server ;; inspect*) echo new ;; *interfaces) echo wg0 ;; '
                  '*latest-handshakes) echo "wg0 %s $(date +%%s)" ;; esac\n' % A)
        m.modules = ["vpn-server"]

        def run(tgt, script):
            return "\n".join(self.run_script(podman, script=script)).encode() if c.slept else nobody.encode()
        self.assertEqual(careful.master_back(m, "t", before, run=run, **c.kw()), [])
        self.assertEqual(c.slept, [5])
        podman = podman.replace('"wg0 ', '"wg1 ')       # (the link to the other master shook hands, and no machine did)
        self.assertEqual(careful.master_back(m, "t", before, run=run, **Clock().kw()), ["nobody shook hands with its VPN server again"])
        node.role_settings_raw["vpn"] = False
        self.assertEqual(careful.master_back(m, "t", before, run=answers(nobody), wait=0), [])

    def test_a_vpn_server_that_was_not_started_anew_keeps_its_peers(self):
        c, run = Clock(), answers("bad\nstarted one\nshook 0\n")
        self.assertEqual(careful.master_back(self.m, "t", ("one", [A, B]), run=run, **c.kw()), [])
        self.assertEqual(c.slept, [])                                            # asked once: nothing to wait for
        self.assertIn("DOMAIN=home\nHEARD='%s %s'\n" % (A, B), run.sent[0])
        self.assertIn('"_kiwi-leaving.$DOMAIN"', run.sent[0])

    def test_its_peers_get_their_grace_time(self):
        c = Clock()
        run = answers("bad vpn-server:down dns:down\nstarted\nshook 0\n", "bad dns:leaving\nstarted two\nshook 0\n",
                      "bad\nstarted two\nshook 1\n", "bad\nstarted two\nshook 2\n")
        self.assertEqual(careful.master_back(self.m, "t", ("one", [A, B]), run=run, **c.kw()), [])
        self.assertEqual(c.slept, [5, 5, 5])
        # one of two has left (a phone that sleeps): the grace time, then on, and said
        c, run = Clock(), answers("bad\nstarted two\nshook 1\n")
        self.assertEqual(careful.master_back(self.m, "t", ("one", [A, B]), run=run, **c.kw()), [])
        self.assertEqual(sum(c.slept), careful.HOLD)            # two minutes at most for the ones that do not move
        self.assertEqual(c.said, ["gate: waiting for its peers to shake hands with it again (1 of 2), 120 seconds at most",
                                  "gate: 1 of the 2 peers it had shook hands with it again; the others have left"])
        # nobody at all: its VPN server carries no one
        c = Clock()
        self.assertEqual(careful.master_back(self.m, "t", ("one", [A, B]), run=answers("bad\nstarted two\nshook 0\n"), **c.kw()),
                         ["nobody shook hands with its VPN server again"])
        self.assertEqual(sum(c.slept), careful.GRACE)
        # nobody was connected before: nothing to wait for
        c = Clock()
        self.assertEqual(careful.master_back(self.m, "t", ("one", []), run=answers("bad\nstarted two\nshook 0\n"), **c.kw()), [])
        self.assertEqual(c.slept, [])

    def test_what_is_not_back_is_said_in_words(self):
        c = Clock()
        bad = careful.master_back(self.m, "t", ("one", [A]), run=answers("bad vpn-server:down dns:silent\nstarted\nshook 0\n"), **c.kw())
        self.assertEqual(bad, ["its VPN server is not up", "its Pi-hole does not answer"])
        self.assertEqual(sum(c.slept), careful.WAIT)
        c = Clock()                                                              # it still says that it stops (ks_leave)
        bad = careful.master_back(self.m, "t", ("one", []), run=answers("bad dns:leaving\nstarted one\nshook 0\n"), **c.kw())
        self.assertEqual(bad, ["it still says that it stops"])
        c = Clock()                                                              # gone after its apply
        bad = careful.master_back(self.m, "t", ("one", [A]), run=answers(KiwiError("gate: ssh: connect to host gate.home port 22: timed out")), **c.kw())
        self.assertEqual(bad, ["gate does not answer (gate: ssh: connect to host gate.home port 22: timed out)"])
        self.assertEqual(sum(c.slept), careful.WAIT)
        c = Clock()                                                              # an answer that is none
        self.assertEqual(careful.master_back(self.m, "t", ("one", []), run=answers("bash: podman: command not found\n"), wait=0, **c.kw()), ["?"])

    def test_one_look_at_the_master_this_apply_does_not_take(self):
        c = Clock()
        self.assertEqual(careful.master_back(self.m, "t", ("one", [A]), run=answers("bad\nstarted one\nshook 1\n"), wait=0, **c.kw()), [])
        self.assertEqual(careful.master_back(self.m, "t", ("one", [A]), run=answers("bad dns:down\nstarted one\nshook 1\n"), wait=0, **c.kw()),
                         ["its Pi-hole does not run"])
        self.assertEqual(c.slept, [])

    def test_a_master_without_a_pihole_is_back_without_one(self):
        c, m = Clock(), host("gate", role="master")
        m.modules = ["vpn-server"]
        self.assertEqual(careful.master_back(m, "t", ("one", []), run=answers("bad dns:down\nstarted two\nshook 0\n"), **c.kw()), [])
        self.assertEqual(careful.master_back(m, "t", ("one", []), run=answers("bad vpn-server:down dns:down\nstarted\nshook 0\n"), wait=0, **c.kw()),
                         ["its VPN server is not up"])

    def test_its_report_at_the_control_node(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        path = os.path.join(d, "gate.txt")
        c = Clock()
        kw = {"sleep": c.kw()["sleep"], "clock": c.kw()["clock"]}
        self.assertTrue(careful.reported_since("", "gate", 100, **kw))           # no control node runs this
        self.assertTrue(careful.reported_since(d, "gate", 100, **kw))            # it never reported: nothing to wait for
        open(path, "w").close()
        os.utime(path, (90, 90))
        self.assertFalse(careful.reported_since(d, "gate", 100, **kw))           # its last one is from before its apply
        self.assertEqual(sum(c.slept), careful.WAIT)
        os.utime(path, (101, 101))
        self.assertTrue(careful.reported_since(d, "gate", 100, **kw))

    def test_the_other_master_away_or_not_well(self):
        gate, gateb, node = host("gate", role="master"), host("gate-b", role="master"), host("sh3")
        looked = []

        def look(m):
            looked.append(m.name)
            return "is unreachable"
        both = [gate, gateb]
        self.assertEqual(careful.other_masters_gone(gateb, both, {"gate": "is not back"}, look), {"gate": "is not back"})
        self.assertEqual(careful.other_masters_gone(gateb, both, {"gate": ""}, look), {"gate": "is unreachable"})
        self.assertEqual(looked, ["gate"])     # it was well when its turn ended, and went away since
        self.assertEqual(careful.other_masters_gone(gate, both, {}, look), {"gate-b": "is unreachable"})     # not taken yet: asked
        self.assertEqual(careful.other_masters_gone(node, both, {"gate": "is unreachable"}, look), {})       # any other machine goes on
        self.assertEqual(careful.other_masters_gone(gate, [], {}, look), {})                                 # one master

    def run_script(self, podman, runtime="podman", script=None):
        """What a script says on a master whose stack runs under `runtime`; the other program is there too (uCore)."""
        d = self.enterContext(tempfile.TemporaryDirectory())
        util.write_text(os.path.join(d, "stack.env"), "STACK_RUNTIME=%s\n" % runtime)
        for name in ("podman", "docker"):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n" + (podman if name == runtime else "exit 0\n"))
            os.chmod(os.path.join(d, name), 0o755)
        r = subprocess.run(["sh", "-c", script or "DOMAIN=home\nHEARD='%s %s'\n%s" % (A, B, careful.BACK_SCRIPT)], capture_output=True, text=True,
                           env=dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], KIWI_STACK_ENV=os.path.join(d, "stack.env")))
        return r.stdout.splitlines()

    def test_only_the_turn_address_counts_as_a_turn(self):
        for reply, wanted in ((";; connection timed out", []), ("192.0.2.11", []), ("192.0.2.1", ["turn"])):
            podman = 'case $1 in ps) echo km-pihole ;; exec) echo "%s" ;; esac' % reply
            self.assertEqual(self.run_script(podman, script=careful.TURN_SCRIPT), wanted)

    def test_the_script_asks_the_vpn_server_and_the_pihole(self):
        def podman(ago, leaving):
            return ('case "$*" in\n'
                    '  "ps --format {{.Names}}") echo km-vpn-server; echo km-pihole; echo km-nginx ;;\n'
                    '  "exec km-vpn-server wg show interfaces") echo wg0 ;;\n'
                    '  "exec km-vpn-server wg show all latest-handshakes") now=$(date +%s)\n'
                    '     printf "wg0\\tA\\t%s\\nwg0\\tB\\t%s\\nwg0\\tother\\t0\\n" "$((now - 20))" "$((now - AGO))" ;;\n'
                    '  "inspect -f {{.State.StartedAt}} km-vpn-server") echo "2026-12-22 17:00:01 +0100 CET" ;;\n'
                    '  *"dig +short +norecurse +time=2 +tries=1 pi.hole @127.0.0.1") echo 10.8.0.1 ;;\n'
                    '  *"_kiwi-leaving.home @127.0.0.1") LEAVING ;;\nesac\n'
                    ).replace("\\tA\\t", "\\t%s\\t" % A).replace("\\tB\\t", "\\t%s\\t" % B).replace("AGO", str(ago)).replace("LEAVING", leaving)
        self.assertEqual(self.run_script(podman(30, ":")), ["bad", "started 2026-12-2217:00:01+0100CET", "shook 2"])
        # a master whose stack runs under docker (its role's `runtime`), with podman installed as well (uCore)
        self.assertEqual(self.run_script(podman(30, ":"), "docker"), ["bad", "started 2026-12-2217:00:01+0100CET", "shook 2"])
        self.assertEqual(self.run_script(podman(30, "echo 192.0.2.1"), "docker")[0], "bad dns:leaving")
        self.assertEqual(self.run_script(podman(400, ":"))[2], "shook 1")                    # more than three minutes ago
        self.assertEqual(self.run_script(podman(30, "echo 192.0.2.1"))[0], "bad dns:leaving")
        gone = 'case "$*" in "ps --format {{.Names}}") echo km-nginx ;; esac\n'
        self.assertEqual(self.run_script(gone), ["bad vpn-server:down dns:down", "started ", "shook 0"])
        self.assertEqual(self.run_script(gone, script=careful.HEARD_SCRIPT), ["started -", "heard"])     # no VPN server here: said so
        self.assertEqual(self.run_script(podman(30, ":"), "docker", careful.HEARD_SCRIPT),               # ...and one under docker
                         ["started 2026-12-2217:00:01+0100CET", "heard %s %s " % (A, B)])


class TestNobodyIsCutOff(Base):
    """A master that started anew does not hear every machine at once: WireGuard keeps a session for 180 s whatever became of the
    other end (lab, 30 Dec 2026: 57 to 171 s, and the second master went after 120)."""

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master()},
            "gate-b": {"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16")}, "pear": {}, "quince": {}}})
        self.gate, self.b = self.f.hosts["gate"], self.f.hosts["gate-b"]
        self.up, self.back, self.there, self.start = 0, {A: 170, B: 20}, {A, B}, "two"
        self.slept = 0
        both = [{"name": self.f.hosts["pear"].hostname, "publicKey": A}, {"name": self.f.hosts["quince"].hostname, "publicKey": B}]
        patch = mock.patch.object(masters, "_peers", lambda fleet, name: both)
        patch.start()
        self.addCleanup(patch.stop)

    def sleep(self, s):
        self.slept, self.up = self.slept + s, self.up + s

    def ask(self, h, script):
        """gate hears a peer from `back` seconds after its start on; gate-b hears the ones in `there`."""
        if h.name == "gate-b":
            return ("up 90000\n" + "".join("peer %s %s\n" % (k, 30 if k in self.there else 4000) for k in (A, B))).encode()
        if script == careful.HEARD_SCRIPT:
            return ("started %s\nheard %s\n" % (self.start, " ".join(k for k in (A, B) if self.up >= self.back[k]))).encode()
        if script == careful.SHOOK_SCRIPT:
            return ("up %d\n" % self.up + "".join("peer %s %s\n" % (k, 5 if self.up >= self.back[k] else "-") for k in (A, B))).encode()
        return b"bad\nstarted two\nshook 1\n" if "BACK" not in script and "_kiwi-turn" not in script else b""

    def again(self, *keys):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            names = careful.heard_again(self.gate, ("one", list(keys)), run=self.ask, reach=lambda h: h, sleep=self.sleep)
        return names, self.slept, out.getvalue()

    def test_it_waits_for_who_only_the_other_one_hears(self):
        names, slept, said = self.again(A, B)
        self.assertEqual((names, slept), ([], 170))
        self.assertEqual(said, ":: gate: waiting for pear, quince: only gate-b hears them now. 240 seconds at most\n")

    def test_the_limit_names_who_is_missing(self):
        self.back[A] = 9999
        names, slept, _said = self.again(A, B)
        self.assertEqual((names, slept), (["pear"], careful.LATE))

    def test_a_vpn_server_that_starts_over_and_over_ends_the_wait(self):
        """Its age never reaches the limit then: the job counts for itself."""
        self.back[A] = 9999
        real, self.sleep = self.sleep, lambda s: (real(s), setattr(self, "up", self.up % 60))[0]
        for before in ((A, B), None):
            self.slept = self.up = 0
            with contextlib.redirect_stdout(io.StringIO()):
                names = careful.heard_again(self.gate, ("one", before and list(before)), run=self.ask, reach=lambda h: h, sleep=self.sleep)
            self.assertIn("pear", names)
            self.assertEqual(self.slept, careful.LATE + 60)

    def test_who_was_not_on_it_before_or_is_on_neither_holds_nothing(self):
        self.up, self.back[A] = 30, 9999
        self.assertEqual(self.again(B)[:2], ([], 0))        # (pear never reached gate: its port is closed there)
        self.there = {B}
        self.assertEqual(self.again(A, B)[:2], ([], 0))     # (a phone that sleeps)
        self.start = "one"
        self.there = {A, B}
        self.assertEqual(self.again(A, B)[:2], ([], 0))     # (its VPN server ran on)
        with mock.patch.object(careful.turns, "other", lambda h: None):
            self.start = "two"
            self.assertEqual(self.again(A, B)[:2], ([], 0))

    def test_asked_again_before_the_second_ones_turn(self):
        self.up = 300
        self.back[A] = 9999
        ask = lambda reach: careful.still_unheard(self.gate, ["pear", "plum"], self.ask, reach)      # noqa: E731
        self.assertEqual(ask(lambda h: h), ["pear"])
        self.assertEqual(ask(mock.Mock(side_effect=KiwiError("no route"))), [])
        self.back[A] = 299
        self.assertEqual(ask(lambda h: h), [])

    def test_the_next_job_sees_it_too(self):
        """Another job, a moment after the first master's: it does not know who was connected before."""
        look = lambda **k: careful.look(self.gate, run=self.ask, reach=lambda h: h, **k)      # noqa: E731
        self.up = 30
        self.assertEqual(look(), "started 30 seconds ago and does not hear pear yet")
        self.assertEqual(look(keys=[B]), "")
        self.up = careful.LATE
        self.back[A] = 9999
        self.assertEqual(look(), "")

    def test_a_masters_own_window_counts_as_long(self):
        self.assertEqual(careful.turns.LOOKS * 2, careful.LATE)


class TestUpdateTakesThemInTurn(Base):
    """`apply --careful` (Update network) over two masters in use, through stand-ins for SSH."""

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master()},
            "gate-b": {"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16")}}})
        self.away, self.events, self.back, self.agent, self.refuses = set(), [], {}, None, set()
        self.images = 0         # what the update of the container images returns
        self.answer = ""
        self.role_answer = ""
        self.checking = ""
        self.asked, self.said, self.prints = ([], False), (lambda *a, **k: []), b""

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()

        def run(tgt, text, data=None, runner=None, **kw):
            name = tgt.split("@")[-1].split(".")[0]
            if name in self.refuses:
                remote._fail(tgt, subprocess.CompletedProcess([], 255, b"", ("%s: Permission denied (publickey)." % tgt).encode()))
            if name in self.away:
                remote._fail(tgt, subprocess.CompletedProcess([], 255, b"", ("ssh: connect to host %s port 22: Connection timed out" % name).encode()))
            if self.checking == "lost" and 'rm -f "$mark"' in text and "checking-images" in text:
                raise KiwiError("lost connection")
            if self.checking and "/var/lib/kiwi-server/checking-images" in text:
                cmd = text.replace("/var/lib/kiwi-server", self.tmp).replace("/run/kiwi-apply.lock", self.tmp + "/apply.lock")
                return subprocess.check_output(["sh", "-c", cmd])
            return self.prints

        def role(tgt, script, prefix="", **k):
            name = tgt.split("@")[-1].split(".")[0]
            self.events.append(("update " if script == cli.UPDATE_IMAGES else "role ") + name)
            if self.role_answer and script != cli.UPDATE_IMAGES:
                k["images"].append(self.role_answer)
            if k.get("unit"):
                self.unit = k["unit"], script
            if script == cli.UPDATE_IMAGES or k.get("unit"):
                if self.answer:
                    k["images"].append(self.answer)
                if self.images:
                    return self.images, tgt
            if self.agent:
                self.agent(name)
            return 0, tgt

        def back(h, tgt, before, wait=careful.WAIT, **k):
            self.events.append("%s %s" % ("back" if wait else "look", h.name))
            return list(self.back.get(h.name) or [])
        with contextlib.ExitStack() as st:
            for p in (mock.patch.object(remote, "run", run), mock.patch.object(remote, "run_apart", role),
                      mock.patch.object(remote, "answering", lambda h: remote.target(h)),
                      mock.patch.object(connectmod, "resolves", lambda n, s: True),
                      mock.patch.object(careful, "to_ask", lambda r, roles, h: self.asked),
                      mock.patch.object(careful, "answers", lambda *a, **k: self.said(*a, **k)),
                      mock.patch.object(careful, "heard", lambda h, tgt, *a, **k: ("one", [A])),
                      mock.patch.object(careful, "master_back", back),
                      contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
                st.enter_context(p)
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def test_a_turn_refused_before_work_or_at_renewal(self):
        for refusal in (1, 2):
            self.events.clear()
            calls = []

            def take(h, *args):
                calls.append(args[-1])
                if len(calls) == refusal:
                    raise KiwiError("gate could not claim its turn because the timer failed")

            with mock.patch.object(careful, "claim", take), mock.patch.object(careful, "unclaim") as release:
                rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
            self.assertEqual(rc, 1, out + err)
            self.assertIn("gate failed: gate could not claim its turn because the timer failed. Stopped here.", err)
            self.assertNotIn("role gate", self.events)
            self.assertIn("gate-b", jobsummary.summarize(["gate", "gate-b"], err.splitlines(), "failed")["left"])
            release.assert_called_once()
            self.assertEqual(set(calls), {release.call_args.args[-1]})

    def test_a_named_master_is_applied_even_if_the_timer_fails(self):
        with mock.patch.object(careful, "claim", side_effect=KiwiError("gate could not claim its turn")):
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("asked for by itself", err)
        self.assertIn("role gate", self.events)

    def test_unfinished_role_keeps_its_turn(self):
        for flags in ([], ["--careful"]):
            for error in (KeyboardInterrupt, KiwiError("role failed")):
                with self.subTest(flags=flags, error=error), mock.patch.object(careful, "unclaim") as release:
                    self.agent = mock.Mock(side_effect=error)
                    rc, out, err = self.run_cli("apply", self.f.path, *flags, "gate", "gate-b")
                    self.assertNotEqual(rc, 0, out + err)
                    self.agent.assert_called_once()
                    release.assert_not_called()

    def test_power_leaves_its_turn_until_boot_unless_held(self):
        from kiwiserver import power
        refused = KiwiError("systemctl refused the restart")
        refused.status = 1
        for error in (None, KeyboardInterrupt, refused, remote.Unreachable("no address answers"), careful.RestartHeld("a firmware update runs")):
            with self.subTest(error=error), mock.patch.object(careful, "unclaim") as release, \
                    mock.patch.object(power, "run", side_effect=error) as go, mock.patch.object(cli, "forward_to_control", return_value=False):
                self.run_cli("power", self.f.path, "gate", "restart", "--yes", "--no-unlock")
                go.assert_called_once()
                self.assertEqual(release.call_count, int(isinstance(error, KiwiError)))

    def test_control_master_releases_only_after_a_finished_and_verified_apply(self):
        for flags, follows in (([], False), (["--careful", "--update"], True)):
            with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="gate", KIWI_JOB_ID=""), \
                    mock.patch.object(careful, "unclaim") as release:
                rc, out, err = self.run_cli("apply", self.f.path, *flags, "gate")
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(release.called, follows)
            self.assertEqual("back gate" in self.events, follows)

    def test_the_second_one_after_the_first_is_back(self):
        rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 0, err)
        # the first one is asked again before the second's turn: well when its turn ended is not well now (a review, 27 Dec 2026)
        self.assertEqual(self.events, ["look gate-b", "look gate-b", "role gate", "back gate", "look gate", "look gate", "role gate-b", "back gate-b"])
        self.assertIn("gate: its VPN server and its Pi-hole are back, 1 peer shook hands with it", out)

    def test_the_second_one_is_left_alone_for_who_is_not_back_on_the_first(self):
        needs = mock.patch.object(careful, "still_unheard", lambda h, names, *a: [n for n in names if h.name == "gate" and n == "pear"])
        for flags in (["--careful"], []):
            with self.subTest(flags=flags), needs, mock.patch.object(careful, "heard_again", return_value=["pear"]):
                self.events.clear()
                rc, _out, err = self.run_cli("apply", self.f.path, *flags, "gate", "gate-b")
                self.assertEqual(rc, 75, err)
                self.assertNotIn("role gate-b", self.events)
                line = "gate-b is needed by pear: skipped, nothing changed there (gate does not hear it since its restart. Try again when it does)"
                self.assertIn("warning: " + line, err)
                self.assertNotIn("error:", err)
                steps = jobsummary.summarize(["gate", "gate-b"], err.splitlines(), "stopped", update=True)["steps"]
                self.assertEqual((steps[1]["state"], steps[1]["error"][:17]), ("skipped", "needed by pear: g"))
            with needs, mock.patch.object(careful, "heard_again", return_value=["quince"]):      # back meanwhile
                self.assertEqual(self.run_cli("apply", self.f.path, *flags, "gate", "gate-b")[0], 0)

    def test_a_failure_after_an_earlier_master_finishes_that_masters_work(self):
        def fail_second(name):
            if name == "gate-b":
                self.images = 1
        self.agent = fail_second
        with mock.patch.object(cli, "own_keys_heard") as heard, mock.patch.object(cli, "accounts_again") as again, \
                mock.patch.object(careful, "unclaim", lambda h, *a: self.events.append("released " + h.name)):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(self.events[-3:], ["update gate-b", "back gate-b", "released gate-b"])
        self.assertEqual(heard.call_args.args[-1], ["gate"])
        self.assertEqual(again.call_args.args[-1], {"gate"})

    def test_a_role_or_a_check_that_fails_leaves_the_earlier_master_done(self):
        def fail_role(name):
            if name == "gate-b":
                raise KiwiError("its role stopped")

        def full_disk(name):
            if name == "gate-b":
                raise OSError(28, "No space left on device")
        for agent, back, why in ((fail_role, [], "its role stopped"), (full_disk, [], "gate-b failed: No space left on device. Stopped here."),
                                 (None, ["its VPN server does not run"], "its VPN server does not run")):
            self.agent, self.back, self.events = agent, {"gate-b": back}, []
            with self.subTest(back=back), mock.patch.object(cli, "own_keys_heard") as heard, mock.patch.object(cli, "accounts_again") as again, \
                    mock.patch.object(careful, "look", lambda *a, **k: ""):
                rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
                self.assertEqual(rc, 1, out + err)
                self.assertIn(why, err)
                self.assertIn("role gate-b", self.events)
                heard.assert_called_once()
                self.assertEqual((heard.call_args.args[-1], again.call_args.args[-1]), (["gate"], {"gate"}))

    def test_a_machine_whose_window_is_skipped_is_not_done(self):
        from kiwiserver import updateskip
        with mock.patch.object(cli, "own_keys_heard") as heard, mock.patch.object(updateskip, "held", lambda f, name, now: name == "gate-b"), \
                mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1", KIWI_KEEP_SKIPS="1"):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate", "gate-b")
        self.assertIn("gate-b skips this maintenance window.", out, err)
        self.assertNotIn("role gate-b", self.events)
        self.assertEqual(heard.call_args.args[-1], ["gate"])

    def test_the_control_masters_failed_update_is_checked_before_release(self):
        def fail_second(name):
            if name == "gate" and self.events[-1] == "update gate":
                self.images = 1
        self.agent = fail_second
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="gate-b", KIWI_CONTROL_JOB="1"), \
                mock.patch.object(cli, "own_keys_heard") as heard, \
                mock.patch.object(careful, "unclaim", lambda h, *a: self.events.append("released " + h.name)):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(self.events[-2:], ["back gate-b", "released gate-b"], out + err)
        self.assertEqual(heard.call_args.args[-1], ["gate"])

    def test_only_a_single_restart_overrides_a_refused_turn(self):
        from kiwiserver import power
        for names in (["gate"], ["gate", "gate-b"]):
            with self.subTest(names=names), mock.patch.object(careful, "claim", side_effect=KiwiError("gate could not claim its turn")), \
                    mock.patch.object(careful, "unclaim") as release, mock.patch.object(power, "run") as go, \
                    mock.patch.object(careful, "restart_and_wait") as restart, mock.patch.object(cli, "forward_to_control", return_value=False):
                rc, out, err = self.run_cli("power", self.f.path, *names, "restart", "--yes", "--no-unlock")
                self.assertIn("gate could not claim its turn", err)
                restart.assert_not_called()
                if len(names) == 1:
                    self.assertEqual(rc, 0, out + err)
                    self.assertIn("asked for by itself", err)
                    go.assert_called_once()
                    release.assert_not_called()
                else:
                    self.assertEqual(rc, 1, out + err)
                    go.assert_not_called()
                    release.assert_called_once()

    def test_the_other_master_leaves_before_the_role(self):
        with mock.patch.object(careful, "look", side_effect=["", "is unreachable"]), mock.patch.object(careful, "unclaim") as release:
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("gate-b is unreachable", err)
        self.assertNotIn("role gate", self.events)
        release.assert_called_once()

    def test_a_missing_role_is_not_a_request_for_one_master(self):
        script = cli.Renderer.script

        def render(renderer, h):
            if h.name == "gate":
                raise KiwiError("cannot make its role")
            return script(renderer, h)
        self.back["gate"] = ["its VPN server is not up"]
        with mock.patch.object(cli.Renderer, "script", render):
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertIn("cannot make its role", err)
        self.assertEqual((rc, self.events), (1, ["look gate"]), out + err)

    def test_a_named_master_and_a_changed_one_whose_role_cannot_be_made(self):
        script = cli.Renderer.script

        def render(renderer, h):
            if h.name == "gate":
                raise KiwiError("cannot make its role")
            return script(renderer, h)
        self.back["gate"] = ["its VPN server is not up"]
        with mock.patch.object(cli.Renderer, "script", render), mock.patch.object(cli, "changed_since_apply", side_effect=[["gate"], []]):
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "--changed", "gate-b")
        self.assertIn("cannot make its role", err)
        self.assertEqual((rc, self.events), (1, ["look gate"]), out + err)

    def test_update_network_did_not_ask_for_the_only_master_set_up(self):
        listed = {"hosts": [{"name": "gate", "phase": "applied"}, {"name": "gate-b", "phase": "install"}]}
        c = controlmod.Control(self.f.path, run_dir=os.path.join(self.tmp, "ram"))
        c.fleet_info = lambda: listed
        self.back["gate-b"] = ["its VPN server is not up"]
        with mock.patch.object(cli, "cmd_list", lambda args: print(json.dumps(listed))), \
                mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            for names in ([], ["gate"]):
                for args in (["update", self.f.path] + names, c.argv("update", names)[len(c.kiwi):]):
                    with self.subTest(args=args):
                        self.events = []
                        rc, out, err = self.run_cli(*args)
                        self.assertEqual((rc, self.events), (0, ["role gate", "update gate", "back gate"]) if names else (1, ["look gate-b"]), out + err)
                        self.assertIn("Updating gate" if names else "Updating the network", out)

    def test_skip_and_retry_keep_the_first_updates_choice_of_machines(self):
        c = controlmod.Control(self.f.path, run_dir=os.path.join(self.tmp, "ram"))
        c.locked, c.controllers, c.audit = lambda: False, lambda: [], mock.Mock()
        c.fleet_info = lambda: {"hosts": [{"name": h, "phase": "applied"} for h in ("gate", "gate-b")]}
        commands = {}
        c._run = lambda meta, argv, secret: commands.update({meta["id"]: argv[len(c.kiwi):]})
        c.start = functools.partial(c.start, wait=True)
        self.back["gate"] = ["its VPN server is not up"]
        with mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            first = c.start("update", ["gate", "gate-b"])
            rc, out, err = self.run_cli(*commands[first])
        steps = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")
        self.assertEqual((rc, steps["left"]), (1, ["gate-b"]), out + err)
        c._write(dict(c.job(first), state="failed", ended=1, summary=steps))
        skipped = c.again(first, skip=True)
        for how in ("skip", "retry", "automatic", "missing", "named"):
            with self.subTest(how=how):
                job = skipped
                if how in ("automatic", "missing", "named"):
                    job = c.start("update", ["gate-b"], user="control" if how == "automatic" else "admin")
                if how != "skip":
                    meta = c.job(job)
                    if how == "missing":
                        meta = {k: meta[k] for k in ("id", "hosts", "action", "ask", "user")}
                    c._write(dict(meta, state="failed", ended=1, summary={"steps": [{"name": "gate-b", "state": "failed"}]}))
                    job = c.again(job)
                self.events = []
                with mock.patch.object(careful, "needs_restart", return_value=(True, BOOT)), \
                        mock.patch.object(careful, "kept_from_restart", return_value=""), mock.patch.object(careful, "restart_and_wait") as restart, \
                        mock.patch.object(careful, "unwell", return_value=[]):
                    rc, out, err = self.run_cli(*commands[job])
                self.assertEqual((rc, restart.call_count), (0, 1) if how == "named" else (1, 0), out + err)
                if how != "named":
                    self.assertEqual(self.events, ["look gate"])

    def test_the_other_master_goes_away_during_the_role(self):
        self.agent = lambda name: self.back.update({"gate-b": ["its VPN server is not up"]})
        with mock.patch.object(careful, "needs_restart", return_value=(True, BOOT)), \
                mock.patch.object(careful, "kept_from_restart", return_value=""), mock.patch.object(careful, "restart_and_wait") as restart, \
                mock.patch.object(cli, "self_unlock_for_update", return_value=True), mock.patch.object(cli, "self_unlock_over") as over, \
                mock.patch.object(cli, "planned_open", return_value=True), mock.patch.object(cli, "planned_over") as closed:
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "--reboot", "gate", "gate-b")
        restart.assert_not_called()
        over.assert_called_once()
        closed.assert_called_once()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("gate-b is not well", out + err)

    def test_the_last_look_can_call_off_the_reboot(self):
        second = "721b3293-7abf-4dc7-b836-133ad2ac431d"
        for boot in (BOOT, second):
            with self.subTest(boot=boot), mock.patch.object(careful, "needs_restart", side_effect=[(True, BOOT), (False, boot)]), \
                    mock.patch.object(careful, "kept_from_restart", return_value=""), mock.patch.object(careful, "restart_and_wait") as restart, \
                    mock.patch.object(cli, "self_unlock_for_update", return_value=True), mock.patch.object(cli, "self_unlock_over") as over, \
                    mock.patch.object(cli, "planned_open", return_value=True), mock.patch.object(cli, "planned_over") as closed, \
                    mock.patch.object(careful, "unwell", return_value=[]):
                rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate")
                self.assertEqual(rc, 0, out + err)
                restart.assert_not_called()
                over.assert_called_once()
                closed.assert_called_once()

    def stopped_update(self, needs):
        """An update of gate that stops at its last look, with `needs` as careful.needs_restart: the calls that end its minutes."""
        from kiwiserver import tangkeys
        with mock.patch.object(careful, "needs_restart", needs), mock.patch.object(careful, "kept_from_restart", return_value=""), \
                mock.patch.object(unlock, "_initramfs_ssh", lambda h, *a, **k: unlock._boot_ssh_is(h, "there") or []), \
                mock.patch.object(tangkeys, "acts", return_value="planned"), mock.patch.object(unlock, "wanted", return_value=True), \
                mock.patch.object(unlock, "waiting_place", return_value=None), mock.patch.object(unlock, "ring_servers", return_value={}), \
                mock.patch.object(tangkeys, "let", return_value={"gate": ["lime"]}), mock.patch.object(tangkeys, "shut", return_value={}) as close:
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate")
        self.assertEqual(rc, 1, out + err)
        return [c.kwargs["until"] for c in close.call_args_list]

    def test_a_stopped_update_leaves_a_persons_unlock_window(self):
        """Unlock disk pressed while the update still checks the machine."""
        windows = []

        def needs(h, tgt):
            if not windows:
                windows.append(None)
                return True, BOOT
            windows[0] = cli.fleet_state(self.f)["unlock_planned"][h.name]
            cli.unlock_disks(self.f, {}, [h.name], minutes=60)
            windows.append(cli.fleet_state(self.f)["unlock_windows"][h.name])
            raise KiwiError("no boot ID")
        self.assertEqual(self.stopped_update(needs), [windows[0]])      # (the update's own minutes at its Tang servers, by their name)
        self.assertGreater(windows[1], windows[0])
        self.assertEqual(unlock.minutes_until(cli.fleet_state(self.f), "gate"), windows[1])

    def test_a_window_from_before_the_update_stays(self):
        """An hour of Unlock disk, or its last five minutes, and then the update's minutes: only those end with it."""
        for left in (3600, 300, -5):
            with self.subTest(left=left):
                had, looked = time.time() + left, []
                cli.change_state(self.f, lambda st: st.setdefault("unlock_windows", {}).__setitem__("gate", had))

                def needs(h, tgt):
                    looked.append(unlock.minutes_until(cli.fleet_state(self.f), h.name))
                    if len(looked) > 1:
                        raise KiwiError("no boot ID")
                    return True, BOOT
                ended = self.stopped_update(needs)
                self.assertEqual(len(ended), 1)
                self.assertNotEqual(ended, [had])
                self.assertEqual(looked[1], max(had, ended[0]))
                self.assertEqual(unlock.minutes_until(cli.fleet_state(self.f), "gate"), had)
                self.assertFalse(cli.fleet_state(self.f).get("unlock_planned"))

    def test_no_restart_while_its_boot_ssh_could_not_be_installed(self):
        """The update went on and rebooted a machine whose Boot SSH had just failed: it waited at boot, and Unlock disk did not reach it
        (Codex, 30 Dec 2026). One that has Boot SSH switched off never needed it there."""
        from kiwiserver import luks
        gate = self.f.hosts["gate"]
        util.make_folder(os.path.dirname(luks.key_file(gate)))
        util.write_text(luks.key_file(gate), "password", 0o600)
        for bad, ssh, restarts in ((True, True, 0), (False, True, 1), (True, False, 1)):
            def install(h, *_a, bad=bad, **_k):
                if bad:
                    raise KiwiError("no room")
                unlock._boot_ssh_is(h, "there")
                return []
            f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": dict(gate.overrides, unlock={"ssh": ssh})}})
            with self.subTest(bad=bad, ssh=ssh), mock.patch.object(careful, "needs_restart", side_effect=[(True, BOOT), (True, BOOT)]), \
                    mock.patch.object(careful, "kept_from_restart", return_value=""), mock.patch.object(unlock, "_initramfs_ssh", install), \
                    mock.patch.object(careful, "restart_and_wait") as restart, mock.patch.object(careful, "unwell", return_value=[]):
                _rc, out, err = self.run_cli("apply", f.path, "--update", "--careful", "--reboot", "gate")
            self.assertEqual(restart.call_count, restarts, out + err)
            self.assertEqual("its Boot SSH could not be installed: not rebooted" in out + err, not restarts, out + err)

    def test_a_new_boot_needs_its_own_unlock_checks(self):
        second = "721b3293-7abf-4dc7-b836-133ad2ac431d"
        with mock.patch.object(careful, "needs_restart", side_effect=[(True, BOOT), (True, second)]), \
                mock.patch.object(careful, "kept_from_restart", side_effect=["", careful.PERSON]), \
                mock.patch.object(cli, "self_unlock_for_update", side_effect=[True, False]) as arm, \
                mock.patch.object(cli, "self_unlock_over") as over, mock.patch.object(careful, "restart_and_wait") as restart, \
                mock.patch.object(careful, "unwell", return_value=[]):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate")
        restart.assert_not_called()
        self.assertEqual((rc, arm.call_count), (0, 2), out + err)
        self.assertIn(":: Updated. Reboot gate when somebody can unlock its disk.", out)
        over.assert_called_once()

    def test_the_update_measures_its_reboot_after_the_last_master_check(self):
        second = "721b3293-7abf-4dc7-b836-133ad2ac431d"

        def needs(h, tgt):
            return h.name == "gate", second if self.events.count("look gate-b") >= 2 else BOOT
        with mock.patch.object(careful, "needs_restart", needs), mock.patch.object(careful, "kept_from_restart", return_value=""), \
                mock.patch.object(careful, "restart_and_wait") as restart, mock.patch.object(careful, "unwell", return_value=[]):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate", "gate-b")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(restart.call_args.args[2], second)

    def test_one_changed_master_was_not_asked_for_by_name(self):
        self.back["gate"] = ["its VPN server is not up"]
        with mock.patch.object(cli, "changed_since_apply", side_effect=[["gate-b"], []]):
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "--changed")
        self.assertEqual((rc, self.events), (1, ["look gate"]), out + err)

    def test_a_failed_image_update_stops_before_the_second_master(self):
        self.images = 1
        with mock.patch.object(cli, "record_backup_clients", wraps=cli.record_backup_clients) as kept:
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "--update", "gate", "gate-b")
        self.assertEqual((rc, self.events), (1, ["look gate-b", "look gate-b", "role gate", "update gate", "back gate"]), out + err)
        self.assertIn("the container images were not updated", err)
        self.assertEqual(kept.call_args.args[1].name, "gate")
        steps = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")["steps"]
        self.assertEqual([s["state"] for s in steps], ["failed", "left"])

    def test_a_missing_disk_check_holds_the_reboot_and_fails_the_job(self):
        guard = careful.kept_from_restart
        with mock.patch.object(careful, "needs_restart", return_value=(True, BOOT)), \
                mock.patch.object(careful, "kept_from_restart", lambda h, tgt, **kw: guard(h, tgt, run=answers(""), **kw)), \
                mock.patch.object(careful, "restart_and_wait") as restart:
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "--reboot", "gate")
        restart.assert_not_called()
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(jobsummary.summarize(["gate"], (out + err).splitlines(), "failed")["steps"][0]["state"], "failed")

    def test_a_missing_boot_id_stops_the_update_at_that_master(self):
        needs = careful.needs_restart
        with mock.patch.object(careful, "needs_restart", lambda h, tgt: needs(h, tgt, run=answers("fine"))):
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "--reboot", "gate", "gate-b")
        self.assertEqual((rc, self.events), (1, ["look gate-b", "look gate-b", "role gate"]), out + err)
        steps = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")["steps"]
        self.assertEqual([s["state"] for s in steps], ["failed", "left"])

    def test_a_first_one_that_is_not_back_stops_it_before_the_second(self):
        self.back["gate"] = ["its VPN server is not up", "its Pi-hole does not answer"]
        rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1)
        self.assertIn("gate is applied, and its VPN server is not up; its Pi-hole does not answer. Stopped here. Not touched: gate-b", err)
        self.assertNotIn("role gate-b", self.events)
        steps = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")
        self.assertEqual([(s["name"], s["state"]) for s in steps["steps"]], [("gate", "failed"), ("gate-b", "left")])
        self.assertEqual(steps["steps"][0]["error"], "its VPN server is not up; its Pi-hole does not answer")

    def plain_network(self):
        return self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master()},
            "gate-b": {"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16")}, "pear": {}}})

    def test_a_plain_apply_continues_when_either_master_is_away(self):
        f = self.plain_network()
        for away, up in (("gate", "gate-b"), ("gate-b", "gate")):
            self.away, self.events = {away}, []
            with self.subTest(away=away), mock.patch.object(cli, "own_keys_heard") as heard:
                rc, out, err = self.run_cli("apply", f.path)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("failed: " + away + "\n", err)
                self.assertIn(away + ": ", err)
                self.assertIn("role " + up, self.events)
                self.assertIn("role pear", self.events)
                self.assertNotIn("role " + away, self.events)
                self.assertCountEqual(heard.call_args.args[-1], [up, "pear"])

    def test_a_plain_apply_continues_after_either_claim_is_refused(self):
        f = self.plain_network()
        for refusal in (1, 2):
            self.events.clear()
            def claim(h, *args):
                self.events.append("claim " + h.name)
                if h.name == "gate" and self.events.count("claim gate") == refusal:
                    raise KiwiError("The timer failed.")
            with self.subTest(refusal=refusal), mock.patch.object(careful, "claim", claim), mock.patch.object(careful, "unclaim") as release:
                rc, out, err = self.run_cli("apply", f.path)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("gate: The timer failed.", err)
                self.assertIn("failed: gate\n", err)
                self.assertNotIn("role gate", self.events)
                self.assertIn("role gate-b", self.events)
                self.assertIn("role pear", self.events)
                self.assertEqual(release.call_count, 2)

    def test_a_plain_apply_checks_for_a_peer_turn_again_before_the_role(self):
        with mock.patch.object(careful, "look", side_effect=["", "has its turn", "", ""]) as look:
            rc, out, err = self.run_cli("apply", self.f.path, "gate", "gate-b")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("gate-b has its turn", err)
        self.assertEqual(look.call_count, 4)
        self.assertEqual(self.events, ["role gate-b", "back gate-b"])

    def test_a_plain_update_leaves_only_the_peer_when_images_fail(self):
        f = self.plain_network()
        self.agent = lambda name: setattr(self, "images", int(name == "gate"))
        with mock.patch.object(cli, "own_keys_heard") as heard:
            rc, out, err = self.run_cli("apply", f.path, "--update")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("failed: gate, gate-b", err)
        self.assertIn("gate-b carries the network alone", err)
        self.assertNotIn("role gate-b", self.events)
        self.assertIn("role pear", self.events)
        self.assertEqual(heard.call_args.args[-1], ["pear"])

    def test_a_later_disk_error_cannot_hide_a_failed_image_update(self):
        self.images = 1
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()}, "pear": {}}})
        with mock.patch.object(cli, "data_disk_keys", side_effect=KiwiError("cannot save the keys")):
            rc, out, err = self.run_cli("apply", f.path, "--update", "gate", "pear")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("cannot save the keys", err)
        self.assertIn("the container images were not updated", err)
        self.assertIn("role pear", self.events)

    def test_a_plain_apply_waits_for_the_first_one_too(self):
        """`apply gate gate-b` without --careful: the second master restarted while the machines were still on their way back
        to the first one."""
        rc, out, err = self.run_cli("apply", self.f.path, "gate", "gate-b")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.events, ["look gate-b", "look gate-b", "role gate", "back gate", "look gate", "look gate", "role gate-b", "back gate-b"])
        self.events, self.back["gate"] = [], ["its VPN server is not up"]
        rc, out, err = self.run_cli("apply", self.f.path, "gate", "gate-b")
        self.assertEqual((rc, self.events), (1, ["look gate-b", "look gate-b", "role gate", "back gate"]))
        self.assertIn("gate: applied, and its VPN server is not up", err)
        self.assertIn("gate-b: not applied: gate is not well, and gate-b carries the network alone", err)
        self.events, self.back = [], {}                             # one of them by itself: nobody's turn comes after it
        self.assertEqual(self.run_cli("apply", self.f.path, "gate-b")[0], 0)
        self.assertEqual(self.events, ["role gate-b", "back gate-b"])

    def test_a_job_and_the_other_ones_own_window_see_each_other(self):
        """While a job works on a master, the other one's maintenance window waits (turns.py): said before that one is looked at."""
        with mock.patch.object(careful, "claim", lambda h, *a: self.events.append("claim " + h.name)), \
                mock.patch.object(careful, "unclaim", lambda h, *a: self.events.append("unclaim " + h.name)):
            self.assertEqual(self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")[0], 0)
            self.assertEqual(self.events, ["claim gate", "look gate-b", "claim gate", "look gate-b", "role gate", "back gate", "unclaim gate",
                                           "claim gate-b", "look gate", "claim gate-b", "look gate", "role gate-b", "back gate-b", "unclaim gate-b"])
            self.events, self.away = [], {"gate"}                   # left alone: it lets go of it
            self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
            self.assertEqual(self.events, ["claim gate-b", "unclaim gate-b"])
            self.events, self.away, self.back["gate"] = [], set(), ["its VPN server is not up"]
            self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
            self.assertEqual(self.events[-1], "back gate")          # not back: it keeps it, and the other one stays up

    def test_a_second_master_changes_over_only_after_the_first_one(self):
        """A second master in use that is a standby master again (masters.stand_by) runs with its own keys until its apply takes them: that
        comes after its first master's, and not while that one is not well. Asked for by itself it is a person's word."""
        path = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {
            "role": "master", "master": self.master(), "standby": {"gate-b": {"endpoint": "203.0.113.9"}}}}}).path
        kept = os.path.join(self.tmp, "secrets", "wg-easy", "gate-b.json")

        def go(*words, away=(), fails=(), back=None):
            """(its result, whose role ran, whether gate-b's own keys are still in the network's data, what was said)."""
            os.makedirs(os.path.dirname(kept), exist_ok=True)
            with open(kept, "w") as fh:
                json.dump({"server": {"publicKey": B}, "clients": {}}, fh)
            self.away, self.back, self.events = set(away), back or {}, []

            def agent(name):
                if name in fails:
                    raise KiwiError("the role script exited with 1")
            self.agent = agent
            rc, out, err = self.run_cli("apply", path, *words)
            ran = [e.split()[1].replace("203", "gate-b") for e in self.events if e.startswith("role ")]       # (it is reached at its address)
            return rc, ran, os.path.isfile(kept), out + err
        every = ["gate", "gate-b"]
        for words in (["gate"], every, ["--careful"] + every):
            rc, ran, still, said = go(*words)
            self.assertEqual((rc, ran, still), (0, every, False), said)
            self.assertIn("gate-b runs as the standby master of gate: its own keys of before are gone", said)
            rc, ran, still, said = go(*words, fails=["gate"])
            self.assertEqual((rc, ran, still), (1, ["gate"], True), said)
            rc, ran, still, said = go(*words, back={"gate": ["its VPN server is not up"]})
            self.assertEqual((rc, ran, still), (1, ["gate"], True), said)
        self.assertEqual(go("--careful", *every, away=["gate"])[:3], (1, [], True))
        self.assertEqual(go("gate-b", away=["gate"])[:3], (0, ["gate-b"], False))
        for words in ([], ["--careful"]):
            with self.subTest(words=words), mock.patch.object(cli, "changed_since_apply", side_effect=[["gate-b"], []]), \
                    mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1"):
                rc, ran, still, said = go("--changed", *words, back={"gate": ["its VPN server is not up"]})
                self.assertEqual((rc, ran, still), (1, [], True), said)

    def test_what_it_says_of_the_networks_services(self):
        """22 Dec 2026: "the network's services answer through it" was said also when nobody had been asked: no Pi-hole ran."""
        self.asked, looks = ([], True), []

        def said(h, tgt, names, script=None, wait=careful.WAIT, **k):
            if script is not careful.MESH_SCRIPT:
                return []
            looks.append((h.name, "before" if not wait else "after", len(names)))
            return self.mesh.get("before" if not wait else "after", [])
        self.said, every = said, ["pihole.gate.home", "vault.quince.home"]
        with mock.patch.object(careful, "network_names", lambda r: list(every)):
            self.mesh = {"before": ["vault.quince.home:000"]}
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate")
            self.assertEqual(rc, 0, err)
            self.assertIn("; the network's 1 service answers through it (not vault.quince.home, silent before its apply too)", out)
            self.assertEqual(looks, [("gate", "before", 2), ("gate", "after", 1)])
            self.mesh = {"after": ["dns:down"]}                     # it ran before the apply, and does not now
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate")
            self.assertEqual(rc, 1)
            self.assertIn("gate is applied, and its Pi-hole does not run: the network's services cannot be asked through it. Stopped "
                          "here. Not touched: none", err)
            self.mesh = {"before": ["dns:down"]}                    # nor before: not this apply's doing, and said
            rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate")
            self.assertEqual(rc, 0, err)
            self.assertIn("; none of the network's services answered through it before its apply: not asked", out)
            self.assertNotIn("services answer through it", out)

    def test_check_fails_where_no_name_was_asked(self):
        """It ended well with "all 0 checks pass"."""
        self.prints = b"skip no Pi-hole runs\n"
        rc, out, err = self.run_cli("check", self.f.path, "gate", "--no-public")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAILED gate    no Pi-hole runs: the names were not asked", out)
        self.assertIn("1 of 1 checks failed: gate: no Pi-hole runs", err)

    def test_a_first_one_that_does_not_report_stops_it_too(self):
        reports = os.path.join(self.tmp, "reports")
        os.makedirs(reports)
        open(os.path.join(reports, "gate.txt"), "w").close()
        os.utime(os.path.join(reports, "gate.txt"), (1000, 1000))                # its last report: long before this apply
        real = careful.reported_since
        with mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": reports}), \
                mock.patch.object(careful, "reported_since", lambda folder, name, since: real(folder, name, since, wait=0)):
            rc, _out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1)
        self.assertIn("gate is applied, and it has not reported to the control node since. Stopped here. Not touched: gate-b", err)
        self.assertNotIn("role gate-b", self.events)

    def test_the_control_pages_name_changes_with_the_control_node_applied_last(self):
        """22 Dec 2026: every report was lost from the first machine on, and the update stopped at the first master.
        The machines' agents run for real against a stand-in of curl: the control node serves the name it was applied with."""
        from kiwiserver import config, machineagent
        node = {"vpn_ip": "10.8.0.30", "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": ["vpn-client", "reverse-proxy", "control"]}
        hosts = lambda **more: {      # noqa: E731
            "gate": {"role": "master", "master": self.master()}, "gate-b": {"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16")},
            "papaya": {"role": "node", "node": dict(node, **more)}}
        os.makedirs(os.path.join(self.tmp, "secrets"), exist_ok=True)
        util.write_text(os.path.join(self.tmp, "secrets", "wg.conf"), "[Interface]\nPrivateKey = x\nAddress = 10.8.0.30/32\n[Peer]\nPublicKey = y\n")
        f = self.fleet({"defaults": self.base_defaults(), "hosts": hosts()})
        reports, served = os.path.join(self.tmp, "reports"), {}
        os.makedirs(reports)
        url = lambda: machineagent.url(config.Fleet.load(f.path), self.ms)      # noqa: E731

        def agent(name):                # what its apply leaves there: the page's address in its conf, and one report
            t = os.path.join(self.tmp, "at-" + name)
            for d in ("agent", "bin", "run"):
                os.makedirs(os.path.join(t, d), exist_ok=True)
            curl = "#!/bin/bash\n" + REPLY + ("for a in \"$@\"; do case $a in https://%s/api/report) date > %s/%s.txt; printf 200; exit 0 ;; esac; done\n"
                    "printf 000; exit 60\n" % (served["name"], reports, name))
            for path, text in (("agent/key", "k"), ("agent/ca.pem", ""), ("agent/facts.sh", ""), ("bin/curl", curl), ("bin/logger", "#!/bin/sh\n"), ("bin/flock", "#!/bin/sh\n"),
                               ("agent/conf", "URL=%s\nNAME=%s\nAT=\n" % (url(), name)), ("bin/kiwi-agent", machineagent.SCRIPT)):
                util.write_text(os.path.join(t, path), text)
                os.chmod(os.path.join(t, path), 0o755)
            r = subprocess.run([os.path.join(t, "bin/kiwi-agent")], capture_output=True, text=True, timeout=60, env=dict(
                os.environ, PATH=t + "/bin:" + os.environ["PATH"], KIWI_AGENT_DIR=t + "/agent", KIWI_AGENT_STATE=t + "/state",
                KIWI_AGENT_RUN=t + "/run", KIWI_ENGINE_DIR=t + "/engine", KIWI_STACK_BIN=t + "/none"))
            self.assertEqual(r.returncode, 0, r.stderr)
        self.agent = agent
        real = careful.reported_since
        with mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": reports, "KIWI_CONTROL_HOST": "papaya"}), \
                mock.patch.object(careful, "reported_since", lambda folder, name, since: real(folder, name, int(since), wait=0)):
            before = url()
            served["name"] = before[8:]
            for n in ("gate", "gate-b"):
                agent(n)
            cli.change_state(f, lambda st: st.update(control_url=before))
            self.fleet({"defaults": self.base_defaults(), "hosts": hosts(control={"control_hostname": "page.home"})})
            self.assertEqual(url(), "https://page.home")
            for n in ("gate", "gate-b"):                                        # their last reports: long before this apply
                os.utime(os.path.join(reports, n + ".txt"), (1000, 1000))
            rc, out, err = self.run_cli("apply", f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 0, err)
        self.assertEqual([e for e in self.events if e.startswith("role")], ["role gate", "role gate-b"])
        self.assertIn("the control page's address changes from %s to https://page.home: the machines report to the one before until papaya "
                      "is applied, which this run does not do" % before, out)

    def test_only_a_machine_still_switched_off_misses_its_update(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}, "pear": {}}})
        cli.mark_off(f, "lime", True)
        cli.mark_off(f, "pear", True)         # back before the watchdog saw it
        self.away.add("lime")
        with mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            rc, out, err = self.run_cli("apply", f.path, "--update", "--careful", "--reboot", "lime", "pear")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.events, ["role pear", "update pear"])
        self.assertEqual(list(cli.fleet_state(f)["applied"]), ["pear"])
        self.assertEqual(list(cli.fleet_state(f)["off"]), ["lime"])
        steps = jobsummary.summarize(["lime", "pear"], out.splitlines(), "ok")["steps"]
        self.assertEqual([(s["name"], s["state"], s["error"]) for s in steps],
                         [("lime", "skipped", "switched off: it takes the update when it is back"), ("pear", "ok", "")])
        self.assertTrue(any(jobsummary.counts(line) for line in out.splitlines() if "switched off" in line))
        cli.mark_off(f, "lime", False)
        rc, out, err = self.run_cli("apply", f.path, "--update", "--careful", "lime")
        self.assertEqual(rc, 1)
        self.assertIn("lime is unreachable", err)
        cli.mark_off(f, "pear", True)
        self.agent = mock.Mock(side_effect=KiwiError("its role failed"))
        rc, out, err = self.run_cli("apply", f.path, "--update", "--careful", "pear")
        self.assertEqual(rc, 1)
        self.assertIn("its role failed", err)

    def test_without_a_control_node_the_next_apply_brings_the_missed_update_once(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}, "pear": {}}})
        cli.mark_off(f, "lime", True)
        self.away.add("lime")
        rc, out, err = self.run_cli("apply", f.path, "--update", "--careful", "lime")
        self.assertEqual(rc, 0, err)
        self.away.clear()
        cli.mark_off(f, "lime", False)
        with mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)) as check:
            rc, out, err = self.run_cli("apply", f.path, "--changed", "pear")
        check.assert_not_called()           # (a plain apply: whether lime also has to restart is for the next update)
        self.assertEqual(rc, 0, err)
        self.assertCountEqual(self.events, ["role lime", "update lime", "role pear"])
        self.events.clear()
        rc, out, err = self.run_cli("apply", f.path, "lime")
        self.assertEqual((rc, self.events), (0, ["role lime"]), err)

    def test_changed_checks_the_other_master_before_a_missed_update(self):
        cli.change_state(self.f, lambda state: state.update(apply_waiting={"gate-b": "update"}))
        self.back["gate"] = ["its VPN server is not up"]
        with mock.patch.object(cli, "changed_since_apply", side_effect=[["gate-b"], []]):
            rc, out, err = self.run_cli("apply", self.f.path, "--changed")
        self.assertEqual((rc, self.events), (1, ["look gate"]), out + err)
        self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], {"gate-b": "update"})
        self.back.clear()
        # a plain apply brings the containers, and restarts no machine: nobody asked for that
        with mock.patch.object(careful, "needs_restart", side_effect=KiwiError("no boot ID")) as check:
            rc, out, err = self.run_cli("apply", self.f.path, "gate-b")
        self.assertEqual((rc, check.call_count), (0, 0), out + err)
        self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], {})
        cli.change_state(self.f, lambda state: state.update(apply_waiting={"gate-b": "update"}))
        with mock.patch.object(careful, "needs_restart", side_effect=KiwiError("no boot ID")) as check:
            rc, out, err = self.run_cli("apply", self.f.path, "gate-b", "--reboot")
        self.assertEqual((rc, check.call_count), (1, 1), out + err)
        self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], {"gate-b": "update"})

    def test_the_previous_images_stay_through_the_last_master_check(self):
        self.checking = os.path.join(self.tmp, "checking-images")
        seen = []
        self.agent = lambda name: seen.append(os.path.exists(self.checking))
        def reported(*args):
            self.assertTrue(os.path.exists(self.checking))
            return back
        cli.change_state(self.f, lambda state: state.update(apply_waiting={"gate": "update"}))
        with mock.patch.object(careful, "reported_since", reported):
            for back in (False, True):
                seen.clear()
                rc, out, err = self.run_cli("apply", self.f.path, "--changed")
                self.assertEqual((rc, seen), (int(not back), [True, True]), out + err)
                self.assertEqual(os.path.exists(self.checking), not back)

    def test_a_failed_cleanup_does_not_stop_a_completed_update(self):
        self.checking = "lost"
        rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate", "gate-b")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("lost connection", err)
        for name in self.f.hosts:
            self.assertIn("%s: update complete" % name, out)

    def test_a_held_image_keeps_the_mark_until_the_update_finishes(self):
        self.checking = os.path.join(self.tmp, "checking-images")
        self.answer = "images: photo=held"
        rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate")
        self.assertEqual(rc, 75, out + err)
        self.assertTrue(os.path.isfile(self.checking))

    def test_a_held_image_is_not_a_completed_update(self):
        listed = {"hosts": [{"name": n, "phase": "applied"} for n in self.f.hosts]}
        self.answer = "images: repo/photo=held other=current"
        def answered(name):
            if name == "gate" and self.events[-1] == "update gate":
                self.answer = "images: repo/photo=new other=current"
        self.agent = answered
        with mock.patch.object(cli, "cmd_list", lambda args: print(json.dumps(listed))), \
                mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            rc, out, err = self.run_cli("update", self.f.path)
        self.assertEqual(rc, 75, out + err)
        self.assertNotIn("gate: update complete", out)
        self.assertIn("gate-b: update complete", out)
        steps = jobsummary.summarize(list(self.f.hosts), out.splitlines(), "stopped")["steps"]
        self.assertEqual([s["state"] for s in steps], ["waiting", "ok"])
        self.assertIn("repo/photo", steps[0]["error"])
        self.assertIn("failed before", steps[0]["error"])
        self.assertNotIn("six hours", out)
        self.assertIn("back gate", self.events)

    def test_a_runbook_that_went_back_still_holds_the_os_update(self):
        f = self.fleet({"defaults": self.base_defaults(runbook=[{"case": "update-failed", "for": "all", "do": "roll-back"}]),
                        "hosts": {"lime": {}}})
        self.prints = b"held\n"
        with mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            rc, out, err = self.run_cli("apply", f.path, "--update", "--careful", "--reboot", "lime")
        self.assertEqual(rc, 75, out + err)
        self.assertNotIn("update complete", out)
        step = jobsummary.summarize(["lime"], out.splitlines(), "stopped")["steps"][0]
        self.assertIn("runbook", step["error"])
        self.assertIn("OS image", step["error"])

    def test_an_existing_os_hold_counts_even_when_the_runbook_could_not_be_installed(self):
        from kiwiserver import runbook
        self.prints = b"held\n"
        self.checking = os.path.join(self.tmp, "checking-images")
        with mock.patch.object(runbook, "after_apply", return_value=None), mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate")
        self.assertEqual(rc, 75, out + err)
        self.assertNotIn("update complete", out)
        self.assertIn("earlier OS image", out)
        self.assertTrue(os.path.isfile(self.checking))

    def test_the_role_can_hold_an_image_the_update_does_not_fetch(self):
        self.role_answer = "images: repo/photo=held"
        self.answer = "images: other=current"
        for own in ("", "gate"):
            with self.subTest(own=own), mock.patch.dict(os.environ, KIWI_CONTROL_HOST=own):
                rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate")
                self.assertEqual(rc, 75, out + err)
                self.assertNotIn("update complete", out)
                self.assertIn("repo/photo", out)
        self.answer = "images: repo/photo=new"
        rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("gate: update complete", out)

    def test_a_container_that_went_back_still_needs_its_missed_update(self):
        cli.change_state(self.f, lambda state: state.update(apply_waiting={"gate": "update"}))
        self.answer = "images: repo/photo=back"
        rc, out, err = self.run_cli("apply", self.f.path, "--changed")
        self.assertEqual(rc, 75, out + err)
        self.assertIn("went back", out)
        self.assertNotIn("update complete", out)
        self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], {"gate": "update"})

    def test_a_partial_update_waits_until_its_next_checked_update(self):
        self.images = 75
        with mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate")
            self.assertEqual(rc, 75, out + err)
            self.assertNotIn("update complete", out)
            self.assertNotIn("failed", err)
            self.assertIn("six hours", out + err)
            self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], {"gate": "update"})
            self.images = 0
            rc, out, err = self.run_cli("apply", self.f.path, "gate")
            self.assertEqual(rc, 0, out + err)
            self.assertIn("gate: update complete", out)
            self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], {})

    def test_only_a_job_follows_its_own_plain_apply(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}}})
        for job, end in (("", 0), ("job-1", 7), ("job-2", 0)):
            self.unit = None
            self.images = end               # exit status of the self-apply unit
            with self.subTest(job=job), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime", KIWI_JOB_ID=job):
                rc, out, err = self.run_cli("apply", f.path, "lime")
                self.assertEqual(rc, 1 if end else 0, out + err)
                self.assertEqual("detached" in out, not job)
                if not job:
                    self.assertIsNone(self.unit)
                    continue
                unit, script = self.unit
                self.assertEqual(unit, "kiwi-self-apply")
                self.assertIn(job, script)
                self.assertNotIn("systemd-run", script)
                self.assertNotIn(cli.UPDATE_IMAGES, script)
                self.assertNotIn("update complete", out)
                self.assertEqual("lime: applied" in out, end == 0)
                step = jobsummary.summarize(["lime"], (out + err).splitlines(), "failed" if end else "ok")["steps"][0]
                self.assertEqual(step["state"], "failed" if end else "ok")
                self.assertFalse(os.path.exists(os.path.join(f.dir, "control", cli.ownapply.STEPS)))

    def test_an_error_following_the_unit_discards_its_notes(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}}})
        path = os.path.join(f.dir, "control", cli.ownapply.STEPS)
        self.agent = mock.Mock(side_effect=KiwiError("The connection was lost."))
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime", KIWI_JOB_ID="job-1"):
            rc, out, err = self.run_cli("apply", f.path, "--update", "lime")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("The connection was lost.", err)
        self.assertFalse(os.path.exists(path))

    def test_the_notes_of_a_missed_update_survive_the_end_of_the_command(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}}})
        self.agent = mock.Mock(side_effect=SystemExit(9))      # The unit restarted the page.
        for args, left, waits in (([], [], False), ([], ["kernel"], True), (["--ssh", "core@lime"], [], True), (["--update", "--reboot"], [], True)):
            self.prints = b"held\n" if "--reboot" in args else b""
            with self.subTest(args=args, left=left), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime", KIWI_JOB_ID="job-1"), \
                    mock.patch.object(unlock, "images_left", return_value=(left, False)):
                cli.change_state(f, lambda s: s.update(apply_waiting={"lime": "update"}))
                rc, out, err = self.run_cli("apply", f.path, "lime", *args)
                self.assertEqual(rc, 9, out + err)
                steps = cli.ownapply.took(os.path.join(f.dir, "control"), "job-1")
                state = cli.statemod.receive(f.dir, steps)
                self.assertIn("lime", state["applied"])
                self.assertEqual(state.get("apply_waiting", {}), {"lime": "update"} if waits else {})

    def test_a_boot_ssh_that_failed_is_no_whole_update_and_one_that_waits_is(self):
        """uCore, and its Boot SSH could not be installed: the update said "applied" and "update complete", and the control node had nothing
        left to do there. Installed for its next start only, it is done: its page says what waits, and no apply tries again for that."""
        from kiwiserver import luks, targets
        gate = self.f.hosts["gate"]
        util.make_folder(os.path.dirname(luks.key_file(gate)))
        util.write_text(luks.key_file(gate), "password", 0o600)
        key, own = b"ssh-ed25519 AAAAboot\n", dict(KIWI_CONTROL_HOST="gate", KIWI_CONTROL_JOB="1")
        for bad, env, flags in [(b, e, f) for b in (True, False) for e in ({}, own) for f in (["--careful", "--update"], ["--update"], ["--careful"], [])]:
            cli.change_state(self.f, lambda s: [s.pop(k, None) for k in ("rendered", cli.BOOT_LEFT, unlock.BOOT_SSH)])
            self.prints = b"free /dev/vda3\n"
            with mock.patch.dict(os.environ, env), mock.patch.object(targets.get("ucore").boot, "install_ssh", **(
                    {"side_effect": KiwiError("no room")} if bad else {"return_value": (key + b"boot-pending\n", [])})):
                rc, out, err = self.run_cli("apply", self.f.path, *flags, "gate")
            with self.subTest(failed=bad, own=bool(env), flags=flags):
                state, text = cli.fleet_state(self.f), out + err
                left = (state.get(cli.BOOT_LEFT) or {}).get("gate")
                done = re.search(r"^:: gate: (applied|update complete|applying itself, detached.*)$", text, re.M)
                if bad:
                    self.assertEqual((rc, left), (1, "apply"), text)
                    self.assertIn("gate", cli.since_apply(self.f, self.roles, cli.Renderer(self.f, self.roles, os.path.join(self.tmp, "r"), None, self.ms))[0])
                    self.assertNotIn("update complete", text)
                    self.assertTrue(done is None or env, text)              # (its own apply was started all the same)
                    self.assertIn("not all boot systems are as set on gate: the next apply tries again", err)
                else:
                    self.assertEqual(rc or 0, 0, text)
                    self.assertIsNone(left)
                    self.assertTrue(done, text)
                    self.assertEqual("gate: update complete" in text, "--update" in flags and bool(env or "--careful" in flags), text)
                self.assertEqual(unlock.boot_ssh_word(self.f, "gate")[0], "try" if bad else "install")

    def test_an_existing_self_apply_cannot_answer_for_an_update(self):
        self.prints = b"kiwi-self-apply: running"
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="gate", KIWI_CONTROL_JOB="1"):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate")
        self.assertEqual(rc, 75, out + err)
        self.assertNotIn("update complete", out)

    def test_the_control_nodes_own_update_reports_the_images_it_still_needs(self):
        self.answer = "images: a=new b=rate-limit c=no-space"
        self.images = 75
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="gate", KIWI_CONTROL_JOB="1"):
            rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "gate")
        self.assertEqual(rc, 75, out + err)
        step = jobsummary.summarize(["gate"], out.splitlines(), "stopped")["steps"][0]
        self.assertEqual(step["state"], "waiting")
        self.assertEqual([x.split()[0] for x in step["images"]], ["b", "c"])
        self.assertIn("disk space", out)
        self.assertNotIn("rate-limit", out)
        self.assertNotIn("update complete", out)

    def test_the_missed_update_waits_until_its_container_images_are_updated(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}}})
        cli.mark_off(f, "lime", True)
        self.away.add("lime")
        self.assertEqual(self.run_cli("apply", f.path, "--update", "--careful", "lime")[0], 0)
        self.away.clear()
        cli.mark_off(f, "lime", False)
        for self.images in (1, 0):
            self.events.clear()
            with mock.patch.object(careful, "needs_restart", return_value=(False, BOOT)):
                rc, out, err = self.run_cli("apply", f.path, "lime")
            self.assertEqual((rc, self.events), (self.images, ["role lime", "update lime"]), out + err)
            self.assertEqual(cli.fleet_state(f)["apply_waiting"], {"lime": "update"} if self.images else {})

    def test_an_update_whose_reboot_only_a_person_can_do_is_done(self):
        """Backlog 758 (30 Dec 2026): 9 of 9 machines updated, and the job ended as failed: "not rebooted: yuzu"."""
        silent = "the Tang servers that open its disk do not answer now"
        for held, rc, said in (({"gate": careful.PERSON}, 0, "Reboot gate when somebody can unlock its disk."),
                               ({"gate": careful.PERSON, "gate-b": careful.FORWARDED}, 0, "Reboot gate, gate-b when somebody can unlock their disks."),
                               ({"gate": careful.PERSON, "gate-b": silent}, 1, "")):
            with self.subTest(held=held), mock.patch.object(careful, "needs_restart", lambda h, tgt: (h.name in held, BOOT)), \
                    mock.patch.object(careful, "kept_from_restart", lambda h, tgt=None, **k: held[h.name]), \
                    mock.patch.object(careful, "restart_and_wait") as restart, mock.patch.object(careful, "unwell", return_value=[]):
                got, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate", "gate-b")
                restart.assert_not_called()
                self.assertEqual(got, rc, out + err)
                summary = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed" if rc else "ok", update=True)
                steps = {s["name"]: s for s in summary["steps"]}
                self.assertEqual((steps["gate"]["state"], steps["gate"]["said"]), ("ok", "Reboot pending"))
                if rc:      # (what failed is what the job says)
                    self.assertIn("error: not rebooted: gate-b\n", err)
                    self.assertEqual((steps["gate-b"]["state"], steps["gate-b"]["error"]), ("failed", silent))
                else:
                    self.assertEqual(out.strip().splitlines()[-1], ":: Updated. " + said)
                    self.assertEqual(ui.bar_ended({"action": "update", "summary": summary}), "Updated. " + said)     # Kiwi Server's own job

    def test_an_update_waits_past_the_role_until_the_reboot_and_checks_are_done(self):
        c = controlmod.Control(self.f.path, run_dir=os.path.join(self.tmp, "ram"))
        names = ["gate", "gate-b"]
        c.fleet_info = lambda: {"hosts": [{"name": n} for n in names]}
        c._write_waiting({n: {"action": "update", "tries": 0} for n in names})
        boot = "\n" + BOOT
        needs = careful.needs_restart
        for reply, waiting in (("fine", names), ("needs" + boot, ["gate"]), ("fine" + boot, [])):
            def probe(h, tgt):
                return needs(h, tgt, run=answers(reply if h.name == "gate" else "fine" + boot))
            with mock.patch.object(careful, "needs_restart", probe), \
                    mock.patch.object(careful, "kept_from_restart", return_value="its backup runs"):
                rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", *names)
            self.assertEqual(rc, int(bool(waiting)), out + err)
            util.write_text(c._log_path("job"), out + err)
            c._note_applied({"id": "job", "hosts": names, "action": "update", "user": "control"})
            self.assertEqual(sorted(c.waiting()), waiting, out + err)

    def test_a_local_update_still_waits_when_its_reboot_check_failed(self):
        cli.change_state(self.f, lambda state: state.update(apply_waiting={"gate": "update"}))
        for answer, waiting in ((KiwiError("no boot ID"), {"gate": "update"}), ((False, BOOT), {})):
            with mock.patch.object(careful, "needs_restart", side_effect=[answer]):
                rc, out, err = self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", "gate")
            self.assertEqual(rc, int(bool(waiting)), out + err)
            self.assertEqual(cli.fleet_state(self.f)["apply_waiting"], waiting)

    def test_apply_all_leaves_a_switched_off_machine_for_its_next_apply(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {}, "pear": {}}})
        cli.mark_off(f, "lime", True)
        self.away.add("lime")
        rc, out, err = self.run_cli("apply", f.path, "lime", "pear")
        self.assertEqual(rc, 0, err)
        self.assertIn("lime is switched off", out)
        self.assertEqual(self.events, ["role pear"])
        self.assertNotIn("lime", cli.fleet_state(f)["rendered"])
        with mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1", KIWI_CONTROL_JOB="1"):
            rc, out, err = self.run_cli("apply", f.path, "lime")
        self.assertEqual(rc, 0, err)
        self.assertIn("lime is switched off", out)
        self.away = {"pear"}
        rc, out, err = self.run_cli("apply", f.path)
        self.assertEqual(rc, 1)
        self.assertIn("failed: pear", err)
        self.assertEqual(self.events, ["role pear", "role lime"])
        self.assertIn("lime", cli.fleet_state(f)["rendered"])

    def test_on_demand_is_asleep_only_while_nothing_answers(self):
        """One that answers and refuses the login is no sleeping machine: said as asleep it would be tried again for ever."""
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"desk": {"on_demand": True}, "pear": {}}})
        self.away.add("desk")
        rc, out, err = self.run_cli("apply", f.path, "--careful")
        self.assertEqual(rc, 0, err)
        self.assertIn("desk is asleep: skipped, nothing changed there", out)
        self.away, self.refuses = set(), {"desk"}
        rc, out, err = self.run_cli("apply", f.path, "--careful")
        self.assertEqual(rc, 1)
        self.assertNotIn("is asleep", out)
        self.assertIn("desk is unreachable: skipped, nothing changed there", err)

    def test_a_master_that_is_away_leaves_the_other_one_alone(self):
        """The machine that does not come back: nothing is changed on the master that carries everyone."""
        self.away.add("gate")
        rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1)
        self.assertEqual([e for e in self.events if e.startswith("role")], [])
        self.assertIn("gate is unreachable: skipped, nothing changed there", err)
        self.assertIn("gate-b is the only master left: skipped, nothing changed there (gate is unreachable; it gets its update "
                      "when gate is back and well)", err)
        self.assertIn("were unreachable and skipped: gate; left alone as the only master: gate-b", err)
        steps = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")["steps"]
        self.assertEqual([(s["name"], s["state"]) for s in steps], [("gate", "skipped"), ("gate-b", "skipped")])
        self.assertTrue(steps[1]["error"].startswith("the only master left: gate is unreachable"))
        # the other way round: the second one is away, so the first is not touched either
        self.away, self.events = {"gate-b"}, []
        rc, _out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual([e for e in self.events if e.startswith("role")], [])
        self.assertIn("gate is the only master left: skipped, nothing changed there (gate-b is unreachable;", err)

    def test_the_other_one_not_well_counts_as_away(self):
        self.back["gate-b"] = ["it still says that it stops"]
        rc, _out, err = self.run_cli("apply", self.f.path, "--careful", "gate", "gate-b")
        self.assertEqual(rc, 1)
        self.assertIn("gate is the only master left: skipped, nothing changed there (gate-b is not well (it still says that it stops);", err)
        # its own turn: the first carries everyone and is well, so it is applied, and then not back
        self.assertEqual(self.events, ["look gate-b", "look gate", "look gate", "role gate-b", "back gate-b"])
        self.assertIn("gate-b is applied, and it still says that it stops. Stopped here. Not touched: none", err)

    def test_asked_for_by_itself_it_is_applied(self):
        self.away.add("gate")
        rc, out, err = self.run_cli("apply", self.f.path, "--careful", "gate-b")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.events, ["role gate-b", "back gate-b"])            # the other one is not even asked

    def test_the_control_nodes_own_job_never_counts_as_asked_for_by_itself(self):
        """A master whose update waited, started by the control node as a job of one machine while the other one
        answers with its VPN server down: applied and rebooted, it left nobody to carry the network (a review, 22 Dec
        2026)."""
        self.back["gate-b"] = ["its VPN server is not up"]
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1"}):
            rc, _out, err = self.run_cli("apply", self.f.path, "--careful", "gate")
        self.assertEqual(rc, 1)
        self.assertEqual(self.events, ["look gate-b"])                           # nothing changed on gate
        self.assertIn("gate is the only master left: skipped, nothing changed there (gate-b is not well (its VPN server is not up);", err)
        self.events = []
        self.back.clear()
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1"}):             # the other one well: it gets its update
            rc, _out, err = self.run_cli("apply", self.f.path, "--careful", "gate")
        self.assertEqual((rc, self.events), (0, ["look gate-b", "look gate-b", "role gate", "back gate"]), err)

    def test_one_master_is_asked_nothing_new(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()}}})
        rc, _out, err = self.run_cli("apply", f.path, "--careful", "gate")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.events, ["role gate"])


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestTheControlNodeWaitsWithTheSecond(StoreBase):
    """What an update left alone waits in the control node's book (waiting.json, on its disk), and the master that carries
    everyone gets its update only when the other one answers again."""
    SAID = ("print('warning: gate is unreachable: skipped, nothing changed there (timed out)')\n"
            "print('warning: gate-b is the only master left: skipped, nothing changed there (gate is unreachable; it gets its "
            "update when gate is back and well)')\nraise SystemExit(1)")

    def setUp(self):
        super().setUp()
        self.init()

    def control(self, said):
        c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", said], run_dir=os.path.join(self.tmp, "ram"))
        c.fleet_info = lambda *a, **k: {"hosts": [{"name": n, "phase": "applied"} for n in ("gate", "gate-b", "sh3")],
                                        "masters": [{"name": "gate"}, {"name": "gate-b"}]}
        c.look = lambda: None
        return c

    def test_apply_says_what_waits_without_retrying_the_role(self):
        c = self.control("print(':: sh3: applied. Some apps still wait. The machine tries again.')\nprint(':: sh3: applied')")
        c._write_waiting({"sh3": {"action": "apply", "tries": 0}})
        job = c.job(c.start("apply", ["sh3"], wait=True))
        self.assertEqual((job["state"], c.waiting(), c.retry(job)), ("ok", {}, None))
        self.assertIn("tries again", job["said"])

    def test_a_machine_that_asked_a_person_is_not_tried_again(self):
        c = self.control("print('error: x')\nraise SystemExit(1)")
        c._write_waiting({"sh3": {"action": "apply", "tries": 0}})
        asks = {"by": "", "had": "", "data": [], "backup": [{"app": "photo", "why": "", "stops": True}]}
        with mock.patch.object(c, "asked_by", lambda h: asks):
            self.assertIsNone(c._apply_who_is_back({"sh3": {"state": "ok"}}))
        asks["backup"][0]["stops"] = False          # (an app that waits for its backup is no question)
        with mock.patch.object(c, "asked_by", lambda h: asks), mock.patch.object(c, "start", return_value="job1") as start:
            self.assertEqual(c._apply_who_is_back({"sh3": {"state": "ok"}}), "job1")
        start.assert_called_once()

    def test_history_and_retry_of_a_partial_update(self):
        from kiwiserver import timeline
        c = self.control("print(':: gate: update complete')\nprint(':: sh3: image waits: repo/photo needs more disk space')\n"
                         "print(':: sh3: update waits: The machine tries again in six hours.')\nraise SystemExit(75)")
        jid = c.start("update", ["gate", "sh3"], wait=True)
        job = c.job(jid)
        self.assertEqual(job["state"], "stopped")
        self.assertEqual(c.retry(job)["hosts"], ["sh3"])
        self.assertIn("repo/photo", str(job["summary"]))
        self.assertEqual(c.waiting()["sh3"]["action"], "update")
        self.assertIsNone(c._apply_who_is_back({"sh3": {"state": "ok"}}))
        seen = next(i for i in timeline.merge(log=c.audit_tail(10)) if i["job"] == jid)
        self.assertEqual(seen["what"], "Update unfinished")

    def test_only_the_machine_that_caught_up_leaves_the_book(self):
        c = self.control("print(':: sh3: update complete')\nprint(':: gate: applied')")
        c._write_waiting({h: {"action": "update"} for h in ("sh3", "gate")})
        c.start("apply", ["gate", "sh3"], wait=True)
        self.assertEqual(list(c.waiting()), ["gate"])

    def test_only_a_confirmed_update_leaves_the_book(self):
        for line in ("applying itself, detached", "it is applying itself already"):
            c = self.control("print(':: sh3: %s')" % line)
            c._write_waiting({"sh3": {"action": "update", "tries": 0}})
            job = c.job(c.start("update", ["sh3"], wait=True))
            self.assertEqual(c.waiting()["sh3"]["action"], "update")
            self.assertEqual(c.retry(job)["hosts"], ["sh3"])

    def test_it_gets_its_update_when_the_other_one_is_back(self):
        c = self.control(self.SAID)
        jid = c.start("update", ["gate", "gate-b"], wait=True)
        self.assertEqual([(s["name"], s["state"]) for s in c.job(jid)["summary"]["steps"]], [("gate", "skipped"), ("gate-b", "skipped")])
        self.assertEqual({n: e["action"] for n, e in c.waiting().items()}, {"gate": "update", "gate-b": "update"})
        row = lambda **states: {n: {"state": s} for n, s in states.items()}      # noqa: E731
        # the first is still away: the one that carries everyone is not touched, look after look
        for _ in range(3):
            self.assertIsNone(c._apply_who_is_back(row(**{"gate": "down", "gate-b": "ok", "sh3": "ok"})))
        self.assertEqual(len(c.jobs()), 1)
        # the control node restarted meanwhile: the book is on its disk, and it still waits
        c = self.control("import sys\nfor h in sys.argv[sys.argv.index('--reboot') + 1:]: print(':: %s: update complete' % h)")
        self.assertEqual(sorted(c.waiting()), ["gate", "gate-b"])
        self.assertIsNone(c._apply_who_is_back(row(**{"gate": "down", "gate-b": "ok"})))
        # back: both in one job, one after the other (as an update takes them)
        new = c._apply_who_is_back(row(**{"gate": "ok", "gate-b": "ok"}))
        self.assertTrue(new)
        job = eventually(lambda: c.job(new), lambda j: j["state"] not in ("waiting", "running"))
        self.assertEqual((job["action"], job["hosts"], job["user"], job["state"]), ("update", ["gate", "gate-b"], "control", "ok"))
        self.assertEqual(c.waiting(), {})

    def test_a_switched_off_machine_keeps_its_update_until_it_answers(self):
        c = self.control("print(':: sh3 is switched off: skipped, nothing changed there (it takes the update when it is back)')")
        c.start("apply", ["sh3"], wait=True)
        self.assertEqual(c.waiting()["sh3"]["action"], "apply")
        jid = c.start("update", ["sh3"], wait=True)
        self.assertEqual(c.waiting()["sh3"]["action"], "update")
        job = eventually(lambda: c.job(jid), lambda j: j["state"] not in ("waiting", "running"))
        self.assertEqual((job["state"], job["said"]), ("ok", "Skipped, because switched off: sh3. The next check that finds it on applies it."))
        self.assertIsNone(c._apply_who_is_back({"sh3": {"state": "down"}}))
        c.start("update", ["sh3"], user="control", wait=True)
        self.assertEqual(c.waiting()["sh3"]["tries"], 0)    # a look while it was shutting down still had it up
        c = self.control("print(':: sh3: applied')")
        c.start("apply", ["sh3"], wait=True)
        self.assertEqual(c.waiting()["sh3"]["action"], "update")
        c = self.control("import sys\nif '--update' in sys.argv: print(':: sh3: update complete')")
        jid = c._apply_who_is_back({"sh3": {"state": "ok"}})
        job = eventually(lambda: c.job(jid), lambda j: j["state"] not in ("waiting", "running"))
        self.assertEqual((job["action"], job["hosts"], job["user"], job["state"]), ("update", ["sh3"], "control", "ok"))
        self.assertEqual(c.waiting(), {})

    def test_an_automatic_network_update_also_waits_for_a_switched_off_machine(self):
        c = self.control("print(':: sh3 is switched off: skipped, nothing changed there (it takes the update when it is back)')")
        c.start("update", user="control", wait=True)
        self.assertEqual({n: (e["action"], e["tries"]) for n, e in c.waiting().items()}, {"sh3": ("update", 0)})

    def test_a_machine_the_job_never_reached_keeps_its_tries_and_its_apply(self):
        c = self.control("print('kiwi-server: error: gate is applied, and its VPN server is not up. Stopped here. Not touched: gate-b, sh3')\n"
                         "raise SystemExit(1)")
        c._write_waiting({n: {"since": 1, "tries": 1, "user": "admin", "action": "apply"} for n in ("gate", "sh3")})
        c.start("update", user="control", wait=True)
        got = c.waiting()
        self.assertEqual((got["sh3"]["action"], got["sh3"]["tries"]), ("apply", 1))
        self.assertEqual((got["gate"]["action"], got["gate"]["tries"]), ("update", 2))
        self.assertNotIn("gate-b", got)

    def test_nobody_asks_again_for_a_master_that_others_need(self):
        for user in ("admin", "control"):
            c = self.control("print('warning: gate-b is needed by pear: skipped, nothing changed there (gate does not hear it since its "
                             "restart. Try again when it does)'); raise SystemExit(75)")
            job = c.job(c.start("update", user=user, wait=True))
            self.assertEqual((job["state"], c.waiting()), ("stopped", {}))

    def test_the_job_says_who_waits_for_a_person(self):
        c = self.control("for x in ('gate: its OS update is installed and waits for its next reboot: its disk opens only when someone "
                         "unlocks it', 'gate: update complete', 'gate-b: update complete', 'Updated. Reboot gate ...'): print(':: ' + x)")
        job = c.job(c.start("update", ["gate", "gate-b"], wait=True))
        self.assertEqual((job["state"], job["said"], c.waiting()), ("ok", "Updated. Reboot gate when somebody can unlock its disk.", {}))
        self.assertEqual([(s["name"], s["state"], s.get("said")) for s in job["summary"]["steps"]],
                         [("gate", "ok", "Reboot pending"), ("gate-b", "ok", None)])

    def test_an_automatic_update_waits_for_a_master_left_alone(self):
        c = self.control("print('warning: gate-b is the only master left: skipped, nothing changed there (gate is not well "
                         "(its VPN server is not up); it gets its update when gate is back and well)')")
        c.start("update", user="control", wait=True)
        self.assertEqual({n: (e["action"], e["tries"]) for n, e in c.waiting().items()}, {"gate-b": ("update", 0)})

    def test_any_other_machine_does_not_wait_for_a_master(self):
        c = self.control(":")
        c._write_waiting({"sh3": {"since": 1, "tries": 0, "user": "admin", "action": "apply"},
                          "gate-b": {"since": 1, "tries": 0, "user": "admin", "action": "update"}})
        new = c._apply_who_is_back({"gate": {"state": "down"}, "gate-b": {"state": "ok"}, "sh3": {"state": "ok"}})
        self.assertEqual(c.job(new)["hosts"], ["sh3"])
        eventually(lambda: c.job(new), lambda j: j["state"] not in ("waiting", "running"))
        # the other master answers, with something wrong: it may carry nobody, and this one waits on
        c._retrying.clear()
        self.assertIsNone(c._apply_who_is_back({"gate": {"state": "bad"}, "gate-b": {"state": "ok"}}))
        self.assertTrue(c._apply_who_is_back({"gate": {"state": "warn"}, "gate-b": {"state": "bad"}}))     # (itself: as any machine)

    def test_its_own_job_tells_the_command_that_nobody_asked(self):
        seen = os.path.join(self.tmp, "seen")
        c = self.control("import os\nopen(%r, 'a').write(os.environ.get('KIWI_CONTROL_OWN', '-') + '\\n')\n"
                         "print('warning: gate-b is the only master left: skipped, nothing changed there (gate is not well "
                         "(its VPN server is not up); it gets its update when gate is back and well)')\nraise SystemExit(1)" % seen)
        c._write_waiting({"gate-b": {"since": 1, "tries": 0, "user": "admin", "action": "update"}})
        for _ in range(c.RETRIES + 2):                                          # look after look: left alone is no failed try
            c._retrying.clear()
            # (the job before is over a moment before the machine counts as free: a look in between starts nothing)
            new = eventually(lambda: c._apply_who_is_back({"gate": {"state": "ok"}, "gate-b": {"state": "ok"}}))
            eventually(lambda: c.job(new), lambda j: j["state"] not in ("waiting", "running"))
        self.assertEqual(c.waiting()["gate-b"]["tries"], 0)                     # it still waits for its update
        c.start("update", ["gate-b"], user="admin", wait=True)                  # a person's job: not marked
        with open(seen) as fh:
            self.assertEqual(fh.read().split(), ["1"] * (c.RETRIES + 2) + ["-"])
        # one master in use: as before
        c.fleet_info = lambda *a, **k: {"hosts": [{"name": "gate-b", "phase": "applied"}], "masters": [{"name": "gate-b"}]}
        c._retrying.clear()
        c._write_waiting({"gate-b": {"since": 1, "tries": 0, "user": "admin", "action": "apply"}})
        self.assertEqual(c.job(c._apply_who_is_back({"gate-b": {"state": "ok"}}))["hosts"], ["gate-b"])


if __name__ == "__main__":
    unittest.main()
