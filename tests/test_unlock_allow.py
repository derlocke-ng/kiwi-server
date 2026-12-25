"""The masters' login for Allow once (bootallow.py, docs/design/unlock-kit.md): an admin's phone asks the master itself while
the control node is one of the machines that wait at boot."""
import fcntl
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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_unlock_tunnel as tunnel  # noqa: E402
from test_kiwiserver import WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import bootallow, bootrelay, config, store, unlock  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PHONE = "ssh-ed25519 " + "A" * 60 + "phone111"
OTHER = "ssh-ed25519 " + "A" * 60 + "phone222"


class Login(tunnel.Tunnel):
    OLD, NEW, THIEF = "198.51.100.7", "198.51.33.20", "192.0.2.66"

    def setUp(self):
        super().setUp()
        self.f = self.network()
        write(self.f.resolve_path(unlock.CONTROLLER_KEYS), json.dumps({"lime": PHONE, "lemon": OTHER}))
        for n in ("damson",):
            self.boot_ssh(self.f, n, [])
        self.applied(self.f)


@unittest.skipUnless(have("awk") and have("sh") and have("timeout") and have("flock"), "awk, sh, timeout or flock missing")
class TestTheProgram(Login):
    """What a phone may ask for, run as the master runs it, with a gate that says what the test wants."""
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(dir=self.tmp)
        self.now = int(time.time())
        bootallow.set_may(self.f, ["lime", "lemon"])
        self.master = self.f.hosts["crumble"]
        bootrelay._update(self.f, lambda r: r["masters"]["crumble-b"].__setitem__("peer", "ssh-ed25519 AAAApeer"))
        for name, text in bootallow.files(self.master).items():
            write(self.at(name), text + "\n")
        write(self.at("facts"), "\n".join(bootallow.facts(self.master) + ["control plain"]) + "\n")     # (the control node: plain)
        self.lines = ["knock damson %s %d %d" % (self.NEW, self.now - 60, self.now - 5), "was damson " + self.OLD]
        write(self.at("machines"), "plain\tKEYplain=\ndamson\tKEYdamson=\nfar\tKEYfar=\n")
        # the gates: a list out of a file; an address one allows is on that list from then on, one it ends is not. And `ssh`
        # to the other master, whose program asks its gate; without `other` that one does not answer
        self.other = None
        for name, before in (("", '[ ! -e %(d)s/ends-not-here ] || [ "$1" != end ] || exit 1\n'), ("-b", '[ ! -e %(d)s/ends-not ] || [ "$1" != end ] || exit 1\n')):
            write(self.at("gate" + name), ('#!/bin/sh\necho "$*" >> %(d)s/asked%(n)s\n[ ! -e %(d)s/refuses ] || [ "$1" = list ] || { cat %(d)s/refuses >&2; exit 1; }\n' + before +
                                           '[ "$1" != allow ] || { echo "allowed $2 $3 %(now)d %(until)d" >> %(d)s/list%(n)s; [ ! -e %(d)s/meanwhile ] || cat %(d)s/meanwhile >> %(d)s/list-b; }\n'
                                           '[ "$1" != end ] || { grep -v "^allowed $2 " %(d)s/list%(n)s > %(d)s/list.new; mv %(d)s/list.new %(d)s/list%(n)s; }\ncat %(d)s/list%(n)s\n')
                  % {"d": self.d, "n": name, "now": self.now, "until": self.now + 1740})
            os.chmod(self.at("gate" + name), 0o755)
        self.stand_ins(self.d, ssh='echo "$*" >> %(d)s/ssh\n[ -e %(d)s/list-b ] || exit 255\nfor a; do r=$a; done\nexec %(d)s/gate-b $r\n' % {"d": self.d})
        text = bootallow.program().replace("/etc/ssh/kiwi-relay/machines", self.at("machines")).replace("/etc/ssh/kiwi-allow", self.d)
        write(self.at("program"), text.replace("/var/lib/kiwi-allow", self.at("kept")).replace(bootrelay.GATE_PATH, self.at("gate")).replace("/run/kiwi-allow", self.at("room"))
              .replace("export LC_ALL=C PATH=", "export LC_ALL=C; UNUSED="))

    def at(self, name):
        return os.path.join(self.d, name)

    def ask(self, request, who="lime"):
        """(it did what was asked, its answer)"""
        r = self.run_it(request, who)
        self.assertEqual(r.stdout.count("\n"), 1, r.stdout + r.stderr)                 # one line, always JSON
        return r.returncode == 0, json.loads(r.stdout)

    def run_it(self, request, who):
        write(self.at("list"), "".join(x + "\n" for x in ["now %d" % self.now] + self.lines))
        if self.other is not None:          # (its clock is 500 s ahead)
            write(self.at("list-b"), "".join(x + "\n" for x in ["now %d" % (self.now + 500)] + self.other))
        return subprocess.run(["sh", self.at("program"), who, request], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, PATH=self.at("bin") + ":" + os.environ["PATH"]))

    def asked(self, of=""):
        return tunnel.read(self.at("asked" + of)).splitlines() if os.path.exists(self.at("asked" + of)) else []

    def kept(self):
        p = os.path.join(self.at("kept"), "allowed")
        return tunnel.read(p).splitlines() if os.path.exists(p) else []

    def test_who_waits_and_what_speaks_for_it(self):
        ok, got = self.ask("dials")
        self.assertTrue(ok, got)
        self.assertEqual((got["master"], got["control"], got["silent"]), ("crumble", "", ["crumble-b"]))       # the other one was not asked
        x = got["addresses"][0]
        self.assertEqual((x["machine"], x["address"], x["near"], x["site"], x["was"]), ("damson", self.NEW, "range", [], [self.OLD]))
        self.assertEqual(x["words"], ["Same range as before: %s." % self.OLD])
        # the same judgement as kiwi-server's: another machine of its place on the VPN from elsewhere, the times without a clock
        self.lines.append("seen plain %s %d" % (self.OLD, self.now - 100))
        x = self.ask("dials")[1]["addresses"][0]
        self.assertEqual(x["wait"], {"machine": "plain", "address": self.OLD, "until": self.now + 81})
        self.assertIn("plain was on the VPN from %s a moment ago: it can be allowed in 2 minutes." % self.OLD, x["words"])
        self.lines[-1] = "seen plain %s %d" % (self.OLD, self.now - 9)
        self.assertEqual(self.ask("dials")[1]["addresses"][0]["site"], [{"machine": "plain", "address": self.OLD}])
        self.assertEqual(set(self.asked()), {"list"})

    def test_only_these_requests_in_this_form(self):
        for bad in ("", "list", "end damson", "cut", "dials x", "tunnel", "tunnel damson x", "allow damson", "allow damson %s x" % self.NEW, "allow  %s" % self.NEW,
                    "dials; id", "dials\n", "tunnel\tdamson", "dials\ntunnel damson", "tunnel $(id)", "tunnel `id`", "tunnel damson'", 'tunnel "damson"', "tunnel *", "tunnel d?mson",
                    "tunnel nobody", "tunnel .*", "allow damson 198.51.33.256", "allow damson 198.51.33", "allow damson 198.51.33.020", "allow damson 1.2.3.4.5",
                    "allow damson 2001:db8::1", "allow damson -1.2.3.4", "allow nobody %s" % self.NEW, "tunnel damson" + " " * 100, "-h", "--"):
            ok, got = self.ask(bad)
            self.assertFalse(ok, bad)
            self.assertEqual(list(got), ["error"], bad)
        for who in ("", "Lime", "lime;id", "../lime", "li me"):
            self.assertFalse(self.ask("dials", who)[0], who)
        self.assertEqual((self.asked(), self.kept()), ([], []))                         # nothing of it came as far as the gate

    def test_an_address_is_allowed_once_and_written_down(self):
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertTrue(ok, got)
        self.assertEqual(got, {"master": "crumble", "allowed": {"machine": "damson", "address": self.NEW, "until": self.now + 1740}, "silent": ["crumble-b"]})
        self.assertEqual(self.asked()[-1], "allow damson %s KEYplain=,KEYdamson=" % self.NEW)       # who stands where it stands, never `far`
        self.assertRegex(self.kept()[0], r"^\d+ lime damson %s$" % re.escape(self.NEW))
        self.lines.append("allowed damson %s %d %d" % (self.NEW, self.now, self.now + 900))
        ok, got = self.ask("allow damson " + self.NEW, "lemon")                          # again: its end stays, it is told once
        self.assertEqual((ok, got["allowed"]["until"], len(self.kept())), (True, self.now + 900, 1))

    def test_what_speaks_against_it_stops_it_here_too(self):
        def no(says):
            ok, got = self.ask("allow damson " + self.NEW)
            self.assertFalse(ok, got)
            self.assertIn(says, got["error"])
            self.assertNotIn("allow", " ".join(self.asked()))
            self.assertEqual(self.kept(), [])
            self.assertNotIn(self.OLD, got["error"])
        self.lines.append("seen plain %s %d" % (self.OLD, self.now - 9))
        write(self.at("facts"), "\n".join(bootallow.facts(self.master)) + "\n")         # (no control node in this network)
        no("damson: plain stands at the same place and is on the VPN from another address: nothing is allowed")
        self.lines[-1] = "seen plain %s %d" % (self.OLD, self.now - 100)
        no("a moment ago: allow it in 2 minutes")
        self.lines[-1] = "open damson %s" % self.NEW
        no("damson: crumble lets it in from there already")

    def test_the_control_node_is_the_one_that_allows_while_it_is_on_the_vpn(self):
        """The master sees it, whatever the phone believes. The control node (plain) may even be at the new address."""
        self.lines.append("seen plain %s %d" % (self.NEW, self.now - 170))
        self.assertEqual(self.ask("dials")[1]["control"], "plain")
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertFalse(ok)
        self.assertIn("the control node (plain) is on the VPN, or was a moment ago: allow it there", got["error"])
        self.assertEqual(self.kept(), [])
        self.lines[-1] = "seen plain %s %d" % (self.NEW, self.now - 200)
        self.assertEqual(self.ask("dials")[1]["control"], "")
        self.assertTrue(self.ask("allow damson " + self.NEW)[0])

    def test_both_masters_are_asked_and_judged_as_one(self):
        self.other = ["knock damson %s %d %d" % (self.NEW, self.now + 400, self.now + 498), "seen plain %s %d" % (self.OLD, self.now + 491)]
        ok, got = self.ask("dials")
        self.assertEqual((ok, got["silent"]), (True, []))
        x = got["addresses"][0]
        self.assertEqual((x["masters"], x["site"]), (["crumble", "crumble-b"], [{"machine": "plain", "address": self.OLD}]))
        self.assertLessEqual(abs(x["last"] - (self.now - 2)), 20)                       # by this master's clock
        # the control node (plain) is on the VPN at the other master alone: it allows, not this one
        self.assertEqual(got["control"], "plain")
        self.assertIn("allow it there", self.ask("allow damson " + self.NEW)[1]["error"])
        said = tunnel.read(self.at("ssh")).splitlines()[0]
        for part in ("StrictHostKeyChecking=yes", "HostKeyAlias=crumble-b", "BatchMode=yes", "UserKnownHostsFile=%s/peer_hosts" % self.d, "kiwi-allow@203.0.113.20 list"):
            self.assertIn(part, said)

    def test_a_silent_master_is_named_and_stops_nobody(self):
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got["silent"]), (True, ["crumble-b"]))
        # unless this one allowed another address before: the silent one may still let that in
        self.lines.append("allowed damson %s %d %d" % (self.THIEF, self.now - 60, self.now + 600))
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertFalse(ok)
        self.assertRegex(got["error"], "^crumble-b does not answer and may let damson in from the address allowed before: allow another one in 1[01] minutes$")
        self.assertEqual(len(self.kept()), 1)

    def test_one_address_at_a_time_over_both(self):
        self.other = ["allowed damson %s %d %d" % (self.THIEF, self.now + 440, self.now + 2000)]
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got.get("silent")), (True, []), got)
        self.assertIn("end damson", self.asked("-b"))                                   # taken back there first
        self.assertNotIn("allow", " ".join(self.asked("-b")))                           # and never allowed there
        # it does not end it: nothing is allowed here
        write(self.at("ends-not"), "")
        before = len(self.kept())
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got), (False, {"error": "crumble-b lets damson in from another address and did not end that: try again"}))
        self.assertEqual((len(self.kept()), self.asked()[-1].split()[0]), (before, "check"))        # (would it be allowed here: no more than that)
        # and it says that it is not done with it: the next try asks for its end again
        self.other = ["ending damson %s %d %d" % (self.THIEF, self.now + 440, self.now + 2000)]
        self.assertEqual(self.ask("allow damson " + self.NEW), (ok, got))
        self.assertEqual([(x["address"], x["masters"]) for x in self.ask("dials")[1]["allowed"]], [(self.THIEF, ["crumble-b"])])
        os.remove(self.at("ends-not"))
        self.other = ["ending damson %s %d %d" % (self.NEW, self.now + 440, self.now + 2000)]        # (the same address: no other one)
        self.assertTrue(self.ask("allow damson " + self.NEW)[0])

    def test_an_address_the_other_master_knows_is_allowed_here(self):
        """The phone's VPN goes through this one: through the other one it does not reach damson."""
        self.other = ["open damson " + self.NEW]
        x = self.ask("dials")[1]["addresses"][0]
        self.assertEqual((x["masters"], x["let"]), (["crumble"], ["crumble-b"]))
        self.assertIn("crumble-b lets it in from there already: allowed here, it answers through crumble too.", x["words"])
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got["master"]), (True, "crumble"), got)
        self.lines = ["open damson " + self.NEW]                                         # and where this one knows it: nothing to allow
        self.assertEqual(self.ask("dials")[1]["addresses"], [])
        # typed, on no list here: the gate looks whether its key comes from there
        self.lines = []
        self.other = ["open damson " + self.THIEF]
        self.assertTrue(self.ask("allow damson " + self.THIEF)[0])

    def test_one_that_is_not_allowed_takes_nothing_away_at_the_other_master(self):
        self.other = ["allowed damson %s %d %d" % (self.THIEF, self.now + 440, self.now + 2000)]
        write(self.at("refuses"), "damson does not dial from this address now\n")
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got), (False, {"error": "damson: not allowed, the address allowed before stays: damson does not dial from this address now"}))
        self.assertEqual((set(self.asked("-b")), self.kept()), ({"list"}, []))

    def test_a_masters_own_address_and_the_asked_master_itself_are_no_question(self):
        self.other = ["allowed damson 203.0.113.20 %d %d" % (self.now + 440, self.now + 2000)]          # (whatever the other one let in)
        for request in ("allow damson 203.0.113.20", "allow crumble " + self.NEW):                      # (crumble answers: it does not wait)
            self.assertEqual(self.ask(request), (False, {"error": "%s: its masters know this address already" % request.split()[1]}))
        self.assertEqual((set(self.asked()), set(self.asked("-b")), self.kept()), ({"list"}, {"list"}, []))

    def test_two_at_the_same_time_and_neither_counts(self):
        self.other = []
        write(self.at("meanwhile"), "allowed damson %s %d %d\n" % (self.THIEF, self.now + 499, self.now + 2200))
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got), (False, {"error": "damson: another address was allowed at crumble-b at the same time: look again"}))
        self.assertEqual(self.asked()[-1], "end damson")
        self.assertEqual(self.kept(), [])
        # its own does not end: that is said, and who allowed it stays written down
        write(self.at("ends-not-here"), "")
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertEqual((ok, got), (False, {"error": "damson: another address was allowed at crumble-b at the same time, and crumble did not end this one: try again"}))
        self.assertEqual([x.split(" ", 1)[1] for x in self.kept()], ["lime damson " + self.NEW])

    def test_what_another_master_may_ask(self):
        r = self.run_it("list", "@crumble-b")
        self.assertEqual((r.returncode, r.stdout.splitlines()), (0, ["now %d" % self.now] + self.lines))
        self.assertEqual(self.run_it("end damson", "@crumble-b").returncode, 0)
        self.assertEqual(self.asked(), ["list", "end damson"])
        for bad in ("allow damson " + self.NEW, "dials", "tunnel damson", "cut", "watch", "end", "end nobody", "end damson x", "list x", "end damson;id"):
            self.assertEqual(self.run_it(bad, "@crumble-b").returncode, 1, bad)
        for bad in ("list", "end damson"):                                              # and a phone may not ask that
            self.assertEqual(self.run_it(bad, "lime").returncode, 1, bad)
        self.assertEqual(self.asked(), ["list", "end damson"])

    def test_so_many_requests_at_a_time(self):
        os.makedirs(self.at("kept"))
        held = [open(os.path.join(self.at("kept"), "at.%d" % (n + 1)), "w") for n in range(bootallow.AT_ONCE)]
        for fh in held:
            fcntl.flock(fh, fcntl.LOCK_EX)
        self.assertEqual(self.ask("dials"), (False, {"error": "4 requests run already: try again"}))
        self.assertEqual(self.run_it("list", "@crumble-b").returncode, 0)                # another master is not held up by phones
        held[2].close()
        self.assertTrue(self.ask("dials")[0])

    def test_a_connection_that_is_open_when_its_key_goes_may_ask_no_more(self):
        self.assertTrue(self.ask("dials")[0])
        bootallow.set_may(self.f, ["lemon"])
        write(self.at("keys"), bootallow.files(self.master)["keys"] + "\n")
        self.assertEqual(self.ask("allow damson " + self.NEW), (False, {"error": "this controller may not allow an address any more"}))
        self.assertFalse(self.ask("dials", "lem")[0])                                   # (a part of a name is no name)
        self.assertTrue(self.ask("dials", "lemon")[0])
        write(self.at("peers"), "\n")
        self.assertEqual(self.run_it("end damson", "@crumble-b").returncode, 1)
        self.assertNotIn("end damson", self.asked())

    def test_a_refusal_of_the_gate_is_said_and_not_written_down(self):
        write(self.at("refuses"), 'damson does not dial from this "address" now\n')
        ok, got = self.ask("allow damson 203.0.113.50")
        self.assertEqual((ok, got), (False, {"error": "damson: damson does not dial from this address now"}))
        self.assertEqual(self.kept(), [])

    def test_so_many_are_written_down_and_no_more(self):
        write(os.path.join(self.at("kept"), "allowed"), "1 lime damson 192.0.2.1\n" * bootallow.KEPT)
        ok, got = self.ask("allow damson " + self.NEW)
        self.assertFalse(ok)
        self.assertIn("the control node has to take them first", got["error"])
        self.assertEqual(len(self.kept()), bootallow.KEPT)
        self.assertNotIn("allow", " ".join(self.asked()))

    def test_may_the_password_go_through_this_master_now(self):
        self.assertEqual(self.ask("tunnel damson"), (True, {"master": "crumble", "safe": False, "why": "no master says where its unlock tunnel comes from"}))
        self.lines.append("up damson %s 0" % self.NEW)
        self.assertEqual(self.ask("tunnel damson"), (True, {"master": "crumble", "safe": True, "why": ""}))
        self.lines.append("wrong damson")
        ok, got = self.ask("tunnel damson")
        self.assertEqual((got["safe"], got["why"]), (False, "its unlock tunnel at crumble comes from an address that is not allowed"))
        # the same words as a computer has them (bootrelay.tunnel_doubt)
        with mock.patch.object(bootrelay, "_ask_gate", lambda m, args, run=None: "now %d\nwrong damson\n" % self.now):
            self.assertEqual(bootrelay.tunnel_doubt(self.f.hosts["damson"], master="crumble"), got["why"])


    def test_what_was_written_down_is_read_and_taken_away_once_it_is_in_the_log(self):
        bootrelay._update(self.f, lambda r: r["masters"]["crumble"].__setitem__("allow", "x"))      # it has the login
        for ip in (self.NEW, "203.0.113.50"):
            self.assertTrue(self.ask("allow damson " + ip)[0])
        write(os.path.join(self.at("kept"), "allowed"), "\n".join(self.kept() + ["%d lime gone 192.0.2.1" % self.now, "what is this"]) + "\n")

        def run(tgt, script, data=None, **kw):
            self.assertEqual(tgt, "crumble")                                            # the other one never had it
            r = subprocess.run(["sh", "-c", script.replace("/var/lib/kiwi-allow", self.at("kept"))], capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout
        with mock.patch.object(bootallow.remote, "answering", lambda m: m.name):
            got, left = bootallow.log(self.f, run=run)
            self.assertEqual((left, [e["line"] for e in got]), ({}, [1, 2, 3, 4]))
            self.assertEqual({k: got[0][k] for k in ("controller", "machine", "address", "master")},
                             {"controller": "lime", "machine": "damson", "address": self.NEW, "master": "crumble"})
            self.assertEqual([bool(e.get("time")) for e in got], [True, True, False, False])        # a machine that is gone, a broken line
            self.assertEqual(len(self.kept()), 4)                                       # read, and still there
            write(os.path.join(self.at("kept"), "allowed"), "\n".join(self.kept() + ["%d lime damson 192.0.2.9" % self.now]) + "\n")
            bootallow.log(self.f, {"crumble": 4}, run)
            self.assertEqual(self.kept(), ["%d lime damson 192.0.2.9" % self.now])      # one that came meanwhile stays
        with mock.patch.object(bootallow.remote, "answering", lambda m: None):
            self.assertEqual(bootallow.log(self.f, run=run), ([], {"crumble": "crumble does not answer"}))


@unittest.skipUnless(have("mawk"), "mawk not installed")
class TestTheProgramOnDebian(TestTheProgram):
    AWK = "mawk"


class TestWhoMayUseIt(Login):
    def test_admins_phones_alone_each_with_its_one_program(self):
        self.assertEqual(bootallow.may(self.f), {})
        self.assertEqual(bootallow.wanted(self.f.hosts["crumble"]), "")                 # nobody: no login on the masters
        self.assertTrue(bootallow.set_may(self.f, ["lime", "no-key"]))
        self.assertFalse(bootallow.set_may(self.f, ["lime"]))
        lines = bootallow.key_lines(self.f)
        self.assertEqual(lines, ['restrict,command="exec sudo -n /usr/local/sbin/kiwi-allow lime \\"$SSH_ORIGINAL_COMMAND\\"" %s kiwi-allow-lime' % PHONE])
        # another key at the boot systems, or none any more: out, before the control node wrote it down anew
        write(self.f.resolve_path(unlock.CONTROLLER_KEYS), json.dumps({"lime": OTHER}))
        self.assertEqual(bootallow.may(self.f), {})

    def test_a_master_that_was_silent_is_behind_until_it_has_it(self):
        bootallow.set_may(self.f, ["lime"])
        self.assertEqual([m.name for m in bootallow.behind(self.f)], ["crumble", "crumble-b"])
        up, ran = {"crumble"}, []

        def run(tgt, script, data=None, **kw):
            ran.append((tgt, data.decode()))
            return b"allow 1\n"
        with mock.patch.object(bootallow.remote, "answering", lambda m: m.name if m.name in up else None):
            self.assertEqual(bootallow.follow(self.f, run), (["crumble"], {"crumble-b": "crumble-b does not answer"}))
            self.assertEqual([m.name for m in bootallow.behind(self.f)], ["crumble-b"])
            up.add("crumble-b")
            # (one whose side of the unlock tunnels is not there has no login, whatever it answers)
            self.assertEqual(bootallow.follow(self.f, lambda *a, **k: b"allow none\n"), ([], {"crumble-b": "crumble-b: the login for Allow once was not set up"}))
            self.assertEqual(bootallow.follow(self.f, run), (["crumble-b"], {}))
            self.assertEqual(bootallow.follow(self.f, run), ([], {}))
            # the controller removed: both at once, with no key in what they get
            unlock.set_controller_key(self.f, "lime", None)
            self.assertEqual(bootallow.follow(self.f, run), (["crumble", "crumble-b"], {}))
        self.assertIn(PHONE, ran[0][1])
        self.assertNotIn("kiwi-allow-lime", ran[-1][1])
        self.assertEqual(bootallow.behind(self.f), [])
        # a master's next set-up keeps what is on record of it
        bootallow.set_may(self.f, [])
        self.applied(self.f)
        self.assertEqual(bootallow.behind(self.f), [])

    def test_a_master_whose_answer_was_lost_is_visited_again(self):
        """A phone is added, a master takes its key, the answer is lost, and the phone is removed: what is wanted is what was on
        record before, and the removed phone's key is on the master."""
        bootallow.set_may(self.f, ["lime"])
        ran, saved, lost = [], [], []

        def unsure():
            return [n for n, r in sorted(bootrelay._record(self.f)["masters"].items()) if r.get("unsure")]

        def run(tgt, script, data=None, **kw):
            ran.append((tgt, data.decode()))
            self.assertIn(tgt, saved[-1])                                               # written down and saved before anything changes
            with open(os.path.join(self.f.resolve_path(bootrelay.LOCKS), tgt, ".kiwi-lock")) as fh, self.assertRaises(BlockingIOError):
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)                  # one set-up of a master at a time
            if lost:
                raise KiwiError("the connection was lost")
            return b"allow 1\n"
        with mock.patch.object(bootallow.remote, "answering", lambda m: m.name), mock.patch.object(store.Store, "sync", lambda st: saved.append(unsure())):
            self.assertEqual(bootallow.follow(self.f, run), (["crumble", "crumble-b"], {}))
            self.assertEqual((bootallow.behind(self.f), unsure()), ([], []))
            bootallow.set_may(self.f, ["lemon", "lime"])
            lost.append(1)
            self.assertEqual(sorted(bootallow.follow(self.f, run)[1]), ["crumble", "crumble-b"])
            self.assertIn(OTHER, ran[-1][1])
            lost.clear()
            bootallow.set_may(self.f, ["lime"])                                         # as it is on record
            self.applied(self.f)                                                        # (a master's own apply in between knows no more)
            self.assertEqual([m.name for m in bootallow.behind(self.f)], ["crumble", "crumble-b"])
            ran.clear()
            self.assertEqual(bootallow.follow(self.f, run), (["crumble", "crumble-b"], {}))
            self.assertEqual([(tgt, OTHER in data) for tgt, data in ran], [("crumble", False), ("crumble-b", False)])
            self.assertEqual((bootallow.behind(self.f), unsure()), ([], []))
            # nobody may use it any more, and that answer is lost
            bootallow.set_may(self.f, [])
            lost.append(1)
            bootallow.follow(self.f, run)
            self.assertEqual([m.name for m in bootallow.behind(self.f)], ["crumble", "crumble-b"])

    def test_a_key_that_goes_takes_its_open_connections_with_it(self):
        """SETUP as the master runs it, with stand-ins for what it calls. A connection says its name, not its key: one of an
        old key would go on under a name that is used again."""
        d, master = tempfile.mkdtemp(dir=self.tmp), self.f.hosts["crumble"]
        os.makedirs(os.path.join(d, "etc", "ssh", "kiwi-relay"))
        ended, breaks = os.path.join(d, "ended"), os.path.join(d, "breaks")
        env = self.stand_ins(d, id="exit 0\n", usermod="exit 0\n", getent="echo 'kiwi-allow:*:19000::::::'\n", chgrp="exit 0\n", sleep="exit 0\n", sudo="exit 0\n", visudo="exit 0\n",
                             install='for a; do last=$a; done\n[ "$1" = -d ] && exec mkdir -p "$last"\nexec cp "$3" "$last"\n',
                             **{"ssh-keygen": 'for a; do last=$a; done\necho x > "$last"\necho "ssh-ed25519 AAAAmine kiwi-allow" > "$last.pub"\n',
                                "pkill": 'echo "$*" >> %s\n[ ! -e %s ] || { rm %s; kill -9 $PPID; }\n' % (ended, breaks, breaks)})

        def run(tgt, script, data=None, **kw):
            for a in ("/etc/ssh/", "/etc/sudoers.d", "/usr/local/sbin/", "/run/kiwi-allow"):
                script = script.replace(a, d + a)
            r = subprocess.run(["sh", "-c", script], input=data, capture_output=True, env=env, timeout=60)
            if r.returncode:
                raise KiwiError("broken off: %s" % r.stderr.decode())
            return r.stdout

        def after(phones, peer=None):
            """How often the login's connections were ended by a set-up with these phones."""
            if peer:
                bootrelay._update(self.f, lambda rec: rec["masters"]["crumble-b"].__setitem__("peer", "ssh-ed25519 " + peer))
            write(self.f.resolve_path(unlock.CONTROLLER_KEYS), json.dumps(phones))
            bootallow.set_may(self.f, list(phones))
            write(ended, "")
            bootallow.setup(master, "crumble", run)
            self.assertEqual(set(tunnel.read(ended).splitlines()) - {"-KILL -u kiwi-allow"}, set())
            return len(tunnel.read(ended).splitlines())
        for name in ("run", "usr/local/sbin", "etc/sudoers.d"):
            os.makedirs(os.path.join(d, name))
        self.assertEqual([after({"lime": PHONE}), after({"lime": PHONE}), after({"lemon": OTHER, "lime": PHONE})], [0, 0, 0])     # nobody lost anything
        self.assertEqual(tunnel.read(os.path.join(d, "etc/ssh/kiwi-allow/keys")).splitlines(), bootallow.key_lines(self.f))
        self.assertEqual(after({"lemon": OTHER, "lime": PHONE.replace("phone111", "phone333")}), 2)       # the same name with another key
        self.assertEqual((after({"lime": PHONE}), after({"lime": PHONE})), (2, 0))                        # a phone that went
        self.assertEqual([after({"lime": PHONE}, "AAAApeer1"), after({"lime": PHONE}, "AAAApeer2"), after({"lime": PHONE})], [0, 2, 0])      # another master's
        # broken off after the new keys were there and before the old ones' connections ended: the next one does it
        write(breaks, "")
        with self.assertRaisesRegex(KiwiError, "broken off"):
            after({"lemon": OTHER})
        self.assertNotIn(PHONE, tunnel.read(os.path.join(d, "etc/ssh/kiwi-allow/keys")))
        self.assertEqual((after({"lemon": OTHER}), after({"lemon": OTHER})), (2, 0))
        self.assertEqual(after({}), 1)                                                                    # nobody left: the login goes
        self.assertFalse(os.path.exists(os.path.join(d, "etc/ssh/kiwi-allow")))

    def test_the_masters_let_each_other_in_for_that_alone(self):
        bootallow.set_may(self.f, ["lime"])
        keys = {"crumble": tunnel.RELAY_KEY, "crumble-b": tunnel.RELAY_KEY.replace("AAAAC3", "AAAAC4", 1)}
        ran = []

        def run(tgt, script, data=None, **kw):
            ran.append(tgt)
            return ("peer %s\nallow 1\n" % " ".join(keys[tgt].split()[:2])).encode()
        with mock.patch.object(bootallow.remote, "answering", lambda m: m.name):
            self.assertEqual(bootallow.follow(self.f, run), (["crumble", "crumble-b"], {}))
        self.assertLessEqual(len(ran), 4)
        self.assertEqual(bootallow.behind(self.f), [])                                  # each one's key is at the other, in one go
        got = bootallow.files(self.f.hosts["crumble"])
        self.assertEqual(got["peers"], 'restrict,from="203.0.113.20",command="exec sudo -n /usr/local/sbin/kiwi-allow @crumble-b \\"$SSH_ORIGINAL_COMMAND\\"" %s kiwi-allow-at-crumble-b'
                         % " ".join(keys["crumble-b"].split()[:2]))
        self.assertEqual(got["peer_hosts"], "crumble-b " + tunnel.SPARE_KEY)
        self.assertIn("peer crumble-b 203.0.113.20 22", got["facts"])
        self.assertNotIn(PHONE, got["peers"])                                           # no phone at the public SSH
        self.assertNotIn("kiwi-allow-at", got["keys"])

    def test_a_place_no_machine_can_have(self):
        self.assertEqual(bootallow.address(self.f), "10.8.248.15")
        self.assertNotIn(bootallow.PORT, bootrelay.ports(self.f).values())
        self.assertNotIn(bootallow.address(self.f), [a for a, _n in bootrelay.boot_records(self.f)])
        many = [self.f.hosts["crumble"]] * 20
        with mock.patch.object(bootrelay, "_masters", lambda f: many):
            self.assertNotIn(bootallow.PORT, bootrelay.ports(self.f).values())
        self.assertIn(bootallow.PORT, bootrelay.ports_on(self.f.hosts["crumble"]))
        lo, hi = map(int, bootrelay.PORTS.split("-"))
        self.assertTrue(lo <= bootallow.PORT <= hi)                                     # the firewall table keeps it for the VPN server

    def test_the_kit_names_each_master_with_its_host_key(self):
        bootallow.set_may(self.f, ["lime"])
        self.assertIsNone(bootallow.kit(self.f, "lime"))                                # no master has it yet
        with mock.patch.object(bootallow.remote, "answering", lambda m: m.name):
            bootallow.follow(self.f, lambda *a, **k: b"allow 1\n")
        got = bootallow.kit(self.f, "lime")
        self.assertEqual((got["address"], got["port"], got["user"], [m["name"] for m in got["masters"]]),
                         (bootallow.address(self.f), 22, "kiwi-allow", ["crumble", "crumble-b"]))
        self.assertEqual([m["host_key"] for m in got["masters"]], [tunnel.MASTER_KEY, tunnel.SPARE_KEY])
        self.assertIsNone(bootallow.kit(self.f, "lemon"))                               # no admin's
        before = unlock.kit(self.f, "lime")
        self.assertEqual(before["allow"], got)
        bootrelay._update(self.f, lambda rec: rec["masters"]["crumble-b"].__setitem__("host_key", tunnel.RELAY_KEY))      # installed anew
        self.assertNotEqual(unlock.kit(self.f, "lime")["sum"], before["sum"])           # the phone gets a new kit

    @unittest.skipUnless(have("visudo") or have("shellcheck"), "visudo and shellcheck missing")
    def test_the_scripts_are_clean(self):
        for name, text in (("program", bootallow.program()), ("setup", "#!/bin/sh\n" + bootallow.SETUP)):
            p = os.path.join(self.tmp, name + ".sh")
            write(p, text)
            self.assertEqual(subprocess.run(["sh", "-n", p], capture_output=True).returncode, 0, name)
            if have("shellcheck"):
                r = subprocess.run(["shellcheck", "-S", "warning", "-s", "sh", p], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, name + ": " + r.stdout)
            self.assertNotRegex(text, r"@[A-Z_]+@(?!\|)")

    @unittest.skipUnless(os.path.exists("/usr/sbin/sshd") and have("ssh-keygen"), "no sshd here")
    def test_the_phones_keys_count_at_the_stack_address_alone(self):
        key, p = os.path.join(self.tmp, "host"), os.path.join(self.tmp, "sshd_config")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        write(p, "HostKey %s\nPasswordAuthentication yes\n%s" % (key, bootrelay.MATCH.replace("@LISTEN@", "172.64.0.1")))

        def said(user, laddr):
            r = subprocess.run(["/usr/sbin/sshd", "-T", "-f", p, "-C", "user=%s,host=x,addr=172.64.0.2,laddr=%s" % (user, laddr)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return dict(ln.split(None, 1) for ln in r.stdout.splitlines() if " " in ln)
        for laddr, keys in (("172.64.0.1", "keys"), ("203.0.113.10", "peers"), ("10.8.0.1", "peers")):
            got = said("kiwi-allow", laddr)
            self.assertEqual(got["authorizedkeysfile"], "/etc/ssh/kiwi-allow/" + keys)
            self.assertEqual([got[k] for k in ("disableforwarding", "permittty", "maxsessions", "authenticationmethods", "passwordauthentication", "trustedusercakeys", "unusedconnectiontimeout")],
                             ["yes", "no", "1", "publickey", "no", "none", "20"])
        self.assertNotIn("kiwi-allow", said("core", "172.64.0.1")["authorizedkeysfile"])            # nobody else is touched by it


KIWI = """import json, os, sys
a = sys.argv[1:]
if "--porcelain" not in a or a[0] != "unlock": sys.exit(1)
open(%r, "a").write(" ".join(a[2:]) + "\\n")
if "--allow-log" in a:
    print(json.dumps({"entries": [] if a[-1] != "--allow-log" else json.load(open(%r)), "left": {}}))
else: print(json.dumps({"done": ["m1"], "left": {"m2": "m2 does not answer"}}))
"""


@unittest.skipUnless(_have_web(), "fastapi missing")
class TestTheControlNode(WebBase):
    def setUp(self):
        super().setUp()
        self.c.look = lambda: None
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.book, self.log = os.path.join(self.tmp, "asked"), os.path.join(self.tmp, "log.json")
        write(self.log, "[]")
        self.c.kiwi = [sys.executable, "-c", KIWI % (self.book, self.log)]
        self.now = time.time()
        self.c.clock = lambda: self.now
        for name, what in ((bootrelay, "carriers"), (bootallow, "behind")):
            p = mock.patch.object(name, what, lambda f: ["m1", "m2"])
            p.start()
            self.addCleanup(p.stop)

    def asked(self):
        return tunnel.read(self.book).splitlines() if os.path.exists(self.book) else []

    def test_the_masters_follow_who_is_an_admin(self):
        fleet = config.Fleet.load(self.c.fleet_path)
        write(fleet.resolve_path(unlock.CONTROLLER_KEYS), json.dumps({"pixel": PHONE, "tablet": OTHER, "gone": OTHER}))
        role = {"pixel": "admin", "tablet": "operator", "gone": "admin"}
        with mock.patch.object(self.c, "controllers", lambda: [("pixel", "k"), ("tablet", "k")]), \
                mock.patch.object(self.c, "role_of", lambda who, controller=False, watch=False, kept=False: role[who]):
            self.c.allow_follow(wait=True)
            self.assertEqual(bootallow.may(fleet), {"pixel": PHONE})
            self.assertEqual(self.asked(), ["--allow-logins --porcelain"])
            self.assertEqual([e["hosts"] for e in self.c.audit_tail(9) if "who may allow a new address" in e["what"]], [["m2"], ["m1"]])
            self.c.allow_follow(wait=True)                                              # the silent one: a minute later, said once
            self.assertEqual(len(self.asked()), 1)
            self.now += 61
            self.c.allow_follow(wait=True)
            self.assertEqual(len(self.asked()), 2)
            self.assertEqual(len([e for e in self.c.audit_tail(9) if "did not answer" in e["what"]]), 1)
            role["pixel"] = "operator"                                                  # no admin any more: at once
            self.c.allow_follow(wait=True)
            self.assertEqual((bootallow.may(fleet), len(self.asked())), ({}, 3))
            # what the masters judge by changed, not who may: told to them, and no line of the audit log
            self.c._allow_news, before = False, len(self.c.audit_tail(99))
            self.now += 61
            self.c.allow_follow(wait=True)
            self.assertEqual((len(self.asked()), len(self.c.audit_tail(99))), (4, before))

    def test_who_is_an_admin_is_not_written_into_data_that_a_push_replaces(self):
        fleet = config.Fleet.load(self.c.fleet_path)
        write(fleet.resolve_path(unlock.CONTROLLER_KEYS), json.dumps({"pixel": PHONE}))
        with mock.patch.object(self.c, "controllers", lambda: [("pixel", "k")]), \
                mock.patch.object(self.c, "role_of", lambda who, **k: "admin"):
            with mock.patch.object(self.c, "_pushed", lambda: True):
                self.c.allow_follow(wait=True)
            self.assertEqual((bootallow.may(fleet), self.asked()), ({}, []))        # (the next tick, once it is taken)
            with mock.patch.object(self.c.store, "sync", side_effect=OSError(28, "No space left on device")), self.assertRaises(OSError):
                self.c.allow_follow(wait=True)
            self.assertIn("No space left", self.c.unsaved()["text"])
            self.c.save_again()
            self.assertIsNone(self.c.unsaved())
            self.c.allow_follow(wait=True)
        self.assertEqual((bootallow.may(fleet), self.asked()), ({"pixel": PHONE}, ["--allow-logins --porcelain"]))

    def test_who_allowed_what_at_a_master_gets_into_the_audit_log_once(self):
        self.c.allow_log_tick(wait=True)
        self.assertEqual(self.asked(), [])                                              # no master has the login: none is asked
        bootrelay._update(config.Fleet.load(self.c.fleet_path), lambda r: r["masters"].__setitem__("m1", {"allow": "x"}))
        at = int(self.now) - 7200
        write(self.log, json.dumps([{"master": "m1", "line": 1, "time": at, "controller": "pixel", "machine": "damson", "address": "198.51.33.20"}, {"master": "m1", "line": 2}]))
        self.c.allow_log_tick(wait=True)
        self.assertEqual(self.asked(), ["--porcelain --allow-log", "--porcelain --allow-log m1=2"])
        e, = [e for e in self.c.audit_tail(9, addresses=True) if e["what"] == "address-allow"]
        self.assertEqual((e["user"], e["hosts"], e["allowed_address"], e["way"]), ("pixel", ["damson"], "198.51.33.20", "m1"))
        self.assertEqual(time.mktime(time.strptime(e["when"][:19], "%Y-%m-%dT%H:%M:%S")), at)
        self.assertNotIn("198.51.33.20", json.dumps(self.c.audit_tail(9)))              # for admins alone
        self.now += 3500
        self.c.allow_log_tick(wait=True)
        self.assertEqual(len(self.asked()), 2)


if __name__ == "__main__":
    unittest.main()
