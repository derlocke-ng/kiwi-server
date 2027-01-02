"""A desktop at home (docs/design/pc-at-home.md; backlog 389): the site's node is the other end of its VPN there, found by its
WireGuard handshake; the masters get their tickets and are the other end again when it leaves or the node is silent; the other nodes
there become peers for their one address. tests/drills/pc-at-home.py proves it with real WireGuard, and counts what leaves past it."""
import hashlib
import json
import os
import re
import time
import unittest

import desktop_keys
import test_auto_connect as lab
from kiwiserver import clientagent

GATE, GATE_B = "Z2F0ZQ==", "Z2F0ZS1i"                       # the masters' peers, one in each connection
MANGO, LIME, KUMQUAT = "bWFuZ28=", "bGltZQ==", "a3VtcXVhdA=="
G = "10.10.0.30"                                            # mango, home's gateway node
GATEWAY = "mango %s cHNrMA== %s,10.11.0.30 192.168.1.30:51830 192.168.1.1\n" % (MANGO, G)
ELSEWHERE = "papaya cGFwYXlh cHNrOQ== 10.10.0.60 192.168.7.30:51830 192.168.7.1\n"
OTHERS = "kumquat %s cHNrMg== 10.10.0.7 192.168.1.21:51830\nlime %s cHNrMQ== 10.10.0.5,10.11.0.5 192.168.1.20:51830\n" % (KUMQUAT, LIME)
# WireGuard: each interface's peers in T/wg.INTERFACE, by the kernel's rules: a peer that is made anew has no handshake, a range
# belongs to one peer. A node shakes hands when its key is in T/there and it has an endpoint
WG = r'''#!/usr/bin/env python3
import json, os, sys, time
a, T = sys.argv[1:], "T"
open(T + "/wg", "a").write("wg " + " ".join("PSK" if a[i - 1] == "preshared-key" else x for i, x in enumerate(a)) + "\n")
path = "%s/wg.%s" % (T, a[1])
peers = json.load(open(path)) if os.path.exists(path) else {}
if a[0] == "show" and a[2] == "fwmark":
    print("off" if os.path.exists(T + "/no-mark") else "0x51820"); sys.exit()
if a[0] == "show":
    print("secret public 1 off".replace(" ", "\t"))
    for k, p in peers.items():
        print("\t".join([k, p.get("psk") or "(none)", p.get("ep") or "(none)", ",".join(p["ips"]) or "(none)", str(p["hs"]), "92", "148", str(p.get("ka") or "off")]))
    sys.exit()
there, i, key = open(T + "/there").read().split() if os.path.exists(T + "/there") else [], 2, None
while i < len(a):
    if a[i] == "peer":
        key = a[i + 1]; i += 2
        if a[i:i + 1] == ["remove"]: peers.pop(key, None); i += 1
        else: peers.setdefault(key, {"ips": [], "hs": 0})
        continue
    p, v = peers[key], a[i + 1]
    if a[i] == "preshared-key": p["psk"] = open(v).read().strip()
    elif a[i] == "endpoint": p["ep"] = v
    elif a[i] == "persistent-keepalive": p["ka"] = int(v)
    elif a[i] == "allowed-ips":
        p["ips"] = [x for x in v.split(",") if x]
        for k, q in peers.items():
            if k != key: q["ips"] = [x for x in q["ips"] if x not in p["ips"]]
    if key in there and p.get("ka"): p["hs"] = int(time.time())
    i += 2
json.dump(peers, open(path + ".new", "w")); os.replace(path + ".new", path)
'''
NFT = 'echo "nft $*" >> T/nft; case "$*" in "-f -") cat >> T/nft-in ;; esac\n'
HAND = "timeout 2 bash -c 'exec 8<>\"/dev/tcp/$1/51826\" && printf \"%s\\n\" \"$2\" >&8 && IFS= read -r x <&8 && printf \"%s\\n\" \"$x\"' _ "


def on_link(net, mask="00FFFFFF", dev="enp1s0"):
    return "%s\t%s\t00000000\t0001\t0\t0\t100\t%s\t0\t0\t0\n" % (dev, "".join("%02X" % int(x) for x in reversed(net.split("."))), mask)


class AtHome(lab.Harness):
    mode = "network"

    def setUp(self):
        super().setUp()
        self.w("bin/wg", WG.replace('T = sys.argv[1:], "T"', 'T = sys.argv[1:], "%s"' % self.t), 0o755)
        self.w("bin/nft", "#!/bin/bash\n" + NFT.replace("T/", self.t + "/"), 0o755)
        # (T/anew: a master that started anew answers through the node once it has the ticket)
        self.w("bin/hand-over", '#!/bin/bash\necho "$*" >> T/handed; if [ -e T/anew ]; then rm T/anew T/silent; fi; if [ -e "T/says.$1" ]; then cat "T/says.$1"; else echo "ok 3580"; fi\n'.replace("T/", self.t + "/"), 0o755)
        self.w("bin/curl", "#!/bin/bash\n" + lab.STUBS["curl"].replace(
            "  */api/client/ca)", '  */api/client/near) cp T/named "$o"; printf "HTTP/2 200\\r\\nX-Kiwi-Sign: %s\\r\\n" "$(cat T/named.sign)" > "$h"; printf 200 ;;\n  */api/client/ca)').replace("T/", self.t + "/"), 0o755)
        self.w("bin/ip", "#!/bin/bash\n" + (r'''echo "ip $*" >> T/ip
case "$*" in
  "-o route get 10.10."*) echo "${@: -1} dev kiwi-home src 10.10.0.40 uid 0" ;;
  "-4 route show default dev enp1s0") echo "default via 192.168.1.30 dev enp1s0 proto dhcp src 192.168.1.100 metric 100" ;;
  "neigh show 192.168.1.1 dev enp1s0") [ -e T/no-router ] || echo "192.168.1.1 dev enp1s0 lladdr 52:54:00:00:00:01 REACHABLE" ;;
  *) ''' + "true ;;\nesac\n").replace("T/", self.t + "/"), 0o755)
        assert HAND in self.script, "the ticket is handed over another way"
        with open(os.path.join(self.t, "bin", "kiwi-client-agent"), "w") as f:
            f.write(self.script.replace(HAND, "hand-over "))
        self.w("sys/net/kiwi-home/mtu", "1420\n")
        self.w("sys/net/kiwi-home/statistics/tx_packets", "10\n")
        self.w("sys/net/enp1s0/ifindex", "2\n")
        self.w("sys/net/enp1s0/carrier_down_count", "0\n")
        self.w("there", MANGO + "\n" + LIME + "\n" + KUMQUAT + "\n")
        self.w("ks-status", "version = 0.7.0\nnetwork = home\nnetwork_version = 2\nnetwork_mode = %s\n" % self.mode)
        self.apply()
        self.masters_have()
        self.w("state/near", GATEWAY + ELSEWHERE, 0o600)
        self.tickets()

    def masters_have(self):
        for ifc, key, ep, ips in (("kiwi-home", GATE, "203.0.113.10:51820", ["10.10.0.0/16", "0.0.0.0/0"]), ("kiwi-home-b", GATE_B, "192.168.2.70:51820", ["10.11.0.0/16", "0.0.0.0/0"])):
            self.w("wg." + ifc, json.dumps({key: {"psk": "bWFzdGVy", "ep": ep, "ips": ips, "hs": 5, "ka": 25}}))

    def tickets(self, until=None, nodes=G):
        self.w("run/kiwi-client-watch/tickets", "".join("home %s 10.10.0.40 %d %s %s\n" % (m, until or time.time() + 3600, nodes, "ab" * 32) for m in ("10.10.0.1", "10.11.0.2")), 0o600)

    def lan(self, gateway="", net="192.168.1.0", **kw):
        super().lan(gateway, **kw)
        self.w("sys/route", self.read("sys/route") + on_link("10.10.0.0", "0000FFFF", "kiwi-home") + (on_link(net) if gateway else ""))

    def arrive(self):
        self.lan("192.168.1.30")

    def peers(self, ifc="kiwi-home"):
        """{key: its ranges}."""
        return {k: ",".join(p["ips"]) for k, p in json.loads(self.read("wg." + ifc) or "{}").items()}

    def home(self):
        return self.read("run/kiwi-client-watch/home").split()[1:2] == ["mango"]

    def home_and_said(self):
        """At home, and the agent's own file says so too: it is written a moment after the note, longer on a busy machine."""
        return self.home() and "home mango\n" in self.read("run/kiwi-client/connect")

    def name(self, text, sign=None):
        self.w("named", text)
        self.w("named.sign", sign or desktop_keys.answer("near", "desk", text.encode()))
        self.w("answer", "profile %s\nnear %s\n" % (hashlib.sha256(self.body).hexdigest(), hashlib.sha256(text.encode()).hexdigest()))


class TestNamed(AtHome):
    def test_it_takes_the_nodes_the_control_node_names(self):
        os.remove(os.path.join(self.t, "state/near"))
        self.name(GATEWAY)
        self.run_agent()
        self.assertEqual(self.read("state/near"), GATEWAY)
        self.assertEqual(os.stat(os.path.join(self.t, "state/near")).st_mode & 0o777, 0o600)      # (each line holds a pre-shared key)
        self.run_agent()                                                                        # (it has them: not fetched again)
        self.assertEqual(self.read("curl-asked").count("/api/client/near"), 1)
        # not signed, or signed for something else: what it had stays
        for sign in ("bm8=", desktop_keys.answer("profile", "desk", b"x"), desktop_keys.answer("near", "other", b"x\n")):
            self.name("x\n", sign)
            self.run_agent()
            self.assertEqual(self.read("state/near"), GATEWAY)
        self.assertIn("are not signed by the control node", self.read("logged"))
        self.w("answer", "profile %s\nnear -\n" % hashlib.sha256(self.body).hexdigest())            # none any more
        self.run_agent()
        self.assertFalse(self.there("state/near"))

    def test_the_nodes_have_to_match_the_sum_in_the_answer(self):
        self.name(GATEWAY)
        self.w("answer", "near %s\n" % ("0" * 64))
        self.run_agent()
        self.assertEqual(self.read("state/near"), GATEWAY + ELSEWHERE)
        self.w("replay.near", "")
        self.name(GATEWAY)
        self.run_agent()
        self.assertEqual(self.read("state/near"), GATEWAY + ELSEWHERE)

    def test_its_tickets_come_with_the_answer_and_lie_in_ram(self):
        line = "home 10.10.0.1 10.10.0.40 1766620800 %s %s" % (G, "cd" * 32)
        self.w("answer", "profile %s\n%s\nhome not a ticket; rm -rf\nhome 10.11.0.2 x\n" % (hashlib.sha256(self.body).hexdigest(), line))
        self.run_agent()
        self.assertEqual(self.read("run/kiwi-client-watch/tickets"), line + "\n")
        self.assertEqual(os.stat(os.path.join(self.t, "run/kiwi-client-watch/tickets")).st_mode & 0o777, 0o600)

    def test_what_its_report_says(self):
        import subprocess
        text = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/run/kiwi-client-watch", self.t + "/run/kiwi-client-watch").replace("/var/lib/kiwi-client", self.t + "/state")

        def facts():
            return clientagent.parse(subprocess.run(["bash", "-c", text], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True).stdout)
        self.assertEqual((facts().get("near"), facts().get("home")), ("on", None))
        self.w("run/kiwi-client-watch/home", "a mango %s %s kiwi-home\n" % (G, MANGO))
        self.assertEqual((facts().get("home"), facts().get("exit_gateway")), ("mango", None))           # (split tunnel: no exit)
        self.w("state/exit", "a\n")
        self.assertEqual(facts().get("exit_gateway"), "mango")
        self.w("state/auto", "off\n")
        self.assertNotIn("near", facts())
        self.assertNotIn("home", clientagent.parse("home bad name\nhome \n"))

    def test_a_refused_file_says_whether_the_computer_is_open(self):
        """After a good file the last rules stay; without one there never were any, and nothing is kept in the VPN (24 Dec 2026)."""
        import subprocess
        text = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state").replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")

        def said(status):
            self.w("ks-status", "version = 0.7.0\n" + status)
            self.look()
            facts = clientagent.parse(subprocess.run(["bash", "-c", text], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True).stdout)
            return facts.get("killswitch"), clientagent.killswitch_words({"facts": facts})
        what, words = said("armed = true\nnetwork_mode = full\nnetwork_error = missing gateways\n")
        self.assertEqual((what, words[0], words[1]), ("refused missing gateways", "Kill switch refused the network's file: missing gateways", "bad"))
        self.assertIn("rules of the last good file", words[2])
        what, words = said("armed = true\nnetwork_mode = \nnetwork_refused = closed\nnetwork_error = missing masters\n")
        self.assertEqual((what, words[0]), ("refused-closed missing masters", "Kill switch refused the network's file: missing masters"))
        self.assertIn("only its VPN gets out", words[2])
        self.assertLessEqual(len(words[2]), 140)
        # open is what split tunnel means; with any other mode nothing is protected
        self.assertEqual(said("armed = true\nnetwork_mode = network\nnetwork_refused = open\nnetwork_error = x\n")[0], "refused x")
        self.assertEqual(said("armed = false\nnetwork_mode = off\nnetwork_refused = open\nnetwork_error = x\n")[0], "refused-open x")
        what, words = said("armed = false\nnetwork_mode = \nnetwork_error = missing gateways\n")
        self.assertEqual((what, words[0], words[1]), ("refused-open missing gateways", "Kill switch off, it refused the network's file: missing gateways", "bad"))
        self.assertIn("Nothing keeps", words[2])
        self.assertLessEqual(len(words[2]), 140)
        self.assertEqual(said("armed = false\nnetwork_mode = off\nnetwork_error = missing gateways\n")[0], "refused missing gateways")    # (off is a choice)
        self.assertEqual(said("armed = true\nnetwork_mode = full\n")[0], None)

    def test_the_kill_switchs_file_names_the_nodes(self):
        public = "fig ZmlnMTIz cHNr 10.10.0.61 203.0.113.7:51830 -\n"                          # (never one on the Internet; a key once)
        self.w("state/near", GATEWAY + ELSEWHERE + public + GATEWAY.replace("mango ", "again "), 0o600)
        self.look()
        self.assertEqual(self.policy()["nodes"], [{"name": "mango", "key": MANGO, "endpoint": "192.168.1.30:51830"},
                                                  {"name": "papaya", "key": "cGFwYXlh", "endpoint": "192.168.7.30:51830"}])
        self.assertEqual(self.policy()["gateways"], [])
        for key in ("verified", "other_names"):
            self.assertNotIn(key, self.policy())
        self.w("state/auto", "off\n")                                                         # nobody is tried: nobody is let through
        self.look()
        self.assertNotIn("nodes", self.policy())


class TestTheFirstFile(lab.Harness):
    def test_it_is_written_once_both_connections_are_there(self):
        """A kill switch that refuses its first file lets WireGuard's packets out by the marks of the connections there are: with none
        nothing could bring a better one. The watch, which the profile starts first, does not write it either."""
        nmcli = self.read("bin/nmcli")
        self.w("bin/nmcli", nmcli.replace("\n", "\n[ -e %s/sys/kiwi-killswitch/network.json ] && echo \"$*\" >> %s/after-the-file\n" % (self.t, self.t), 1), 0o755)
        self.w("state/masters", "a crumble 10.10.0.1 home 10.10.0.1 10.10.0.1\nb crumble-b 10.11.0.2 home 10.11.0.2 10.10.0.2\n")
        self.w("state/vpn.name", "kiwi-home\n")
        self.w("state/ks.json", json.dumps({"dns": ["10.10.0.1"]}))
        self.run_agent("forget")                                # (the watch's start)
        self.assertIsNone(self.policy())
        self.apply()
        self.assertIsNotNone(self.policy())
        late = self.read("after-the-file")
        for word in ("import", "wireguard.fwmark", "connection.autoconnect"):
            self.assertIn(word, self.read("nm"), word)
            self.assertNotIn(word, late, word)


class TestClosed(lab.Harness):
    def test_a_kill_switch_that_refused_its_first_file_gets_the_vpn_up(self):
        """It names no mode then and lets WireGuard out alone: connections that stayed down shut the computer out for good."""
        self.apply()
        self.w("ks-status", "version = 0.7.0\nnetwork_mode = off\n")
        self.look(1000)                                         # off: both down, and not up by themselves any more
        self.assertEqual((self.read("active"), self.read("ac.kiwi-home"), self.read("ac.kiwi-home-b")), ("", "no\n", "no\n"))
        self.w("ks-status", "version = 0.7.0\narmed = true\nstate = blocking\nnetwork_mode = \nnetwork_error = missing locked\nnetwork_refused = closed\n")
        self.look(1040)
        self.assertEqual(sorted(self.read("active").split()), ["kiwi-home", "kiwi-home-b"])
        self.assertEqual((self.read("ac.kiwi-home"), self.read("ac.kiwi-home-b")), ("yes\n", "yes\n"))
        self.assertIn("no", self.nd())                          # and one of them has the default route


class TestHome(AtHome):
    def test_the_node_is_the_other_end_and_the_masters_get_their_tickets(self):
        self.arrive()
        self.watching(4, until=self.home_and_said)
        self.assertTrue(self.home(), self.read("logged") + self.read("wg"))
        # the node has every master's range, not the Internet with split tunnel; the masters keep their server's address alone, made anew
        self.assertEqual(self.peers(), {MANGO: G + "/32,10.10.0.0/16,10.11.0.0/16", GATE: ""})
        self.assertEqual(self.peers("kiwi-home-b"), {GATE_B: ""})
        for ifc, key, ep in (("kiwi-home", GATE, "203.0.113.10:51820"), ("kiwi-home-b", GATE_B, "192.168.2.70:51820")):
            p = json.loads(self.read("wg." + ifc))[key]
            self.assertEqual((p["ep"], p.get("ka"), p["hs"], p["psk"]), (ep, None, 0, "bWFzdGVy"))
            self.assertIn("wg set %s peer %s remove peer %s" % (ifc, key, key), self.read("wg"))
        # each master: the node, then the ticket for it, where the PC's own connection reaches it
        self.assertEqual(sorted(x.split()[:2] for x in self.read("handed").splitlines()), [["10.10.0.1", G], ["10.11.0.2", G]])
        # first without an address, then its own alone and a ping of full size, before anything goes there
        mango = [x for x in self.read("wg").splitlines() if x.startswith("wg set kiwi-home peer " + MANGO)]
        self.assertTrue(mango[0].endswith("endpoint 192.168.1.30:51830 persistent-keepalive 25 allowed-ips "), mango[0])
        self.assertTrue(mango[1].endswith("allowed-ips %s/32" % G), mango[1])
        self.assertIn("-M do -s 1392 -I kiwi-home " + G, self.read("ping-args"))
        # the second master's range into this connection; the masters' servers and, with split tunnel, the Internet by the LAN's router
        said = self.read("ip")
        self.assertIn("ip route replace 10.11.0.0/16 dev kiwi-home proto 76 metric 1", said)
        self.assertIn("ip route replace 203.0.113.10/32 via 192.168.1.1 dev enp1s0 proto 76 metric 1", said)
        self.assertIn("ip route replace default via 192.168.1.1 dev enp1s0 proto 76 metric 1", said)
        self.assertIn("at home: mango is the other end of its VPN, on enp1s0", self.read("logged"))
        self.assertIn("exit none\n", self.read("run/kiwi-client/connect"))
        self.assertIn("home mango\n", self.read("run/kiwi-client/connect"))
        self.assertNotIn("cHNr", self.read("wg") + self.read("logged"))            # (a pre-shared key is on no command line, in no log)
        # its watch stops (ExecStopPost): the masters have it all again, and shake hands
        self.run_agent("forget")
        self.assertEqual((self.peers(), self.peers("kiwi-home-b")), ({GATE: "10.10.0.0/16,0.0.0.0/0"}, {GATE_B: "10.11.0.0/16,0.0.0.0/0"}))
        self.assertEqual(json.loads(self.read("wg.kiwi-home"))[GATE]["ka"], 25)
        self.assertIn("ip route flush proto 76 dev kiwi-home\n", self.read("ip"))
        self.assertNotIn("ip route flush proto 76\n", self.read("ip"))        # (the ways by this LAN's router stay, and what keeps the Internet from the node)
        self.assertFalse([x for x in os.listdir(os.path.join(self.t, "run/kiwi-client-watch")) if x.startswith(("home", "psk"))])

    def test_the_internet_never_goes_to_a_node_that_is_the_lans_gateway(self):
        """Not in the seconds before home is proven either: what has a node as its next hop is dropped until the LAN's router has it."""
        def shut():
            got = self.read("nft-in").rsplit("delete table ip kiwi_client_way", 1)[-1] if "kiwi_client_way" in self.read("nft-in") else ""
            return re.findall(r"elements = \{ (.*?) \}", got)
        self.w("there", "")
        self.watching(3, until=shut)                            # no LAN yet: ready for the next one
        self.assertEqual(shut(), ["192.168.1.30, 192.168.7.30"])
        self.assertIn("meta mark { 0x51820 } accept; rt nexthop @nodes ip daddr != @nodes drop;", self.read("nft-in"))
        self.w("no-mark", "")                                   # WireGuard's packets cannot be told apart: nothing is shut, or the masters were too
        self.w("nft-in", "")
        self.watching(3)
        self.assertEqual(shut(), [])
        os.remove(os.path.join(self.t, "no-mark"))
        self.arrive()                                           # another LAN with home's addresses: after six seconds without a handshake
        def goes_on():
            self.wait_for(lambda: shut()[-1:] == ["192.168.7.30"])
            self.assertEqual(shut()[-1:], ["192.168.7.30"])
            self.lan("10.0.0.1", net="10.0.0.0")                # and away from it: shut again at once, for the next one
            self.wait_for(lambda: shut()[-1:] == ["192.168.1.30, 192.168.7.30"])
        self.watching(2, then=goes_on)
        self.assertEqual(shut()[-1:], ["192.168.1.30, 192.168.7.30"])
        self.w("state/auto", "off\n")
        self.watching(3)
        self.assertIn("nft delete table ip kiwi_client_way", self.read("nft"))

    def test_a_node_that_passes_nothing_on_is_left(self):
        """It answers itself, and no master answers through it, though each takes its ticket: a firewall that refuses what goes on, a
        node with no way to a master."""
        self.arrive()
        went = {}

        def deaf():
            self.wait_for(self.home)
            self.assertTrue(self.home())
            went["at"] = time.time()
            self.w("silent", "10.10.0.1\n10.10.0.2\n10.11.0.2\n")
            self.wait_for(lambda: not self.home())
            went["took"] = time.time() - went["at"]
            time.sleep(6)
            self.assertFalse(self.home())                       # and not at once there again
        self.watching(2, then=deaf)
        self.assertLess(went["took"], 10)
        self.assertEqual(self.peers()[GATE], "10.10.0.0/16,0.0.0.0/0")
        self.assertEqual(self.read("logged").count("no master answers through mango, tried again in 1 min"), 1)
        self.assertTrue(self.there("run/kiwi-client-watch/lan"))        # (the Internet of split tunnel stays with the LAN's router)

    def test_both_masters_away_does_not_drive_it_from_home(self):
        """The line to the Internet is down: no master takes a ticket either. The nodes at home are reached all the same."""
        self.arrive()

        def away():
            self.wait_for(self.home)
            for m in ("10.10.0.1", "10.11.0.2"):
                self.w("says." + m, "")
            self.w("silent", "10.10.0.1\n10.10.0.2\n10.11.0.2\n")
            time.sleep(12)
        self.watching(2, then=away)
        self.assertTrue(self.home(), self.read("logged"))

    def test_the_lans_router_keeps_the_internet_when_no_node_is_named_any_more(self):
        self.arrive()

        def unnamed():
            self.wait_for(self.home)
            self.assertTrue(self.home())
            os.remove(os.path.join(self.t, "state/near"))
            self.wait_for(lambda: not self.home())
        self.watching(3, then=unnamed)
        self.assertFalse(self.home())
        self.assertTrue(self.there("run/kiwi-client-watch/lan"))
        self.assertNotIn("ip route flush proto 76\n", self.read("ip"))
        self.w("state/auto", "off\n")                          # Auto-connect off: nothing of it stays
        self.watching(3)
        self.assertIn("ip route flush proto 76\n", self.read("ip"))

    def test_a_node_that_is_silent_gives_it_back_to_the_masters(self):
        self.arrive()
        went = {}

        def dies():
            self.wait_for(self.home)
            self.assertTrue(self.home())
            self.w("silent", G + "\n")
            went["at"] = time.time()
            self.wait_for(lambda: not self.home())
            went["took"] = time.time() - went["at"]
        self.watching(3, then=dies)
        self.assertLess(went["took"], 7)
        self.assertEqual(self.peers()[GATE], "10.10.0.0/16,0.0.0.0/0")
        self.assertIn("the masters are the other end of its VPN: mango does not answer (it was mango)", self.read("logged"))
        self.assertNotIn("ip route flush proto 76\n", self.read("ip").rsplit("proto 76 metric 1", 1)[1])        # (the way by the LAN's router stays: the node had it)

    def test_leaving_ends_it_at_once(self):
        for what, change in {"the cable": lambda: self.w("sys/net/enp1s0/carrier_down_count", "1\n"), "another LAN": lambda: self.lan("192.168.7.1", net="192.168.7.0"),
                             "no LAN": lambda: self.lan("")}.items():
            with self.subTest(what):
                self.setUp()
                self.arrive()
                self.w("there", MANGO + "\n")

                def leaves():
                    self.wait_for(self.home)
                    self.assertTrue(self.home())
                    self.w("there", "")
                    change()
                # (the routes go a moment after the note: the watch was stopped in between on a slow machine)
                self.watching(2, then=leaves, until=lambda: not self.home() and "ip route flush proto 76\n" in self.read("ip"))
                self.assertFalse(self.home())
                self.assertEqual(self.peers()[GATE], "10.10.0.0/16,0.0.0.0/0")
                self.assertIn("ip route flush proto 76\n", self.read("ip"))

    def test_nobody_takes_over_without_the_masters_word(self):
        """A ticket refused, a master that takes none, no ticket, one that is too old, one for another site's node: the masters stay."""
        cases = {"refused": lambda: self.w("says.10.10.0.1", "no old\n"), "takes none": lambda: self.w("says.10.11.0.2", ""),
                 "no ticket": lambda: os.remove(os.path.join(self.t, "run/kiwi-client-watch/tickets")), "too old": lambda: self.tickets(time.time() + 60),
                 "another node's": lambda: self.tickets(nodes="10.10.0.60")}
        for what, change in cases.items():
            with self.subTest(what):
                self.setUp()
                change()
                self.arrive()
                self.w("systemctl", "")
                self.watching(4)
                self.assertFalse(self.home())
                self.assertEqual((self.peers().get(GATE), self.peers("kiwi-home-b")), ("10.10.0.0/16,0.0.0.0/0", {GATE_B: "10.11.0.0/16,0.0.0.0/0"}))
                if what in ("refused", "takes none"):       # the master that took its ticket gives the address back: its peer made anew, a handshake
                    self.assertRegex(self.read("logged"), "its VPN stays with the masters")
                    self.assertIn("remove peer", self.read("wg"))
                else:
                    self.assertFalse(self.there("handed"))
                    self.assertIn("start --no-block kiwi-client-agent.service", self.read("systemctl"))        # (a report brings them)

    def test_a_master_that_is_away_does_not_keep_it_from_home(self):
        self.w("says.10.10.0.1", "")
        self.w("silent", "10.10.0.1\n")
        self.arrive()
        self.watching(4, until=self.home)
        self.assertTrue(self.home())

    def test_a_master_that_started_anew_gets_its_ticket_again_through_its_own_tunnel(self):
        self.arrive()

        def anew():
            self.wait_for(self.home)
            self.w("handed", "")
            self.w("anew", "")
            self.w("silent", "10.10.0.2\n")
            self.wait_for(lambda: "has its ticket again" in self.read("logged"))
        self.watching(3, then=anew)
        self.assertTrue(self.home())
        self.assertEqual({x.split()[0] for x in self.read("handed").splitlines()}, {"10.11.0.2"})
        self.assertIn("wg set kiwi-home-b peer %s remove peer %s preshared-key PSK endpoint 192.168.2.70:51820 allowed-ips 10.11.0.2/32" % (GATE_B, GATE_B), self.read("wg"))
        self.assertEqual(self.peers("kiwi-home-b"), {GATE_B: ""})
        self.assertIn("the master crumble-b has its ticket again", self.read("logged"))

    def test_a_connection_made_anew_at_home_keeps_what_it_has_when_the_pc_leaves(self):
        """A master's connection is made anew while the PC is at home. What was kept for the way back is of the one before: the old key,
        put back, took every network from the new one, and the PC reached that master no more (the lab, 31 Dec 2026). The same with
        a pre-shared key and with networks of before."""
        own = {"ep": "192.168.2.70:51820", "hs": 5, "ka": 25}
        net = ["10.11.0.0/16", "0.0.0.0/0"]
        for what, key, psk, ips in (("the master's new key", "bmV3a2V5", "bWFzdGVy", net), ("joined again", GATE_B, "bmV3", net),
                                    ("a new profile", GATE_B, "bWFzdGVy", ["10.11.0.0/16", "10.12.0.0/16", "0.0.0.0/0"])):
            with self.subTest(what):
                self.masters_have()
                self.arrive()

                def anew():
                    self.wait_for(self.home)
                    self.w("wg.kiwi-home-b", json.dumps({key: dict(own, psk=psk, ips=ips)}))
                    self.lan("10.0.0.1", net="10.0.0.0")
                self.watching(3, then=anew, until=lambda: not self.home())
                self.assertFalse(self.home())
                have = json.loads(self.read("wg.kiwi-home-b"))
                self.assertEqual({k: (p["psk"], p["ips"]) for k, p in have.items()}, {key: (psk, ips)})
                self.assertEqual(self.peers()[GATE], "10.10.0.0/16,0.0.0.0/0")          # (the other master's is put back as ever)

    def test_a_master_the_node_has_no_way_to_is_asked_through_the_other_one(self):
        """The gateway node reaches the second master through the first one alone, so nothing leads to that master's range for phones: the PC
        asks at its own VPN address, and hands its newer tickets over there. Never through its own tunnel: the first master would
        hear of that, and take the PC's address back."""
        agent = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(agent) as f:
            text = f.read()
        self.assertEqual(text.count("SECONDS + 600"), 3)
        with open(agent, "w") as f:                             # (a newer ticket every second, not every ten minutes)
            f.write(text.replace("SECONDS + 600", "SECONDS + 1").replace("HT[$m]=$((SECONDS + 60))", "HT[$m]=$((SECONDS + 1))"))
        self.arrive()

        def renews():
            self.wait_for(self.home)
            self.w("silent", "10.11.0.2\n")
            self.w("handed", "")
            self.w("wg", "")
            self.tickets(time.time() + 7200)
            self.wait_for(lambda: len(self.read("handed").splitlines()) >= 2)
            time.sleep(8)
        self.watching(3, then=renews)
        self.assertTrue(self.home(), self.read("logged"))
        self.assertEqual(sorted(x.split()[:2] for x in self.read("handed").splitlines()), [["10.10.0.1", G], ["10.10.0.2", G]])
        self.assertNotIn("wg set kiwi-home-b peer", self.read("wg"))
        self.assertNotIn("has its ticket again", self.read("logged"))
        # away again: its own connection, and that master at the address it has there
        self.w("silent", "")
        self.w("pinged", "")
        self.w("handed", "")
        self.lan("10.0.0.1", net="10.0.0.0")
        self.watching(3, until=lambda: not self.home())
        self.assertFalse(self.home())
        self.assertEqual(self.peers("kiwi-home-b"), {GATE_B: "10.11.0.0/16,0.0.0.0/0"})
        self.arrive()
        self.watching(4, until=self.home)
        self.assertEqual(sorted(x.split()[0] for x in self.read("handed").splitlines()), ["10.10.0.1", "10.11.0.2"])

    def test_nothing_is_done_where_no_node_of_the_network_is_or_may_be(self):
        cases = {"another LAN": lambda: self.lan("10.0.0.1", net="10.0.0.0"), "home's addresses, nobody shakes hands": lambda: self.w("there", ""),
                 "Auto-connect off": lambda: self.w("state/auto", "off\n"),
                 "the kill switch set to own": lambda: self.w("ks-status", self.read("ks-status").replace("network_mode = network", "network_mode = own"))}
        for what, change in cases.items():
            with self.subTest(what):
                self.setUp()
                self.arrive()
                change()
                self.watching(3)
                self.assertFalse(self.home(), what)
                self.assertEqual(self.peers()[GATE], "10.10.0.0/16,0.0.0.0/0")
                self.assertFalse(self.there("handed"))
                self.assertEqual("wg set" in self.read("wg"), what.endswith("nobody shakes hands"), what)

    def test_the_other_nodes_there_are_peers_for_their_one_address(self):
        self.w("state/near", GATEWAY + OTHERS, 0o600)
        self.arrive()

        def direct():
            return self.peers().get(LIME) == "10.10.0.5/32" and self.peers().get(KUMQUAT) == "10.10.0.7/32"

        def silent():
            self.wait_for(direct)
            self.assertTrue(direct())
            # the second master's address for a node means the same node: lime, and the one that is the other end (written after the peers)
            self.wait_for(lambda: "ip daddr 10.11.0.5 dnat to 10.10.0.5;" in self.read("nft-in"))
            self.assertIn("ip daddr 10.11.0.5 dnat to 10.10.0.5;", self.read("nft-in"))
            self.assertIn("ip daddr 10.11.0.30 dnat to %s;" % G, self.read("nft-in"))
            self.w("silent", "10.10.0.5\n")
            for n in range(1, 12):              # (more is sent to it, nothing comes)
                self.w("sys/net/kiwi-home/statistics/tx_packets", "%d\n" % (100 * n))
                if LIME not in self.peers():
                    break
                time.sleep(1)
        self.watching(3, then=silent)
        self.assertTrue(self.home())
        self.assertNotIn("Traceback", self.read("logged"))

    def test_names_go_to_the_sites_dns_server_once_it_answers(self):
        """The kill switch lets questions out to the servers in its file alone: the site's is in it, second, before it is asked."""
        self.w("bin/resolvectl", '#!/bin/bash\necho "$*" >> %s/resolved\n' % self.t, 0o755)
        self.arrive()

        def answers():
            self.wait_for(self.home)
            # (the route, the note, then the file: a slow machine is in between)
            self.wait_for(lambda: self.policy()["masters"][0]["dns"][1:])
            self.assertEqual(self.read("run/kiwi-client-watch/home.dns"), "a %s later\n" % G)
            self.assertEqual([m["dns"] for m in self.policy()["masters"]], [["10.10.0.1", G], ["10.11.0.2"]])
            os.makedirs(os.path.join(self.t, "udp", G))         # (the question takes the first 22 bytes, then its answer: no error)
            with open(os.path.join(self.t, "udp", G, "53"), "wb") as f:
                f.write(b"?" * 22 + b"Lj\x81\x80")
            self.wait_for(lambda: self.read("run/kiwi-client-watch/home.dns") == "a %s\n" % G)
            # (the file a moment after the note: the watch is stopped here, and a slow machine was in between)
            self.wait_for(lambda: self.policy()["masters"][0]["dns"][0] == G and "its names are asked at mango first" in self.read("logged") and "10.10.0.1\n" in self.read("resolved"))
        self.watching(2, then=answers)
        self.assertEqual([m["dns"] for m in self.policy()["masters"]], [[G, "10.10.0.1"], ["10.11.0.2"]])
        self.assertIn("dns kiwi-home %s\ndns kiwi-home %s 10.10.0.1\n" % (G, G), self.read("resolved"))
        self.assertIn("its names are asked at mango first", self.read("logged"))
        self.run_agent("forget")                                                              # not at home: the master's alone
        self.assertEqual([m["dns"] for m in self.policy()["masters"]], [["10.10.0.1"], ["10.11.0.2"]])

    def test_a_lans_router_that_does_not_answer_is_not_taken(self):
        self.w("no-router", "")
        self.arrive()
        self.watching(4, until=self.home)
        self.assertNotIn("route replace default", self.read("ip"))
        self.assertIn("this LAN's router 192.168.1.1 does not answer", self.read("logged"))


class TestFull(AtHome):
    mode = "full"

    def test_the_internet_goes_to_the_node_too(self):
        self.arrive()
        self.watching(4, until=self.home)
        self.assertEqual(self.peers()[MANGO], G + "/32,10.10.0.0/16,10.11.0.0/16,0.0.0.0/0")
        self.assertNotIn("route replace default", self.read("ip"))
        self.assertIn("exit node mango\n", self.read("run/kiwi-client/connect"))

    def test_the_other_masters_connection_gives_the_default_route_up_first(self):
        """The first master was silent, and the second carries the Internet: the node's key belongs to the first one's connection."""
        self.w("state/exit", "b\n")
        self.w("nd.kiwi-home", "yes\n")
        self.w("nd.kiwi-home-b", "no\n")
        self.w("silent", "10.10.0.1\n")
        self.w("says.10.10.0.1", "")
        self.arrive()
        self.watching(6, until=self.home)
        self.assertTrue(self.home(), self.read("logged"))
        self.assertEqual(self.nd(), ("no", "yes"))


if __name__ == "__main__":
    unittest.main()
