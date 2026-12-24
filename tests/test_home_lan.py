"""A desktop on a LAN its agent checked reaches the nodes there directly (docs/design/one-address.md, "A PC at home"; backlog
389): the agent takes what the control node names (near.py), makes each node a WireGuard peer of its VPN connection once it
answers there, and gives it back to the master when it does not. tests/drills/home-lan.py proves it with real WireGuard."""
import hashlib
import os
import time
import unittest

import desktop_keys
import test_auto_connect as lab
from kiwiserver import clientagent

MAC = "52:54:00:04:d7:23"
PLACE = hashlib.sha256(("s\n%s" % MAC).encode()).hexdigest()[:16]           # (facts' sum, with the harness's salt)
LIME, KUMQUAT = "bGltZQ==", "a3VtcXVhdA=="
NODES = ("at %s %s\n" % ("0" * 16, PLACE)
         + "kumquat %s cHNrMg== 10.8.0.7 192.168.1.21:51830\n" % KUMQUAT
         + "lime %s cHNrMQ== 10.8.0.5,10.9.0.5 192.168.1.20:51830\n" % LIME)
# WireGuard: its peers in T/peers, a line each: KEY ENDPOINT ADDRESSES HANDSHAKE RECEIVED SENT. A peer has a handshake when its
# key is in T/there. What a test puts into T/peers counts as sent and received
WG = r'''echo "wg $*" >> T/wg
f=T/peers; touch $f
case "$1 $3" in
  "show dump") echo "secret public 1 off"; while read -r k e a h r t; do echo "$k psk $e $a $h $r $t 25"; done < $f ;;
  "set peer") k=$4; shift 4
    if [ "$1" = remove ]; then grep -v "^$k " $f > $f.new; mv $f.new $f; exit 0; fi
    e= a=
    while [ $# -gt 0 ]; do case $1 in endpoint) e=$2 ;; allowed-ips) a=${2:-(none)} ;; preshared-key) cat "$2" > /dev/null ;; esac; shift 2; done
    was=$(sed -n "s|^$k ||p" $f); grep -v "^$k " $f > $f.new; mv $f.new $f
    h=0; grep -qx "$k" T/there 2>/dev/null && h=$(cat T/now 2>/dev/null || printf '%(%s)T' -1)
    echo "$k ${e:-${was%% *}} $a $h 92 148" >> $f ;;
esac
'''
NFT = 'echo "nft $*" >> T/nft; case "$*" in "-f -") cat >> T/nft-in ;; esac\n'


class AtHome(lab.Harness):
    def setUp(self):
        super().setUp()
        for name, body in (("wg", WG), ("nft", NFT), ("curl", lab.STUBS["curl"].replace(
                "  */api/client/ca)", '  */api/client/near) cp T/named "$o"; printf "HTTP/2 200\\r\\nX-Kiwi-Sign: %s\\r\\n" "$(cat T/named.sign)" > "$h"; printf 200 ;;\n  */api/client/ca)'))):
            self.w("bin/" + name, "#!/bin/bash\n" + body.replace("T/", self.t + "/"), 0o755)
        self.w("bin/ip", "#!/bin/bash\n" + lab.STUBS["ip"].replace('case "$*" in', 'case "$*" in\n  "-o route get 10.8."*) echo "${@: -1} dev kiwi-home src 10.8.6.2 uid 0" ;;').replace("T/", self.t + "/"), 0o755)
        self.w("sys/net/kiwi-home/statistics/tx_packets", "10\n")
        self.w("sys/net/kiwi-home/mtu", "1420\n")
        self.w("there", LIME + "\n" + KUMQUAT + "\n")
        self.trusts()
        self.apply()
        self.w("state/near", NODES, 0o600)

    def peers(self):
        """{key: its addresses} WireGuard has now, besides the master's own."""
        return {x.split()[0]: x.split()[2] for x in self.read("peers").splitlines()}

    def name(self, text, sign=None):
        self.w("named", text)
        self.w("named.sign", sign or desktop_keys.answer("near", "desk", text.encode()))
        self.w("answer", "profile %s\nnear %s\n" % (hashlib.sha256(self.body).hexdigest(), hashlib.sha256(text.encode()).hexdigest()))


class TestNamed(AtHome):
    def test_it_takes_the_nodes_the_control_node_names(self):
        os.remove(os.path.join(self.t, "state/near"))
        self.name(NODES)
        self.run_agent()
        self.assertEqual(self.read("state/near"), NODES)
        self.assertEqual(os.stat(os.path.join(self.t, "state/near")).st_mode & 0o777, 0o600)      # (each line holds a pre-shared key)
        self.run_agent()                                                                        # (it has them: not fetched again)
        self.assertEqual(self.read("curl-asked").count("/api/client/near"), 1)
        # not signed, or signed for something else: what it had stays
        for sign in ("bm8=", desktop_keys.answer("profile", "desk", b"x"), desktop_keys.answer("near", "other", b"at x\n")):
            self.name("at x\n", sign)
            self.run_agent()
            self.assertEqual(self.read("state/near"), NODES)
        self.assertIn("are not signed by the control node", self.read("logged"))
        self.w("answer", "profile %s\n" % hashlib.sha256(self.body).hexdigest())                   # nothing said: they stay
        self.run_agent()
        self.assertTrue(self.there("state/near"))
        self.w("answer", "profile %s\nnear -\n" % hashlib.sha256(self.body).hexdigest())            # none any more
        self.run_agent()
        self.assertFalse(self.there("state/near"))

    def test_its_report_says_that_it_is_on_a_checked_lan(self):
        self.assertNotIn("near", clientagent.parse(self.facts()))
        self.at_home()
        self.look()
        self.assertEqual(clientagent.parse(self.facts()).get("near"), "on")
        self.w("state/auto", "off\n")
        self.assertNotIn("near", clientagent.parse(self.facts()))
        self.assertNotIn("near", clientagent.parse("near yes\nnear \n"))

    def test_a_lan_just_checked_is_told_at_once(self):
        """By a report of its own, not with the next minute's; once more after 12 s while no report told of it."""
        os.remove(os.path.join(self.t, "state/near"))
        self.w("agent/facts.sh", self.facts_text())

        def asked():
            return self.read("systemctl").count("start --no-block kiwi-client-agent.service")

        def then():
            self.at_home()
            self.wait_for(lambda: asked() == 1)
            self.assertEqual(asked(), 1)
            self.run_agent()
            self.assertEqual(self.read("run/kiwi-client-watch/near.said"), self.read("run/kiwi-client-watch/verified"))
            time.sleep(14)
            self.assertEqual(asked(), 1)
            os.remove(os.path.join(self.t, "run/kiwi-client-watch/near.said"))       # (a report from before the check)
            self.wait_for(lambda: asked() == 2)
            self.assertEqual(asked(), 2)
        self.watching(2, then=then)
        self.w("run/kiwi-client-watch/verified", "")                    # it left: the next report says so
        self.run_agent()
        self.assertFalse(self.there("run/kiwi-client-watch/near.said"))

    def facts_text(self):
        return (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/run/kiwi-client-watch", self.t + "/run/kiwi-client-watch") \
            .replace("/var/lib/kiwi-client", self.t + "/state")

    def facts(self):
        import subprocess
        return subprocess.run(["bash", "-c", self.facts_text()], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True).stdout


class Watched(AtHome):
    def direct(self):
        return self.peers() == {LIME: "10.8.0.5/32", KUMQUAT: "10.8.0.7/32"}

    def sends(self):
        """What is sent to lime grows, what comes from it does not."""
        self.sent = getattr(self, "sent", 500) + 500
        if LIME in self.peers():
            self.w("peers", "".join("%s 1.1.1.1:1 %s %d 92 %d\n" % (k, a, time.time(), self.sent if k == LIME else 148) for k, a in self.peers().items()))
        self.w("sys/net/kiwi-home/statistics/tx_packets", "%d\n" % self.sent)

    def lime_is_gone(self):
        if LIME not in self.peers():
            return True
        time.sleep(1)
        self.sends()
        return False

    def silent_goes_back(self):
        self.at_home()

        def falls():
            self.wait_for(self.direct)
            time.sleep(2.5)
            self.w("silent", "10.8.0.5\n")
            self.sends()
        self.watching(3, then=falls, until=self.lime_is_gone)
        self.assertEqual(self.peers(), {KUMQUAT: "10.8.0.7/32"})
        self.assertIn("lime does not answer over this LAN: through its master again", self.read("logged"))

    def rests(self):
        """The watch is the agent's one part that never rests: with direct nodes it changes nothing and sends nothing either."""
        self.at_home()
        seen = {}

        def begin():
            self.wait_for(self.direct)
            time.sleep(3)
            seen.update(wg=self.read("wg"), pings=self.pings())
        self.watching(8, then=begin)
        more = self.read("wg")[len(seen["wg"]):].splitlines()
        self.assertLessEqual(more, ["wg show kiwi-home dump"])             # (a whole look may ask once)
        self.assertEqual(self.pings(), seen["pings"])

    def pings(self):
        return [x for x in self.read("pinged").split() if x in ("10.8.0.5", "10.8.0.7")]

class TestDirect(Watched):
    def test_on_a_checked_lan_the_nodes_become_its_peers(self):
        self.at_home()
        self.watching(3, until=self.direct)
        self.assertTrue(self.direct(), self.read("wg") + self.read("logged"))
        sets = [x for x in self.read("wg").splitlines() if " set " in x]
        self.assertTrue(all(x.startswith("wg set kiwi-home peer ") for x in sets))
        # first without an address: nothing is sent there before a handshake; then the node's one address, and a ping of full size
        lime = [x for x in sets if LIME in x]
        self.assertRegex(lime[0], r" endpoint 192\.168\.1\.20:51830 persistent-keepalive 25 allowed-ips $")
        self.assertTrue(lime[1].endswith("allowed-ips 10.8.0.5/32"), lime[1])
        self.assertIn("-M do -s 1392 -I kiwi-home 10.8.0.5", self.read("ping-args"))
        self.assertRegex(self.read("logged"), "reaches directly over this LAN: (kumquat lime|lime kumquat)")
        # the second master's address for lime means the same node
        self.assertIn("ip daddr 10.9.0.5 dnat to 10.8.0.5;", self.read("nft-in"))
        self.assertNotIn("cHNr", self.read("wg") + self.read("logged"))            # (a pre-shared key is on no command line, in no log)
        # stopped: its peers go (ExecStopPost), and each node hears it through the master, from a run that knew none of them
        self.w("pinged", "")
        self.run_agent("forget")
        self.assertEqual(self.peers(), {})
        self.assertEqual(sorted(self.pings()), ["10.8.0.5", "10.8.0.7"])
        # the translation has no rule any more; its chains stay, for the connections that are open
        last = self.read("nft-in").rsplit("delete table", 1)[1]
        self.assertIn("hook output priority -110; policy accept; tcp flags & syn != syn accept; ct state new accept; }", last)
        self.assertNotIn("dnat", last)

    def test_nothing_is_done_on_any_other_lan(self):
        cases = {"another router": lambda: self.w("neigh", "10.79.0.30 dev enp1s0 lladdr 52:54:00:00:00:99 REACHABLE\n"),
                 "home's addresses, nobody answers": lambda: os.remove(os.path.join(self.t, "home-answers")),
                 "home's addresses, another certificate": lambda: self.w("check-says", "60\n"),
                 "Auto-connect off": lambda: self.w("state/auto", "off\n"),
                 "the kill switch set to own": lambda: self.w("ks-status.sh", (lab.TRUSTS % "own").replace("T/", self.t + "/"), 0o755),
                 "the nodes of another site": lambda: self.w("state/near", NODES.replace(PLACE, "f" * 16))}
        for what, change in cases.items():
            with self.subTest(what):
                self.setUp()
                self.at_home()
                change()
                self.watching(2.5)
                self.assertNotIn("wg set", self.read("wg"), what)

    def test_a_node_that_does_not_answer_there_keeps_the_masters_way(self):
        self.w("there", KUMQUAT + "\n")                    # lime: no handshake
        self.at_home()
        self.watching(9, until=lambda: LIME not in self.peers())
        self.assertEqual(self.peers(), {KUMQUAT: "10.8.0.7/32"})
        self.assertNotIn("allowed-ips 10.8.0.5/32", self.read("wg"))
        self.w("there", LIME + "\n" + KUMQUAT + "\n")      # a handshake, and no ping of full size gets through
        self.w("silent", "10.8.0.5\n")
        self.watching(4)
        self.assertEqual(self.peers(), {KUMQUAT: "10.8.0.7/32"})

    def test_a_direct_node_that_falls_silent_goes_back_to_the_master(self):
        self.silent_goes_back()

    def test_while_nothing_is_sent_it_asks_nobody(self):
        self.rests()

    def test_leaving_takes_the_peers_away_and_tells_the_nodes(self):
        self.at_home()

        def leaves():
            self.wait_for(self.direct)
            self.w("pinged", "")
            self.w("act.enp1s0", lab.ACT + "8\n")          # another activation of the same card
            self.w("route", "default via 10.0.0.1 dev enp1s0 proto dhcp src 10.0.0.9 metric 100\n")
            self.lan("10.0.0.1")
        self.watching(6, then=leaves, until=lambda: not self.peers() and "10.8.0.5" in self.read("pinged"))
        self.assertEqual(self.peers(), {})
        self.assertIn("10.8.0.5", self.read("pinged").split())     # (through the master: lime answers there from then on)
        self.assertFalse(self.there("run/kiwi-client-watch/near.on"))

    def test_a_card_that_lost_its_link_has_no_direct_way_until_the_lan_is_checked_again(self):
        """A cable moved to another LAN within seconds: the same activation, the same router's address and MAC address."""
        self.at_home()

        def moved():
            self.wait_for(self.direct)
            self.w("check-says", "60\n")
            self.w("sys/net/enp1s0/carrier_down_count", "1\n")
        self.watching(8, then=moved, until=lambda: not self.peers() and not self.there("run/kiwi-client-watch/verified"))
        self.assertEqual(self.peers(), {})
        self.assertFalse(self.there("run/kiwi-client-watch/verified"))

    def test_a_connection_made_anew_has_them_again(self):
        self.at_home()

        def anew():
            self.wait_for(self.direct)
            time.sleep(1)
            self.w("peers", "")                           # (NetworkManager brought it up again: only the master is its peer)
            self.w("sys/net/kiwi-home/statistics/tx_packets", "3\n")
        self.watching(8, then=anew, until=self.direct)
        self.assertTrue(self.direct())

    def test_a_node_that_is_named_no_more_goes(self):
        self.at_home()

        def fewer():
            self.wait_for(self.direct)
            time.sleep(1.1)
            self.w("state/near", "".join(x + "\n" for x in NODES.splitlines() if not x.startswith("lime ")))
        self.watching(6, then=fewer, until=lambda: LIME not in self.peers())
        self.assertEqual(self.peers(), {KUMQUAT: "10.8.0.7/32"})


class TestWithoutAKillSwitch(AtHome):
    """No kiwi-killswitch here: the LAN is checked for the direct connections alone."""

    def test_the_nodes_directly_and_the_internet_through_the_master(self):
        os.remove(os.path.join(self.t, "bin/kiwi-killswitchd"))
        self.w("state/vpn.mode", "full\n")
        self.at_home()
        self.watching(3, until=lambda: len(self.peers()) == 2)
        self.assertEqual(self.peers(), {LIME: "10.8.0.5/32", KUMQUAT: "10.8.0.7/32"})
        self.assertEqual(self.nd(), ("no", "yes"))
        self.assertNotIn("verified", self.read("sys/kiwi-killswitch/network.json"))
        self.assertNotIn("exit gateway", self.read("run/kiwi-client/connect"))


class TestOneMaster(Watched):
    """One master: its watch has no echo between two looks, and gets none by this."""
    two = False

    def test_a_silent_node_goes_back_to_the_master(self):
        self.silent_goes_back()

    def test_while_nothing_is_sent_it_asks_nobody(self):
        self.rests()
        self.assertNotIn("10.10.0.1", self.read("pinged").split())


if __name__ == "__main__":
    unittest.main()
