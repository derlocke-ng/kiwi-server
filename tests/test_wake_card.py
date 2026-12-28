"""Which card wakes a machine (kiwiserver.wake.pick, facts.OTHER_CARDS): its default route's, or another wired one that can."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))
from kiwiserver import facts, wake  # noqa: E402

# as ethtool prints them: a 10 Gbit/s card without Wake-on-LAN (mlx4_en), and a mainboard's 2.5 Gbit/s port (r8169)
MLX4 = """Settings for enp7s0:
\tSupported ports: [ FIBRE ]
\tSupported link modes:   10000baseKX4/Full
\tSpeed: 10000Mb/s
\tDuplex: Full
\tAuto-negotiation: off
\tPort: FIBRE
\tSupports Wake-on: d
\tWake-on: d
        Current message level: 0x00000014 (20)
                               link ifdown
\tLink detected: yes
"""
R8169 = """Settings for eno1:
\tSupported ports: [ TP\t MII ]
\tSupported link modes:   10baseT/Half 10baseT/Full
\t                        2500baseT/Full
\tSpeed: %s
\tPort: Twisted Pair
\tSupports Wake-on: pumbg
\tWake-on: %s
\tLink detected: %s
"""
MAC1, MAC2 = "02:00:00:00:07:00", "02:00:00:00:01:00"


class TestWakeCard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-server-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(os.path.join(self.tmp, "bin"))
        self.routes, self.addrs = {}, {}
        self.card("enp7s0", MAC1, MLX4, net="192.168.7.0/24", addr="192.168.7.20/24")
        # what is no wired card of the machine: a container's, the VPN's, a bridge, wireless (all of them could wake it, by ethtool)
        for name, wireless, device in (("veth12ab", False, False), ("wg0", False, False), ("podman0", False, False), ("wlp3s0", True, True)):
            self.card(name, "02:00:00:00:09:09", R8169 % ("1000Mb/s", "g", "yes"), wireless=wireless, device=device)

    def card(self, name, mac, ethtool, carrier="1", net="", addr="", wireless=False, device=True, master=""):
        d = os.path.join(self.tmp, "net", name)
        shutil.rmtree(d, True)
        os.makedirs(d)
        for f, text in (("address", mac), ("type", "1"), ("ethtool", ethtool)) + ((("carrier", carrier),) if carrier else ()):
            with open(os.path.join(d, f), "w") as fh:
                fh.write(text + "\n")
        for sub, on in (("device", device), ("wireless", wireless)):
            if on:
                os.makedirs(os.path.join(d, sub))
        if master:
            os.symlink("../" + master, os.path.join(d, "master"))
        self.routes[name], self.addrs[name] = net, addr

    def shell(self, script):
        """`script` with this machine's cards: its /sys, `ethtool` and `ip` (their real lines)."""
        net = os.path.join(self.tmp, "net")
        ip = ['case "$*" in', '"-o -4 route show default") echo "default via 192.168.7.1 dev enp7s0 proto dhcp src 192.168.7.20 metric 100" ;;']
        for n in self.routes:
            if self.routes[n]:
                ip.append('"-4 route show dev %s proto kernel scope link") echo "%s src %s metric 100" ;;' % (n, self.routes[n], self.addrs[n].split("/")[0]))
                ip.append('"-o -4 addr show dev %s scope global") echo "2: %s    inet %s brd 192.168.7.255 scope global dynamic %s" ;;' % (
                    n, n, self.addrs[n], n))
        for f, text in (("ip", "\n".join(ip + ["esac"])), ("ethtool", 'cat "%s/$1/ethtool"' % net)):
            with open(os.path.join(self.tmp, "bin", f), "w") as fh:
                fh.write("#!/bin/sh\n" + text + "\n")
            os.chmod(os.path.join(self.tmp, "bin", f), 0o755)
        return subprocess.run(["sh", "-c", script.replace("/sys/class/net", net)], capture_output=True, text=True, check=True,
                              env={"PATH": os.path.join(self.tmp, "bin") + ":" + os.environ["PATH"]}).stdout

    def test_it_says_whether_it_is_a_board(self):
        """A device tree without UEFI: a board, which has no BIOS/UEFI (backlog 459: one adopted as target debian)."""
        fw = os.path.join(self.tmp, "firmware")
        for dirs, board in (((), False), (("efi",), False), (("devicetree/base",), True), (("devicetree/base", "efi"), False)):
            shutil.rmtree(fw, True)
            for d in dirs:
                os.makedirs(os.path.join(fw, d))
            self.assertIs(wake.parse(self.shell(wake.LEARN.replace("/sys/firmware", fw)))["board"], board, dirs)

    def learned(self):
        return wake.parse(self.shell(wake.LEARN))

    @staticmethod
    def able(seen, wol=True):
        return wake.able(mock.Mock(cfg={"network": {"wol": wol}}), seen)

    def test_one_card_that_can_stays_the_one(self):
        self.card("enp7s0", MAC1, R8169 % ("1000Mb/s", "g", "yes"), net="192.168.7.0/24", addr="192.168.7.20/24")
        self.card("eno1", MAC2, R8169 % ("1000Mb/s", "g", "yes"), net="192.168.7.0/24", addr="192.168.7.21/24")
        seen = self.learned()
        self.assertEqual((seen["card"], seen["mac"], seen["address"]), ("enp7s0", MAC1, "192.168.7.20/24"))
        self.assertEqual((self.able(seen)["can"], self.able(seen)["woken"]), (True, ""))

    def test_the_second_card_on_the_same_lan_wakes_it(self):
        self.card("eno1", MAC2, R8169 % ("2500Mb/s", "g", "yes"), net="192.168.7.0/24", addr="192.168.7.21/24")
        seen = self.learned()
        self.assertEqual((seen["card"], seen["mac"], seen["address"]), ("eno1", MAC2, "192.168.7.21/24"))
        self.assertEqual([c["card"] for c in seen["cards"]], ["enp7s0", "eno1"])        # no veth, bridge, VPN or wireless
        can = self.able(seen)
        self.assertEqual((can["can"], can["line"]), (True, "Has not worked for it yet"))       # (nobody has seen it wake)
        self.assertIn("Its card eno1 can wake it: leave its LAN cable in.", can["info"])
        can = self.able(dict(seen, woken={"at": 5, "mac": MAC2, "by": ["plum"]}))
        self.assertEqual((can["can"], can["line"]), (True, "Its card eno1 wakes it"))
        self.assertIn("Leave the LAN cable in eno1", can["info"])

    def test_a_card_without_an_address_but_with_a_cable(self):
        """Its LAN is not known from the machine: taken, with the first card's address for the packet; one on the subnet goes first."""
        self.card("eno1", MAC2, R8169 % ("2500Mb/s", "g", "yes"))
        seen = self.learned()
        self.assertEqual((seen["card"], seen["mac"], seen["address"]), ("eno1", MAC2, "192.168.7.20/24"))
        self.card("enp9s0", "02:00:00:00:03:00", R8169 % ("1000Mb/s", "d", "yes"), net="192.168.7.0/24", addr="192.168.7.22/24")
        self.assertEqual(self.learned()["card"], "enp9s0")

    def test_the_only_card_that_can_has_no_cable(self):
        for carrier in ("0", ""):           # (a card that is switched off has no carrier to read)
            self.card("eno1", MAC2, R8169 % ("Unknown!", "g", "no"), carrier=carrier)
            seen = self.learned()
            self.assertEqual((seen["card"], seen["spare"]), ("enp7s0", {"card": "eno1", "why": "cable"}))
            can = self.able(seen)
            self.assertEqual((can["can"], can["why"], can["line"]), (False, "cable", "Its card eno1 has no cable"))

    def test_a_card_on_another_lan_is_not_taken(self):
        self.card("eno1", MAC2, R8169 % ("1000Mb/s", "g", "yes"), net="10.4.0.0/24", addr="10.4.0.2/24")
        seen = self.learned()
        self.assertEqual((seen["card"], self.able(seen)["line"]), ("enp7s0", "Its card eno1 is on another LAN"))

    def test_none_can(self):
        self.card("eno1", MAC2, MLX4)
        self.assertEqual(self.able(self.learned())["line"], "Its card cannot do Wake-on-LAN")

    def test_the_card_in_the_first_one_s_bridge_is_on_its_lan(self):
        os.makedirs(os.path.join(self.tmp, "net", "br7"))
        self.card("eno1", MAC2, R8169 % ("1000Mb/s", "g", "yes"), master="enp7s0")
        self.assertIn("other eno1 1 1 g pumbg %s" % MAC2, self.shell(wake.LEARN))
        self.card("eno1", MAC2, R8169 % ("1000Mb/s", "g", "yes"), master="br7")
        self.assertIn("other eno1 1 - g pumbg", self.shell(wake.LEARN))         # (a bridge without an address)

    def fleet(self, seen):
        os.makedirs(os.path.join(self.tmp, "secrets"), exist_ok=True)
        with open(os.path.join(self.tmp, "secrets", wake.FILE), "w") as fh:
            json.dump({"fig": seen}, fh)
        f = mock.Mock(dir=self.tmp)
        return f, mock.Mock(cfg={"network": {"wol": True, "dhcp": False, "address": "192.168.7.20/24"}})

    def reported(self):
        out = self.shell(facts.OTHER_CARDS + '\nld=enp7s0; echo "$ld$(other_cards "$ld" | awk \'{printf ";%s %s %s %s %s", $2, $3, $4, $5, $6}\')"').strip()
        self.assertIn("awk '{printf \";%s %s %s %s %s\", $2, $3, $4, $5, $6}'", facts.PROBE)
        return out

    def test_a_report_says_that_the_cable_is_in_and_out(self):
        """No MAC in a report: the record keeps the apply's."""
        self.card("eno1", MAC2, R8169 % ("Unknown!", "g", "no"), carrier="0")
        f, host = self.fleet(dict(self.learned(), seen=5))
        host.name = "fig"
        self.card("eno1", MAC2, R8169 % ("2500Mb/s", "g", "yes"))
        said = self.reported()
        self.assertEqual(said, "enp7s0;eno1 1 - g pumbg")
        wake.heard(f, "fig", "d d", said)
        got = wake.known(f)["fig"]
        self.assertEqual((got["card"], got["mac"], got["seen"], "spare" in got), ("eno1", MAC2, 5, False))
        self.assertEqual(wake.target(f, host)[:2], (MAC2, "192.168.7.20"))
        before = os.stat(os.path.join(self.tmp, "secrets", wake.FILE)).st_mtime_ns
        wake.heard(f, "fig", "d d", said)                       # the same word again: not written
        self.assertEqual(os.stat(os.path.join(self.tmp, "secrets", wake.FILE)).st_mtime_ns, before)
        wake.heard(f, "fig", "d d", "enp7s0;eno1 0 - g pumbg")
        self.assertEqual(self.able(wake.known(f)["fig"])["why"], "cable")

    def test_a_machine_learned_before(self):
        """A record without its other cards is read as it was; its next apply learns them."""
        f, host = self.fleet({"card": "enp7s0", "mac": MAC1, "address": "192.168.7.20/24", "wol": "d", "supports": "d", "seen": 5})
        host.name = "fig"
        wake.heard(f, "fig", "d d", "enp7s0;eno1 1 1 g pumbg")
        self.assertEqual(self.able(wake.known(f)["fig"])["why"], "cannot")
        self.assertEqual(wake.target(f, host)[0], MAC1)

    def test_the_mac_of_the_first_card_in_the_settings(self):
        """network.mac names the card that cannot: the packet goes to the one that can; another MAC there is the person's word."""
        self.card("eno1", MAC2, R8169 % ("2500Mb/s", "g", "yes"))
        f, host = self.fleet(self.learned())
        host.name = "fig"
        host.cfg["network"]["mac"] = MAC1
        self.assertEqual(wake.target(f, host)[0], MAC2)
        host.cfg["network"]["mac"] = "02:00:00:00:05:05"
        self.assertEqual(wake.target(f, host)[0], "02:00:00:00:05:05")
