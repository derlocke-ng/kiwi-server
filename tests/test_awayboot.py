"""The part of a laptop's boot system that unlocks its disk away from home (lib/kiwiserver/awayboot.py): its loop beside Clevis's own, against a made-up
boot system, and how Kiwi Agent puts it there and takes it out. Whole starts: tests/drills/away-boot.py."""
import hashlib
import os
import re
import runpy
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_agent_away
from kiwiserver import awayboot

DISK = "/dev/disk/by-uuid/abcd-1234"
SLOTS = """1: sss '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.30:7500"}]}}'
31: sss '{"t":1,"pins":{"tang":[{"url":"http://away@a.example.org:7675"},{"url":"http://away@b.example.org:7675"}]}}'
"""


class TestTheLoop(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("bin", "sys", "ask", "run", "lib", "net"):
            os.makedirs(os.path.join(self.t, d))
        self.w("bin/clevis", '#!/bin/sh\necho x >> %s/listed\n[ ! -e %s/fails ] || [ "$(wc -l < %s/listed)" -gt 3 ] || exit "$(cat %s/fails)"\ncat %s/slots\n' % ((self.t,) * 5))
        self.w("slots", SLOTS)
        self.w("bin/clevis-luks-common-functions", 'clevis_luks_unlock_device_by_slot() {\n    echo "$2" >> %s/asked\n    [ ! -e "%s/hangs.$2" ] || sleep 20\n'
               '    [ -e "%s/opens.$2" ] && echo the-key\n}\n' % (self.t, self.t, self.t))
        self.w("bin/curl", '#!/bin/bash\necho "${@: -1}" >> %s/probed\n[ -e %s/home ] || { [ ! -e %s/home.next ] || mv %s/home.next %s/home; exit 1; }\n' % ((self.t,) * 5))
        self.w("bin/ip", '#!/bin/bash\necho "$*" >> %s/ip\ncase "$*" in "-4 route show default") cat %s/route 2>/dev/null ;; *"addr show dev"*) cat %s/address."$6" 2>/dev/null ;; *"addr show"*) cat %s/address.* 2>/dev/null ;; esac\nexit 0\n' % ((self.t,) * 4))
        self.w("bin/udhcpc", '#!/bin/bash\necho "$*" >> %s/dhcp\n[ -e %s/lease ] && echo default > %s/route\n' % (self.t, self.t, self.t))
        for name in ("mount", "nmcli", "systemctl", "pidof"):
            self.w("bin/" + name, '#!/bin/bash\necho "%s $*" >> %s/said\n%s\n' % (name, self.t, "exit 1" if name in ("pidof", "nmcli") else ""))
        # The two parts of the reply can arrive in separate reads.
        self.w("reply", "#!/bin/bash\n{ cat; sleep .1; echo \" $*\"; } >> %s/replied\nrm -f %s/ask/ask.1\n" % (self.t, self.t))
        text = awayboot.LOOP
        for a, b in (("/run/systemd/ask-password", "/ask"), ("/run/kiwi-away", "/run/kiwi-away"), ("/run/NetworkManager", "/run/NetworkManager"),
                     ("/proc/mounts", "/mounts"), ("/sys/class/iscsi_session", "/iscsi"), ("/sys/class/nvme", "/nvme"), ("/sys/block", "/block"),
                     ("/run/net-", "/run/net-"), ("/sys/class/net", "/net"), ("/usr/lib/systemd/systemd-reply-password", "/reply"), ("/etc/resolv.conf", "/resolv"),
                     (awayboot.DIR, "/files")):
            self.assertIn(a, text)
            text = text.replace(a, self.t + b)
        self.assertIn('echo "${t%%.*}"', text)
        self.w("loop", text.replace('echo "${t%%.*}"', 'echo "$((${t%%.*} * ${FAST:-1}))"'))
        os.makedirs(self.t + "/files")
        for n, x in (("lan", awayboot.LAN), ("phone", awayboot.PHONE)):
            self.w("files/%s.nmconnection" % n, x)

    def w(self, p, text):
        with open(os.path.join(self.t, p), "w") as f:
            f.write(text)
        os.chmod(os.path.join(self.t, p), 0o755)

    def read(self, p):
        try:
            with open(os.path.join(self.t, p)) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def ask(self):
        """The disk's password is asked for, as systemd does it."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(self.t + "/sck")
        self.w("ask/ask.1", "[Ask]\nPID=1\nSocket=%s/sck\nId=cryptsetup:%s\nMessage=Please enter passphrase\n" % (self.t, DISK))

    def card(self, name, carrier, index=2):
        os.makedirs("%s/net/%s/device" % (self.t, name))
        self.w("net/%s/carrier" % name, "%d\n" % carrier)
        self.w("net/%s/ifindex" % name, "%d\n" % index)

    def run_loop(self, how, until=None, seconds=None, fast=1):
        """The loop for so long (4 s), or until this file is there (25 s at most). fast: its clock runs so many times faster."""
        seconds = seconds or (25 if until else 4)
        p = subprocess.Popen(["bash", self.t + "/loop", how], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], FAST=str(fast)), stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, start_new_session=True)
        end = time.monotonic() + seconds
        while time.monotonic() < end and not (until and self.read(until).endswith("\n")):
            time.sleep(.05)
        os.killpg(p.pid, signal.SIGKILL)
        return p.communicate()[0]

    def ssh_image(self, how="nm", driver="e1000"):
        self.w("ask/ask.1", "Id=cryptsetup:" + DISK + "\n")
        self.card("eth0", 1)
        os.symlink("/drivers/" + driver, self.t + "/net/eth0/device/driver")
        self.w("address.eth0", "2: eth0 inet 192.168.2.77/24 scope global\n")
        os.mkdir(self.t + "/boot")
        for name, value in (("root", DISK), ("ca.pem", "ours"), ("page", "https://control.test:8443"), ("addresses", "192.168.2.30 10.1.1.2"),
                            ("host_key", "key"), ("a" * 32, ""), ("sshd_config", "Port 2222")):
            self.w("boot/" + name, value + "\n")
        text = self.read("loop")
        for path, target in (("/etc/kiwi-boot", "/boot"), ("/run/kiwi-pc-ssh", "/run/kiwi-pc-ssh"),
                             ("/usr/sbin/sshd", "/bin/sshd"), ("/usr/sbin/dropbear", "/bin/dropbear"),
                             ("/scripts/local-bottom/kiwi-pc-ssh", "/bin/stop")):
            text = text.replace(path, self.t + target)
        self.w("loop", text.replace('while sleep "$pause"; do', 'for round in 1 2 3; do sleep .05;'))
        for command in ("sshd", "dropbear", "dropbearkey", "stop"):
            self.w("bin/" + command, f'#!/bin/sh\necho "{command} $*" >> {self.t}/said\n[ ! -e {self.t}/bad ]\n')
        self.w("bin/curl", r'''#!/bin/bash
cd ROOT
echo "$*" >> probed
case ${@: -1} in
    */adv) [ -e home ]; exit ;;
esac
[[ $* == *"--cacert ROOT/boot/ca.pem"* && $* == *"--resolve control.test:8443:192.168.2.30"* &&
   $* == *"--interface eth0"* && $* != *"--location"* && $* == *"https://control.test:8443/api/client/ca" ]] || exit 1
[ "$(cat boot/ca.pem)" = "$(cat issuer 2>/dev/null)" ] || exit 60
cat code
'''.replace("ROOT", self.t))
        self.w("code", "200")
        self.how = how

    def turns(self, change=""):
        self.w("said", "")
        self.w("probed", "")
        script = self.read("loop").replace('for round in 1 2 3; do', 'for round in 1 2 3; do\n' + change + "\n")
        subprocess.run(["bash", "-c", script + "\nwait; trap - EXIT; exit 0", "loop", self.how], cwd=self.t,
                       env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]), timeout=5, capture_output=True, check=True)
        return self.read("said")

    def test_without_clevis_the_loop_only_serves_ssh(self):
        self.ssh_image()
        self.w("issuer", "ours")
        os.remove(self.t + "/bin/clevis")
        self.w("bin/clevis-luks-common-functions", "exit 97\n")
        self.assertIn("start kiwi-pc-ssh@192.168.2.77.service", self.turns())
        self.assertEqual(self.read("asked"), "")
        self.assertNotIn("clevis", awayboot.SSH_DRACUT)
        self.assertIn("network-manager", awayboot.SSH_DRACUT)
        self.assertIn("auto_add_modules net", awayboot.SSH_HOOK)
        self.assertNotIn("echo clevis", awayboot.SSH_HOOK)

    def test_ready_proves_the_image_before_a_prompt_or_network(self):
        self.ssh_image()
        os.remove(self.t + "/ask/ask.1")
        for how, check in (("nm", "sshd -t -f"), ("lan", "dropbearkey -y -f")):
            self.how = how
            self.w("bad", "")
            self.assertIn(check, self.turns())
            self.assertEqual(self.read("run/kiwi-pc-ssh/ready"), "")
            os.remove(self.t + "/bad")
            self.assertIn(check, self.turns())
            self.assertEqual(self.read("run/kiwi-pc-ssh/ready"), "a" * 32 + "\n")
            self.assertEqual(self.read("ip") + self.read("probed"), "")
            os.remove(self.t + "/run/kiwi-pc-ssh/ready")

    def test_ssh_on_wired_address_only_at_home(self):
        self.ssh_image()
        self.assertNotIn("kiwi-pc-ssh@", self.turns())
        self.w("issuer", "another")
        self.assertNotIn("kiwi-pc-ssh@", self.turns())
        self.w("issuer", "ours")
        self.w("code", "302")
        self.assertNotIn("kiwi-pc-ssh@", self.turns())
        self.w("code", "200")
        self.assertEqual(self.turns().count("start kiwi-pc-ssh@192.168.2.77.service"), 1)
        self.assertEqual(self.read("probed").count("192.168.2.30 https://"), 1)
        self.assertIn("--capath " + self.t + "/boot", self.read("probed"))
        os.remove(self.t + "/issuer")
        self.w("home", "")
        self.assertNotIn("start kiwi-pc-ssh@", self.turns())

    def test_only_private_control_addresses(self):
        self.ssh_image()
        self.w("issuer", "ours")
        self.w("192.168.2.30", "")
        self.w("boot/addresses", "* 192.168.2.300 172.15.1.1 172.32.0.1 8.8.8.8 fe80::1 2001::1 fc12:::1 fd12:1 fd12::a::1 10.1 10.1.1.01\n")
        self.assertNotIn("start kiwi-pc-ssh@", self.turns())
        self.assertNotIn("--resolve", self.read("probed"))
        self.w("boot/addresses", "172.16.0.1 172.31.1.2 fc12::1 FD01::a 192.168.2.30\n")
        self.assertIn("start kiwi-pc-ssh@", self.turns())
        for address in ("172.16.0.1", "172.31.1.2", "[fc12::1]", "[FD01::a]"):
            self.assertIn("--resolve control.test:8443:" + address, self.read("probed"))

    def test_ula_only_card(self):
        self.ssh_image()
        self.w("issuer", "ours")
        self.w("address.eth0", "2: eth0 inet6 fd01::77/64 scope global\n")
        self.w("boot/addresses", "fd01::30\n")
        self.w("bin/curl", self.read("bin/curl").replace("8443:192.168.2.30", "8443:[fd01::30]"))
        self.assertIn("start kiwi-pc-ssh@fd01::77.service", self.turns())
        self.how = "lan"
        self.assertIn("-p [fd01::77]:2222", self.turns())
        for address in ("::", "::1", "ff02::1"):
            self.w("address.eth0", f"2: eth0 inet6 {address}/64 scope global\n")
            self.assertNotIn("dropbear -F", self.turns())

    def test_second_cable_proves_home(self):
        self.ssh_image()
        self.card("eth1", 1, 3)
        self.w("address.eth1", "3: eth1 inet 10.1.1.3/24 scope global\n")
        self.w("issuer", "ours")
        self.w("bin/curl", self.read("bin/curl").replace("interface eth0", "interface eth1"))
        events = self.turns('[ "$round" != 2 ] || echo 0 > net/eth1/carrier')
        self.assertIn("start kiwi-pc-ssh@10.1.1.3.service", events)
        self.assertIn("stop kiwi-pc-ssh@10.1.1.3.service", events)
        self.assertNotIn("start kiwi-pc-ssh@192", events)

    def test_ssh_stops_for_link_question_and_address_changes(self):
        self.ssh_image()
        self.w("issuer", "ours")
        for change in ("echo 0 > net/eth0/carrier", "echo '2: eth0 inet 10.0.0.2/24' > address.eth0",
                       "rm issuer; first=0; SECONDS=100; up() { echo 999999999; }", "rm ask/ask.1"):
            with self.subTest(change=change):
                self.w("issuer", "ours")
                self.w("net/eth0/carrier", "1")
                self.w("address.eth0", "2: eth0 inet 192.168.2.77/24\n")
                events = self.turns('[ "$round" != 2 ] || { ' + change + '; }')
                self.assertIn("stop kiwi-pc-ssh@192.168.2.77.service", events)
                if "10.0.0.2" in change:
                    self.assertIn("start kiwi-pc-ssh@10.0.0.2.service", events)

    def test_dead_listener_restarts(self):
        self.ssh_image()
        self.w("issuer", "ours")
        self.w("bin/systemctl", self.read("bin/systemctl") + '[ "$1" != is-active ]\n')
        for how, started in (("nm", "start kiwi-pc-ssh@"), ("lan", "dropbear -F")):
            with self.subTest(how=how):
                self.how = how
                self.assertEqual(self.turns().count(started), 3)

    def test_disk_identifiers(self):
        self.ssh_image()
        self.w("issuer", "ours")
        for kind in ("PARTUUID", "LABEL", "UUID"):
            with self.subTest(kind=kind):
                self.w("boot/root", "/dev/disk/by-" + kind.lower() + "/root\n")
                self.w("ask/ask.1", "Id=cryptsetup:" + kind + "=root\n")
                self.assertIn("start kiwi-pc-ssh@", self.turns())

    def test_another_disk_question_cannot_keep_ssh_open(self):
        self.ssh_image()
        self.w("issuer", "ours")
        events = self.turns('[ "$round" != 2 ] || echo Id=cryptsetup:/dev/other > ask/ask.1')
        self.assertIn("stop kiwi-pc-ssh@192.168.2.77.service", events)
        self.assertNotIn("start kiwi-pc-ssh@", self.turns())

    def test_disconnect_stops_ssh_before_another_network_wait(self):
        self.ssh_image()
        self.w("issuer", "ours")
        events = self.turns('''first=1
if [ "$round" = 2 ]; then
    echo "pause $pause" >> said
    echo 0 > net/eth0/carrier
    network() { echo "network" >> said; return 1; }
fi''')
        self.assertIn("pause 1", events)
        self.assertLess(events.index("stop kiwi-pc-ssh@"), events.index("network"))

    def test_ssh_rechecks_a_replugged_cable_even_with_the_same_address(self):
        self.ssh_image()
        self.w("issuer", "ours")
        self.w("net/eth0/carrier_down_count", "0")
        events = self.turns('[ "$round" != 2 ] || { rm issuer; echo 1 > net/eth0/carrier_down_count; }')
        self.assertEqual(events.count("start kiwi-pc-ssh@"), 1)
        self.assertEqual(events.count("stop kiwi-pc-ssh@"), 1)

    def test_ssh_never_on_phone_wifi_or_wildcard(self):
        self.ssh_image(driver="cdc_ncm")
        self.w("issuer", "ours")
        self.assertNotIn("kiwi-pc-ssh@", self.turns())
        os.remove(self.t + "/net/eth0/device/driver")
        os.mkdir(self.t + "/net/eth0/phy80211")
        self.assertNotIn("kiwi-pc-ssh@", self.turns())
        os.rmdir(self.t + "/net/eth0/phy80211")
        self.how = "phone"
        self.assertNotIn("dropbear", self.turns())
        self.how = "lan"
        self.assertIn("-p 192.168.2.77:2222 -s -j -k", self.turns())
        for address in ("0.0.0.0", "255.255.255.255", "127.0.0.1", "10.1.1.256"):
            self.w("address.eth0", f"2: eth0 inet {address}/0\n")
            self.assertNotIn("dropbear -F", self.turns())

    def test_away_it_asks_for_the_second_slot_alone_and_answers(self):
        self.ask()
        self.w("route", "default via 10.0.0.1\n")
        self.w("opens.31", "")
        self.run_loop("lan", until="replied")
        self.assertEqual(self.read("replied"), "the-key 1 %s/sck\n" % self.t)
        self.assertEqual(set(self.read("asked").split()), {"31"})
        self.assertEqual(set(self.read("probed").split()), {"http://192.168.2.30:7500/adv"})        # never the masters' port
        self.assertEqual(self.read("run/kiwi-away/state"), "away\n")

    def test_at_home_it_asks_nobody(self):
        self.ask()
        for f in ("home", "opens.31"):
            self.w(f, "")
        self.w("route", "default via 192.168.2.1\n")
        self.run_loop("lan")
        self.assertEqual((self.read("asked"), self.read("replied"), self.read("run/kiwi-away/state")), ("", "", "home\n"))
        self.assertEqual(len(self.read("probed").split()), 1)                                       # (asked again after 30 s)

    def test_before_anybody_asks_for_the_password_it_does_nothing(self):
        self.w("route", "default via 10.0.0.1\n")
        self.card("enp1s0", 1)
        for how in ("lan", "nm"):
            self.run_loop(how, seconds=2.5)
        self.assertEqual([self.read(x) for x in ("asked", "probed", "dhcp", "listed", "ip", "said")], [""] * 6)

    def test_without_a_network_it_asks_for_no_address(self):
        self.ask()
        self.card("enp1s0", 0)
        self.run_loop("lan", fast=10)
        self.assertEqual((self.read("run/kiwi-away/state"), self.read("dhcp"), self.read("asked")), ("none\n", "", ""))

    def test_one_that_leads_nowhere_holds_up_no_other(self):
        self.ask()
        self.w("slots", SLOTS + '30: sss \'{"t":1,"pins":{"tang":[{"url":"http://away@c.example.org:7600"}]}}\'\n')
        self.w("route", "default via 10.0.0.1\n")
        self.w("hangs.31", "")
        self.run_loop("lan", seconds=5)
        got = self.read("asked").split()
        self.assertEqual(got.count("31"), 1)                                                        # (one question at a time)
        self.assertGreater(got.count("30"), 2)

    def test_dns_from_the_boot_systems_own_dhcp(self):
        self.ask()
        self.w("route", "default via 10.0.0.1\n")
        self.w("run/net-eth0.conf", "DEVICE='eth0'\nIPV4DNS0='10.0.0.53'\nIPV4DNS1='0.0.0.0'\n")
        self.run_loop("lan", until="asked")
        self.assertEqual(self.read("resolv"), "nameserver 10.0.0.53\n")

    def test_a_phone_waits_for_what_the_cable_finds_out(self):
        self.ask()
        self.card("usb0", 1, 7)
        self.w("lease", "")
        os.makedirs(self.t + "/run/kiwi-away")
        for state in ("cable", "home"):
            self.w("run/kiwi-away/state", state + "\n")
            self.run_loop("phone", seconds=3)
            self.assertEqual(self.read("asked"), "", state)
        for state in ("none", "away"):
            self.w("run/kiwi-away/state", state + "\n")
            self.run_loop("phone", until="asked")
            self.assertEqual(set(self.read("asked").split()), {"31"})
            os.remove(self.t + "/asked")
        self.assertIn("-i usb0 ", self.read("dhcp"))

    def test_a_lan_adapter_with_a_phones_driver_opens_at_home(self):
        self.ask()
        self.card("enx0", 1, 7)
        for f in ("home", "opens.1", "lease"):
            self.w(f, "")
        self.run_loop("phone", until="replied")
        self.assertEqual(set(self.read("asked").split()), {"1"})

    def test_the_busybox_that_came_along_asks_for_the_address(self):
        self.ask()
        self.card("enx0", 1, 7)
        os.symlink("/drivers/cdc_ncm", self.t + "/net/enx0/device/driver")
        self.w("bin/udhcpc", "#!/bin/sh\nexit 127\n")
        self.w("files/busybox", '#!/bin/sh\necho "$*" > %s/big; echo "2: enx0 inet 192.168.2.77/24" > %s/address.enx0\n' % (self.t, self.t))
        self.run_loop("phone", until="big")
        self.assertEqual(self.read("big").split()[:3], ["udhcpc", "-i", "enx0"])

    def test_a_tang_server_at_home_with_a_port_like_the_masters(self):
        """Its port alone made its slot one for away from home, which nobody asks at home: such a PC waited for its password (outside review)."""
        line = '%d: sss \'{"t":1,"pins":{"tang":[%s]}}\'\n'
        home, name, usual, far = ('{"url":"%s"}' % u for u in ("http://192.168.2.30:7675", "http://ring.example.net:7675", "http://192.168.2.31:7500", "http://away@a.example.org:7675"))
        self.ask()
        self.card("enx0", 1, 7)
        os.symlink("/drivers/cdc_ncm", self.t + "/net/enx0/device/driver")
        self.w("bin/udhcpc", '#!/bin/sh\necho "2: enx0 inet 192.168.2.77/24" > %s/address.enx0\n' % self.t)
        self.w("home", "")
        for slots, want in ((line % (1, home), "1"), (line % (1, name), "1"), (line % (1, usual + "," + name), "1"), (line % (1, home) + line % (31, far), "1"),
                            (line % (1, '{"url":"http://[fd00::30]:7675"}') + line % (31, far), "1")):
            self.w("slots", slots)
            self.run_loop("phone", until="asked")
            self.assertEqual(set(self.read("asked").split()), {want}, slots)
            os.remove(self.t + "/asked")
        os.remove(self.t + "/home")                                                                 # (and away from home the public one alone)
        self.w("slots", line % (1, home) + line % (31, far))
        self.w("route", "default via 10.0.0.1\n")
        self.run_loop("nm", until="asked")
        self.assertEqual(set(self.read("asked").split()), {"31"})

    def test_a_list_that_fails_or_is_empty_is_asked_for_again(self):
        for rc in ("1", "0"):
            self.ask()
            for f in ("home", "opens.1"):
                self.w(f, "")
            self.w("fails", rc)
            self.w("route", "default via 192.168.2.1\n")
            self.run_loop("nm", until="replied")
            self.assertEqual(set(self.read("asked").split()), {"1"}, rc)
            for f in ("asked", "replied", "listed", "sck"):
                os.remove(os.path.join(self.t, f))

    def test_a_tang_server_that_comes_later_is_found_within_seconds(self):
        """A home router or a Tang server that starts beside the PC: the first no counted for half a minute."""
        self.ask()
        for f in ("home.next", "opens.1"):
            self.w(f, "")
        self.w("route", "default via 192.168.2.1\n")
        began = time.monotonic()
        self.run_loop("nm", until="replied")
        self.assertLess(time.monotonic() - began, 15)
        self.assertEqual(self.read("probed").split(), ["http://192.168.2.30:7500/adv"] * 2)
        self.assertIn("1", self.read("asked").split())

    def test_a_usb_lan_lease_without_a_gateway_opens_only_at_home(self):
        self.ask()
        self.card("enx0", 1, 7)
        os.symlink("/drivers/cdc_ncm", self.t + "/net/enx0/device/driver")
        self.w("bin/udhcpc", '#!/bin/sh\necho "2: enx0 inet 192.168.2.77/24" > %s/address.enx0\n' % self.t)
        for f in ("home", "opens.1", "opens.31"):
            self.w(f, "")
        self.run_loop("phone", seconds=3)
        self.assertEqual(self.read("asked").split(), ["1"])
        self.assertEqual(self.read("replied"), "the-key 1 %s/sck\n" % self.t)

    def test_an_ipv4_lease_leaves_ipv6_alone(self):
        env = dict(PATH=self.t + "/bin:" + os.environ["PATH"], interface="enx0", ip="192.168.2.77")
        subprocess.run(["sh", "-s", "bound"], input=awayboot.DHCP, env=env, text=True, check=True)
        self.assertEqual(self.read("ip").splitlines(), ["-4 addr flush dev enx0", "addr add 192.168.2.77/24 dev enx0"])

    def test_a_connected_lan_without_a_gateway_tells_the_phone_to_wait(self):
        self.ask()
        self.card("enp1s0", 1)
        self.w("address.enp1s0", "2: enp1s0 inet 192.168.2.77/24\n")
        self.w("home", "")
        self.run_loop("lan", seconds=2.5)
        self.assertEqual(self.read("run/kiwi-away/state"), "home\n")
        self.assertEqual(self.read("probed").split(), ["http://192.168.2.30:7500/adv"])

    def test_fedora_at_home_the_first_slot_and_never_the_second(self):
        """Clevis's own loop asked at home before there was a network, failed at once, and the second slot opened (2 of 3 starts, lab, 30 Dec)."""
        self.ask()
        self.card("enp1s0", 1)
        for f in ("opens.1", "opens.31"):
            self.w(f, "")
        self.w("route", "default via 10.77.5.143\n")                    # (a phone's; the LAN card has a cable in and no address yet)
        self.run_loop("nm", seconds=3)
        self.assertEqual((self.read("asked"), self.read("replied")), ("", ""))
        self.w("address.enp1s0", "2: enp1s0 inet 192.168.2.77/24\n")
        self.w("home", "")
        self.run_loop("nm", until="replied")
        self.assertEqual(set(self.read("asked").split()), {"1"})

    def test_fedora_away_a_lan_that_gives_no_address_holds_it_up_for_seconds_only(self):
        self.ask()
        self.card("enp1s0", 1)
        self.w("route", "default via 10.77.5.143\n")
        self.w("opens.31", "")
        self.run_loop("nm", seconds=3)
        self.assertEqual(self.read("asked"), "")
        self.run_loop("nm", until="replied", fast=10)
        self.assertEqual(set(self.read("asked").split()), {"31"})

    def test_a_card_without_a_link_yet_holds_the_phone_up_for_six_seconds(self):
        """A network card takes seconds for its link: a phone that is there first is not the way out at home."""
        self.ask()
        self.card("enp1s0", 0)
        self.w("route", "default via 10.77.5.143\n")
        self.run_loop("nm", seconds=3)
        self.assertEqual(self.read("asked"), "")
        self.run_loop("nm", until="asked", fast=10)
        self.assertEqual(set(self.read("asked").split()), {"31"})
        os.remove(self.t + "/route")
        self.run_loop("lan", seconds=3)
        self.assertEqual(self.read("run/kiwi-away/state"), "cable\n")
        self.run_loop("lan", seconds=3, fast=10)
        self.assertEqual(self.read("run/kiwi-away/state"), "none\n")

    def test_a_wireless_card_is_waited_for_by_nobody(self):
        self.ask()
        self.card("wlp2s0", 0)
        os.makedirs(self.t + "/net/wlp2s0/phy80211")
        self.w("route", "default via 10.77.5.143\n")
        self.run_loop("nm", until="asked", seconds=8)        # (a cable would be waited for 15 s)
        self.assertEqual(set(self.read("asked").split()), {"31"})

    def test_at_home_a_master_that_does_not_answer_holds_nothing_up(self):
        """Debian: Clevis's own loop asks both slots in turn and can stand still at the second. This one tries the first meanwhile, after Clevis's turn."""
        self.ask()
        for f in ("home", "opens.1", "hangs.31"):
            self.w(f, "")
        self.w("route", "default via 192.168.2.1\n")
        self.run_loop("lan", seconds=4)
        self.assertEqual(self.read("asked"), "")
        self.run_loop("lan", until="replied", fast=10)
        self.assertEqual(set(self.read("asked").split()), {"1"})

    def test_clevis_does_not_wait_for_our_network(self):
        self.assertNotIn("clevis-luks-askpass", awayboot.DRACUT)
        self.assertNotIn("ExecStartPre", "".join(text for _, _, text in awayboot.FEDORA))

    def test_fedora_opens_at_an_ipv6_only_home_without_a_gateway(self):
        self.ask()
        self.card("enp1s0", 1)
        self.w("slots", SLOTS.replace("192.168.2.30", "[2001:db8::30]"))
        self.w("bin/ip", '#!/bin/sh\ncase "$*" in "-6 -o addr show"*) echo "2: enp1s0 inet6 2001:db8::77/64 scope global" ;; esac\n')
        for f in ("home", "opens.1", "opens.31"):
            self.w(f, "")
        self.run_loop("nm", until="asked")
        self.assertEqual(self.read("asked").split(), ["1"])
        self.assertEqual(self.read("probed").split(), ["http://[2001:db8::30]:7500/adv"])

    def test_an_ipv6_default_route_can_reach_the_master(self):
        self.ask()
        self.w("bin/ip", '#!/bin/sh\ncase "$*" in "-6 route show default") echo "default via fe80::1 dev enp1s0" ;; esac\n')
        self.w("opens.31", "")
        self.run_loop("nm", until="asked")
        self.assertEqual(self.read("asked").split(), ["31"])

    def test_networkmanager_is_started_once(self):
        self.ask()
        self.run_loop("nm", seconds=3.5)
        self.assertEqual(self.read("said").count("systemctl start --no-block nm-initrd.service"), 1)
        at = self.t + "/run/NetworkManager/system-connections/"
        self.assertEqual({n: os.stat(at + n).st_mode & 0o777 for n in os.listdir(at)}, {"kiwi-away-lan.nmconnection": 0o600, "kiwi-away-phone.nmconnection": 0o600})
        self.assertIn("[ipv6]\nmethod=auto\nroute-metric=5000", self.read("run/NetworkManager/system-connections/kiwi-away-phone.nmconnection"))
        self.run_loop("stop", seconds=1)
        self.assertEqual(os.listdir(at), [])

    def brought(self):
        """Its NetworkManager has one card by our connection and another one by the person's own."""
        os.makedirs(self.t + "/run/kiwi-away")
        os.makedirs(self.t + "/run/NetworkManager/devices")
        os.makedirs(self.t + "/run/NetworkManager/system-connections")
        self.w("run/kiwi-away/nm", "")
        self.card("enp1s0", 1, 2)
        self.card("enp2s0", 1, 3)
        uuid = re.search("(?m)^uuid=(.*)$", awayboot.LAN).group(1)
        self.assertEqual(re.search("(?m)^uuid=(.*)$", awayboot.PHONE).group(1)[:-1], uuid[:-1])
        self.w("run/NetworkManager/devices/2", "[device]\nmanaged=true\nconnection-uuid=%s\n" % uuid)
        self.w("run/NetworkManager/devices/3", "[device]\nconnection-uuid=bfd230ea-b8ad-4c2e-8b52-3e2c846cbe52\n")
        self.w("run/NetworkManager/system-connections/kiwi-away-lan.nmconnection", awayboot.LAN)

    def test_our_card_goes_down_and_no_other(self):
        """systemd ends NetworkManager first: the card kept its address, and the running system had no DNS servers and left the person's own
        profile unused (tests/drills/pc-boot-ssh-vm.py)."""
        self.brought()
        self.run_loop("stop", seconds=1)
        self.assertEqual([x for x in self.read("ip").splitlines() if "flush" in x or "down" in x], ["addr flush dev enp1s0", "link set enp1s0 down"])
        self.assertEqual(os.listdir(self.t + "/run/NetworkManager/devices"), ["3"])
        self.assertEqual(os.listdir(self.t + "/run/NetworkManager/system-connections"), [])
        self.assertFalse(os.path.exists(self.t + "/run/kiwi-away/nm"))

    def test_it_waits_for_the_notes_of_a_networkmanager_that_ends(self):
        self.brought()
        os.rename(self.t + "/run/NetworkManager/devices/2", self.t + "/note")
        self.w("bin/systemctl", '#!/bin/bash\necho x >> %s/turns\n[ "$(wc -l < %s/turns)" -lt 4 ] && { echo deactivating; exit; }\n'
               'mv %s/note %s/run/NetworkManager/devices/2; echo inactive\n' % ((self.t,) * 4))
        self.run_loop("stop", seconds=2)
        self.assertIn("link set enp1s0 down", self.read("ip"))

    def test_a_system_on_the_network_keeps_its_cards(self):
        for path, text in (("mounts", "srv:/root /sysroot nfs4 rw 0 0\n"), ("iscsi/session1", ""), ("nvme/nvme0/transport", "tcp\n"), ("block/nbd0/pid", "7\n")):
            with self.subTest(path):
                self.brought()
                os.makedirs(os.path.dirname(os.path.join(self.t, path)), exist_ok=True)
                self.w(path, text)
                self.run_loop("stop", seconds=1)
                self.assertNotRegex(self.read("ip"), "flush|down")
                self.assertNotIn("nmcli", self.read("said"))
                for d in ("run", "net", path.split("/")[0]):
                    d = os.path.join(self.t, d)
                    shutil.rmtree(d) if os.path.isdir(d) else os.unlink(d)
                os.makedirs(self.t + "/net")

    def test_home_with_such_a_port_beside_one_that_is_gone(self):
        """A USB LAN adapter, a Tang server at home on 7675 under a name, and another one that does not answer: its port alone made the one that
        does one for away from home, and the loop asked nobody (outside review)."""
        self.ask()
        self.card("enx0", 1, 7)
        os.symlink("/drivers/cdc_ncm", self.t + "/net/enx0/device/driver")
        self.w("bin/udhcpc", '#!/bin/sh\necho "2: enx0 inet 192.168.2.77/24" > %s/address.enx0\n' % self.t)
        self.w("bin/curl", '#!/bin/bash\n[[ $* == *home.example:7675/adv ]]\n')
        self.w("opens.1", "")
        self.w("slots", """1: sss '{"t":1,"pins":{"tang":[{"url":"http://home.example:7675"}]}}'\n2: sss '{"t":1,"pins":{"tang":[{"url":"http://192.168.10.2:7500"}]}}'\n""")
        self.run_loop("phone", until="replied")
        self.assertIn("1", self.read("asked").split())


# What phoenix-desktop's image has a copy of, by the first 16 digits of its checksum
IMAGE = "0eeaf1327b223a7d"


class TestTheScripts(unittest.TestCase):
    def test_the_images_copy_is_written_again(self):
        """An OS image has this part from its own repository: a change here reaches it only when somebody writes it there."""
        have = hashlib.sha256(repr((awayboot.FEDORA, awayboot.WANTS)).encode()).hexdigest()[:16]
        self.assertEqual(have, IMAGE, "Fedora's part of the boot system changed: run tools/kiwi-boot-part.sh THIS-CHECKOUT in phoenix-desktop, commit the "
                         "files there (its build compares them with the newest release), then put the checksum into IMAGE")

    def test_they_are_clean(self):
        expected = {"LOOP": ("while sleep", "clevis_luks_unlock_device_by_slot", "network; available=$?; ssh_turn", 'which "$d"', 'try "$d" "$s"'),
                    "DHCP": ("ip addr add", "route replace default"), "CARD": ("ip link set", "netns"),
                    "HOOK": ("manual_add_modules", "copy_exec", "copy_file"), "PREMOUNT": ("loop lan", "loop phone", "/card"),
                    "BOTTOM": ("phone.pid", "lan.pid", "kill", "ip addr flush")}
        for name, commands in expected.items():
            text = getattr(awayboot, name)
            shell = "bash" if name == "LOOP" else "sh"
            self.assertTrue(text.startswith("#!/bin/" + shell + "\n"), name)
            for command in commands:
                self.assertIn(command, text, name)
            r = subprocess.run([shell, "-n"], input=text, text=True, capture_output=True)
            self.assertEqual((r.returncode, r.stderr), (0, ""), name)
            self.assertNotIn("@", re.sub(r"\$[@{]|\"\$@\"|\[@\]", "", text.replace(awayboot.MARK, "").replace("kiwi-pc-ssh@", "")), name)
            if shutil.which("shellcheck"):
                r = subprocess.run(["shellcheck", "-S", "warning", "-e", "SC2154", "-s", shell, "-"], input=text, text=True, capture_output=True)
                self.assertEqual(r.returncode, 0, name + ": " + r.stdout)

    def test_a_busybox_that_asks_for_an_address_comes_along(self):
        """Ubuntu 24.04's for boot systems cannot, its other one can: there a phone, or a cable that came later, never got one."""
        with tempfile.TemporaryDirectory() as d:
            def w(p, text):
                os.makedirs(os.path.dirname(os.path.join(d, p)), exist_ok=True)
                with open(os.path.join(d, p), "w") as f:
                    f.write(text)
                os.chmod(os.path.join(d, p), 0o755)
            w("functions", "manual_add_modules() { :; }\ncopy_file() { :; }\ncopy_exec() { echo \"$*\" >> %s/copied; }\ncp() { :; }\n" % d)
            hook = awayboot.HOOK.replace("/usr/share/initramfs-tools/hook-functions", d + "/functions").replace("/usr/lib/initramfs-tools/bin/busybox", d + "/small").replace("/usr/bin/busybox", d + "/big")
            for small, big, comes in (("echo ip", "echo udhcpc", True), ("echo ip; echo udhcpc", "echo udhcpc", False), ("echo ip", "echo ip", False), (None, "echo udhcpc", False)):
                for name, text in (("small", small), ("big", big)):
                    w(name, "#!/bin/sh\n%s\n" % text)
                if small is None:
                    os.remove(d + "/small")             # (Debian: the one busybox there is)
                w("copied", "")
                self.assertEqual(subprocess.run(["sh", "-eu", "-c", hook], env=dict(os.environ, DESTDIR=d)).returncode, 0)
                with open(d + "/copied") as f:
                    self.assertEqual("%s/big %s/busybox" % (d, awayboot.DIR) in f.read().splitlines(), comes, (small, big))

    def test_nothing_is_waited_for_at_the_start(self):
        """The password prompt comes as before: everything in init-premount runs beside it."""
        lines = [x for x in awayboot.PREMOUNT.splitlines() if x and not x.startswith("#")]
        self.assertEqual([x for x in lines if x.endswith("&") or x == "exit 0"][-1], "exit 0")
        self.assertRegex(awayboot.PREMOUNT, r"(?s)\(   i=0.*sleep.*\) </dev/null >/dev/null 2>&1 &\nexit 0\n$")
        with tempfile.TemporaryDirectory() as folder:
            for name in ("loop", "unshare", "card"):
                path = os.path.join(folder, name)
                with open(path, "w") as f:
                    f.write("#!/bin/sh\nexec sleep 10\n")
                os.chmod(path, 0o755)
            script = awayboot.PREMOUNT.replace(awayboot.DIR, folder).replace("/run/kiwi-away", folder)
            start = time.monotonic()
            process = subprocess.Popen(["sh", "-c", script], start_new_session=True, env=dict(os.environ, PATH=folder + ":" + os.environ["PATH"]))
            try:
                self.assertEqual(process.wait(timeout=2), 0)
                self.assertLess(time.monotonic() - start, 2)
                self.assertTrue(os.path.isfile(folder + "/lan.pid"))
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
        self.assertNotIn("network-online", awayboot.SERVICE)
        self.assertIn("ConditionPathExists=/etc/initrd-release", awayboot.SERVICE)


class TestBootDrill(unittest.TestCase):
    def setUp(self):
        self.drill = runpy.run_path(os.path.join(os.path.dirname(__file__), "drills", "away-boot.py"))

    def test_home_takes_at_most_thirty_seconds_from_the_prompt(self):
        for case in ("home", "home-usb", "home-no-master", "home-demand", "image-home"):
            for elapsed in (30, 30.1, 94):
                at = {"prompt": 4, "up": 4 + elapsed, "allowed": 12}
                problems = self.drill["wrong"](case, {"at": at, "asked": {"home": 1, "public": 0, "knocks": 0}, "by": []})
                self.assertEqual(bool(problems), elapsed > 30, (case, elapsed, problems))

    def test_default_run_uses_the_disks_built_by_default(self):
        lab = self.drill["Lab"]
        with mock.patch.object(lab, "build") as build, mock.patch.object(lab, "vm"), mock.patch.object(lab, "one", return_value={"wrong": []}) as one:
            self.drill["main"](["build", "fedora"])
            self.drill["main"](["run", "fedora", "--runs", "1"])
            self.assertEqual(build.call_args.args[1], ["base", "home", "away"])
            cases = [call.args[1] for call in one.call_args_list]
            self.assertCountEqual(cases, [c for c, (disk, *_) in self.drill["CASES"].items() if not disk.startswith("image")])
            one.reset_mock()
            self.drill["main"](["run", "fedora", "image-home", "--runs", "1"])
            one.assert_called_once_with("fedora", "image-home", 1)


class TestTheAgent(test_agent_away.TestTheDisk):
    """The files go to a computer whose disk is bound to a Tang server, away from home or not, and leave with that binding."""
    locals().update({k: None for k in dir(test_agent_away.TestTheDisk) if k.startswith("test_")})

    def setUp(self):
        super().setUp()
        self.script = self.script.replace("/usr/share/initramfs-tools", self.t + "/share-tools").replace("/usr/lib/dracut", self.t + "/dracut")
        os.remove(self.t + "/state/boot.sum")
        self.w("bin/update-initramfs", '#!/bin/sh\necho "$*" >> %s/made\n[ ! -e %s/broken ] || { echo "no space" >&2; exit 1; }\n' % (self.t, self.t), 0o755)

    def files(self):
        return sorted(os.path.relpath(os.path.join(d, n), self.t) for top in ("sys", "units") for d, _s, names in os.walk(os.path.join(self.t, top)) for n in names
                      if "kiwi-away" in os.path.join(d, n))

    def debian(self):
        os.makedirs(self.t + "/share-tools")
        self.w("share-tools/hook-functions", "")

    def test_debian(self):
        self.debian()
        self.profiled(away=test_agent_away.AWAY)
        self.assertEqual(self.files(), [])                      # (the boot system with the next report, and the slot with the one after it)
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})
        want = sorted("sys" + p[len("/etc"):] for p, _m, _t in awayboot.DEBIAN)
        self.assertEqual((self.files(), self.read("made")), (want, "-u -k all\n"))
        for p, mode, text in awayboot.DEBIAN:
            at = self.t + "/sys" + p[len("/etc"):]
            self.assertEqual((oct(os.stat(at).st_mode & 0o777), len(self.read(at[len(self.t) + 1:])) > 0), ("0o%d" % mode, bool(text)), p)
        self.assertEqual(self.facts().get("away_boot"), "next")
        self.run_agent()
        self.assertEqual((self.read("made"), self.disk()["31"]), ("-u -k all\n", "away"))      # once
        self.profiled()                                         # (Away from home off: at home it needs it as before)
        self.assertEqual((self.disk(), self.files(), self.read("made")), ({"0": "password", "1": "home"}, want, "-u -k all\n"))
        self.profiled(home=None)
        self.assertEqual((self.disk(), self.files(), self.read("made"), self.facts().get("away_boot")), ({"0": "password"}, [], "-u -k all\n" * 2, None))

    def test_a_pc_that_never_leaves_home(self):
        """Fedora's boot system has no network without a kernel argument: its disk never opened by itself (lab, 30 Dec 2026)."""
        self.fedora()
        self.profiled()
        self.run_agent()
        self.assertEqual((self.disk(), self.read("made")), ({"0": "password", "1": "home"}, "-f --regenerate-all\n"))
        self.assertIn("units/sysinit.target.wants/kiwi-away.service", self.files())
        self.assertIn("its boot system brings the network for its Tang servers", self.read("logged"))

    def test_one_bound_to_nothing_keeps_its_boot_system(self):
        self.debian()
        self.disk({"0": ["my-own", None]})
        for f in ("unlock.json", "unlock.slot", "unlock.sum"):
            os.remove(self.t + "/state/" + f)
        self.profiled(home=None)
        self.run_agent()
        self.assertEqual((self.files(), self.read("made")), ([], ""))

    def test_a_boot_system_that_cannot_be_made_has_no_half_of_it(self):
        self.debian()
        self.w("broken", "")
        self.profiled(away=test_agent_away.AWAY)
        self.run_agent()
        self.assertEqual((self.files(), self.read("state/boot.sum")), ([], ""))
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})
        self.assertIsNone(self.facts().get("away_to"))
        self.assertIn("could not be made with the network for its Tang servers: no space", self.read("logged"))
        self.run_agent()
        self.assertEqual(self.read("made").count("\n"), 2)      # (tried again a day later)
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})
        os.remove(self.t + "/broken")
        os.utime(self.t + "/state/boot.tried", (0, 0))
        self.run_agent()
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})

    def fedora(self):
        os.makedirs(self.t + "/dracut/modules.d")
        for name in ("dracut", "nmcli"):
            self.w("bin/" + name, '#!/bin/sh\n[ %s != dracut ] || echo "$*" >> %s/made\n' % (name, self.t), 0o755)

    def test_fedora(self):
        self.fedora()
        drop_in = "units/clevis-luks-askpass.service.d/kiwi-away.conf"
        os.makedirs(os.path.dirname(self.t + "/" + drop_in))
        self.w(drop_in, "[Service]\nExecStartPre=-/etc/kiwi-away/loop wait\n")
        self.profiled(away=test_agent_away.AWAY)
        self.run_agent()
        self.assertFalse(os.path.exists(self.t + "/" + drop_in))
        self.assertEqual(self.read("made"), "-f --regenerate-all\n")
        self.assertIn("units/sysinit.target.wants/kiwi-away.service", self.files())
        self.assertEqual(os.readlink(self.t + "/units/sysinit.target.wants/kiwi-away.service"), "../kiwi-away.service")
        self.profiled(home=None)
        self.assertEqual(self.files(), [])

    def test_an_os_image_keeps_its_boot_system(self):
        self.debian()
        self.w("bin/rpm-ostree", "#!/bin/sh\nexit 0\n", 0o755)
        self.profiled(away=test_agent_away.AWAY)
        self.run_agent()
        self.run_agent()
        self.assertEqual((self.files(), self.read("made"), self.facts().get("away_boot")), ([], "", "image"))


if __name__ == "__main__":
    unittest.main()
