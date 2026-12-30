"""The part of a laptop's boot system that unlocks its disk away from home (lib/kiwiserver/awayboot.py): its loop beside Clevis's own, against a made-up
boot system, and how Kiwi Agent puts it there and takes it out. Whole starts: tests/drills/away-boot.py."""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_agent_away
from kiwiserver import awayboot, unlock

DISK = "/dev/disk/by-uuid/abcd-1234"
SLOTS = """1: sss '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.30:7500"}]}}'
31: sss '{"t":1,"pins":{"tang":[{"url":"http://a.example.org:7675"},{"url":"http://b.example.org:7675"}]}}'
"""


class TestTheLoop(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("bin", "sys", "ask", "run", "lib", "net"):
            os.makedirs(os.path.join(self.t, d))
        self.w("bin/clevis", "#!/bin/sh\necho x >> %s/listed\ncat %s/slots\n" % (self.t, self.t))
        self.w("slots", SLOTS)
        self.w("bin/clevis-luks-common-functions", 'clevis_luks_unlock_device_by_slot() {\n    echo "$2" >> %s/asked\n    [ ! -e "%s/hangs.$2" ] || sleep 20\n'
               '    [ -e "%s/opens.$2" ] && echo the-key\n}\n' % (self.t, self.t, self.t))
        self.w("bin/curl", '#!/bin/bash\necho "${@: -1}" >> %s/probed\n[ -e %s/home ]\n' % (self.t, self.t))
        self.w("bin/ip", '#!/bin/bash\necho "$*" >> %s/ip\ncase "$*" in "-4 route show default") cat %s/route 2>/dev/null ;; *"addr show dev"*) cat %s/address."$6" 2>/dev/null ;; *"addr show"*) cat %s/address.* 2>/dev/null ;; esac\nexit 0\n' % ((self.t,) * 4))
        self.w("bin/udhcpc", '#!/bin/bash\necho "$*" >> %s/dhcp\n[ -e %s/lease ] && echo default > %s/route\n' % (self.t, self.t, self.t))
        for name in ("mount", "nmcli", "systemctl", "pidof"):
            self.w("bin/" + name, '#!/bin/bash\necho "%s $*" >> %s/said\n%s\n' % (name, self.t, "exit 1" if name in ("pidof", "nmcli") else ""))
        self.w("reply", "#!/bin/bash\n{ cat; echo \" $*\"; } >> %s/replied\nrm -f %s/ask/ask.1\n" % (self.t, self.t))
        text = awayboot.LOOP
        for a, b in (("/run/systemd/ask-password", "/ask"), ("/run/kiwi-away", "/run/kiwi-away"), ("/run/NetworkManager", "/run/NetworkManager"),
                     ("/run/net-", "/run/net-"), ("/sys/class/net", "/net"), ("/usr/lib/systemd/systemd-reply-password", "/reply"), ("/etc/resolv.conf", "/resolv"),
                     ("/etc/initrd-release", "/initrd-release"), (awayboot.DIR, "/files")):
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

    def run_loop(self, how, until=None, seconds=4.0, fast=1):
        """The loop for so long, or until this file is there. fast: its clock runs so many times faster."""
        p = subprocess.Popen(["bash", self.t + "/loop", how], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], FAST=str(fast)), stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, start_new_session=True)
        end = time.monotonic() + (seconds if until is None else 25)
        while time.monotonic() < end and not (until and self.read(until)):
            time.sleep(.05)
        import signal
        os.killpg(p.pid, signal.SIGKILL)
        return p.communicate()[0]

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
        self.w("slots", SLOTS + '30: sss \'{"t":1,"pins":{"tang":[{"url":"http://c.example.org:7600"}]}}\'\n')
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
        self.run_loop("nm", until="asked", seconds=3)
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

    def test_clevis_waits_for_the_first_address_in_the_boot_system_alone(self):
        def waits():
            p = subprocess.Popen(["bash", self.t + "/loop", "wait"], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]))
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
            time.sleep(1.5)
            return p
        self.assertEqual(waits().poll(), 0)                             # (a disk asked for later, in the running system)
        self.w("initrd-release", "")
        p = waits()
        self.assertIsNone(p.poll())
        self.card("enp1s0", 1)
        self.w("address.usb0", "3: usb0 inet 10.77.5.12/24\n")         # (a phone was first: the LAN is still waited for)
        time.sleep(1.5)
        self.assertIsNone(p.poll())
        self.w("address.enp1s0", "2: enp1s0 inet 192.168.2.77/24\n")
        self.assertEqual(p.wait(5), 0)
        self.assertFalse(os.path.isdir(self.t + "/run/kiwi-away"))      # (that folder says that this start had the loop)
        self.assertIn("ExecStartPre=-%s/loop wait\n" % awayboot.DIR, awayboot.WAIT)
        self.assertIn(awayboot.WAITS, awayboot.DRACUT)

    def test_networkmanager_is_started_once(self):
        self.ask()
        self.run_loop("nm", seconds=3.5)
        self.assertEqual(self.read("said").count("systemctl start --no-block nm-initrd.service"), 1)
        at = self.t + "/run/NetworkManager/system-connections/"
        self.assertEqual({n: os.stat(at + n).st_mode & 0o777 for n in os.listdir(at)}, {"kiwi-away-lan.nmconnection": 0o600, "kiwi-away-phone.nmconnection": 0o600})
        self.run_loop("stop", seconds=1)
        self.assertEqual(os.listdir(at), [])

    def test_the_masters_ports_are_the_ones_it_knows(self):
        self.assertEqual((unlock.RELAY_BASE, unlock.RELAY_SPAN), (7600, 200))
        for n in range(7600, 7800):
            self.assertRegex(str(n), "^%s$" % awayboot.PORTS)


class TestTheScripts(unittest.TestCase):
    def test_they_are_clean(self):
        for name in ("LOOP", "DHCP", "CARD", "HOOK", "PREMOUNT", "BOTTOM"):
            text = getattr(awayboot, name)
            shell = "bash" if name == "LOOP" else "sh"
            r = subprocess.run([shell, "-n"], input=text, text=True, capture_output=True)
            self.assertEqual((r.returncode, r.stderr), (0, ""), name)
            self.assertNotIn("@", re.sub(r"\$[@{]|\"\$@\"|\[@\]", "", text), name)
            if shutil.which("shellcheck"):
                r = subprocess.run(["shellcheck", "-S", "warning", "-e", "SC2154", "-s", shell, "-"], input=text, text=True, capture_output=True)
                self.assertEqual(r.returncode, 0, name + ": " + r.stdout)

    def test_nothing_is_waited_for_at_the_start(self):
        """The password prompt comes as before: everything in init-premount runs beside it."""
        lines = [x for x in awayboot.PREMOUNT.splitlines() if x and not x.startswith("#")]
        self.assertEqual([x for x in lines if x.endswith("&") or x == "exit 0"][-1], "exit 0")
        self.assertRegex(awayboot.PREMOUNT, r"(?s)\(   i=0.*sleep.*\) </dev/null >/dev/null 2>&1 &\nexit 0\n$")
        self.assertNotIn("network-online", awayboot.SERVICE)
        self.assertIn("ConditionPathExists=/etc/initrd-release", awayboot.SERVICE)


class TestTheAgent(test_agent_away.TestTheDisk):
    """The files go to a computer whose disk is bound to a Tang server, away from home or not, and leave with that binding."""
    locals().update({k: None for k in dir(test_agent_away.TestTheDisk) if k.startswith("test_")})

    def setUp(self):
        super().setUp()
        os.remove(self.t + "/bin/rpm-ostree")
        self.script = self.script.replace("/usr/share/initramfs-tools", self.t + "/share-tools").replace("/usr/lib/dracut", self.t + "/dracut")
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
        self.assertEqual(self.files(), [])                      # (first the slot, then the boot system with the next report)
        self.run_agent()
        want = sorted("sys" + p[len("/etc"):] for p, _m, _t in awayboot.DEBIAN)
        self.assertEqual((self.files(), self.read("made")), (want, "-u -k all\n"))
        for p, mode, text in awayboot.DEBIAN:
            at = self.t + "/sys" + p[len("/etc"):]
            self.assertEqual((oct(os.stat(at).st_mode & 0o777), len(self.read(at[len(self.t) + 1:])) > 0), ("0o%d" % mode, bool(text)), p)
        self.assertEqual(self.facts().get("away_boot"), "next")
        self.run_agent()
        self.assertEqual(self.read("made"), "-u -k all\n")      # once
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
        self.assertIn("could not be made with the network for its Tang servers: no space", self.read("logged"))
        self.run_agent()
        self.assertEqual(self.read("made").count("\n"), 2)      # (tried again a day later)

    def fedora(self):
        os.makedirs(self.t + "/dracut/modules.d")
        for name in ("dracut", "nmcli"):
            self.w("bin/" + name, '#!/bin/sh\n[ %s != dracut ] || echo "$*" >> %s/made\n' % (name, self.t), 0o755)

    def test_fedora(self):
        self.fedora()
        self.profiled(away=test_agent_away.AWAY)
        self.run_agent()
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
        self.assertEqual((self.files(), self.read("made"), self.facts().get("away_boot")), ([], "", None))


if __name__ == "__main__":
    unittest.main()
