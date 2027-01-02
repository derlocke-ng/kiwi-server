"""Unlock from outside (backlog 209, 18 Dec 2026): a boot system dials the masters and offers its own SSH there, so a phone
or a computer on the VPN reaches a machine that waits at boot from anywhere. The owner: "build that, it's what I'm waiting
for, and the same to masters". With the security review of the same day: each machine's tunnel from its own place only,
never the watchdog's automatic unlock, a wrong tunnel skipped, keys that go end their tunnels."""
import argparse
import base64
import contextlib
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import yaml

from kiwi_test import wait_for_workers

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import Base, have, write  # noqa: E402
from kiwiserver import asleep, bootrelay, cli, config, control, luks, remote, store, ui, unlock, util, wgconf  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from vpn_start import as_commands  # noqa: E402


def read(path):
    with open(path) as fh:
        return fh.read()


def private(n):
    return base64.b64encode(bytes([n]) * 32).decode()


def public(n):
    return wgconf.public_key(private(n))


MASTER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMasterMasterMasterMasterMasterMasterMaster3"
SPARE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISpareSpareSpareSpareSpareSpareSpareSpare123"
RELAY_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRelayRelayRelayRelayRelayRelayRelayRelay123"
BOOT = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBootBootBootBootBootBootBootBootBootBootBoot"
PHONE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"
WG = {"damson": 1, "kumquat": 2, "plain": 3, "lime": 4, "nashi": 5}       # each machine's WireGuard key


class Tunnel(Base):
    AWK = "gawk"            # what a master's scripts and the judgement run with: Fedora's here, Debian's in the classes named after it

    def setUp(self):
        super().setUp()
        if have(self.AWK):
            b = tempfile.mkdtemp(dir=self.tmp)
            os.symlink(shutil.which(self.AWK), os.path.join(b, "awk"))
            path = mock.patch.dict(os.environ, PATH=b + os.pathsep + os.environ["PATH"])
            path.start()
            self.addCleanup(path.stop)

    def node(self, name, **more):
        """A node with a WireGuard config of its own."""
        write(os.path.join(self.tmp, "secrets", "%s.conf" % name), "[Interface]\nPrivateKey = %s\nAddress = 10.8.0.%d/24\n"
              % (private(WG[name]), 20 + WG[name]))
        return dict({"vpn-client": {"wireguard_config": "secrets/%s.conf" % name}, "preset": "minimal"}, **more)

    def network(self, standby=True, nodes=None, crumble_b=None, relay_names=None):
        """kiwi2 in small: crumble (CoreOS, its LUKS password over SSH) with its standby master crumble-b at the hoster,
        damson (Debian, at home), a node without encryption."""
        for n in ("damson", "kumquat", "nashi", "crumble", "crumble-b"):
            write(os.path.join(self.tmp, "secrets", "luks", "%s.key" % n), "thediskkey\n")
        write(os.path.join(self.tmp, "secrets", "unlock_ed25519"), "x")
        write(os.path.join(self.tmp, "secrets", "unlock_ed25519.pub"), "ssh-ed25519 AAAAnetwork kiwi-unlock\n")
        vs = {"wg_host": "203.0.113.10"}
        if relay_names:
            vs["relay_names"] = relay_names
        crumble = {"role": "master", "target": "coreos", "network": {"dhcp": True}, "unlock": {"ssh": True},
                   "master": self.master(**{"vpn-server": vs})}
        if standby:
            crumble["standby"] = {"crumble-b": crumble_b or {
                "target": "coreos", "unlock": {"ssh": True},
                "network": {"dhcp": False, "address": "203.0.113.20/24", "gateway": "203.0.113.1"}}}
        hosts = {
            "crumble": crumble,
            "damson": {"target": "debian", "network": {"address": "192.168.2.71/24"}, "disk": "/dev/vda",
                       "debian": {"encrypt": True}, "unlock": {"ssh": True}, "role": "node", "node": self.node("damson", vpn_ip="10.8.0.9")},
            "plain": {"target": "debian", "network": {"address": "192.168.2.72/24"}, "disk": "/dev/vda", "role": "node",
                      "node": self.node("plain", vpn_ip="10.8.0.10")}}
        hosts.update(nodes or {})
        return self.fleet({"defaults": self.base_defaults(network={"dhcp": False, "gateway": "192.168.2.1", "dns": ["9.9.9.9"]}),
                           "hosts": hosts})

    def runner(self, ran, relay=RELAY_KEY):
        """remote.run as the machines answer: a master gives its host key, a boot system its keys."""
        def run(tgt, script, data=None, **kw):
            ran.append((tgt, script, data))
            if "Match User kiwi-relay" in script:
                return ("host %s\n" % (SPARE_KEY if "crumble-b" in tgt else MASTER_KEY)).encode()
            return ("updated\n%s%s\ndropbear 2025.89\n" % ("relay %s\n" % relay if relay else "", BOOT)).encode()
        return run

    def boot_ssh(self, f, name, ran, relay=RELAY_KEY):
        with mock.patch.object(remote, "run", self.runner(ran, relay)), \
                mock.patch.object(remote, "reach", lambda h, override=None: "core@" + h.name), mock.patch("builtins.print"):
            unlock._initramfs_ssh(f.hosts[name], "core@" + name)

    def passes(self, f, name):
        """Its settings as its apply has them, its VPN server passing the ports given out."""
        m = f.hosts[name]
        m.module_settings = {"vpn-server": dict((m.role_settings_raw or {}).get("vpn-server") or {},
                                                unlock_tunnels=[str(p) for p in bootrelay.ports_on(m)])}
        return m

    def applied(self, f, *masters):
        for m in masters or ("crumble", "crumble-b"):
            self.passes(f, m)
            with mock.patch("builtins.print"):
                bootrelay.after_apply(f.hosts[m], "core@" + m, run=self.runner([]))

    def gate(self, d):
        """The master's gate with its files in the folder d."""
        return (bootrelay.master_script(self.network().hosts["crumble"]).split("kiwi_put /usr/local/sbin/kiwi-relay-gate.tmp <<'KIWI_EOF'\n")[1]
                .split("KIWI_EOF")[0].replace("d=/etc/ssh/kiwi-relay", "d=" + d).replace("chgrp kiwi-relay", "true")
                .replace("/run/kiwi-relay", d + "/run").replace("/proc/uptime", d + "/uptime"))

    def stand_ins(self, d, **tools):
        """Commands for a script, in a folder of their own: name -> shell text."""
        b = os.path.join(d, "bin")
        os.makedirs(b, exist_ok=True)
        for name, text in tools.items():
            write(os.path.join(b, name), "#!/bin/sh\n" + text)
            os.chmod(os.path.join(b, name), 0o755)
        return dict(os.environ, PATH=b + os.pathsep + os.environ["PATH"])


class TestPorts(Tunnel):
    def test_a_machines_port_is_its_place_on_the_first_master_and_never_twice(self):
        encrypted = {"target": "debian", "network": {"dhcp": True}, "disk": "/dev/vda", "debian": {"encrypt": True},
                     "unlock": {"ssh": True}, "role": "node"}
        f = self.network(nodes={
            "kumquat": dict(encrypted, node=self.node("kumquat", vpn_ip="10.8.0.12")),
            "twin": dict(encrypted, node={"vpn-client": {"wireguard_config": "secrets/wg.conf"}, "preset": "minimal", "vpn_ip": "10.8.0.12"}),
            "far": dict(encrypted, node={"vpn-client": {"wireguard_config": "secrets/wg.conf"}, "preset": "minimal", "vpn_ip": "10.8.200.1"})})
        got = bootrelay.participants(f)
        self.assertEqual(got["damson"], 61009)                         # 10.8.0.9
        self.assertEqual(got["kumquat"], 61012)                        # 10.8.0.12; twin (the same address) does not get it too
        self.assertNotIn("twin", got)
        self.assertNotIn("far", got)                                   # outside the ports' span: no tunnel
        self.assertNotIn("plain", got)                                 # not encrypted: nothing waits at its boot
        self.assertEqual((got["crumble"], got["crumble-b"]), (63048, 63049))     # the masters, in the block above
        self.assertEqual(len(set(got.values())), len(got))
        self.assertEqual(bootrelay.participants(f), got)               # the same again: stable
        lo, hi = (int(x) for x in bootrelay.PORTS.split("-"))
        self.assertTrue(all(lo <= p <= hi for p in got.values()))
        self.assertTrue(lo > 60999 and hi < 65536)                     # above Linux's ephemeral ports
        # what each master's VPN server passes on: the ports of the others, no range
        self.assertEqual(bootrelay.ports_on(f.hosts["crumble"]), [61009, 61012, 63049, bootrelay.ALLOW_PORT])

    def test_a_master_alone_dials_nobody(self):
        f = self.network(standby=False)
        self.assertEqual(sorted(bootrelay.participants(f)), ["damson"])          # crumble has no other master to dial
        self.assertEqual([m.name for m in bootrelay.relay_masters(f.hosts["damson"])], ["crumble"])
        self.assertTrue(bootrelay.serves(f.hosts["crumble"]))
        f2 = self.network(standby=False, nodes={"damson": {"target": "debian", "role": "node", "disk": "/dev/vda",
                                                          "node": {"vpn_ip": "10.8.0.9", "preset": "minimal"}}})
        self.assertFalse(bootrelay.serves(f2.hosts["crumble"]))               # no machine waits at boot: nothing to carry


class TestTheMastersSide(Tunnel):
    def test_a_master_lets_a_machines_key_listen_on_its_port_and_nothing_else(self):
        f = self.network()
        ran = []
        self.boot_ssh(f, "damson", ran)
        crumble = f.hosts["crumble"]
        lines, took = bootrelay.master_keys(crumble)
        self.assertEqual(lines, ['damson\t%s\t-\t-\t%s\thome\trestrict,port-forwarding,permitlisten="172.64.0.1:61009" %s kiwi-relay-damson'
                                 % (public(1), unlock.ssh_fingerprint(RELAY_KEY), RELAY_KEY)])
        self.assertEqual(took, {"damson": {"key": unlock.key_print(RELAY_KEY), "port": 61009}})
        script = bootrelay.master_script(crumble)
        match = script[script.index("Match User kiwi-relay"):]
        for must in ("AuthorizedKeysFile /etc/ssh/kiwi-relay/authorized_keys", "AuthorizedKeysCommand none",
                     "TrustedUserCAKeys none", "AuthorizedPrincipalsFile none",      # no CA certificate gets past from=
                     "AuthenticationMethods publickey", "AllowTcpForwarding remote", "GatewayPorts clientspecified",
                     "PermitListen 172.64.0.1:*", "PermitOpen none", "PermitTTY no", "MaxSessions 0", "X11Forwarding no",
                     "AllowAgentForwarding no", "AllowStreamLocalForwarding no", "PermitTunnel no"):
            self.assertIn("\t" + must + "\n", match, must)
        self.assertIn("--shell /usr/sbin/nologin", script)
        self.assertIn("sshd -t && sshd -T -C user=$u", script)            # a setting sshd refuses never stays
        self.assertIn("flock -w 120 9", script)                            # one apply at a time on the master
        self.assertIn('if [ "$had" != "$(cat $d/keys)" ]; then KIWI_RELAY_LOCKED=1 /usr/local/sbin/kiwi-relay-gate cut', script)   # a key that went
        self.assertEqual(bootrelay.machine_lines(crumble), ["@damson\t" + public(1), "@plain\t" + public(3)])      # where each is on the VPN from
        self.assertIn("ip daddr 172.64.0.1 tcp dport 61001-63063 ${only}drop", script)  # only the VPN server's container
        self.assertIn("tmp=$(mktemp $d/authorized_keys.XXXXXX 2>/dev/null)", script)
        # what the master got on its stdin: the key lines, and no private key, no password
        sent = [d for t, s, d in ran if "Match User kiwi-relay" in s]
        self.assertTrue(sent)
        self.assertNotIn(b"thediskkey", b"".join(sent))
        self.assertNotIn(b"PRIVATE", b"".join(sent))

    def test_each_machine_comes_from_its_own_place_only(self):
        """Its own WireGuard peer and its site's gateway; the home's names only at the home; a master from its address.
        Never another site's, a device's or a guest's (the review: one list for all let a thief anywhere in it in)."""
        f = self.network(relay_names=["home.example.org"], nodes={
            "lime": {"target": "debian", "network": {"address": "192.168.2.64/24"}, "disk": "/dev/vda", "role": "node",
                     "node": self.node("lime", vpn_ip="10.8.0.64", preset="gateway")},
            "nashi": {"target": "debian", "network": {"dhcp": True, "site": "friend"}, "disk": "/dev/vda", "debian": {"encrypt": True},
                      "unlock": {"ssh": True}, "role": "node", "node": self.node("nashi", vpn_ip="10.8.0.11")}})
        crumble, spare = f.hosts["crumble"], f.hosts["crumble-b"]
        self.assertEqual(bootrelay.sources(f.hosts["damson"], crumble), ([public(1), public(4)], [], ["home.example.org"]))
        self.assertEqual(bootrelay.sources(f.hosts["nashi"], crumble), ([public(5)], [], []))      # another site: its own only
        self.assertEqual(bootrelay.sources(crumble, spare), ([], ["203.0.113.10"], []))           # a master: its address
        self.assertEqual(bootrelay.sources(spare, crumble), ([], ["203.0.113.20"], []))

    def test_the_gate_lets_each_key_in_from_its_own_place(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        now = int(time.time())
        dump = "\n".join(["PRIVATE=\tSERVER=\t51820\toff",
                          "%s\t(none)\t198.51.100.7:51820\t10.8.0.9/32\t%d\t1\t1\t25" % (public(1), now - 3600),       # damson, an hour ago
                          "%s\t(none)\t198.51.100.7:4100\t10.8.0.64/32\t%d\t1\t1\t25" % (public(4), now - 60),         # lime, the gateway
                          "%s\t(none)\t203.0.113.99:51820\t10.8.0.12/32\t%d\t1\t1\t25" % (public(2), now - 3 * 86400),  # kumquat, long ago
                          "PHONE=\t(none)\t192.0.2.99:1234\t10.8.3.5/32\t%d\t1\t1\t0" % now])                         # a phone: never
        write(os.path.join(d, "dump"), dump + "\n")
        env = self.stand_ins(d, podman='[ "$1" = inspect ] && { echo 172.64.0.2; exit 0; }\ncat %s/dump\n' % d,
                             getent='[ "$2" = home.example.org ] && echo "192.0.2.44 STREAM home.example.org"\nexit 0\n',
                             nft='cat >> %s/nft\n' % d)
        key = 'restrict,port-forwarding,permitlisten="172.64.0.1:%d" ' + RELAY_KEY + " kiwi-relay-%s"
        write(os.path.join(d, "keys"), "\n".join([
            "damson\t%s,%s\t-\thome.example.org\tSHA256:d\thome\t%s" % (public(1), public(4), key % (61009, "damson")),
            "kumquat\t%s\t-\t-\tSHA256:k\thome\t%s" % (public(2), key % (61012, "kumquat")),
            "crumble\t-\t203.0.113.10\t-\tSHA256:c\t-\t%s" % (key % (63048, "crumble"))]) + "\n")
        gate = self.gate(d)
        write(os.path.join(d, "uptime"), "5000.10 1.0\n")
        r = subprocess.run(["sh", "-c", gate], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = read(os.path.join(d, "authorized_keys")).splitlines()
        nothing = "restrict " + RELAY_KEY + " kiwi-relay-%s"        # from anywhere else: the key proves itself, and has no right
        self.assertEqual(got, ['from="192.0.2.44,198.51.100.7",' + key % (61009, "damson"),        # its own, its gateway, the home's name
                               nothing % "damson", nothing % "kumquat",                           # kumquat: not seen for days, opens nothing
                               'from="203.0.113.10",' + key % (63048, "crumble"), nothing % "crumble"])
        self.assertIn("ip daddr 172.64.0.1 tcp dport 61001-63063 ip saddr != 172.64.0.2 drop", read(os.path.join(d, "nft")))
        # the login for Allow once is sshd's port behind the last of them, for the VPN server's container alone
        self.assertIn("ip saddr 172.64.0.2 ip daddr 172.64.0.1 tcp dport 63063 dnat ip to 172.64.0.1:22\n", read(os.path.join(d, "nft")))
        self.assertEqual(oct(os.stat(os.path.join(d, "authorized_keys")).st_mode & 0o777), "0o640")
        self.assertEqual([x for x in os.listdir(d) if x.startswith("authorized_keys.")], [])          # no temporary file left
        # nobody answers for the home's name just now: it stays where it was, no tunnel ends for that
        env = self.stand_ins(d, getent="exit 2\n")
        r = subprocess.run(["sh", "-c", gate], capture_output=True, text=True, env=env)
        self.assertEqual((r.returncode, read(os.path.join(d, "authorized_keys")).splitlines()), (0, got), r.stderr)
        # the VPN server's container not there: nobody at all reaches the ports, and the keys stay as they were
        env = self.stand_ins(d, podman="exit 1\n")
        os.remove(os.path.join(d, "run.nft"))
        r = subprocess.run(["sh", "-c", gate], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ip daddr 172.64.0.1 tcp dport 61001-63063 drop", read(os.path.join(d, "nft")))
        self.assertNotIn("dnat", read(os.path.join(d, "nft")).split("delete table")[-1])
        self.assertEqual(read(os.path.join(d, "authorized_keys")).splitlines(), got)

    def test_the_masters_script_ends_the_tunnels_of_a_key_that_went(self):
        """MASTER_SCRIPT as the master runs it, with stand-ins for what it calls."""
        f = self.network()
        self.boot_ssh(f, "damson", [])
        d = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(d, "etc", "ssh", "sshd_config.d"))
        write(os.path.join(d, "etc", "ssh", "ssh_host_ed25519_key.pub"), MASTER_KEY + " root@crumble\n")
        log = os.path.join(d, "log")
        env = self.stand_ins(d, id="exit 0\n", useradd="exit 0\n", usermod="exit 0\n",
                             getent='[ "$1" = shadow ] && echo "kiwi-relay:*:19000::::::"\nexit 0\n',
                             install='for a; do last=$a; done; mkdir -p "$last"\n', systemctl="exit 0\n", sshd="exit 0\n",
                             pgrep='echo "pgrep $*" >> %s\nexit 1\n' % log, chgrp="exit 0\n", nft="cat > /dev/null\n",
                             ss="exit 1\n", ps="exit 1\n", journalctl="exit 0\n",
                             cmp='[ -f "$2" ] && [ -f "$3" ] && [ "$(cat "$2")" = "$(cat "$3")" ]\n',
                             podman='[ "$1" = inspect ] && { echo 172.64.0.2; exit 0; }\n'
                                    'printf "S\\tK\\t51820\\toff\\n%s\\t(none)\\t198.51.100.7:51820\\t10.8.0.9/32\\t%%s\\t1\\t1\\t25\\n" "$(date +%%s)"\n'
                                    % public(1))

        def master(lines):
            script = (bootrelay.master_script(f.hosts["crumble"]).replace("/etc/ssh/", d + "/etc/ssh/")
                      .replace("/usr/local/sbin/", d + "/sbin/").replace("/etc/systemd/system", d + "/systemd")
                      .replace("/run/kiwi-relay", d + "/run"))
            r = subprocess.run(["sh", "-c", script], input="\n".join(lines) + "\n", capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("host %s" % MASTER_KEY, r.stdout)
            return read(log).splitlines() if os.path.exists(log) else []
        lines, _took = bootrelay.master_keys(f.hosts["crumble"])
        master(lines)
        ak = os.path.join(d, "etc", "ssh", "kiwi-relay", "authorized_keys")
        self.assertTrue(read(ak).startswith('from="198.51.100.7",restrict,port-forwarding,permitlisten="172.64.0.1:61009"'))
        self.assertIn("Match User kiwi-relay", read(os.path.join(d, "etc", "ssh", "sshd_config.d", "45-kiwi-relay.conf")))
        self.assertTrue(os.access(os.path.join(d, "sbin", "kiwi-relay-gate"), os.X_OK))
        self.assertIn("OnUnitActiveSec=30s", read(os.path.join(d, "systemd", "kiwi-relay-gate.timer")))
        os.remove(log)
        self.assertEqual(master(lines), [])                                    # the same keys: no tunnel cut
        self.assertEqual(master([]), ["pgrep -f ^sshd[a-z-]*: kiwi-relay"] * 2)    # damson's key went: its tunnel ends now
        self.assertEqual(read(ak), "")
        self.assertEqual(read(os.path.join(d, "etc", "ssh", "kiwi-relay", "keys")), "")
        self.assertIn("pkill -KILL -f '^sshd[a-z-]*: kiwi-relay'", bootrelay.REMOVE.split("userdel")[0])     # and before the account goes
        unit = read(os.path.join(d, "systemd", "kiwi-relay-watch.service"))
        for line in ("ExecStart=%s/sbin/kiwi-relay-gate watch" % d, "Restart=always", "StartLimitIntervalSec=0"):    # it never stays off
            self.assertIn(line, unit.splitlines())
        self.assertIn("kiwi-relay-watch.service", bootrelay.REMOVE.split("userdel")[0])

    def test_two_applies_give_one_master_their_keys_one_after_the_other(self):
        """The control node applies machines side by side: their pushes to one master take turns, and the last one
        written holds both keys (the review: parallel applies)."""
        import threading
        f = self.network(nodes={"kumquat": {"target": "debian", "network": {"dhcp": True}, "disk": "/dev/vda",
                                            "debian": {"encrypt": True}, "unlock": {"ssh": True}, "role": "node",
                                            "node": self.node("kumquat", vpn_ip="10.8.0.12")}})
        self.applied(f)
        spans, sent = [], []

        def slow(tgt, script, data=None, **kw):
            if "Match User kiwi-relay" not in script:
                return self.runner([], relay=RELAY_KEY if "damson" in tgt else SPARE_KEY)(tgt, script, data)
            start = time.monotonic()
            time.sleep(0.3)
            spans.append((tgt, start, time.monotonic()))
            sent.append(data)
            return ("host %s\n" % MASTER_KEY).encode()

        def boot(name):
            unlock._initramfs_ssh(f.hosts[name], "core@" + name)
        with mock.patch.object(remote, "run", slow), mock.patch.object(remote, "reach", lambda h, override=None: "core@" + h.name), \
                mock.patch("builtins.print"):
            ts = [threading.Thread(target=boot, args=(n,)) for n in ("damson", "kumquat")]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        for m in ("core@crumble", "core@crumble-b"):
            mine = sorted((a, b) for t, a, b in spans if t == m)
            self.assertTrue(all(mine[i][1] <= mine[i + 1][0] for i in range(len(mine) - 1)), mine)    # never at once
        last = [d for d in sent][-1]
        self.assertIn(b"kiwi-relay-damson", last)
        self.assertIn(b"kiwi-relay-kumquat", last)
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertEqual(sorted(rec["masters"]["crumble"]["keys"]), ["damson", "kumquat"])
        self.assertEqual(sorted(rec["machines"]), ["damson", "kumquat"])

    @unittest.skipUnless(shutil.which("sshd"), "no sshd here (the test image has none): the master checks it with sshd -T")
    def test_sshd_takes_the_match_block(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, "hk")], check=True)
        drop = os.path.join(d, "45-kiwi-relay.conf")
        write(drop, bootrelay.MATCH.replace("@LISTEN@", "172.64.0.1"))
        write(os.path.join(d, "sshd_config"), "HostKey %s/hk\nPidFile none\nInclude %s\n" % (d, drop))
        r = subprocess.run(["sshd", "-T", "-f", os.path.join(d, "sshd_config"), "-C", "user=kiwi-relay,host=x,addr=198.51.100.7,laddr=203.0.113.10"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = r.stdout.lower()
        for line in ("maxsessions 0", "allowtcpforwarding remote", "permitopen none", "gatewayports clientspecified",
                     "permitlisten 172.64.0.1:*", "permittty no"):
            self.assertIn(line + "\n", got, line)
        r = subprocess.run(["sshd", "-T", "-f", os.path.join(d, "sshd_config"), "-C", "user=core,host=x,addr=198.51.100.7,laddr=203.0.113.10"],
                           capture_output=True, text=True)
        self.assertNotIn("maxsessions 0\n", r.stdout.lower())                 # nobody else is touched

    def test_a_machine_that_leaves_loses_its_place_on_every_master(self):
        """Its tunnel key stays on its unencrypted boot partition: the masters take it no longer (cmd_remove)."""
        from kiwiserver import roles as rolesmod, setup as setupmod
        f = self.network()
        self.boot_ssh(f, "damson", [])
        self.applied(f)
        self.assertIn("damson", json.loads(read(f.resolve_path(bootrelay.RECORD)))["masters"]["crumble"]["keys"])
        setupmod.remove_host(f.path, "damson")
        ran, answer = [], self.runner([])

        def run(tgt, script, data=None, **kw):
            if "crumble-b" in tgt:
                raise KiwiError("no way there")
            ran.append((tgt, data))
            return answer(tgt, script, data)
        with mock.patch.object(remote, "reach", lambda h, override=None: "core@" + h.name), mock.patch("builtins.print"):
            silent = bootrelay.take_back(f, rolesmod.discover(), cli.modset(f), "damson", run=run)
        self.assertEqual((silent, [t for t, _d in ran]), (["crumble-b"], ["core@crumble"]))
        self.assertNotIn(b"kiwi-relay-damson", ran[0][1])
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertNotIn("damson", rec["machines"])
        self.assertNotIn("damson", rec["masters"]["crumble"]["keys"])
        self.assertIn("damson", rec["masters"]["crumble-b"]["keys"])        # (its next apply takes it)

    def test_a_masters_apply_sets_it_up_or_takes_it_away(self):
        f = self.network()
        self.boot_ssh(f, "damson", [])
        ran = []
        crumble = self.passes(f, "crumble")
        with mock.patch("builtins.print"):
            bootrelay.after_apply(crumble, "core@crumble", run=self.runner(ran))
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertEqual(rec["masters"]["crumble"]["host_key"], MASTER_KEY)
        self.assertEqual(rec["masters"]["crumble"]["vpn"], [61009, 63049, bootrelay.ALLOW_PORT])     # the ports its VPN server passes on
        # no machine waits at boot any more: its side goes
        f2 = self.network(standby=False, nodes={"damson": {"target": "debian", "role": "node", "disk": "/dev/vda",
                                                          "node": {"vpn_ip": "10.8.0.9", "preset": "minimal"}}})
        ran = []
        with mock.patch("builtins.print"):
            bootrelay.after_apply(f2.hosts["crumble"], "core@crumble", run=lambda t, s, d=None, **k: ran.append(s) or b"removed\n")
        self.assertEqual(ran, [bootrelay.REMOVE])
        self.assertNotIn("crumble", json.loads(read(f2.resolve_path(bootrelay.RECORD)))["masters"])
        with mock.patch("builtins.print"):           # carried none before: its apply asks it nothing more
            bootrelay.after_apply(f2.hosts["crumble"], "core@crumble", run=lambda t, s, d=None, **k: ran.append(s) or b"")
        self.assertEqual(ran, [bootrelay.REMOVE])

    def test_the_vpn_server_passes_the_given_ports_from_the_control_node_and_admins(self):
        def start(f, records=()):
            fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
            r = cli.Renderer(fleet, roles, os.path.join(tempfile.mkdtemp(dir=self.tmp), "out"), None, ms)
            r.scan()
            r._records = list(r._records) + list(records)
            gate = fleet.hosts["crumble"]
            b = r.bundle(gate, r.prepare(gate))
            write(os.path.join(self.tmp, "start.sh"), b.files["km-vpn-server/start.sh"][0])
            return gate, as_commands(b.files["km-vpn-server/start.sh"][0])
        f0 = self.network(standby=False)
        gate, text = start(f0, [("10.8.0.30", "control.papaya.kiwi")])
        self.assertEqual(gate.module_settings["vpn-server"]["unlock_tunnels"], ["61009", str(bootrelay.ALLOW_PORT)])
        # its boot name's address (damson, 10.8.0.9: damson-boot at 10.8.240.9), port 22, to its port at the master's host
        self.assertIn("iptables -t nat -A KIWI_BOOT -p tcp -d 10.8.240.9 -j DNAT --to-destination 172.64.0.1:61009\n", text)
        self.assertEqual(bootrelay.boot_address(f0.hosts["damson"]), "10.8.240.9")
        # the masters' login for Allow once (bootallow.py): under the same rule, at a place of its own
        self.assertIn("iptables -t nat -A KIWI_BOOT -p tcp -d 10.8.248.15 -j DNAT --to-destination 172.64.0.1:63063\n", text)
        into = [ln for ln in text.splitlines() if ln.endswith("-j KIWI_BOOT")]
        # the control node, devices (admin), and the plain VPN subnet while admin_from_mesh is on (its default)
        self.assertEqual(sorted(ln.split(" -s ")[1].split()[0] for ln in into), ["10.8.0.0/24", "10.8.0.30", "10.8.3.0/24"])
        for ln in into:
            self.assertIn("-i wg0", ln)
            self.assertIn("-d 10.8.240.0/20 -p tcp --dport 22 -j KIWI_BOOT", ln)     # the boot range, SSH's port, nothing else
        self.assertNotIn("-s 10.8.1.0/24 -d 10.8.240.0/20", text)               # guests: no
        self.assertIn("iptables -A FORWARD -i wg0 -o eth0 -d 172.64.0.1 -p tcp -m multiport --dports 61009,63063 -m conntrack "
                      "--ctstate DNAT --ctorigdstport 22 -j ACCEPT", text)
        self.assertIn("iptables -A FORWARD -i wg0 -d 10.8.240.0/20 -p tcp -j REJECT --reject-with tcp-reset", text)   # all else there
        self.assertNotIn("-d 10.8.0.1 -p tcp -m multiport", text)               # no port at the master's own address any more
        self.assertNotIn("-i eth0 -p tcp -m multiport --dports", text)   # never from the Internet
        self.assertEqual(subprocess.run(["sh", "-n", os.path.join(self.tmp, "start.sh")]).returncode, 0)
        f = self.network(standby=False)
        data = yaml.safe_load(read(f.path))
        data["hosts"]["crumble"]["master"]["vpn-server"]["admin_from_mesh"] = False
        write(f.path, yaml.safe_dump(data))
        _g, text = start(f)
        self.assertNotIn("-s 10.8.0.0/24 -d 10.8.240.0/20", text)               # admin_from_mesh off: the plain VPN subnet no
        self.assertIn("-s 10.8.3.0/24 -d 10.8.240.0/20", text)
        # nothing waits at boot: nothing of it
        f2 = self.network(standby=False, nodes={"damson": {"target": "debian", "role": "node", "disk": "/dev/vda",
                                                          "node": self.node("damson", vpn_ip="10.8.0.9")}})
        _g, text = start(f2)
        self.assertNotIn("KIWI_BOOT", text)


class TestAnAddressNotKnown(Tunnel):
    """After a power cut a home may come back with a new public address: the masters' gate knows none of its machines there
    (backlog 395). A machine that proves its key from such an address is noted, and an admin allows one address once."""
    OLD, NEW, THIEF = "198.51.100.7", "198.51.33.20", "192.0.2.66"

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(dir=self.tmp)
        self.now, self.up = int(time.time()), 90000
        self.peers = {1: (self.OLD, self.now - 3600), 2: (self.OLD, self.now - 3600)}         # damson and kumquat, before the power cut
        self.tries, self.logins, self.held = [], [], []
        key = 'restrict,port-forwarding,permitlisten="172.64.0.1:%d" %s kiwi-relay-%s'
        self.lines = {"damson": key % (61009, RELAY_KEY, "damson"), "kumquat": key % (61012, SPARE_KEY, "kumquat")}
        self.prints = {"damson": unlock.ssh_fingerprint(RELAY_KEY), "kumquat": unlock.ssh_fingerprint(SPARE_KEY)}
        write(os.path.join(self.d, "keys"), "".join("%s\t%s\t-\t-\t%s\thome\t%s\n" % (n, public(WG[n]), self.prints[n], self.lines[n])
                                                    for n in ("damson", "kumquat")))
        # the network's machines: plain too, whose disk is not encrypted
        self.names = {1: "damson", 2: "kumquat", 3: "plain"}
        write(os.path.join(self.d, "machines"), "".join("%s\t%s\n" % (n, public(k)) for k, n in self.names.items()))
        self.beside = ",".join(public(n) for n in (1, 2, 3))                   # who stands where damson stands: given with each address
        self.script = self.gate(self.d)
        self.tools = {}

    def path(self, name):
        return os.path.join(self.d, name)

    def dials(self, name, address, said="Accepted publickey for kiwi-relay from %s port 40112 ssh2: ED25519 %s", pid=999999999):
        """What sshd writes when a boot system logs in with its key."""
        self.tries.append("%d.123456 crumble sshd-session[%d]: %s" % (self.now, pid, said % (address, self.prints.get(name, name))))

    def ss_says(self, held):
        """ss's lines for (process, where it dialed from, port, else damson's) of each login that holds one."""
        return "".join(
            'LISTEN 0 128 172.64.0.1:%d 0.0.0.0:* users:(("sshd-session",pid=%d,fd=9))\n' % (port, p) + (
                'ESTAB 0 0 %s:22 %s:40112 users:(("sshd-session",pid=%d,fd=4),("sshd-session",pid=%d,fd=4))\n' % (
                    ("[::ffff:203.0.113.10]", "[%s]" % a, p, 9 * 10 ** 6 + p) if ":" in a else ("203.0.113.10", a, p, 9 * 10 ** 6 + p)) if a else "")
            # (what it hands on comes from the VPN server's container, over the same process)
            + 'ESTAB 0 0 172.64.0.1:%d 172.64.0.2:51000 users:(("sshd-session",pid=%d,fd=11))\n' % (port, p)
            for p, a, port in (x if len(x) == 3 else x + (61009,) for x in held))

    def look(self, *ask, dump=True, ok=True):
        """The gate runs once, as its timer does, or asked for something: what it says."""
        write(self.path("dump"), "PRIVATE=\tSERVER=\t51820\toff\n" + "".join(
            "%s\t(none)\t%s:51820\t10.8.0.%d/32\t%d\t1\t1\t25\n" % (public(n), a, n, seen) for n, (a, seen) in self.peers.items()) if dump else "")
        with open(self.path("journal"), "a") as fh:
            fh.write("".join(t + "\n" for t in self.tries))
        write(self.path("uptime"), "%d.42 100.00\n" % self.up)
        write(self.path("ps"), "".join("%d %d %s\n" % x for x in self.logins))
        write(self.path("ss"), self.ss_says(self.held))
        self.tools.setdefault("podman", '[ "$1" = inspect ] && { echo 172.64.0.2; exit 0; }\ncat %s/dump\n' % self.d)
        env = self.stand_ins(self.d, nft="cat > /dev/null\n", getent="exit 0\n", logger="exit 0\n", journalctl='echo "$*" >> %s/asked\nfor a; do case $a in @*) since=${a#@} ;; esac; done\n'
                                        'awk -v since="${since:-0}" \'int($1) >= since\' %s/journal\n' % (self.d, self.d),
                             # (a process that has ended holds nothing)
                             ss="while read -r x; do p=${x#*pid=}; [ ! -e /proc/${p%%%%,*} ] || echo \"$x\"; done < %s/ss\n" % self.d, ps="while read -r p x; do [ ! -e /proc/$p ] || echo $p $x; done < %s/ps\n" % self.d,
                             # (every login that is to end is looked up so: with the lines as they are by then)
                             # (ss-next: who holds a port right after that list was made)
                             pgrep='echo "$*" >> %s/cut\ncp %s/authorized_keys %s/lines-then\ncat %s/logins 2>/dev/null\n'
                                   '[ ! -e %s/ss-next ] || mv %s/ss-next %s/ss\n' % ((self.d,) * 7),
                             **dict({"date": '[ "$*" = +%%s ] && { echo %d; exit 0; }\nexec /bin/date "$@"\n' % self.now}, **self.tools))
        if ask[:1] in (("allow",), ("check",)) and len(ask) == 3:
            ask += (self.beside,)
        r = subprocess.run(["sh", "-c", self.script, "gate"] + list(ask), stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode == 0, ok, r.stderr)
        self.tries = []
        return (r.stdout if ok else r.stderr).splitlines()

    def said(self, kind, **kw):
        return [ln.split(" ", 1)[1] for ln in self.look("list", **kw) if ln.startswith(kind + " ")]

    def goes_on(self, seconds):
        self.now += seconds
        self.up += seconds

    def let_in(self, name):
        """The from= lists of a machine's lines that give it its port."""
        return [ln.split('"')[1] for ln in read(self.path("authorized_keys")).splitlines()
                if ln.endswith("kiwi-relay-" + name) and "permitlisten=" in ln]

    def was_cut(self):
        """Did every login end since the last question?"""
        got = os.path.exists(self.path("cut")) and read(self.path("cut"))
        if got:
            self.assertEqual(set(got.splitlines()), {"-f ^sshd[a-z-]*: kiwi-relay"})
            os.remove(self.path("cut"))
        return bool(got)

    def allowed(self, address=NEW):
        self.look()
        self.dials("damson", address)
        self.look("allow", "damson", address)
        self.assertEqual(self.let_in("damson"), [self.OLD, address])
        self.was_cut()

    def test_a_known_key_from_an_unknown_address_is_noted_and_opens_nothing(self):
        self.look()
        self.dials("damson", self.NEW)
        got = self.look("list")
        self.assertIn("knock damson %s %d %d" % (self.NEW, self.now, self.now), got)
        self.assertIn("open damson %s" % self.OLD, got)
        self.assertIn("was damson %s" % self.OLD, got)
        self.assertIn("seen damson %s %d" % (self.OLD, self.now - 3600), got)
        self.assertEqual(self.let_in("damson"), [self.OLD])                    # noted, nothing more
        self.assertIn("_UID=0 -t sshd -t sshd-session", read(self.path("asked")))      # sshd's own lines, not a user's logger
        first = self.now
        self.goes_on(300)
        self.dials("damson", self.NEW)
        self.assertEqual(self.said("knock"), ["damson %s %d %d" % (self.NEW, first, self.now)])
        self.assertIn("--since @%d" % first, read(self.path("asked")))
        self.goes_on(1)
        self.look()
        self.goes_on(601)                                                      # it dials no more: forgotten
        self.assertEqual(self.said("knock"), [])
        self.look()                                                            # (what the timer writes goes into its agent's report:
        self.assertNotIn("seen", read(self.path("run.list")))                  # where the machines are only beside a question)

    def test_a_stranger_never_makes_a_question(self):
        self.look()
        self.dials("SHA256:" + "x" * 43, self.THIEF)                           # a key that is not a machine's
        # what sshd writes before anybody proved the key: whoever knows the public key can make it
        self.dials("damson", self.THIEF, "/etc/ssh/kiwi-relay/authorized_keys:1: Authentication tried for kiwi-relay with correct key but not "
                                         "from a permitted host (host=%s, ip=x, required=x). %s")
        self.dials("damson", self.THIEF, "Failed publickey for kiwi-relay from %s port 4 ssh2: ED25519 %s")
        self.dials("damson", self.THIEF, "Accepted publickey for core from %s port 4 ssh2: ED25519 %s")
        self.dials("damson", self.THIEF, "Invalid user Accepted publickey for kiwi-relay from %s port 4 ssh2: ED25519 %s")
        self.dials("damson", self.OLD)                                         # a tunnel as it should be
        self.dials("kumquat", "172.64.0.2")                                    # out of the VPN: through its site's gateway
        self.assertEqual(self.said("knock"), [])

    def flood(self, net, n=40):
        for i in range(n):
            self.dials("damson", net % (i + 1))

    def test_a_copied_key_puts_the_homes_address_out_of_no_list(self):
        """Whoever has the key can dial from as many addresses as they like: three are kept, and not the newest three."""
        self.look()
        self.flood("192.0.2.%d")
        self.look()
        self.goes_on(60)
        self.flood("192.0.2.%d")
        self.dials("damson", self.NEW)                                         # in the range it had before
        got = [x.split()[1] for x in self.said("knock")]
        self.assertEqual((len(got), self.NEW in got), (3, True), got)
        self.assertEqual(self.said("more"), ["damson 38 2"])                   # (and out of how many ranges all of them are)
        # an address in another range that another machine of its site waits at too
        self.goes_on(60)
        self.flood("192.0.2.%d")
        self.flood("198.51.77.%d")                                             # (and the thief is at the same provider)
        self.dials("damson", self.NEW)
        for n in ("damson", "kumquat"):
            self.dials(n, "203.0.113.50")
        got = [x.split()[1] for x in self.said("knock") if x.startswith("damson ")]
        self.assertEqual((len(got), self.NEW in got, "203.0.113.50" in got), (3, True, True), got)

    def test_else_the_oldest_stays(self):
        self.look()
        self.dials("damson", "203.0.113.50")                                   # another provider's, and it waits alone
        self.look()
        for _ in range(3):
            self.goes_on(60)
            self.flood("192.0.2.%d")
            self.flood("198.51.77.%d")
            self.dials("damson", "203.0.113.50")
            self.assertIn("203.0.113.50", [x.split()[1] for x in self.said("knock")])

    def test_one_that_is_not_listed_is_allowed_when_it_dials_from_there(self):
        """Addresses that came first take the places, one of them in the home's range: a person at the site types the one
        that counts. The gate takes it when the machine's key came from there within the last tries, and else not."""
        for _ in range(2):
            for a in ("198.51.77.1", "192.0.2.1", "192.0.2.2"):
                self.dials("damson", a)
            self.look()
            self.goes_on(100)
        for a in ("198.51.77.1", "192.0.2.1", "192.0.2.2", self.NEW):
            self.dials("damson", a)
        got = self.look("list")
        self.assertNotIn(self.NEW, " ".join(x for x in got if x.startswith("knock")))
        self.assertIn("more damson 1 2", got)
        self.assertEqual(self.look("allow", "damson", "203.0.113.50", ok=False), ["damson does not dial from this address now"])
        self.goes_on(bootrelay.REDIAL + 1)                                     # it did: not any more
        self.assertEqual(self.look("allow", "damson", self.NEW, ok=False), ["damson does not dial from this address now"])
        self.dials("kumquat", "203.0.113.50")                                  # another machine there is not this one
        self.assertEqual(self.look("allow", "damson", "203.0.113.50", ok=False), ["damson does not dial from this address now"])
        self.dials("damson", self.NEW)
        self.assertNotIn("knock damson %s" % self.NEW, " ".join(self.look("list")))
        self.goes_on(20)
        self.look("allow", "damson", self.NEW)
        self.assertEqual(self.let_in("damson"), [self.OLD, self.NEW])
        # nor this way while its site is on the VPN from another address
        self.look("end", "damson")
        self.peers[3] = (self.OLD, self.now - 5)
        self.assertIn("from another address", self.look("allow", "damson", self.NEW, ok=False)[0])

    def test_a_master_in_the_machines_own_lan_takes_another_address_of_that_lan(self):
        """There each machine has an address of its own: another one of its site at another one of that LAN is at the same place."""
        self.dials("damson", "192.168.2.118")
        self.peers[3] = ("192.168.2.42", self.now - 5)
        self.look("allow", "damson", "192.168.2.118")
        self.assertIn("192.168.2.118", self.let_in("damson"))
        self.look("end", "damson")
        for other in ("10.0.0.42", "172.32.2.118", self.OLD):                   # another LAN, no LAN, the Internet
            self.peers[3] = (other, self.now - 5)
            self.assertIn("from another address", self.look("allow", "damson", "192.168.2.118", ok=False)[0], other)

    def test_a_machine_that_runs_in_the_lan_lets_no_second_one_in_there(self):
        """The machine itself is on the VPN from the LAN: whoever dials with its key from another address of that LAN has a copy."""
        self.dials("damson", "192.168.2.118")
        self.peers[1] = ("192.168.2.42", self.now - 5)
        self.assertIn("from another address", self.look("allow", "damson", "192.168.2.118", ok=False)[0])
        self.assertNotIn("192.168.2.118", self.let_in("damson"))

    def test_an_allowed_address_of_the_lan_stays_when_the_gateway_shakes_hands(self):
        self.dials("damson", "192.168.2.118")
        keys = read(self.path("keys"))                                         # (plain is its site's gateway)
        write(self.path("keys"), keys.replace("damson\t%s\t" % public(1), "damson\t%s,%s\t" % (public(1), public(3)), 1))
        self.assertNotEqual(read(self.path("keys")), keys)
        self.peers[3] = ("192.168.2.42", self.now - 5)
        self.look("allow", "damson", "192.168.2.118")
        for _ in range(3):
            self.goes_on(30)
            self.peers[3] = ("192.168.2.42", self.now - 2)
            self.look()
            self.assertIn("192.168.2.118", self.let_in("damson"))
        self.peers[1] = ("192.168.2.174", self.now)       # it runs: what was allowed has done its work
        self.look()
        self.assertNotIn("192.168.2.118", self.let_in("damson"))

    def test_an_address_is_allowed_once_for_one_machine_and_ends(self):
        self.look()
        self.dials("damson", self.NEW)
        self.dials("kumquat", self.NEW)
        until = self.now + bootrelay.ALLOW
        self.assertIn("allowed damson %s %d %d" % (self.NEW, self.now, until), self.look("allow", "damson", self.NEW))
        self.assertEqual((self.let_in("damson"), self.let_in("kumquat")), ([self.OLD, self.NEW], [self.OLD]))
        line = [ln for ln in read(self.path("authorized_keys")).splitlines() if ln.startswith('from="%s"' % self.NEW)]
        self.assertEqual(line, ['from="%s",expiry-time="%s",%s' % (self.NEW, time.strftime("%Y%m%d%H%M%S", time.localtime(until)), self.lines["damson"])])
        self.goes_on(60)
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)                                 # allowed already: its end stays
        self.assertEqual(self.said("allowed"), ["damson %s %d %d" % (self.NEW, until - bootrelay.ALLOW, until)])
        self.assertFalse(self.was_cut())
        self.goes_on(bootrelay.ALLOW - 60)                                     # its time is over: gone, and what it let in ends
        self.look()
        self.assertEqual((self.let_in("damson"), self.was_cut()), ([self.OLD], True))
        self.assertEqual(self.said("allowed"), [])
        self.goes_on(30)
        self.look()
        self.assertFalse(self.was_cut())                                       # once
        self.assertLessEqual(bootrelay.ALLOW + 35, 1800)                       # with the timer's half a minute: 30 minutes at most

    def test_an_address_allowed_for_one_machine_is_unknown_for_the_others(self):
        self.allowed()
        self.dials("kumquat", self.NEW)
        self.assertEqual(self.said("knock"), ["damson %s %d %d" % (self.NEW, self.now, self.now), "kumquat %s %d %d" % (self.NEW, self.now, self.now)])

    def test_a_second_address_takes_the_place_of_the_first_at_once(self):
        """The first one's tunnel holds the machine's port: Unlock disk would send the LUKS password there."""
        self.allowed()
        self.dials("damson", "198.51.33.21")
        self.look("allow", "damson", "198.51.33.21")
        self.assertEqual(self.let_in("damson"), [self.OLD, "198.51.33.21"])
        self.assertTrue(self.was_cut())
        self.assertNotIn(self.NEW, read(self.path("lines-then")))              # by the lines of now: the first gets in no more
        self.look("end", "damson")                                             # and none, when it is withdrawn
        self.assertEqual((self.let_in("damson"), self.was_cut()), ([self.OLD], True))

    def test_its_time_ends_too_while_the_vpn_server_is_away(self):
        self.allowed()
        self.goes_on(bootrelay.ALLOW)
        self.assertIn("away", self.look("list", dump=False))
        self.assertEqual((self.let_in("damson"), self.was_cut()), ([self.OLD], True))      # its own place stays as it was

    def test_a_restart_of_the_master_ends_it(self):
        self.allowed()
        for x in os.listdir(self.d):                                           # /run is empty, the lines are on the disk
            if x.startswith("run."):
                os.remove(self.path(x))
        self.now, self.up = self.now + 60, 20
        self.look(dump=False)
        self.assertEqual((self.let_in("damson"), self.was_cut()), ([self.OLD], True))

    def test_a_clock_set_back_does_not_lengthen_it(self):
        self.allowed()
        self.now, self.up = self.now - 86400, self.up + bootrelay.ALLOW
        self.look()
        self.assertEqual(self.let_in("damson")[1:], [])
        self.assertTrue(self.was_cut())
        self.dials("damson", self.NEW)                                         # and what dials now is still noted
        self.assertEqual(self.said("knock"), ["damson %s %d %d" % (self.NEW, self.now, self.now)])

    def test_a_clock_set_forward_ends_it(self):
        self.allowed()
        self.now += bootrelay.ALLOW                                            # (sshd goes by the clock too: expiry-time)
        self.look()
        self.assertEqual((self.let_in("damson"), self.was_cut()), ([self.OLD], True))

    def test_the_end_of_one_machines_address_leaves_another_ones_tunnel(self):
        """Two machines wait after a power cut. The first one is unlocked and is on the VPN again, so its address is allowed no
        longer: the second one's tunnel, through which its disk is being opened just then, stays."""
        self.allowed()
        first, second, half = (self.process("sshd-session: kiwi-relay") for _ in range(3))
        time.sleep(0.5)
        self.logins = [(p.pid, 5, "sshd-session: kiwi-relay") for p in (first, second, half)]
        self.held = [(first.pid, self.NEW), (second.pid, self.OLD, 61012)]
        write(self.path("logins"), "".join("%d\n" % p.pid for p in (first, second, half)))
        self.look("end", "damson")
        # (one half way in may be the first one's: it read the lines as they were)
        self.assertEqual((first.wait(timeout=10), half.wait(timeout=10)), (-9, -9))
        self.assertIsNone(second.poll())
        self.held = [(second.pid, self.OLD, 61012)]
        self.assertEqual(self.said("up"), ["kumquat %s 1" % self.OLD])
        self.look("cut")                                                       # a machine's key is another one: nobody stays
        self.assertEqual(second.wait(timeout=10), -9)

    def test_a_tunnel_that_comes_while_another_address_ends_stays(self):
        """Its login was on the list of those to end, and took its port by its right a moment later."""
        self.allowed()
        first, second = (self.process("sshd-session: kiwi-relay") for _ in range(2))
        time.sleep(0.5)
        self.logins = [(p.pid, 5, "sshd-session: kiwi-relay") for p in (first, second)]
        self.held = [(first.pid, self.NEW)]
        write(self.path("logins"), "%d\n%d\n" % (first.pid, second.pid))
        write(self.path("ss-next"), self.ss_says([(second.pid, self.OLD, 61012)]))
        self.look("end", "damson")
        self.assertEqual(first.wait(timeout=10), -9)
        self.assertFalse(os.path.exists(self.path("ss-next")))
        self.assertIsNone(second.poll())

    def test_an_end_is_one_only_when_its_tunnel_is_closed(self):
        """Another master allows the next address on the strength of it. Until then this one says that it is ending."""
        self.allowed()
        until = self.now + bootrelay.ALLOW
        self.script = self.script.replace("sleep 0.2", "sleep 0.01")
        stuck = self.process("python3")                                        # (looks like a login that cannot be ended)
        time.sleep(0.5)
        self.logins, self.held = [(stuck.pid, 40, "sshd-session: kiwi-relay")], [(stuck.pid, self.NEW)]
        for _ in range(2):                                                     # (asked again: still not)
            self.assertEqual(self.look("end", "damson", ok=False), ["an unlock tunnel did not end: try again"])
            self.assertEqual(self.let_in("damson"), [self.OLD])                # nobody else gets in by it
        self.assertEqual((self.said("allowed"), self.said("ending")), ([], ["damson %s %d %d" % (self.NEW, self.now, until)]))
        # a login that holds no port (yet), and a port that something else holds: no end either
        for self.logins, self.held in ((self.logins, []), ([], self.held)):
            self.assertEqual(self.look("end", "damson", ok=False), ["an unlock tunnel did not end: try again"])
        self.logins, self.held = [], []
        self.look("end", "damson")
        self.assertEqual(self.said("ending"), [])

    def test_what_is_ending_ends_with_a_later_look_or_is_allowed_again(self):
        self.allowed()
        self.script = self.script.replace("sleep 0.2", "sleep 0.01")
        stuck = self.process("python3")
        time.sleep(0.5)
        self.logins, self.held = [(stuck.pid, 40, "sshd-session: kiwi-relay")], [(stuck.pid, self.NEW)]
        self.look("end", "damson", ok=False)
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        self.assertEqual([len(self.said(x)) for x in ("allowed", "ending")], [1, 0])
        self.look("end", "damson", ok=False)
        other = self.process("python3")                                        # (another login that stays: nothing is done with yet)
        time.sleep(0.5)
        self.logins.append((other.pid, 40, "sshd-session: kiwi-relay"))
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        self.assertEqual([len(self.said(x)) for x in ("allowed", "ending")], [1, 0])
        self.look("end", "damson", ok=False)
        self.assertEqual([len(self.said(x)) for x in ("allowed", "ending")], [0, 1])
        self.logins, self.held = [], []
        self.look()
        self.assertEqual([self.said(x) for x in ("allowed", "ending")], [[], []])

    def test_an_end_is_one_only_when_its_line_is_off_sshds_file(self):
        self.allowed()
        self.tools["mktemp"] = "exit 1\n"
        keys, kept = self.path("authorized_keys"), self.path("authorized_keys.kept")
        os.rename(keys, kept)
        os.mkdir(keys)                                                         # (nobody writes there, root neither)
        for _ in range(2):
            self.assertEqual(self.look("end", "damson", ok=False)[-1], "cannot write %s" % keys)
        self.assertEqual(len(self.said("ending")), 1)
        os.rmdir(keys)
        os.rename(kept, keys)
        self.look("end", "damson")
        self.assertEqual((self.let_in("damson"), self.said("ending")), ([self.OLD], []))

    def test_an_address_is_checked_and_nothing_changes(self):
        self.allowed()
        self.dials("damson", self.THIEF)
        before = read(self.path("run.allowed"))
        self.look("check", "damson", self.THIEF)
        self.assertIn("does not dial from this address now", self.look("check", "damson", "192.0.2.99", ok=False)[-1])
        self.peers[3] = (self.OLD, self.now)
        self.assertIn("on the VPN from another address", self.look("check", "damson", self.THIEF, ok=False)[-1])
        self.assertIn("the VPN server does not answer", self.look("check", "damson", self.THIEF, dump=False, ok=False)[-1])
        self.assertEqual((read(self.path("run.allowed")), self.let_in("damson"), self.was_cut()), (before, [self.OLD, self.NEW], False))
        self.look("check", "damson", "", ok=False)

    def test_a_look_that_was_broken_off_before_the_cut_is_made_up_for(self):
        self.look()
        write(self.path("run.cut"), "")
        self.look()
        self.assertTrue(self.was_cut())
        self.assertFalse(os.path.exists(self.path("run.cut")))

    def test_an_allowed_address_ends_once_the_machine_is_on_the_vpn_again(self):
        self.allowed()
        self.goes_on(120)
        self.peers[1] = (self.NEW, self.now - 5)
        self.assertEqual(self.said("allowed"), [])
        self.assertEqual(self.let_in("damson"), [self.NEW])                    # its own peer says so now
        self.assertNotIn("expiry-time", read(self.path("authorized_keys")))

    def test_an_allowed_address_ends_once_its_site_is_on_the_vpn_from_another(self):
        self.allowed()
        self.goes_on(120)
        self.peers[3] = (self.NEW, self.now - 5)                               # plain, at the same address: it stays
        self.look()
        self.assertEqual(self.let_in("damson"), [self.OLD, self.NEW])
        self.peers[3] = (self.OLD, self.now - 1)
        self.look()
        self.assertEqual((self.let_in("damson"), self.was_cut()), ([self.OLD], True))

    def test_a_gateway_that_comes_back_over_ipv6_ends_nothing(self):
        """A handshake over IPv6 says nothing of where it dials from over IPv4: the IPv4 address allowed once stays, and the IPv6
        one is its own place beside it."""
        self.allowed()
        self.goes_on(60)
        self.peers[1] = ("[2001:db8::5]", self.now - 5)
        self.assertEqual(self.said("allowed"), ["damson %s %d %d" % (self.NEW, self.now - 60, self.now - 60 + bootrelay.ALLOW)])
        self.assertEqual(self.let_in("damson"), ["2001:db8::5", self.NEW])
        self.assertFalse(self.was_cut())

    def test_both_forms_of_an_endpoint_and_nothing_else(self):
        """wg prints 192.0.2.7:51820 and [2001:db8::1]:51820: the address goes on without port and brackets, into sshd's from=."""
        self.peers = {1: ("[2001:db8::5]", self.now), 2: (self.OLD, self.now), 3: ("[2001:db8::9", self.now)}
        got = self.look("list")
        self.assertEqual(self.let_in("damson"), ["2001:db8::5"])
        self.assertEqual(self.let_in("kumquat"), [self.OLD])
        self.assertIn("seen damson 2001:db8::5 %d" % self.now, got)
        self.assertIn("seen kumquat %s %d" % (self.OLD, self.now), got)
        self.assertNotIn("seen plain", "\n".join(got))
        for broken in ("2001:db8::5", "[2001:db8::5", "198.51.100.7:23", "(none)", '198.51.100.7",x'):
            self.peers[1] = (broken, self.now)
            self.assertNotIn("seen damson", "\n".join(self.look("list")), broken)
            self.assertEqual(self.let_in("damson"), [], broken)

    def test_only_who_stands_there_speaks_for_it(self):
        """A rented machine, or one at another place, is on the VPN all the time: not among the keys given, it hinders nothing."""
        two = ",".join(public(n) for n in (1, 2))
        self.peers[3] = ("203.0.113.99", self.now - 20)
        self.look()
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW, two)
        self.assertIn(self.NEW, self.let_in("damson"))
        self.look("end", "damson")
        self.goes_on(200)
        self.peers[3] = ("203.0.113.99", self.now - 190)                       # (since it dials, and longer ago than three minutes)
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW, ok=False)                       # with its key: it does
        self.look("allow", "damson", self.NEW, two)
        self.assertIn(self.NEW, self.let_in("damson"))
        self.goes_on(30)
        self.peers[3] = ("203.0.113.99", self.now - 5)
        self.look()
        self.assertIn(self.NEW, self.let_in("damson"))                         # and ends nothing
        self.peers[2] = (self.OLD, self.now - 1)
        self.look()
        self.assertEqual(self.let_in("damson"), [self.OLD])
        self.look("allow", "damson", self.NEW, "$(reboot)", ok=False)

    @unittest.skipIf(os.geteuid() == 0, "root writes where a file's mode lets nobody")
    def test_a_master_whose_disk_takes_no_file_still_ends_what_is_over(self):
        self.allowed()
        thief = self.process("sshd-session: kiwi-relay")
        time.sleep(0.5)
        self.logins, self.held = [(thief.pid, 40, "sshd-session: kiwi-relay")], [(thief.pid, self.NEW)]
        self.look()
        self.assertIsNone(thief.poll())
        self.tools["mktemp"] = "exit 1\n"
        self.goes_on(bootrelay.ALLOW + 10)
        self.look()
        self.assertEqual((self.let_in("damson"), self.was_cut(), thief.wait(timeout=10)), ([self.OLD], True, -9))     # written over
        # not even that: whoever got in by the lines on the disk ends by those in /run, as it comes and in every look
        self.goes_on(60)
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        os.chmod(self.path("authorized_keys"), 0o444)
        self.look("end", "damson", ok=False)
        self.assertEqual(self.let_in("damson"), [self.OLD, self.NEW])          # (what sshd still reads)
        late = self.process("sshd-session: kiwi-relay")
        time.sleep(0.5)
        self.logins, self.held = [(late.pid, 40, "sshd-session: kiwi-relay")], [(late.pid, self.NEW)]
        self.assertIn("open damson %s" % self.OLD, self.look("list"))
        self.assertEqual(late.wait(timeout=10), -9)
        self.assertEqual(self.look(ok=False), ["cannot write %s/authorized_keys" % self.d])     # its unit says so
        self.dials("damson", self.THIEF)                                       # and none is said to be fine that could not be let in
        self.assertEqual(self.look("check", "damson", self.THIEF, ok=False), ["cannot write %s/authorized_keys" % self.d])

    def test_what_hangs_ends_and_the_look_goes_on(self):
        self.allowed()
        thief = self.process("sshd-session: kiwi-relay")
        time.sleep(0.5)
        self.logins, self.held = [(thief.pid, 40, "sshd-session: kiwi-relay")], [(thief.pid, self.NEW)]
        self.goes_on(bootrelay.ALLOW + 10)
        self.assertNotRegex(self.script, r"(?m)^[^#]*(?<!10 )\$rt (inspect|exec)")
        self.script = self.script.replace("timeout -k 2 10 $rt", "timeout -k 2 1 $rt")
        self.tools["podman"] = "exec sleep 30\n"
        began = time.monotonic()
        self.look()
        self.assertLess(time.monotonic() - began, 15)
        self.assertEqual((self.let_in("damson"), self.was_cut(), thief.wait(timeout=10)), ([self.OLD], True, -9))

    def test_nothing_is_allowed_while_its_site_is_on_the_vpn(self):
        """Not the machine's own peer and the gateway alone: every machine that stands there says where the site is."""
        for n in (1, 2, 3):
            with self.subTest(peer=n):
                self.peers = {n: (self.OLD, self.now - 100)}                   # before the first try, but its tunnel lives
                self.look()
                self.dials("damson", self.NEW)
                self.assertIn("on the VPN from another address", self.look("allow", "damson", self.NEW, ok=False)[0])
                self.assertNotIn(self.NEW, self.let_in("damson"))
        self.goes_on(90)                                                       # silent for three minutes: the power cut
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        self.assertIn(self.NEW, self.let_in("damson"))

    def test_a_machine_of_its_site_at_the_same_address_speaks_for_it(self):
        self.peers[3] = (self.NEW, self.now - 5)
        self.look()
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        self.assertIn(self.NEW, self.let_in("damson"))

    def test_its_site_was_on_the_vpn_from_another_address_since_it_dials(self):
        self.look()
        self.dials("damson", self.THIEF)
        self.look()
        self.goes_on(90)
        self.peers[3] = (self.OLD, self.now)
        self.goes_on(300)                                                      # (longer ago than three minutes, but after its first try)
        self.dials("damson", self.THIEF)
        self.assertIn("on the VPN from another address", self.look("allow", "damson", self.THIEF, ok=False)[0])

    def test_only_an_address_the_machine_dials_from_is_allowed(self):
        self.look()
        self.dials("damson", self.NEW)
        self.look()
        for ask in (("allow", "damson", self.THIEF), ("allow", "kumquat", self.NEW), ("allow", "nobody", self.NEW), ("allow", "damson", ""),
                    ("allow", "damson", "0.0.0.0/0"), ("allow", "damson", "*"), ("allow", "damson", "none"), ("allow", "damson", self.NEW.replace(".", "x", 1)),
                    ("allow", "a b", self.NEW), ("end", "a b"), ("open", "damson", self.NEW)):
            said = self.look(*ask, ok=False)
            self.assertTrue(said, ask)
            self.assertNotIn(self.NEW, " ".join(said))                         # (what it says goes into a job's log)
            self.assertEqual((self.let_in("damson"), self.let_in("kumquat")), ([self.OLD], [self.OLD]), ask)
        self.look("allow", "damson", self.NEW, dump=False, ok=False)           # its VPN server is away: said, nothing allowed
        self.look()
        self.assertEqual(self.let_in("damson"), [self.OLD])

    def process(self, title):
        p = subprocess.Popen([title, "-c", "import time; time.sleep(60)"], executable=sys.executable)
        threading.Thread(target=p.wait, daemon=True).start()                   # (gone at once when it ends, as sshd's own are)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def test_a_login_without_a_right_ends_as_it_comes(self):
        """Whoever holds a machine's key could keep logins open that may do nothing. The watch ends each at once; a tunnel
        from the machine's own place is not touched, nor is another process that has the number by now."""
        self.look()
        new, stranger, tunnel = (self.process("sshd-session: kiwi-relay [priv]") for _ in range(3))
        other = self.process("python3")
        self.dials("damson", self.NEW, pid=other.pid)
        self.dials("kumquat", self.OLD, pid=tunnel.pid)
        self.dials("damson", self.NEW, pid=new.pid)
        self.dials("SHA256:" + "x" * 43, self.OLD, pid=stranger.pid)
        time.sleep(0.5)                                                        # (their titles are theirs)
        self.look("watch", ok=False)                                           # (it ends when the journal does: its unit starts it again)
        self.assertEqual((new.wait(timeout=10), stranger.wait(timeout=10)), (-15, -15))
        self.assertEqual((tunnel.poll(), other.poll()), (None, None))
        self.assertIn("-f -n 0", read(self.path("asked")))

    def test_a_login_the_watch_did_not_see_ends_with_the_next_look(self):
        idle, tunnel, fresh = (self.process("sshd-session: kiwi-relay") for _ in range(3))
        time.sleep(0.5)
        self.logins = [(idle.pid, 40, "sshd-session: kiwi-relay"), (tunnel.pid, 4000, "sshd-session: kiwi-relay"),
                       (fresh.pid, 3, "sshd-session: kiwi-relay")]
        self.held = [(tunnel.pid, self.OLD)]
        self.assertEqual(self.said("up"), ["damson %s 1" % self.OLD])           # (and what it hands on now: one connection)
        self.assertEqual(idle.wait(timeout=10), -9)
        self.assertEqual((tunnel.poll(), fresh.poll()), (None, None))

    def test_who_holds_a_port_needs_a_right_in_every_look(self):
        """By where it dialed from, not because it holds the port: from an address no line names (any more), and one whose
        address cannot be told, end within the look. One that dialed from an IPv6 socket is the same address."""
        good, mapped, thief, dark = (self.process("sshd-session: kiwi-relay") for _ in range(4))
        time.sleep(0.5)
        self.logins = [(p.pid, 5, "sshd-session: kiwi-relay") for p in (good, mapped, thief, dark)]
        self.held = [(good.pid, self.OLD), (mapped.pid, "::ffff:" + self.OLD), (thief.pid, self.NEW), (dark.pid, "")]
        self.look()
        self.assertEqual((thief.wait(timeout=10), dark.wait(timeout=10)), (-9, -9))
        self.assertEqual((good.poll(), mapped.poll()), (None, None))
        other = self.process("nginx: worker")                                  # none of sshd's: not ended here, and said
        time.sleep(0.5)
        self.held = [(other.pid, self.NEW)]
        self.assertEqual(self.said("wrong"), ["damson"])
        self.logins, self.held = [(good.pid, 5, "sshd-session: kiwi-relay")], [(good.pid, self.OLD)]
        self.peers = {1: ("203.0.113.77", self.now), 2: ("203.0.113.77", self.now)}      # its site has another address by now
        self.assertEqual(self.said("open"), ["damson 203.0.113.77", "kumquat 203.0.113.77"])
        self.assertEqual(good.wait(timeout=10), -9)

    def test_the_cut_ends_every_login_and_waits_for_it(self):
        a, b = self.process("sshd-session: kiwi-relay [priv]"), self.process("sshd-session: kiwi-relay")
        write(self.path("logins"), "%d\n%d\n" % (a.pid, b.pid))
        time.sleep(0.5)
        self.look("cut")
        self.assertEqual((a.wait(timeout=5), b.wait(timeout=5)), (-9, -9))

    @unittest.skipUnless(shutil.which("sshd") and shutil.which("ssh"), "no sshd here: tests/drills has none either, CI's runner has")
    def test_the_cut_against_an_sshd_that_is_dialed_all_the_time(self):
        """A login half way in at the first list forks the process that takes the port, and that one lives on when only its
        parent ends (24 Dec 2026): after the cut nobody holds a port that no line gives its address."""
        import getpass
        import signal
        me, d = getpass.getuser(), self.d
        for n in ("hk", "k"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, n)], check=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        # programs of its own: no other login of this account on this computer is ever on a list here
        progs, more = os.path.join(d, "progs"), ""
        os.makedirs(progs)
        shutil.copy(shutil.which("sshd"), os.path.join(progs, "sshd"))
        for n, option in (("sshd-session", "SshdSessionPath"), ("sshd-auth", "SshdAuthPath")):
            at = next((x for x in ("/usr/libexec/openssh/" + n, "/usr/lib/openssh/" + n, "/usr/lib/ssh/" + n) if os.path.exists(x)), None)
            if at:
                shutil.copy(at, os.path.join(progs, n))
                more += "%s %s\n" % (option, os.path.join(progs, n))
        if more:                                                               # (Fedora's sshd has more to say at each login)
            more += "LogLevel ERROR\nLogVerbose *:auth_log():*bin=sshd-session?*\n"
        write(os.path.join(d, "conf"), "HostKey %s/hk\nPidFile none\nListenAddress 127.0.0.1\nPort %d\nStrictModes no\n"
              "MaxStartups 200\n%s%s" % (d, port, more, bootrelay.MATCH.replace("@LISTEN@", "127.0.0.1").replace("User kiwi-relay", "User " + me)
                                       .replace("/etc/ssh/kiwi-relay", d)))
        key = " ".join(read(os.path.join(d, "k.pub")).split()[:2])
        full = 'restrict,port-forwarding,permitlisten="127.0.0.1:61011" %s kiwi-relay-damson' % key
        gate = (self.script.replace("172.64.0.1", "127.0.0.1").replace("[a-z-]*: kiwi-relay'", "[a-z-]*: %s'" % me)
                .replace("-u kiwi-relay", "-u " + me).replace("sshd*kiwi-relay*", "sshd*%s*" % me))
        ours = "while read -r p rest; do case $(readlink /proc/$p/exe) in %s/*) echo $p $rest ;; esac; done" % progs
        # a login writes "Accepted publickey" between the lines it read and the process that takes its port: while nobody
        # reads this log, it stands there. The first list of a cut lets them go on, and is used a moment later
        env = self.stand_ins(d, pgrep="%s \"$@\" | %s > %s/list\nmv %s/full %s/read 2>/dev/null && sleep 0.3\ncat %s/list\n" % (
            (shutil.which("pgrep"), ours) + (d,) * 4), ps="%s \"$@\" | grep sshd | grep -v listener | %s\n" % (shutil.which("ps"), ours))
        os.mkfifo(os.path.join(d, "log"))
        log = os.open(os.path.join(d, "log"), os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, log)
        fill = os.open(os.path.join(d, "log"), os.O_WRONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, fill)
        said, over, turn = [], threading.Event(), threading.Lock()

        def reads():
            while not over.is_set():
                with turn:          # (looked and read in one piece: a read that came late emptied the log that had just been filled)
                    if not os.path.exists(os.path.join(d, "full")):
                        with contextlib.suppress(BlockingIOError):
                            said.append(os.read(log, 65536).decode(errors="replace").replace("x", ""))
                time.sleep(0.005)

        def lines(*which):
            write(os.path.join(d, "ak"), "\n".join(which + ("restrict %s kiwi-relay-damson" % key,)) + "\n")
            os.rename(os.path.join(d, "ak"), os.path.join(d, "authorized_keys"))

        def holds():
            return ":61011 " in subprocess.run([shutil.which("ss"), "-Hltn", "src", "127.0.0.1"], capture_output=True, text=True).stdout

        def titles():
            for p in os.listdir("/proc"):
                with contextlib.suppress(OSError):
                    if p.isdigit() and os.readlink("/proc/%s/exe" % p).startswith(progs + "/"):
                        yield int(p), read("/proc/%s/cmdline" % p)
        dialing = threading.Event()

        def dial():
            while dialing.is_set():
                with contextlib.suppress(subprocess.TimeoutExpired):
                    subprocess.run(["ssh", "-F", "none", "-i", os.path.join(d, "k"), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                                    "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o",
                                    "ExitOnForwardFailure=yes", "-N", "-p", str(port), "-R", "127.0.0.1:61011:127.0.0.1:9", me + "@127.0.0.1"],
                                   capture_output=True, timeout=5)

        def until(what, seconds=10):
            end = time.monotonic() + seconds
            while not what() and time.monotonic() < end:
                time.sleep(0.05)
            return what()
        with open(os.path.join(d, "log"), "w") as out:
            sshd = subprocess.Popen([os.path.join(progs, "sshd"), "-D", "-e", "-f", os.path.join(d, "conf")], stderr=out)
        reader = threading.Thread(target=reads)
        reader.start()
        many, still = [], []
        try:
            for n in range(4):
                lines('from="127.0.0.1",' + full)
                if n == 0:                                                     # does it give this account a port at all?
                    pass
                else:
                    with turn:
                        write(os.path.join(d, "full"), "")
                    with contextlib.suppress(BlockingIOError):
                        while True:
                            os.write(fill, b"x")
                dialing.set()
                many = [threading.Thread(target=dial) for _ in range(6)]
                for t in many:
                    t.start()
                if n == 0:
                    if not until(holds):
                        self.skipTest("this sshd gives %s no port: %s" % (me, "".join(said)[-300:]))
                else:
                    self.assertTrue(until(lambda: sum(" [priv]" in t or " [postauth]" in t for _p, t in titles()) >= 6), list(titles()))
                    self.assertFalse(holds())
                lines()                                                        # the address has no right any more
                r = subprocess.run(["sh", "-c", gate, "gate", "cut"], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertFalse(os.path.exists(os.path.join(d, "full")))
                time.sleep(0.5)
                still += [n] if holds() else []
                dialing.clear()
                while any(t.is_alive() for t in many):
                    for p, _t in titles():
                        if p != sshd.pid:
                            with contextlib.suppress(OSError):
                                os.kill(p, signal.SIGKILL)
                    time.sleep(0.05)
            self.assertEqual(still, [])
        finally:
            dialing.clear()
            sshd.terminate()
            for p, _t in titles():
                with contextlib.suppress(OSError):
                    os.kill(p, signal.SIGKILL)
            sshd.wait()
            for t in many:
                t.join(timeout=30)
            over.set()
            reader.join()

    @unittest.skipUnless(shutil.which("sshd") and shutil.which("ssh"), "no sshd here: tests/drills has none either, CI's runner has")
    def test_sshd_itself(self):
        """The lines the gate writes, to a real sshd: which one gives the port, and what it writes when none does."""
        import getpass
        me = getpass.getuser()
        for n in ("hk", "k"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(self.d, n)], check=True)
        key = " ".join(read(os.path.join(self.d, "k.pub")).split()[:2])
        write(self.path("conf"), "HostKey %s/hk\nStrictModes no\n%s" % (
            self.d, bootrelay.MATCH.replace("@LISTEN@", "127.0.0.2").replace("User kiwi-relay", "User " + me)
            .replace("/etc/ssh/kiwi-relay", self.d)))
        stamp = lambda s: time.strftime("%Y%m%d%H%M%S", time.localtime(time.time() + s))      # noqa: E731

        def dial(where):
            # Give sshd the connection itself (-i): the listener is ready before ssh starts. The same port on a second
            # loopback address for the tunnel: while we hold the first, no other copy of the test gets that number.
            with socket.socket() as s, open(self.path("log"), "w") as log, open(self.path("ssh"), "w") as err:
                s.bind(("127.0.0.1", 0))
                s.listen(1)
                s.settimeout(30)
                port = s.getsockname()[1]
                listen = "127.0.0.2:%d" % port
                full = 'restrict,port-forwarding,permitlisten="%s" %s kiwi-relay-damson' % (listen, key)
                write(self.path("authorized_keys"), where + full + "\nrestrict %s kiwi-relay-damson\n" % key)
                ssh = subprocess.Popen(["ssh", "-F", "none", "-i", self.path("k"), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                                        "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o",
                                        "ExitOnForwardFailure=yes", "-N", "-p", str(port), "-R", listen + ":127.0.0.1:9", me + "@127.0.0.1"], stderr=err)
                try:
                    with s.accept()[0] as conn:
                        sshd = subprocess.Popen([shutil.which("sshd"), "-i", "-e", "-f", self.path("conf")], stdin=conn, stdout=conn, stderr=log)
                    try:
                        end = time.monotonic() + 30
                        while ssh.poll() is None:
                            try:
                                with socket.create_connection(("127.0.0.2", port), timeout=1):
                                    return "open", read(self.path("log"))
                            except ConnectionRefusedError:
                                pass
                            if time.monotonic() >= end:
                                self.fail("no answer to the forward: " + read(self.path("ssh"))[-500:])
                            time.sleep(0.05)
                    finally:
                        sshd.terminate()
                        sshd.wait()
                finally:
                    ssh.terminate()
                    ssh.wait()
            return read(self.path("ssh")), read(self.path("log"))
        got, log = dial('from="198.51.100.7",')
        if "Accepted publickey" not in log:
            self.skipTest("this sshd takes no key for %s: %s" % (me, log[-200:]))
        self.assertIn("remote port forwarding failed", got)
        self.assertRegex(log, r"(?m)^Accepted publickey for \S+ from 127\.0\.0\.1 port \d+ ssh2: ED25519 SHA256:[A-Za-z0-9+/]{43}\r?$")
        self.assertEqual(dial('from="127.0.0.1",expiry-time="%s",' % stamp(60))[0], "open")
        self.assertIn("remote port forwarding failed", dial('from="127.0.0.1",expiry-time="%s",' % stamp(-5))[0])      # sshd ends it itself


@unittest.skipUnless(have("mawk"), "mawk not installed")
class TestTheMastersSideOnDebian(TestTheMastersSide):
    """The same with the awk a Debian master has. It is another program: what one takes for granted the other does not."""
    AWK = "mawk"


@unittest.skipUnless(have("mawk"), "mawk not installed")
class TestAnAddressNotKnownOnDebian(TestAnAddressNotKnown):
    AWK = "mawk"


class TestBothAwks(unittest.TestCase):
    def test_ci_has_both(self):
        """The classes named after Debian are left out where there is no mawk: never by CI's own computer without anybody seeing it."""
        if os.environ.get("GITHUB_ACTIONS"):
            self.assertEqual([x for x in ("gawk", "mawk") if not have(x)], [])


class TestAllowOnce(Tunnel):
    """The same from the command line and in the status: what all masters know is taken together, a person allows one address."""
    NOW = 1798000000
    OLD, NEW, THIEF = "198.51.100.7", "198.51.33.20", "192.0.2.66"

    def setUp(self):
        super().setUp()
        p = mock.patch.object(time, "time", lambda: float(self.NOW))
        p.start()
        self.addCleanup(p.stop)

    def carried(self):
        """Both masters carry damson's tunnel; kumquat waits at the same home, plain runs there."""
        f = self.network(nodes={"kumquat": {"target": "debian", "network": {"address": "192.168.2.73/24"}, "disk": "/dev/vda",
                                            "debian": {"encrypt": True}, "unlock": {"ssh": True}, "role": "node",
                                            "node": self.node("kumquat", vpn_ip="10.8.0.12")}})
        self.boot_ssh(f, "damson", [])
        self.boot_ssh(f, "kumquat", [], relay=SPARE_KEY)
        return f

    def says(self, *lines, ago=0):
        """What a master's gate says, by its own clock."""
        return "\n".join(["now %d" % (self.NOW - ago)] + list(lines)) + "\n"

    def knock(self, address=NEW, machine="damson", first=300, last=5):
        return "knock %s %s %d %d" % (machine, address, self.NOW - first, self.NOW - last)

    def masters(self, asked, **said):
        """Each master's gate answers with its text, or as a function of the question (None: it does not answer)."""
        def run(tgt, script, data=None, **kw):
            name = tgt.replace("core@", "")
            asked.append((name, script.replace("/usr/local/sbin/kiwi-relay-gate ", "")))
            got = said[name.replace("-", "_")]
            got = got(asked[-1][1]) if callable(got) else got
            if isinstance(got, Exception):
                raise got
            return got.encode()
        return (mock.patch.object(remote, "run", run), mock.patch.object(
            remote, "answering", lambda h: "core@" + h.name if said.get(h.name.replace("-", "_")) is not None else None))

    def unlock(self, f, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.main(["unlock", f.path] + list(args))
        return out.getvalue(), err.getvalue()

    def dials(self, f, crumble, crumble_b=""):
        return bootrelay.dials(f, {m: (t, self.NOW) for m, t in (("crumble", crumble), ("crumble-b", crumble_b)) if t})

    def test_what_the_masters_say_is_one_question_a_machine_and_address(self):
        f = self.carried()
        asked = []
        a, b = self.masters(asked, crumble=self.says(self.knock(), "was damson " + self.OLD, "knock stranger 192.0.2.1 1 2",
                                                     "rubbish"),
                            crumble_b=self.says("knock damson %s %d %d" % (self.NEW, self.NOW - 1100, self.NOW - 1020), ago=1000))
        with a, b:
            got = bootrelay.ask_dials(f)
            text, _err = self.unlock(f, "--addresses")
        broken = self.dials(f, self.says(self.knock(), "knock damson not-an-address 1 2"), self.says())
        self.assertEqual(broken["silent"], ["crumble"])
        # (crumble-b's clock is 1000 s slow: its times are by this one)
        self.assertEqual(got["asks"], [{"machine": "damson", "address": self.NEW, "was": [self.OLD], "near": "range", "site": [], "here": False,
                                        "wait": None, "beside": [], "others": [], "more": 0, "copied": False, "changes": False, "let": [],
                                        "first": self.NOW - 300, "last": self.NOW - 5, "masters": ["crumble", "crumble-b"]}])
        self.assertEqual((got["allowed"], got["silent"]), ([], []))
        self.assertEqual({s for _t, s in asked}, {"list"})
        self.assertIn("damson dials crumble, crumble-b from 198.51.33.20", text)
        self.assertIn("Same range as before: 198.51.100.7.", text)
        self.assertIn("a page that shows your IP address shows this one too", text)        # what to compare it with
        self.assertIn("--allow-address ADDRESS", text)

    def test_all_masters_are_asked_before_a_question(self):
        """A standby master has seen nobody of the home on the VPN: what the other one knows counts for it too."""
        f = self.carried()
        ask = self.says(self.knock())
        self.assertEqual(len(self.dials(f, self.says(), ask)["asks"]), 1)
        # one master lets it in from there: who comes over the other one does not reach it, so that one is still a question
        for said in ("open damson " + self.NEW, "allowed damson %s %d %d" % (self.NEW, self.NOW - 9, self.NOW + 900)):
            x = self.dials(f, self.says(said), ask)["asks"][0]
            self.assertEqual((x["let"], x["masters"]), (["crumble"], ["crumble-b"]))
            self.assertIn("crumble lets it in from there already: allowed here, it answers through crumble-b too.", bootrelay.dial_words(x))
            self.assertEqual(self.dials(f, self.says(said), self.says(self.knock(), said))["asks"], [])
        # (the first tries, noted before a master knew the address, are no question)
        self.assertEqual(self.dials(f, self.says(self.knock(), "open damson " + self.NEW))["asks"], [])
        # a machine of its site is on the VPN from another address there, since it dials
        x = self.dials(f, self.says("seen plain %s %d" % (self.OLD, self.NOW - 100)), ask)["asks"][0]
        self.assertEqual((x["site"], x["here"], x["wait"]), ([{"machine": "plain", "address": self.OLD}], False, None))
        self.assertIn("plain stands at the same place and is on the VPN from %s: nothing is allowed. If it stands elsewhere, set its site. "
                      "If both stand there, behind a carrier NAT, unlock it over its LAN or at its console." % self.OLD, bootrelay.dial_words(x))
        # from this very address
        x = self.dials(f, self.says("seen plain %s %d" % (self.NEW, self.NOW - 100)), ask)["asks"][0]
        self.assertEqual((x["site"], x["here"]), ([], True))
        # another site says nothing of this one; its gateway carries its LAN out at the other master: no question
        self.assertEqual(self.dials(f, self.says("seen lime %s %d" % (self.OLD, self.NOW)), ask)["asks"][0]["site"], [])
        self.assertEqual(self.dials(f, self.says(self.knock("203.0.113.20")))["asks"], [])
        # one that says nothing is named, wherever the question is shown
        got = self.dials(f, "", ask)
        self.assertEqual((len(got["asks"]), got["silent"]), (1, ["crumble"]))
        a, b = self.masters([], crumble=None, crumble_b=ask)
        with a, b:
            _out, err = self.unlock(f, "--addresses")
        self.assertIn("crumble could not be asked", err)
        self.assertIn("crumble could not be asked", self.status(f, ask)["problems"][0]["text"])

    def test_the_first_minutes_after_the_power_cut(self):
        """The last handshake before it is a few minutes old, no more: that is no other place yet. Said is from when on."""
        f = self.carried()
        for ago, first in ((100, 50), (170, 160)):
            x = self.dials(f, self.says("seen plain %s %d" % (self.OLD, self.NOW - ago)), self.says(self.knock(first=first)))["asks"][0]
            until = self.NOW - ago + bootrelay.LIVE + 1
            self.assertEqual((x["site"], x["wait"]), ([], {"machine": "plain", "address": self.OLD, "until": until}))
            said = " ".join(bootrelay.dial_words(x))
            self.assertIn("plain was on the VPN from %s a moment ago: it can be allowed from %s on." % (self.OLD, util.at(until)), said)
            self.assertNotIn("nothing is allowed", said)
        self.assertEqual(self.status(f, self.says(self.knock(first=50), "seen plain %s %d" % (self.OLD, self.NOW - 100)))["problems"][0]["key"], "new-address")
        a, b = self.masters([], crumble=self.says("seen plain %s %d" % (self.OLD, self.NOW - 100)), crumble_b=self.gate(self.knock(first=50)))
        with a, b, self.assertRaisesRegex(KiwiError, "plain was on the VPN from another address a moment ago: allow it from"):
            bootrelay.allow(f.hosts["damson"], self.NEW)
        # longer ago: that was before
        x = self.dials(f, self.says("seen plain %s %d" % (self.OLD, self.NOW - 400)), self.says(self.knock()))["asks"][0]
        self.assertEqual((x["site"], x["wait"]), ([], None))

    def stand(self, f, **places):
        """The state the control node keeps: {machine: (its router, since how many seconds)}."""
        from kiwiserver import fleetstate
        write(fleetstate.path(f.dir), json.dumps({"stands": {n: {"place": p, "here": "", "since": self.NOW - ago} for n, (p, ago) in places.items()}}))

    def test_a_rented_machine_never_speaks_for_a_home(self):
        """Its site is the default as everybody's, and it is on the VPN from its hoster all the time."""
        rented = {"target": "debian", "network": {"address": "203.0.113.99/24", "gateway": "203.0.113.1"}, "disk": "/dev/vda", "role": "node",
                  "node": self.node("kumquat", vpn_ip="10.8.0.14")}
        f = self.network(nodes={"web": dict(rented, vps={"provider": "netcup", "server": "v1"})})
        self.boot_ssh(f, "damson", [])
        self.assertEqual(bootrelay.site_tag(f.hosts["web"]), bootrelay.site_tag(f.hosts["damson"]))
        self.assertEqual(bootrelay.evidence(f.hosts["damson"]), ["damson", "plain"])
        self.assertEqual(bootrelay.evidence(f.hosts["web"]), ["web"])          # where it stands itself, itself alone says
        seen = "seen web 203.0.113.99 %d" % (self.NOW - 20)
        asked = []
        a, b = self.masters(asked, crumble=self.gate(self.knock(), seen), crumble_b=self.gate(self.knock(), seen))
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble", "crumble-b"])
        keys = [q.split()[3].split(",") for _m, q in asked if q.startswith("allow")]
        self.assertEqual(keys, [[public(1), public(3)]] * 2)                   # and the gates are not told of it either
        # a machine nobody knows as rented speaks while it has its site: said is which one, and what to do
        f = self.network(nodes={"web": rented})
        self.boot_ssh(f, "damson", [])
        a, b = self.masters([], crumble=self.gate(self.knock(), seen), crumble_b=self.gate(self.knock(), seen))
        with a, b, self.assertRaises(KiwiError) as e:
            bootrelay.allow(f.hosts["damson"], self.NEW)
        self.assertIn("web stands at the same place and is on the VPN from another address: nothing is allowed. If web stands elsewhere, set its site",
                      str(e.exception))
        f = self.network(nodes={"web": dict(rented, network=dict(rented["network"], site="hoster"))})
        self.boot_ssh(f, "damson", [])
        a, b = self.masters([], crumble=self.gate(self.knock(), seen), crumble_b=self.gate(self.knock(), seen))
        with a, b:                                                             # its site set: at once, no master's apply in between
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble", "crumble-b"])

    def test_where_a_machine_reports_from_counts_before_its_site(self):
        f = self.carried()
        h, day = f.hosts["damson"], 86400
        self.assertEqual(bootrelay.evidence(h, self.NOW), ["damson", "kumquat", "plain"])
        # plain is behind another router since days: at a relative's, its site was never set
        self.stand(f, damson=("a1", 9 * day), kumquat=("a1", 9 * day), plain=("b2", 5 * day))
        self.assertEqual(bootrelay.evidence(h, self.NOW), ["damson", "kumquat"])
        # behind the home's router whatever its settings say
        f.hosts["plain"].cfg["network"]["site"] = "office"
        self.stand(f, damson=("a1", 9 * day), kumquat=("a1", 9 * day), plain=("a1", 60))
        self.assertEqual(bootrelay.evidence(h, self.NOW), ["damson", "kumquat", "plain"])
        # another router since an hour: the home may have a new one, damson has not reported since. Its site says it then
        self.stand(f, damson=("a1", 9 * day), kumquat=("b2", 3600), plain=("b2", 3600))
        self.assertEqual(bootrelay.evidence(h, self.NOW), ["damson", "kumquat"])
        # nothing known of where damson stood: the sites again
        self.stand(f, plain=("b2", 5 * day))
        self.assertEqual(bootrelay.evidence(h, self.NOW), ["damson", "kumquat"])

    def test_the_control_node_keeps_where_each_machine_reported_from(self):
        from kiwiserver import machtable
        ms = [{"name": "crumble", "role": "master", "facts": {"place": "ff"}}, {"name": "damson", "role": "node", "facts": {"place": "a1", "here": "11"}},
              {"name": "plain", "role": "node", "facts": {}}]
        got = machtable.stands(ms, {}, 1000)
        self.assertEqual(got, {"damson": {"place": "a1", "here": "11", "since": 1000}})
        ms[1]["facts"] = {}                                                    # it waits at boot: what it said last stays
        self.assertEqual(machtable.stands(ms, got, 2000), got)
        ms[1]["facts"] = {"place": "a1", "here": "12"}
        self.assertEqual(machtable.stands(ms, got, 3000), {"damson": {"place": "a1", "here": "12", "since": 1000}})
        ms[1]["facts"] = {"place": "b2"}
        self.assertEqual(machtable.stands(ms, got, 4000), {"damson": {"place": "b2", "here": "", "since": 4000}})
        self.assertEqual(machtable.stands(ms[2:], got, 5000), {})              # gone from the network
        # its LAN address, for the site's cache: the last one it said, until it stands behind another router
        ms[1]["facts"] = {"place": "a1", "lan": "192.168.2.170"}
        got = machtable.stands(ms, {}, 6000)
        self.assertEqual(got["damson"]["lan"], "192.168.2.170")
        ms[1]["facts"] = {"place": "a1"}
        self.assertEqual(machtable.stands(ms, got, 7000)["damson"]["lan"], "192.168.2.170")
        ms[1]["facts"] = {"place": "b2"}
        self.assertNotIn("lan", machtable.stands(ms, got, 8000)["damson"])

    def test_two_addresses_at_once_are_a_warning(self):
        f = self.carried()
        two = self.dials(f, self.says(self.knock(), self.knock(self.THIEF, first=100, last=9)))["asks"]
        self.assertEqual([(x["address"], x["others"]) for x in two], [(self.NEW, [self.THIEF]), (self.THIEF, [self.NEW])])
        for x in two:
            self.assertIn("It dials from several addresses at once: its disk may have been copied.", bootrelay.dial_words(x))
        # just now, each heard once: no two looks between them yet
        now = self.dials(f, self.says(self.knock(first=35, last=35), self.knock(self.THIEF, first=5)))["asks"]
        self.assertEqual([x["copied"] for x in now], [True, True])
        # more than are kept, out of several ranges; beside a tunnel that is open from another range
        for more in (["more damson 4 3"], ["up damson 198.51.100.7 1"]):
            x = self.dials(f, self.says(self.knock(self.THIEF), *more))["asks"][0]
            self.assertTrue(x["copied"], more)
        self.assertIn("4 more addresses are not named here.", bootrelay.dial_words(self.dials(f, self.says(self.knock(), "more damson 4 3"))["asks"][0]))

    def test_an_address_that_changes_is_no_copy_by_itself(self):
        f = self.carried()
        # one after the other: the home's address changed twice
        one = self.dials(f, self.says(self.knock(first=500, last=300), self.knock("203.0.113.50", first=200)))["asks"]
        self.assertEqual([(x["copied"], x["changes"]) for x in one], [(False, False)] * 2)
        # the one that was allowed before dials no more
        let = "allowed damson %s %d %d" % (self.NEW, self.NOW - 600, self.NOW + 900)
        x = self.dials(f, self.says(self.knock("203.0.113.50", first=200), let))["asks"][0]
        self.assertEqual((x["others"], x["copied"], x["changes"]), ([], False, False))
        # a carrier NAT: each master sees another address of the provider's range at the same time, and there may be many
        x, y = self.dials(f, self.says(self.knock("198.18.1.1")), self.says(self.knock("198.18.7.9"), "more damson 5 1"))["asks"]
        for z in (x, y):
            self.assertEqual((z["copied"], z["changes"], z["more"]), (False, True, 5))
            self.assertIn("It changes its address within its provider's range, as behind a carrier NAT.", bootrelay.dial_words(z))
            self.assertNotIn("copied", " ".join(bootrelay.dial_words(z)))
        self.assertEqual(self.status(f, self.says(self.knock("198.18.1.1"), self.knock("198.18.7.9")))["problems"][0]["key"], "new-address")
        # two addresses of one LAN (its boot system gets another one from the router): no provider, no carrier NAT
        for z in self.dials(f, self.says(self.knock("192.168.2.42")), self.says(self.knock("192.168.2.118")))["asks"]:
            self.assertEqual((z["copied"], z["changes"]), (False, False))
        # a tunnel of it was open, and it stopped there
        self.assertFalse(self.dials(f, self.says(self.knock(self.THIEF, last=200), "up damson 198.51.100.7 1"))["asks"][0]["copied"])

    def test_a_master_in_its_lan_and_one_on_the_internet_see_it_at_two_addresses(self):
        """One machine: its boot system's LAN address there, its router's here (node1, 29 Dec 2026: "its disk may have been copied")."""
        f, lan = self.carried(), "192.168.2.118"
        seen = "seen plain 192.168.2.42 %d" % (self.NOW - 20)
        x, y = sorted(self.dials(f, self.says(self.knock(lan), seen, "up damson 192.168.2.174 1"), self.says(self.knock()))["asks"],
                      key=lambda x: x["address"])
        self.assertEqual([(z["address"], z["copied"], z["site"], z["wait"]) for z in (x, y)], [(lan, False, [], None), (self.NEW, False, [], None)])
        self.assertEqual((x["here"], y["here"], y["others"]), (True, False, []))
        self.assertIn("Another machine of its site is on the VPN from the same place.", bootrelay.dial_words(x))
        # two at one master are two, and so are two on the Internet, whatever a master in the LAN sees
        for one, two in (((self.knock(lan), self.knock(self.THIEF)), ()), ((self.knock(lan),), (self.knock(), self.knock(self.THIEF))),
                         ((self.knock(lan), "up damson %s 1" % self.THIEF), ()), ((self.knock(lan), self.knock("10.0.0.5")), ())):
            asks = self.dials(f, self.says(*one), self.says(*two))["asks"]
            self.assertTrue(any(z["copied"] for z in asks), (one, two))
        # it runs at home, at the master there: whoever dials the other master with its key is not let in, nor is one beside it
        runs = "seen damson 192.168.2.42 %d" % (self.NOW - 5)
        for asks in (self.dials(f, self.says(runs), self.says(self.knock(self.THIEF)))["asks"], self.dials(f, self.says(runs, self.knock(lan)))["asks"]):
            self.assertEqual([(z["here"], z["site"]) for z in asks], [(False, [{"machine": "damson", "address": "192.168.2.42"}])])
        # one of its site on the VPN from elsewhere, at the master that sees this one: nothing is allowed, as before
        x = self.dials(f, self.says(self.knock(lan), "seen plain %s %d" % (self.OLD, self.NOW - 20)))["asks"][0]
        self.assertEqual(x["site"], [{"machine": "plain", "address": self.OLD}])

    def test_the_tunnel_from_before_may_be_dead_already(self):
        """A router that got another address: its master holds the dead tunnel for a minute. Until that is known nothing is allowed,
        and nothing is called a copy."""
        f, up = self.carried(), "up damson %s 1" % self.OLD
        x = self.dials(f, self.says(self.knock(self.THIEF, first=40), up))["asks"][0]
        until = self.NOW - 40 + bootrelay.REDIAL + 1
        self.assertEqual((x["copied"], x["others"], x["wait"]), (False, [], {"machine": "damson", "address": self.OLD, "until": until}))
        self.assertIn("Its connection from %s may have just ended: it can be allowed from %s on." % (self.OLD, util.at(until)), bootrelay.dial_words(x))
        a, b = self.masters([], crumble=self.says(self.knock(self.THIEF, first=40), up), crumble_b=self.says())
        with a, b, self.assertRaisesRegex(KiwiError, "its connection from another address may have just ended: allow it from"):
            bootrelay.allow(f.hosts["damson"], self.THIEF)
        # that master was heard a while ago: what it said then counts, and the time named is still to come
        x = bootrelay.dials(f, {"crumble": (self.says(self.knock(self.THIEF, first=70), up), self.NOW)}, now=self.NOW + 60)["asks"][0]
        self.assertEqual((x["copied"], x["wait"]), (False, {"machine": "damson", "address": self.OLD, "until": self.NOW + 61}))
        # another one of its site is on the VPN from elsewhere: nothing is allowed, and no time is named beside it
        x = self.dials(f, self.says(self.knock(self.THIEF, first=40), up, "seen plain %s %d" % (self.OLD, self.NOW - 5)))["asks"][0]
        self.assertEqual((x["wait"], [z["machine"] for z in x["site"]]), (None, ["plain"]))
        # open still after that: two at once
        x = self.dials(f, self.says(self.knock(self.THIEF, first=bootrelay.REDIAL + 1), up))["asks"][0]
        self.assertEqual((x["copied"], x["others"], x["wait"]), (True, [self.OLD], None))

    def test_the_other_machines_of_its_site_at_the_same_address_are_named(self):
        f = self.carried()
        got = self.dials(f, self.says(self.knock(), self.knock(machine="kumquat"), self.knock(self.THIEF, first=9)))["asks"]
        beside = {(x["machine"], x["address"]): x["beside"] for x in got}
        self.assertEqual(beside, {("damson", self.NEW): ["kumquat"], ("kumquat", self.NEW): ["damson"], ("damson", self.THIEF): []})
        self.assertIn("kumquat of its site waits at this address too.", bootrelay.dial_words(next(x for x in got if x["beside"] == ["kumquat"])))

    def test_how_near_an_address_is(self):
        for a, was, near in ((self.NEW, [self.OLD], "range"), (self.OLD, [self.OLD], "same"), (self.THIEF, [self.OLD], ""),
                             ("2001:db8:1::5", ["2001:db8:ffff::1"], "range"), ("2001:db8:1::5", [self.OLD], ""), ("", [self.OLD], "")):
            self.assertEqual(bootrelay.nearness(a, was), near, (a, was))

    def gate(self, *has, dials=()):
        """A master's gate that keeps what it was told, as the real one."""
        state = {"allowed": {}}

        def says(ask):
            word = ask.split()
            if word[0] == "end":
                state["allowed"].pop(word[1], None)
            elif word[0] in ("allow", "check"):
                if not any(x.startswith("knock %s %s " % tuple(word[1:3])) for x in has) and word[2] not in dials:
                    raise KiwiError("%s does not dial from this address now" % word[1])
                if word[0] == "allow":
                    state["allowed"][word[1]] = word[2]
            return self.says(*list(has) + ["allowed %s %s %d %d" % (n, a, self.NOW, self.NOW + bootrelay.ALLOW) for n, a in state["allowed"].items()])
        return says

    def test_a_person_allows_one_address_on_every_master(self):
        f = self.carried()
        asked = []
        a, b = self.masters(asked, crumble=self.gate(self.knock()), crumble_b=self.gate(self.knock()))
        with a, b:
            out, err = self.unlock(f, "damson", "--allow-address", self.NEW)
            until = self.NOW + bootrelay.ALLOW
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW), ({"address": self.NEW, "until": until, "masters": ["crumble", "crumble-b"]}, []))
        self.assertIn(("crumble-b", "allow damson " + self.NEW), [(m, " ".join(q.split()[:3])) for m, q in asked])
        self.assertIn("allowed on crumble, crumble-b until", out + err)
        self.assertNotIn(self.NEW, out + err)                                  # (this goes into a job's log)
        for bad in ("", "0.0.0.0/0", "*", self.NEW + "; reboot", "home.example.org"):
            asked.clear()
            with a, b, self.assertRaisesRegex(KiwiError, "not an IP address"):
                bootrelay.allow(f.hosts["damson"], bad)
            self.assertEqual(asked, [])                                        # no master was asked
        with a, b, self.assertRaisesRegex(KiwiError, "dials no master"):
            bootrelay.allow(f.hosts["plain"], self.NEW)
        with a, b, self.assertRaisesRegex(KiwiError, "does not dial from this address now") as e:
            bootrelay.allow(f.hosts["damson"], self.THIEF)
        self.assertNotIn(self.THIEF, str(e.exception))

    def test_an_address_that_no_list_has_is_typed(self):
        """There is room for three: the gates look whether its key came from there just now, one of them is enough."""
        f = self.carried()
        flood = [self.knock(a) for a in ("192.0.2.1", "192.0.2.2", "192.0.2.3")] + ["more damson 1 2"]
        a, b = self.masters([], crumble=self.gate(*flood, dials=[self.NEW]), crumble_b=self.gate(*flood))
        with a, b:
            text, _err = self.unlock(f, "damson", "--addresses")
            self.assertNotIn(self.NEW, text)
            self.assertIn("1 more address is not named here.", text)
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble"])
        # it dials from there no more, and one master says nothing: that hinders no other address
        a, b = self.masters([], crumble=self.gate(*flood), crumble_b=self.gate(*flood))
        with a, b, self.assertRaisesRegex(KiwiError, "does not dial from this address now"):
            bootrelay.allow(f.hosts["damson"], "203.0.113.77")
        a, b = self.masters([], crumble=self.gate(self.knock()), crumble_b=None)
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble"])
        # and never while its site is on the VPN from another one, at any master
        a, b = self.masters([], crumble=self.gate(*flood, dials=[self.NEW]), crumble_b=self.says("seen plain %s %d" % (self.OLD, self.NOW - 9)))
        with a, b, self.assertRaisesRegex(KiwiError, "plain was on the VPN from another address a moment ago"):
            bootrelay.allow(f.hosts["damson"], self.NEW)

    def at_control(self, f, api, jobs=(), silent=False):
        """This computer belongs to a control node: what its API is asked."""
        from kiwiserver import controlsync
        os.makedirs(os.path.join(f.dir, "control"), exist_ok=True)
        write(os.path.join(f.dir, "control", "remote"), json.dumps({"url": "https://kiwi.example", "name": "desk", "store": "s"}))

        def api_for(d, key=None, timeout=None, again=False):
            if silent:
                raise util.NamedError("control-node-silent", "the control node at kiwi.example does not answer")
            return mock.Mock(call=lambda *a, **k: (api.append(a) or (200, {"job": "j1"}))), "key"
        never = mock.Mock(side_effect=AssertionError("this copy went or came"))
        return mock.patch.multiple(controlsync, api_for=api_for, push_api=never, pull_api=never, follow_job=lambda *a, **k: jobs[0])

    def test_where_a_control_node_answers_it_alone_allows(self):
        """One record, one after the other: two computers, each with its own copy, would let two addresses in."""
        f = self.network(nodes={"lime": {"target": "debian", "network": {"address": "192.168.2.64/24"}, "disk": "/dev/vda", "role": "node",
                                         "node": self.node("lime", vpn_ip="10.8.0.64")}})
        self.boot_ssh(f, "damson", [])
        asked, api = [], []
        a, b = self.masters(asked, crumble=self.gate(self.knock()), crumble_b=self.gate(self.knock()))
        with a, b, mock.patch.object(cli.agentmod, "control_host", lambda fleet, name=None: fleet.hosts["lime"]):
            with self.at_control(f, api, jobs=["ok"]):
                self.unlock(f, "damson", "--allow-address", self.NEW)
            self.assertEqual(api, [("POST", "/api/jobs", {"action": "address-allow", "hosts": ["damson"], "at": self.NEW})])
            with self.at_control(f, [], jobs=["failed"]), self.assertRaises(SystemExit):       # its no is a no
                self.unlock(f, "damson", "--allow-address", self.NEW)
            self.assertEqual(asked, [])                                        # no master was asked from here
            with self.at_control(f, [], silent=True):                          # it waits at boot itself, perhaps
                _out, err = self.unlock(f, "damson", "--allow-address", self.NEW)
            self.assertIn("the control node does not answer: allowed from here", err)
            self.assertIn(("crumble-b", "allow damson " + self.NEW), [(m, " ".join(q.split()[:3])) for m, q in asked])
            # on the control node itself: here
            asked.clear()
            with self.at_control(f, []), mock.patch.dict(os.environ, KIWI_CONTROL_HOST="lime"):
                self.unlock(f, "damson", "--allow-address", self.NEW)
            self.assertTrue(asked)
            # a computer that belongs to none, and there is one that answers
            os.remove(os.path.join(f.dir, "control", "remote"))
            asked.clear()
            with mock.patch.object(remote, "answering", lambda h: "core@" + h.name):
                _out, err = self.unlock(f, "damson", "--allow-address", self.NEW)
            self.assertIn("the control node answers: allow it on its page", err)
            self.assertEqual(asked, [])

    def test_another_address_is_withdrawn_on_every_master_first(self):
        f = self.carried()
        asked = []
        both = [self.knock(), self.knock(self.THIEF)]
        a, b = self.masters(asked, crumble=self.gate(*both), crumble_b=self.gate(*both))
        with a, b:
            bootrelay.allow(f.hosts["damson"], self.THIEF)
            asked.clear()
            got, _silent = bootrelay.allow(f.hosts["damson"], self.NEW)
        self.assertEqual(got["masters"], ["crumble", "crumble-b"])
        self.assertEqual([(m, " ".join(q.split()[:3])) for m, q in asked if q != "list"],
                         [("crumble", "check damson " + self.NEW), ("crumble-b", "check damson " + self.NEW),
                          ("crumble", "end damson"), ("crumble-b", "end damson"),
                          ("crumble", "allow damson " + self.NEW), ("crumble-b", "allow damson " + self.NEW)])

    def test_none_is_allowed_before_the_other_one_has_really_ended(self):
        """A master that could not close the tunnel says so once, and in its list from then on: a second try gets past neither."""
        f = self.carried()
        asked, ends = [], []

        def stuck(ask):
            if ask.startswith("end ") and not ends:
                raise KiwiError("an unlock tunnel did not end: try again")
            return self.says(self.knock(), *([] if ask.startswith("end ") or ends else ["ending damson %s %d %d" % (self.THIEF, self.NOW - 60, self.NOW + 900)]))
        a, b = self.masters(asked, crumble=self.gate(self.knock()), crumble_b=stuck)
        with a, b:
            self.assertEqual([(x["address"], x["masters"]) for x in bootrelay.ask_dials(f)["allowed"]], [(self.THIEF, ["crumble-b"])])
            with self.assertRaisesRegex(KiwiError, "did not end"):
                bootrelay.allow(f.hosts["damson"], self.NEW)
            self.assertNotIn("allow", {q.split()[0] for _m, q in asked})
            ends.append(1)
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"][0], "crumble")
        # the address that is ending is let in no more, so it is a question there again
        a, b = self.masters([], crumble=self.gate(), crumble_b=lambda ask: self.says(self.knock(self.THIEF), "ending damson %s %d %d" % (self.THIEF, self.NOW - 60, self.NOW + 900)))
        with a, b:
            self.assertEqual([(x["address"], x["masters"], x["let"]) for x in bootrelay.ask_dials(f)["asks"]], [(self.THIEF, ["crumble-b"], [])])

    def test_the_master_that_knows_it_already_hinders_no_other(self):
        """The person's VPN goes through crumble-b, which has not heard of the home since it restarted."""
        f = self.carried()
        asked = []
        a, b = self.masters(asked, crumble=self.gate("open damson " + self.NEW), crumble_b=self.gate(self.knock()))
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble-b"])
            self.assertEqual(bootrelay._record(f)["allowed"]["damson"]["masters"], ["crumble-b"])
        self.assertEqual({m for m, q in asked if q != "list"}, {"crumble-b"})
        # typed, and on no list: judged by the one that does not know it
        a, b = self.masters(asked, crumble=self.gate("open damson " + self.THIEF), crumble_b=self.gate(dials=[self.THIEF]))
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.THIEF)[0]["masters"], ["crumble-b"])
        a, b = self.masters(asked, crumble=self.gate("open damson " + self.THIEF), crumble_b=self.gate("open damson " + self.THIEF))
        with a, b, self.assertRaisesRegex(KiwiError, "its masters know this address already"):
            bootrelay.allow(f.hosts["damson"], self.THIEF)

    def test_an_address_that_no_master_would_allow_takes_nothing_away(self):
        f = self.carried()
        asked = []
        gates = [self.gate(self.knock()), self.gate(self.knock())]
        a, b = self.masters(asked, crumble=gates[0], crumble_b=gates[1])
        with a, b:
            bootrelay.allow(f.hosts["damson"], self.NEW)
            asked.clear()
            with self.assertRaisesRegex(KiwiError, "not allowed, the address allowed before stays: crumble: .*does not dial from this address now"):
                bootrelay.allow(f.hosts["damson"], self.THIEF)
            self.assertEqual([(x["address"], x["masters"]) for x in bootrelay.ask_dials(f)["allowed"]], [(self.NEW, ["crumble", "crumble-b"])])
            self.assertEqual(bootrelay._record(f)["allowed"]["damson"]["address"], self.NEW)
        self.assertNotIn("end", {q.split()[0] for _m, q in asked})
        # one of them would: the other address goes, on every master
        a, b = self.masters(asked, crumble=gates[0], crumble_b=lambda q, own=self.gate(self.knock(), dials=[self.THIEF]): own(q))
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.THIEF)[0]["masters"], ["crumble-b"])
            self.assertEqual([x["address"] for x in bootrelay.ask_dials(f)["allowed"]], [self.THIEF])

    def test_a_master_that_refused_an_address_is_not_on_record_for_it(self):
        """It says so, is away afterwards, and the home gets another address: nothing of the first one is left there."""
        f = self.carried()
        a, b = self.masters([], crumble=self.gate(self.knock()), crumble_b=self.gate())
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble"])
        a, b = self.masters([], crumble=self.gate(self.knock(self.THIEF)), crumble_b=None)
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.THIEF)[0]["masters"], ["crumble"])

    def test_the_record_lasts_as_long_as_the_last_masters_allowance(self):
        """Each master takes its time to answer, so the second one's 30 minutes begin more than a minute after the first question."""
        f = self.carried()
        ends = {}

        def slow(name, took, knocks):
            def says(ask):
                if ask.startswith("allow "):
                    self.NOW += took
                    ends[name] = self.NOW + bootrelay.ALLOW
                return self.says(*[self.knock(a) for a in knocks] + (["allowed damson %s %d %d" % (self.NEW, self.NOW, ends[name])] if name in ends else []))
            return says
        a, b = self.masters([], crumble=slow("crumble", 55, [self.NEW]), crumble_b=slow("crumble-b", 70, [self.NEW]))
        with a, b:
            bootrelay.allow(f.hosts["damson"], self.NEW)
        self.assertGreaterEqual(bootrelay._record(f)["allowed"]["damson"]["until"], ends["crumble-b"] + 60)
        self.NOW = ends["crumble-b"] - 5
        a, b = self.masters([], crumble=self.gate(self.knock(self.THIEF)), crumble_b=None)
        with a, b, self.assertRaisesRegex(KiwiError, "crumble-b does not answer and may let damson in"):
            bootrelay.allow(f.hosts["damson"], self.THIEF)

    def test_the_record_is_saved_before_a_master_allows(self):
        """In a store that is open it is in RAM: a power cut of the control node would forget who lets the address in."""
        f, done = self.carried(), []

        def heard(own):
            def says(ask):
                done.append(ask.split()[0])
                return own(ask)
            return says

        def sync(st):
            done.append("saved " + bootrelay._record(f)["allowed"]["damson"]["address"])
        a, b = self.masters([], crumble=heard(self.gate(self.knock())), crumble_b=heard(self.gate(self.knock())))
        with a, b, mock.patch.object(store.Store, "sync", sync):
            bootrelay.allow(f.hosts["damson"], self.NEW)
        self.assertEqual(done, ["list", "list", "saved " + self.NEW, "allow", "allow", "saved " + self.NEW])
        done.clear()
        with a, b, mock.patch.object(store.Store, "sync", mock.Mock(side_effect=KiwiError("the disk is full"))), self.assertRaisesRegex(KiwiError, "full"):
            bootrelay.allow(f.hosts["kumquat"], self.NEW)
        self.assertNotIn("allow", done)

    def test_the_masters_are_asked_side_by_side(self):
        """Each may take most of a minute, and the control page gives the whole question 90 s: one that hangs is silent, what
        the others said is kept."""
        f = self.carried()
        both, over = threading.Barrier(2), threading.Event()
        wait_for_workers(self, bootrelay)          # one answers only after the question timed out
        self.addCleanup(over.set)

        def slow(ask):
            both.wait(20)                                                      # (one after the other: it breaks)
            return self.says(self.knock())
        a, b = self.masters([], crumble=slow, crumble_b=slow)
        with a, b:
            self.assertEqual(bootrelay.ask_dials(f)["asks"][0]["masters"], ["crumble", "crumble-b"])

        def hangs(ask):
            over.wait(60)
            return self.says()
        a, b = self.masters([], crumble=hangs, crumble_b=self.says(self.knock()))
        with a, b, mock.patch.object(bootrelay._ask_all, "__defaults__", (None, 0.5)):
            got = bootrelay.ask_dials(f)
        self.assertEqual((got["silent"], got["asks"][0]["masters"]), (["crumble"], ["crumble-b"]))
        c = control.Control(f.path, run_dir=os.path.join(self.tmp, "run"))
        with mock.patch.object(c, "locked", lambda: False), mock.patch.object(
                subprocess, "run", mock.Mock(side_effect=subprocess.TimeoutExpired("kiwi-server", 90))):
            self.assertEqual(c.new_addresses("damson"), {"error": "The masters took too long to answer."})
            with self.assertRaisesRegex(KiwiError, "took too long"):
                c.tunnel_doubt("damson")
        self.assertLessEqual(bootrelay.ASKED, 75)

    def test_no_answer_is_not_nothing_to_allow(self):
        f = self.carried()
        a, b = self.masters([], crumble=None, crumble_b=None)
        with a, b:
            out, err = self.unlock(f, "damson", "--addresses")
        self.assertIn("not known", out)
        self.assertNotIn("no machine dials", out)
        self.assertIn("crumble, crumble-b could not be asked", err)
        page = json.dumps(ui.new_address_place("damson", {"asks": [], "allowed": [], "silent": ["crumble", "crumble-b"]}))
        self.assertNotIn("Nothing to allow", page)
        self.assertIn("Not known", page)
        self.assertIn("could not be asked", page)
        self.assertIn("Nothing to allow", json.dumps(ui.new_address_place("damson", {"asks": [], "allowed": [], "silent": []})))

    def test_a_cut_gate_record_names_the_master_that_could_not_be_asked(self):
        f = self.carried()
        now = "boot_gate=" + self.says()
        for line in ("boot_gate=knock damson\n", "boot_gate=kno\n", "boot_gate=\n"):
            for report in (line + now, now + line):
                with self.subTest(report=report):
                    got = self.dials(f, report, "now=1\n" + now + "uptime=100\n")
                    self.assertEqual(got["silent"], ["crumble"])
                    page = json.dumps(ui.new_address_place("damson", got))
                    self.assertIn("crumble could not be asked", page)
                    self.assertNotIn("Nothing to allow", page)

    def test_none_is_allowed_while_a_silent_master_may_let_another_one_in(self):
        """Unlock disk would send the LUKS password wherever that master's tunnel leads."""
        f = self.carried()
        both = [self.knock(), self.knock(self.THIEF)]
        a, b = self.masters([], crumble=self.gate(*both), crumble_b=self.gate(*both))
        with a, b:
            bootrelay.allow(f.hosts["damson"], self.THIEF)
        asked = []
        a, b = self.masters(asked, crumble=self.gate(*both), crumble_b=None)
        with a, b, self.assertRaisesRegex(KiwiError, "crumble-b does not answer and may let damson in from the address allowed before"):
            bootrelay.allow(f.hosts["damson"], self.NEW)
        self.assertEqual({s for _t, s in asked}, {"list"})
        self.NOW += bootrelay.ALLOW + 61                                       # its time is over there too, with the gate's next look
        a, b = self.masters(asked, crumble=self.gate(self.knock()), crumble_b=None)
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.NEW)[0]["masters"], ["crumble"])

    def test_a_master_that_may_let_an_address_in_is_not_forgotten(self):
        """Its answer was lost, or it is silent while the same address is allowed again on the others."""
        f = self.carried()
        both = [self.knock(), self.knock(self.THIEF)]
        lost = self.gate(*both)

        def silent_after(ask):
            said = lost(ask)
            if ask.startswith("allow"):
                raise KiwiError("timed out")
            return said
        a, b = self.masters([], crumble=self.gate(*both), crumble_b=silent_after)
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], self.THIEF)[0]["masters"], ["crumble"])
        a, b = self.masters([], crumble=self.gate(*both), crumble_b=None)
        with a, b:
            bootrelay.allow(f.hosts["damson"], self.THIEF)                     # the same again
            with self.assertRaisesRegex(KiwiError, "crumble-b does not answer and may let damson in"):
                bootrelay.allow(f.hosts["damson"], self.NEW)

    def test_two_people_at_once_allow_one_address_everywhere(self):
        """The second one comes while the first has asked one master of two: else each master lets another address in."""
        f = self.carried()
        both = [self.knock(), self.knock(self.THIEF)]
        first, second = self.gate(*both), self.gate(*both)
        half, over = threading.Event(), threading.Event()

        def crumble(ask):
            said = first(ask)
            if ask.startswith("allow damson %s " % self.NEW):
                half.set()
                over.wait(1)
            return said

        def crumble_b(ask):
            said = second(ask)
            if ask.startswith("allow damson %s " % self.THIEF):
                over.set()
            return said
        a, b = self.masters([], crumble=crumble, crumble_b=crumble_b)
        with a, b:
            one = threading.Thread(target=bootrelay.allow, args=(f.hosts["damson"], self.NEW))
            one.start()
            self.assertTrue(half.wait(20))
            bootrelay.allow(f.hosts["damson"], self.THIEF)
            one.join(20)
            got = bootrelay.ask_dials(f)["allowed"]
        self.assertEqual([(x["address"], x["masters"]) for x in got], [(self.THIEF, ["crumble", "crumble-b"])])

    def test_nothing_is_allowed_while_its_site_is_on_the_vpn_at_another_master(self):
        f = self.carried()
        asked = []
        a, b = self.masters(asked, crumble=self.says("seen plain %s %d" % (self.OLD, self.NOW - 100)), crumble_b=self.gate(self.knock()))
        with a, b, self.assertRaisesRegex(KiwiError, "plain stands at the same place and is on the VPN from another address"):
            bootrelay.allow(f.hosts["damson"], self.NEW)
        self.assertEqual({s for _t, s in asked}, {"list"})

    def status(self, f, said, reports=None, waits=None):
        a, b = self.masters([], crumble=None, crumble_b=said)
        out = io.StringIO()
        with a, b, mock.patch.object(unlock, "waiting_place", lambda h, *x, **k: waits), \
                mock.patch.object(unlock, "boot_key_unknown", lambda h, *x: None), contextlib.redirect_stdout(out):
            cli.main(["status", f.path, "damson", "--porcelain"] + (["--reports", reports] if reports else ["--direct"]))
        return json.loads(out.getvalue())["hosts"][0]

    def test_the_status_says_that_it_waits_at_a_new_address(self):
        f = self.carried()
        rows = {}
        for key, said in (("new-address", [self.knock()]), ("new-addresses", [self.knock(), self.knock(self.THIEF)]),
                          ("elsewhere", [self.knock(), "seen plain %s %d" % (self.OLD, self.NOW - 9)])):
            rows[key] = self.status(f, self.says(*said))
            p = rows[key]["problems"][0]
            self.assertEqual(p["key"], key)
            self.assertIn("machine:new-address:{host}", [a.get("do") for a in p["actions"]])
            # a status has many readers, viewers among them: the addresses are on the admins' page alone
            for address in (self.NEW, self.THIEF, self.OLD):
                self.assertNotIn(address, json.dumps(rows[key]))
        self.assertIn("several addresses at once", rows["new-addresses"]["problems"][0]["text"])
        # off is the usual state of one that runs on demand, or that sleeps now: not when it dials
        off = f.hosts["damson"].cfg
        for way in ("on_demand", "sleep"):
            with mock.patch.dict(off, {"on_demand": True} if way == "on_demand" else {}), \
                    mock.patch.object(asleep, "now_asleep", lambda h, *a: way == "sleep"), \
                    mock.patch.object(asleep, "window", lambda h: ("22:00", "07:00")), mock.patch.object(cli.config.Fleet, "load", lambda *a, **k: f):
                self.assertEqual(self.status(f, self.says(self.knock()))["problems"][0]["key"], "new-address", way)
                row = self.status(f, self.says())
                self.assertEqual((row["state"], row["problems"]), ("asleep", []), way)
        self.assertEqual(self.status(f, self.says())["problems"][0]["key"], "unreachable")

    def test_a_machine_that_waits_through_a_master_is_warned_of_too(self):
        """An address was allowed, its tunnel is open, Unlock disk is offered: and its key is used at another address."""
        f = self.carried()
        said = self.says(self.knock(), "up damson 198.51.100.7 1", "allowed damson %s %d %d" % (self.THIEF, self.NOW - 60, self.NOW + 900))
        keys = [p["key"] for p in self.status(f, said, waits=("10.8.240.9", 61009, "crumble-b"))["problems"]]
        self.assertEqual(keys, ["locked"])                                     # (both out of one provider's range)
        said = self.says(self.knock(self.THIEF), "up damson 198.51.100.7 1")
        keys = [p["key"] for p in self.status(f, said, waits=("10.8.240.9", 61009, "crumble-b"))["problems"]]
        self.assertEqual(keys, ["new-addresses", "locked"])
        self.assertEqual([p["key"] for p in self.status(f, self.says("up damson 198.51.100.7 1"), waits=("10.8.240.9", 61009, "crumble-b"))["problems"]], ["locked"])

    def test_the_control_node_hears_it_from_the_masters_agents(self):
        f = self.carried()
        d = os.path.join(self.tmp, "reports")
        for m, said in (("crumble", self.says()), ("crumble-b", self.says(self.knock()))):
            write(os.path.join(d, m + ".txt"), "--- kiwi-facts ---\nnow=1\n" + "".join("boot_gate=%s\n" % ln for ln in said.splitlines()))
            os.utime(os.path.join(d, m + ".txt"), (self.NOW, self.NOW))
        p = self.status(f, KiwiError("nobody logs in for it"), reports=d)["problems"][0]
        self.assertEqual((p["key"], "could not be asked" in p["text"]), ("new-address", False))
        from kiwiserver import facts
        self.assertIn("sed 's/^/boot_gate=/' /run/kiwi-relay.list", facts.PROBE)
        # what a master's own report makes of it: nothing (its Full status is read by viewers)
        self.assertNotIn(self.NEW, json.dumps(facts.parse("now=1\nboot_gate=" + self.knock() + "\n"), default=str))


@unittest.skipUnless(have("mawk"), "mawk not installed")
class TestAllowOnceOnDebian(TestAllowOnce):
    AWK = "mawk"


class TestTheBootSystem(Tunnel):
    def test_debian_dials_each_master_with_a_key_of_its_own(self):
        f = self.network()
        ran = []
        self.boot_ssh(f, "damson", ran)
        machine = [s for _t, s, _d in ran if "dropbear-initramfs" in s]
        self.assertEqual(len(machine), 1)
        s = machine[0]
        # the masters, each at its public address, its SSH port, its stack address, the machine's port and its boot port
        self.assertIn("crumble 203.0.113.10 22 172.64.0.1 61009 2222\ncrumble-b 203.0.113.20 22 172.64.0.1 61009 2222\nKIWI_EOF", s)
        # each master's host key in a file of its own
        self.assertIn('relay_put "${r:?}/hosts/crumble" 0600 <<\'KIWI_EOF\'\n203.0.113.10 %s\n[203.0.113.10]:22 %s\nKIWI_EOF'
                      % (MASTER_KEY, MASTER_KEY), s)
        self.assertIn('relay_put "${r:?}/hosts/crumble-b" 0600 <<\'KIWI_EOF\'\n203.0.113.20 %s\n' % SPARE_KEY, s)
        self.assertIn("dropbearkey -t ed25519 -f $r/key", s)                 # made on the machine; it never leaves it
        self.assertIn("copy_exec /usr/bin/dbclient /bin", s)
        self.assertIn('HOME="$run/$1" dbclient -i $d/key -N -K 15 -o ExitOnForwardFailure=yes -p "$3" -R "$4:$5:127.0.0.1:$6"', s)
        self.assertIn("$it/scripts/init-bottom/kiwi-relay", s)
        self.assertIn("UMASK=0077", s)
        self.assertIn("relay_put $pu 0755", s)                               # the images for root only, whoever made them
        self.assertIn("pu=/etc/initramfs/post-update.d/zz-kiwi-relay", s)
        self.assertLess(s.index("kiwi-relay 0644"), s.index("\nboot_images || true\n"))      # (every kernel's boot system after it)
        # the masters were set up first (their host keys), then given the machine's key
        self.assertEqual([t for t, s2, _d in ran if "Match User kiwi-relay" in s2],
                         ["core@crumble", "core@crumble-b", "core@crumble", "core@crumble-b"])
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertEqual(rec["machines"]["damson"], {"key": RELAY_KEY, "port": 61009, "dials": ["crumble", "crumble-b"]})
        self.assertEqual(rec["masters"]["crumble"]["keys"], {"damson": {"key": unlock.key_print(RELAY_KEY), "port": 61009}})
        # the next apply: nothing of the masters' changes, nobody but the machine is asked
        ran = []
        self.boot_ssh(f, "damson", ran)
        self.assertEqual([t for t, _s, _d in ran], ["core@damson"])

    def test_two_masters_at_one_address_keep_their_host_keys_apart(self):
        f = self.network(crumble_b={"target": "coreos", "unlock": {"ssh": True}, "admin": {"ssh_port": 2200},
                                    "network": {"dhcp": False, "address": "203.0.113.10/24", "gateway": "203.0.113.1"}})
        ran = []
        self.boot_ssh(f, "damson", ran)
        s = next(s for _t, s, _d in ran if "dropbear-initramfs" in s)
        self.assertIn("crumble 203.0.113.10 22 172.64.0.1 61009 2222\ncrumble-b 203.0.113.10 2200 172.64.0.1 61009 2222\n", s)
        self.assertIn('hosts/crumble" 0600 <<\'KIWI_EOF\'\n203.0.113.10 %s\n[203.0.113.10]:22 %s\n' % (MASTER_KEY, MASTER_KEY), s)
        self.assertIn('hosts/crumble-b" 0600 <<\'KIWI_EOF\'\n203.0.113.10 %s\n[203.0.113.10]:2200 %s\n' % (SPARE_KEY, SPARE_KEY), s)

    def test_a_master_that_does_not_answer_is_left_out_until_the_next_apply(self):
        f = self.network()

        def run(tgt, script, data=None, **kw):
            if "Match User kiwi-relay" in script:
                if "crumble-b" in tgt:
                    raise KiwiError("ssh: connect to host crumble-b port 22: Connection timed out")
                return ("host %s\n" % MASTER_KEY).encode()
            return ("relay %s\n%s\ndropbear 2025.89\n" % (RELAY_KEY, BOOT)).encode()
        with mock.patch.object(remote, "run", run), mock.patch.object(remote, "reach", lambda h, override=None: "core@" + h.name), \
                mock.patch("builtins.print"):
            unlock._initramfs_ssh(f.hosts["damson"], "core@damson")
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertEqual(rec["machines"]["damson"]["dials"], ["crumble"])

    def test_no_master_to_dial_takes_it_out_again(self):
        f = self.network()
        self.boot_ssh(f, "damson", [])
        f2 = self.network(nodes={"damson": {"target": "debian", "network": {"address": "192.168.2.71/24"}, "disk": "/dev/vda",
                                            "debian": {"encrypt": True}, "role": "node", "unlock": {"ssh": False},
                                            "node": {"vpn_ip": "10.8.0.9", "preset": "minimal"}}})
        self.assertEqual(bootrelay.boot_targets(f2.hosts["damson"]), [])
        part = bootrelay.debian_part(f2.hosts["damson"], [])
        self.assertIn("relay_key='' relay_on=''\n", part)                        # no key made, nothing dials
        self.assertIn("$it/scripts/init-premount/kiwi-relay", part.split("else")[-1])      # and its scripts go
        self.assertIn('rm -f "${r:?}/targets" "${r:?}/known_hosts" "${r:?}"/hosts/*', part)

    def test_coreos_dials_with_openssh_and_systemd_ends_it(self):
        """The same to masters: crumble, waiting at boot, dials crumble-b."""
        f = self.network()
        ran = []
        self.boot_ssh(f, "crumble", ran)
        s = next(s for _t, s, _d in ran if "dracut-sshd" in s)
        self.assertIn("crumble-b 203.0.113.20 22 172.64.0.1 63048 22\nKIWI_EOF", s)
        self.assertIn('hosts/crumble-b" 0600', s)
        self.assertIn("ssh-keygen -q -t ed25519 -N '' -C kiwi-relay -f $r/key", s)
        self.assertIn('-o UserKnownHostsFile="$d/hosts/$1"', s)
        self.assertIn('-o StrictHostKeyChecking=yes -o BatchMode=yes', s)
        self.assertIn('-N -p "$3" -R "$4:$5:127.0.0.1:$6" "kiwi-relay@$2"', s)
        self.assertIn("Conflicts=initrd-switch-root.target", s)
        self.assertIn('printf \'[Unit]\\nWants=kiwi-relay.service\\n\\n\'', s)
        self.assertIn('inst="$inst ssh"', s)
        self.assertIn("--arg=--include --arg=/etc/kiwi-server/boot-relay --arg=/etc/kiwi-relay", s)
        self.assertNotIn("# KIWI_RELAY_PART", s)
        # set up with exactly this before: it still says its tunnel key
        early = s[:s.index("mkdir -p /etc/kiwi-curl")]
        self.assertIn('echo "relay $(cut -d\' \' -f1,2 /etc/kiwi-server/boot-relay/key.pub)"', early)
        # and the first time: else its masters know no key of it until the next apply (the lab, 24 Dec 2026)
        self.assertIn('echo "relay $(cut -d\' \' -f1,2 /etc/kiwi-server/boot-relay/key.pub)"', s.rsplit("$mf", 1)[1])
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertEqual(rec["machines"]["crumble"]["dials"], ["crumble-b"])

    def test_the_scripts_are_clean(self):
        f = self.network()
        ran = []
        self.boot_ssh(f, "damson", ran)
        self.boot_ssh(f, "crumble", ran)
        texts = {"hook": bootrelay.DEBIAN_HOOK, "premount": bootrelay.DEBIAN_PREMOUNT, "bottom": bootrelay.DEBIAN_BOTTOM,
                 "post-update": bootrelay.DEBIAN_POST_UPDATE, "run": bootrelay.COREOS_RUN, "gate": bootrelay.GATE,
                 "master": bootrelay.master_script(f.hosts["crumble"]), "remove": bootrelay.REMOVE,
                 "debian": next(s for _t, s, _d in ran if "dropbear-initramfs" in s),
                 "coreos": next(s for _t, s, _d in ran if "dracut-sshd" in s)}
        for name, text in texts.items():
            p = os.path.join(self.tmp, name + ".sh")
            write(p, text if text.startswith("#!") else "#!/bin/sh\n" + text)
            r = subprocess.run(["sh", "-n", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, name + ": " + r.stderr)
            # Debian's mawk makes the element it assigns before it reads the right side, gawk after: this one is two programs
            self.assertEqual(re.findall(r"(\w+)\[(\w+)\] = [^;\n]*\(\2 in \1\)", text), [], name)
            if have("shellcheck"):
                r = subprocess.run(["shellcheck", "-S", "warning", "-s", "sh", p], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, name + ": " + r.stdout)

    def test_the_boot_images_are_for_root_only(self):
        """UMASK=0077 covers initramfs-tools' image; Armbian's uInitrd, made by its own post-update hook, is put right by
        ours after it (the review)."""
        d = tempfile.mkdtemp(dir=self.tmp)
        for f in ("initrd.img-6.12.0", "uInitrd-6.12.0", "vmlinuz-6.12.0"):
            write(os.path.join(d, f), "x")
            os.chmod(os.path.join(d, f), 0o644)
        os.symlink("uInitrd-6.12.0", os.path.join(d, "uInitrd"))
        r = subprocess.run(["sh", "-c", bootrelay.DEBIAN_POST_UPDATE.replace("/boot/", d + "/")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        modes = {f: oct(stat.S_IMODE(os.stat(os.path.join(d, f)).st_mode)) for f in ("initrd.img-6.12.0", "uInitrd-6.12.0", "vmlinuz-6.12.0")}
        self.assertEqual(modes, {"initrd.img-6.12.0": "0o600", "uInitrd-6.12.0": "0o600", "vmlinuz-6.12.0": "0o644"})
        self.assertEqual(bootrelay.DEBIAN_CONF, "UMASK=0077\n")
        self.assertTrue(bootrelay.POST_UPDATE_PATH.startswith("/etc/initramfs/post-update.d/zz-"))   # after 99-uboot

    @unittest.skipUnless(shutil.which("sh"), "sh needed")
    def test_the_boot_system_dials_until_it_is_told_to_stop(self):
        """Debian's scripts as the boot system runs them, with a stand-in for dropbear's client: once there is a default
        route, a dial per master, each with its own known_hosts (two masters at one address); init-bottom ends them all."""
        d = tempfile.mkdtemp(dir=self.tmp)
        etc, run = os.path.join(d, "etc"), os.path.join(d, "run")
        os.makedirs(os.path.join(etc, "hosts"))
        write(os.path.join(etc, "key"), "the key\n")
        write(os.path.join(etc, "hosts", "crumble"), "203.0.113.10 %s\n" % MASTER_KEY)
        write(os.path.join(etc, "hosts", "crumble-b"), "203.0.113.10 %s\n" % SPARE_KEY)
        write(os.path.join(etc, "targets"), "crumble 203.0.113.10 22 172.64.0.1 61009 2222\ncrumble-b 203.0.113.10 2200 172.64.0.1 61009 2222\n")
        route = os.path.join(d, "route")
        write(route, "Iface\tDestination\tGateway\nenp1s0\t0002A8C0\t00000000\n")      # no default route yet
        env = self.stand_ins(d, dbclient='echo "$HOME $(cut -d" " -f3 "$HOME/.ssh/known_hosts") $*" >> %s/dials\nexec sleep 30\n' % d)

        def script(text):
            return (text.replace("/etc/kiwi-relay", etc).replace("/run/kiwi-relay", run).replace("/proc/net/route", route)
                    .replace("sleep %d" % bootrelay.RETRY, "sleep 0.2"))
        r = subprocess.run(["sh", "-c", script(bootrelay.DEBIAN_PREMOUNT)], env=env, timeout=10)
        self.assertEqual(r.returncode, 0)
        dials = os.path.join(d, "dials")
        try:
            time.sleep(0.6)
            self.assertFalse(os.path.exists(dials))                              # no way out yet: nobody dialed
            write(route, "Iface\tDestination\tGateway\nenp1s0\t00000000\t0102A8C0\n")
            for _ in range(50):
                if os.path.exists(dials) and len(read(dials).splitlines()) >= 2:
                    break
                time.sleep(0.1)
            self.assertEqual(sorted(read(dials).splitlines()), [
                "%s/crumble %s -i %s/key -N -K 15 -o ExitOnForwardFailure=yes -p 22 -R 172.64.0.1:61009:127.0.0.1:2222 "
                "kiwi-relay@203.0.113.10" % (run, MASTER_KEY.split()[1], etc),
                "%s/crumble-b %s -i %s/key -N -K 15 -o ExitOnForwardFailure=yes -p 2200 -R 172.64.0.1:61009:127.0.0.1:2222 "
                "kiwi-relay@203.0.113.10" % (run, SPARE_KEY.split()[1], etc)])
        finally:
            r = subprocess.run(["sh", "-c", script(bootrelay.DEBIAN_BOTTOM)], env=env, timeout=10)
        self.assertEqual(r.returncode, 0)
        time.sleep(0.6)
        pids = [p for f in ("loops", "crumble.pid", "crumble-b.pid") for p in read(os.path.join(run, f)).split()]
        self.assertEqual(len(pids), 4)
        for p in pids:                                                          # all of them ended
            try:
                alive = read("/proc/%s/stat" % p).rsplit(")", 1)[1].split()[0] != "Z"
            except OSError:
                alive = False
            self.assertFalse(alive, p)


class TestTheKit(Tunnel):
    def test_the_kit_names_the_boot_name_beside_the_lan(self):
        """docs/design/one-address.md, NAME-boot: the kit says where a machine's boot system answers through a master, by
        name and address, port 22, the same through every master. Its LAN address and port stay: they need no master."""
        f = self.network()
        unlock.set_controller_key(f, "phone", PHONE)
        before = unlock.kit(f, "phone")
        m = next(x for x in before["machines"] if x["name"] == "damson")
        self.assertIsNone(m["boot"])                                             # nothing dials yet
        self.boot_ssh(f, "damson", [])
        m = next(x for x in unlock.kit(f, "phone")["machines"] if x["name"] == "damson")
        self.assertIsNone(m["boot"])                # the masters' VPN servers do not pass the port yet (their own apply)
        self.applied(f)
        kit = unlock.kit(f, "phone")
        m = next(x for x in kit["machines"] if x["name"] == "damson")
        self.assertEqual(m["boot"], {"name": "damson-boot.kiwi", "address": "10.8.240.9", "port": 22})
        self.assertIn("192.168.2.71", m["addresses"])                            # its LAN, which needs no master
        self.assertEqual((m["port"], m["host_key"]), (2222, BOOT))               # (its boot system's port there; the same host key)
        self.assertEqual(sorted(m), ["addresses", "boot", "dropbear", "host_key", "name", "password", "port", "pq", "ready"])
        self.assertNotEqual(kit["sum"], before["sum"])                           # Kiwi fetches the kit again
        crumble = next(x for x in kit["machines"] if x["name"] == "crumble")
        self.assertIsNone(crumble["boot"])                                       # it has not dialed anyone yet
        # ssh knows the boot system's key under its boot name: it and the running machine are two hosts
        known = read(f.resolve_path("secrets/known_hosts.initramfs"))
        self.assertIn("damson-boot.kiwi,10.8.240.9 %s\n" % BOOT, known)
        self.assertEqual(unlock._tunnel_alias(f.hosts["damson"]), ["-o", "HostKeyAlias=damson-boot.kiwi"])
        # the name is in the network's zone, at that address
        self.assertIn(("10.8.240.9", "damson-boot.kiwi"), bootrelay.boot_records(f))

    def test_a_standby_masters_boot_system_has_a_name_of_its_own(self):
        """A standby master has its master's hostname, but a boot system and a host key of its own (review, 22 Dec 2026: both
        were crumble-boot, and ssh knew the last one's key only)."""
        f = self.network()
        for m in ("crumble", "crumble-b"):
            self.boot_ssh(f, m, [])
        names = [bootrelay.boot_name(f.hosts[m]) for m in ("crumble", "crumble-b")]
        self.assertEqual(names, ["crumble-boot.kiwi", "crumble-b-boot.kiwi"])
        known = read(f.resolve_path("secrets/known_hosts.initramfs"))
        for m, name in zip(("crumble", "crumble-b"), names):
            self.assertIn("%s,%s %s\n" % (name, bootrelay.boot_address(f.hosts[m]), BOOT), known)
            self.assertEqual(unlock._tunnel_alias(f.hosts[m]), ["-o", "HostKeyAlias=" + name])
        self.assertEqual(len({a for a, _n in bootrelay.boot_records(f)}), len(bootrelay.boot_records(f)))

    def test_the_same_to_masters(self):
        f = self.network()
        self.boot_ssh(f, "crumble", [])
        self.applied(f)
        crumble = next(x for x in unlock.kit(f, "phone")["machines"] if x["name"] == "crumble")
        self.assertEqual(crumble["boot"], {"name": "crumble-boot.kiwi", "address": "10.8.248.0", "port": 22})   # (port 63048)

    def test_no_tunnel_where_the_key_or_the_port_is_not_the_masters(self):
        f = self.network()
        self.boot_ssh(f, "damson", [])
        self.applied(f)
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        for m in rec["masters"].values():
            m["vpn"] = [61012]                                                    # their VPN servers pass another port
        write(f.resolve_path(bootrelay.RECORD), json.dumps(rec))
        self.assertEqual(bootrelay.tunnels(f.hosts["damson"]), [])
        self.assertIsNone(bootrelay.boot(f.hosts["damson"]))
        self.applied(f)
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        rec["machines"]["damson"]["key"] = SPARE_KEY                           # installed anew, the masters not told
        write(f.resolve_path(bootrelay.RECORD), json.dumps(rec))
        self.assertEqual(bootrelay.tunnels(f.hosts["damson"]), [])


class TestTheSender(Tunnel):
    def setUp(self):
        super().setUp()
        self.f = self.network()
        self.boot_ssh(self.f, "damson", [])
        self.applied(self.f)
        self.h = self.f.hosts["damson"]
        self.said = {"crumble": "up damson 198.51.100.7 0", "crumble-b": ""}   # what each master's gate says, None: nothing
        self.asked = []

        def gate(master, args, run=None):
            self.asked.append((master.name, args))
            if self.said[master.name] is None:
                raise KiwiError("%s does not answer" % master.name)
            return "now 5\n%s\n" % self.said[master.name]
        self.through = bootrelay._through
        for p in (mock.patch.object(bootrelay, "_ask_gate", gate),
                  mock.patch.object(bootrelay, "_through", lambda a, port: contextlib.nullcontext(False))):       # (never the network)
            p.start()
            self.addCleanup(p.stop)

    def send(self, answers, results, tunnels=True, by=None):
        ran = []

        def runner(argv, input=None, capture_output=True, **kw):
            ran.append((argv, input))
            return mock.Mock(**dict({"stdout": b"", "stderr": b""}, **results.pop(0)))
        t = iter(range(0, 100000, 5))
        with mock.patch.object(remote, "_answers", lambda a, p=22, timeout=2: (a, int(p)) in answers), mock.patch("builtins.print"):
            by = by or (lambda **kw: unlock.type_key(self.h, **kw))
            return by(runner=runner, clock=lambda: next(t), sleep=lambda s: None, timeout=300, tunnels=tunnels), ran

    def refused(self, *said, by=None, answers=()):
        """Nothing was started towards its boot system: what is said instead."""
        self.said.update(zip(("crumble", "crumble-b"), said))
        with self.assertRaises(KiwiError) as e:
            self.send({("10.8.240.9", 22), *answers}, [], by=by)               # (a runner called has no result to give)
        self.assertNotRegex(str(e.exception), r"\d+\.\d+\.\d+\.\d+")          # a job's log has more readers
        return str(e.exception)

    def test_nothing_is_sent_unless_the_masters_say_whose_tunnel_it_is(self):
        """The LUKS password goes through a master only while the connection that holds the machine's port there comes from
        an address with a right: asked right before, every master that passes the port on."""
        ok, ran = self.send({("10.8.240.9", 22)}, [{"returncode": 0}])
        self.assertEqual((ok, len(ran), sorted(self.asked)), (True, 1, [("crumble", ["list"]), ("crumble-b", ["list"])]))
        text = self.refused("wrong damson")
        self.assertIn("damson: nothing sent: its unlock tunnel at crumble comes from an address that is not allowed", text)
        self.assertIn("not allowed", self.refused("up damson 198.51.100.7 1", "wrong damson"))      # at one of them
        self.assertIn("no master says where", self.refused("", ""))
        self.assertIn("no master says where", self.refused("up kumquat 198.51.100.7 1", ""))
        self.assertIn("crumble says nothing, so it is not known", self.refused(None, ""))
        self.assertIn("crumble-b says nothing", self.refused("up damson 198.51.100.7 1", None))     # perhaps it goes through that one
        self.said.update({"crumble": "wrong damson", "crumble-b": ""})
        ok, ran = self.send({("192.168.2.71", 2222), ("10.8.240.9", 22)}, [{"returncode": 0}])
        self.assertEqual([a[-2] for a, _i in ran], ["root@192.168.2.71"])                       # at home: its LAN, no question

    def test_no_tang_server_is_forwarded_there_either(self):
        def by(**kw):
            return unlock.open_disk(self.h, [], **kw)
        with mock.patch.object(unlock, "_forward", lambda *a: ("lime", "127.0.0.1:7500:127.0.0.1:7500")):
            self.assertIn("damson: no Tang server forwarded: its unlock tunnel at crumble", self.refused("wrong damson", by=by))
        ok, _now, ran = self.world(lambda t, n: set() if n else {self.TUNNEL}, [(5, 0, unlock._CONNECTED)], by, heard=self.heard(lambda t: t < 5))
        self.assertEqual((ok, len(ran)), (True, 1))

    def test_a_tunnel_that_becomes_right_is_used(self):
        """The gate ends one without a right in the same look, and the boot system dials again within 20 s."""
        answers = ["wrong damson", "", "up damson 198.51.100.7 0"]
        with mock.patch.object(bootrelay, "_ask_gate", lambda m, args, run=None: "now 5\n%s\n" % (
                answers.pop(0) if m.name == "crumble" and len(answers) > 1 else answers[0] if m.name == "crumble" else "")):
            ok, ran = self.send({("10.8.240.9", 22)}, [{"returncode": 0}])
        self.assertEqual((ok, len(ran), len(answers)), (True, 1, 1))

    def test_a_silent_master_is_no_doubt_when_another_hands_this_connection_on(self):
        """One of two masters is off: its tunnel at the other one opens the disk. That one sees this very connection."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            taken = []

            def boot():
                c, _a = s.accept()
                taken.append(c)
                c.sendall(b"SSH-2.0-dropbear\r\n")
            threading.Thread(target=boot, daemon=True).start()
            self.said.update({"crumble": None, "crumble-b": "up damson 198.51.33.20 1"})
            real = bootrelay._ask_gate
            open_then = []

            def gate(master, args, run=None):
                open_then.append(bool(taken))
                return real(master, args, run)
            with mock.patch.object(bootrelay, "_ask_gate", gate), mock.patch.object(bootrelay, "_through", self.through):
                self.assertEqual(bootrelay.tunnel_doubt(self.h, "127.0.0.1", s.getsockname()[1]), "")
                self.assertEqual(open_then, [True, True])                      # it was open while they were asked
                taken[0].settimeout(5)
                self.assertEqual(taken[0].recv(10), b"")                       # and nothing went through it
                taken[0].close()
        self.assertIn("crumble says nothing", bootrelay.tunnel_doubt(self.h, "127.0.0.1", 1))       # no connection to see

    def test_somebody_elses_connection_needs_every_master_or_the_one_it_goes_through(self):
        """A phone sends the password itself, through the master its VPN goes through: this computer cannot see that connection."""
        def through(*a):
            raise AssertionError("nothing is opened for it")

        def asks(*more):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch.object(bootrelay, "_through", through):
                cli.main(["unlock", self.f.path, "damson", "--tunnel", "--porcelain"] + list(more))
            return json.loads(out.getvalue())
        self.said.update({"crumble": "up damson 198.51.100.7 1", "crumble-b": ""})
        self.assertEqual(asks(), {"safe": True, "why": ""})
        self.said["crumble-b"] = None                                          # the tunnel may be held there too
        self.assertEqual(asks(), {"safe": False, "why": "crumble-b says nothing, so it is not known where its unlock tunnel comes from"})
        self.assertEqual(asks("--through", "crumble"), {"safe": True, "why": ""})
        self.assertFalse(asks("--through", "crumble-b")["safe"])
        self.said.update({"crumble": "up damson 198.51.100.7 1", "crumble-b": "wrong damson"})
        self.assertEqual(asks("--through", "crumble-b")["why"], "its unlock tunnel at crumble-b comes from an address that is not allowed")
        self.assertFalse(asks("--through", "damson")["safe"])                  # no master
        self.said.update({"crumble": "", "crumble-b": ""})
        self.assertEqual(asks()["why"], "no master says where its unlock tunnel comes from")

    def world(self, answers, sessions, by, until=300, asked=lambda now: None, heard=lambda now: {}):
        """Unlock disk against a boot system whose ways answer as `answers(now, sessions so far)` says. Each session: (how long,
        code, what it printed). `heard(now)`: what the masters' gates say. (its result or its error, when it was over, the
        sessions' addresses)"""
        now, ran = [0.0], []

        def runner(argv, capture_output=True, timeout=None, **kw):
            took, code, out = sessions.pop(0)
            ran.append((now[0], argv[-2]))
            now[0] += took
            return mock.Mock(returncode=code, stdout=out.encode(), stderr=b"Connection closed")
        real = bootrelay._ask_gate

        def gate(m, args, run=None):
            now[0] += asked(now[0]) or 0
            self.said.update(heard(now[0]))
            return real(m, args, run)
        there = lambda a, p=22, timeout=4: (a, int(p)) in answers(now[0], len(ran))      # noqa: E731
        with mock.patch.object(remote, "_answers", there), mock.patch.object(remote, "speaks_ssh", there), \
                mock.patch.object(remote, "shows_key_from", lambda *a, **k: True), mock.patch.object(bootrelay, "_ask_gate", gate), \
                mock.patch.object(bootrelay, "_ask_all", lambda masters, run=None, within=0: {m.name: x for m in masters for x in [self.one(m)] if x}), \
                mock.patch.object(time, "time", lambda: 1000 + now[0]), mock.patch.object(unlock, "_forward", lambda *a: ("lime", "x")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                got = by(runner=runner, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s), timeout=until)
            except KiwiError as e:
                got = e
        return got, now[0], ran

    def one(self, m):
        try:
            return bootrelay._ask_gate(m, ["list"]), time.time()
        except KiwiError:
            return None

    TUNNEL, LAN = ("10.8.240.9", 22), ("192.168.2.71", 2222)

    def tang(self, **kw):
        return unlock.open_disk(self.h, [], **kw)

    def password(self, **kw):
        return unlock.type_key(self.h, **kw)

    def heard(self, up=lambda t: False, b=lambda t: ""):
        """What the two masters say at a time: does the first one hold damson's tunnel, and what the other one hears."""
        return lambda t: {"crumble": "up damson 198.51.100.7 0" if up(t) else "", "crumble-b": b(t)}

    def test_a_tunnel_that_is_cut_is_no_open_disk(self):
        """Another machine's address ended, or the VPN did: the session ends as it does when the disk opens. The boot system
        dials again within 20 s, and the Tang server is brought to it once more."""
        def there(t, n=0):
            return {self.TUNNEL} if t < 5 or 25 <= t < 60 else set()
        got, _now, ran = self.world(there, [(5, 255, unlock._CONNECTED), (30, 255, unlock._CONNECTED)], self.tang, heard=self.heard(there))
        self.assertEqual((got, len(ran)), (True, 2))

    def test_the_luks_password_is_never_sent_twice(self):
        """CoreOS's boot system counts the tries: once it has the password, a lost connection is no reason to send it again."""
        def there(t, n=0):
            return {self.TUNNEL} if t < 5 or t >= 25 else set()
        got, now, ran = self.world(there, [(5, 255, unlock.GIVEN)], self.password, heard=self.heard(there))
        self.assertIsInstance(got, unlock.NotKnown)
        self.assertRegex(str(got), "its boot system has the LUKS password, and whether its disk is open is not known: its boot system answers still. See the console")
        self.assertEqual(len(ran), 1)
        self.assertGreater(now, 290)                                           # (looked at for the whole time)
        # on its LAN too, with a tunnel beside it
        got, _now, ran = self.world(lambda t, n: {self.LAN, self.TUNNEL}, [(5, 255, unlock.GIVEN)], self.password, heard=self.heard(lambda t: True))
        self.assertEqual((type(got), len(ran)), (unlock.NotKnown, 1))

        def opens(t, n=0):                                                     # and it did open the disk, a while after the cut
            return {self.TUNNEL} if t < 5 or 25 <= t < 60 else set()
        got, now, ran = self.world(opens, [(5, 255, unlock.GIVEN)], self.password, heard=self.heard(opens))
        self.assertEqual((got, len(ran)), (True, 1))
        self.assertLess(now, 125)
        # before it was given, a lost connection is tried again
        got, _now, ran = self.world(lambda t, n: {self.TUNNEL}, [(5, 255, ""), (5, 0, "")], self.password, heard=self.heard(lambda t: True))
        self.assertEqual((got, len(ran)), (True, 2))

    def test_a_disk_is_open_when_nobody_hears_its_boot_system_any_more(self):
        gone = lambda t, n=0: {self.TUNNEL} if t < 5 else set()                # noqa: E731
        lan = lambda t, n=0: {self.LAN} if t < 5 else set()                    # noqa: E731
        for by, said in ((self.tang, unlock._CONNECTED), (self.password, unlock.GIVEN)):
            def ends(there, up=lambda t: False, **kw):
                got, now, ran = self.world(there, [(5, 255, said)], by, heard=self.heard(lambda t: t < 5 or up(t), **kw))
                self.assertEqual(len(ran), 1)
                return got if got is True else str(got), now
            # said after 40 s through a master, after 10 on its LAN, there with silent masters too
            self.assertEqual([(got, now < 60) for got, now in [ends(gone)]], [(True, True)])
            self.assertEqual([(got, now < 25) for got, now in [ends(lan), ends(lan, b=lambda t: None)]], [(True, True)] * 2)
            # its LAN went, and it still waits: it answers at another address, or a master holds its tunnel
            self.assertRegex(ends(lambda t, n=0: {self.TUNNEL} | lan(t), up=lambda t: False)[0], "answers still|no master says where")
            self.assertRegex(ends(lan, up=lambda t: True)[0], "not known: crumble holds its unlock tunnel. See")
            self.assertRegex(ends(gone, up=lambda t: True)[0], "not known: crumble holds its unlock tunnel. See")
            # nobody closed that one, so its end says nothing: only the VPN does
            self.assertRegex(ends(gone, up=lambda t: t < 65)[0], "not known: crumble holds its unlock tunnel")
            got, now = ends(gone, up=lambda t: t < 65, b=lambda t: "seen damson 198.51.100.7 5" if t > 100 else "")
            self.assertEqual((got, now < 130), (True, True))
            # its key at an address that has no right, a master that says nothing
            self.assertRegex(ends(gone, b=lambda t: "knock damson 192.0.2.66 1 5")[0], "not known: its key dials a master from an address that is not let in. See")
            self.assertRegex(ends(gone, b=lambda t: "wrong damson" if t > 5 else "")[0], "not known: its key dials a master from an address that is not let in")
            self.assertRegex(ends(gone, b=lambda t: None if t > 5 else "")[0], "not known: crumble-b says nothing. See")
            self.assertEqual(ends(gone, b=lambda t: None if 5 < t < 80 else "")[0], True)

    def test_a_tunnels_masters_are_asked_side_by_side(self):
        both = threading.Barrier(2)

        def gate(m, args, run=None, real=bootrelay._ask_gate):
            both.wait(20)                                                      # (one after the other: it breaks)
            return real(m, args, run)
        with mock.patch.object(bootrelay, "_ask_gate", gate):
            self.assertEqual(bootrelay.tunnel_doubt(self.h), "")

    def test_an_unlock_of_one_that_does_not_wait_sends_no_password(self):
        """Unlock disk pressed before its restart: nothing is typed now; within its minutes the control node sends it."""
        typed, out = [], io.StringIO()
        with mock.patch.object(unlock, "waiting_place", lambda h, **kw: None), \
                mock.patch.object(unlock, "takes_password", lambda h: True), \
                mock.patch.object(unlock, "type_key", lambda h, **kw: typed.append(h.name)), contextlib.redirect_stderr(out), \
                contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["unlock", self.f.path, "damson"]), 0)
        self.assertEqual(typed, [])
        self.assertIn("damson unlocks at its next start, until", out.getvalue())
        self.assertGreater(cli.fleet_state(config.Fleet.load(self.f.path))["unlock_windows"]["damson"], time.time())

    def test_a_tunnel_in_doubt_leaves_the_lan(self):
        """The masters take 100 s and say nothing useful, twice; then its LAN answers."""
        self.said["crumble"] = None
        for by in (lambda **kw: unlock.type_key(self.h, **kw), lambda **kw: unlock.open_disk(self.h, [], **kw)):
            got, _now, ran = self.world(lambda t, n: set() if n else {self.TUNNEL} | ({self.LAN} if t > 215 else set()),
                                        [(5, 0, unlock._CONNECTED)], by, asked=lambda t: 50, until=1000)
            self.assertEqual([a for _t, a in ran], ["root@192.168.2.71"])
            self.assertIs(got, True)
        # one slow answer is not the last: the next one says that the tunnel is right
        got, _now, ran = self.world(lambda t, n: {self.TUNNEL}, [(5, 0, "")], lambda **kw: unlock.type_key(self.h, **kw), until=1000,
                                    asked=lambda t: self.said.update(crumble=None if t < 100 else "up damson 198.51.100.7 0") or 50)
        self.assertEqual((got, [a for _t, a in ran]), (True, ["root@10.8.240.9"]))
        self.said["crumble"] = None
        # and with no LAN it is over soon, not after the whole time
        got, now, ran = self.world(lambda t, n: {self.TUNNEL}, [], lambda **kw: unlock.type_key(self.h, **kw), until=1000)
        self.assertIn("nothing sent: crumble says nothing", str(got))
        self.assertLess(now, 130)
        self.assertEqual(ran, [])

    def test_the_lan_first_then_the_tunnel(self):
        ok, ran = self.send({("10.8.240.9", 22)}, [{"returncode": 0}])
        self.assertTrue(ok)
        argv, given = ran[0]
        self.assertEqual(given, b"thediskkey")
        self.assertEqual(argv[-2:], ["root@10.8.240.9", "unlock"])
        self.assertEqual(argv[argv.index("-p") + 1], "22")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("HostKeyAlias=damson-boot.kiwi", argv)                   # its boot key, as on record under its boot name
        ok, ran = self.send({("192.168.2.71", 2222), ("10.8.240.9", 22)}, [{"returncode": 0}])
        self.assertEqual(ran[0][0][-2:], ["root@192.168.2.71", "unlock"])     # at home: its LAN

    def test_one_way_in_through_the_masters_whichever_carries_it(self):
        """Its boot name's address, the same on every master: one way beside its LAN, not one per master."""
        self.assertEqual([w for w in unlock.ways_in(self.h) if w[2]], [("10.8.240.9", 22, "damson-boot.kiwi")])
        self.assertEqual([w for w in unlock.ways_in(self.h, tunnels=False) if w[2]], [])

    def test_a_stranger_in_every_tunnel_gets_nothing(self):
        with self.assertRaises(KiwiError) as e:
            self.send({("10.8.240.9", 22)}, [{"returncode": 255, "stderr": b"Host key verification failed.\n"}])
        self.assertIn("not on record", str(e.exception))
        self.assertIn("nothing sent", str(e.exception))

    def test_a_tunnel_never_takes_a_new_key(self):
        """Before a machine's first apply its LAN takes the key it shows (accept-new); a tunnel never does."""
        with mock.patch.object(luks, "at_first_boot", lambda h: True):
            lan = unlock._initramfs_ssh_argv(self.h, "192.168.2.71", ["-p", "2222"], ["unlock"])
            tunnel = unlock._initramfs_ssh_argv(self.h, "10.8.240.9", ["-p", "22"], ["unlock"], "damson-boot.kiwi")
        self.assertEqual(lan[4], "StrictHostKeyChecking=accept-new")
        self.assertEqual(tunnel[4], "StrictHostKeyChecking=yes")              # (the first one given counts)

    def test_without_tunnels_only_its_own_addresses(self):
        with self.assertRaises(KiwiError) as e:
            self.send({("10.8.240.9", 22)}, [], tunnels=False)
        self.assertIn("no initramfs answered", str(e.exception))

    def test_waiting_is_proven_by_a_key_exchange_not_by_a_key_shown(self):
        seen = []

        def ssh(said):
            def runner(argv, **kw):
                seen.append(argv)
                return mock.Mock(returncode=255, stdout=b"", stderr=said)
            return runner
        denied = b"root@10.8.240.9: Permission denied (publickey).\n"
        with mock.patch.object(remote, "_answers", lambda a, p=22, timeout=2: (a, int(p)) == ("10.8.240.9", 22)):
            self.assertEqual(unlock.waiting_place(self.h, runner=ssh(denied)), ("10.8.240.9", 22, "damson-boot.kiwi"))
            self.assertEqual(unlock.waiting_at(self.h, runner=ssh(denied)), "damson-boot.kiwi")
            self.assertIsNone(unlock.waiting_place(self.h, runner=ssh(b"Host key verification failed.\n")))
            self.assertIsNone(unlock.waiting_place(self.h, runner=ssh(denied), tunnels=False))
        argv = seen[0]
        self.assertEqual(argv[0], "ssh")                                         # a key exchange, not ssh-keyscan
        for must in ("StrictHostKeyChecking=yes", "BatchMode=yes", "HostKeyAlias=damson-boot.kiwi", "PubkeyAuthentication=no",
                     "PasswordAuthentication=no"):
            self.assertIn(must, argv)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc or 0, out.getvalue(), err.getvalue()

    def test_the_watchdog_never_unlocks_through_a_tunnel(self):
        """Whoever has the disk has its boot key and its tunnel key: through a tunnel only a person unlocks it."""
        cli.record_applied(self.f, "damson")
        seen = os.path.join(self.tmp, "seen.json")
        write(seen, json.dumps({"hosts": [{"host": "damson", "ok": False, "locked": True, "through": "damson-boot.kiwi"}]}))
        with mock.patch.object(unlock, "type_key", side_effect=AssertionError("the watchdog sent the LUKS password")):
            rc, out, err = self.run_cli("gone", self.f.path, "--porcelain", "--status", seen)
        self.assertEqual(rc, 0, err)
        ev = json.loads(out.strip().splitlines()[-1])["events"]
        self.assertEqual([e["kind"] for e in ev], ["locked"])
        self.assertIn("it waits at damson-boot.kiwi, through a master: Unlock disk opens it", ev[0]["text"])
        # and the unlock it starts itself takes its own addresses only
        got = []
        with mock.patch.object(unlock, "type_key", lambda h, **kw: got.append(kw) or True), mock.patch("builtins.print"):
            rc, out, err = self.run_cli("unlock", self.f.path, "damson", "--manual", "--no-tunnel")
        self.assertEqual(rc, 0, err)
        self.assertFalse(got[0]["tunnels"])


if __name__ == "__main__":
    unittest.main()
