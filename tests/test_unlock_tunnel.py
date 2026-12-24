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
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import Base, have, write  # noqa: E402
from kiwiserver import bootrelay, cli, luks, remote, unlock, wgeasy  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


def read(path):
    with open(path) as fh:
        return fh.read()


def private(n):
    return base64.b64encode(bytes([n]) * 32).decode()


def public(n):
    return wgeasy.public_key(private(n))


MASTER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMasterMasterMasterMasterMasterMasterMaster3"
SPARE_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISpareSpareSpareSpareSpareSpareSpareSpare123"
RELAY_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRelayRelayRelayRelayRelayRelayRelayRelay123"
BOOT = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBootBootBootBootBootBootBootBootBootBootBoot"
PHONE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"
WG = {"damson": 1, "kumquat": 2, "plain": 3, "lime": 4, "nashi": 5}       # each machine's WireGuard key


class Tunnel(Base):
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
        vs = {"wg_host": "203.0.113.10", "wg_password": "w"}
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
                .replace("/run/kiwi-relay", d + "/run"))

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
        self.assertEqual(bootrelay.ports_on(f.hosts["crumble"]), [61009, 61012, 63049])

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
        self.assertEqual(lines, ['damson\t%s\t-\t-\t%s\trestrict,port-forwarding,permitlisten="172.64.0.1:61009" %s kiwi-relay-damson'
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
        self.assertIn('if [ "$had" != "$(cat $d/keys)" ]; then pkill -u $u', script)     # a key that went ends its tunnel
        self.assertIn("ip daddr 172.64.0.1 tcp dport 61001-63063 ${only}drop", script)  # only the VPN server's container
        self.assertIn("tmp=$(mktemp $d/authorized_keys.XXXXXX)", script)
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
            "damson\t%s,%s\t-\thome.example.org\tSHA256:d\t%s" % (public(1), public(4), key % (61009, "damson")),
            "kumquat\t%s\t-\t-\tSHA256:k\t%s" % (public(2), key % (61012, "kumquat")),
            "crumble\t-\t203.0.113.10\t-\tSHA256:c\t%s" % (key % (63048, "crumble"))]) + "\n")
        gate = self.gate(d)
        r = subprocess.run(["sh", "-c", gate], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = read(os.path.join(d, "authorized_keys")).splitlines()
        nothing = "restrict " + RELAY_KEY + " kiwi-relay-%s"        # from anywhere else: the key proves itself, and has no right
        self.assertEqual(got, ['from="192.0.2.44,198.51.100.7",' + key % (61009, "damson"),        # its own, its gateway, the home's name
                               nothing % "damson", nothing % "kumquat",                           # kumquat: not seen for days, opens nothing
                               'from="203.0.113.10",' + key % (63048, "crumble"), nothing % "crumble"])
        self.assertIn("ip daddr 172.64.0.1 tcp dport 61001-63063 ip saddr != 172.64.0.2 drop", read(os.path.join(d, "nft")))
        self.assertEqual(oct(os.stat(os.path.join(d, "authorized_keys")).st_mode & 0o777), "0o640")
        self.assertEqual([x for x in os.listdir(d) if x.startswith("authorized_keys.")], [])          # no temporary file left
        # the VPN server's container not there: nobody at all reaches the ports, and the keys stay as they were
        env = self.stand_ins(d, podman="exit 1\n")
        os.remove(os.path.join(d, "run.nft"))
        r = subprocess.run(["sh", "-c", gate], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ip daddr 172.64.0.1 tcp dport 61001-63063 drop", read(os.path.join(d, "nft")))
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
                             pkill='echo "pkill $*" >> %s\n' % log, chgrp="exit 0\n", nft="cat > /dev/null\n",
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
        self.assertEqual(master([]), ["pkill -u kiwi-relay"])                  # damson's key went: its tunnel ends now
        self.assertEqual(read(ak), "")
        self.assertEqual(read(os.path.join(d, "etc", "ssh", "kiwi-relay", "keys")), "")
        self.assertIn("pkill -u kiwi-relay", bootrelay.REMOVE.split("userdel")[0])     # and before the account goes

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
        r = subprocess.run(["sshd", "-T", "-f", os.path.join(d, "sshd_config"), "-C", "user=kiwi-relay,host=x,addr=198.51.100.7"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = r.stdout.lower()
        for line in ("maxsessions 0", "allowtcpforwarding remote", "permitopen none", "gatewayports clientspecified",
                     "permitlisten 172.64.0.1:*", "permittty no"):
            self.assertIn(line + "\n", got, line)
        r = subprocess.run(["sshd", "-T", "-f", os.path.join(d, "sshd_config"), "-C", "user=core,host=x,addr=198.51.100.7"],
                           capture_output=True, text=True)
        self.assertNotIn("maxsessions 0\n", r.stdout.lower())                 # nobody else is touched

    def test_a_masters_apply_sets_it_up_or_takes_it_away(self):
        f = self.network()
        self.boot_ssh(f, "damson", [])
        ran = []
        crumble = self.passes(f, "crumble")
        with mock.patch("builtins.print"):
            bootrelay.after_apply(crumble, "core@crumble", run=self.runner(ran))
        rec = json.loads(read(f.resolve_path(bootrelay.RECORD)))
        self.assertEqual(rec["masters"]["crumble"]["host_key"], MASTER_KEY)
        self.assertEqual(rec["masters"]["crumble"]["vpn"], [61009, 63049])     # the ports its VPN server passes on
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
            return gate, b.files["km-vpn-server/start.sh"][0]
        f0 = self.network(standby=False)
        gate, text = start(f0, [("10.8.0.30", "control.papaya.kiwi")])
        self.assertEqual(gate.module_settings["vpn-server"]["unlock_tunnels"], ["61009"])
        # its boot name's address (damson, 10.8.0.9: damson-boot at 10.8.240.9), port 22, to its port at the master's host
        self.assertIn("iptables -t nat -A KIWI_BOOT -p tcp -d 10.8.240.9 -j DNAT --to-destination 172.64.0.1:61009\n", text)
        self.assertEqual(bootrelay.boot_address(f0.hosts["damson"]), "10.8.240.9")
        into = [ln for ln in text.splitlines() if ln.endswith("-j KIWI_BOOT")]
        # the control node, devices (admin), and the plain VPN subnet while admin_from_mesh is on (its default)
        self.assertEqual(sorted(ln.split(" -s ")[1].split()[0] for ln in into), ["10.8.0.0/24", "10.8.0.30", "10.8.3.0/24"])
        for ln in into:
            self.assertIn("-i wg0", ln)
            self.assertIn("-d 10.8.240.0/20 -p tcp --dport 22 -j KIWI_BOOT", ln)     # the boot range, SSH's port, nothing else
        self.assertNotIn("-s 10.8.1.0/24 -d 10.8.240.0/20", text)               # guests: no
        self.assertIn("iptables -I FORWARD 1 -i wg0 -o eth0 -d 172.64.0.1 -p tcp -m multiport --dports 61009 -m conntrack "
                      "--ctstate DNAT --ctorigdstport 22 -j ACCEPT", text)
        self.assertIn("iptables -I FORWARD 1 -i wg0 -d 10.8.240.0/20 -p tcp -j REJECT --reject-with tcp-reset", text)   # all else there
        self.assertNotIn("-d 10.8.0.1 -p tcp -m multiport", text)               # no port at the master's own address any more
        self.assertNotIn("-i eth0 -p tcp -m multiport --dports 61009", text)   # never from the Internet
        p = os.path.join(self.tmp, "start.sh")
        write(p, text)
        self.assertEqual(subprocess.run(["sh", "-n", p]).returncode, 0)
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
    (backlog 395). A machine that proves its key from such an address is named, and an admin allows that address once."""
    OLD, NEW, THIEF = "198.51.100.7", "198.51.33.20", "192.0.2.66"

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(dir=self.tmp)
        self.now = int(time.time())
        self.peers = {1: (self.OLD, self.now - 3600), 2: (self.OLD, self.now - 3600)}         # damson and kumquat, before the power cut
        self.tries = []
        key = 'restrict,port-forwarding,permitlisten="172.64.0.1:%d" %s kiwi-relay-%s'
        self.lines = {"damson": key % (61009, RELAY_KEY, "damson"), "kumquat": key % (61012, SPARE_KEY, "kumquat")}
        self.prints = {"damson": unlock.ssh_fingerprint(RELAY_KEY), "kumquat": unlock.ssh_fingerprint(SPARE_KEY)}
        write(os.path.join(self.d, "keys"), "".join("%s\t%s\t-\t-\t%s\t%s\n" % (n, public(WG[n]), self.prints[n], self.lines[n])
                                                    for n in ("damson", "kumquat")))
        self.script = self.gate(self.d)

    def dials(self, name, address, said="Accepted publickey for kiwi-relay from %s port 40112 ssh2: ED25519 %s", pid=999999999):
        """What sshd writes when a boot system logs in with its key."""
        self.tries.append("%d.123456 crumble sshd-session[%d]: %s" % (self.now, pid, said % (address, self.prints.get(name, name))))

    def look(self, *ask, dump=True, ok=True):
        """The gate runs once, as its timer does, or asked for something."""
        write(os.path.join(self.d, "dump"), "PRIVATE=\tSERVER=\t51820\toff\n" + "".join(
            "%s\t(none)\t%s:51820\t10.8.0.%d/32\t%d\t1\t1\t25\n" % (public(n), a, n, seen) for n, (a, seen) in self.peers.items()) if dump else "")
        write(os.path.join(self.d, "journal"), "".join(t + "\n" for t in self.tries))
        env = self.stand_ins(self.d, podman='[ "$1" = inspect ] && { echo 172.64.0.2; exit 0; }\ncat %s/dump\n' % self.d, nft="cat > /dev/null\n",
                             getent="exit 0\n", logger="exit 0\n", journalctl='echo "$*" >> %s/asked\ncat %s/journal\n' % (self.d, self.d),
                             pkill='echo "$*" >> %s/cut\n' % self.d, date='[ "$*" = +%%s ] && { echo %d; exit 0; }\nexec /bin/date "$@"\n' % self.now)
        r = subprocess.run(["sh", "-c", self.script, "gate"] + list(ask), stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode == 0, ok, r.stderr)
        self.tries = []
        return (r.stdout if ok else r.stderr).splitlines()

    def let_in(self, name):
        """The from= lists of a machine's lines that give it its port."""
        return [ln.split('"')[1] for ln in read(os.path.join(self.d, "authorized_keys")).splitlines()
                if ln.endswith("kiwi-relay-" + name) and "permitlisten=" in ln]

    def test_a_known_key_from_an_unknown_address_is_named_and_opens_nothing(self):
        self.look()
        self.dials("damson", self.NEW)
        self.assertEqual(self.look("list"), ["knock damson %s %d %d %s -" % (self.NEW, self.now, self.now, self.OLD)])
        self.assertEqual(self.let_in("damson"), [self.OLD])                    # named, nothing more
        asked = read(os.path.join(self.d, "asked"))
        self.assertIn("_UID=0 -t sshd -t sshd-session", asked)                 # sshd's own lines, not a user's logger
        first = self.now
        self.now += 300
        self.dials("damson", self.NEW)
        self.assertEqual(self.look("list"), ["knock damson %s %d %d %s -" % (self.NEW, first, self.now, self.OLD)])
        self.assertIn("--since @%d" % first, read(os.path.join(self.d, "asked")))
        self.now += 601                                                        # it dials no more: forgotten
        self.assertEqual(self.look("list"), [])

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
        self.assertEqual(self.look("list"), [])

    def test_a_key_in_wrong_hands_makes_three_lines_at_most(self):
        self.look()
        for i in range(40):
            self.dials("damson", "192.0.2.%d" % (i + 1))
        self.dials("kumquat", self.NEW)
        got = self.look("list")
        self.assertEqual(len([x for x in got if x.startswith("knock damson ")]), 3)
        self.assertEqual([x for x in got if x.startswith("knock kumquat ")], ["knock kumquat %s %d %d %s -" % (self.NEW, self.now, self.now, self.OLD)])

    def test_its_connection_without_a_right_does_not_stay(self):
        """Whoever holds a machine's key could keep logins open that may do nothing: ended with the note. A tunnel from the
        machine's own place is not touched, nor is another process that has the number by now."""
        def process(title):
            p = subprocess.Popen([title, "-c", "import time; time.sleep(60)"], executable=sys.executable)
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
            return p
        self.look()
        new, tunnel, other = process("sshd-session: kiwi-relay [priv]"), process("sshd-session: kiwi-relay [priv]"), process("python3")
        self.dials("damson", self.NEW, pid=new.pid)
        self.dials("kumquat", self.OLD, pid=tunnel.pid)
        self.dials("damson", self.NEW, pid=other.pid)
        time.sleep(0.5)                                                        # (their titles are theirs)
        self.look()
        self.assertEqual(new.wait(timeout=10), -15)
        self.assertEqual((tunnel.poll(), other.poll()), (None, None))

    def test_an_address_is_allowed_once_for_one_machine_and_ends(self):
        self.look()
        self.dials("damson", self.NEW)
        self.dials("kumquat", self.NEW)
        until = self.now + bootrelay.ALLOW
        self.assertEqual(self.look("allow", "damson", self.NEW),
                         ["knock kumquat %s %d %d %s -" % (self.NEW, self.now, self.now, self.OLD),
                          "allowed damson %s %d %d" % (self.NEW, self.now, until)])
        self.assertEqual((self.let_in("damson"), self.let_in("kumquat")), ([self.OLD, self.NEW], [self.OLD]))
        line = [ln for ln in read(os.path.join(self.d, "authorized_keys")).splitlines() if ln.startswith('from="%s"' % self.NEW)]
        self.assertEqual(line, ['from="%s",expiry-time="%s",%s' % (self.NEW, time.strftime("%Y%m%d%H%M%S", time.localtime(until)), self.lines["damson"])])
        self.dials("damson", self.NEW)                                         # its tunnel now: no question
        self.now += 60
        self.assertEqual([x for x in self.look("list") if " damson " in x], ["allowed damson %s %d %d" % (self.NEW, self.now - 60, until)])
        self.assertFalse(os.path.exists(os.path.join(self.d, "cut")))
        self.now = until                                                       # its time is over: gone, and its tunnel cut
        self.look()
        self.assertEqual(self.let_in("damson"), [self.OLD])
        self.assertEqual(read(os.path.join(self.d, "cut")), "-u kiwi-relay\n")
        self.assertEqual(self.look("list"), [])

    def test_an_allowed_address_ends_once_the_machine_is_on_the_vpn_again(self):
        self.look()
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        self.now += 120
        self.peers[1] = (self.NEW, self.now - 5)
        self.assertEqual(self.look("list"), [])
        self.assertEqual(self.let_in("damson"), [self.NEW])                    # its own peer says so now
        self.assertNotIn("expiry-time", read(os.path.join(self.d, "authorized_keys")))

    def test_while_its_site_is_on_the_vpn_it_dials_from_somewhere_else(self):
        """A machine that was taken away: its site's gateway is on the VPN from the site's address, so the machine is not there."""
        text = read(os.path.join(self.d, "keys"))
        write(os.path.join(self.d, "keys"), text.replace(public(1), "%s,%s" % (public(1), public(4))))        # lime, its site's gateway
        self.peers[4] = (self.OLD, self.now - 20)
        self.look()
        self.dials("damson", self.THIEF)
        self.look()
        self.now += 90
        self.peers[4] = (self.OLD, self.now - 5)
        self.assertEqual(self.look("list"), ["knock damson %s %d %d %s %s" % (self.THIEF, self.now - 90, self.now - 90, self.OLD, self.OLD)])
        self.assertEqual(self.look("allow", "damson", self.THIEF, ok=False),
                         ["its site is on the VPN from %s: no other address is allowed for damson" % self.OLD])
        self.assertEqual(self.let_in("damson"), [self.OLD])

    def test_only_an_address_the_machine_dials_from_is_allowed(self):
        self.look()
        self.dials("damson", self.NEW)
        self.look()
        for ask in (("allow", "damson", self.THIEF), ("allow", "kumquat", self.NEW), ("allow", "nobody", self.NEW), ("allow", "damson", ""),
                    ("allow", "damson", "0.0.0.0/0"), ("allow", "damson", "*"), ("allow", "damson", self.NEW.replace(".", "x", 1)),
                    ("allow", "a b", self.NEW), ("open", "damson", self.NEW)):
            said = self.look(*ask, ok=False)
            self.assertTrue(said, ask)
            self.assertEqual((self.let_in("damson"), self.let_in("kumquat")), ([self.OLD], [self.OLD]), ask)
        self.look("allow", "damson", self.NEW, dump=False, ok=False)           # its VPN server is away: said, nothing allowed
        self.look()
        self.assertEqual(self.let_in("damson"), [self.OLD])

    def test_a_second_address_takes_the_place_of_the_first(self):
        self.look()
        self.dials("damson", self.NEW)
        self.look("allow", "damson", self.NEW)
        self.dials("damson", "198.51.33.21")
        self.look("allow", "damson", "198.51.33.21")
        self.assertEqual(self.let_in("damson"), [self.OLD, "198.51.33.21"])

    @unittest.skipUnless(shutil.which("sshd") and shutil.which("ssh"), "no sshd here: tests/drills has none either, CI's runner has")
    def test_sshd_itself(self):
        """The lines the gate writes, to a real sshd: which one gives the port, and what it writes when none does."""
        import getpass
        import socket
        me = getpass.getuser()
        for n in ("hk", "k"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(self.d, n)], check=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        key = " ".join(read(os.path.join(self.d, "k.pub")).split()[:2])
        write(os.path.join(self.d, "conf"), "HostKey %s/hk\nPidFile none\nListenAddress 127.0.0.1\nPort %d\nStrictModes no\n%s" % (
            self.d, port, bootrelay.MATCH.replace("@LISTEN@", "127.0.0.1").replace("User kiwi-relay", "User " + me)
            .replace("/etc/ssh/kiwi-relay", self.d)))
        full = 'restrict,port-forwarding,permitlisten="127.0.0.1:61009" %s kiwi-relay-damson' % key
        stamp = lambda s: time.strftime("%Y%m%d%H%M%S", time.localtime(time.time() + s))      # noqa: E731

        def dial(*lines):
            write(os.path.join(self.d, "authorized_keys"), "\n".join(lines + ("restrict %s kiwi-relay-damson" % key,)) + "\n")
            with open(os.path.join(self.d, "log"), "w") as log:
                sshd = subprocess.Popen([shutil.which("sshd"), "-D", "-e", "-f", os.path.join(self.d, "conf")], stderr=log)
                try:
                    time.sleep(1)
                    subprocess.run(["ssh", "-F", "none", "-i", os.path.join(self.d, "k"), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                                    "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o",
                                    "ExitOnForwardFailure=yes", "-N", "-p", str(port), "-R", "127.0.0.1:61009:127.0.0.1:9", me + "@127.0.0.1"],
                                   capture_output=True, timeout=4)
                    out = "refused"
                except subprocess.TimeoutExpired:
                    out = "open"
                finally:
                    sshd.terminate()
                    sshd.wait()
            return out, read(os.path.join(self.d, "log"))
        got, log = dial('from="198.51.100.7",' + full)
        if "Accepted publickey" not in log:
            self.skipTest("this sshd takes no key for %s: %s" % (me, log[-200:]))
        self.assertEqual(got, "refused")
        self.assertRegex(log, r"(?m)^Accepted publickey for \S+ from 127\.0\.0\.1 port \d+ ssh2: ED25519 SHA256:[A-Za-z0-9+/]{43}\r?$")
        self.assertEqual(dial('from="127.0.0.1",expiry-time="%s",%s' % (stamp(60), full))[0], "open")
        self.assertEqual(dial('from="127.0.0.1",expiry-time="%s",%s' % (stamp(-5), full))[0], "refused")      # sshd ends it itself


class TestAllowOnce(Tunnel):
    """The same from the command line and in the status: what the masters say is named, and a person allows one address."""
    NOW = 1798000000
    KNOCK = "knock damson 198.51.33.20 %d %d 198.51.100.7 -\n" % (NOW - 300, NOW)

    def carried(self):
        """Both masters carry damson's tunnel."""
        f = self.network()
        self.boot_ssh(f, "damson", [])
        return f

    def masters(self, asked, **said):
        """Each master's gate answers with its text (None: it does not answer)."""
        def run(tgt, script, data=None, **kw):
            asked.append((tgt, script))
            got = said[tgt.replace("core@", "").replace("-", "_")]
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

    def test_what_the_masters_say_is_one_question_a_machine_and_address(self):
        f = self.carried()
        asked = []
        a, b = self.masters(asked, crumble=self.KNOCK + "knock stranger 192.0.2.1 1 2 - -\nknock damson not-an-address 1 2 - -\nrubbish\n",
                            crumble_b=self.KNOCK.replace(str(self.NOW), str(self.NOW - 20)))
        with a, b:
            got = bootrelay.ask_dials(f)
            text, _err = self.unlock(f, "--addresses")
        self.assertEqual(got["asks"], [{"machine": "damson", "address": "198.51.33.20", "was": ["198.51.100.7"], "similar": True, "site": "",
                                        "first": self.NOW - 300, "last": self.NOW, "masters": ["crumble", "crumble-b"]}])
        self.assertEqual((got["allowed"], got["silent"]), ([], {}))
        self.assertEqual({s for _t, s in asked}, {"/usr/local/sbin/kiwi-relay-gate list"})
        self.assertIn("damson dials crumble, crumble-b from 198.51.33.20 (before: 198.51.100.7, the same range)", text)
        self.assertIn("--allow-address ADDRESS", text)

    def test_the_same_range_is_a_hint_and_never_for_a_machine_that_is_elsewhere(self):
        self.assertTrue(bootrelay.similar("198.51.33.20", "198.51.100.7"))
        self.assertFalse(bootrelay.similar("192.0.2.66", "198.51.100.7"))
        self.assertTrue(bootrelay.similar("2001:db8:1::5", "2001:db8:ffff::1"))
        self.assertFalse(bootrelay.similar("2001:db8:1::5", "198.51.100.7"))
        self.assertFalse(bootrelay.similar("", "198.51.100.7"))
        f = self.carried()
        x = bootrelay.dials(f, {"crumble": "knock damson 198.51.33.20 1 2 198.51.100.7 198.51.100.7\n"})["asks"][0]
        self.assertEqual((x["similar"], x["site"]), (False, "198.51.100.7"))
        self.assertIn("while its site is on the VPN from 198.51.100.7", bootrelay.dial_words(x))
        # its site's gateway carries its LAN out at the other master: no machine was taken away, nothing is said
        self.assertEqual(bootrelay.dials(f, {"crumble": "knock damson 203.0.113.20 1 2 198.51.100.7 198.51.100.7\n"})["asks"], [])

    def test_a_person_allows_one_address_on_every_master_it_dials(self):
        f = self.carried()
        allowed = "allowed damson 198.51.33.20 %d %d\n" % (self.NOW, self.NOW + 1800)
        asked = []
        a, b = self.masters(asked, crumble=allowed, crumble_b=KiwiError("damson does not dial from 198.51.33.20 now"))
        with a, b:
            self.assertEqual(bootrelay.allow(f.hosts["damson"], "198.51.33.20"), (["crumble"], self.NOW + 1800))
            _out, err = self.unlock(f, "damson", "--allow-address", "198.51.33.20")
        self.assertEqual({s for _t, s in asked}, {"/usr/local/sbin/kiwi-relay-gate allow damson 198.51.33.20"})
        self.assertIn("allowed on crumble until", _out + err)
        for bad in ("", "0.0.0.0/0", "*", "198.51.33.20; reboot", "home.example.org"):
            asked.clear()
            with a, b, self.assertRaisesRegex(KiwiError, "not an IP address"):
                bootrelay.allow(f.hosts["damson"], bad)
            self.assertEqual(asked, [])                                        # no master was asked
        with a, b, self.assertRaisesRegex(KiwiError, "dials no master"):
            bootrelay.allow(f.hosts["plain"], "198.51.33.20")
        a, b = self.masters(asked, crumble=KiwiError("damson does not dial from 198.51.33.20 now"), crumble_b=None)
        with a, b, self.assertRaisesRegex(KiwiError, "crumble: damson does not dial .*; crumble-b: crumble-b does not answer"):
            bootrelay.allow(f.hosts["damson"], "198.51.33.20")

    def status(self, f, said, reports=None):
        a, b = self.masters([], crumble=said, crumble_b=None)
        out = io.StringIO()
        with a, b, mock.patch.object(unlock, "waiting_place", lambda h, *x, **k: None), \
                mock.patch.object(unlock, "boot_key_unknown", lambda h, *x: None), contextlib.redirect_stdout(out):
            cli.main(["status", f.path, "damson", "--porcelain"] + (["--reports", reports] if reports else ["--direct"]))
        return json.loads(out.getvalue())["hosts"][0]

    def test_the_status_says_that_it_waits_at_a_new_address(self):
        f = self.carried()
        p = self.status(f, self.KNOCK)["problems"][0]
        self.assertEqual((p["key"], p["title"]), ("new-address", "New address"))
        self.assertIn("waiting for unlock at a new address: 198.51.33.20 (before: 198.51.100.7, the same range)", p["text"])
        self.assertEqual([x["address"] for x in p["dials"]], ["198.51.33.20"])
        self.assertIn("machine:new-address:{host}", [a.get("do") for a in p["actions"]])
        p = self.status(f, self.KNOCK.replace(" -\n", " 198.51.100.7\n"))["problems"][0]
        self.assertEqual(p["key"], "elsewhere")                                # its site is on the VPN: no Allow there
        self.assertNotIn("machine:new-address:{host}", [a.get("do") for a in p["actions"]])
        self.assertEqual(self.status(f, "")["problems"][0]["key"], "unreachable")

    def test_the_control_node_hears_it_from_the_masters_agent(self):
        f = self.carried()
        d = os.path.join(self.tmp, "reports")
        write(os.path.join(d, "crumble.txt"), "--- kiwi-facts ---\nnow=1\n" + self.KNOCK.replace("knock ", "boot_dial="))
        p = self.status(f, KiwiError("nobody logs in for it"), reports=d)["problems"][0]
        self.assertEqual((p["key"], p["dials"][0]["address"]), ("new-address", "198.51.33.20"))
        from kiwiserver import facts
        self.assertIn("sed 's/^/boot_dial=/' /run/kiwi-relay.knocks", facts.PROBE)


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
        self.assertLess(s.index("kiwi-relay 0644"), s.index('[ -z "$changed" ] || { update-initramfs -u'))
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
                                            "debian": {"encrypt": True}, "role": "node",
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

    def send(self, answers, results, tunnels=True):
        ran = []

        def runner(argv, input=None, capture_output=True, **kw):
            ran.append((argv, input))
            return mock.Mock(**dict({"stdout": b"", "stderr": b""}, **results.pop(0)))
        t = iter(range(0, 100000, 5))
        with mock.patch.object(remote, "_answers", lambda a, p=22, timeout=2: (a, int(p)) in answers), mock.patch("builtins.print"):
            return unlock.type_key(self.h, runner=runner, clock=lambda: next(t), sleep=lambda s: None, timeout=60, tunnels=tunnels), ran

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
