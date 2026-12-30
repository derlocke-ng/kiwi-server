"""The security baseline of a server (lib/kiwiserver/baseline.py, docs/design/debian-baseline.md;
backlog 35): what its firewall opens, per kind of machine, from the render; the ruleset (checked by nft where nft can
check here); the sysctl file; the role's baseline step, run with nft, systemctl and sshd stood in for and the
machine's files under a folder of the test (KS_BASELINE_ROOT): written and loaded only where it differs, old rules
kept when new ones do not load, SSH never shut out, `firewall: false` takes it away."""
import copy
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

from kiwi_test import checkout as setUpModule  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

import yaml  # noqa: E402

import test_golden  # noqa: E402
from kiwiserver import baseline, cli, clientagent, config, roles as rolesmod, sshport  # noqa: E402
from kiwiserver.toolchain import Toolchain  # noqa: E402


class TestWhatIsOpen(unittest.TestCase):
    """The golden fleet's machines on Debian, rendered as an apply renders them (cli.Renderer.script)."""

    @classmethod
    def setUpClass(cls):
        cls.g = test_golden.TestGolden("test_every_preset_matches_its_golden_output")
        cls.addClassCleanup(cls.g.doCleanups)
        cls.g.setUp()
        cls.addClassCleanup(cls.g.tearDown)
        fleet = copy.deepcopy(test_golden.FLEET)
        for name in ("m1", "sh3"):
            fleet["hosts"][name]["target"] = "debian"
        fleet["hosts"]["ubuntu"] = {"target": "ubuntu", "role": "bare"}
        fleet["hosts"]["plain"] = {"target": "debian", "role": "bare"}
        fleet["hosts"]["board"] = {"target": "armbian", "role": "bare", "armbian": {"board": "odroidn2"},
                                   "firewall": False, "admin": {"ssh_port": 2222}}
        fleet["hosts"]["ucore"] = {"role": "bare"}
        fleet["hosts"]["fcos"] = {"target": "coreos", "role": "bare"}
        fleet["hosts"]["ram"] = {"target": "coreos-ram", "role": "bare"}
        fleet["clients"] = {"desk": {"kind": "managed"}}
        path = os.path.join(cls.g.tmp, "fleet.yaml")
        with open(path, "w") as f:
            yaml.safe_dump(fleet, f, sort_keys=False)
        cls.fleet = config.Fleet.load(path)
        r = cli.Renderer(cls.fleet, cls.g.roles, os.path.join(cls.g.tmp, "out"), Toolchain(mode="native"), cls.g.ms)
        cls.out = {n: r.script(h) for n, h in cls.fleet.hosts.items()}

    def ports(self, name):
        return baseline.open_ports(self.fleet.hosts[name], self.out[name][1])

    def test_each_kind_of_machine_opens_ssh_and_what_its_modules_open(self):
        # the master: SSH and the WireGuard port; its DNS, Tor and proxy share the VPN server's network
        self.assertEqual(self.ports("gate"), [("tcp 22", "ssh"), ("udp 51820", "vpn-server")])
        # a LAN gateway: DNS and time for the LAN, DHCP through the relay, the proxy, SFTP
        self.assertEqual(self.ports("m1"), [("tcp 22", "ssh"), ("tcp 53", "dns"), ("udp 53", "dns"), ("udp 123", "dns"),
                                            ("udp 67", "dhcp-relay"), ("tcp 80", "reverse-proxy"),
                                            ("tcp 443", "reverse-proxy"), ("tcp 2224", "sftp")])
        # a cloud node: the direct connections to the machines at its site, the proxy and Nextcloud Talk's TURN port
        self.assertEqual(self.ports("sh3"), [("tcp 22", "ssh"), ("udp 51830", "mesh"), ("tcp 80", "reverse-proxy"), ("tcp 443", "reverse-proxy"),
                                             ("tcp 3478", "cloud"), ("udp 3478", "cloud")])
        # a bare machine: SSH, at its own port
        self.assertEqual(self.ports("plain"), [("tcp 22", "ssh")])
        self.assertEqual(self.ports("board"), [("tcp 2222", "ssh")])
        # the same list kiwi-stack opens in firewalld and ufw (KS_STACK_PORTS), nothing more
        for name in ("gate", "m1", "sh3"):
            opened = {"%s/%s" % (w.split()[1], w.split()[0]) for w, who in self.ports(name) if who != "ssh"}
            self.assertEqual(opened, set(self.out[name][1].ports), name)

    def test_the_rules_name_the_module_and_trust_the_stack_network(self):
        m1 = baseline.ruleset(self.fleet.hosts["m1"], self.out["m1"][1], ssh_ports=[22])
        self.assertIn('udp dport 67 accept comment "dhcp-relay"', m1)
        self.assertIn('tcp dport { 80, 443 } accept comment "reverse-proxy"', m1)
        self.assertIn('udp dport { 53, 123 } accept comment "dns"', m1)
        # the stack's bridge (podman's podmanN, docker's name from the compose file) and every container network
        self.assertIn('iifname { "podman*", "cni-podman*", "docker0", "knet-node" } accept', m1)
        gate = baseline.ruleset(self.fleet.hosts["gate"], self.out["gate"][1], ssh_ports=[22])
        self.assertIn('"knet-master"', gate)

    def test_the_master_with_fail2ban_has_no_second_ssh_guard(self):
        gate = baseline.ruleset(self.fleet.hosts["gate"], self.out["gate"][1])
        self.assertNotIn("ssh_new4", gate)
        for name in ("m1", "sh3", "plain"):
            text = baseline.ruleset(self.fleet.hosts[name], self.out[name][1])
            self.assertIn("update @ssh_new4 { ip saddr limit rate over 20/minute burst 20 packets } drop", text, name)
            # the guard comes before SSH is accepted, after the containers and the VPN (never limited)
            self.assertLess(text.index("iifname {"), text.index("@ssh_new4 {"), name)
            self.assertLess(text.index("@ssh_new6 {"), text.index('tcp dport @ssh_ports accept comment "ssh"'), name)

    def test_fedora_coreos_gets_the_firewall_and_guard_also_in_ram(self):
        """It ships no firewall (backlog 157): everything that listened there was open to its LAN."""
        for name in ("fcos", "min", "ram"):            # with apps and without
            s = self.out[name][0]
            self.assertIn("KS_BASELINE_NFT=$'# kiwi-server: what may reach", s)
            self.assertIn("KS_BASELINE_FIREWALL=1", s)
            self.assertIn("update @ssh_new4", s)
            self.assertIn("update @ssh_new6", s)
            self.assertIn("KS_BASELINE_SYSCTL=$'# kiwi-server: the sysctl baseline", s)
            self.assertTrue(s.endswith('ks_main "$@"\nks_update_window\nks_os_updates\nks_baseline\n'))
            self.assertEqual(subprocess.run(["bash", "-n"], input=s, capture_output=True, text=True).returncode, 0)
        self.assertIn("KS_BASELINE_OPEN='udp:51830 tcp:80 tcp:443'", self.out["min"][0])

    def test_the_role_script_carries_it_on_debian_and_armbian(self):
        for name in ("gate", "m1", "plain", "board", "ubuntu"):
            s = self.out[name][0]
            self.assertTrue(s.endswith('if [[ ${1:-} == --window ]]; then ks_update_window; ks_os_updates; ks_baseline; exit 0; fi\n'
                                       'ks_main "$@"\nks_update_window\nks_os_updates\nks_baseline\n'), name)
            self.assertIn("KS_BASELINE_NFT=$'# kiwi-server: what may reach", s)
            self.assertIn("KS_BASELINE_SYSCTL=$'# kiwi-server: the sysctl baseline", s)
            r = subprocess.run(["bash", "-n"], input=s, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("KS_BASELINE_FIREWALL=1", self.out["plain"][0])
        self.assertIn("KS_BASELINE_FIREWALL=0", self.out["board"][0])
        self.assertIn("KS_BASELINE_SSH='2222'", self.out["board"][0])
        self.assertIn("KS_BASELINE_OPEN='tcp:53 udp:53 udp:123 udp:67 tcp:80 tcp:443 tcp:2224'", self.out["m1"][0])

    def test_ucore_gets_sysctl_and_keeps_firewalld_without_the_ssh_guard(self):
        s = self.out["ucore"][0]
        self.assertIn("KS_BASELINE_SYSCTL=$'# kiwi-server: the sysctl baseline", s)
        self.assertNotIn("KS_BASELINE_NFT", s)
        self.assertNotIn("ks_baseline_firewall", s)
        self.assertNotIn("ssh_new4", s)
        self.assertNotIn("ssh_new6", s)
        self.assertIn("KS_BASELINE_PORTS=''\n", s)
        self.assertEqual(subprocess.run(["bash", "-n"], input=s, capture_output=True, text=True).returncode, 0)

    def test_a_managed_desktop_gets_none_of_the_servers_baseline(self):
        # A desktop is a client with a profile, never a host with a role.
        self.assertNotIn("desk", self.out)
        managed = clientagent.managed_of(clientagent.names(self.fleet)["desk"], "https://accounts.home")
        profile = clientagent.profile(self.fleet, "desk", managed=managed).decode()
        self.assertIn("kind managed\n", profile)
        for text in (profile, clientagent.SCRIPT):
            for part in (baseline.SYSCTL_PATH, baseline.NFT_PATH, "ks_baseline", "ssh_new4", "ssh_new6"):
                self.assertNotIn(part, text)

    def test_firewall_false_is_a_small_step_and_a_change_of_what_the_network_says(self):
        h = self.fleet.hosts["plain"]
        role = self.g.roles[h.role]
        on = rolesmod.render_script(h, role, "V")
        h.cfg["firewall"] = False
        try:
            off = rolesmod.render_script(h, role, "V")
        finally:
            h.cfg.pop("firewall")
        self.assertIn("KS_BASELINE_FIREWALL=0", off)
        self.assertEqual(cli._system_print(on), cli._system_print(off))
        self.assertNotEqual(rolesmod.data_print_of(on), rolesmod.data_print_of(off))

    def test_a_port_is_a_number_and_a_protocol(self):
        self.assertEqual(baseline.port_problems(["8123/tcp", "5000-5010/udp"]) + baseline.port_problems([]) + baseline.port_problems(None), [])
        self.assertEqual(len(baseline.port_problems(["8123", "99999/tcp", "tcp/80", "9-8/udp", 80])), 5)
        self.assertEqual(len(baseline.port_problems("8123/tcp")), 1)
        h = self.fleet.hosts["plain"]
        was = h.cfg.get("open_ports")
        h.cfg["open_ports"] = ["8123"]
        try:
            self.assertIn("plain: open_ports: '8123' is no port: like 8123/tcp, or 5000-5010/udp for several", h.validate(self.g.roles))
            # a change of it is a small step, and a change of what the network says
            role = self.g.roles[h.role]
            h.cfg["open_ports"] = []
            none = rolesmod.render_script(h, role, "V")
            h.cfg["open_ports"] = ["8123/tcp"]
            one = rolesmod.render_script(h, role, "V")
            self.assertEqual(cli._system_print(none), cli._system_print(one))
            self.assertNotEqual(rolesmod.data_print_of(none), rolesmod.data_print_of(one))
        finally:
            h.cfg["open_ports"] = was

    def test_the_setting_is_true_or_false(self):
        h = self.fleet.hosts["board"]
        self.assertEqual([e for e in h.validate(self.g.roles) if "firewall" in e], [])
        h.overrides["firewall"] = "no"
        h.cfg["firewall"] = "no"
        try:
            self.assertIn("board: firewall must be true or false (got 'no')", h.validate(self.g.roles))
        finally:
            h.overrides["firewall"] = h.cfg["firewall"] = False


class TestRuleset(unittest.TestCase):
    def host(self, target="debian", **cfg):
        return types.SimpleNamespace(target=target, hostname="lime.home", admin={"ssh_port": cfg.pop("ssh_port", 22)},
                                     cfg={"network": {"dhcp": True}, **cfg})

    def bundle(self, ports, modules, owners=None):
        return types.SimpleNamespace(ports=ports, modules=modules, port_modules=owners or {}, compose={})

    def test_ranges_vrrp_the_mesh_and_what_is_no_port(self):
        b = self.bundle(["3478/udp", "49152-49200/udp", "80/tcp", "22/tcp", "bogus", "70000/tcp", "9-8/udp"],
                        ["turn", "vip", "mesh", "reverse-proxy"], {"3478/udp": "turn", "49152-49200/udp": "turn"})
        self.assertEqual(baseline.open_ports(self.host(), b), [
            ("tcp 22", "ssh"), ("udp 3478", "turn"), ("udp 49152-49200", "turn"), ("tcp 80", "reverse-proxy"), ("vrrp", "vip")])
        text = baseline.ruleset(self.host(), b, ssh_ports=[22])
        self.assertIn('udp dport { 3478, 49152-49200 } accept comment "turn"', text)
        self.assertIn('        ip protocol 112 accept comment "vip (VRRP)"', text.splitlines())        # (no fixed address: its LAN is not known)
        text2 = baseline.ruleset(self.host(network={"dhcp": False, "address": "192.168.1.64/24"}), b, ssh_ports=[22])
        self.assertIn('        ip saddr 192.168.1.0/24 ip protocol 112 accept comment "vip (VRRP)"', text2.splitlines())
        r = self.nft_check(text2)
        self.assertTrue(r is None or r.returncode == 0, r and r.stderr)
        self.assertIn('"kiwi-mesh-*"', text)
        self.assertNotIn("bogus", text)
        self.assertNotIn("70000", text)

    def test_a_tang_host_gives_its_lists_to_its_lan(self):
        """Port 7591 was closed on every Tang host: one that started while the control node was away got no list from the others."""
        b = self.bundle(["7500/tcp"], ["tang"], {"7500/tcp": "tang"})
        lan = {"dhcp": False, "address": "192.168.1.64/24"}
        self.assertIn(" tcp dport 7591 accept ", baseline.ruleset(self.host(network=lan), b, ssh_ports=[22]))
        line = '        ip saddr 192.168.1.0/24 tcp dport 7591 accept comment "%s"' % baseline.LISTS
        self.assertIn(line, baseline.ruleset(self.host(network=lan), b, ssh_ports=[22]).splitlines())
        r = self.nft_check(baseline.ruleset(self.host(network=lan), b, ssh_ports=[22]))
        self.assertTrue(r is None or r.returncode == 0, r and r.stderr)
        self.assertIn("KS_BASELINE_OPEN='tcp:7500 tcp:7591'", rolesmod.baseline_setting_lines(self.host(network=lan), b))
        self.assertIn("KS_BASELINE_PORTS='7591/tcp'", rolesmod.baseline_setting_lines(self.host("ucore", network=lan), b))
        # no fixed address: no other Tang host asks it (tangkeys.peers); and no Tang server, no port
        for host, bundle in ((self.host(network={"dhcp": True}), b), (self.host(network=lan), self.bundle([], ["dns"]))):
            self.assertNotIn("7591", baseline.ruleset(host, bundle, ssh_ports=[22]))

    def test_its_shape(self):
        text = baseline.ruleset(self.host(ssh_port=2222), None)
        # one table, replaced in one transaction; SSH ports left for the step
        self.assertTrue(text.startswith("# kiwi-server: what may reach lime.home"))
        self.assertIn("\ntable inet kiwi\ndelete table inet kiwi\ntable inet kiwi {\n", text)
        self.assertIn("elements = { %s }" % baseline.SSH_PORTS, text)
        self.assertIn("type filter hook input priority filter; policy drop;", text)
        # forwarding is podman's, docker's and the gateway's: no forward chain, no output chain
        self.assertNotIn("hook forward", text)
        self.assertNotIn("hook output", text)
        self.assertNotIn("hook prerouting", text)
        # what keeps it reachable comes first: loopback, answers, ICMP, its own address
        order = ['iif "lo" accept', "ct state established,related accept", "icmp type {", "icmpv6 type {",
                 "udp sport 67 udp dport 68 accept", 'tcp dport @ssh_ports accept comment "ssh"', 'counter comment "dropped']
        self.assertEqual([text.index(x) for x in order], sorted(text.index(x) for x in order))
        self.assertIn("nd-neighbor-solicit", text)
        self.assertIn("packet-too-big", text)
        self.assertEqual(baseline.ruleset(self.host(), None, ssh_ports=[2222, 22, 22]).count("elements = { 22, 2222 }"), 1)

    def nft_check(self, text):
        """nft's own check of a ruleset (nft -c), in a network namespace of its own: no rule of this computer's
        is touched. None where it cannot be done here (no nft, no namespaces for this user)."""
        nft = shutil.which("nft")
        if not nft:
            return None
        tmp = tempfile.mkdtemp(prefix="kiwi-nft-")
        self.addCleanup(shutil.rmtree, tmp, True)
        probe, path = os.path.join(tmp, "probe.nft"), os.path.join(tmp, "kiwi.nft")
        with open(probe, "w") as f:
            f.write("table inet kiwi_probe {\n}\n")
        with open(path, "w") as f:
            f.write(text)
        for cmd in ([nft, "-c", "-f"], ["unshare", "-rn", nft, "-c", "-f"]):
            try:
                ok = subprocess.run(cmd + [probe], capture_output=True, text=True, timeout=20).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                continue
            if ok:
                return subprocess.run(cmd + [path], capture_output=True, text=True, timeout=20)
        return None

    def test_nft_takes_it(self):
        b = self.bundle(["3478/udp", "49152-49200/udp", "80/tcp", "443/tcp", "53/udp"], ["turn", "vip", "mesh", "reverse-proxy", "dns"],
                        {"3478/udp": "turn", "49152-49200/udp": "turn", "53/udp": "dns"})
        b.compose = {"networks": {"knet-node": {"driver_opts": {"com.docker.network.bridge.name": "knet-node"}}}}
        texts = [baseline.ruleset(self.host(), b, ssh_ports=[22, 2222]),
                 baseline.ruleset(self.host(), types.SimpleNamespace(ports=[], modules=["fail2ban"], compose={}), ssh_ports=[22]),
                 baseline.ruleset(self.host(), None, ssh_ports=[22])]
        for text in texts:
            r = self.nft_check(text)
            if r is None:
                self.skipTest("nft cannot check a ruleset here (no nft, or no network namespace for this user)")
            self.assertEqual(r.returncode, 0, r.stderr + text)


class TestSysctl(unittest.TestCase):
    def test_conservative_values_each_explained(self):
        text = baseline.SYSCTL
        values = dict(ln.split(" = ") for ln in text.splitlines() if ln and not ln.startswith("#"))
        self.assertEqual(values["net.ipv4.conf.all.rp_filter"], "2")           # loose: never strict
        self.assertEqual(values["net.ipv4.conf.default.rp_filter"], "2")
        self.assertEqual(values["net.ipv4.tcp_syncookies"], "1")
        self.assertEqual(values["net.ipv4.icmp_echo_ignore_broadcasts"], "1")
        self.assertEqual(values["net.ipv4.conf.*.accept_redirects"], "0")
        self.assertEqual(values["net.ipv6.conf.*.accept_redirects"], "0")
        self.assertEqual(values["net.ipv4.conf.*.secure_redirects"], "0")
        self.assertNotIn("log_martians", text)
        self.assertEqual(values["net.ipv4.conf.*.send_redirects"], "0")
        self.assertEqual(values["kernel.kptr_restrict"], "1")
        self.assertEqual(values["kernel.dmesg_restrict"], "1")
        for k in ("hardlinks", "symlinks", "fifos"):
            self.assertEqual(values["fs.protected_" + k], "1")
        self.assertEqual(values["fs.protected_regular"], "2")
        # forwarding is podman's, docker's and the gateway's to set
        self.assertFalse([k for k in values if "forward" in k])
        # every value, or the lines of one value, has one comment line right above it
        lines = text.splitlines()
        for i, ln in enumerate(lines):
            if ln and not ln.startswith("#"):
                above = next(x for x in reversed(lines[:i]) if " = " not in x)
                self.assertTrue(above.startswith("# "), ln)


STUBS = r'''
nft() {
    echo "nft $*"
    case $1 in
        list) [[ -f $T/loaded ]] ;;
        -c) [[ ! -f $T/nft-refuses ]] ;;
        -f) [[ ! -f $T/nft-refuses ]] && cp "$2" "$T/loaded" ;;
        delete) rm -f "$T/loaded" ;;
    esac
}
systemctl() {
    echo "systemctl $*"
    case $1 in
        is-active) [[ -f $T/firewalld ]] ;;
        is-enabled) [[ -f $T/enabled ]] ;;
        enable) : > "$T/enabled" ;;
        disable) rm -f "$T/enabled" ;;
    esac
}
ufw() { if [[ -f $T/ufw ]]; then echo 'Status: active'; else echo 'Status: inactive'; fi; }
sshd() { [[ -f $T/sshd-ports ]] && sed 's/^/port /' "$T/sshd-ports"; }
ss() { [[ -f $T/listening ]] && cat "$T/listening"; }
loader() { echo "sysctl-load $*"; }
firewall-cmd() { echo "fw $*"; [[ ! -f $T/fw-refuses ]]; }
ks_say() { echo "say $*"; }
ks_warn() { echo "warn $*"; }
ks_apt() { echo "ks_apt $*"; return 1; }
ks_detect_os() { echo debian; }
'''


class TestTheStep(unittest.TestCase):
    """The baseline step as the role script has it (roles.baseline_lines), in bash."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-baseline-step-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "root")
        self.t = os.path.join(self.tmp, "t")
        os.makedirs(self.root)
        os.makedirs(self.t)
        self.roles = rolesmod.discover()

    def script(self, **cfg):
        d = {"target": "debian", "role": "bare", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
             "admin": {"user": "kiwi", "password": "pw", "ssh_keys": [test_golden.KEY]}}
        f = config.Fleet(os.path.join(self.tmp, "fleet.yaml"), {"defaults": d, "hosts": {"lime": cfg}})
        h = f.hosts["lime"]
        rolesmod.resolve_settings(self.roles[h.role], h, None)
        return rolesmod.render_script(h, self.roles[h.role], "V")

    def step(self, script):
        values = [ln for ln in script.splitlines() if ln.startswith("KS_BASELINE_")]
        fn = script[script.index("ks_baseline() {"):script.index("# ---- data disks (fleet.yaml mounts)")]
        sh = ("set -euo pipefail\nT=%s\n" % shlex.quote(self.t) + STUBS + "\n".join(values) + "\n" + fn +
              "KS_BASELINE_ROOT=%s\nKS_SYSCTL_TOOL=loader\nks_baseline\n" % shlex.quote(self.root))
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()

    def read(self, path):
        with open(self.root + path) as f:
            return f.read()

    def touch(self, name, text=""):
        with open(os.path.join(self.t, name), "w") as f:
            f.write(text)

    def test_every_server_writes_and_loads_its_sysctl_file(self):
        for target in ("debian", "armbian", "coreos", "coreos-ram", "ucore", "ubuntu"):
            with self.subTest(target=target):
                self.root = os.path.join(self.tmp, target)
                s = self.script(target=target)
                self.assertTrue(s.endswith('if [[ ${1:-} == --window ]]; then ks_update_window; ks_os_updates; ks_baseline; exit 0; fi\n'
                                           'ks_main "$@"\nks_update_window\nks_os_updates\nks_baseline\n'))
                said = self.step(s)
                self.assertIn("sysctl-load %s/etc/sysctl.d/60-kiwi-baseline.conf" % self.root, said)
                self.assertEqual(self.read(baseline.SYSCTL_PATH), baseline.SYSCTL)
                self.assertFalse(any(x.startswith("sysctl-load ") for x in self.step(s)))

    def test_written_and_loaded_once_then_left_alone(self):
        s = self.script()
        said = self.step(s)
        nft = [x for x in said if x.startswith("nft ")]
        self.assertEqual([x.split()[1] for x in nft], ["-c", "-f"])     # checked, then loaded
        self.assertIn("sysctl-load %s%s" % (self.root, baseline.SYSCTL_PATH), said)
        self.assertEqual(self.read(baseline.SYSCTL_PATH), baseline.SYSCTL)
        rules = self.read(baseline.NFT_PATH)
        self.assertIn("elements = { 22 }", rules)            # sshd said nothing: 22 beside the network's port
        self.assertNotIn(baseline.SSH_PORTS, rules)
        unit = self.read("/etc/systemd/system/" + baseline.UNIT)
        self.assertIn("ExecStart=nft -f %s\n" % baseline.NFT_PATH, unit)
        self.assertIn("After=nftables.service", unit)
        self.assertIn("systemctl enable -q %s" % baseline.UNIT, said)
        self.assertIn("say its firewall as the network sets it now: SSH on 22, and what its apps need (nftables table kiwi)", said)
        # again, nothing differs: nothing is written, nothing loaded, systemd only asked
        again = self.step(s)
        self.assertEqual(again, ["systemctl is-active -q firewalld", "systemctl is-enabled -q %s" % baseline.UNIT])
        # the table gone (Debian's nftables.service, a person's flush): loaded again from the same file
        os.remove(os.path.join(self.t, "loaded"))
        self.assertIn("nft -f %s%s.kiwi-new" % (self.root, baseline.NFT_PATH), self.step(s))

    def test_ssh_is_never_shut_out(self):
        # the network's port, and every port sshd listens on now (a move under way)
        self.touch("sshd-ports", "22\n2222\n")
        self.step(self.script(admin={"ssh_port": 2222}))
        self.assertIn("elements = { 22, 2222 }", self.read(baseline.NFT_PATH))
        self.touch("sshd-ports", "2222\n")
        self.step(self.script(admin={"ssh_port": 2222}))
        self.assertIn("elements = { 2222 }", self.read(baseline.NFT_PATH))
        # and the mover tells the loaded table of a new port at once
        self.assertIn('nft add element inet kiwi ssh_ports "{ $port }"', sshport._SCRIPT)

    def test_rules_that_do_not_load_leave_the_ones_it_had(self):
        self.step(self.script())
        before = self.read(baseline.NFT_PATH)
        self.touch("nft-refuses")
        said = self.step(self.script(admin={"ssh_port": 2200}))
        self.assertTrue([x for x in said if x.startswith("warn its firewall's new rules do not load")], said)
        self.assertNotIn("nft -f %s%s.kiwi-new" % (self.root, baseline.NFT_PATH), said)
        self.assertEqual(self.read(baseline.NFT_PATH), before)
        self.assertFalse(os.path.exists(self.root + baseline.NFT_PATH + ".kiwi-new"))

    def test_off_takes_it_away_and_another_firewall_keeps_it_off(self):
        self.step(self.script())
        said = self.step(self.script(firewall=False))
        self.assertIn("nft delete table inet kiwi", said)
        self.assertIn("systemctl disable -q %s" % baseline.UNIT, said)
        self.assertIn("say its firewall from the network is gone (firewall: false in its settings)", said)
        self.assertFalse(os.path.exists(self.root + baseline.NFT_PATH))
        self.assertFalse(os.path.exists(self.root + "/etc/systemd/system/" + baseline.UNIT))
        self.assertTrue(os.path.exists(self.root + baseline.SYSCTL_PATH))      # (the sysctl baseline stays)
        self.assertEqual([x for x in self.step(self.script(firewall=False)) if not x.startswith("systemctl is-")], [])
        # firewalld running on it: the same
        self.step(self.script())
        self.touch("firewalld")
        self.assertIn("say its firewall from the network is gone (firewalld keeps it)", self.step(self.script()))

    def test_ubuntu_respects_active_ufw(self):
        script = self.script(target="ubuntu")
        self.step(script)
        self.touch("ufw")
        said = self.step(script)
        self.assertIn("nft delete table inet kiwi", said)
        self.assertIn("say its firewall from the network is gone (ufw keeps it)", said)
        self.assertTrue(os.path.exists(self.root + baseline.SYSCTL_PATH))

    def test_no_nft_and_none_to_install_is_a_warning(self):
        s = self.script()
        values = [ln for ln in s.splitlines() if ln.startswith("KS_BASELINE_")]
        fn = s[s.index("ks_baseline() {"):]
        fn = fn[:fn.index("\n}\n", fn.index("ks_baseline_closed() {")) + 3]
        sh = ("set -euo pipefail\nT=%s\n" % shlex.quote(self.t) + STUBS.replace("nft() {", "unused_nft() {") +
              "\n".join(values) + "\n" + fn + "PATH=/nowhere\nKS_BASELINE_ROOT=%s\nKS_SYSCTL_TOOL=loader\nks_baseline\necho done\n"
              % shlex.quote(self.root))
        r = subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ks_apt nftables", r.stdout)
        self.assertIn("warn no nft here, and nftables did not install", r.stdout)
        self.assertTrue(r.stdout.rstrip().endswith("done"))

    LISTENING = [
        'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
        'tcp LISTEN 0 128 [::]:8123 [::]:* users:(("python3",pid=2,fd=3))',
        'tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=4,fd=3))',
        'tcp LISTEN 0 128 [::1]:631 [::]:* users:(("cupsd",pid=4,fd=4))',
        'tcp LISTEN 0 128 [::ffff:127.0.0.1]:9000 *:* users:(("java",pid=9,fd=4))',
        'tcp LISTEN 0 128 0.0.0.0:111 0.0.0.0:* users:(("rpcbind",pid=7,fd=3),("systemd",pid=1,fd=40))',
        'tcp LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:* users:(("systemd-resolve",pid=8,fd=13))',
        'udp UNCONN 0 0 [::]:5355 [::]:* users:(("systemd-resolve",pid=8,fd=14))',
        'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("conmon",pid=3,fd=3))',
        'udp UNCONN 0 0 0.0.0.0:51821 0.0.0.0:*',
        'udp UNCONN 0 0 0.0.0.0:40123 0.0.0.0:* users:(("avahi-daemon",pid=6,fd=4))',
        'udp UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:* users:(("dhclient",pid=5,fd=3))',
        'udp UNCONN 0 0 *:5353 *:* users:(("avahi-daemon",pid=6,fd=3))']

    def test_what_listened_before_its_firewall_stays_open(self):
        """A board a person adopted runs services of its own: the first apply with a firewall shuts none of them out.
        Not among them: what listens for the machine itself only, WireGuard in the kernel, NFS's rpcbind, a container's
        placeholder, a program's own questions."""
        self.touch("listening", "\n".join(self.LISTENING + [""]))
        said = self.step(self.script())
        self.assertEqual(self.read(baseline.OWN_PATH).split(), ["tcp:8123", "udp:5353"])
        rules = self.read(baseline.NFT_PATH)
        self.assertIn('        tcp dport 8123 accept comment "listened here before its firewall"\n', rules)
        self.assertIn('        udp dport 5353 accept comment "listened here before its firewall"\n', rules)
        self.assertLess(rules.index("udp dport 5353"), rules.index('counter comment "dropped'))
        self.assertNotIn("OWN_PORTS", rules)
        self.assertIn("say its firewall leaves open what listened here before it: tcp 8123, udp 5353", said)
        self.assertFalse([x for x in said if x.startswith("warn ")], said)
        # a service that only rests while an apply runs keeps its port: the list is made once, nothing is loaded again
        self.touch("listening", "")
        self.assertEqual([x for x in self.step(self.script()) if not x.startswith("systemctl is-")], [])

    def test_the_ports_its_settings_open(self):
        """A service of a person's own, put on it after its firewall came on (backlog 110)."""
        self.step(self.script())
        self.touch("listening", "\n".join(self.LISTENING + [""]))
        said = self.step(self.script(open_ports=["8123/tcp", "5000-5010/udp", "8123/tcp"]))
        rules = self.read(baseline.NFT_PATH)
        self.assertIn('        tcp dport 8123 accept comment "open_ports in its settings"\n', rules)
        self.assertIn('        udp dport 5000-5010 accept comment "open_ports in its settings"\n', rules)
        self.assertEqual(rules.count("8123"), 1)
        self.assertIn("warn these listen here for the network, and its firewall keeps them closed: udp 5353 "
                      "(Open ports in its settings opens them)", said)
        self.assertNotIn("8123", (self.step(self.script()), self.read(baseline.NFT_PATH))[1])       # off the list: closed again

    def test_on_ucore_they_go_into_firewalld(self):
        def step(**cfg):
            return [ln for ln in self.step(self.script(target="ucore", **cfg)) if not ln.startswith("systemctl")]
        self.touch("firewalld")
        self.assertIn("sysctl-load %s%s" % (self.root, baseline.SYSCTL_PATH), step())
        self.assertEqual(step(), [])                                                # nothing named: nothing asked
        self.assertEqual(step(open_ports=["8123/tcp", "5000-5010/udp"]), [
            "fw -q --permanent --add-port=8123/tcp", "fw -q --add-port=8123/tcp", "say its firewall opens 8123/tcp, as its settings say",
            "fw -q --permanent --add-port=5000-5010/udp", "fw -q --add-port=5000-5010/udp", "say its firewall opens 5000-5010/udp, as its settings say"])
        self.assertEqual(step(open_ports=["8123/tcp", "5000-5010/udp"]), [])        # once
        self.assertEqual(step(open_ports=["5000-5010/udp"]), [
            "fw -q --permanent --remove-port=8123/tcp", "fw -q --remove-port=8123/tcp",
            "say its firewall closes 8123/tcp again: its settings no longer open it"])
        self.touch("fw-refuses")
        self.assertIn("warn firewalld did not open 81/tcp", step(open_ports=["5000-5010/udp", "81/tcp"]))
        os.remove(os.path.join(self.t, "fw-refuses"))
        self.assertEqual(self.read("/etc/kiwi-server/firewall.ports"), "5000-5010/udp\n")
        step()
        self.assertFalse(os.path.exists(self.root + "/etc/kiwi-server/firewall.ports"))

    def test_what_comes_later_stays_closed_and_is_said(self):
        self.step(self.script())
        self.assertFalse(os.path.exists(self.root + baseline.OWN_PATH))
        self.assertNotIn("OWN_PORTS", self.read(baseline.NFT_PATH))
        self.touch("listening", "\n".join(self.LISTENING + [""]))
        said = self.step(self.script(admin={"ssh_port": 2200}))        # (its rules change)
        self.assertIn("warn these listen here for the network, and its firewall keeps them closed: tcp 8123, udp 5353 "
                      "(Open ports in its settings opens them)", said)
        # off and on again: what listens now stays open
        self.step(self.script(firewall=False))
        self.step(self.script())
        self.assertEqual(self.read(baseline.OWN_PATH).split(), ["tcp:8123", "udp:5353"])
        # and off takes the list away with the rest
        self.step(self.script(firewall=False))
        self.assertFalse(os.path.exists(self.root + baseline.OWN_PATH))

    def test_a_list_changed_by_hand_puts_nothing_else_into_the_rules(self):
        self.step(self.script())
        with open(self.root + baseline.OWN_PATH, "w") as f:
            f.write("tcp:8123\nudp:5353 accept; drop\nnonsense\n")
        self.step(self.script())
        rules = self.read(baseline.NFT_PATH)
        self.assertIn("tcp dport 8123 accept", rules)
        self.assertNotIn("5353", rules)


if __name__ == "__main__":
    unittest.main()
