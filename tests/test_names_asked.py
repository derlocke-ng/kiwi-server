"""Machines ask the network's DNS servers for its names (docs/design/names.md, "What a machine and a part ask"; backlog 4,
step 3's PR 6, 18 Dec 2026). Once a machine's agent holds the zone, its render says whom it asks (KS_STACK_NAMES_ASK:
zone.asks), its containers ask the same servers, and its hosts block keeps the control node's names and its own
(zone.kept). kiwi-stack sets systemd-resolved up with them before the block shrinks (lib.sh ks_stack_hosts); where it
cannot, the block stays. A machine whose agent holds no zone renders as before, and a changed name elsewhere does not
render a moved machine again (Renderer.names_print)."""
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
from test_kiwiserver import Base, have, write  # noqa: E402

from kiwiserver import cli, config, control as controlmod, names, roles as rolesmod, util, zone  # noqa: E402

LIB = os.path.join(HERE, "..", "roles", "common", "lib.sh")
STACK = os.path.join(HERE, "..", "roles", "common", "kiwi-stack")
BEGIN, END = "# >>> kiwi-server fleet names >>>", "# <<< kiwi-server fleet names <<<"


def node(ip, mods, **more):
    return dict({"vpn_ip": ip, "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": mods}, **more)


class TestMachinesAsk(Base):
    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        self.reports = os.path.join(self.tmp, "reports")

    def network(self, two=False, **change):
        """A master; at home the site's gateway m1, the control node ctl and quince, all with a fixed LAN address, and
        lychee on DHCP; papaya at the office, which has no gateway. two: a second master in use."""
        hosts = {
            "gate": {"role": "master", "network": {"dhcp": True}, "master": self.master()},
            "m1": {"role": "node", "network": {"address": "192.168.1.6/24"}, "node": self.node_gw()},
            "ctl": {"role": "node", "network": {"address": "192.168.1.5/24"},
                    "node": node("10.8.0.5", ["vpn-client", "reverse-proxy", "control"])},
            "quince": {"role": "node", "network": {"address": "192.168.1.40/24"},
                       "node": node("10.8.0.40", ["vpn-client", "reverse-proxy", "vault"])},
            "lychee": {"role": "node", "network": {"dhcp": True}, "node": node("10.8.0.61", ["vpn-client", "reverse-proxy"])},
            "papaya": {"role": "node", "network": {"address": "192.168.2.30/24", "site": "office"},
                       "node": node("10.8.0.30", ["vpn-client", "reverse-proxy"])}}
        if two:
            hosts["gate-b"] = {"role": "master", "network": {"dhcp": True}, "master": self.master(mesh_subnet="10.9.0.0/16")}
        for name, block in change.items():
            hosts[name] = dict(hosts[name], **block)
        d = self.base_defaults(network={"dhcp": False, "gateway": "192.168.1.1"}, master={"mesh_subnet": "10.8.0.0/16"})
        return config.Fleet.load(self.fleet({"defaults": d, "hosts": hosts}).path)

    def holding(self, *names):
        """The control node's reports of its agents (KIWI_AGENT_REPORTS): each of `names` holds a zone, the others report
        without one."""
        for n in ("gate", "gate-b", "m1", "ctl", "quince", "lychee", "papaya"):
            write(os.path.join(self.reports, n + ".txt"),
                  "facts\nkiwi-engine agent 5\n" + ("kiwi-engine names %s\n" % ("ab" * 32) if n in names else ""))
        return mock.patch.dict(os.environ, {zone.REPORTS: self.reports})

    def rendered(self, f, name):
        """(role script, stack, stack.sh) of a machine, from a renderer of its own."""
        h = f.hosts[name]
        script, b = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms).script(h)
        return script, b, rolesmod.stack_manifest(h, self.roles[h.role], "VERSION", b)

    @staticmethod
    def dns(b):
        """{container: the DNS servers its compose entry names} of the containers that name any."""
        return {k: v["dns"] for k, v in b.compose["services"].items() if (v or {}).get("dns")}

    # ---- the render ------------------------------------------------------------------------------------------------

    def test_a_machine_whose_agent_holds_no_zone_renders_as_before(self):
        """No reports (an apply from a computer), a report without a zone, or every other machine moved: the same role
        script, stack and stack.sh, byte for byte, with every name in its hosts block and no line about asking."""
        f = self.network(two=True)
        names = ("gate", "gate-b", "m1", "ctl", "quince", "lychee", "papaya")
        with mock.patch.dict(os.environ, {zone.REPORTS: ""}):
            before = {n: self.rendered(f, n) for n in names}
        records = cli.Renderer(f, self.roles, None, None, self.ms).dns_records()
        for n in names:
            script, b, sh = before[n]
            self.assertEqual(b.names_ask, "")
            self.assertNotIn("\nKS_STACK_NAMES_ASK=", script + sh)
            self.assertEqual(sorted(x for _a, x in b.hosts), sorted(x for _a, x in records), n)
            for others in ((), [x for x in names if x != n]):
                with self.holding(*others):
                    again = self.rendered(f, n)
                self.assertEqual((again[0], again[2]), (script, sh), n)
                self.assertEqual((again[1].hosts, again[1].compose), (b.hosts, b.compose), n)

    def test_a_machine_that_holds_the_zone_asks_and_keeps_the_control_nodes_names_and_its_own(self):
        f = self.network()
        names = ("gate", "m1", "ctl", "quince", "lychee", "papaya")
        with self.holding():
            before = {n: self.rendered(f, n) for n in names}
        with self.holding(*names):
            after = {n: self.rendered(f, n) for n in names}
        control = {"ctl.kiwi", "control.ctl.kiwi", "status.ctl.kiwi"}
        # quince: its site's gateway on its LAN, then the master; its containers ask them too, a public resolver last
        script, b, sh = after["quince"]
        self.assertEqual(b.names_ask, "kiwi - 192.168.1.6 10.8.0.1")
        self.assertIn("\nKS_STACK_NAMES_ASK='kiwi - 192.168.1.6 10.8.0.1'\n", script)
        self.assertTrue(sh.endswith("\nKS_STACK_NAMES_ASK='kiwi - 192.168.1.6 10.8.0.1'\n"), sh[-200:])
        self.assertEqual(sorted(b.hosts), sorted(x for x in before["quince"][1].hosts if x[1] in control | {"quince.kiwi", "vault.quince.kiwi"}))
        self.assertIn(("10.8.0.5", "ctl.kiwi"), b.hosts)                     # the control node: at its one address
        self.assertIn(("127.0.0.1", "quince.kiwi"), b.hosts)                 # its own names: itself
        self.assertEqual(self.dns(before["quince"][1]), {})
        self.assertEqual(self.dns(b), {"kn-nginx": ["192.168.1.6", "10.8.0.1", "1.1.1.1"], "kn-vault": ["192.168.1.6", "10.8.0.1", "1.1.1.1"]})
        # what changed is the stack's alone: an apply of the move is kiwi-stack --stack-only
        self.assertEqual(cli._STACK_LINES.sub("", script), cli._STACK_LINES.sub("", before["quince"][0]))
        self.assertNotEqual(script, before["quince"][0])
        # on DHCP it does not know its LAN: the master, and the mesh addresses, as before; at a site without a gateway too
        for n in ("lychee", "papaya"):
            self.assertEqual(after[n][1].names_ask, "kiwi - - 10.8.0.1")
            self.assertEqual(self.dns(after[n][1]), {"kn-nginx": ["10.8.0.1", "1.1.1.1"]})
            self.assertEqual({x for _a, x in after[n][1].hosts}, control | {n + ".kiwi"})
        # the control node keeps its own names
        self.assertEqual(after["ctl"][1].names_ask, "kiwi - 192.168.1.6 10.8.0.1")
        self.assertEqual({x for _a, x in after["ctl"][1].hosts}, control)
        env = "KIWI_SITE_DNS=ctl.kiwi 192.168.1.6 10.8.0.1"
        self.assertIn(env, after["ctl"][1].compose["services"]["kn-control"]["environment"])
        self.assertNotIn("KIWI_SITE_DNS", str(before["ctl"][1].compose) + str(after["quince"][1].compose))
        # the gateway: its own Pi-hole first, then the master; its containers likewise, not those in the VPN client's network
        _s, b, _sh = after["m1"]
        self.assertEqual(b.names_ask, "kiwi %s - 10.8.0.1" % b.dns_ip)
        self.assertEqual(set(self.dns(b)), {"kn-nginx", "kn-portainer", "kn-sftp"})
        self.assertEqual(self.dns(b)["kn-nginx"], [b.dns_ip, "10.8.0.1", "1.1.1.1"])
        self.assertEqual(self.dns(before["m1"][1])["kn-nginx"], [b.dns_ip, "1.1.1.1"])
        # the master: its own Pi-hole only; its containers as before (its VPN server is not made anew at the move)
        _s, b, _sh = after["gate"]
        self.assertEqual(b.names_ask, "kiwi %s -" % b.dns_ip)
        self.assertEqual(b.compose, before["gate"][1].compose)
        self.assertEqual({x for _a, x in b.hosts}, control | {"gate.kiwi", "pihole.gate.kiwi"})
        self.assertEqual([a for a, x in b.hosts if x == "ctl.kiwi"], ["10.8.0.5"])      # (a master: the mesh address)

    def test_with_two_masters_a_machine_asks_both(self):
        """The mesh app reaches the second master in use too (docs/design/two-masters.md): asked after the first."""
        for stem, addr in (("quince.kiwi", "10.8.0.40"), ("quince.kiwi@gate-b", "10.9.0.40")):
            write(os.path.join(self.tmp, "secrets", stem + ".conf"),
                  "[Interface]\nPrivateKey = K%s\nAddress = %s/24\n[Peer]\nPublicKey = P\nAllowedIPs = 0.0.0.0/0\n"
                  "Endpoint = vpn.example.org:51820\n" % (addr, addr))
        f = self.network(two=True, quince={"node": {"modules": ["mesh", "reverse-proxy", "vault"]}})
        with self.holding("quince", "gate", "gate-b"):
            _s, b, _sh = self.rendered(f, "quince")
            self.assertEqual(b.names_ask, "kiwi - 192.168.1.6 10.8.0.1 10.8.0.2")     # each master at its own address
            self.assertEqual(self.dns(b)["kn-nginx"], ["192.168.1.6", "10.8.0.1", "10.8.0.2", "1.1.1.1"])
            self.assertEqual(self.rendered(f, "gate-b")[1].names_ask, "kiwi %s -" % self.rendered(f, "gate-b")[1].dns_ip)

    def test_with_two_masters_the_control_nodes_names_answer_on_either(self):
        """Backlog 208 (kiwi2, 18 Dec 2026): with the first master gone the control page by name did not answer, its
        kept line named its first-master address only. Now a machine that asks both masters keeps it at both."""
        for stem, addr in (("lychee.kiwi", "10.8.0.61"), ("lychee.kiwi@gate-b", "10.9.0.61"),
                           ("ctl.kiwi", "10.8.0.5"), ("ctl.kiwi@gate-b", "10.9.0.5")):
            write(os.path.join(self.tmp, "secrets", stem + ".conf"),
                  "[Interface]\nPrivateKey = K%s\nAddress = %s/24\n[Peer]\nPublicKey = P\nAllowedIPs = 0.0.0.0/0\n"
                  "Endpoint = vpn.example.org:51820\n" % (addr, addr))
        f = self.network(two=True, lychee={"node": {"modules": ["mesh", "reverse-proxy"]}})
        with self.holding("lychee", "gate", "gate-b"):
            _s, b, _sh = self.rendered(f, "lychee")
        ctl = sorted(a for a, n in b.hosts if n == "ctl.kiwi")
        self.assertEqual(ctl, ["10.8.0.5", "10.9.0.5"], b.hosts)
        self.assertEqual(sorted(a for a, n in b.hosts if n == "control.ctl.kiwi"), ["10.8.0.5", "10.9.0.5"])
        self.assertEqual(cli.control_on_others(f, [("192.168.1.5", "ctl.kiwi")], ["10.8.0.1", "10.9.0.1"]), [])   # its LAN address: as is

    def test_a_machine_off_the_vpn_asks_its_gateway_only(self):
        off = {"vpn": False, "modules": ["reverse-proxy", "vault"]}
        f = self.network(lychee={"network": {"address": "192.168.1.61/24"}, "node": off})
        with self.holding("lychee"):
            _s, b, _sh = self.rendered(f, "lychee")
        self.assertEqual(b.names_ask, "kiwi - 192.168.1.6")
        self.assertEqual({x for _a, x in b.hosts}, {"ctl.kiwi", "control.ctl.kiwi", "status.ctl.kiwi", "lychee.kiwi", "vault.lychee.kiwi"})
        f = self.network(lychee={"network": {"address": "192.168.2.61/24", "site": "office"}, "node": off})
        # (at a site without a gateway: nobody it reaches to ask, so as before)
        with self.holding("lychee"):
            _s, b, _sh = self.rendered(f, "lychee")
        self.assertEqual(b.names_ask, "")
        self.assertTrue({"papaya.kiwi", "m1.kiwi", "gate.kiwi"} <= {x for _a, x in b.hosts})       # every name, as before

    def test_a_pair_of_gateways_is_asked_at_its_moving_address(self):
        r = cli.Renderer(self.network(), self.roles, None, None, self.ms)
        f = r.fleet
        r.scan()
        self.assertEqual(zone.gateway_of(r, f.hosts["quince"]), "192.168.1.6")
        self.assertEqual(zone.gateway_of(r, f.hosts["m1"]), "")              # a gateway: its own Pi-hole
        self.assertEqual(zone.gateway_of(r, f.hosts["lychee"]), "")          # DHCP: its LAN is not known
        self.assertEqual(zone.gateway_of(r, f.hosts["papaya"]), "")          # another site, another LAN
        g = self.network(m1={"node": self.node_gw(modules=["vpn-client", "dns", "gateway", "vip"], vip={"address": "192.168.1.2/24"})})
        r = cli.Renderer(g, self.roles, None, None, self.ms)
        r.scan()
        self.assertEqual(zone.gateway_of(r, g.hosts["quince"]), "192.168.1.2")
        # one on another LAN of the same site: not reached
        h = self.network(quince={"network": {"address": "192.168.7.40/24"}})
        r = cli.Renderer(h, self.roles, None, None, self.ms)
        r.scan()
        self.assertEqual(zone.gateway_of(r, h.hosts["quince"]), "")

    def test_the_lines_of_an_ask(self):
        self.assertEqual(zone.asked("kiwi - 192.168.1.6 10.8.0.1 10.9.0.1"), ("kiwi", "", "192.168.1.6", ["10.8.0.1", "10.9.0.1"]))
        self.assertEqual(zone.asked("kiwi 172.64.0.3 -"), ("kiwi", "172.64.0.3", "", []))
        self.assertEqual(zone.asked(""), ("", "", "", []))

    # ---- what a moved machine reads of the names (its fingerprint) ----------------------------------------------------

    def keys(self, f, *names):
        """{machine: its fingerprint (cli.host_print)} with what its render reads of the other machines."""
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        shared, pre = cli._inputs_now(f, self.roles, r)
        out, scripts = {}, {}
        for n in names:
            scripts[n] = r.script(f.hosts[n])[0]
            out[n] = cli.host_print(pre, n, shared, r.reads.get(n) or set())
        return out, scripts

    def test_a_changed_name_elsewhere_renders_a_moved_machine_again_only_when_it_reads_it(self):
        """A machine that asks reads the names its hosts block keeps, and the addresses: another machine's part named
        anew changes neither its script nor its fingerprint, which then needs no render to say it. One that does not
        ask, and one whose Pi-hole lists the names, read them all. The control node's new name reaches every one. (A
        part added elsewhere changes every fingerprint anyway: the machines' parts are in all of them, reach.py.)"""
        vault = ["vpn-client", "reverse-proxy", "vault"]
        base = {"papaya": {"node": node("10.8.0.30", vault)}, "ctl": {"node": node("10.8.0.5", vault + ["control"])}}

        def keys(*held, **change):
            f = self.network(**dict(base, **change))
            with self.holding(*held):
                return self.keys(f, "quince", "lychee", "m1")
        held = ("quince", "m1", "ctl", "papaya")
        keys(*held)                 # (the network's CA and the machines' certificates made: the secrets stay as they are)
        k1, s1 = keys(*held)
        self.assertEqual((k1, s1), keys(*held))
        k2, s2 = keys(*held, papaya={"node": node("10.8.0.30", vault, vault={"vault_domain": "https://pw.kiwi"})})
        k3, s3 = keys(*held, ctl={"node": node("10.8.0.5", vault + ["control"], vault={"vault_domain": "https://pw.kiwi"})})
        self.assertIn("'10.8.0.30 pw.kiwi'", s2["lychee"])
        self.assertEqual((k1["quince"], s1["quince"]), (k2["quince"], s2["quince"]))      # moved: as it was
        self.assertNotEqual(s1["lychee"], s2["lychee"])                                     # not moved: its hosts block
        self.assertNotEqual(k1["lychee"], k2["lychee"])
        self.assertNotEqual(k1["m1"], k2["m1"])                                             # its Pi-hole reads them all
        self.assertIn("'10.8.0.5 pw.kiwi'", s3["quince"])                                  # the control node's: kept
        self.assertNotEqual(k1["quince"], k3["quince"])
        # its agent's report moves it, and its fingerprint says so
        k4, s4 = keys("m1", "ctl", "papaya")
        self.assertNotEqual(k4["quince"], k1["quince"])
        self.assertNotEqual(s4["quince"], s1["quince"])

    def test_names_readers(self):
        self.assertEqual(cli.names_readers(self.ms, ["vpn-client", "reverse-proxy", "vault", "fail2ban", "xmpp"]), [])
        self.assertEqual(cli.names_readers(self.ms, ["vpn-server", "dns", "reverse-proxy"]), ["vpn-server", "dns"])
        self.assertEqual(cli.names_readers(self.ms, ["no-such-part"]), ["no-such-part"])

    # ---- the control node's container ------------------------------------------------------------------------------

    def test_a_silent_gateway_costs_one_wait_for_all_the_jobs_in_a_minute(self):
        now = [1000]
        c = controlmod.Control(self.network().path, run_dir=os.path.join(self.tmp, "ram"), clock=lambda: now[0])
        c.resolver_file = os.path.join(self.tmp, "resolv.conf")
        original = "search home\nnameserver 192.168.1.6\nnameserver 10.8.0.1\noptions edns0\n"
        write(c.resolver_file, original)
        # A gateway that hears but does not answer, and a master that replies. After a minute the gateway answers too.
        servers, questions, ask = {}, [], names.asked
        for ip in ("192.168.1.6", "10.8.0.1"):
            s = servers[ip] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(s.close)
            s.bind(("127.0.0.1", 0))
            s.settimeout(4)

        def answer(s):
            q, who = s.recvfrom(512)
            s.sendto(q[:2] + b"\x81\x80" + q[4:], who)       # no A record is an answer too

        def asking(ip, name, timeout):
            questions.append((ip, name))
            s = servers[ip]
            if ip == "10.8.0.1" or now[0] >= 1060:
                threading.Thread(target=answer, args=(s,), daemon=True).start()
            return ask("127.0.0.1", name, timeout, s.getsockname()[1])

        with mock.patch.dict(os.environ, KIWI_SITE_DNS="ctl.kiwi 192.168.1.6 10.8.0.1"), mock.patch.object(names, "asked", asking):
            began = time.monotonic()
            c._env()
            self.assertLess(time.monotonic() - began, 2)
            self.assertEqual(questions, [("192.168.1.6", "ctl.kiwi"), ("10.8.0.1", "ctl.kiwi")])
            servers["192.168.1.6"].recvfrom(512)                 # the unanswered question
            now[0] += 59
            c._env()
            self.assertEqual(len(questions), 2)
            self.assertEqual(re.findall(r"^nameserver (\S+)", util.read_text(c.resolver_file), re.M), ["10.8.0.1", "192.168.1.6"])
            now[0] += 1
            c._env()
            self.assertEqual(questions[2:], [("192.168.1.6", "ctl.kiwi")])
            self.assertEqual(util.read_text(c.resolver_file), original)

    def test_the_runtime_names_only_its_own_resolver(self):
        path = os.path.join(self.tmp, "resolv.conf")
        original = "nameserver 127.0.0.11\noptions ndots:0\n"
        write(path, original)
        servers = ["ctl.kiwi", "192.168.1.6", "10.8.0.1", "10.8.0.2"]
        with mock.patch.object(names, "asked", side_effect=[None, None, ["10.8.0.5"]] * 2 + [None] * 3):
            for _ in range(2):
                self.assertTrue(zone.site_dns(path, servers))
                self.assertEqual(re.findall(r"^nameserver (\S+)", util.read_text(path), re.M), ["10.8.0.2", "127.0.0.11"])
            self.assertFalse(zone.site_dns(path, servers))
            self.assertEqual(util.read_text(path), original)

    def test_the_control_nodes_container_learns_no_names_once_its_machine_asks(self):
        f = self.network()
        c = controlmod.Control(f.path, kiwi_cmd=["false"], run_dir=os.path.join(self.tmp, "ram"))
        zone.keep(f, self.roles, self.ms, c.pieces_dir)
        c.hosts_file = hosts = os.path.join(self.tmp, "hosts")
        write(hosts, "127.0.0.1\tlocalhost\n")
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "ctl"}), \
                mock.patch.object(controlmod.Control, "reports_dir", self.reports):
            self.holding()
            c._know_names()
            learnt = util.read_text(hosts)
            self.assertIn(zone.HOSTS_MARK, learnt)
            self.holding("ctl")
            c._know_names()
            self.assertEqual(util.read_text(hosts), "127.0.0.1\tlocalhost\n")
        self.assertEqual(zone.without_copy("a\n"), "a\n")


# ---- the machine side: kiwi-stack's library ------------------------------------------------------------------------

FAKES = r"""
log() { printf '%s\n' "$*" >> "$T/calls"; }
systemctl() {
    log "systemctl $*"
    case $1 in
        cat) [ -e "$T/resolved-unit" ] ;;
        is-active) [ -e "$T/resolved-unit" ] && [ ! -e "$T/resolved-down" ] ;;
        is-enabled) [ -e "$T/enabled-$3" ] ;;
        enable) touch "$T/enabled-$3" ;;
        restart|try-restart)
            if grep -qxF "$BEGIN" "$T/hosts" 2>/dev/null && ! grep -q '^10\.8\.0\.30 ' "$T/hosts"; then log "  (hosts: the short block)"; fi
            [ ! -e "$T/resolved-fails" ] ;;
        *) return 0 ;;
    esac
}
apt-get() { log "apt-get $*"; case " $* " in *" install "*) [ -e "$T/apt-ok" ] || return 1; touch "$T/resolved-unit"
    # what the two packages do by themselves when they come (Debian 13)
    ln -sf ../run/systemd/resolve/stub-resolv.conf "$T/resolv.conf"; echo "hosts: files resolve [!UNAVAIL=return] dns" > "$T/nsswitch.conf" ;; esac; }
resolvectl() { log "resolvectl $*"; [ "$1" = dns ] && [ $# -eq 1 ] && cat "$T/resolvectl-dns" 2>/dev/null; return 0; }
ip() { echo "default via 192.168.1.1 dev eth0 proto static"; }
ks_detect_os() { echo "${FAKE_OS:-ostree}"; }
chown() { :; }
sync() { :; }
cmp() { local a=${*: -2:1} b=${*: -1}; [ -f "$a" ] && [ -f "$b" ] && [ "$(cat "$a")" = "$(cat "$b")" ]; }
"""


@unittest.skipUnless(have("bash") and have("awk"), "no bash or awk here")
class TestKiwiStackAsks(unittest.TestCase):
    """lib.sh's ks_stack_hosts and its helpers, with systemctl, resolvectl and apt-get standing in (they note what they
    were asked, and the hosts file at each restart of systemd-resolved)."""
    FULL = ["10.8.0.5 ctl.kiwi", "127.0.0.1 quince.kiwi", "10.8.0.30 papaya.kiwi", "10.8.0.1 gate.kiwi"]
    SHORT = ["10.8.0.5 ctl.kiwi", "127.0.0.1 quince.kiwi"]

    def setUp(self):
        import tempfile
        import shutil
        self.t = tempfile.mkdtemp(prefix="kiwi-names-asked-")
        self.addCleanup(shutil.rmtree, self.t, True)
        write(os.path.join(self.t, "nsswitch.conf"), "hosts: files dns\n")
        write(os.path.join(self.t, "resolv.conf"), "nameserver 192.168.1.1\n")

    def run_lib(self, body, ask="", hosts=(), os_="ostree"):
        script = "\n".join([
            '. "$0"', FAKES, "KS_OS=$(ks_detect_os)",
            'KS_HOSTS_FILE=$T/hosts KS_NAMES_CONF=$T/resolved.conf.d/92-kiwi-names.conf KS_RESOLV_CONF=$T/resolv.conf',
            'KS_NSSWITCH=$T/nsswitch.conf KS_NAMES_UPSTREAM=$T/names-upstream.sh KS_SYSTEMD_DIR=$T/units KS_STATE_DIR=$T',
            'KS_RESOLVED_STUB=$T/no-stub',
            "KS_STACK_HOSTS=(%s)" % " ".join("'%s'" % x for x in hosts), body])
        env = dict(os.environ, T=self.t, BEGIN=BEGIN, KS_STACK_NAMES_ASK=ask, FAKE_OS=os_)
        r = subprocess.run(["bash", "-c", script, LIB], capture_output=True, text=True, env=env)
        calls = util.read_text(os.path.join(self.t, "calls")).splitlines() if os.path.exists(os.path.join(self.t, "calls")) else []
        if os.path.exists(os.path.join(self.t, "calls")):
            os.remove(os.path.join(self.t, "calls"))
        return r, calls

    def block(self):
        text = util.read_text(os.path.join(self.t, "hosts"))
        return text[text.index(BEGIN) + len(BEGIN) + 1:text.index(END) - 1].splitlines() if BEGIN in text else None

    def conf(self):
        p = os.path.join(self.t, "resolved.conf.d", "92-kiwi-names.conf")
        return util.read_text(p) if os.path.exists(p) else None

    def test_the_resolver_file(self):
        r, _c = self.run_lib('ks_names_conf "kiwi - 192.168.1.6 10.8.0.1 10.9.0.1"')
        self.assertEqual(r.stdout, "# kiwi-stack: the names under kiwi are asked of the network's DNS servers (kiwi-server's "
                                   "docs/design/names.md)\n[Resolve]\nDNS=192.168.1.6 10.8.0.1 10.9.0.1\nDomains=~kiwi\n"
                                   "StaleRetentionSec=1d\n")
        # with a Pi-hole of its own: the gateway only (its LAN reaches it before the stack is up); kiwi-stack names the
        # Pi-hole, the gateway and the masters while the stack runs
        r, _c = self.run_lib('ks_names_conf "kiwi 172.128.0.4 192.168.1.6 10.8.0.1"')
        self.assertIn("\nDNS=192.168.1.6\nDomains=~kiwi\n", r.stdout)
        r, _c = self.run_lib('ks_names_conf "kiwi 172.64.0.3 -"')
        self.assertNotIn("DNS=", r.stdout)
        self.assertIn("\nDomains=~kiwi\n", r.stdout)
        for bad in ("", "kiwi", "kiwi -", "ki;wi - 10.8.0.1", "kiwi - 10.8.0.1;x", "kiwi - $(x)", "-kiwi - 10.8.0.1"):
            r, _c = self.run_lib('ks_names_conf "$1"; echo "rc=$?"'.replace('"$1"', "'%s'" % bad))
            self.assertTrue(r.stdout.endswith("rc=1\n"), bad)

    def test_the_resolver_is_set_up_before_the_hosts_block_shrinks(self):
        write(os.path.join(self.t, "resolved-unit"), "")
        write(os.path.join(self.t, "enabled-systemd-resolved"), "")
        os.symlink("/run/systemd/resolve/stub-resolv.conf", os.path.join(self.t, "resolv.conf.link"))
        os.replace(os.path.join(self.t, "resolv.conf.link"), os.path.join(self.t, "resolv.conf"))
        write(os.path.join(self.t, "hosts"), "127.0.0.1 localhost\n%s\n%s\n%s\n" % (BEGIN, "\n".join(self.FULL), END))
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.block(), self.SHORT)
        self.assertIn("DNS=192.168.1.6 10.8.0.1\nDomains=~kiwi\n", self.conf())
        self.assertIn("systemctl restart systemd-resolved", calls)
        self.assertNotIn("  (hosts: the short block)", calls)                  # restarted while the block was whole
        self.assertIn(":: the network's names: systemd-resolved asks 192.168.1.6 10.8.0.1 for the names under kiwi", r.stdout)
        # the same again: nothing restarts
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT)
        self.assertEqual([c for c in calls if "restart" in c], [])
        self.assertEqual(self.block(), self.SHORT)
        # back (an apply from a computer): the whole block first, then the resolver's setting goes
        r, calls = self.run_lib("ks_stack_hosts", "", self.FULL)
        self.assertEqual(self.block(), self.FULL)
        self.assertIsNone(self.conf())
        self.assertIn("systemctl try-restart systemd-resolved", calls)
        self.assertNotIn("  (hosts: the short block)", calls)
        self.assertIn("in /etc/hosts again", r.stdout)

    def test_where_the_resolver_cannot_be_set_up_the_hosts_block_stays(self):
        write(os.path.join(self.t, "hosts"), "127.0.0.1 localhost\n%s\n%s\n%s\n" % (BEGIN, "\n".join(self.FULL), END))
        was = util.read_text(os.path.join(self.t, "hosts"))
        r, calls = self.run_lib("ks_stack_hosts; echo rc=$?", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT)        # no resolved
        self.assertTrue(r.stdout.endswith("rc=0\n"), r.stdout + r.stderr)
        self.assertEqual(util.read_text(os.path.join(self.t, "hosts")), was)
        self.assertIn("this machine has no systemd-resolved", r.stderr)
        self.assertIn("keeps the names it has", r.stderr)
        self.assertIsNone(self.conf())
        # resolved there, but it does not take the setting: it goes again, the block stays
        write(os.path.join(self.t, "resolved-unit"), "")
        write(os.path.join(self.t, "resolved-fails"), "")
        write(os.path.join(self.t, "nsswitch.conf"), "hosts: files resolve [!UNAVAIL=return] dns\n")
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT)
        self.assertEqual(util.read_text(os.path.join(self.t, "hosts")), was)
        self.assertIsNone(self.conf())
        self.assertIn("systemd-resolved did not take them", r.stderr)
        # a line it does not take: nothing changes
        os.remove(os.path.join(self.t, "resolved-fails"))
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 10.8.0.1;reboot", self.SHORT)
        self.assertEqual(util.read_text(os.path.join(self.t, "hosts")), was)
        self.assertIn("is not one kiwi-stack takes", r.stderr)
        # a new machine with no block yet: the control node's names and its own at least
        write(os.path.join(self.t, "hosts"), "127.0.0.1 localhost\n")
        os.remove(os.path.join(self.t, "resolved-unit"))
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT)
        self.assertEqual(self.block(), self.SHORT)

    def test_a_machine_that_does_not_ask_touches_no_resolver(self):
        """As before, byte for byte: the block, and not one call of systemctl or resolvectl."""
        write(os.path.join(self.t, "hosts"), "127.0.0.1 localhost\n")
        r, calls = self.run_lib("ks_stack_hosts", "", self.FULL)
        self.assertEqual((r.returncode, r.stdout, r.stderr, calls), (0, "", "", []))
        self.assertEqual(util.read_text(os.path.join(self.t, "hosts")), "127.0.0.1 localhost\n%s\n%s\n%s\n" % (BEGIN, "\n".join(self.FULL), END))

    def test_debian_gets_systemd_resolved_and_keeps_its_own_dns_servers(self):
        """Debian with ifupdown and a fixed address: systemd-resolved installed; it learns no DNS server of the machine's
        own, so those /etc/resolv.conf named keep answering the names outside the network, on the default route's card
        (a unit sets them again after each start of resolved); /etc/resolv.conf becomes resolved's."""
        write(os.path.join(self.t, "apt-ok"), "")
        write(os.path.join(self.t, "hosts"), "127.0.0.1 localhost\n%s\n%s\n%s\n" % (BEGIN, "\n".join(self.FULL), END))
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT, os_="debian")
        self.assertEqual(r.returncode, 0, r.stderr)
        # (libnss-resolve: programs that ask the C library get the split names too)
        self.assertIn("apt-get -o DPkg::Lock::Timeout=600 -q -y --no-install-recommends install systemd-resolved libnss-resolve", calls)
        self.assertIn("systemctl enable -q systemd-resolved", calls)
        up = util.read_text(os.path.join(self.t, "names-upstream.sh"))
        self.assertIn("resolvectl dns \"$i\" 192.168.1.1 && resolvectl domain \"$i\" '~.' && resolvectl default-route \"$i\" yes", up)
        unit = util.read_text(os.path.join(self.t, "units", "kiwi-names-upstream.service"))
        self.assertIn("PartOf=systemd-resolved.service", unit)
        self.assertIn("WantedBy=systemd-resolved.service", unit)
        self.assertIn("ExecStart=%s" % os.path.join(self.t, "names-upstream.sh"), unit)
        self.assertEqual(os.readlink(os.path.join(self.t, "resolv.conf")), "../run/systemd/resolve/stub-resolv.conf")
        self.assertIn("resolvectl dns eth0 192.168.1.1", calls)                  # (now too)
        self.assertIn("resolvectl domain eth0 ~.", calls)
        self.assertEqual(self.block(), self.SHORT)
        # where resolved learns the machine's own servers by itself (NetworkManager, networkd, DHCP): no unit
        for x in ("names-upstream.sh", "units/kiwi-names-upstream.service", "resolved-unit"):
            os.remove(os.path.join(self.t, x))
        write(os.path.join(self.t, "resolvectl-dns"), "Global: \nLink 2 (eth0): 192.168.1.1\n")
        write(os.path.join(self.t, "resolv.conf.new"), "nameserver 192.168.1.1\n")
        os.replace(os.path.join(self.t, "resolv.conf.new"), os.path.join(self.t, "resolv.conf"))
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT, os_="debian")
        self.assertFalse(os.path.exists(os.path.join(self.t, "names-upstream.sh")))
        # nothing to install where it cannot be (an image without apt): the block stays
        os.remove(os.path.join(self.t, "resolved-unit"))
        os.remove(os.path.join(self.t, "apt-ok"))
        write(os.path.join(self.t, "hosts"), "127.0.0.1 localhost\n%s\n%s\n%s\n" % (BEGIN, "\n".join(self.FULL), END))
        r, calls = self.run_lib("ks_stack_hosts", "kiwi - 192.168.1.6 10.8.0.1", self.SHORT, os_="debian")
        self.assertEqual(self.block(), self.FULL)
        self.assertIn("systemd-resolved could not be installed", r.stderr)

    def test_stack_env_says_whom_it_asks_only_where_it_asks(self):
        r, _c = self.run_lib('ks_stack_names_ask; echo "|"; KS_STACK_NAMES_ASK="kiwi - x;y"; ks_stack_names_ask; echo "|"',
                             "kiwi - 192.168.1.6 10.8.0.1")
        self.assertEqual(r.stdout, "kiwi - 192.168.1.6 10.8.0.1|\n|\n")
        self.assertIn("KS_STACK_NAMES_ASK is not one kiwi-stack takes", r.stderr)
        text = util.read_text(LIB)
        self.assertIn('if [[ -n ${KS_STACK_NAMES_ASK:-} ]]; then echo "STACK_NAMES_ASK=\\"$(ks_stack_names_ask)\\""; fi', text)


@unittest.skipUnless(have("bash"), "no bash here")
class TestKiwiStackOwnDns(unittest.TestCase):
    """kiwi-stack's own_dns: while the stack runs a machine with its own Pi-hole asks it first, then whom its stack.env says
    it asks, then the public resolvers (only these three before, as on every machine that does not ask)."""

    def asked(self, ask, dns_ip="172.128.0.4"):
        text = util.read_text(STACK)
        fn = re.search(r"(?ms)^names_asked\(\) \{.*?^\}$", text).group(0)
        line = re.search(r"(?m)^ *want=\$\(printf .*'Domains=~\.'\)$", text).group(0).strip()
        r = subprocess.run(["bash", "-c", "%s\n%s\nprintf '%%s\\n' \"$want\"" % (fn, line)], capture_output=True, text=True,
                           env=dict(os.environ, STACK_NAMES_ASK=ask, STACK_DNS_IP=dns_ip))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_the_servers_while_the_stack_runs(self):
        self.assertEqual(self.asked(""), "[Resolve]\nDNS=172.128.0.4 1.1.1.1 1.0.0.1\nDomains=~.\n")               # as before
        self.assertEqual(self.asked("kiwi 172.128.0.4 - 10.8.0.1 10.9.0.1"),
                         "[Resolve]\nDNS=172.128.0.4 10.8.0.1 10.9.0.1 1.1.1.1 1.0.0.1\nDomains=~.\n")
        self.assertEqual(self.asked("kiwi 172.128.0.4 192.168.1.6 10.8.0.1"),
                         "[Resolve]\nDNS=172.128.0.4 192.168.1.6 10.8.0.1 1.1.1.1 1.0.0.1\nDomains=~.\n")
        self.assertEqual(self.asked("kiwi 172.64.0.3 -", "172.64.0.3"), "[Resolve]\nDNS=172.64.0.3 1.1.1.1 1.0.0.1\nDomains=~.\n")
        self.assertEqual(self.asked("kiwi 172.128.0.4 - 10.8.0.1;reboot"), "[Resolve]\nDNS=172.128.0.4 1.1.1.1 1.0.0.1\nDomains=~.\n")

    def test_kiwi_stack_names_has_nothing_to_do_on_a_machine_that_answers_no_names(self):
        """Every machine's agent holds the zone now and runs `kiwi-stack names` at each report: without a view and without
        one written before it ends at once, before its library is read."""
        import tempfile
        t = tempfile.mkdtemp(prefix="kiwi-names-asked-")
        try:
            env_file = os.path.join(t, "stack.env")
            cmd = os.path.join(t, "kiwi-stack")
            write(cmd, util.read_text(STACK).replace("/etc/kiwi-server/stack.env", env_file))
            write(env_file, 'STACK_DIR=%s\nSTACK_PREFIX=kn\nSTACK_RUNTIME=podman\nSTACK_NAMES_VIEW=""\n' % t)
            r = subprocess.run(["bash", cmd, "names"], capture_output=True, text=True,
                               env=dict(os.environ, KIWI_STACK_LIB=os.path.join(t, "no-lib.sh")))
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        finally:
            import shutil
            shutil.rmtree(t, True)


if __name__ == "__main__":
    unittest.main()
